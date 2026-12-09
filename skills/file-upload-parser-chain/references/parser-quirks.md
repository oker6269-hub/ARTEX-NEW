derived_from: swisskyrepo/PayloadsAllTheThings@08ea40e77db3f42ef8f20c65196f3936a19b6c86
Source: OWASP Web Security Testing Guide v5 (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供
上游路径：`kb/upstream/patt/Upload Insecure Files/README.md`（IIS 分号、ADS、Windows 还原）、`kb/upstream/wstg/document/14-Business_Logic/08-Upload_of_Unexpected_File_Types.md`、`09-Upload_of_Malicious_Files.md`（判定要点）。服务器行为为平台自建工程结论，按实测校准。

# 解析差异与判定

同一份文件在不同栈上「是不是代码」由处理器映射决定。先定栈，再定写法，最后才谈上传是否成功。

## Apache（mod_php / mod_mime）

- 映射来自 `AddType`（后缀 → MIME）与 `AddHandler`（后缀 → 处理器）两条链，`.htaccess` 可在目录内追加。
- `AddHandler application/x-httpd-php .jpg` 一旦存在，**任意** `.jpg` 都会被当 PHP 执行——此时黑名单毫无意义。
- `AddType application/x-httpd-php .rce` 需要配合上传一个 `.rce` 文件；两者同一目录才生效。
- `mod_mime` 会为文件名中每个已注册扩展名套 handler，所以 `x.php.jpg`（`.php` 不在末位）在 `AddHandler ... .php` 下同样可能执行；`x.jpg.php` 则靠白名单不严。两个都要试，结果常不相同。
- `SetHandler` 可把整个目录交给某处理器（含 `server-status`），用于判断是否误配。
- 判定：上传 `x.jpg` 后请求该文件，若响应体是 PHP 输出而非图片字节，即该目录存在 handler 误配。

```bash
# 上传配置 → 上传受控后缀 → 访问验证，三步都要报文
curl -sS -X POST 'https://TARGET/upload' -F 'file=@htaccess.txt;filename=".htaccess"'
curl -sS -X POST 'https://TARGET/upload' -F 'file=@mark.txt;filename="x.rce"'
curl -sS -D - 'https://TARGET/uploads/PATH/x.rce'
```

## Nginx + PHP-FPM

- `fastcgi_split_path_info` 与 `PATH_INFO` 决定「哪一段是脚本」。`cgi.fix_pathinfo=1` 时，`/x.jpg/a.php` 会向上回退找到 `x.jpg` 并交给 PHP 解析。
- 空字节变体 `/x.jpg%00.php` 仅对旧版本 PHP 有效，现代版本按字面处理。
- `alias` 与 `try_files` 配错可造成上传目录被当静态根，出现 `/static/../uploads/x.php` 类穿越。
- Nginx 本身不执行 PHP，判定必须落在 FPM 的响应上：出现 PHP 报错或 marker 输出才算解析。

```bash
curl -sS -o /dev/null -w '%{http_code}\n' 'https://TARGET/uploads/PATH/x.jpg/a.php'
curl -sS -o /dev/null -w '%{http_code}\n' 'https://TARGET/uploads/PATH/x.jpg%00.php'
curl -sS -o /dev/null -w '%{http_code}\n' 'https://TARGET/static/%2e%2e/uploads/PATH/x.php'
```

## IIS 与 Windows

- IIS < 7.0 对 `x.asp;1.jpg` 只取分号前部分，后缀判定与解析不一致。
- NTFS 交替数据流：`x.asp::$DATA`、`x.asp:.jpg`、`x.asp::$data.`，落盘主名仍是 `x.asp`。
- 尾点与尾空格在保存时被去掉，`x.php.` 可能落成 `x.php`。
- PHP 在 Windows 上对 `include`/`require`/`fopen`/`move_uploaded_file` 有「还原合法后缀」的行为：`foo.php` 后跟 `.` `/` `\` 空格 等字符会被还原，这是 `x.php/.` 类写法成立的原因。
- 判定：请求 `x.asp;1.jpg` 若返回 ASP 解析结果（而非图片），说明分号截断生效。

## Tomcat / Jetty

- 容器忽略路径参数：`x.jsp;jsessionid=1`、`x.jsp/`、`x.jsp%00.jpg` 都曾被用于绕过后缀检查。
- `x.jspx`、`x.jsw` 属合法 JSP 后缀，白名单若只写 `.jsp` 会漏。
- 判定看响应是否为 JSP 编译输出（错误页含 `org.apache.jasper` 或 marker）。

## 判定表

| 请求形态 | 期望响应 | 结论 |
|---|---|---|
| `/x.php` | marker 输出 | 执行成立 |
| `/x.php` | `<?php` 源码 | 未执行，源码泄露 |
| `/x.jpg/a.php` | marker 输出 | `PATH_INFO` 回退生效 |
| `/x.asp;1.jpg` | ASP 解析结果 | 分号截断生效 |
| `/x.asp::$DATA` | 200 + 原始字节 | ADS 落地成功（是否执行另判） |
| `/x.rce`（配 `.htaccess`） | marker 输出 | 配置载体生效 |
| 任意 | 403/404 | 路径或权限问题，不是「不存在漏洞」 |
| 任意 | 500 + 栈信息 | 到达解析器但语法错误，可继续调载荷 |

## 二次渲染与内容检查

服务端若 `decode → re-encode`（缩略图、脱敏、水印），尾附载荷会被丢弃；此时改用压缩存活载体（GIF 全局色表 / PNG `PLTE` / JPEG 注释段），或把攻击面转到「原图路径是否仍可访问」。判定依据是下载回来的对象里 marker 是否还在，不是上传响应的成功码。

## 误报排除

| 现象 | 为什么会误判 | 排除 |
|---|---|---|
| 图片预览正常 | 只是缩略图代理，未碰原文件 | 直接请求原文件路径 |
| 500 报错 | 解析器语法错，未执行 | 用合法 PHP 片段重试，看是否输出 |
| 上传成功 + 404 | 路径不可预测或异步落盘 | 等 1–2 秒重试，或从响应/列表接口取路径 |
| 内容被转义显示 | 前端预览渲染了文本 | 看 `Content-Type` 与响应原始字节 |
| 有 WAF 拦截页 | 拦截说明存在检测，不证明安全 | 换编码/换位置后再判，失败记 `blocked-by-waf` |

## WSTG 判定要点（转述）

- `BUSL-08`（非预期文件类型）：服务端接受了业务不该接受的后缀或内容类型，并且该文件在后续流程中被当作该类型处理。
- `BUSL-09`（恶意文件）：上传内容在服务端被解析执行，或存在可被外部访问的落地路径；仅「上传成功」不成立。
- 两者常同一端点相邻发生，台账分行记录：类型接受是能力问题，执行是影响问题。
