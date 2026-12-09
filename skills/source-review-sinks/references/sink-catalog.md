> derived_from: swisskyrepo/PayloadsAllTheThings@08ea40e77db3f42ef8f20c65196f3936a19b6c86
> license: MIT

# Sink 判据目录

本文件只放「怎么判断这个 sink 是不是真的能被喂进攻击者数据」的判据，不放完整 payload 集。每节的结构是：可利用形态 → 最小验证 → 判误报。

## 1. 命令注入

- 可利用形态：`;`、`|`、`||`、`&&`、`` ` ``、`$()`、换行（URL 里是 `%0a`）。命令拼接进字符串再交给 shell 时才成立；`execve` 数组形式（不经 shell）不成立。
- 空格被过滤时的变体：`${IFS}`、`$IFS$9`、`<`（`cat</etc/passwd`）、制表符、花括号展开 `{cat,/etc/passwd}`。
- 引号被过滤时的变体：单引号 `'` 拼接、双引号内 `$(...)`、反斜杠换行续行。
- 最小验证：`;sleep 5`（延时差）或 `;id`（回显）。无回显时走 DNS 带外，不要靠状态码猜。
- 判误报：参数只进 `argv` 不进 shell；有 `escapeshellarg`/`shlex.quote` 且参数不参与命令名；延时来自目标本身的慢查询而不是 payload。

## 2. 参数注入

危险不在于拼接，而在于「用户数据恰好落在会被解释成选项的位置」。典型是 `curl USER_INPUT`、`ssh HOST`、`git clone URL`、`tar -cf OUT IN`、`find`、`rsync`、`ffmpeg`：把输入构造为 `--output=/path`、`-oProxyCommand=...`、`--upload-pack=...` 即可改变行为。

- 最小验证：给一个无害的 `--help` 或 `-v`，看行为是否变化（参数被吃到即成立）。
- 判误报：调用方已加 `--` 结束符，或参数只走白名单枚举。

## 3. 模板注入（SSTI）

- 探测指纹：`{{7*7}}`（Jinja2/Twig/Nunjucks）、`${7*7}`（FreeMarker/JSP EL/Thymeleaf 部分写法）、`#{7*7}`（Ruby/部分 Java）、`<%= 7*7 %>`（ERB/EJS）、`{7*7}`（Smarty）。
- 判定要点：模板**字符串**由用户拼接而非从文件加载。只把用户数据当参数传进固定模板的，不成立（这是最常见的误报）。
- 沙箱绕过才有实际影响：Jinja2 的 `''.__class__.__mro__`、FreeMarker 的 `?new()`、Twig 的 `_self`。判到「能读环境变量/执行命令」才算高危。

## 4. 反序列化

按头部字节判断输入类型，再判断该语言的反序列化器是否处理不可信数据：

| 类型 | 头部（hex） | Base64 前缀 | 备注 |
|---|---|---|---|
| Java 序列化 | `AC ED` | `rO` | 主流 gadget 生态最全 |
| .NET BinaryFormatter | `00 01 00 00 00 FF FF FF FF 01` | `AAEAAAD` | Base64 解码后找长串 `FF` |
| .NET ViewState | `FF 01` | `/w` | 常见于表单隐藏域 |
| PHP 序列化 | `4F 3A` 等 | `Tz` | 前缀 `O:`/`a:`/`s:`/`i:`/`b:` 带长度 |
| Python pickle | `80 04 95` | `gASV` | 文本形态含 `(lp0`、`S'` |
| Ruby Marshal | `04 08` | `BAgK` | 开头即 `\x04\x08` |

- 最小验证：用该语言官方的「无害对象」构造（如 Java 用 `ysoserial` 的 DNS 探测 gadget），只看是否触达反序列化入口。
- 判误报：数据只来自内部缓存或已签名信封；类白名单严格；gadget 不在 classpath（Java 要确认依赖清单里没有 CommonsCollections 一类库）。

## 5. XXE

- 判定链：解析器允许 DOCTYPE → 允许外部实体 → 实体在响应或错误里回显（或可带外）。三环缺一不可。
- 各语言默认值不同：Java 的 `DocumentBuilderFactory`/`SAXParserFactory` 默认允许，必须显式关；Python `lxml` 的 `resolve_entities` 默认开启；PHP 需 `LIBXML_NOENT` 或 `libxml_disable_entity_loader(false)`；Node 的 `libxmljs` 需 `noent: true`；**Go 标准库 `encoding/xml` 不解析外部实体**，看到 Go 代码先排除。
- 判误报：解析器已设 `disallow-doctype-decl`；或输入是 JSON 转 XML 且 DOCTYPE 被拒绝。

## 6. SQL 注入

- 判定要点：拼接的是**值**还是**标识符**。值可参数化；标识符（表名、列名、`ORDER BY`）不能参数化，只能白名单——这类位置出现 `${}`/`%s` 才是真问题。
- 最小验证：布尔差异（`' AND 1=1--` 与 `' AND 1=2--` 响应不同）或延时（`'; SELECT pg_sleep(5)--`）。
- 判误报：ORM 的链式调用已参数化；`ORDER BY` 走了枚举映射；输入已被 `int` 解析。

## 7. 收口

每个候选写三行：sink 位置、为什么可控、试过什么证伪手段。第三行缺失的候选一律降级为「未验证」。
