---
name: source-review-sinks
description: 审阅代码库找可利用缺陷时加载：按 Java/Go/Python/Node/PHP 列出命令执行、SQL、模板、反序列化、文件、SSRF、JWT、XXE 的 sink 清单，沿路由与中间件追污点路径，要求每个候选先证伪再定级。
license: MIT
---

# 源码审计：从 sink 到可利用路径

源码审计的产出不是「发现了很多危险函数」，而是「哪条 HTTP 入口能带着攻击者可控的数据走到哪个 sink，中间有没有拦截」。每条结论都必须能回答三件事：入口在哪、数据怎么流过去、为什么中间件没挡住。

## 1. 适用与前置

- 拿到源码或可读的反编译产物；能定位框架入口（路由表、`main`、`Application` 类、`routes/*`）。
- 工具：`rg`（必须，全文搜索）、`semgrep`、`codeql`（可选）、对应语言的依赖清单（`pom.xml`、`go.mod`、`requirements.txt`、`package.json`、`composer.json`）。
- 先建两张表再动手：**入口表**（路由 → handler → 参数）与 **sink 表**（危险调用 → 文件:行）。后续所有结论都挂在这两张表上。
- 版本口径：记录被审代码的 commit 与依赖版本，同一漏洞在不同版本里可能已被修掉。

## 2. 步骤

### 2.1 建立入口表

```bash
rg -n --no-heading -g '!test*' -g '!*_test.go' \
  '@(Get|Post|Put|Delete|Request)Mapping|@Path|@app\.(route|get|post)|router\.(GET|POST)|\.HandleFunc\(|Route::(get|post)|urlpatterns' .
rg -n --no-heading 'HandleFunc|Handle\(|mux\.Handle|e\.(GET|POST)|c\.Get\(|app\.(get|post|use)\(' .
```

把每条路由与它的 handler 函数、参数绑定方式（`@RequestBody`、`c.Param`、`request.form`、`req.body`、`$_GET`）、以及挂在该路由上的中间件一起记下来。**中间件列表比 handler 本身更重要**：认证/鉴权/参数校验通常都在中间件里，漏掉一个就是未授权。

### 2.2 语言 × sink 速查

**命令与代码执行**

| 语言 | sink | 证伪检查 |
|---|---|---|
| Java | `Runtime.getRuntime().exec`、`ProcessBuilder`、`ScriptEngine.eval`、`SpelExpressionParser.parseExpression` | 是否单参数数组形式（不经 shell）；表达式是否只由常量拼成 |
| Go | `exec.Command("sh","-c",x)`、`exec.CommandContext` | 参数是否为独立切片；有没有走 `sh -c` |
| Python | `os.system`、`subprocess.*(shell=True)`、`eval`、`exec`、`os.popen` | 是否白名单校验；`subprocess` 是否传了 list |
| Node | `child_process.exec`、`execSync`、`eval`、`new Function`、`vm.runInNewContext` | 是否 `execFile` 且参数为数组；`vm` 是否给了不受限的 context |
| PHP | `system`、`exec`、`shell_exec`、`popen`、`proc_open`、反引号、`eval`、`assert` | 是否 `escapeshellarg` 且参数不参与命令名 |

**SQL 与查询**

| 语言 | sink | 证伪检查 |
|---|---|---|
| Java | `Statement.execute*` 字符串拼接、`createQuery`/`createNativeQuery` 拼接、MyBatis `${}` | 是否 `PreparedStatement` + `?`；`${}` 只在 `ORDER BY` 白名单场景可接受 |
| Go | `db.Query(fmt.Sprintf(...))`、`db.Raw`、`gorm.Expr` | 是否 `?`/`$1` 占位；拼接部分是否是白名单常量 |
| Python | `cursor.execute(f"...")`、`.raw()`、`.extra()`、`text()` 拼接 | 是否参数化；ORM 的 `extra`/`raw` 是否吃外部输入 |
| Node | `sequelize.query` 拼接、`knex.raw`、`pool.query(\`...\`)` | 是否 `replacements`/`bindings` |
| PHP | `mysqli_query`/`PDO::query` 拼接、`->whereRaw` | 是否 `prepare` + `bindValue` |

**模板与表达式**

| 语言 | sink | 证伪检查 |
|---|---|---|
| Java | `SpelExpressionParser`、`Ognl.getValue`、`FreeMarker` 的 `Template` 由字符串构造、`Velocity.evaluate` | 模板内容是否来自用户而非模板文件 |
| Go | `text/template`（非 `html/template`）、`template.HTML(x)` | 是否只渲染固定模板、数据仅作参数 |
| Python | `jinja2.Environment().from_string(x)`、`render_template_string`、`Template(x).render` | 模板字符串是否含用户输入 |
| Node | `ejs.render(x)`、`pug.render(x)`、`handlebars.compile(x)`、`_.template(x)` | 同上；`escape` 是否被关掉 |
| PHP | `eval`、`Twig` 的 `createTemplate`、`Smarty` 的 `fetch('string:')` | 模板源是否可控 |

**反序列化与解析**

| 语言 | sink | 证伪检查 |
|---|---|---|
| Java | `ObjectInputStream.readObject`、`XStream.fromXML`、`XMLDecoder`、`Jackson` 开 `enableDefaultTyping` | 数据是否来自不可信输入；类白名单是否存在；gadget 是否在 classpath |
| Go | `encoding/gob.Decode`、`yaml.Unmarshal` 到 `interface{}` | gob 是否跨信任边界；`encoding/xml` 标准库不解析外部实体（常见误报） |
| Python | `pickle.load(s)`、`yaml.load` 无 `SafeLoader`、`marshal.loads`、`dill` | 是否 `yaml.safe_load`；数据是否只来自内部 |
| Node | `node-serialize` 的 `unserialize`、`serialize-javascript` 反解、`JSON.parse` 后 `__proto__` 合并 | 是否做了原型污染防护（`Object.create(null)`、键黑名单） |
| PHP | `unserialize`、`phar://` 触发、`Session` 反序列化 | 是否有 `allowed_classes`；能否控制序列化字符串 |

**文件与路径**

| 语言 | sink | 证伪检查 |
|---|---|---|
| Java | `new File(base, name)`、`Paths.get`、`Files.newInputStream`、`ZipEntry.getName` | 是否 `normalize()` 后校验前缀；是否处理后 `..` 与绝对路径 |
| Go | `os.Open(filepath.Join(...))`、`http.ServeFile`、`os.Create` | `filepath.Clean` + 前缀校验是否都在 |
| Python | `open(os.path.join(...))`、`send_file`、`shutil.copy` | 是否 `realpath` 后比对根目录 |
| Node | `fs.readFile(path.join(...))`、`res.sendFile`、`path.resolve` | 同上；`sendFile` 是否设了 `root` |
| PHP | `include`/`require`、`file_get_contents`、`readfile`、`move_uploaded_file` 的目标名 | 是否白名单；上传是否重命名并二次校验类型 |

**SSRF 与外部请求**

| 语言 | sink | 证伪检查 |
|---|---|---|
| Java | `URL.openConnection`、`HttpClient.send`、`RestTemplate`、`ImageIO.read(URL)` | 是否有目标域名白名单；重定向是否关闭 |
| Go | `http.Get(req.URL)`、`http.NewRequest` 后 `client.Do` | 是否校验 scheme 与解析后 IP |
| Python | `requests.get(url)`、`urllib.request.urlopen`、`httpx` | 同上；是否禁用 `file://` |
| Node | `axios.get(url)`、`fetch(url)`、`http.request` | 是否校验解析后的 IP 而非字符串 |
| PHP | `curl_exec`、`file_get_contents($url)`、`fopen($url)` | 是否禁 `gopher://`/`file://` |

**JWT 与 XXE**

| 语言 | sink | 证伪检查 |
|---|---|---|
| Java | `Jwts.parser().setSigningKey(...)`、`SignedJWT.verify` 缺算法校验 | 是否固定算法、是否拒绝 `none` |
| Go | `jwt.Parse` 的 `Keyfunc` 无条件返回 key | 是否校验 `token.Method` 类型 |
| Python | `jwt.decode(..., options={"verify_signature": False})`、`algorithms` 含 `none` | 是否显式限定算法列表 |
| Node | `jsonwebtoken.verify(t, s)` 未传 `algorithms`、`jwt.decode` 当校验用 | 是否固定 `algorithms: ['RS256']` |
| PHP | `firebase/php-jwt` 的 `JWT::decode($t,$k,['none'])` | 算法数组是否含 `none` |
| XXE（各语言） | Java `DocumentBuilderFactory`/`SAXParserFactory`/`XMLReader` 未禁外部实体；Python `lxml.etree.parse` 默认展开实体；PHP `DOMDocument::loadXML` 带 `LIBXML_NOENT`；Node `libxmljs` 的 `noent` | 是否设了 `disallow-doctype-decl`、`resolve_entities=False`；Go 标准库不受影响 |

### 2.3 追污点路径

1. 从入口表里挑参数，标记为 source；在 handler 内 `rg` 该变量名，看它被赋值给谁。
2. 逐跳记录「变量 → 函数 → 变量」，每一跳都问：有没有做类型转换、有没有经过校验函数。
3. 到 sink 时停下，回读该 sink 的**实际参数表达式**——很多误报是把 `sanitize(x)` 的结果看成 `x`。
4. 检查调用链上是否有 `@PreAuthorize`、`middleware`、`filter`、`interceptor` 插入；没有的话，先按「未授权可达」处理，再去实测。

### 2.4 认证/授权中间件覆盖缺口

```bash
rg -n --no-heading 'SecurityFilterChain|authorizeRequests|addInterceptor|Use\(|middleware|@PreAuthorize|@RolesAllowed|permission_classes|before_request' .
rg -n --no-heading 'permitAll|antMatchers\("/\*\*"\)|excludePathPatterns|public_routes|skipAuth|@IgnoreAuth' .
```

三类缺口最常见：全局放行规则过宽（`/**` permitAll 后又补几条需要认证的）、路由注册顺序让未认证 handler 先匹配、以及只在网关做了鉴权而服务本身没做（内网直连即绕过）。判定要落到「哪个 URL 不带 token 能 200」。

### 2.5 硬编码密钥与不安全默认值

```bash
rg -n --no-heading -i 'password\s*=\s*"|secret\s*=\s*"|api[_-]?key\s*=\s*"|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY' .
rg -n --no-heading 'debug\s*=\s*True|DEBUG\s*=\s*true|verify\s*=\s*False|InsecureSkipVerify:\s*true|rejectUnauthorized:\s*false' .
```

区分三类：真密钥（能用来认证外部系统）、占位符（`changeme`、`<your-key>`）、以及只在开发 profile 生效的默认值。前两类里只有第一类算漏洞，第三类要写清是否随默认配置进生产。

### 2.6 变体分析

找到一个 bug 后必须做两件事：**同类搜索**（同一 sink 在该仓库的所有调用点，用 sink 的函数名全局搜）与**版本比对**（在修复提交的前后各看一次，确认是「修了这一处」还是「修了这类」）。经常出现的情况是主路径修了、管理后台的同类接口没修，或者 SDK 里修了、示例代码里没修。

## 3. 判定标准

- **算证明**：给出 `文件:行`、完整调用链（入口 → 中间件 → handler → sink）、可复现的请求样例、以及实际响应差异（回显/延时/带外）。
- **算误报**：sink 参数是常量、参数已被类型化（如 `int` 解析）、校验函数确实覆盖了该路径、或代码不可达（未被路由注册、被 feature flag 关闭）。
- **算未验证**：链读通了但没有运行环境、或需要特定配置才能触发。写「静态可达，未实测」，不要写成「已确认」。
- 每个候选先尝试证伪：找到拦截点就判误报，找不到再升级为候选漏洞。

## 4. 变体

- **无源码**：改看反编译产物与字节码常量池，sink 判定退化为「字符串常量 + 反射调用」。
- **多入口同 sink**：以 sink 为中心反查所有 source，比以入口为中心更不容易漏。
- **框架自带防护**：Spring 的 `@RequestParam` 类型绑定、Django 的模板自动转义、Rails 的 `strong_parameters`，都要确认是否被显式关闭。
- **已修未修全**：按 CVE 或 commit 找同类位置，用 `git log -S 'sinkName'` 定位历史改动。

## 5. 工具协同

1. `semgrep --config auto --sarif -o semgrep.sarif SRC`，或按语言规则集跑；`codeql database create` 后用 taint 查询。
2. 把结果按 `文件:行` 去重，逐条人工核验：**先找拦截点**，找不到再读调用链。
3. 规则命中但人工判定为误报的，记录原因（例如「参数来自配置文件」），供后续规则调优。
4. 人工发现的、工具没覆盖的，补一条最小规则或写进清单，避免下次重审。
5. 规则思路与逐项核对清单见 `${SKILL_DIR}/references/sink-catalog.md` 与 `${SKILL_DIR}/references/taint-review-checklist.md`。

## 6. 输出格式

每条候选固定四段：

```
[位置] src/main/java/.../ExportController.java:88
[链路] POST /api/export → ExportController.export(name) → Runtime.exec("tar -cf " + name)
[复现] 请求体 name=;id;  期望：响应含 uid=  → 实测：<结果>
[结论] 确认 / 误报（原因）/ 未验证（缺什么）
```

批量输出时按「确认 > 未验证 > 误报」排序，确认项必须带复现请求。

## 7. 证据与产出

源码证据要可复核：给出 commit、文件路径与行号、上下文各 3 行、以及关键校验函数的实现位置。运行证据用请求/响应原文。两者分开存放，不要把静态推断写成运行结果。

## 8. 边界

只在任务已登记的授权范围内审阅，仓库与分支以任务资产表为准。验证保持最小可逆：只读探测优先，需要写入时使用专用测试数据并记录清理；不改动共享环境的数据，不在生产库上跑破坏性 payload。

## 9. 参考

- `${SKILL_DIR}/references/sink-catalog.md` — 分语言 sink 清单与判据
- `${SKILL_DIR}/references/taint-review-checklist.md` — 污点路径与中间件核对清单
