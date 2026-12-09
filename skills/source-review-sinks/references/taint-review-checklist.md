> Source: OWASP Web Security Testing Guide v5, 11-Injection / WSTG-INJT-04、-06、-10、-11、-17、-18、-22 (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供

# 污点路径核对清单

按顺序走完八个步骤，每步留下可复核的记录。跳步是误报的主要来源：多数「疑似注入」在第三步（找拦截点）就被推翻。

## 一、确定 source

| 来源类别 | 具体位置 | 注意 |
|---|---|---|
| 路由参数 | `:id`、`{id}`、`@PathVariable`、`c.Param` | 常被框架做类型转换，先看目标类型 |
| 查询串 | `?q=`、`@RequestParam`、`req.query`、`$_GET` | 数组形态（`q[]=`）能绕过单值校验 |
| 请求体 | `@RequestBody`、`req.body`、`php://input`、`json.loads` | 嵌套对象常绕过字段级校验 |
| 请求头 | `User-Agent`、`X-Forwarded-For`、`Referer`、`Host` | 日志与重定向是高发 sink |
| 文件内容 | 上传文件、CSV 导入、压缩包条目名 | 条目名常直接进路径拼接 |
| 外部数据 | 上游 API 响应、消息队列、数据库旧数据 | 二次注入的入口，容易被忽略 |

记录格式：`source 名 → 位置 → 原始类型 → 是否经过类型转换`。

## 二、标记传播

- 逐跳记录赋值与函数调用，遇到下面这些要停一下：字符串拼接、`format`/`Sprintf`/`f-string`、数组 join、编码/解码、`trim`/`replace`。
- 特别注意「看起来安全」的转换：`url.Parse` 不校验 host、`filepath.Join` 不防绝对路径、`json.Marshal` 后仍可能进模板。
- 遇到序列化/反序列化边界（跨进程、跨语言、进缓存）记录为传播终点并单开一条链。

## 三、找拦截点（证伪优先）

按可能性从高到低查：

1. 全局过滤器：`SecurityFilterChain`、`OncePerRequestFilter`、`middleware`、`before_request`、`Use(...)`。
2. 参数校验：Bean Validation 注解、`validator`、schema 校验（`zod`/`joi`/`pydantic`）、`strip_tags`、白名单函数。
3. handler 内部显式检查：正则、枚举比对、`int` 解析、`filepath.Clean` + 前缀比对。
4. 数据层：参数化查询、ORM 转义、模板自动转义（`html/template`、Jinja2 autoescape）。
5. 基础设施：WAF 规则、反向代理路径规范化。

每找到一个拦截点，判断它是否真的覆盖这条路径：作用域是全局还是单路由、是否只对某些 content-type 生效、是否可被编码绕过。**覆盖不到的拦截点等于不存在。**

## 四、中间件覆盖缺口

- 全局放行规则：`permitAll()` 配 `/**`、`excludePathPatterns` 漏掉新路由、`public_routes` 列表比实际路由短。
- 顺序问题：未认证 handler 先注册、`Use` 顺序导致鉴权在路由之后。
- 只在网关鉴权：服务直连端口可达时绕过。
- 方法级注解缺失：同类里部分方法有 `@PreAuthorize`、部分没有。
- 对象级授权缺失：只校验「已登录」，没校验「是不是这条记录的所有者」（IDOR 的主因）。

输出写成表格：`路由 → 认证 → 授权 → 对象级校验 → 结论`。

## 五、到 sink 后回读参数

不要看函数名，看实参表达式。`exec(sanitize(cmd))` 与 `exec(cmd)` 是两回事，`query("... ?", [x])` 与 `query(\`... ${x}\`)` 也是。把实参原文抄进记录。

## 六、可达性确认

- 路由是否真的注册（被注释、被 feature flag 关闭、只在测试 profile 生效）。
- 依赖版本是否含所需 gadget 或已知 CVE。
- 触发是否需要特定角色/特定配置（写清前置条件）。

## 七、运行验证

- 只读探测优先：`id`、`{{7*7}}`、`sleep 5`、带外 DNS。
- 记录请求原文、响应原文、时间差、以及对照组（不带 payload 的同一请求）。
- 有 WAF 时先确认拦截是 WAF 还是应用逻辑：看响应体与状态码差异。

## 八、结论与留痕

每条候选写：`位置`、`链路`、`证伪尝试`、`结论（确认/误报/未验证）`、`复现条件`。误报要写清被哪个拦截点挡住，未验证要写清缺什么（环境、权限、配置、时间）。批量审阅时同步维护「已排除」清单，避免同一处被反复提出。
