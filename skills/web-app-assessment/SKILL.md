---
name: web-app-assessment
description: 对已授权 Web 应用做端到端评估并维护覆盖台账，把 WSTG 十域逐项判定成 proved/ruled-out/skipped，最后产出 coverage.md 交报告阶段。需要系统化覆盖、避免漏测与重复探测，或要回答"哪些测了、哪些没测、凭什么"时加载。
license: MIT
---

# Web 应用评估与覆盖台账

端到端评估 = 入口清点 + 域覆盖 + 二次确认 + 证据落盘 + 交接。本技能管流程与台账，不重复实现 `api-recon` 的接口发现，也不替代 `injection-variation-matrix` / `file-upload-parser-chain` 的类目细节。

## 适用与前置

| 项 | 要求 |
|---|---|
| 目标类型 | 单体 Web、SPA、REST/GraphQL API、移动端后端（仅 HTTP 面） |
| 账号 | 至少一个低权限账号；能拿到第二身份（高权限或第二租户）时并列对照；无账号只做未授权面并在台账标注 `auth_role=anon` |
| 工具 | `curl`、`httpx`、`ffuf`、`arjun`、`gau`、`katana`；可选 `sqlmap`、`nuclei`、`playwright-cli` |
| 平台工具 | `traffic_search` / `traffic_get` / `traffic_blob`（取真实流量）、`insert_assets`（登记资产）、`list_findings`（查重）、`report_finding`（入库） |
| 工作目录 | 本意图目录 `tasks/<taskID>/i<intentID>/`，下文记作 `RESULT_DIR`；`/tmp` 不作为落点 |

先决条件缺一不可：靶标在任务已登记授权范围、账号真实可用、每条结论都能回到一次具体请求。缺账号或缺范围就缩小断言，不缩小记录。

## 入口清点（先 api-recon，再补缺口）

接口面调用既有技能，不重复实现：

```text
Skill(name="api-recon")  → 产出 site_map.json / params_merged.json / api_merged.txt / routes.txt
```

拿到这份基线后，只补 recon 通常漏掉的五类入口，记入 `RESULT_DIR/entry_points.json`：

| 入口类别 | 采集手段 | 命令/动作 |
|---|---|---|
| 表单与隐藏字段 | `api-recon` forms + `katana` | `katana -u https://TARGET -jc -d 3 -o RESULT_DIR/katana.txt` |
| URL 面与历史参数 | `gau`/`waybackurls` | `gau DOMAIN \| anew RESULT_DIR/urls.txt` |
| 隐藏参数 | `arjun` | `arjun -u "https://TARGET/ENDPOINT" -m GET,POST -oJ RESULT_DIR/arjun.json` |
| 路径/版本化接口 | `ffuf` | `ffuf -u https://TARGET/FUZZ -w WORDLIST -mc all -fc 404 -t THREADS -rate RATE -o RESULT_DIR/ffuf.json` |
| Header / Cookie | 逐字段改写（见下） | 原始报文重放 |

Header 与 Cookie 是独立注入位置，必须单独登记，不可只测 query：

```http
GET /ENDPOINT HTTP/1.1
Host: TARGET
X-Forwarded-Host: OAST_DOMAIN
X-Forwarded-For: 127.0.0.1
X-Original-URL: /admin
X-Rewrite-URL: /admin
Referer: https://OAST_DOMAIN/
User-Agent: ARTEX-PROBE/1
Cookie: sid=VALUE; role=user; tenant=GROUP
```

`entry_points.json` 单条结构：`{id, kind, method, url, location, param, sample, auth_role, source}`，`location ∈ query|path|json|form|multipart|header|cookie|xml|graphql`。台账的行来自这份文件，行数不足说明清点没做完。

## 十域台账（proved / ruled-out / skipped）

按 WSTG 域建主台账，每个域至少一行，行粒度是「入口点 × 检查项」而不是「域」：

| 域 | WSTG 前缀 | 主台账判定依据 |
|---|---|---|
| 信息收集 | INFO-01..09 | 泄露内容必须能在响应里定位到字节 |
| 配置与部署 | CONF-01..14 | 配置暴露/方法开放/备份文件需可直接读取 |
| 身份管理 | IDNT-01..05 | 注册/枚举/改邮箱流程可被重放或跨身份复用 |
| 认证 | ATHN-01..13 | 绕过/锁定/重置缺陷需以可复现请求证明 |
| 授权 | ATHZ-01..05 | 需第二身份对照，单身份不算越权 |
| 会话 | SESS-01..11 | Cookie 属性/JWT/固定/CSRF 以报文为证 |
| 注入 | INJT-01..27 | 布尔/时间/OAST 至少一条通道出差异 |
| 错误处理 | ERRH-01 | 栈/路径/SQL 片段回显 |
| 弱加密 | CRYP-01..04 | 明文通道、弱算法、填充 oracle 可观测 |
| 业务逻辑 | BUSL-01..11 | 流程跳过/数量篡改/竞态需可重复 |

扩展三域同表登记：CLNT-01..20（DOM 类必须看渲染后 DOM，不看源码）、APIT-01..10（BOLA/BFLA 用第二身份）、WASM-01..03（只看导入导出与硬编码密钥）。REPT-01..02 不在本表，属交接阶段。

三态定义（写死在台账里，禁止口头模糊）：

| 状态 | 成立条件 | 不成立 |
|---|---|---|
| `proved` | 复现请求 + 差异/时序 + 可重放命令三者齐全，能指出具体字节 | 只有截图、只有工具告警、只有单次偶发 |
| `ruled-out` | 至少 2 个不同位置或编码各试过，且拿到反证（结构化报错、参数被规范化、同逻辑对照正常） | 只试 1 条载荷、被 WAF 拦、偶发 500 |
| `skipped` | 记录原因码与恢复条件：`no-access` / `out-of-scope` / `unreachable` / `destructive` / `needs-tool` / `blocked-by-waf` | 无原因的空行 |

`blocked-by-waf` 一律记 `skipped` 而不是 `ruled-out`——拦截说明不了服务端是否安全。每行必须带 `next_action` 或 `why_stop` 二者之一。

## 二次确认规则

一次命中只算线索。按类目换维度复测，稳定才升级为 finding：

| 类别 | 首个信号 | 二次确认（至少换 2 个维度） |
|---|---|---|
| SQLi / NoSQL | 报错或布尔翻转 | 换参数（`PARAM` → 另一字段）、换谓词（`AND`→`OR`）、换通道（布尔→时间） |
| XSS | 反射原文 | 换 sink（HTML 体/属性/`href`/JSON 回显）、换事件（`onerror`/`onload`/`svg`）、看渲染后 DOM |
| SSTI | `{{7*7}}` 出 49 | 换定界符（`${}`/`#{}`/`<%= %>`）、换算术式、错误载荷定位引擎 |
| CMDi | 回显或延时 | 换连接符（`;`/`&&`/`%0a`）、换无空格写法（`${IFS}`）、OAST 复证 |
| XXE | 实体回显 | 换载体（XML→SVG/DOCX/XLSX）、换通道（回显→OOB） |
| 文件上传 | 上传成功 | 换后缀/换 Content-Type/换魔数，且必须走完「访问→执行」 |
| 越权 / IDOR | 换 ID 拿到他人数据 | 换第二身份正向测、换动词（GET→PUT/DELETE）、换层级（对象→集合） |
| 认证 / 会话 | 绕过或复用成功 | 换账号、换 token 类型、退出后重放 |
| 逻辑 / 竞态 | 单次异常 | 并发 ≥20 次重放同一动作，统计成功次数与资源消耗 |

同一 sink 只在一个载荷上触发 → 记「单点现象」，不进 `report_finding`。

## 证据三件套

任何 `proved` 都要有这三样，缺一条就降级为线索：

```bash
# 1) 原始请求/响应：落盘成可重放文件
curl -sS -D RESULT_DIR/evidence/F-01/baseline.hdr -o RESULT_DIR/evidence/F-01/baseline.body \
  'https://TARGET/ENDPOINT?PARAM=1'
curl -sS -D RESULT_DIR/evidence/F-01/proof.hdr -o RESULT_DIR/evidence/F-01/proof.body \
  'https://TARGET/ENDPOINT?PARAM=PAYLOAD'

# 2) 差异：状态码/长度/关键词/头
diff -u RESULT_DIR/evidence/F-01/baseline.body RESULT_DIR/evidence/F-01/proof.body | head -40

# 3) 时序：3 次采样取中位数，同时跑无注入对照
for i in 1 2 3; do
  curl -sS -o /dev/null -w 'proof %{time_total}\n' 'https://TARGET/ENDPOINT?PARAM=PAYLOAD'
  curl -sS -o /dev/null -w 'ctrl  %{time_total}\n' 'https://TARGET/ENDPOINT?PARAM=1'
done
```

平台内取真实流量而不是重放：`traffic_search(host=HOST, body_contains="MARK")` → `traffic_get(id)`；正文过大时返回 `@blob sha256:<hash>`，用 `traffic_blob(hash)` 分段取。绑定用途固定为 `baseline` / `proof` / `verification` / `supporting`。

`evidence.json` 每条：`{finding, baseline_id, proof_id, diff_summary, timing:{proof_ms, control_ms, samples}, replay_cmd, artifacts:[...]}`。

## 变体与绕过（最低尝试面）

一次失败 ≠ 不存在。任何一个入口在关闭前，至少覆盖下表维度：

| 维度 | 最小尝试 |
|---|---|
| 位置 | query、body(JSON/form)、path 段、header、cookie —— 各 1 次 |
| 动词 | GET、POST；写操作补 PUT/PATCH/DELETE |
| 编码 | 原样、URL 单次、URL 双次、大小写、注释切分 |
| 参数结构 | 同名重复（HPP）、数组化（`p[]`/`p[0]`）、JSON 键注入 |
| 身份 | 匿名、低权限、高权限（有则测） |

矩阵留痕写进台账的 `attempts[]`，禁用「已尝试」这类无信息量的词。

## 产出与交接

`coverage.md` 是交接物，结构见 `${SKILL_DIR}/references/coverage-ledger.md`；同目录放 `coverage.json`（机器可读）与 `evidence/`。

交接 `evidence-and-report` 时按此顺序：

1. `coverage.md`：统计（proved/ruled-out/skipped 计数）+ 未测明细与原因 + 复现索引。
2. 每个 `proved` 调 `report_finding`：`vulnclass`、`severity`、`summary`、`name`、`evidence`（命令 + 关键输出 + 复放步骤）、`traffic_refs`（baseline + proof）。
3. 新入口/服务用 `insert_assets` 登记，`path`/`method`/`params` 与 `entry_points.json` 对齐。
4. 上报前 `list_findings` 查重，同一 sink 的多个载荷合并为一个漏洞、多个证据版本。
5. 台账里 `skipped(no-access)` 的行原样交给报告阶段，别在报告里写成「未发现」。

## 边界

只在任务已登记的目标、账号与时间窗内动作。破坏性验证取最小可逆步骤：时间盲注 ≤5s，爆破/枚举限速并设置上限，上传只用带标记的无害文件并在验证后清理，竞态只针对可回滚资源。先证明再升级，不从「可疑」直接跳到「批量利用」。任何一步会改数据、发消息、扣库存、触发外部副作用，先停下换只读等价证明。

## 参考

- 检查项与判定：`${SKILL_DIR}/references/web-checklist.md`
- 台账字段与模板：`${SKILL_DIR}/references/coverage-ledger.md`
- 入口清点原始条目：`kb/upstream/wstg/document/05-Information_Gathering/06-Identify_Application_Entry_Points.md`
- 报告结构：`kb/upstream/wstg/document/18-Reporting/01-Reporting_Structure.md`
- 输入校验对照：`kb/upstream/cheatsheets/cheatsheets/Input_Validation_Cheat_Sheet.md`
- 类目载荷：`skills/injection-variation-matrix/`、`skills/file-upload-parser-chain/`
