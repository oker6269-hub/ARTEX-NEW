---
name: aimy-toolkit
description: aimy-skill 的 111 个可执行检测命令（端口/目录/注入/认证/JWT/GraphQL/竞态/利用链/代码审计）。需要现成的结构化检测结果、或要把"怀疑"快速变成"可复现证据"时加载。
license: MIT
mcps: aimy
---

# aimy-toolkit（aimy-skill 集成）

上游 `Prohao42/aimy-skill` v3.8.1（MIT），已 vendor 到 `integrations/aimy-skill/`，
通过 **stdio MCP** 暴露 111 个命令，**工具名 = 命令名**，参数与 `python main.py <cmd> --help` 一致。

> 与 ARTEX 自有技能的分工：本技能是**执行器**（拿结构化 JSON 结果），
> `web-app-assessment` / `injection-variation-matrix` 等是**方法论**（决定测什么、怎么判误报）。
> 先想清楚判据，再调这里的命令；不要把工具输出直接当结论。

## 1. 前置

- 依赖：`pip install -r integrations/aimy-skill/requirements.txt`（`mcp` 需 Python ≥3.10）
- MCP 服务器在「系统 → MCP」里名为 **aimy**，未连接时先看那一页的连接错误
- 会话复用：同一目标先用 `login`/`--session-file` 建立会话，后续命令带上同一 `session_file`，避免每步重新认证

## 2. 选择命令

完整清单见 `${SKILL_DIR}/references/command-map.md`（111 条，按 10 组分类，含必填参数）。
常用入口：

| 场景 | 命令 |
|---|---|
| 先摸清面 | `recon` → `crawl` → `api-surface` / `param-mine` → `pointscan`（六载体矩阵） |
| 单点验证 | `sqlcheck` `xsscheck` `cmdi` `ssti` `ssrf` `nosqli` `lfi` `xxe` `deser` |
| 深挖利用 | `sqli-blind` `sqli-oob` `sqli-weaponize` `sqli-rce` `xss-validate` `ssrf-pwn` `deser-weaponize` |
| 认证与令牌 | `auth-bypass` `auth-default-creds` `jwt` `jwt-attack` `jwt-exploit` `saml-sso` `idor` |
| 业务与竞态 | `bizlogic` `race` `workflow-trace` `deviation` |
| 协议与缓存 | `smuggler` `hpp` `cors` `web-cache` `graphql-abuse` |
| 链式落地 | `chain` `chain-sqli-lfi` `upload-shell` `webshell` `reverse-shell` |
| 代码/二进制/移动端 | `code-audit` `binary-scan` `mobile-scan` |

## 3. 用法约定

1. **一次一个假设**：一次调用只验证一个点（一个参数、一个动词），别把整站丢给 `auto`/`deepscan` 当黑盒。
2. **先只读后写入**：`pointscan`/`sqlcheck` 这类探测默认不落数据；涉及 `upload-shell`/`webshell`/`reverse-shell`
   时，只在自有或书面授权范围内、且用**最小可逆**载荷证明。
3. **结果要复核**：工具返回 `confidence` 与 `type`，但**布尔/时间型必须自己看对照响应**；
   报漏洞前用第二条不同位置的载荷复现（见 `injection-variation-matrix` 的变体矩阵）。
4. **落证据**：把原始请求、对照响应、时序/带外回连写进 findings（`report_finding`），
   工具 JSON 只作为附件，不作为唯一证据。
5. **限速**：批量任务显式传 `delay`；不要把并发拉满，429/封 IP 会让后续验证全废。

## 4. 载荷与字典

- 载荷种子：`${SKILL_DIR}/references/payload-seeds.md`（19 组，含 dbms/ctx 标注），
  原文在 `integrations/aimy-skill/payload_seeds/*.yml`，用 `grep -n "raw:" <file>` 取全量。
- 字典：`integrations/aimy-skill/wordlists/`（top_passwords / top_users / hashcat rule），
  或用 `wordgen` 生成；大字典仍走 `kb/` 的路径契约，不进上下文。

## 5. 边界

- 仅对**任务已登记范围**内的目标调用；`scope` 策略与「自有站模式」决定平台是否放行，工具本身不做授权判断。
- 破坏性验证（写文件、删记录、改配置）先证明影响面，再升级；`sqli-rce`/`upload-shell` 这类
  默认只做到"能执行一条无害命令"即止。
- 工具失败先看返回的 `code`（`invalid_args` / `command_failed`），不要盲目重试同一参数。
