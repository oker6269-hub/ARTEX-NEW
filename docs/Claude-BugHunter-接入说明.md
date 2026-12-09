# Claude-BugHunter 接入说明（2026-11-23）

上游：https://github.com/elementalsouls/Claude-BugHunter
版本：v2.1.0，commit `5601278e`（2026-11-23 拉取）
许可：**代码 MIT + 技能内容 CC BY 4.0**（`LICENSE` / `LICENSE-CONTENT` / `NOTICE`，可商用、可改写，保留署名即可）

## 0. 结论

值得接，而且它补的正是 ARTEX 原来缺的那一层：**按漏洞类目、按企业平台、按"提交前验证"组织起来的实战判据**。
83 个技能里 58 个是 `hunt-*`（每类都带公开报告提炼的检测模式、payload、绕过表和链路模板），
另有 5 条企业平台攻击链（M365/Entra、Okta、vCenter、SSL-VPN、SharePoint）、移动端红队流水线、OSINT/侦察、
以及 `triage-validation` / `evidence-hygiene` / `report-writing` 这套"别交误报"的闸门。

我已经把它**全量**装进 ARTEX，而不是挑几个：

| 落到哪 | 内容 | 说明 |
|---|---|---|
| `skills/<name>/` | 83 个技能（frontmatter 重写，正文原文） | 运行时由 `norma/skill.LoadDir` 加载 |
| `kb/upstream/bughunter/` | 整仓原文（去掉 `.git` 与图片） | 可 grep：`docs/`、`engine/`、`scripts/`、`research/`、`commands/` |
| `scripts/import-bughunter.ps1` | 可重跑的导入脚本 | 固定 commit、幂等、描述映射表在脚本里 |

## 1. 为什么必须改一处框架代码

`norma/skill` 的可用技能清单有字符预算（原 8000），超了之后**后面的技能退化成"只有名字"**——
模型还能调用，但看不到"什么时候该用"。96 个技能 × 原英文描述（很多 300-500 字）会到 30k+ 字符。

处理办法两条：

1. **压描述**：导入时把每个技能的 description 换成一行中文（40-60 字），保留"是什么 + 什么时候加载"。
   正文一个字没改。
2. **抬预算**：`maxSkillListingChars` 8000 → 16000。当前清单实测 **8975 字符**（96 个技能），仍有余量。

成本：清单是每轮系统提示里的**稳定前缀**，走 prompt caching，实际增量主要是首次写入；
比起"看不见描述、模型选错技能"的代价，这个交换是划算的。`agent/skill_catalog_test.go` 现在会断言
「全量清单 ≤ 16000」，以后加技能超预算会直接测试失败。

## 2. 它带来了什么（按 ARTEX 的用法）

| 场景 | 加载哪个 | 和现有技能的关系 |
|---|---|---|
| 一上来不知道先测什么 | `bb-methodology` → `hunt-dispatch` | 新增能力：ARTEX 原来只有 planner，没有"人类式开局总纲" |
| 某个漏洞类要从 0 打到证据 | `hunt-sqli` / `hunt-xss` / `hunt-ssrf` …（58 个） | **与 `injection-variation-matrix` 重叠**，但它是"按报告模式 + 判定门"写的，更适合单点深挖 |
| 企业身份/边界设备 | `m365-entra-attack`、`okta-attack`、`enterprise-vpn-attack`、`vmware-vcenter-attack`、`hunt-sharepoint` | 全新覆盖：ARTEX 之前只有 `ad-internal-path`（域内） |
| 移动端 | `apk-redteam-pipeline`、`ios-redteam-pipeline` | 全新覆盖 |
| 云与 K8s | `hunt-k8s`、`hunt-cloud-misconfig`、`cloud-iam-deep` | 与 `cloud-container-surface` 重叠，它的 CVE 链更新 |
| 侦察与资产归属 | `web2-recon`、`offensive-osint`、`osint-methodology`、`recon-scope-triage` | 与 `api-recon`（前端接口）互补；`recon-scope-triage` 解决"这个名字像但不是我资产"的误测 |
| 提交前别交误报 | `triage-validation`（7 问闸门）、`evidence-hygiene`、`report-writing`、`bugcrowd-reporting` | 与 `evidence-and-report` 重叠；它的"常被拒清单"是 ARTEX 没有的 |
| 红队交付物 | `redteam-report-template`、`redteam-mindset`、`mid-engagement-ir-detection` | 全新覆盖 |

被放进来的**不是**纯扫描器清单：每个 `hunt-*` 都先讲"怎么判定这是真漏洞"，再给 payload——
这正好补上 ARTEX 之前"能打但容易把误报当结论"的短板。

## 3. 重叠怎么办

同时可见两套同类技能时，模型可能选错（比如测 SQLi 时加载 `injection-variation-matrix` 而不是 `hunt-sqli`）。
三个处理层次，按你的偏好选：

1. **不管**：两套判据互补，先后加载也能用（`hunt-*` 更像"深挖手册"，我们自己的更像"覆盖台账"）。
2. **收一边**：系统 → 技能，把不想要的按 agent 关掉（`agent_skill_visibility` 的开关，重启不会被 seed 复活）。
3. **改描述定优先级**：在 `skills/<name>/SKILL.md` 的 description 里写明"何时优先它"，比改正文便宜。

我的建议：**先都留着跑一轮**，用 §5 的对照表看哪套在你的目标上命中率更高，再决定收哪边。

## 4. 部署细节

- 导入是幂等的：重跑 `scripts/import-bughunter.ps1` 会用上游最新内容覆盖这 83 个目录（本地手改会丢）。
- 想升级到某个 tag：`-Ref v2.1.0`；想换来源仓库：改脚本顶部 `$repo`。
- `kb/upstream/bughunter/` 里保留了它的 `engine/`（Python 的 `cbh` CLI：`scope.py` 范围解析、coverage ledger、
  hunt 持久化、`skill_map.py` 技能路由）、`commands/`（Claude Code 斜杠命令，ARTEX 不用）、`mcp/`（Burp MCP 示例）。
  这些**没有**接进 ARTEX 运行时，只作为参考与 grep 语料。
- 想用它的 CLI：

  ```powershell
  cd kb\upstream\bughunter
  pipx install -e .      # 或 python -m pip install -e .
  cbh --help
  ```

  它的 `scope.py` 与我们刚做的 scope 策略是两套独立实现：它按 engagement 目录里的 `scope.md` 解析，
  我们是按任务白名单 + 全局登记在 Go 侧判定。**不要同时开两套自动放行**，选一套当准绳。
- 默认可见性：83 个技能绑定到 `pentest` 与 `worker`（真正执行工具的两个 agent）；
  planner 与 mainagent 不绑（它们不调工具，绑了只是白占预算）。

## 5. 怎么判断"是不是更好了"

别用感觉判断，用同一目标跑 A/B。建议一次只测一类，跑完再换：

| 指标 | 怎么取 | 期望方向 |
|---|---|---|
| 首轮命中率 | 同一入口（如一个搜索参数）第一轮尝试就确认注入的比例 | 上升 |
| 到证据的请求数 | 从"怀疑"到"可复现 PoC"发出的请求条数 | 下降 |
| 误报率 | 提交/记录后自己回看判为误报的比例 | 下降 |
| 证据完整度 | 每条 finding 是否含原始请求、对照响应、时序/回带 | 上升 |
| 决策绕路 | agent 是否反复换编码/换路径重试同一条死路 | 下降 |

做法：

1. 选一类你熟的漏洞（SQLi / IDOR / GraphQL 任一），挑一个**自有**目标；
2. 先只让 ARTEX 用自己的技能跑（在技能页把 `hunt-*` 全部关掉），记录上表；
3. 再只留 `hunt-*` 重跑一次，记录上表；
4. 差异明显就保留赢的那套；差异不明显就都留着（互补）。

## 6. 风险与限制

- **上下文成本**：清单 ~9k 字符是每轮的固定前缀；单技能正文中位数 248 行，最长 1259 行（约 15k tokens），
  一次只该加载一个 `hunt-*`，不要连着拉三四个。
- **重复技能**会让模型在"加载哪个"上浪费一步；用 §3 的办法收。
- **上游会变**：脚本固定了 commit，但重跑会拉到新版本；升级前后各跑一次 §5 的对照表。
- **内容面向赏金场景**：报告模板、VRT 分类是 Bugcrowd/HackerOne 口径，交付给甲方时要换 `redteam-report-template`。
- 它自带的 `hunt-dispatch` 是给 Claude Code 的 `/hunt` 斜杠命令做路由的；ARTEX 没有斜杠命令，
  这个技能只在"要不要按平台换技能集"时有用，可以当参考不加载。
