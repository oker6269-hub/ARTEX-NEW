# 上游归属与许可（ATTRIBUTION）

本文件记录 `kb/upstream/` 与 `skills/` 中衍生内容的来源、许可证与改动性质。
分发本仓库（含二进制）时请一并保留本文件与各上游 `LICENSE` 原文。

## kb/upstream

| 目录 | 上游 | 许可 | 同步 commit | 改动 |
|---|---|---|---|---|
| `patt/` | https://github.com/swisskyrepo/PayloadsAllTheThings | MIT | 见 `kb/manifest.json` | 仅稀疏检出指定类目，未修改内容 |
| `wstg/` | https://github.com/OWASP/wstg | CC-BY-SA-4.0 | 同上 | 仅稀疏检出 `document/05..18`、`checklists/` |
| `cheatsheets/` | https://github.com/OWASP/CheatSheetSeries | CC-BY-SA-4.0 | 同上 | 仅检出 `cheatsheets/` |
| `bughunter/` | https://github.com/elementalsouls/Claude-BugHunter | 代码 MIT + 技能内容 CC BY 4.0 | 见 `PROVENANCE.json` | 去掉 `.git` 与图片；技能正文已复制到 `skills/`，仅 frontmatter 描述被压缩 |

## skills/（衍生整理）

标注 `derived_from` 的 references 文件是对上表内容的**摘编与重写**，不是逐字复制：

| 技能 | references 文件 | 来源与性质 |
|---|---|---|
| web-app-assessment | web-checklist.md、coverage-ledger.md | WSTG 事实要点重写（CC-BY-SA-4.0 衍生） |
| injection-variation-matrix | payload-matrix.md、waf-bypass-and-encoding.md | PATT 载荷类目摘编（MIT） |
| file-upload-parser-chain | upload-bypass-matrix.md、parser-quirks.md | PATT 摘编（MIT）+ WSTG 事实重写（CC-BY-SA-4.0） |
| access-control-differential | authz-diff-matrix.md、id-source-catalog.md | WSTG + Cheat Sheet 事实重写；id-source-catalog 另摘 PATT |
| api-contract-and-authz | api-contract-probes.md、graphql-checklist.md | WSTG 16-API_Testing + Cheat Sheet 事实重写 |
| authn-token-and-session | jwt-attack-matrix.md、session-reset-checklist.md | PATT JWT 类目摘编（MIT）+ WSTG/Cheat Sheet 重写 |
| cloud-container-surface | imds-matrix.md、k8s-rbac-checklist.md | PATT SSRF 云元数据摘编（MIT）+ OWASP Cheat Sheet 事实重写 |
| ad-internal-path | ad-path-matrix.md、adcs-esc-table.md | 自行整理，未取用第三方正文（HackTricks/IATT/AD-Attack-Defense 仅在"延伸阅读"给 URL） |
| source-review-sinks | sink-catalog.md、taint-review-checklist.md | PATT 命令注入/反序列化摘编（MIT）+ WSTG 注入域事实重写 |
| evidence-and-report | evidence-standard.md、report-template.md | WSTG 18-Reporting 事实重写（CC-BY-SA-4.0） |

CC-BY-SA-4.0 衍生文件的文件头均写明：

```
Source: OWASP <项目名> (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供
```

## 明确未使用正文的上游

以下仓库**没有任何正文进入本仓库**，仅在技能正文以链接形式出现：

- HackTricks / HackTricks Cloud —— 现行仓库无 LICENSE 文件，历史许可为 CC BY-NC 4.0
- InternalAllTheThings、infosecn1nja/AD-Attack-Defense —— 无许可证（默认保留全部权利）
- fuzzdb —— 无许可证且已停更
- GTFOBins —— GPL-3.0（仅运行时查询，不内嵌数据）
- SecLists（3.6 GiB）、nuclei-templates（816 MiB）—— 体积原因，改为路径契约与判定思路

## 技能库形态参考（未 vendor 正文）

`mukul975/Anthropic-Cybersecurity-Skills`（Apache-2.0）、`Yaklang/hack-skills`（MIT）、
`NoorQureshi/security-skills`（MIT）、`trailofbits/skills`（CC-BY-SA-4.0）只作为
**结构与协议**的参考（frontmatter 归一化、variation matrix、activity.jsonl 审计字段），
本仓库技能正文为自写。
