# ARTEX 本地知识库（kb/）

`kb/` 是**可 grep 的原料库**：上游公开的测试方法论文档按需稀疏拉取，保留原目录结构、
许可证与 commit 指纹。它不参与提示词装配，只在技能正文/报告里被引用；agent 需要细节时
用 `grep`/`read` 按路径取。

## 目录

```
kb/
  manifest.json          # kb-sync 三个上游仓库的 URL、许可证、commit SHA、体积、同步时间
  upstream/
    patt/                # swisskyrepo/PayloadsAllTheThings (MIT) —— payload 与绕过
    wstg/                # OWASP WSTG v5 (CC-BY-SA-4.0) —— 测试项编号与判定标准
    cheatsheets/         # OWASP Cheat Sheet Series (CC-BY-SA-4.0) —— 防御口径/修复建议
    bughunter/           # elementalsouls/Claude-BugHunter (MIT + CC BY 4.0) —— 83 技能原文、
                         # 工程引擎(engine/)、方法论(docs/)、Burp MCP 示例；PROVENANCE.json 记 commit
```

`bughunter/` 与前三者的区别：它的技能已经**复制进 `skills/`**（frontmatter 描述被压缩），
这个目录只是原文副本，用来 grep 与对照；升级用 `scripts/import-bughunter.ps1`，不用 `kb-sync.ps1`。

## 同步

```powershell
# 增量同步（已 clone 的只 fetch）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\kb-sync.ps1

# 重建（删掉 .kb-tmp 重新 clone）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\kb-sync.ps1 -Force

# 只同步一个源：patt | wstg | cheatsheets
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\kb-sync.ps1 -Only patt
```

同步完成后 `kb/manifest.json` 记录新 commit。**引用知识库结论时必须带 commit**，例如：

> 依据 `kb/upstream/wstg/document/11-Injection/04-SQL_Injection.md`（wstg@9ffd7103）

## 检索姿势

| 要解决的问题 | 命令 |
|---|---|
| 某个漏洞类的载荷家族 | `rg -l -i "union select" kb/upstream/patt/"SQL Injection"` |
| 某测试项的判定标准 | `rg -n "WSTG-INPV-05" kb/upstream/wstg/document/11-Injection` |
| 某个修复建议的权威口径 | `rg -l -i "content-security-policy" kb/upstream/cheatsheets/cheatsheets` |
| 判断是不是误报 | 先查 `kb/upstream/cheatsheets/cheatsheets/` 里对应防护项，再回到流量证据 |

`rg` 不可用时的等价写法：`grep -ril "<pattern>" kb/upstream/<源>`。

## 体积与许可

| 源 | 许可 | 体积 | 能否改写进仓库 |
|---|---|---|---|
| PayloadsAllTheThings | MIT | ~10 MB | 可以，保留版权与许可声明 |
| OWASP WSTG | CC-BY-SA-4.0 | ~6 MB | 可以，但衍生文件须同许可（BY-SA） |
| OWASP Cheat Sheet Series | CC-BY-SA-4.0 | ~2.5 MB | 同上 |

**不纳入的仓库**（许可或体积原因，只在技能里挂链接）：
HackTricks（CC BY-NC / 现行无许可）、InternalAllTheThings、AD-Attack-Defense、fuzzdb
（无许可/停更）、GTFOBins（GPL-3.0）、SecLists（3.6 GiB，改为路径契约）、
nuclei-templates（816 MiB，只借 matcher 判定思路）。

## 本机杀软干扰

Windows Defender 会把部分 payload 样例（webshell、EICAR、图片马）判为恶意并阻断写入。
`kb-sync.ps1` 会逐文件复制并**跳过被阻断的文件**，在输出与 `manifest.json` 的 `skipped`
字段里列出清单。需要完整语料时，把 `kb/upstream` 加入 Defender 排除目录后重新同步：

```powershell
Add-MpPreference -ExclusionPath "D:\目标网站\ARTEX\kb\upstream"
```

`.kb-tmp/` 是同步用的临时仓库，已在 `.gitignore` 中忽略。
