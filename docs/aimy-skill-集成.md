# aimy-skill 集成（aimy-toolkit 技能 + stdio MCP）

上游：[Prohao42/aimy-skill](https://github.com/Prohao42/aimy-skill) v3.8.1，**MIT**（`integrations/aimy-skill/LICENSE`）。
它是一套"验证判定层"工具链：人工/爬虫找到可疑点后，用一条命令确认、取证据、出结构化 JSON。

## 1. 装了什么

| 位置 | 内容 |
|---|---|
| `integrations/aimy-skill/` | 上游代码原样 vendor（230 文件 / 2.9 MB）：`main.py`、`cli/`、`tools/`（140+ 模块）、`engine/`、`payload_seeds/`（16 个 YAML）、`data/`（指纹/CMS/工具契约）、`wordlists/`、`docs/`、`aimy_mcp/` |
| `skills/aimy-toolkit/` | ARTEX 技能：`SKILL.md`（何时加载、怎么选命令、边界）+ 2 篇 references（`command-map.md` 自动生成、`payload-seeds.md` 摘编） |
| `db/schema.sql` | 内置 MCP 服务器 `aimy`（stdio） |
| `db/db.go` | `aimy-toolkit` 默认绑定 `pentest` + `worker` |
| `server/mcpdiscover.go` | MCP 命令/参数/环境变量支持 `${VAR}` 展开（见 §3） |
| `server/mcp_aimy_test.go` | 端到端回归：真实拉起 stdio server 并校验 111 个工具 |

未 vendor 的部分（体积/无关）：`site/`、`assets/`、`.github/`、`tests/`、`bench/`、`ai-mian/hack-skills`（104 篇打法 Markdown，需要时按上游取）。

### 已知缺失：两个被本机杀软隔离的模块

`tools/reverse_shell.py`（12 KB）与 `tools/post_exploit.py`（5 KB）在克隆/复制时被 Windows Defender 判为恶意并隔离，
**仓库里没有这两个文件**（尝试写入会被实时拦截，连读取 base64 中转文件都会被拦）。

影响面很小：只有 `reverse-shell` 一个命令依赖 `tools.reverse_shell`（`cli/check_commands.py:150`）；
`post_exploit` 没有被任何 CLI 命令引用，只出现在 `attack_graph` 的状态名里。
其余 110 个命令、111 个 MCP 工具的注册与调用都不受影响（模块导入是懒加载的，`server/mcp_aimy_test.go` 已验证）。

需要时从上游恢复（**先把目录加入杀软排除**，否则写完即被删）：

```powershell
Add-MpPreference -ExclusionPath "<仓库路径>\integrations\aimy-skill"   # 需管理员
curl.exe -sSL -o integrations/aimy-skill/tools/reverse_shell.py https://raw.githubusercontent.com/Prohao42/aimy-skill/main/tools/reverse_shell.py
curl.exe -sSL -o integrations/aimy-skill/tools/post_exploit.py  https://raw.githubusercontent.com/Prohao42/aimy-skill/main/tools/post_exploit.py
```

Linux/macOS 上克隆不会触发这个问题，`git clone` 后两个文件自然存在。

## 2. 接线方式

```
Skill("aimy-toolkit")  ──>  解锁 MCP server "aimy"
                              └─ python -m aimy_mcp.server (stdio)
                                   └─ 111 个工具：mcp__aimy__<command>
```

- 工具名 = `mcp__aimy__` + 上游命令名（如 `mcp__aimy__sqlcheck`），参数与 `python main.py <cmd> --help` 一致。
- 技能 frontmatter 声明 `mcps: aimy`，**只有加载技能时才解锁**这些工具，避免 111 个 schema 常驻上下文。
- MCP 行默认 `enabled=true`，用户改过 command/args/env 后不会被 seed 覆盖（`ON CONFLICT DO NOTHING`）。

## 3. `${ARTEX_DIR}` 展开

种子行写成与机器无关的形式：

```json
{"name":"aimy","transport":"stdio","command":"python",
 "args":["-m","aimy_mcp.server"],
 "env":{"PYTHONPATH":"${ARTEX_DIR}/integrations/aimy-skill"}}
```

`main.go` 启动时把安装目录写入 `ARTEX_DIR`；`server.connectMCP` 在 spawn 前对
command / args / url / env 值做 `os.Expand`。因此换目录、换机器都不用改库。
未知变量展开为空串（与 `os.ExpandEnv` 一致），失败会以"连接失败"暴露而不是拼出半个路径。

## 4. 安装依赖

```bash
python -m pip install -r integrations/aimy-skill/requirements.txt
# requests / beautifulsoup4 / PyJWT / cryptography / PyYAML / defusedxml / mcp>=1.0
```

自检：

```bash
cd integrations/aimy-skill && python main.py --json doctor
```

Windows 上 `python` 若被应用商店别名拦截，请在「系统 → MCP」把 `aimy` 的 command 改成解释器绝对路径
（例如 `C:\...\Python313\python.exe`），或改用 `python3`。

## 5. 与 mcp SDK 2.x 的兼容补丁

上游 `aimy_mcp/server.py` 只用 mcp **1.x** 的 `@app.list_tools()` / `@app.call_tool()` 装饰器；
mcp **2.3** 移除了它们（`AttributeError: 'Server' object has no attribute 'list_tools'`）。
vendor 版本加了 `_register()` 兼容层：有装饰器走 1.x，没有则用
`app.add_request_handler("tools/list" | "tools/call", ...)`。两条路径返回同一份 `Tool`/`CallToolResult`。
**这是本仓相对上游唯一的代码改动**，其余文件保持原样，便于日后用上游新版本覆盖。

## 6. 验证

```bash
# 只跑这条（无需 PostgreSQL）
go test ./server/ -run "TestConnectMCPAimy|TestExpandMCPEnv" -count=1 -v
```

预期：`PASS`，且 `tools/list` 返回 ≥100 个工具、包含 `sqlcheck` / `xsscheck` / `pointscan`。

运行期验证：加载技能后，模型可调用 `mcp__aimy__pointscan` 等工具；「系统 → MCP」页能看到 `aimy` 的
工具缓存（首次连接后写入 `mcp_tools_cache`）。

## 7. 使用约定（摘自技能，详见 `skills/aimy-toolkit/SKILL.md`）

1. 先想判据再调工具：工具给 `confidence`，但布尔/时间型必须自己看对照响应。
2. 一次一个假设；`auto`/`deepscan` 只用于已授权目标的整体验证。
3. 破坏性命令（`sqli-rce` / `upload-shell` / `webshell` / `reverse-shell`）只在授权范围内、用最小可逆载荷。
4. 批量任务显式传 `delay`，避免 429/封 IP 让后续验证全废。
5. 证据落 `report_finding`：原始请求 + 对照响应 + 时序/带外回连；工具 JSON 只作附件。

## 8. 升级上游

```bash
git clone --depth 1 https://github.com/Prohao42/aimy-skill.git /tmp/aimy
rsync -a --delete /tmp/aimy/ integrations/aimy-skill/ \
  --exclude .git --exclude site --exclude assets --exclude .github \
  --exclude tests --exclude bench --exclude ai-mian
# 然后重新应用 §5 的 _register 补丁，并重跑 §6 的测试
```

`scripts/gen-aimy-refs.py`（生成 `command-map.md` / `payload-seeds.md` 的脚本）见同目录说明，
升级后重跑即可刷新命令地图。
