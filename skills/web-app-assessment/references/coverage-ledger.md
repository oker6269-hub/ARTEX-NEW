Source: OWASP Web Security Testing Guide v5 (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供

# 覆盖台账：字段、状态机与交接格式

台账解决两个问题：评估到一半换人还能接着测；给人看的时候能说清哪块空着、为什么空着。产物三个：`coverage.json`（机器读）、`coverage.md`（人读、交接用）、`evidence/`（每条的报文与脚本输出）。

## 数据单元

行粒度固定为「入口点 × 检查项」，不是「页面」也不是「漏洞类别」。一行一件事，合并会让三态失去意义。

| 字段 | 必填 | 取值 / 说明 |
|---|---|---|
| `id` | 是 | `C-001` 递增，永不复用；证据目录同名 |
| `domain` | 是 | `INFO` `CONF` `IDNT` `ATHN` `ATHZ` `SESS` `INJT` `ERRH` `CRYP` `BUSL` `CLNT` `APIT` `WASM` |
| `wstg` | 是 | 如 `INJT-04`、`BUSL-09`；上游未给 ID 的条目写文件编号并加注 |
| `entry` | 是 | 入口 id，指向 `entry_points.json` 的 `id` |
| `method` / `url` | 是 | 具体到可重放，URL 不带会话令牌 |
| `location` | 是 | `query` `path` `json` `form` `multipart` `header` `cookie` `xml` `graphql` |
| `param` | 否 | 被操作的字段名；整体流程类留空 |
| `auth_role` | 是 | `anon` / `user` / `admin` / `tenant-b`，与账号绑定 |
| `status` | 是 | `untested` `attempted` `proved` `ruled-out` `skipped` |
| `reason_code` | 条件 | `skipped` 必填：`no-access` `out-of-scope` `unreachable` `destructive` `needs-tool` `blocked-by-waf` `time-budget` |
| `attempts` | 是 | 数组，每项 `{ts, position, encoding, payload_ref, http_code, note}` |
| `evidence` | 条件 | `proved` 必填：`{baseline_id, proof_id, diff, timing}`，id 为平台流量 ID 或本地文件 |
| `next_action` | 条件 | 与 `why_stop` 二选一，写下一步具体动作 |
| `why_stop` | 条件 | 停止理由，必须能对上 `reason_code` |
| `owner` / `ts` | 是 | 谁在什么时候改的状态，便于并行时排查冲突 |

## 状态机

```text
untested ──首次发包──▶ attempted ──证据齐──▶ proved
                          │  ├─反证齐──▶ ruled-out
                          │  └─受阻────▶ skipped(reason_code)
                          └─换位置/编码──▶ attempted（attempts 追加，不新建行）
```

迁移规则（唯一准入条件，别自由发挥）：

| 目标态 | 准入 | 常见违规 |
|---|---|---|
| `attempted` | 至少 1 条 `attempts`，含真实状态码 | 只写「已测试」 |
| `proved` | baseline + proof + 差异 + 时序四件齐；换过 ≥2 个维度仍成立 | 单次偶发、截图当证据、工具告警当结论 |
| `ruled-out` | ≥2 个位置或编码，各有反证（结构化报错、参数被规范化、对照正常） | 试 1 条就关、被 WAF 拦就关 |
| `skipped` | `reason_code` + `why_stop` + 恢复条件 | 空原因、把 WAF 拦记成 ruled-out |

`skipped` 不是垃圾桶：`blocked-by-waf` 在拿到可绕过编码后必须回到 `attempted`；`no-access` 在账号开通后回到 `attempted`。

## 示例（可直接照抄格式）

| id | wstg | entry | location | param | auth_role | status | 说明 |
|---|---|---|---|---|---|---|---|
| C-001 | INJT-04 | E-04 搜索接口 | query | `q` | user | proved | 布尔对差异稳定，`SLEEP(5)` 中位差 4.9s，baseline/proof 已绑 |
| C-002 | INJT-01 | E-07 个人简介 | json | `nickname` | user | proved | `<img src=x onerror>` 在他人会话执行，DOM 已截 |
| C-003 | INJT-11 | E-09 导出任务 | json | `filename` | user | ruled-out | 参数被 basename 规范化；`;id`/`%0a id`/`${IFS}` 三种均无回显无延时 |
| C-004 | BUSL-09 | E-12 头像上传 | multipart | `file` | user | attempted | 后缀黑名单可绕，落地路径待定；下一步按 parser 链枚举 |
| C-005 | ATHZ-04 | E-15 订单详情 | path | `order_id` | user | skipped | `blocked-by-waf`：连续 403；恢复条件 = 换 header 编码后重放 |
| C-006 | SESS-10 | E-02 登录 | header | `Authorization` | anon | skipped | `needs-tool`：需 JWT 弱密钥字典，当前无字典 |

对应 `coverage.json` 单行（节选）：

```json
{"id":"C-001","domain":"INJT","wstg":"INJT-04","entry":"E-04","method":"GET",
 "url":"https://TARGET/search","location":"query","param":"q","auth_role":"user",
 "status":"proved","attempts":[{"ts":"T0","position":"query","encoding":"raw","payload_ref":"inj-14","http_code":200}],
 "evidence":{"baseline_id":"tr-8812","proof_id":"tr-8813","diff":"body len 812→0, 5000ms delay","timing":{"proof_ms":5012,"control_ms":112}},
 "next_action":"扩展到 E-05 同源参数","owner":"worker","ts":"T1"}
```

## coverage.md 骨架

```markdown
# 覆盖台账 — TARGET（任务 TASK_ID）
生成时间 / 评估者 / 账号矩阵 / 时间窗

## 1. 结论面
| 域 | 行数 | proved | ruled-out | skipped | 覆盖率 |
（覆盖率 = (proved + ruled-out) / 行数，skipped 不计分子，四舍五入到整数）

## 2. proved 清单
| id | 漏洞类别 | 入口 | 证据 | 复放命令 | finding |

## 3. ruled-out 清单
| id | 结论 | 反证摘要 | 尝试维度 |

## 4. skipped 清单
| id | reason_code | why_stop | 恢复条件 |

## 5. 未覆盖与盲区
（无账号面、不可达网段、需专用工具、业务窗口未开放）

## 6. 复现索引
evidence/<id>/ 下 req.http、resp.http、diff.txt、timing.txt
```

第 5 段是交接的重点：报告阶段要靠它避免把「没测」写成「没有」。

## 统计口径

- 行数按台账实际行算，同一 WSTG 编号多行属正常。
- 覆盖率只反映「已判定」，不代表安全；`proved` 密度与风险高低无关。
- 每域至少 1 行 `proved` 或 `ruled-out`，否则该域在结论面标「未判定」，不许留空。
- 时间窗、账号、速率上限写进页头，便于别人复算可行性。

## 常见错误写法

| 错误 | 后果 | 改法 |
|---|---|---|
| 「XSS 已测，无」 | 不可追溯、不可交接 | 拆到入口 + 载荷 + 响应片段 |
| 用漏洞名当行键 | 多入口被合并，覆盖率虚高 | 行键固定为入口 × 检查项 |
| `skipped` 无原因 | 交接时被当成已测 | 必填 `reason_code` + 恢复条件 |
| 证据只留截图 | 不可复放、不可绑流量 | 落 `req.http`/`resp.http` 并绑平台流量 ID |
| 一行多状态 | 状态机失效 | 一行一态，多结论拆行 |

## 交接给 evidence-and-report

1. 交 `coverage.md` + `coverage.json` + `evidence/` 三件，路径写在任务工作目录下。
2. 每个 `proved` 行必须能映射到一个 `report_finding` 调用，`traffic_refs` 至少 `baseline` + `proof` 两条。
3. `skipped` 行原样带进报告附件，作为「未验证范围」的声明依据。
4. 台账版本与证据版本对齐：改了 `attempts` 就重出 `coverage.md`，避免报告引用旧统计。
