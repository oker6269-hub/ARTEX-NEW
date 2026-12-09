# GraphQL 授权与滥用核对清单

Source: OWASP Web Security Testing Guide v5 (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供
Source: OWASP Cheat Sheet Series (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供
kb: `kb/upstream/wstg/document/16-API_Testing/99-GraphQL.md`

## 1. introspection

```graphql
{ __schema { types { name kind fields { name args { name type { name } } } } } }
```

命中即导出 schema 存盘。被关时用字段建议报错盲抓：故意写错字段名，读取 `Did you mean "email"` 一类提示；再用 type 名猜测拼接查询。GET 查询、`?query=` 参数、表单提交都试一遍。

## 2. 批量与别名

- 批量数组：`[{"query":"..."},{"query":"..."}]`，看是否逐条授权、是否共用同一限流桶。
- 别名：同一 mutation 用 N 个别名并发执行（如多次 `login`），用于绕过 OTP 尝试次数。
- 变量复用：一份文档多次执行，检查幂等与限流计数。

## 3. 深度与复杂度

嵌套 `user { friends { friends { ... } } }`、递归 fragment、超大 `first`、`filter` 全表拉取。只验证「是否可构造且被执行」，确认后即停，不持续压测。

## 4. 字段级授权

对每个 `type.field` 构造只取该字段的最小查询，用 ROLE_A 与 ROLE_B 分别跑：

| 检查项 | 越界信号 |
|---|---|
| 他人 type 的标量字段（email/phone/balance） | A 读到 B 的值 |
| 关联字段（`order.user.tenant`） | 由关联穿透到异租户 |
| 只读字段在 mutation 中可写（`role`、`verified`） | 写入成功且生效 |
| `__typename` 与 schema 探针 | 能枚举未公开 type |
| 错误信息 | 回显堆栈、SQL、内部字段名 |

## 5. mutation 与 mass assignment

先 introspection 取 input type，再在 mutation 变量里塞未声明字段：`role`、`isAdmin`、`tenantId`、`ownerId`、`status`。对比 `create` 与 `update`：update 常做部分合并，过滤更松。

## 6. 其他信号

`__schema.types` 泄漏内部服务名；错误信息带 ORM 语句 → 注入面；`extensions` 回传调试信息；`persisted query` 未命中时是否降级为任意查询执行；GET 与 POST 的鉴权不一致；`operationName` 切换是否绕过白名单。

## 7. 判定

A 读到 B 的字段值 = 证明，需记录 query、变量、两侧响应与字段路径。仅报错但泄漏字段名与类型 = partial。限流缺失需给出同一窗口内的成功次数，不能只写「没有 429」。
