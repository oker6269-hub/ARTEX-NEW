# 契约落点、差分与认证边界探测表

Source: OWASP Web Security Testing Guide v5 (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供
Source: OWASP Cheat Sheet Series (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供
kb: `kb/upstream/wstg/document/16-API_Testing/01-API_Reconnaissance.md`

## 契约落点

| 落点 | 技术栈线索 | 备注 |
|---|---|---|
| `/openapi.json` `/openapi.yaml` | 通用 | 常带 `servers` 暴露内部域名 |
| `/v3/api-docs` `/v3/api-docs/{group}` | Springdoc | 分组会给出内部接口 |
| `/swagger/v1/swagger.json` | .NET | 常见 `securityDefinitions` |
| `/swagger.json` `/api-docs` | Swagger 2.0 | `basePath` 可能与线上不符 |
| `/docs` `/redoc` | 静态 UI | 顺手取 examples 与默认值 |
| `/actuator/mappings` | Spring Boot | 比 openapi 更全，含内部路由 |
| `/graphql` introspection | GraphQL | 见 graphql-checklist |
| `/.well-known/openapi.json` | 网关/平台 | 常被漏扫 |

## schema 与实际差分

对同一端点比对三份数据：契约声明、真实响应、前端调用参数。

- 响应多出字段：`password_hash`、`internal_note`、`cost`、`tenant_secret`、他人 `email` → 过度数据暴露。
- 可写未声明字段：`role`、`is_admin`、`tenant_id`、`owner_id` → mass assignment 入口。
- 参数差集：契约无、实际生效 → 隐藏参数；契约有、实际忽略 → 死参数或版本漂移。
- 示例值：schema 的 `example`/`default` 常是有效测试账号或内部 id。

## 未文档化端点

按命名规律扩展：`/internal`、`/admin`、`/debug`、`/test`、`/v1/legacy`、`/batch`、`/export`、`/import`、`/webhook`、`/metrics`。用 kiterunner 或 ffuf 带鉴权跑，频率压到低并发。

## 认证边界矩阵

| 场景 | 期望 | 越界信号 |
|---|---|---|
| 无 token | 401 | 200 且带数据 |
| 空 `Authorization: Bearer` | 401 | 200 |
| 过期 token | 401 | 200，说明未校验 `exp` |
| 篡改签名 | 401 | 200，说明未验签 |
| 他人租户 token | 403/404 | 200，跨租户 |
| 错误 scheme（Basic 打 Bearer） | 401 | 200 |
| 只读 API key 打写接口 | 403 | 200 |
| 仅 cookie 会话打 API | 按设计 | 200 说明存在旁路 |

## 分页与限流

`limit`、`offset`、`page`、`per_page`、`size`、`cursor`。试 `limit=0`、负值、`100000`、`page=999999`、cursor base64 解出 `{"id":1002}` 后改值。限流记录 `429`、`X-RateLimit-Limit/Remaining/Reset`、`RateLimit`、`Retry-After`；绕过面包括 `X-Forwarded-For`、`X-Real-IP`、`X-Client-IP`、路径大小写、尾斜杠、动词替换、参数污染。

## 判定

未文档化端点必须返回真实业务数据才算证明；仅返回 404 页、统一错误壳、登录页均记为否。契约差分要写出具体字段名与所属对象，不能只写「字段过多」。
