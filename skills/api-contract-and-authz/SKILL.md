---
name: api-contract-and-authz
description: API 契约与授权测试技能，抓取 openapi/swagger/docs 与 GraphQL introspection，比对 schema 与实际字段，探测未文档化端点与隐藏参数，验证认证边界、字段级授权、分页限流旁路与版本漂移。做接口面测绘或 API 授权校验时加载。
license: MIT
---

# API 契约与授权（Contract & Authz）

契约文件是攻击面清单，不是真相。schema 只提供假设，每条假设都要用实际响应回填。

## 1. 适用与前置

需要目标基址、至少一个有效低权凭据（ROLE_A 的 token）、一份真实抓包基线。契约未公开时先猜路径，再回到 2.1 对照。

```bash
export TARGET=https://api.example.com
export A="Authorization: Bearer $TOKEN_A"
export EXPIRED="<expired.jwt>"
export OBJ_ID=1001
export OUT=evidence/api
mkdir -p "$OUT"/{contract,probe,diff}
```

## 2. 步骤

### 2.1 拉契约

常见落点：`/openapi.json` `/openapi.yaml` `/swagger.json` `/v3/api-docs` `/api-docs` `/docs` `/redoc` `/swagger-ui.html` `/swagger/index.html` `/swagger/v1/swagger.json`。Spring 系看 `/v3/api-docs`、`/actuator/mappings`；.NET 看 `/swagger/v1/swagger.json`；网关看 `/gateway/routes`、`/routes`。

```bash
for p in /openapi.json /openapi.yaml /swagger.json /v3/api-docs /api-docs /docs \
         /swagger/v1/swagger.json /swagger-ui/index.html /actuator/mappings; do
  curl -sS -o "$OUT/contract/p$(echo $p | tr / _)" \
    -w "%{http_code} %{size_download} $p\n" "$TARGET$p"
done
```

拿到后抽端点表与安全声明：

```bash
jq -r '.paths | to_entries[] | .key as $p | .value | keys[]
       | "\(.|ascii_upcase) \($p)"' "$OUT/contract/p_openapi.json" | sort -u
jq '.components.securitySchemes, .security' "$OUT/contract/p_openapi.json"
```

### 2.2 schema 与实际响应差分

每个端点跑一次真实请求，与 schema 比三件事：多出的字段（过度数据暴露，如 `password_hash`、`internal_note`、`cost`）、少的字段（未实现或权限裁剪）、可写但未文档化的字段（mass assignment 入口）。参数猜测做差集：schema 声明的参数集合 vs 实际接受的参数集合，差集中未被声明却能改变响应的就是隐藏参数。

```bash
arjun -u "$TARGET/api/users/$OBJ_ID" -m GET -H "$A" \
  -w WORDLIST -oJ "$OUT/probe/arjun_get.json"
arjun -u "$TARGET/api/users/update" -m POST -H "$A" \
  -H 'Content-Type: application/json' -oJ "$OUT/probe/arjun_post.json"
```

同时对比 HTTP/1.1 与 HTTP/2、OPTIONS 的 Allow、405/415 差异：不同协议栈后面可能是不同路由与不同中间件。

### 2.3 GraphQL

introspection 可用就导出 schema；被关时用字段建议报错做盲抓（`Did you mean`）。逐项验证：批量数组与别名是否绕过逐条授权、深度与复杂度是否受限、`type.field` 是否逐个查授权、mutation 是否接受未声明字段。细表见 references。

```bash
curl -sS -H "$A" -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{types{name fields{name args{name}}}}}"}' \
  "$TARGET/graphql" | jq '.data.__schema.types[] | select(.fields!=null)' > "$OUT/contract/gql_schema.json"
```

### 2.4 认证边界矩阵

每个端点都跑：无 token、空 Authorization、过期 token、签名被改 token、他人租户 token、错误 scheme（Bearer→Basic）、API key 明文/空/截断、仅 cookie 会话。API key 额外验权限范围：只读 key 打写接口、租户 A 的 key 打租户 B 资源、key 是否随响应或前端资源泄漏。

```bash
for h in "$A" "Authorization: Bearer $EXPIRED" "Authorization: Basic Zm9vOmJhcg=="; do
  curl -sS -o /dev/null -w "%{http_code} $h\n" -H "$h" "$TARGET/api/admin/users"
done
curl -sS -o /dev/null -w '%{http_code} anon\n' "$TARGET/api/admin/users"
```

### 2.5 分页与限流旁路

`limit`/`offset`/`page`/`per_page`/`size` 试越界、负值、`0`、超大值、`page=0`；cursor 分页把 base64 解出明文 id 后改；`fields`/`expand`/`include` 拉全量关联；批量端点 `ids[]` 缺逐条授权。限流看 429 与 `X-RateLimit-*`、`RateLimit`、`Retry-After`，再试 `X-Forwarded-For`、`X-Real-IP` 伪造、路径与动词变体、参数污染。

```bash
curl -sS -H "$A" "$TARGET/api/users?limit=100000&offset=0" | head -c 400
curl -sS -H "$A" -H 'X-Forwarded-For: 203.0.113.9' -o /dev/null \
  -w '%{http_code}\n' "$TARGET/api/login"
```

### 2.6 版本漂移

同一端点 `/v1` 与 `/v2` 参数与鉴权不一致；旧版本保留写接口；`/v1/internal`；标记 `deprecated: true` 的端点仍在线上；文档版本与网关实际版本不一致；响应头 `X-API-Version` 与实际行为不符。

## 3. 判定标准

- 未文档化端点可访问且返回真实业务数据 → 证明；仅 404、统一壳或登录页 → 否。
- schema 外字段出现在响应且含他人数据或内部字段 → 过度数据暴露成立，需指明字段名与所属对象。
- GraphQL 字段级：同一 query 下 A 读到 B 的字段值 → 证明；只报错但错误信息泄漏字段名或类型 → partial。
- 分页越界：`limit` 超大返回全量且无上限 → 资源与授权双重问题；文档写有限制但实际拒绝 → 否。
- 误报：网关统一 401 掩盖后端差异；CDN 缓存命中同一响应；契约是过期样例而非生产；`arjun` 报的参数只是被忽略的回显。

## 4. 变体

1. 契约位置变体：`?format=json`、`Accept: application/yaml`、`/openapi.json?group=internal`、多分组 swagger、`/v3/api-docs/{group}`。
2. 参数位置变体：同名参数放 query、body、header，看哪份被信任。
3. GraphQL 变体：GET 查询、POST 批量数组、别名 N 份、`@include` 指令、persisted query、`operationName` 切换。
4. 编码变体：JSON→form、`application/json;charset=utf-8`、重复键、`null` 值、单值包成数组。
5. 版本变体：路径前缀、`Accept: application/vnd.api+json;version=2`、`X-API-Version`。

## 5. 证据与产出

`evidence/api/contract/` 存原文件与 sha256；`probe/` 存每端点的请求与响应；`diff/schema-vs-live.json`；`findings.md` 汇总。

字段：`endpoint, method, source(contract|guess|traffic), documented(bool), auth_required, role_matrix{}, extra_fields[], hidden_params[], verdict, repro`。`role_matrix` 至少含 anon、ROLE_A、ROLE_B、ROLE_ADMIN 四列。

## 6. 边界

只测已登记目标与账号；契约抓取不越界，但内部文档不外传。批量与深度放大类验证收敛到单请求可复现规模，不做资源耗尽压测。GraphQL 复杂度攻击证明到「可构造」即停，不持续压生产。发现未文档化内部端点后，只做读证明，不批量写入。

## 7. 参考

- `${SKILL_DIR}/references/api-contract-probes.md` — 契约落点、差分与认证边界探测表
- `${SKILL_DIR}/references/graphql-checklist.md` — introspection、批量、深度与字段级授权清单
- `kb/upstream/wstg/document/16-API_Testing/01-API_Reconnaissance.md`
- `kb/upstream/wstg/document/16-API_Testing/03-Excessive_Data_Exposure.md`
- `kb/upstream/wstg/document/16-API_Testing/05-Testing_API_Authentication_Mechanisms.md`
- `kb/upstream/wstg/document/16-API_Testing/06-API_Rate_Limiting_and_Resource_Consumption.md`
- `kb/upstream/wstg/document/16-API_Testing/99-GraphQL.md`
- `kb/upstream/cheatsheets/cheatsheets/REST_Security_Cheat_Sheet.md`
- `kb/upstream/cheatsheets/cheatsheets/GraphQL_Cheat_Sheet.md`
- `kb/upstream/patt/API Key Leaks/README.md`
- `kb/upstream/patt/Hidden Parameters/README.md`
