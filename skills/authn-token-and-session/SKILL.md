---
name: authn-token-and-session
description: 认证介质测试技能，覆盖 JWT 算法与头部注入、OAuth/OIDC 回跳与 state/PKCE、SAML 断言签名、会话固定与轮转、口令重置链路与 MFA 绕过，并区分认证失败与授权失败。做登录态、令牌或会话验证时加载。
license: MIT
---

# 认证介质（Token & Session）

认证失败 = 身份没被确认（401、跳登录、发新会话）；授权失败 = 身份已确认但无权限（403、空结果）。两者混判会把授权漏洞写成认证绕过，报告直接失真。

## 1. 适用与前置

需要至少一个可登录账号、一条完整登录链路抓包、令牌存放位置（cookie / localStorage / Authorization 头）。工具面：jwt_tool、hashcat、curl、jq；SAML 用代理插件导出断言。

```bash
export TARGET=https://app.example.com
export TOK="<paste.jwt.here>"
export OUT=evidence/authn
mkdir -p "$OUT"/{jwt,oauth,saml,session}
```

## 2. 步骤

### 2.1 解构与验证点定位

先解三段，看 header 的 `alg`、`kid`、`jku`、`x5u` 与 payload 的 `sub`、`role`、`tenant_id`、`exp`、`aud`、`iss`。再判断服务端是否真验签：改 payload 一字节看是否仍 200；`exp` 改到过去看是否失效；`role` 改高看权限是否变。

```bash
jwt_tool.py "$TOK" -T          # 直接打印 header 与 payload
cut -d. -f2 "$TOK" | tr '_-' '/+' \
  | awk '{l=length($0)%4; printf "%s%s", $0, (l==2?"==":(l==3?"=":""))}' \
  | base64 -d | jq .
```

### 2.2 算法与密钥类攻击

- alg:none：含 `none`/`None`/`NONE`/`nOnE` 变体，保留末段空签名。
- RS256→HS256 混淆：用可取到的公钥当 HMAC 密钥重签。
- kid 注入：目录穿越读已知文件、SQL/命令拼接、指向可控 JWK。
- jku / x5u 指向自建 JWKS 或证书。
- 弱密钥爆破：字典或 hashcat。
- claims 篡改：`sub`、`role`、`tenant_id`、`aud`、`iss`、`scope`、`email_verified`。

```bash
python3 jwt_tool.py "$TOK" -X a                       # alg:none
python3 jwt_tool.py "$TOK" -X k -pk pub.pem           # RS256->HS256
python3 jwt_tool.py "$TOK" -I -hc kid -hv "../../../../dev/null" \
  -pc role -pv admin
python3 jwt_tool.py "$TOK" -C -d WORDLIST             # 弱密钥字典
hashcat -m 16500 -a 0 jwt.txt WORDLIST
```

### 2.3 OAuth / OIDC

授权端点上验：`redirect_uri` 是否严格匹配（子域、路径追加、`@`、`%2f`、`localhost.evil.com`、指向站内开放重定向二次跳）、`state` 缺失或可预测、PKCE 缺失或 `plain`、隐式流 `response_type=token` 令牌落 fragment 被 Referer 带出、`scope` 越权换取高权 token、code 可复用、`prompt=none` 静默授权。OIDC 另看 `nonce` 校验、`id_token` 的 `aud`/`iss` 校验、`at_hash` 是否缺失。

### 2.4 SAML

概念级验证点：签名是否真正覆盖断言（只签 Response 不签 Assertion 即可剥离）、签名剥离后是否仍被接受、XSW（把已签名断言包进未签名结构里，令解析器取另一份）、`RelayState` 开放跳转、`NameID` 可篡改、`NotBefore`/`NotOnOrAfter`/`Audience` 是否校验、IdP 发起流程能否跳过 SP 侧校验。

### 2.5 会话

固定：登录前后 session id 是否不变。轮转：登录、提权、改密后是否换新 id 并作废旧 id。属性：`HttpOnly`、`Secure`、`SameSite`、`Domain`、`Path`、`__Host-`/`__Secure-` 前缀。并发：旧 token 是否仍可用、并发登出是否互踢、JWT 无状态时的吊销缺口。登出后服务端是否真失效（不是只清前端）。

### 2.6 口令重置链路

Host 头投毒：`Host`、`X-Forwarded-Host`、`X-Forwarded-For`、`X-Original-URL` 是否影响重置链接里的域名。token 质量：时间戳、短随机、顺序号、可预测拼接；token 是否一次性、是否绑定用户与邮箱、复用是否失效。绑定缺失：拿 A 的重置 token 改 B 的密码。响应差异泄露账号存在性；重置成功后旧会话与旧 token 是否失效。

```bash
curl -sS -X POST "$TARGET/api/password/reset" \
  -H 'Host: evil.example.net' -H 'X-Forwarded-Host: evil.example.net' \
  -H 'Content-Type: application/json' -d '{"email":"a@x.tld"}' -i | head -30
```

### 2.7 MFA

枚举：提交手机号或邮箱看响应文案、状态码、耗时差异。绕过：登录后跳过 `/mfa/verify` 直接请求业务接口；响应体改 `mfa_required:false`；旧版本接口无 MFA 校验；备用通道（邮件、短信、客服重置）弱于主通道。重放：同一 OTP 二次提交、OTP 无尝试次数上限、有效期过长、验证后不失效。

## 3. 判定标准

- 认证绕过：无凭据或伪凭据拿到受保护资源真实内容，且内容属于某个真实主体 → 证明。只拿到 200 登录页或空壳 → 否。
- 授权越权：token 有效但改角色/租户后读到他人数据 → 归授权类，不写成认证绕过。
- JWT：改 payload 后仍被接受且返回对应权限数据 → 验签缺失证明；仅 200 但权限未变 → 弱证据，记 partial。
- 会话：登录后 id 不变且旧 id 仍可用 → 固定成立；改密后旧 token 仍可访问 → 轮转或吊销缺失。
- 误报：前端路由拦截造成的假 403；CDN 回放旧 200；服务端从数据库取角色导致改 claims 无效（这是正常实现）；MFA 页能跳过但后端接口仍 401；`exp` 校验靠前端。

## 4. 变体

1. 传输位置：cookie、`Authorization`、`X-Auth-Token`、query `?access_token=`、body 字段。
2. 编码变体：JWT 去掉签名段、base64url 去填充、`Bearer` 大小写、双空格、`Bearer: `。
3. 时间变体：`exp` 过期、`nbf` 未来时间、`iat` 偏移、容忍窗口内外。
4. 流程变体：隐式流 vs 授权码 vs PKCE；IdP 发起 vs SP 发起；SMS OTP vs TOTP vs 推送。
5. 主体变体：同浏览器双账号切换、并发会话、跨设备重放。

## 5. 证据与产出

`evidence/authn/` 下按 jwt、oauth、saml、session 分子目录，存原始请求、令牌（入库前脱敏）、解码后的 header 与 payload、爆破命中、重放前后对比。

字段：`flow, artifact_type(jwt|code|assertion|cookie|otp), subject, tamper, server_response, authn_or_authz, verdict, repro`。`authn_or_authz` 必须显式取值，禁止留空。

## 6. 边界

只用任务登记的账号与租户；口令爆破仅针对自建账号，签发密钥爆破仅针对本地样本或已授权目标。重置链路用自建账号验证，不向真实用户发邮件或短信。MFA 重放限单次证明即停。伪造令牌只用于确认目标是否接受，不外传、不用于登录他人账号。SAML 断言只在测试环境重放。

## 7. 参考

- `${SKILL_DIR}/references/jwt-attack-matrix.md` — JWT 攻击前提、信号与命令对照
- `${SKILL_DIR}/references/session-reset-checklist.md` — 会话、重置链路与 MFA 核对表
- `kb/upstream/wstg/document/10-Session_Management/10-JSON_Web_Tokens.md`
- `kb/upstream/wstg/document/10-Session_Management/02-Cookies_Attributes.md`
- `kb/upstream/wstg/document/10-Session_Management/03-Session_Fixation.md`
- `kb/upstream/wstg/document/10-Session_Management/11-Concurrent_Sessions.md`
- `kb/upstream/wstg/document/08-Authentication/03-Bypassing_Authentication_Schema.md`
- `kb/upstream/wstg/document/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities.md`
- `kb/upstream/wstg/document/08-Authentication/10-Multi-Factor_Authentication.md`
- `kb/upstream/wstg/document/08-Authentication/11-SAML_Authentication.md`
- `kb/upstream/wstg/document/09-Authorization/05-OAuth_Weaknesses.md`
- `kb/upstream/patt/JSON Web Token/README.md`
- `kb/upstream/patt/OAuth Misconfiguration/README.md`
- `kb/upstream/cheatsheets/cheatsheets/JSON_Web_Token_Cheat_Sheet.md`
- `kb/upstream/cheatsheets/cheatsheets/Session_Management_Cheat_Sheet.md`
- `kb/upstream/cheatsheets/cheatsheets/Authentication_Cheat_Sheet.md`
- `kb/upstream/cheatsheets/cheatsheets/Multifactor_Authentication_Cheat_Sheet.md`
