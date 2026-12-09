# 会话、重置链路与 MFA 核对表

Source: OWASP Web Security Testing Guide v5 (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供
Source: OWASP Cheat Sheet Series (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供
kb: `kb/upstream/wstg/document/10-Session_Management/03-Session_Fixation.md`

## 会话属性

| 项 | 期望 | 缺陷信号 |
|---|---|---|
| HttpOnly | 有 | JS 可读 cookie |
| Secure | 有 | HTTP 下仍下发 |
| SameSite | Lax/Strict | None 且无附加校验 |
| Domain | 精确主机 | 上级域可被子域覆盖 |
| Path | 收敛 | `/` 全站可读 |
| 前缀 | `__Host-`/`__Secure-` | 前缀缺失且可被覆盖 |
| 有效期 | 短且有绝对上限 | 永久 cookie、仅滑动过期 |

## 固定与轮转

- 登录前取一个匿名 session，登录后比对 id 是否变化。
- 提权（进管理后台）、改密、绑定 MFA 后是否换新 id。
- 旧 id 是否立即失效：用旧值重放一次受保护请求。
- 并发会话：同账号两处登录，旧会话是否互踢或仍可用。
- 登出：服务端是否注销（不是只清前端），JWT 场景看 denylist 或短 TTL。
- 会话 puzzling：给低权会话塞入他人 `userId`/`tenantId` 字段是否被采纳。

## 口令重置链路

1. 触发请求里的 `Host`、`X-Forwarded-Host`、`X-Forwarded-For`、`X-Original-URL` 是否进入重置链接域名。
2. token 形态：长度、字符集、是否含时间戳或用户 id 的可逆编码。
3. 一次性：同 token 二次使用是否仍成功。
4. 绑定：A 的 token 能否改 B 的密码；改邮箱后旧 token 是否失效。
5. 生命周期：有效期、是否在改密后作废、是否随登出作废。
6. 响应差异：不同邮箱的状态码、文案、耗时可枚举账号。
7. 重置后：旧会话与旧 refresh token 是否失效。

## MFA

- 枚举：提交已知与未知手机号，比较响应与耗时。
- 步骤跳过：登录后直接请求业务接口，绕过 `/mfa/verify`。
- 客户端标记：响应体 `mfa_required`、`mfa_token` 可改。
- 旧接口：`/api/v1/login` 是否无 MFA 校验。
- 重放：同一 OTP 二次提交、验证成功后是否失效、尝试次数是否受限。
- 恢复通道：恢复码、邮件、客服重置是否弱于主通道。
- 推送疲劳：多次推送是否可无限触发。

## 记录

每条记 `检查项 / 观察值 / 判据 / 认证或授权归类 / 复现命令`。仅前端拦截造成的假通过不计入缺陷。
