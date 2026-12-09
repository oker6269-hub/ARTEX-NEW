# JWT 攻击矩阵（前提 / 信号 / 命令）

derived_from: swisskyrepo/PayloadsAllTheThings@08ea40e77db3f42ef8f20c65196f3936a19b6c86
Source: OWASP Web Security Testing Guide v5 (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供
kb: `kb/upstream/patt/JSON Web Token/README.md`

| 攻击 | 前提 | 观察信号 | 命令 |
|---|---|---|---|
| alg:none | 服务端按 header 选算法且未拒 none | 改后仍 200 且权限生效 | `jwt_tool.py JWT -X a` |
| 空签名 | 末段留空仍被接受 | 三段只剩两段 | 手工拼接 |
| RS256→HS256 | 能拿到公钥（证书、JWKS、TLS） | 用公钥当 HMAC 密钥签的 token 通过 | `jwt_tool.py JWT -X k -pk pub.pem` |
| 内嵌 JWK | 信任 token 自带 `jwk` | 自签自验通过 | `jwt_tool.py JWT -X i` |
| kid 注入 | kid 参与拼接（文件路径、SQL、URL） | 报错回显路径或能加载自定文件 | `jwt_tool.py JWT -I -hc kid -hv ../../../../dev/null` |
| jku / x5u 注入 | 服务端抓取 header 指定 URL | 请求打到自建主机 | 自建 JWKS 后改 header |
| 弱 HMAC 密钥 | HS256 且密钥在字典内 | 爆破命中 | `hashcat -m 16500 -a 0 jwt.txt WORDLIST` |
| claims 篡改 | 仅前端展示角色 | `role`/`tenant_id` 改后越权 | `jwt_tool.py JWT -I -pc role -pv admin` |
| aud/iss 混淆 | 多租户共用签发器 | 换 aud 后仍被接受 | 改 payload 后重签或 none |
| ECDSA 公钥恢复 | ES256 且签名可复用 | 能构造可通过验签的 token | 见 WSTG 10-10 交叉验证 |

## 判定分层

1. 结构层：解码后看 `alg`、`kid`、`jku`、`x5u`、`exp`、`aud`、`iss`。
2. 验签层：改 payload 一个字节，仍 200 → 未验签。
3. 时效层：`exp` 过期仍可用 → 未校验时间。
4. 授权层：payload 改高权仍无权限 → 服务端从库取角色，属正常实现，别记成漏洞。

## 认证失败 vs 授权失败

- 拿到他人数据且 token 是被伪造/无签名 → 认证绕过。
- token 合法、角色被改后仍只读自己的数据 → 无漏洞。
- token 合法、角色被改后读到他人数据 → 授权缺陷（越权），不是认证绕过。

## 复核

同一结论至少两条独立证据：验签缺失给「改字节仍 200 + 该响应含受保护数据」；弱密钥给「爆破命中密钥 + 用该密钥重签后被接受」。单条状态码不足以定级。
