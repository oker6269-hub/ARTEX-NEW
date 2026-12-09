# ADCS ESC1–ESC8 判定表

判定只看三处证据：**模板对象的属性与 ACL**、**CA 上的注册表标志**、**注册端点的认证方式**。`certipy find -vulnerable` 的输出是线索，结论要落回这三处原始配置。

## 逐条判定

| 编号 | 成立条件（需全部满足） | 取证点 | 典型利用 |
|---|---|---|---|
| ESC1 | 模板 `msPKI-Certificate-Name-Flag` 含 `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (0x1)`；EKU 含客户端认证或 Any Purpose；低权主体有 `Enroll`；无 `CT_FLAG_PEND_ALL_REQUESTS`；无签发者签名要求 | 模板属性、模板 ACL、`pKIExtendedKeyUsage` | 请求时自带 `SAN:upn=administrator@DOMAIN`，拿证书做 PKINIT 换 TGT |
| ESC2 | 模板 EKU 为 `Any Purpose (2.5.29.37.0)` 或完全无 EKU；低权主体可注册 | 模板属性 | 当客户端认证证书用；若同时是可签发子 CA 的模板则更严重 |
| ESC3 | 模板 A 含 `Certificate Request Agent (1.3.6.1.4.1.311.20.2.1)`；模板 B 把 `Authorized Signatures Required` 设为 1 且 Application Policy 为同一 Agent EKU | 两个模板的 EKU 与签名要求 | 先用 A 拿代理证书，再用它替任意用户向 B 申请 |
| ESC4 | 攻击者对模板对象有 `WriteDacl`/`WriteOwner`/`WriteProperty`（或 `GenericAll`） | 模板对象 ACL | 把模板改成 ESC1 形态再注册；改完要能还原 |
| ESC5 | 对 PKI 相关对象有过宽写权限：CA 主机计算机对象、`NTAuthCertificates` 容器、`pKIEnrollmentService` 对象、Enrollment Services 容器 | AD 对象 ACL | 安装流氓 CA 或把自签根写入 NTAuth |
| ESC6 | CA 注册表 `EditFlags` 含 `EDITF_ATTRIBUTESUBJECTALTNAME2 (0x00040000)` | CA 主机 `certutil -getreg policy\EditFlags` | 任意可注册主体在请求里指定任意 SAN |
| ESC7 | 攻击者在 CA 上持有 `ManageCA` 或 `ManageCertificates` 权限 | CA 安全描述符 | 开 ESC6 标志、或批准自己挂起的请求 |
| ESC8 | CA 启用 HTTP 注册端点（`/certsrv/`、CES）；端点允许 NTLM 且未启用 EPA | IIS 站点配置、`certipy find` 端点探测 | 把强制认证中继到注册端点，换取目标身份的证书 |

## 判定顺序

1. 先确认 CA 存在且可达，并列出模板：`certipy find -u USER@DOMAIN -p PASS -dc-ip DC -stdout`。
2. 对每个候选模板核对三件事：名称标志、EKU、ACL 里谁能 Enroll。任一不满足即该 ESC 不成立。
3. 只有当模板条件成立、且**实际注册成功并拿到证书**时，才写「可利用」；注册被拒（4888）要记录拒绝原因。
4. 证书到手后必须做一次身份验证（`certipy auth -pfx`）确认能换到 TGT，否则只能写「模板配置缺陷」。

## 常见误判

- 模板允许注册但 EKU 只有 `Server Authentication`：不能当客户端证书用，ESC1 不成立。
- CA 开了 `EDITF_ATTRIBUTESUBJECTALTNAME2` 但已启用强证书绑定（KB5014754 之后）：仍要实测能否换到有效 TGT，不能直接按 ESC6 定级。
- `ManageCA` 权限在管理员组里：属于设计内授权，不构成 ESC7。
- 注册端点存在但只允许 Kerberos/Negotiate 且启用 EPA：ESC8 不成立。
- `certipy find` 报 `ESC1` 而模板 ACL 只有 `Domain Admins` 可 Enroll：低权主体利用不成立，降为配置建议。

## 收尾

利用完成后把模板、CA 注册表、ACL 的原始值连同修改前的快照一起写进证据；任何被改动的对象都要给出回滚命令，并记录是否已回滚。
