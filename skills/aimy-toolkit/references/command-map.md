# aimy-skill 命令地图（MCP 工具名 = 命令名）

上游：Prohao42/aimy-skill v3.8.1（MIT）。本文件由 `scripts/gen-aimy-refs.py` 从 vendored 代码自动生成，共 111 个命令。ARTEX 通过 stdio MCP 暴露它们，**工具名就是命令名**（实际调用名带前缀 `mcp__aimy__`），参数与 `python main.py <cmd> --help` 一致。

> 全局参数（每个工具都有，可不传）：`timeout` `session_file` `session_id` `mode`(rookie/veteran) `format`(json/jsonl) `delay` `kali_*`。

## 侦察与资产面

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `portscan` | TCP端口扫描 | target |
| `pointscan` | 注入点矩阵扫描 (query/cookie/header/json/path × sqli/xss/ssti/cmdi/lfi/nosqli) | url |
| `dirfuzz` | 目录枚举 | url |
| `recon` | 全面信息收集(指纹/端口/git/目录) | target |
| `domain` | 域渗透审计 (LDAP/Kerberos/SMB/ADCS) | target |
| `crawl` | 网页爬虫 | target |
| `batch-recon` | 批量资产发现(端口+Web指纹+高价值排序) | hosts_file |
| `api-surface` | OpenAPI/Swagger 面枚举 + 匿名访问判定 (spec 声明要鉴权却返回数据) | url |
| `surface-matrix` | 全站载体矩阵 (爬取发现面 → 每个参数跑 pointscan 的六载体检测) | url |
| `cms-fingerprint` | CMS版本指纹+已知漏洞映射(74cms等) | — |
| `param-mine` | 参数挖掘 | target |
| `wordgen` | 生成/合并弱口令与定制字典（仅授权测试用） | — |
| `fuzz` | 自定义 Payload 模糊测试 | url |
| `fuzz-engine` | 高级语法模糊测试(grammar-based) | url |
| `payload-mutate` | Payload变异 | — |

## 注入类

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `sqlcheck` | SQL注入检测 | url |
| `sqli-blind` | SQL盲注利用 | url |
| `sqli-oob` | OOB SQL注入 | url |
| `sqli-second-order` | 二阶SQL注入检测(存储后触发) | url |
| `sqli-weaponize` | SQL注入数据提取 | url |
| `sqli-rce` | SQLi→文件读取/写马/命令执行 (LOAD_FILE / INTO OUTFILE / xp_cmdshell) | url |
| `xsscheck` | XSS检测 | url |
| `xss-validate` | XSS验证 | url |
| `xss-verify` | 浏览器级XSS验证 | url |
| `xss-store` | 存储型XSS检测 (写入后二次渲染, 先证存储链路再做转义判定) | url |
| `dom-xss` | DOM XSS检测(静态分析sink/source配对) | url |
| `cmdi` | 命令注入检测 | url |
| `ssti` | 模板注入检测 | url |
| `ssti-store` | 存储型SSTI检测 (写入后模板渲染, 用随机算式乘积判定求值) | url |
| `ssrf` | SSRF检测 | url |
| `ssrf-pwn` | SSRF文件读取与云元数据 | url |
| `ssrf-lateral` | SSRF横向移动 | url |
| `nosqli` | NoSQL注入检测 | url |
| `lfi` | 本地文件包含检测 | url |
| `xxe` | XXE XML外部实体检测 | url |
| `deser` | 反序列化检测 | url |
| `deser-weaponize` | 反序列化payload生成 | — |
| `proto-pollution` | 原型链污染检测 | url |

## 认证与会话

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `auth-bypass` | 认证绕过检测 | url |
| `auth-default-creds` | 默认凭证检测 | url |
| `auth-cookie-tamper` | Cookie篡改检测 | url |
| `auth-header-injection` | HTTP首部注入检测 | url |
| `auth-method-bypass` | HTTP方法绕过检测 | url |
| `auth-mass-assignment` | 批量赋值检测 | url |
| `jwt` | JWT检测 | url |
| `jwt-attack` | JWT攻击(算法混淆/弱密钥/注入) | url |
| `jwt-exploit` | JWT利用(crack/伪造) | — |
| `saml-sso` | SAML SSO漏洞检测 | url |
| `login` | SRC工作流: 登录并保存session文件(供--session-file复用) | — |
| `unauth` | 未授权中间件检测(Redis/ES/Mongo/MySQL/Postgres) | — |
| `idor` | 水平越权/未授权访问检测(SRC最高频) | url |

## 业务逻辑与竞态

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `bizlogic` | 深度业务逻辑漏洞挖掘(2FA/价格/MassAssn/逻辑) | url |
| `bizlogic-v2` | 业务逻辑v2检测(深度状态分析) | url |
| `race` | 竞争条件检测 | url |
| `race-profile` | 竞争条件探测器(自动分析) | url |
| `poja` | 破甲一键流程(WAF指纹+绕过payload+穿透验证) | url |
| `workflow` | 工作流执行 | workflow |
| `workflow-trace` | 工作流追踪(业务逻辑流分析) | url |
| `deviation` | 偏差检测(异常响应分析) | url |
| `constraint` | 约束图分析(BL转储) | url |

## 协议与浏览器面

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `smuggler` | HTTP请求走私检测 (CL.TE/TE.CL/TE.TE/h2c) | url |
| `smuggle` | HTTP请求走私检测 | url |
| `hpp` | HTTP参数污染检测 | url |
| `crlf-injection` | CRLF注入检测 | url |
| `open-redirect` | 开放重定向检测 | url |
| `cors` | CORS检测 | url |
| `clickjacking` | Clickjacking检测 | url |
| `web-cache` | Web缓存反解/投毒检测 | url |
| `graphql` | GraphQL扫描 | url |
| `graphql-abuse` | GraphQL高级利用(内省/批量/深度) | url |

## 利用链与落地

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `chain` | 利用链组合攻击 | url |
| `chain-sqli-lfi` | SQLi→LFI链式利用验证 | url |
| `chain-sqli-auth` | SQLi→Auth链式利用验证 | url |
| `chain-ssrf-lfi` | SSRF→LFI链式利用验证 | url |
| `upload-shell` | 上传绕过→落地WebShell→验证执行 (走完检测到拿访问的整条链) | url |
| `webshell` | Webshell生成与部署 | — |
| `file-upload` | 文件上传漏洞检测 | url |
| `reverse-shell` | 反弹Shell生成器 | — |

## 自动化编排

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `deepscan` | 深度扫描(爬虫+检测+报告) | target |
| `quickscan` | 快速扫描(极速发现高危漏洞) | target |
| `autohunt` | 自动狩猎(爬虫+参数挖掘+检测+武器化) | target |
| `auto` | 全自动渗透(信息收集+攻击面+检测+链式利用) | target |

## 代码/二进制/移动端/云

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `code-audit` | 源代码审计(静态分析) | path |
| `binary-scan` | 二进制文件分析(PE/ELF) | path |
| `mobile-scan` | 移动应用安全扫描(APK/IPA) | path |
| `cloud-pwn` | 云凭据利用 (AWS/GCP/Azure) | — |

## 凭据与泄露

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `weakpass` | 业务系统弱口令/默认凭据检测(低频差分) | url |
| `leak-scan` | 信息泄露专项扫描(.git/.env/备份/Swagger/actuator) | url |

## 流量与辅助

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `proxy` | MITM代理(请求/响应捕获+检测) | — |
| `capture` | 环境感知数据包捕获(Kali tcpdump / 本地) | — |
| `verify` | 第二序交叉验证(多方法确认) | url |
| `doctor` | 环境与能力自检（依赖/Kali/浏览器/OOB/目录） | — |
| `list` | 列出所有可用工具 | — |
| `manifest` | 输出机器可读的命令/参数清单 (Claude/Agent 集成) | — |

## 其它

| 命令 | 作用 | 必填参数 |
|---|---|---|
| `csrf` | CSRF检测与绕过 | url |
| `waf` | WAF指纹识别与绕过 | url |
| `waf-heavy` | WAF严格绕过注入检测(HPP/分块/Unicode/注释嵌套) | url |
| `kali-autoexploit` | kali autoexploit | url、vuln_type |
| `kali-connect` | kali connect | — |
| `kali-exec` | kali exec | cmd |
| `kali-ffuf` | kali ffuf | url |
| `kali-gobuster` | kali gobuster | url |
| `kali-hydra` | kali hydra | target |
| `kali-list-tools` | kali list-tools | — |
| `kali-msfconsole` | kali msfconsole | target |
| `kali-nikto` | kali nikto | url |
| `kali-nmap` | kali nmap | target |
| `kali-nuclei` | kali nuclei | url |
| `kali-sqlmap` | kali sqlmap | url |
| `kali-whatweb` | kali whatweb | target |
| `kali-wpscan` | kali wpscan | url |
