# import-bughunter.ps1 — 把 elementalsouls/Claude-BugHunter 的技能包装进 ARTEX。
#
# 做三件事：
#   1. 把整仓（去掉 .git 与图片）落到 kb/upstream/bughunter，作为可 grep 的知识库；
#   2. 把 83 个 skills/<name>/ 复制到 ARTEX 的 skills/<name>/；
#   3. 只重写 frontmatter：保留 name（= 目录名）、license，并把冗长的英文 description
#      压成一行中文短描述 —— ARTEX 的 Skill 清单有字符预算（norma/skill 的
#      maxSkillListingChars），83 个原描述会直接把预算打爆，后面的技能退化成"只有名字"。
#      正文（payload 表、判定门、报告模板）原样保留，不改一字。
#
# 幂等：重复执行会重新覆盖这 83 个目录（它们归上游所有，本地不要手改；要改请改本脚本）。
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\import-bughunter.ps1
#   ... -Ref <tag-or-branch>   指定上游分支/标签
#   ... -SkipKb                只导入技能，不落知识库副本
param(
    [string]$Ref = "main",
    [switch]$SkipKb
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root ".kb-tmp\bughunter"
$skillsOut = Join-Path $root "skills"
$kbOut = Join-Path $root "kb\upstream\bughunter"
$repo = "https://github.com/elementalsouls/Claude-BugHunter.git"

function Invoke-Git([string[]]$GitArgs) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & git @GitArgs 2>$null
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    if ($code -ne 0) { throw "git $($GitArgs -join ' ') 失败(exit $code)" }
    return $out
}
function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

# ---- 1. 取上游 ----
if (-not (Test-Path (Join-Path $work ".git"))) {
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    Invoke-Git @("clone", "--depth", "1", "--branch", $Ref, $repo, $work) | Out-Null
} else {
    Invoke-Git @("-C", $work, "fetch", "--depth", "1", "origin", $Ref) | Out-Null
    Invoke-Git @("-C", $work, "reset", "--hard", "FETCH_HEAD") | Out-Null
}
$commit = (Invoke-Git @("-C", $work, "rev-parse", "HEAD")) | Select-Object -First 1
$short = $commit.Substring(0, 8)

# ---- 2. 知识库副本（可 grep：docs/、engine/、scripts/、research/、skills/ 原文）----
if (-not $SkipKb) {
    if (Test-Path $kbOut) { Remove-Item -Recurse -Force $kbOut }
    New-Item -ItemType Directory -Force -Path $kbOut | Out-Null
    $skipDirs = @(".git", "assets", ".github", ".githooks")
    Get-ChildItem $work -Force | Where-Object { $skipDirs -notcontains $_.Name } | ForEach-Object {
        Copy-Item -Recurse -Force $_.FullName (Join-Path $kbOut $_.Name)
    }
    $prov = [ordered]@{
        name    = "Claude-BugHunter"
        url     = "https://github.com/elementalsouls/Claude-BugHunter"
        commit  = $commit
        license = "MIT (code) + CC BY 4.0 (skill content)"
        note    = "技能正文已复制到 ARTEX skills/（frontmatter 描述压缩）；此目录保留原文供 grep 与对照"
        synced_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    Write-Utf8NoBom (Join-Path $kbOut "PROVENANCE.json") ($prov | ConvertTo-Json -Depth 4)
    Write-Host "kb -> kb/upstream/bughunter (commit $short)"
}

# ---- 3. 技能导入 ----
# 描述映射：一行中文，60-70 字以内，保留"是什么 + 什么时候加载"。
# 未列出的按上游 description 首句截断兜底。
$desc = @{
    'apk-redteam-pipeline'          = 'Android APK 红队流水线：APK 获取→jadx 反编译→密钥/URL/JWT 提取→Frida 动态验证。'
    'bb-local-toolkit'              = '赏金工具本地路径与字典清单速查（SecLists、ffuf、dalfox、ghauri、trufflehog 等）。'
    'bb-methodology'                = '赏金总纲：五阶段非线性流程。开局、换目标或卡住时先加载它。'
    'bug-bounty'                    = '从侦察、范围确认、验证到报告的完整赏金流程（HackerOne 视角）。'
    'bugcrowd-reporting'            = 'Bugcrowd 提交流程：VRT 分类回退策略、人工定级、OOS 申诉话术。'
    'cloud-iam-deep'                = '云 IAM 攻击链（AWS/Azure/GCP）：外部利用路径与拿到凭据后的提权分析。'
    'enterprise-vpn-attack'         = 'SSL VPN/远程接入设备攻击矩阵：Cisco ASA、Fortinet、Citrix、Palo Alto。'
    'evidence-hygiene'              = '证据卫生：Cookie 脱敏字段、PoC 打码、截图标注与提交前自查。'
    'hunt-api-misconfig'            = 'API 配置错误：批量赋值、原型污染、HTTP 动词篡改。'
    'hunt-aspnet'                   = 'ASP.NET 面：ViewState 反序列化、machineKey 恢复、双解析器 MAC 绕过。'
    'hunt-ato'                      = '账号接管九条路径与组合链：重置缺陷、邮箱变更、OAuth 绑定等。'
    'hunt-auth-bypass'              = '认证绕过：SAML XSW、解析器差异、路径归一化与中间件缺口。'
    'hunt-brute-force'              = '限速缺失：登录/OTP/重置令牌爆破、撞库、用户名与响应差异枚举。'
    'hunt-business-logic'           = '业务逻辑：优惠券竞态叠加、负数数量、状态机跳步与退款链路。'
    'hunt-cache-poison'             = '缓存投毒：X-Forwarded-Host、方法覆盖、非键化头与缓存键探测。'
    'hunt-captcha-bypass'           = '验证码绕过六类：字段省略、令牌复用、响应重放、接口直连。'
    'hunt-cicd'                     = 'CI/CD 攻击面：GitHub Actions 注入（pull_request_target）、自托管 runner 投毒。'
    'hunt-clickjacking'             = '点击劫持：缺 X-Frame-Options/CSP frame-ancestors 的判定与链式利用。'
    'hunt-cloud-misconfig'          = '云配置错误：公开 S3/桶策略、元数据、托管标识与凭据泄露。'
    'hunt-cors'                     = 'CORS：带凭据反射原点、null origin、子域正则绕过。'
    'hunt-csrf'                     = 'CSRF：SameSite=Lax 兄弟域绕过、JSON 内容类型、令牌校验缺口。'
    'hunt-deserialization'          = '反序列化：Java gadget 链、PHP phar、pickle、.NET、Ruby Marshal。'
    'hunt-dispatch'                 = '/hunt 编排器的技能选择器：指纹识别后装载对应红队或 WAPT 技能集。'
    'hunt-dom'                      = '客户端 DOM：clobbering、postMessage 劫持、Service Worker、DOM XSS。'
    'hunt-exceptional-conditions'   = '异常条件处理缺陷：错误类型、超长字段、空字节引发的绕过与信息泄露。'
    'hunt-file-upload'              = '文件上传：webshell、SVG/HTML、DOCX XXE、文件名穿越与十种绕过。'
    'hunt-fintech-graphql'          = '金融 GraphQL：转账/兑换/提现 mutation、账本与余额不变量。'
    'hunt-forgot-password'          = '找回密码五类缺陷：枚举、令牌可预测、Host 投毒、令牌复用与绑定缺失。'
    'hunt-graphql'                  = 'GraphQL：node/GID 越权、mutation IDOR、内省、批量与别名轰炸。'
    'hunt-grpc'                     = 'gRPC：服务反射开启、缺认证、元数据剥离、内部方法暴露。'
    'hunt-host-header'              = 'Host 头注入：重置链接投毒→ATO、缓存投毒、路由型 SSRF。'
    'hunt-html-injection'           = 'HTML 注入：原始 HTML 渲染导致的钓鱼、样式劫持与链式 XSS。'
    'hunt-http-smuggling'           = 'HTTP 请求走私：CL.TE/TE.CL/H2.CL/H2.TE 判定与利用。'
    'hunt-idor'                     = 'IDOR：对象标识替换与对象级授权缺失（26 份公开报告模式）。'
    'hunt-jwt-crypto'               = 'JWT：alg:none、RS256→HS256 混淆、kid/jku/x5u 注入与弱密钥。'
    'hunt-k8s'                      = 'K8s/Docker：匿名 API、kubelet 10250 exec、etcd 2379、逃逸前置条件。'
    'hunt-laravel'                  = 'Laravel：APP_DEBUG 泄露、Telescope/Horizon 未授权、签名与反序列化。'
    'hunt-ldap'                     = 'LDAP/XPath 注入：认证绕过、盲注逐字符外带、AD 用户与组枚举。'
    'hunt-lfi'                      = 'LFI/RFI/路径穿越：passwd 读取、日志投毒、PHP filter 链 RCE。'
    'hunt-llm-ai'                   = 'LLM/AI 功能：提示注入、间接注入、工具调用外带、ASCII 走私、Agent 安全。'
    'hunt-mfa-bypass'               = 'MFA 绕过七类：敏感端点未强制、步骤跳过、响应重放、备用通道。'
    'hunt-misc'                     = '杂项漏洞合集（225 份报告）：难归类但高价值的模式与判定。'
    'hunt-nextjs'                   = 'Next.js：Server Actions 任意调用、中间件静态路径绕过、ISR 缓存投毒。'
    'hunt-nodejs'                   = 'Node.js：原型污染→RCE、trust proxy 误配、child_process 注入。'
    'hunt-nosqli'                   = 'NoSQL 注入：Mongo 操作符、CouchDB、Redis 命令注入、认证绕过与拖库。'
    'hunt-ntlm-info'                = 'NTLM 信息泄露：IIS/SharePoint/Exchange 匿名 Type-2 挑战与域信息。'
    'hunt-oauth'                    = 'OAuth：redirect_uri 绕过、state/PKCE 缺失、令牌窃取与账号接管链。'
    'hunt-open-redirect'            = '开放重定向：全类型判定，链到 OAuth 令牌窃取与钓鱼。'
    'hunt-race-condition'           = '竞态：HTTP/2 单包攻击、并行窗口、状态不一致与业务影响证明。'
    'hunt-rag-vector'               = 'RAG 向量层：语料投毒、越权检索、嵌入层泄露（OWASP LLM08）。'
    'hunt-rce'                      = 'RCE（67 份报告）：从注入点到命令执行的判定、利用与证据。'
    'hunt-saml'                     = 'SAML/SSO：签名包装 XSW、签名剥离、注释截断、RelayState 滥用。'
    'hunt-session'                  = '会话管理：固定、登出/改密不失效、Cookie 属性、并发会话与吊销缺口。'
    'hunt-shadow-api'               = '影子/僵尸 API：版本枚举（v1/v2/beta）、旧版缺修复、未文档化端点。'
    'hunt-sharepoint'               = 'SharePoint 本地部署：匿名端点枚举、版本泄露、老 SOAP 接口。'
    'hunt-source-leak'              = '源码与构建产物泄露：sourcemap 还原、Swagger/OpenAPI、.git 与备份。'
    'hunt-spa-api'                  = '从 SPA 的 JS bundle 逆推隐藏后端 API，再测越权与未授权。'
    'hunt-springboot'               = 'Spring Boot：Actuator（heapdump/env）、SpEL 注入、网关绕过。'
    'hunt-sqli'                     = 'SQLi：UNION 列数枚举、二次注入、ORM 原始片段、GraphQL 时间盲注。'
    'hunt-ssrf'                     = 'SSRF：云元数据、PDF/渲染器、重定向与 DNS 重绑定（15 份报告）。'
    'hunt-ssti'                     = 'SSTI：Jinja2/Twig/Freemarker/ERB/Spring/Velocity 指纹、沙箱与利用。'
    'hunt-subdomain'                = '子域接管：各云厂商指纹与接管判定（Azure DevOps 等）。'
    'hunt-tls-network'              = 'TLS/DNS 配置：HSTS、弱套件、证书、mTLS、SPF/DMARC。'
    'hunt-websocket'                = 'WebSocket：跨站劫持 CSWSH、Origin 校验缺失、逐消息鉴权。'
    'hunt-xss'                      = 'XSS（174 份报告）：反射/存储/DOM、上下文与编码、CSP 判读。'
    'hunt-xxe'                      = 'XXE：SVG/Office/SOAP/SAML 载体、OOB 外带与盲注。'
    'ios-redteam-pipeline'          = 'iOS 红队流水线：IPA 获取、class-dump/静态分析、越狱检测绕过。'
    'm365-entra-attack'             = 'M365/Entra ID：AADSTS 错误码、用户枚举、Smart Lockout 规避、条件访问。'
    'meme-coin-audit'               = 'Meme 币审计：蜜罐、隐藏增发、费率操控、LP 锁绕过、SPL 代币。'
    'mid-engagement-ir-detection'   = '演交中检测客户 SOC 补丁与防守变化，并转成报告素材。'
    'offensive-osint'               = '外部侦察武器库：探针、字典、正则、dork、curl 一行流与工具安装。'
    'okta-attack'                   = 'Okta：租户发现、用户枚举、因子枚举、推送疲劳与认证流绕过。'
    'osint-methodology'             = 'OSINT 方法论：种子发现、资产扩展、实体富化与归属确认。'
    'recon-scope-triage'            = '侦察结果归属判定：区分目标真实资产与同名/关键词噪音。'
    'redteam-mindset'               = '红队心态与纪律：与合规扫描的区别、决策原则与踩坑纠正。'
    'redteam-report-template'       = '客户向红队报告模板：Subject/Observations/Description/Impact/Recommendation。'
    'report-writing'                = '赏金报告写作：H1/Bugcrowd/Intigriti/Immunefi 模板、语气、CVSS 3.1 定级。'
    'security-arsenal'              = '载荷、绕过表、字典、gf 模式名、常被拒漏洞清单。'
    'supply-chain-attack-recon'     = '供应链侦察：包命名空间抢注、依赖混淆、Actions 权限与 Secrets。'
    'triage-validation'             = '提交前验证：7 问闸门 + 4 道门 + 常被拒清单，避免误报。'
    'vmware-vcenter-attack'         = 'vCenter/vSphere：版本指纹与高危 CVE 链（CVE-2021-21972 等）。'
    'web2-recon'                    = 'Web2 侦察流水线：子域→存活→爬取→参数→截图，工具与参数给全。'
    'web3-audit'                    = '智能合约审计：10 类 DeFi 漏洞（记账失配、ERC4626、重入等）。'
}

$marker = "> 来源：elementalsouls/Claude-BugHunter@$short（代码 MIT / 技能内容 CC BY 4.0）。正文为上游原文；仅本 frontmatter 的描述被压缩以适配 ARTEX 的技能清单预算。"
$imported = 0
$missing = @()
foreach ($dir in Get-ChildItem (Join-Path $work "skills") -Directory) {
    $src = Join-Path $dir.FullName "SKILL.md"
    if (-not (Test-Path $src)) { continue }
    $dstDir = Join-Path $skillsOut $dir.Name
    if (Test-Path $dstDir) { Remove-Item -Recurse -Force $dstDir }
    Copy-Item -Recurse -Force $dir.FullName $dstDir

    $md = Join-Path $dstDir "SKILL.md"
    $text = [System.IO.File]::ReadAllText($md, [System.Text.Encoding]::UTF8)
    $d = $desc[$dir.Name]
    if (-not $d) {
        $missing += $dir.Name
        $d = "Claude-BugHunter 技能：$($dir.Name)（上游未映射描述，加载后见正文）。"
    }
    $head = "---`nname: $($dir.Name)`ndescription: $d`nlicense: MIT`n---`n`n$marker`n`n"
    $pattern = '(?s)^---\r?\n.*?\r?\n---\r?\n'
    if (-not [regex]::IsMatch($text, $pattern)) { throw "$($dir.Name): 没有可识别的 frontmatter" }
    $text = [regex]::Replace($text, $pattern, $head, 1)
    Write-Utf8NoBom $md $text
    $imported++
}
if ($missing.Count -gt 0) { Write-Warning "未映射描述（已用兜底文案）：$($missing -join ', ')" }
Write-Host "skills -> $imported 个（commit $short）"
