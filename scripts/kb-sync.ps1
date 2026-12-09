# kb-sync.ps1 — 同步 ARTEX 本地知识库（kb/upstream）到上游最新版本。
#
# 设计原则：
#   1. 只取需要的子树（sparse checkout + blobless clone），不整仓拉取，控制体积。
#   2. 每次同步写入 kb/manifest.json：仓库、commit SHA、许可证、拉取路径、时间。
#      Agent 报告里引用知识库时必须带 commit，保证结论可复现。
#   3. 幂等：已存在的 .kb-tmp 仓库只做 fetch，不重复 clone；-Force 强制重建。
#   4. 不修改 skills/ 下的蒸馏正文——蒸馏内容由人工/agent 维护，此处只同步原料。
#
# 用法（Windows PowerShell 5.1 与 PowerShell 7 均可）：
#   powershell -NoProfile -File scripts\kb-sync.ps1
#   powershell -NoProfile -File scripts\kb-sync.ps1 -Force
#   powershell -NoProfile -File scripts\kb-sync.ps1 -Only patt
param(
    [switch]$Force,
    [string]$Only = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$kb = Join-Path $root "kb"
$upstream = Join-Path $kb "upstream"
$tmp = Join-Path $root ".kb-tmp"
New-Item -ItemType Directory -Force -Path $upstream | Out-Null
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

function Invoke-Git([string[]]$GitArgs, [switch]$AllowFail) {
    # PS 5.1 在 $ErrorActionPreference=Stop 下会把原生命令的 stderr 当成终止错误，
    # 而 git 的进度信息走 stderr。这里局部降级 EAP，只按退出码判断成败。
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & git @GitArgs 2>$null
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldEap
    }
    if ($code -ne 0 -and -not $AllowFail) {
        throw "git $($GitArgs -join ' ') failed (exit $code)"
    }
    return @{ Code = $code; Out = $out }
}

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

# 每个源：仓库地址 + 许可证 + 需要的路径（相对仓库根；sparse --no-cone pattern）
$sources = @(
    @{
        name    = "patt"
        title   = "PayloadsAllTheThings"
        url     = "https://github.com/swisskyrepo/PayloadsAllTheThings.git"
        license = "MIT"
        note    = "按漏洞类型组织的 payload 与绕过技巧；WAF 绕过与编码变形首选速查"
        paths   = @(
            "API Key Leaks", "Account Takeover", "Business Logic Errors", "CRLF Injection",
            "Command Injection", "CORS Misconfiguration", "Directory Traversal", "File Inclusion",
            "GraphQL Injection", "HTTP Parameter Pollution", "Hidden Parameters",
            "Insecure Deserialization", "Insecure Direct Object References", "JSON Web Token",
            "LDAP Injection", "Mass Assignment", "NoSQL Injection", "OAuth Misconfiguration",
            "Open Redirect", "Prompt Injection", "Race Condition", "Request Smuggling",
            "SQL Injection", "Server Side Request Forgery", "Server Side Template Injection",
            "Type Juggling", "Upload Insecure Files", "Web Cache Deception", "XSS Injection",
            "XXE Injection", "Methodology and Resources"
        )
    },
    @{
        name    = "wstg"
        title   = "OWASP Web Security Testing Guide v5"
        url     = "https://github.com/OWASP/wstg.git"
        license = "CC-BY-SA-4.0"
        note    = "测试用例编号体系（WSTG-INFO/AUTHZ/INPV/APIT 等）；报告引用编号比引用博客可靠"
        paths   = @(
            "document/05-Information_Gathering", "document/06-Configuration_and_Deployment_Management",
            "document/07-Identity_Management", "document/08-Authentication", "document/09-Authorization",
            "document/10-Session_Management", "document/11-Injection", "document/12-Error_Handling",
            "document/13-Weak_Cryptography", "document/14-Business_Logic", "document/15-Client-side",
            "document/16-API_Testing", "document/17-WebAssembly_Testing", "document/18-Reporting",
            "checklists"
        )
    },
    @{
        name    = "cheatsheets"
        title   = "OWASP Cheat Sheet Series"
        url     = "https://github.com/OWASP/CheatSheetSeries.git"
        license = "CC-BY-SA-4.0"
        note    = "防御侧权威口径；用于判断某个点是否真漏洞、以及写修复建议，避免误报"
        paths   = @("cheatsheets")
    }
)

if ($Only) { $sources = @($sources | Where-Object { $_.name -eq $Only }) }

$results = @()
foreach ($s in $sources) {
    $dir = Join-Path $tmp $s.name
    Write-Host "==> $($s.title)"
    if ($Force -and (Test-Path $dir)) { Remove-Item -Recurse -Force $dir }
    if (-not (Test-Path (Join-Path $dir ".git"))) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Invoke-Git @("clone", "--depth", "1", "--filter=blob:none", "--no-checkout", $s.url, $dir) | Out-Null
    } else {
        Invoke-Git @("-C", $dir, "remote", "set-url", "origin", $s.url) | Out-Null
        Invoke-Git @("-C", $dir, "fetch", "--depth", "1", "origin", "HEAD") | Out-Null
        Invoke-Git @("-C", $dir, "reset", "--hard", "FETCH_HEAD") | Out-Null
    }
    $commit = (Invoke-Git @("-C", $dir, "rev-parse", "HEAD")).Out | Select-Object -First 1
    $subject = (Invoke-Git @("-C", $dir, "log", "-1", "--format=%s")).Out | Select-Object -First 1
    $cdate = (Invoke-Git @("-C", $dir, "log", "-1", "--format=%cI")).Out | Select-Object -First 1

    # sparse：只物化选中的路径
    Invoke-Git @("-C", $dir, "sparse-checkout", "init", "--no-cone") | Out-Null
    $patterns = (($s.paths | ForEach-Object { "/" + $_ }) -join "`n") + "`n"
    Write-Utf8NoBom (Join-Path $dir ".git\info\sparse-checkout") $patterns
    Invoke-Git @("-C", $dir, "read-tree", "-mu", "HEAD") | Out-Null

    $dest = Join-Path $upstream $s.name
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    # 逐文件复制：Windows Defender 会对 payload 类文本误报并阻断写入，
    # 被阻断的文件记入 skipped 列表（manifest 可见），其余内容照常落地。
    $skipped = @()
    foreach ($p in $s.paths) {
        $srcPath = Join-Path $dir $p
        if (-not (Test-Path $srcPath)) { Write-Warning "missing path: $p"; continue }
        $srcFiles = @(Get-ChildItem -Recurse -File $srcPath)
        foreach ($f in $srcFiles) {
            $rel = $f.FullName.Substring($dir.Length).TrimStart("\", "/")
            $dstPath = Join-Path $dest $rel
            $parent = Split-Path -Parent $dstPath
            if ($parent -and -not (Test-Path $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
            try {
                Copy-Item -Force $f.FullName $dstPath -ErrorAction Stop
            } catch {
                $skipped += $rel
            }
        }
    }
    if ($skipped.Count -gt 0) {
        Write-Warning ("{0} 个文件被本机安全软件阻断，已跳过（加入排除目录后可重新同步）：{1}" -f $skipped.Count, ($skipped -join ", "))
    }
    foreach ($lic in @("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")) {
        $lp = Join-Path $dir $lic
        if (Test-Path $lp) { Copy-Item -Force $lp (Join-Path $dest $lic); break }
    }
    $files = @(Get-ChildItem -Recurse -File $dest)
    $mb = [math]::Round((($files | Measure-Object Length -Sum).Sum / 1MB), 2)
    Write-Host ("    {0} files, {1} MB, commit {2}" -f $files.Count, $mb, $commit.Substring(0, 8))

    $results += [pscustomobject][ordered]@{
        name           = $s.name
        title          = $s.title
        url            = $s.url
        license        = $s.license
        commit         = $commit
        commit_subject = $subject
        commit_date    = $cdate
        paths          = $s.paths
        files          = $files.Count
        skipped        = $skipped
        size_mb        = $mb
        synced_at      = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        note           = $s.note
    }
}

$manifestPath = Join-Path $kb "manifest.json"
$merged = @{}
if (Test-Path $manifestPath) {
    try {
        $existing = Get-Content $manifestPath -Raw | ConvertFrom-Json
        foreach ($e in $existing.sources) { $merged[$e.name] = $e }
    } catch { }
}
foreach ($e in $results) { $merged[$e.name] = $e }
$out = [ordered]@{
    schema  = 2
    updated = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    note    = "由 scripts/kb-sync.ps1 生成；引用知识库结论时必须带上对应 commit。"
    sources = @($merged.Values | Sort-Object name)
}
Write-Utf8NoBom $manifestPath ($out | ConvertTo-Json -Depth 6)
Write-Host "manifest -> kb/manifest.json"
