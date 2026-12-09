# ARTEX watchdog: start artex only if it is not already running.
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File watchdog.ps1
# 适合放进计划任务（每 1-5 分钟一次），进程崩了会被 start.bat 的退避循环接住，
# 只有整个守护树都没了（例如机器重启）时本脚本才会重新拉起。
$ErrorActionPreference = 'SilentlyContinue'
$root = $PSScriptRoot
if (-not $root) { $root = Split-Path -Parent $MyInvocation.MyCommand.Path }

if (-not (Get-Process -Name artex -ErrorAction SilentlyContinue)) {
    Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', 'start.bat >> artex.log 2>&1' -WorkingDirectory $root -WindowStyle Hidden
}
