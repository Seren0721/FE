#Requires -Version 5.1
<#
.SYNOPSIS
    构建并安装 Windows 全局命令 `fe.exe` 到 %LOCALAPPDATA%\FE\bin，并自动加入当前用户 PATH。
#>
param(
    [string]$TargetDir = (Join-Path $env:LOCALAPPDATA "FE\bin")
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $Root

Write-Host "[1/2] 编译 FE CLI Release 二进制 (fe.exe)..." -ForegroundColor Cyan
cargo build --release --bin fe

$Src = Join-Path $Root "target\release\fe.exe"
if (-not (Test-Path $Src)) {
    throw "未找到编译产物: $Src"
}

New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
$Dest = Join-Path $TargetDir "fe.exe"
Copy-Item -Force $Src $Dest
Write-Host "[2/2] 已安装: $Dest" -ForegroundColor Green

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath) { $UserPath = "" }
$Parts = $UserPath -split ";" | Where-Object { $_ -ne "" }
if ($Parts -notcontains $TargetDir) {
    $NewPath = ($Parts + $TargetDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    Write-Host "已将 $TargetDir 加入用户 PATH (重新打开终端生效)" -ForegroundColor Yellow
}

& $Dest --version
Write-Host "提示: 在 PowerShell 中开启自动补全可运行:" -ForegroundColor Cyan
Write-Host "  fe completions powershell | Out-String | Invoke-Expression"
