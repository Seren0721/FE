#Requires -Version 5.1
<#
.SYNOPSIS
    构建 Windows 原生 FE 桌面客户端 (FE-GUI.exe) 与 CLI (fe.exe)。
.DESCRIPTION
    前置要求 (Windows 10/11):
      - Rust MSVC 工具链 (rustup, Visual Studio C++ Build Tools)
      - Node.js 18+ (首次需在 apps\gui 目录运行 npm install)
      - 系统自带 WebView2 Runtime (Win10/11 默认已内置)
#>
$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $Root

Write-Host "[1/3] 构建 GUI 前端静态包 (apps/gui/dist)..." -ForegroundColor Cyan
Push-Location (Join-Path $Root "apps\gui")
if (-not (Test-Path "node_modules")) {
    npm ci
}
npm run build
Pop-Location

Write-Host "[2/3] 构建 Windows Release CLI (target/release/fe.exe)..." -ForegroundColor Cyan
cargo build --release --bin fe

Write-Host "[3/3] 构建 Tauri v2 原生 Windows 桌面端 (FE-GUI.exe)..." -ForegroundColor Cyan
cargo build --manifest-path "apps\gui\src-tauri\Cargo.toml" --release --features custom-protocol

$OutDir = Join-Path $Root "dist\FE-windows"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$GuiOut = Join-Path $OutDir "FE-GUI.exe"
$CliOut = Join-Path $OutDir "fe.exe"
Copy-Item -Force (Join-Path $Root "apps\gui\src-tauri\target\release\fe-gui.exe") $GuiOut
Copy-Item -Force (Join-Path $Root "target\release\fe.exe") $CliOut

$GuiHash = (Get-FileHash -Algorithm SHA256 $GuiOut).Hash
$CliHash = (Get-FileHash -Algorithm SHA256 $CliOut).Hash
if ($GuiHash -eq $CliHash) {
    throw "构建异常：FE-GUI.exe 与 fe.exe 哈希相同 ($GuiHash)，请检查目标路径是否冲突。"
}

Write-Host ""
Write-Host "构建完成:" -ForegroundColor Green
Write-Host "  桌面端: $GuiOut (SHA256: $GuiHash)"
Write-Host "  命令行: $CliOut (SHA256: $CliHash)"
Write-Host ""
Write-Host "如需生成 MSI / NSIS 安装包，可在 apps\gui 目录运行: npx tauri build"
