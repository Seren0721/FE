<p align="center">
  <img src="docs/screenshots/logo.png" width="96" height="96" alt="FE Logo" />
</p>

<h1 align="center">FE (Fuck Everything)</h1>

<p align="center">
  <strong>纯 Rust 编写的 Android APK 静态逆向、反编译、安全审计与重打包工作台</strong><br />
  <sub>Pure-Rust Android APK Static Analysis, Decompilation, SAST Auditing &amp; Repackaging Workbench (CLI · MCP · Desktop GUI)</sub>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-Pure%20Rust-orange?style=flat-square" alt="Pure Rust" />
  <img src="https://img.shields.io/badge/Desktop-Tauri%20v2%20%2B%20React-24C8DB?style=flat-square" alt="Tauri v2" />
  <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Windows-lightgrey?style=flat-square" alt="macOS and Windows" />
  <img src="https://img.shields.io/badge/Runtime-Zero%20JVM%20%2F%20Zero%20Android%20SDK-4ec486?style=flat-square" alt="Zero JVM" />
  <img src="https://img.shields.io/badge/UI-中文%20%2F%20English-blue?style=flat-square" alt="Bilingual UI" />
</p>

---

## 简介

**FE**（全称 **Fuck Everything**）是一个从二进制格式层独立实现的纯 Rust Android APK 静态逆向与安全分析工作台，致力于在**无需 JVM 和 Android SDK** 的前提下，通过单个原生引擎同时服务：

- **桌面端 GUI（macOS / Windows）**：基于 Tauri v2 + React + CodeMirror 6 的碳素黑原生桌面客户端，内置**简体中文 / English 一键切换**。
- **命令行 CLI（`fe`）**：同时支持人类可读终端输出（`-t`）与结构化 JSON 输出（含 `--max-bytes` 溢出保护，适配脚本与自动化流水线）。
- **AI Agent / MCP Server（`fe mcp`）**：内置标准 JSON-RPC 2.0 stdio MCP 服务，暴露 **26 个静态分析工具**，可直接接入支持 MCP 协议的 AI 助手。

支持输入格式：`.apk`、`.apks`、`.xapk`、`.apkm`、`.aab`、`.aar`、独立 `.dex` 文件以及脱壳后的多 DEX 目录。

---

## 界面预览

### 1. 应用总览与加固画像
展示包信息、v1/v2/v3 签名校验、MultiDEX 与组件导出统计、加固壳与 6 项反分析特征矩阵（反调试 / 反模拟器 / Root / 反 Hook / 签名校验 / 代理检测）、核心能力画像与安全基线体检。

![应用总览与加固画像](docs/screenshots/overview.png)

### 2. 代码反编译工作台
支持按类/按方法懒加载反编译 Java 伪代码、Smali、双栏对照、基本块 CFG；内置行内重命名（`Space`）、备注、书签、跳转定义、右侧大纲 / 全局交叉引用（XRef）/ 调用图，并支持直接在线编辑 Smali / Manifest / XML 并一键生成观测型 Frida Trace 脚本。

![代码反编译工作台](docs/screenshots/code-workbench.png)

### 3. 静态安全审计与跨方法污点流
内置 24+ 字节码与配置 SAST 规则、跨 DEX 过程间污点分析（Source → Sanitizer → Sink）、自定义 JSON/YAML 规则引擎，并联动导出组件与调用图计算漏洞可达性（外部直达 / 间接未证实 / 疑似死代码），同时汇总攻击面线索、硬编码凭证与后端端点。

![静态安全审计与污点链路](docs/screenshots/audit.png)

### 4. Native `.so` 逆向分析
零落盘流式解析 ELF32/ELF64，检测 PIE / NX / RELRO / Stack Canary 等安全缓解、扫描 FindCrypt 加密常量（AES / SM4 / SHA / ChaCha20 / TEA / CRC32 等）、提取静态及 `JNI_OnLoad` 动态 JNI 绑定、内置 AArch64 / ARMv7 反汇编与伪 C 提升，并支持一键导出 IDA Python / Ghidra Python 符号同步脚本。

![Native .so 逆向与伪 C 提升](docs/screenshots/native.png)

---

## 核心功能

### 容器、清单与资源解析
- **高容错二进制解析**：零拷贝 `mmap` 读取 ZIP / APK，兼容伪加密标志、LFH/CD 不一致、重名 Entry 等非规范包体，并在诊断页显式报告 `anomalies[]` 与 `coverage_gaps[]`。
- **AndroidManifest.xml 还原**：内置 AOSP API 1–36 资源属性表，支持属性名被擦除时的还原，提取四大组件导出态、权限分级、DeepLink 路由与明文 XML。
- **现代 ARSC 与资源预览**：完整支持常规、`FLAG_SPARSE`（Android 12）、`FLAG_OFFSET16`（Android 13/14）及 `FLAG_COMPACT`（Android 15）格式；支持图片/9-Patch/文本/二进制 XML 预览与 `resources.arsc` 无损补丁。
- **APK 体积与 DEX 体检**：按类别、ABI、65K 方法水位与大文件排行分析体积结构；校验 DEX 头部的 Adler32 与 SHA-1 完整性。
- **v1 / v2 / v3 / v3.1 签名真验签**：解析 X.509 证书链并执行 1 MiB 分块摘要与 RSA / ECDSA 公钥验签。

### 反编译、索引与逆向辅助
- **Arena SSA 反编译器**：支持泛型与 Kotlin Metadata 解析、静态常量还原、Kotlin `$default` 掩码展开、协程状态机折叠选项、内部类合并与局部/参数变量命名推断，超复杂方法自动熔断降级至 Smali。
- **沙箱 Dalvik Micro-VM**：带步数/内存/递归熔断的纯函数求值沙箱，静态还原常见混淆字符串密文，并在反编译源码中以 `/* => "..." */` 内联注释呈现（`fe str --decrypt` / GUI 字符页）。
- **毫秒级 SQLite + FTS5 索引**：按 APK SHA-256 持久化存储，内置闲置 14 天自动清理与按 APK 定向清理缓存（清理索引时默认保留个人批注与重命名）；支持免建库直扫 XRef / CallGraph 以及文件名（`-f`）/ 全文件内容（`-a`）搜索。
- **协同批注与反混淆**：独立 `annotations.db` 与 `.fe-notes.json` 导入导出，CLI / MCP / GUI 实时互通；支持导入 ProGuard / R8 `mapping.txt` 及基于 `@SerializedName` / `TAG` / `SourceFile` 的语义反混淆。
- **离线加解密与解码工具箱**：内置 AES-128/192/256（CBC/ECB/CTR/CFB/OFB/GCM）、DES、3DES、RC4、XOR、自定义码表 Base64、Base32/58、JWT、Gzip/Zlib、Java `byte[]` 与时间戳解码。
- **Unity IL2CPP 支持**：纯 Rust 解析 `global-metadata.dat`，检索 C# 类型、方法、字符串字面量与命令常量。

### 安全审计、对比与工程闭环
- **深度 SAST + 污点引擎 + 自定义规则集**：支持通过 CLI（`fe rules ls / import / export / init / rm`）与桌面端审计页「规则管理」一键导入、导出（YAML / JSON）或编写自定义声明式规则，自动同步至 `~/.config/fe/rules/`（Windows 为 `%APPDATA%\FE\rules\`）并在 CLI、MCP 与 GUI 全端生效。
- **双版本 APK 静态 Diff**：对比新旧版本的清单、组件、DeepLink、类/方法变更、行级 Java Diff 及安全审计增量。
- **非破坏性改包、重打包与签名**：纯 Rust 实现明文 XML → 二进制 AXML 编译、`resources.arsc` 补丁、`.smali` → DEX 汇编、`zipalign` 对齐与 v1 + v2 签名（支持内置 Debug 密钥或自定义 JKS / PKCS#12 / PEM 证书，RSA 与 ECDSA P-256/P-384），绝不修改原始 APK。
- **多类别并行导出**：支持一键导出 Java 源码、Smali、静态资源、组件/结构索引、Native 信息、字符串表、安全审计报告及可导入 Android Studio 的 Gradle 工程。
- **开发者调试辅助**：按精确方法重载生成只读观测型 Frida 日志脚本（`fe trace`），并内置标准 ADB 助手（`fe adb devices / install / launch`）。

---

## 快速开始

### 环境要求

- **Rust**（1.85+，推荐通过 [rustup](https://rustup.rs/) 安装）
- **Node.js 18+**（仅构建桌面端 GUI 时需要；纯 CLI / MCP 构建无需 Node.js）

### 1. 构建与安装 CLI（macOS / Linux / Windows）

```sh
# 方式 A：使用内置脚本编译并安装全局 fe 命令
# macOS / Linux
./scripts/install-cli.sh

# Windows (PowerShell)
.\scripts\install-cli.ps1

# 方式 B：直接通过 Cargo 编译
cargo build --release --bin fe
./target/release/fe --help
```

开启 Shell 自动补全（支持 `zsh` / `bash` / `fish` / `powershell`）：

```sh
# Zsh
fe completions zsh > ~/.zfunc/_fe

# Bash
eval "$(fe completions bash)"

# Fish
fe completions fish > ~/.config/fish/completions/fe.fish

# PowerShell (Windows)
fe completions powershell | Out-String | Invoke-Expression
```

### 2. 构建桌面客户端（Tauri v2 原生应用）

```sh
# macOS（生成 dist/FE.app）
./scripts/build-desktop.sh
open dist/FE.app

# Windows PowerShell（生成 dist\FE-windows\FE-GUI.exe 与 fe.exe）
.\scripts\build-windows.ps1
```

也可以通过本地回环 HTTP 模式启动 Web 界面（仅监听 `127.0.0.1`）：

```sh
npm --prefix apps/gui install && npm --prefix apps/gui run build
./target/release/fe serve path/to/app.apk --dist apps/gui/dist
# 浏览器打开 http://127.0.0.1:39290
```

> 桌面端默认界面为简体中文，点击左侧栏最底部的 **`中文 / EN`** 按钮即可实时切换中英文并记住偏好。

---

## CLI 常用示例

CLI 默认输出结构化 JSON（便于脚本和 AI 解析），加 `-t`（或设置 `FE_FORMAT=text`）即可切换人类可读终端排版：

```sh
# 概览、体积、DEX 校验与签名验证
fe -t i app.apk                                     # APK / AAB / XAPK / DEX / 多 DEX 目录总览
fe -t size app.apk                                  # 体积占比、ABI 分布与 65K 方法水位
fe -t dd app.apk                                    # DEX 头结构与 Adler32/SHA-1 校验
fe -t sign app.apk                                  # v1/v2/v3 签名与公钥真验签
fe -t man app.apk -x                                # 还原明文 AndroidManifest.xml

# 反编译、搜索与 Micro-VM 字符串解密
fe -t dec app.apk com.example.MainActivity          # 反编译 Java 伪代码（含密文内联注释）
fe -t dis app.apk com.example.MainActivity#run -x   # 反汇编 Smali（附 16 位原始字节码）
fe -t str app.apk --decrypt                         # Micro-VM 静态求解混淆字符串密文
fe -t s app.apk "network_security" -f               # 按文件名瞬时搜索
fe -t s app.apk "api_secret" -a                     # 跨所有文件内容搜索（含二进制 XML/assets/.so/DEX）

# 深度安全审计、Native 与调试辅助
fe -t audit app.apk -s high -r                      # SAST + 跨方法污点流 + 攻击面 + 可达性
fe -t rules init / fe -t rules import my.yaml       # 生成示例模板或导入自定义 YAML/JSON 规则包
fe -t rules export -o team-rules.yaml               # 导出当前全部自定义 SAST 规则集
fe -t native app.apk -m libdemo.so -c JNI_OnLoad    # ARM64/ARMv7 伪 C 提升与 FindCrypt 扫描
fe -t native app.apk -m libdemo.so --export-ida out.py  # 导出 IDA / Ghidra 符号同步脚本
fe -t trace app.apk com.example.Auth#sign --stack   # 生成精确重载的只读观测型 Frida 日志脚本

# 导出、重打包与重签名
fe -t export app.apk -o ./out -g                    # 并行导出 Java + 资源 + Gradle 工程
fe -t repack app.apk -O ./patch -o patched.apk -s   # 编译补丁 XML/ARSC/Smali + zipalign + 签名
fe -t resign app.apk -o signed.apk --ks app.jks --ks-pass 123456
```

---

## MCP Server（AI Agent 集成）

FE 内置标准 JSON-RPC 2.0 stdio MCP 服务，暴露 **26 个逆向工具**：

```sh
fe mcp --apk /path/to/app.apk
```

可在支持 MCP 的客户端中配置如下：

```json
{
  "mcpServers": {
    "fe": {
      "command": "/path/to/fe",
      "args": ["mcp"]
    }
  }
}
```

可用工具包括：`fe_inspect`、`fe_intel`、`fe_manifest`、`fe_res`、`fe_sign`、`fe_size`、`fe_dexdump`、`fe_classes`、`fe_outline`、`fe_disasm`、`fe_decompile`、`fe_native`、`fe_native_disasm`、`fe_native_script`、`fe_il2cpp`、`fe_xref`、`fe_callgraph`、`fe_search`、`fe_hierarchy`、`fe_strings`、`fe_audit`、`fe_deobf`、`fe_diff`、`fe_annotate`、`fe_trace`、`fe_crypto`。

---

## 项目结构

```text
FE/
├── crates/
│   ├── android-framework-db/  # 编译期 AOSP API 1–36 资源与属性映射表
│   ├── apk-container/         # 零拷贝 ZIP/APK/AAB/XAPK/多 DEX 容器、签名验签、重打包与 JKS/PKCS12
│   ├── axml-arsc/             # AXML 解码/编译、现代 ARSC 解析与无损补丁
│   ├── dex-core/              # DEX 解析、Smali 反汇编/汇编、CFG、XRef、SAST、污点引擎与 Micro-VM
│   ├── decompiler/            # Arena SSA Java/Kotlin 反编译器与控制流结构化
│   ├── elf-meta/              # ELF32/64 解析、FindCrypt、ARM64/ARMv7 伪 C 与 IDA/Ghidra 脚本导出
│   ├── workspace-db/          # SQLite + FTS5 工作区索引、14 天缓存治理与独立批注库
│   ├── query-engine/          # 统一查询会话、审计/情报/导出/Diff/MCP/ADB/Trace 编排引擎
│   └── cli/                   # `fe` 命令行入口、回环 HTTP API（fe serve）与 4 种 Shell 补全
├── apps/
│   └── gui/                   # Tauri v2 + React + CodeMirror 6 桌面端（中英双语）
├── fixtures/                  # 纯 Rust 合成测试 APK / DEX / AXML / ARSC / ELF 夹具
├── scripts/                   # macOS / Windows 一键构建与 CLI 安装脚本
└── docs/                      # 架构文档、反编译器设计与界面截图
```

更多底层设计细节请参阅 [ARCHITECTURE.md](ARCHITECTURE.md) 与 [docs/decompiler.md](docs/decompiler.md)。

---

## 运行测试

```sh
# Rust 全工作区 Lint 与单元测试 / 集成测试
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 桌面端 GUI TypeScript 类型检查、单元测试与前端构建
npm --prefix apps/gui test
npm --prefix apps/gui run build
```

---

## 合规与免责声明

本项目仅供**授权范围内的移动应用安全审计、漏洞研究、软件质量分析、合规自查与逆向技术学习**使用。请严格遵守所在地区的法律法规及目标应用的授权协议，切勿将本工具用于任何未经授权的逆向、篡改或恶意用途。
