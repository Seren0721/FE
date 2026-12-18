# FE — 纯底层重构的只读 APK 二进制逆向与反编译引擎

> **阅读说明（已实现 vs 设计目标）**
>
> - **当前阶段**：阶段 0–4 全部核心链路已交付（Rust 全套静态逆向引擎 + AI CLI/MCP + Arena SSA 反编译器 + Tauri v2 / React 桌面 GUI）
> - **已实现**：
>   - `crates/apk-container`：零拷贝 `mmap` 容错 ZIP 容器（防炸弹、伪加密容错、LFH/CD 不一致容错、重名 Entry）、APK Signature v1/v2/v3/v3.1 解析与 Android 1MiB 分块 SHA-256 校验、纯 Rust X.509/PKCS#7 解析器
>   - `crates/android-framework-db`：编译期内置 AOSP `android.R`（API 1–36）属性与框架资源表
>   - `crates/axml-arsc`：容错 AXML（UTF-8/UTF-16、被抹空属性名按 Resource ID 恢复、未知 Chunk 跳过、XML 还原）、现代 ARSC（支持 Android 12 `FLAG_SPARSE`、Android 13/14 `FLAG_OFFSET16`、Android 15 `FLAG_COMPACT`、变长 `ResTable_config`、复杂 Bag 与单 Entry 故障隔离）、Manifest 语义与 DeepLink 抽取
>   - `crates/dex-core`：零拷贝 DEX 035–041 解析、MUTF-8、全指令集 Smali 反汇编（含 switch payload 与 try/catch）、基本块 CFG、Tier 1 线性 XRef 快扫
>   - `crates/elf-meta`：不落盘流式 ELF32/64 解析（ABI、PIE/NX/RELRO/Canary、`DT_NEEDED`、`JNI_OnLoad`、`Java_*` JNI 静态绑定反修饰与多编码字符串提取）
>   - `crates/workspace-db`：按 APK SHA-256 隔离的 SQLite + FTS5 持久化索引（`index.db`）与 AI/人类协同标注叠加层（`annotations.db`）
>   - `crates/decompiler`：局部连续 Arena 懒反编译器（支配树、自然循环、`if`/`else`/`while`/`switch`/`try-catch` 结构化、资源 ID 内联、重命名叠加、三级复杂度熔断降级 Smali）与 `docs/decompiler.md`
>   - `crates/query-engine` + `crates/cli`：15 条 `fe` 子命令（`inspect`/`manifest`/`res`/`sign`/`classes`/`outline`/`disasm`/`decompile`/`native`/`xref`/`callgraph`/`search`/`annotate`/`mcp`/`serve`）、输出预算溢出落盘与标准 stdio MCP Server
>   - `apps/gui`：Tauri v2（Rust 进程内直连 `query-engine`）+ React 19 + TypeScript + CodeMirror 6 桌面工作台（总览、Java/Smali/分屏/CFG 代码工作台、XRef/调用图、Manifest/ARSC、Native/签名、异常与缺口面板、`Cmd+K` 全局秒搜、一键复制 AI 上下文包）
>   - `fixtures/`：纯 Rust 合成合法/畸形/大包测试套件，不依赖任何外部工具、真机或商业 APK
> - **后续可演进方向**：Protobuf 编译资源（`resources.pb`）与多 Split-APK 联合加载、Kotlin `@Metadata` 协程/属性深度糖衣还原、Tauri 原生安装包跨平台签名发布。

---

## 1. 项目定位与已定决策

### 定位
**FE** 是一个从二进制格式层彻底重写的**只读 APK 静态逆向与反编译引擎**，单内核同时提供 **AI 友好 CLI / MCP Server** 与 **人类友好桌面 GUI**。

- **给谁用**：移动应用安全/合规审查工程师、APK 逆向分析人员，以及需要结构化、低 Token 消耗逆向底座的 AI Agent。
- **核心设计目标**：以单个纯 Rust 原生二进制提供覆盖容器、清单、资源、签名、反编译、交叉引用与安全审计的一体化静态工作台，强调低内存占用、高容错解析与确定性输出。
- **不是什么**：不是对外部命令行工具的包装壳；不是运行时进程注入/Hook/动态脱壳引擎。

### 已定决策（已确定，未经用户明确要求不得推翻）

- **已确定：项目名与主命令名** — 项目名 `FE`（Fuck Everything），CLI 二进制名 `fe`。
- **已确定：核心语言与构建形态** — **Rust**（Cargo Workspace，Edition 2024），编译为单静态原生二进制 `fe`，**零 JDK、零 Android SDK、零 Python、零外部逆向二进制依赖**。
- **已确定：底层解析全部自研** — 容错 ZIP / Split-APK 容器、AXML 二进制 XML、现代 ARSC（含 Android 12–15 `FLAG_SPARSE` / `FLAG_OFFSET16` / `FLAG_COMPACT`）与 Proto XML、编译期内置 AOSP `android.R`（API 1–36）表、APK Signature v1/v2/v3/v3.1、DEX 035–041 解析与 Smali/CFG、流式 ELF（`.so`）元数据/JNI/字符串解析、按需 SSA 反编译器均由 Rust 原生实现。
- **已确定：内存与速度架构** — 采用 **Zero-Copy `mmap` + 紧凑整数句柄（SoA）+ 两级分离引擎**：
  - Tier 1（Rayon 并行流式索引器）：线性扫描 DEX 表与指令引用，构建持久化索引后即释放缓冲，禁止全包 IR/AST 常驻内存；
  - Tier 2（局部 Bump Arena 懒反编译）：仅在查询指定类/方法时于独立 Arena 内执行反编译，结束后整块释放，并内置单方法复杂度熔断降级机制。
- **已确定：持久化索引与标注存储** — 嵌入式 **SQLite + FTS5**（`rusqlite` bundled 静态链接，避免 Windows/Linux 系统库差异），按 APK `SHA-256` 隔离缓存（默认 `~/.cache/fe/workspaces/<sha256>/`，支持 `--cache-dir` / `FE_CACHE_DIR` 覆盖）。
- **已确定：AI 接口形态** — CLI 默认输出带版本契约的确定性 JSON（可选 `--format text|jsonl`），内置输出字节/条数预算保护与内容寻址溢出文件，并由同一二进制提供标准 stdio MCP Server（`fe mcp`）。
- **已确定：人类 GUI 形态** — **Tauri v2 + React 19 + TypeScript + Tailwind CSS + CodeMirror 6**，Rust 后端进程内直接调用 `query-engine` crate（禁止 GUI 通过子进程拼接 CLI 文本），与 CLI 共享同一 SQLite 索引和协同标注库。
- **已确定：跨平台目标** — macOS（Apple Silicon / Intel）、Windows x64、Linux x86_64。
- **已确定：测试自治原则** — 全部自动化测试基于 `fixtures/` 中由 Rust 代码动态拼装的合成合法 APK/DEX 及畸形边界样本，**严禁依赖真机、第三方网络服务、外部逆向工具或闭源商业 APK**。

---

## 2. 非目标 ⭐

以下边界全程生效，AI 与开发会话不得越界加戏：

1. **不包装、不调用任何外部逆向二进制**：严禁在运行时 `exec` 调用 `jadx`、`apktool`、`aapt`、`aapt2`、`dexdump`、`apksigner`、`apkanalyzer`、`strings`、`readelf` 等外部命令，不引入 JDK 或 Android SDK 依赖。
2. **不做 APK 修改、重打包、补丁与重签名**：FE 对输入 APK/APKS/XAPK 严格**只读**；所有重命名、注释、标签等变更仅写入外部 `annotations` 叠加表，绝不回写目标安装包。
3. **不自研 Frida 类动态进程注入、运行时 Hook、内存修改或脱壳引擎**：不实现 `ptrace`/Zygote 注入、Inline Hook、运行时内存读写、运行期 DEX 脱壳或抗检测/SSL Pinning/Root/DRM 绕过逻辑。（若未来需要动态视角，仅作为独立只读观测适配器，导入 Android 官方调试/性能接口或外部测试沙箱产出的只读日志，与静态符号做关联展示。）
4. **不做原生 `.so` 的机器码 C/C++ 反编译器**：`.so` 支持范围严格限定为流式 ELF 元数据、节区、导入/导出符号、`JNI_OnLoad` 与 `Java_*` 静态 JNI 映射、ASCII/UTF-8/UTF-16 字符串及安全编译标志（PIE/RELRO/NX/Canary），不替代 Ghidra/IDA。
5. **不内置 LLM 客户端与模型凭证管理**：FE 是纯粹的逆向分析与查询底座，不负责调大模型、不管理 API Key，由外部 Agent、CLI 用户或 MCP 客户端编排推理。
6. **不把全量反编译结果或全包对象图常驻内存**：严禁在打开 APK 时全量反编译所有类，严禁把所有方法的 IR/AST 留在进程堆中。
7. **不把 GUI 前端状态或散落解包目录作为权威状态源**：禁止类似 `apktool` 默认向磁盘铺出数万碎文件的模式；所有持久化索引与标注状态统一归口 `workspace-db`。

---

## 3. 核心原则

### 3.1 状态权威归属
- **不可变事实源**：输入 APK/Split-APK 文件及其 `SHA-256` 校验值。每次挂载工作区先校验样本大小与哈希。
- **唯一持久化权威状态源**：`workspace-db` 管理的 `index.db`（可重建的解析/XRef/FTS5/反编译缓存）与 `annotations.db`（用户与 AI 的重命名、注释、标签、书签，不随缓存清理误删）。
- **无状态纯计算内核**：`apk-container`、`android-framework-db`、`axml-arsc`、`dex-core`、`decompiler`、`elf-meta` 只做确定性二进制读取与变换，不持有全局单例状态，不直接读写 SQLite。
- **唯一查询与预算入口**：`query-engine` 统一承载符号解析、渐进式披露、分页、输出字节预算、覆盖缺口汇总与标注合并；CLI、MCP 与 GUI 均只调用 `query-engine`，禁止绕过它直接写 SQL 或拼装业务规则。

### 3.2 容错解析与覆盖诚实度（根治 `apktool` 解析不全）
- **对齐 Android 运行时宽容语义**：
  - ZIP 解析以 Central Directory 偏移为准，兼容伪加密标记与重名 Entry，同时保留冲突审计；
  - AXML 属性解析坚持 **Resource ID 优先 + 内置 AOSP API 1–36 表兜底**，字符串池属性名被抹空仍可完整还原；
  - ARSC 完整兼容 Android 12–15 `FLAG_SPARSE` / `FLAG_OFFSET16` / `FLAG_COMPACT` 与变长 `ResTable_config`；
  - 同步支持 Split APK（`base.apk` + `config.*.apk` / `.apks` / `.xapk`）联合逻辑视图。
- **Chunk / Entry 级故障隔离**：单个损坏的 Chunk、资源条目、XML 节点、类或方法绝不导致整个 APK 解析中止；解析器安全跳过并保留原始偏移与片段，继续完成其余部分。
- **覆盖诚实度不变量（未见不代表不存在）**：
  - 所有偏离规范但已容错恢复的结构写入 `anomalies[]`（含 `location`、`offset`、`kind`、`recovery`）；
  - 所有解析失败、加固壳占位、DEX 缺失、反编译复杂度熔断降级均写入 `coverage_gaps[]`；绝不静默返回空列表误导人工或 AI 得出错误结论。

### 3.3 性能与内存不变量（根治 `jadx` 慢且吃内存）
- **Tier 1 流式索引**：单 DEX 解析完即落盘并释放临时缓冲，峰值内存受严格上界约束（目标 100MB MultiDEX APK 索引峰值 < 200MB RSS、耗时 1–3 秒）。
- **Tier 2 局部 Arena 懒反编译**：按类/按方法在局部 Bump Arena 内执行 IR → SSA → 结构化 → Java/Kotlin 伪代码生成，返回即销毁 Arena。
- **复杂度熔断器**：单方法配置硬上限（最大基本块数 / 最大 IR 指令数 / 单方法耗时）；触发熔断时自动降级输出带结构注释的 Smali + CFG，并写入 `coverage_gaps[]`。

### 3.4 统一符号地址与输出契约
- **Canonical Symbol ID**：
  - `apk:<sha256_prefix16>`
  - `file:<zip_member_path>`
  - `class:<pkg.Outer$Inner>`
  - `method:<pkg.Class>#<name>(<ParamTypes>):<ReturnType>`
  - `field:<pkg.Class>#<name>:<Type>`
  - `res:0x<8_hex_digits>`
  - `so:<zip_member_path>!<symbol_name>`
- **统一 JSON Envelope**：所有 CLI JSON 与 MCP 工具返回统一顶层结构：
  ```json
  {
    "schema_version": "1.0",
    "command": "outline",
    "apk_sha256": "...",
    "partial": false,
    "next_cursor": null,
    "full_result_path": null,
    "data": {},
    "anomalies": [],
    "coverage_gaps": [],
    "stats": { "elapsed_ms": 12, "cache_hit": true }
  }
  ```
- **输出预算保护**：当序列化结果超过 `--max-bytes`（默认适合 AI 上下文，如 32KiB；MCP 默认 16KiB）时，完整内容以内容寻址文件写入工作区 `spills/<sha256>.json`（权限 `0600`），在线返回 `partial: true`、`full_result_path`、分页 `next_cursor` 与受控预览。
- **确定性退出码**：`0` 成功、`2` 参数/用法错误、`3` 输入不可读或致命损坏、`4` 目标符号/资源/成员不存在、`5` 内部错误或硬资源预算耗尽。

### 3.5 安全与输入防御默认
- 防 ZIP 炸弹：强制单成员解压上限、总解压上限与异常压缩比检测；
- 拒绝路径穿越（`..`、绝对路径）与符号链接解压/写入；
- 工作区与缓存目录使用最小权限（`0700` / `0600`）；
- 无遥测、无隐藏外联，所有分析完全离线在本机完成。

---

## 4. 总体架构

### 4.1 模块图

```text
   +-----------------------------------+    +-----------------------------------+
   |      crates/cli (fe + fe mcp)     |    |    apps/gui (Tauri v2 + React)    |
   |  JSON/Text CLI · Output Budget    |    |  Overview · Code/Smali/CFG Split  |
   |  Stdio MCP Server · AI Budgets    |    |  XRefs · CallGraph · Anomaly View |
   +-----------------+-----------------+    +-----------------+-----------------+
                     |                                        |
                     +-------------------+--------------------+
                                         v
   +----------------------------------------------------------------------------+
   |                           crates/query-engine                              |
   |  Canonical ID Resolver · Progressive Disclosure · Pagination · Spill Guard |
   |  Annotation Merger · Coverage Gap Aggregator · AI Context Pack Builder     |
   +-------------------------------------+--------------------------------------+
                                         |
                     +-------------------+--------------------+
                     v                                        v
   +-----------------------------------+    +-----------------------------------+
   |       crates/workspace-db         |    |        crates/decompiler          |
   |  SQLite + FTS5 (index.db)         |    |  Per-Class Bump Arena (Tier 2)    |
   |  Classes/Methods/XRefs/CallGraph  |    |  CFG -> SSA IR -> Type Infer      |
   |  Shared Overlay (annotations.db)  |    |  Structuring -> Java/Kotlin Emit  |
   +-----------------+-----------------+    +-----------------+-----------------+
                     |                                        |
        +------------+------------+--------------+------------+
        v                         v              v            v
   +---------------+      +---------------+  +-----------+  +------------+
   | apk-container |      |   axml-arsc   |  | dex-core  |  |  elf-meta  |
   | Tolerant ZIP  |      | AXML / ARSC   |  | DEX 35-41 |  | Stream ELF |
   | Split APK     |      | Proto XML     |  | MUTF-8    |  | Symbols    |
   | Sig v1/v2/v3  |      | (uses fw-db)  |  | Smali/CFG |  | JNI/Strings|
   +---------------+      +-------+-------+  +-----------+  +------------+
                                  |
                                  v
                       +---------------------+
                       | android-framework-db|
                       | Embedded AOSP R.*   |
                       | API 1-36 Attr Table |
                       +---------------------+
```

### 4.2 模块职责一览

| 模块路径 | 一句话职责 |
|---|---|
| `crates/apk-container` | 容错 ZIP / Split-APK 只读容器、防炸弹守卫、APK Signature v1/v2/v3/v3.1 校验与容器异常诊断。 |
| `crates/android-framework-db` | 编译期内置 AOSP `android.R`（API 1–36）资源 ID、属性名与位标志格式表，彻底消除外部 framework APK 依赖。 |
| `crates/axml-arsc` | 容错 AXML 解码、现代 ARSC（含 `SPARSE`/`OFFSET16`/`COMPACT`）与 Proto XML 解码、组件导出态与 DeepLink 抽取。 |
| `crates/dex-core` | 零拷贝 MultiDEX（035–041）解析、MUTF-8 解码、全指令 Smali 反汇编、CFG 构建、线性指令快扫（XRef 提取）与 Kotlin `@Metadata` 解析。 |
| `crates/decompiler` | 基于局部 Bump Arena 的按类/按方法懒反编译引擎（CFG → SSA IR → 类型推导 → 控制流结构化 → Java/Kotlin 伪代码 + 资源内联 + 复杂度熔断）。 |
| `crates/elf-meta` | 不落盘流式 ELF（`.so`）解析：ABI、导出/导入符号、`JNI_OnLoad` 与 `Java_*` JNI 绑定、多编码字符串与安全编译选项。 |
| `crates/workspace-db` | 按 APK SHA-256 隔离的 SQLite + FTS5 持久化索引（符号、XRef、调用图、全文检索、反编译缓存）与 AI/人类共享标注表。 |
| `crates/query-engine` | 统一查询编排、Canonical Symbol ID 解析、渐进式摘要/骨架/详文输出、分页与字节预算溢出控制、异常/缺口聚合。 |
| `crates/cli` | 单二进制 `fe` 命令行入口（JSON/Text 输出）、`fe mcp` 标准 stdio MCP Server 与本地回环 HTTP 服务（`fe serve`）。 |
| `apps/gui` | Tauri v2 + React/TS + CodeMirror 6 桌面工作台，进程内直连 `query-engine`，提供代码/Smali/CFG 三联视图、XRef、调用图、异常检视与协同标注。 |
| `fixtures/` | 纯 Rust 代码生成的合成测试样本构建器（合法 APK/DEX/AXML/ARSC/ELF 与各类畸形边界构造）。 |

### 4.3 目录结构约定

```text
FE/
├── ARCHITECTURE.md
├── Cargo.toml                  # Rust Workspace 定义（阶段 1 创建）
├── docs/                       # 子系统设计文档（每大能力/大重构同步交付）
├── crates/
│   ├── apk-container/
│   ├── android-framework-db/
│   ├── axml-arsc/
│   ├── dex-core/
│   ├── decompiler/
│   ├── elf-meta/
│   ├── workspace-db/
│   ├── query-engine/
│   └── cli/
├── apps/
│   └── gui/                    # Tauri v2 + React/TS 桌面端（阶段 4 创建）
└── fixtures/                   # 合成 APK/DEX/AXML/ARSC/ELF 构造测试库
```

### 4.4 CLI 命令面与渐进披露层级

| `fe` 子命令 | 核心职责 | 渐进披露层级 |
|---|---|---|
| `fe inspect <apk>` | 包基础信息、SDK、DEX 与组件摘要 | L0（~500 token 全景画像 + 异常/缺口） |
| `fe manifest <apk> [--xml\|--components\|--deeplinks]` | Manifest 结构、导出组件、DeepLink 与明文 XML | L1/L2（结构化 JSON 或完整还原 XML） |
| `fe res <apk> [--id\|--search\|--file]` | ARSC 资源表查询、多语言值与二进制 XML 还原 | L1/L2（ID 反查、多语言值、`res/xml/*` 还原） |
| `fe sign <apk>` | APK Signature v1/v2/v3/v3.1 分块摘要与证书验签 | L1（签名方案校验与证书指纹） |
| `fe classes <apk> [--pkg\|--super\|--limit\|--cursor]` | 按包/父类/接口/DEX 分页列出 DEX 类 | L1（分页类列表 + DEX 归属） |
| `fe outline <apk> <class_id>` | 轻量类骨架摘要（省 Token） | L2（仅类骨架：字段/方法签名/注解） |
| `fe disasm <apk> <method_or_class_id> [--cfg]` | 按方法/按类精准 Smali 反汇编与 CFG | L3（Smali + 16 位原始字节码 + CFG） |
| `fe decompile <apk> <class_or_method_id>` | Arena SSA 懒反编译 Java 伪代码 | L3（懒反编译 + 资源内联 + 熔断降级） |
| `fe xref <apk> --to <canonical_id\|string>` | 全量交叉引用查询（支持免建库直扫） | L1（调用者/被调用者/字段/字符串/资源/JNI 引用） |
| `fe callgraph <apk> --from <method_id> --depth N` | 有界方法调用子图 | L1（上游调用者 / 下游被调用链） |
| `fe search <apk> <query> [--scope ...]` | FTS5 全文检索、文件名搜索与全文件内容搜索 | L1（毫秒级跨符号/字符串/XML/SO 检索） |
| `fe native <apk> [--member ... --strings --funcs -c]` | 流式 ELF、FindCrypt、ARM64/ARMv7 伪 C 与脚本导出 | L1/L2（ELF 元数据、JNI 映射与反编译） |
| `fe audit <apk>` / `fe rules` | SAST、跨方法污点流与自定义 YAML/JSON 规则管理 | L1/L2（带可达性分级的安全审计） |
| `fe annotate <apk> rename\|comment\|tag\|list ...` | AI ↔ 人类协同标注 | 读写 `annotations.db` |
| `fe mcp [--apk <apk>]` | 标准 stdio MCP Server（26 个工具） | 直接接入任意 MCP 客户端 |

---

## 5. 分阶段计划

### Phase 1：最薄垂直切片（Vertical Slice）
- **交付物**：
  - Cargo Workspace 骨架 + `fixtures/` 合成 APK/AXML/DEX 生成器；
  - `apk-container`（容错 ZIP 基础读、SHA-256、防炸弹限额、基础异常诊断）；
  - `axml-arsc`（基础 AXML 解码：`AndroidManifest.xml` 包名、版本、SDK、权限、组件导出态、DeepLink）；
  - `dex-core`（Zero-copy DEX 035–041 头、MUTF-8 字符串池、类型/原型/字段/方法/类定义表）；
  - `query-engine`（统一 JSON Envelope + Canonical ID + 分页基础）+ `cli`（`fe inspect`、`fe manifest`、`fe classes`、`fe outline`）。
- **完成门**：端到端 CLI 在合成合法 APK 与基础畸形 APK 上全绿通过，支持 JSON/Text 双格式输出。

### Phase 2：静态底座完备化
按独立自洽 commit 逐项交付（每项自带合成单元测试 + 畸形用例）：
1. `android-framework-db` + `axml-arsc` 完备化：Resource ID 优先解析、内置 AOSP API 1–36 属性表、抹空属性名恢复、完整 XML 文本还原、`res/xml/*` 解码。
2. `axml-arsc` 现代 ARSC 与 Proto XML：`FLAG_SPARSE`、`FLAG_OFFSET16`、`FLAG_COMPACT`、变长 `ResTable_config`、多语言 label 解析、Entry 级故障隔离、Split-APK 联合资源解析。
3. `apk-container` 签名校验：APK Signature Scheme v1/v2/v3/v3.1 解析与密码学验证（`fe sign`）。
4. `dex-core` 反汇编与控制流：全 Dalvik 指令集 Smali 反汇编、try-catch 异常边、基本块 CFG、Kotlin `@Metadata` 辅助解码、线性指令快扫 XRef 提取（`fe disasm`）。
5. `elf-meta`：流式 `.so` 解析（ABI、节区、导出/导入符号、`JNI_OnLoad`、`Java_*` 静态绑定、多编码字符串、安全标记，`fe native`）。
6. `workspace-db` + `query-engine` 索引化：Rayon 并行 Tier 1 流式索引写入 SQLite + FTS5、`fe xref`、`fe callgraph`、`fe search`、100MB 合成多 DEX 内存与耗时基准测试。
7. AI 交互完备化：输出字节预算与内容寻址溢出文件、`annotations.db` 协同标注（`fe annotate`）、`fe mcp` stdio MCP Server。

### Phase 3：核心反编译引擎后置攻坚
全部基础设施、XRef、资源解析与测试框架就位后，集中攻克 `crates/decompiler`（同 commit 交付 `docs/decompiler.md`）：
1. 局部 Bump Arena 生命周期与单方法复杂度熔断框架（熔断即降级 Smali + CFG）。
2. Dalvik 寄存器 CFG → SSA IR 构造（Dominator Tree、Phi 节点、死代码消除、常量/复制传播）。
3. 静态类型推导（原始类型/引用类型/数组/泛型签名融合、空值与 `0x7f` 资源 ID 识别）。
4. 控制流结构化（`if`/`else if`/`else`、短路逻辑 `&&`/`||`、`while`/`for`/`do-while`、`packed/sparse-switch`、`try-catch-finally`、`synchronized`）。
5. 表达式化与 Java/Kotlin 语法还原（构造器、内部类/匿名类、枚举、Lambda/MethodHandle、Kotlin 属性/空安全/协程状态机提示、资源 ID 内联注释与用户/AI 重命名叠加）。
6. 差分回归测试集：覆盖全部控制流、异常、泛型、混淆与熔断边界。

### Phase 4：人类 GUI、重构与性能打磨
1. 视增量演化情况先做一次集中重构，统一 `query-engine` 上下文与诊断模型。
2. 搭建 `apps/gui`（Tauri v2 + React 19 + TS + CodeMirror 6），进程内直连 `query-engine`：
   - 总览仪表盘（基础信息、签名、权限、导出组件/DeepLink、Native 矩阵）；
   - 虚拟化树 + Java / Smali / CFG 三联同步代码视图；
   - XRef 面板、局部调用图可视化、全局 `Cmd+K` FTS5 秒搜；
   - Manifest/资源/XML 检视器 + 容器与解析异常（`anomalies` / `coverage_gaps`）专页；
   - 实时双向同步 `annotations.db` + 一键导出 AI 上下文包。
3. 针对 100MB+ MultiDEX 大包执行内存峰值、冷索引耗时与 GUI 滚动帧率压测调优，更新本文档的「已实现 vs 设计目标」。

---

## 6. MVP 验收标准 + 第一个开发闭环

### MVP 验收标准（Phase 1–3 完成，CLI/MCP 可正式投入实战）
- [x] **零外部依赖**：单静态二进制 `fe` 在无 JDK、无 Android SDK、无 `jadx`/`apktool`/`aapt2`/`dexdump`/`apksigner` 的干净环境直接运行。
- [x] **完整静态替代**：覆盖 `inspect`、`manifest`（含 DeepLink/导出态/XML 还原）、`res`（含现代 ARSC 标志）、`sign`（v1/v2/v3）、`classes`、`outline`、`disasm`（Smali + CFG）、`decompile`（按类/按方法懒反编译 + 资源内联）、`xref`、`callgraph`、`search`、`native`（ELF/JNI/字符串）、`annotate`、`mcp`。
- [x] **根治 `apktool` 痛点**：合成畸形用例全绿——伪加密 ZIP、LFH/CD 不一致、抹空属性名的 AXML、未知扩展 Chunk、Android 12–15 `FLAG_SPARSE`/`FLAG_OFFSET16`/`FLAG_COMPACT` ARSC、损坏单 Entry 均能容错恢复并输出结构化 `anomalies[]`。
- [x] **根治 `jadx` 痛点**：Tier 1 Rayon 并行流式索引 + SQLite 缓存温启动毫秒级返回；Tier 2 单方法连续 Arena 懒反编译结束即 O(1) 释放；超复杂单方法触发三级熔断降级 Smali 而不崩溃。
- [x] **AI 友好契约**：所有子命令支持稳定 JSON Envelope、Canonical ID、分页、`--max-bytes` 自动溢出落盘与 `coverage_gaps` 诚实报告；`fe mcp` 可被标准 MCP 客户端直接调用。
- [x] **测试全自治**：`cargo test --workspace` 100% 通过，不依赖任何外部工具、真机或网络。

### 第一个开发闭环（Phase 1 垂直切片边界）

**包含什么**：
1. 初始化 Git 仓库与 Cargo Workspace（`apk-container`、`axml-arsc`、`dex-core`、`query-engine`、`cli`、`fixtures`）。
2. `fixtures` 提供纯 Rust 合成构造器，可生成：最小合法 APK（含二进制 `AndroidManifest.xml` 与 `classes.dex`）+ 至少 3 类边界/畸形 APK（伪加密 ZIP、未知 AXML Chunk、MultiDEX）。
3. `apk-container` 实现容错 ZIP 读取、SHA-256、防炸弹校验与异常记录。
4. `axml-arsc` 实现基础 AXML 事件流解码与 `AndroidManifest.xml` 元信息/权限/组件导出态/DeepLink 提取。
5. `dex-core` 实现零拷贝 DEX 035–041 头、MUTF-8 字符串、类型、原型、字段、方法、类定义表解析。
6. `cli` 打通 `fe inspect <apk>`、`fe manifest <apk>`、`fe classes <apk>`、`fe outline <apk> <class_id>` 四条命令，输出规范 JSON Envelope 与 Text 视图。
7. 配套 4+ 组单元测试与 CLI 集成测试，全部绿灯。

**明确先不要接什么（防越界）**：
- **先不要接** `apps/gui`（Tauri / React 前端任何代码）；
- **先不要写** `decompiler`（SSA IR / Java 反编译）和完整 Dalvik 指令反汇编（Smali/CFG）；
- **先不要接** `workspace-db`（SQLite / FTS5 / 标注持久化）；
- **先不要接** `fe mcp` Server 与 `elf-meta`（`.so` 解析）；
- **先不要做** 完整 `resources.arsc` 现代压缩标志与 APK Signature v1/v2/v3 密码学校验。
