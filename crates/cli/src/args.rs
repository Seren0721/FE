//! CLI command, subcommand, and argument definitions (`clap`).

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum OutputFormat {
    Json,
    Text,
}

const AFTER_HELP: &str = "\
快捷示例 (加 -t 输出人类可读文本，缺省输出结构化 JSON 供 AI/脚本解析，也可设 FE_FORMAT=text):
  fe -t i app.apk                                查看 APK / AAB / XAPK / DEX / 插件 JAR / 多 DEX 目录总览
  fe -t size app.apk                             APK 体积占比、ABI 分布与 65K 水位
  fe -t dd app.apk                               DEX 头结构与 Adler32/SHA-1 完整性校验
  fe -t sign app.apk                             v1/v2/v3 签名与 RSA/ECDSA 公钥真验签
  fe -t man app.apk -x                           还原明文 AndroidManifest.xml
  fe -t cls app.apk -f Main                      按类名关键字快速筛选 (-f 为 -q/--query 同义别名)
  fe -t dec app.apk com.foo.A com.foo.B#run      单类或批量反编译 Java 伪代码 (兼容 .apk 与插件 .jar)
  fe -t dis app.apk com.foo.Main#run -x          反汇编 Smali 并显示 16 位原始字节码
  fe -t xref app.apk --to @xml/provider_paths    资源/方法交叉引用 (覆盖 DEX + 插件 DEX + Manifest + res XML)
  fe -t native app.apk -m libdemo.so --export-ida out.py  Native 加密常量/动态 JNI 导出 IDA/Ghidra 脚本
  fe -t str app.apk --decrypt                    沙箱 Dalvik Micro-VM 静态求解混淆字符串密文
  fe -t s app.apk 'file_paths' -f                瞬时搜索 APK 内所有文件名与路径 (-s files)
  fe -t s app.apk 'secret_key' -a                跨所有文件内容搜索 (XML/assets/.so/DEX/插件 DEX)
  fe -t audit app.apk -s high -r                 深度审计 (SAST + 污点流 + 跨组件攻击链 + 插件穿透)
  fe -t audit app.apk --rules ./my-rules.yaml    加载自定义 JSON/YAML 声明式审计规则 (--init-rules 生成模板)
  fe -t rules ls / import / export               查看、导入或导出自定义 SAST 规则集 (.yaml / .json)
  fe -t trace app.apk com.foo.Bar#sign --stack   生成精确重载的只读观测型 Frida 日志脚本
  fe -t adb devices                              标准 ADB 助手 (devices / install / launch 调试验证)
  fe -t export app.apk -o ./out -g               导出 Java 源码 (含插件 DEX) + 资源 + Gradle 工程
  fe -t repack app.apk -O ./patch -o new.apk -s  重打包 (自动编 XML/ARSC/Smali + zipalign + 签名)
  fe -t resign app.apk -o s.apk --ks app.jks --ks-pass 123456  使用 JKS/PKCS12 (RSA/EC) 重签名
  fe -t cache ls / fe -t cache prune             管理本地缓存索引 (14 天自动清理) 与最近打开项目
  fe -t decode 'SGVsbG8='                        离线多格式智能解码 (支持 stdin 传入 '-')
  fe completions zsh > ~/.zfunc/_fe              macOS/Linux 补全 (zsh | bash | fish)
  fe completions powershell | Out-String | Invoke-Expression   Windows PowerShell 补全";

#[derive(Debug, Parser)]
#[command(
    name = "fe",
    version,
    about = "FE — 纯 Rust Android APK 逆向、反编译、资源编译、重打包签名与安全审计引擎 (CLI + MCP + GUI)",
    after_help = AFTER_HELP
)]
pub(crate) struct Cli {
    /// 以人类可读文本格式输出 (简写，等价 --format text；也支持环境变量 FE_FORMAT=text)
    #[arg(short = 't', long = "text", global = true, default_value_t = false)]
    pub(crate) text: bool,

    /// 输出格式: json (默认，适合 AI/脚本) | text (终端阅读)
    #[arg(long, global = true, value_enum)]
    pub(crate) format: Option<OutputFormat>,

    /// 格式化缩进输出 JSON (Pretty-print JSON)
    #[arg(long, global = true, default_value_t = false)]
    pub(crate) pretty: bool,

    /// JSON 输出最大字节预算，超出自动落盘到 spill 文件 (AI 上下文保护)
    #[arg(long, global = true)]
    pub(crate) max_bytes: Option<usize>,

    /// 超出 --max-bytes 时 spill 文件的存放目录
    #[arg(long, global = true)]
    pub(crate) spill_dir: Option<PathBuf>,

    /// 自定义工作区 SQLite 索引与批注缓存目录 (macOS/Linux 默认 ~/.cache/fe/workspaces，Windows 默认 %LOCALAPPDATA%\FE\workspaces)
    #[arg(long, global = true)]
    pub(crate) cache_dir: Option<PathBuf>,

    /// 临时无落盘模式：本次分析使用独立临时目录并在退出后自动清理 (不写入本地缓存目录)
    #[arg(long = "no-cache", alias = "ephemeral", global = true, default_value_t = false)]
    pub(crate) no_cache: bool,

    /// 限制最大并发工作线程数 (也可设环境变量 FE_JOBS；避免多 Agent 并发打满 CPU)
    #[arg(short = 'j', long = "jobs", global = true)]
    pub(crate) jobs: Option<usize>,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    // ── 1. 概览、容器与二进制检查 ──
    /// [概览] L0 摘要总览 (包名/版本/SDK/DEX 与内置插件 JAR/Native 架构/畸形异常)
    #[command(visible_alias = "i")]
    Inspect {
        /// APK / AAB / XAPK / AAR / DEX 插件 JAR / 单 DEX 文件或脱壳多 DEX 目录路径
        apk: PathBuf,
    },
    /// [概览] 解析二进制 AndroidManifest.xml (结构/组件导出/DeepLink/明文 XML)
    #[command(visible_alias = "man")]
    Manifest {
        /// APK 文件路径
        apk: PathBuf,
        /// 还原可读 XML 文本
        #[arg(short = 'x', long, conflicts_with_all = ["components", "deeplinks", "compact"])]
        xml: bool,
        /// 仅返回四大组件及导出状态摘要
        #[arg(short = 'c', long, conflicts_with_all = ["xml", "deeplinks"])]
        components: bool,
        /// 紧凑组件模式：省略冗长 intent-filter 明细（与 -c 搭配避免大包触发 JSON spill）
        #[arg(long, default_value_t = false, conflicts_with_all = ["xml", "deeplinks"])]
        compact: bool,
        /// 仅返回 DeepLink 路由列表
        #[arg(short = 'd', long, conflicts_with_all = ["xml", "components", "compact"])]
        deeplinks: bool,
    },
    /// [概览] APK 体积与结构分析 (替代 apkanalyzer：分类占比/ABI/65K 水位/大文件)
    Size {
        /// APK / AAB / XAPK 文件路径
        apk: PathBuf,
    },
    /// [概览] DEX 头结构与完整性校验 (替代 dexdump：Adler32 + SHA-1 真校验)
    #[command(visible_alias = "dd")]
    Dexdump {
        /// APK 或独立 `.dex` 文件路径
        apk: PathBuf,
        /// 仅查看指定 DEX (如 classes2.dex)
        #[arg(short = 'd', long)]
        dex: Option<String>,
    },
    /// [概览] 签名校验 (替代 apksigner verify：v1/v2/v3/v3.1 分块摘要 + RSA/ECDSA 公钥真验签)
    Sign {
        /// APK 文件路径
        apk: PathBuf,
    },
    /// [概览] 查询 resources.arsc 或解码 res/ 下二进制 XML 与资源预览
    Res {
        /// APK 文件路径
        apk: PathBuf,
        /// 十六进制资源 ID (如 0x7f010000)
        #[arg(short = 'i', long)]
        id: Option<String>,
        /// 按资源名或值搜索
        #[arg(short = 'q', long)]
        search: Option<String>,
        /// 按资源类型过滤 (string/xml/bool/integer/style)
        #[arg(short = 'T', long = "type")]
        res_type: Option<String>,
        /// 直接解码指定资源文件 (如 res/xml/network_security_config.xml)
        #[arg(short = 'f', long)]
        file: Option<String>,
        /// 最大返回条数
        #[arg(short = 'n', long, default_value_t = 200)]
        limit: usize,
    },
    /// [概览] 解析与逆向 Native `.so` (ELF 加固/FindCrypt 加密常量/动态 JNI/ARM64·ARMv7 伪 C/IDA·Ghidra 脚本导出)
    Native {
        /// APK 文件路径
        apk: PathBuf,
        /// 指定单个 `.so` 路径或文件名 (如 lib/arm64-v8a/libdemo.so 或 libdemo.so)
        #[arg(short = 'm', long)]
        member: Option<String>,
        /// 提取所选 `.so` 中的可读字符串
        #[arg(short = 's', long, default_value_t = false)]
        strings: bool,
        /// 列出函数表并自动从 JNI_OnLoad 提取 RegisterNatives 动态 JNI 绑定
        #[arg(short = 'f', long, default_value_t = false)]
        funcs: bool,
        /// 反汇编指定函数 (符号名/子串/十六进制地址，如 JNI_OnLoad 或 0x1234)
        #[arg(short = 'd', long)]
        disasm: Option<String>,
        /// 反编译指定函数为伪 C 代码 (内置纯 Rust 提升，配合 --external-decomp 可调用 rizin/r2)
        #[arg(short = 'c', long = "pseudo-c")]
        pseudo_c: Option<String>,
        /// 反汇编/伪 C 文本输出中附带基本块控制流图 (CFG)
        #[arg(long, default_value_t = false)]
        cfg: bool,
        /// 单函数最大解码指令数 (默认 512，上限 4096)
        #[arg(long = "max-insns", default_value_t = 512)]
        max_insns: usize,
        /// 优先尝试本机已安装的 rizin/r2ghidra 生成外部伪 C (未安装时自动回退内置引擎)
        #[arg(long = "external-decomp", default_value_t = false)]
        external_decomp: bool,
        /// 导出 IDA Python 符号/加密常量同步脚本 (填 `-` 输出到终端或填写 .py 路径)
        #[arg(long = "export-ida")]
        export_ida: Option<PathBuf>,
        /// 导出 Ghidra Python 符号/加密常量同步脚本 (填 `-` 输出到终端或填写 .py 路径)
        #[arg(long = "export-ghidra")]
        export_ghidra: Option<PathBuf>,
        /// 最短字符串长度
        #[arg(short = 'l', long, default_value_t = 6)]
        min_len: usize,
        /// 最大返回字符串数
        #[arg(short = 'n', long, default_value_t = 500)]
        limit: usize,
    },
    /// [概览] 纯 Rust 解析 Unity IL2CPP `global-metadata.dat` (C# 类型/方法/字面量/命令常量)
    #[command(visible_alias = "unity")]
    Il2cpp {
        /// Unity APK 文件路径
        apk: PathBuf,
        /// 模糊检索关键字 (匹配 C# 类名/方法名/Token/字面量/大写命令)
        #[arg(short = 'q', long)]
        query: Option<String>,
        /// 仅输出分类: all | methods | literals | types | commands
        #[arg(short = 'k', long, default_value = "all")]
        kind: String,
        /// 每个分类最多返回条数
        #[arg(short = 'n', long, default_value_t = 150)]
        limit: usize,
    },

    // ── 2. 代码反编译、反汇编与结构导航 ──
    /// [代码] 列出 DEX 类，支持包名/父类/关键字过滤与游标分页
    #[command(visible_alias = "cls")]
    Classes {
        /// APK 文件路径
        apk: PathBuf,
        /// 按包名前缀过滤 (如 com.example)
        #[arg(short = 'p', long)]
        pkg: Option<String>,
        /// 按父类或实现接口过滤 (如 Activity / zr8)
        #[arg(short = 's', long = "super")]
        super_class: Option<String>,
        /// 按指定 DEX 过滤 (如 classes2.dex)
        #[arg(short = 'd', long)]
        dex: Option<String>,
        /// 按类名关键字过滤 (-f/--filter 为同义别名)
        #[arg(short = 'q', short_alias = 'f', long = "query", alias = "filter")]
        query: Option<String>,
        /// 每页最大条数
        #[arg(short = 'n', long, default_value_t = 100)]
        limit: usize,
        /// 下一页分页游标
        #[arg(short = 'c', long)]
        cursor: Option<String>,
    },
    /// [代码] L2 类骨架摘要 (字段、方法签名、指令数与 try 块数)
    #[command(visible_alias = "ol")]
    Outline {
        /// APK 文件路径
        apk: PathBuf,
        /// 类选择器 (com.foo.Bar 或 class:com.foo.Bar)
        class: String,
    },
    /// [代码] 反编译类或方法为 Java/Kotlin 伪代码 (支持多目标批量、内置/独立 DEX-JAR 与内部类合并)
    #[command(visible_alias = "dec")]
    Decompile {
        /// APK / DEX / DEX 插件 JAR 文件路径
        apk: PathBuf,
        /// 目标类或方法（可传入多个批量反编译；多目标时返回 decompile_batch，单项失败不中断整批）
        #[arg(required = true, num_args = 1..)]
        targets: Vec<String>,
        /// 禁用内联 `@string/...` 资源注释
        #[arg(long = "no-res", alias = "no-inline-res", default_value_t = false)]
        no_inline_res: bool,
        /// 忽略工作区重命名与批注
        #[arg(long = "no-notes", alias = "no-annotations", default_value_t = false)]
        no_annotations: bool,
        /// 不合并嵌套内部类 / 匿名类 (Outer$Inner)
        #[arg(long = "no-inner", alias = "no-inline-inner", default_value_t = false)]
        no_inline_inner: bool,
        /// 保留热补丁样板代码 (TitanRuntime $ic / PatchProxy，默认自动折叠)
        #[arg(long = "raw-boilerplate", default_value_t = false)]
        raw_boilerplate: bool,
        /// 折叠 Kotlin 协程状态机样板 (L$N / label / COROUTINE_SUSPENDED)，精简阅读
        #[arg(long = "fold-coroutines", default_value_t = false)]
        fold_coroutines: bool,
    },
    /// [代码] 反汇编类或方法为 Smali，可选基本块 CFG 与 16 位原始字节码
    #[command(visible_alias = "dis")]
    Disasm {
        /// APK 文件路径
        apk: PathBuf,
        /// 目标类或方法 (如 com.foo.Bar#run)
        target: String,
        /// 附带基本块控制流图 (CFG)
        #[arg(short = 'c', long, default_value_t = false)]
        cfg: bool,
        /// 显示 16 位 Dalvik 原始字节码十六进制列 (dexdump 风格)
        #[arg(short = 'x', long = "raw-hex", default_value_t = false)]
        raw_hex: bool,
    },
    /// [代码] 查询全局交叉引用 XRef (覆盖宿主/插件 DEX、Manifest 与 res XML；资源或大包未建索引时自动直扫)
    Xref {
        /// APK / DEX / DEX 插件 JAR 文件路径
        apk: PathBuf,
        /// 引用目标（支持简写 pkg.Cls#m、SimpleCls#m、res:0x7f...、@xml/name 或完整 canonical ID）
        #[arg(long)]
        to: Option<String>,
        /// 引用来源（支持简写或完整 canonical ID）
        #[arg(long)]
        from: Option<String>,
        /// 引用类型 (call|field_read|field_write|string_ref|type_ref|resource_ref|jni)
        #[arg(short = 'k', long)]
        kind: Option<String>,
        /// 最大返回条数
        #[arg(short = 'n', long, default_value_t = 100)]
        limit: usize,
        /// 强制免建库并行直扫 DEX（无需等待建 SQLite 索引、零磁盘占用，1 秒级出结果）
        #[arg(short = 'F', long = "fast", alias = "direct", default_value_t = false)]
        fast: bool,
    },
    /// [代码] 有界 BFS 方法调用图 (上游调用者 / 下游被调用链；大包未建索引时自动免建库直扫)
    #[command(visible_alias = "cg")]
    Callgraph {
        /// APK 文件路径
        apk: PathBuf,
        /// 根方法（支持简写 pkg.Cls#m、pkg.Cls.m、SimpleCls#m、pkg.Cls#m(String) 或完整 method:... ID）
        #[arg(long)]
        from: String,
        /// 遍历深度 (1..8)
        #[arg(short = 'd', long, default_value_t = 2)]
        depth: usize,
        /// 方向: callees | callers | both
        #[arg(long = "dir", alias = "direction", default_value = "callees")]
        direction: String,
        /// 强制免建库并行直扫 DEX（无需等待建 SQLite 索引、零磁盘占用，1 秒级出结果）
        #[arg(short = 'F', long = "fast", alias = "direct", default_value_t = false)]
        fast: bool,
    },
    /// [代码] 类继承树：父类链、接口、APK 内所有子类与接口实现类
    #[command(visible_alias = "hier")]
    Hierarchy {
        /// APK 文件路径
        apk: PathBuf,
        /// 目标类或接口全名 (如 javax.net.ssl.X509TrustManager)
        class: String,
    },
    /// [代码] 去重 DEX 字符串浏览器与 Micro-VM 静态密文解密 (--decrypt)
    #[command(visible_alias = "str")]
    Strings {
        /// APK 文件路径
        apk: PathBuf,
        /// 通配符/多分支匹配 (如 "aes|hmac", "^https://*login$")
        #[arg(short = 'q', long, default_value = "")]
        query: String,
        /// 分类: all | chinese | url | path | sql | secret
        #[arg(short = 'c', long, default_value = "all")]
        category: String,
        /// 最短字符长度
        #[arg(short = 'l', long, default_value_t = 4)]
        min_len: usize,
        /// 最大返回条数
        #[arg(short = 'n', long, default_value_t = 100)]
        limit: usize,
        /// 启用沙箱 Dalvik Micro-VM 静态求解 XOR/Base64/字节表等字符串解密函数
        #[arg(short = 'D', long)]
        decrypt: bool,
    },

    // ── 3. 搜索、情报、审计、对比与协作 ──
    /// [分析] 全局搜索：FTS5 符号、文件名 (-f)、所有文件内容 (-a，含二进制 XML/assets/.so/DEX) 与反编译源码
    #[command(visible_alias = "s")]
    Search {
        /// APK 文件路径
        apk: PathBuf,
        /// 搜索关键词或正则表达式
        query: String,
        /// 逗号分隔范围 (files,content,classes,methods,fields,strings,manifest,resources,native,code)
        #[arg(short = 's', long)]
        scope: Option<String>,
        /// 快捷开关：搜索 APK 内所有文件名与路径（等价 -s files，免建索引瞬时返回）
        #[arg(short = 'f', long = "files", default_value_t = false)]
        files: bool,
        /// 快捷开关：搜索所有文件内容（等价 -s content，自动解码二进制 XML 并扫描 assets/res/META-INF/arsc/.so/DEX）
        #[arg(short = 'a', long = "all-files", alias = "content", default_value_t = false)]
        all_files: bool,
        /// 最大命中数
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        /// 区分大小写匹配
        #[arg(short = 'C', long = "case", default_value_t = false)]
        case_sensitive: bool,
        /// 整词/标识符精确边界匹配 (避免 ds8 误匹配 tbds8)
        #[arg(short = 'E', long = "exact", default_value_t = false)]
        exact: bool,
        /// 使用正则表达式匹配
        #[arg(short = 'R', long = "regex", default_value_t = false)]
        regex: bool,
    },
    /// [分析] 预构建 SQLite 工作区索引 (默认精简模式节省 ~70% 空间，加 --full 建全量字节码引用)
    #[command(visible_alias = "idx")]
    BuildIndex {
        /// APK 文件路径
        apk: PathBuf,
        /// 启用全量索引 (额外索引方法体内 field_read/field_write/string_ref/res_ref)
        #[arg(long, default_value_t = false)]
        full: bool,
    },
    /// [分析] 自动化应用情报画像 (权限分级、第三方 SDK、功能特征与基线体检)
    Intel {
        /// APK 文件路径
        apk: PathBuf,
    },
    /// [分析] 深度并行静态安全审计 (SAST、跨方法污点流、跨组件攻击链、内置插件 DEX、自定义 YAML/JSON 规则)
    Audit {
        /// APK 文件路径 (搭配 --init-rules 时可省略)
        apk: Option<PathBuf>,
        /// 最低告警级别过滤: all | critical | high | medium | low | info
        #[arg(short = 's', long, default_value = "all")]
        severity: String,
        /// 仅展示外部直达 (exposed) 或配置暴露 (config) 的代码漏洞
        #[arg(short = 'r', long, default_value_t = false)]
        reachable: bool,
        /// 文本模式下每类最多输出条数 (0 表示全部)
        #[arg(short = 'n', long, default_value_t = 40)]
        limit: usize,
        /// 仅输出统计摘要，不展开逐条列表
        #[arg(long, default_value_t = false)]
        summary: bool,
        /// 额外加载的自定义 JSON/YAML SAST 规则文件或目录 (可多次指定)
        #[arg(long = "rules")]
        rules: Vec<PathBuf>,
        /// 在默认规则目录 (~/.config/fe/rules/ 或 %APPDATA%\FE\rules\) 生成声明式 YAML 规则模板
        #[arg(long, default_value_t = false)]
        init_rules: bool,
    },
    /// [分析] 双版本 APK 静态补丁对比 (清单/类/方法/行级 Java Diff/审计增量)
    Diff {
        /// 基准 (旧版本) APK 路径
        base_apk: PathBuf,
        /// 目标 (新版本) APK 路径
        target_apk: PathBuf,
        /// 仅输出指定单个类的行级 Java 源码 Diff
        #[arg(short = 'c', long)]
        class: Option<String>,
        /// 跳过安全审计增量对比以提速
        #[arg(long, default_value_t = false)]
        no_audit: bool,
    },
    /// [分析] 反混淆：导入 ProGuard/R8 mapping.txt 或语义自动还原 (@SerializedName/TAG/SourceFile)
    Deobf {
        /// APK 文件路径
        apk: PathBuf,
        /// ProGuard/R8 mapping.txt 路径 (省略则自动启发式反混淆)
        #[arg(short = 'm', long)]
        mapping: Option<PathBuf>,
        /// 启用启发式自动反混淆
        #[arg(short = 'a', long, default_value_t = false)]
        auto: bool,
        /// 仅对指定包名前缀执行自动反混淆
        #[arg(short = 'p', long)]
        pkg: Option<String>,
    },
    /// [分析] 管理批注/重命名/书签，支持导入导出 `.fe-notes.json` (与 GUI 互通)
    #[command(visible_alias = "note")]
    Annotate {
        /// APK 文件路径
        apk: PathBuf,
        /// 操作: rename | comment | tag | bookmark | delete | list | export | import
        action: String,
        /// 目标符号 Canonical ID
        #[arg(long)]
        id: Option<String>,
        /// 内容值 (新名称/备注/标签/书签名)
        #[arg(short = 'v', long)]
        value: Option<String>,
        /// 类型过滤 (rename|comment|tag|bookmark)
        #[arg(short = 'k', long)]
        kind: Option<String>,
        /// 作者标记
        #[arg(long, default_value = "cli")]
        author: String,
        /// 导出文件路径 (action=export)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// 导入的 `.fe-notes.json` 路径 (action=import，`-` 读 stdin)
        #[arg(short = 'f', long)]
        file: Option<String>,
    },

    // ── 4. 导出、资源编译、重打包与签名 ──
    /// [构建] 多类别并行导出工程 (默认导出 Java + 静态资源，支持 Gradle/Smali/审计等)
    Export {
        /// APK 文件路径
        apk: PathBuf,
        /// 输出目录
        #[arg(short = 'o', long)]
        out: PathBuf,
        /// 仅导出指定包名前缀的类 (支持逗号分隔多个前缀，如 -p com.a,tv.b)
        #[arg(short = 'p', long)]
        pkg: Option<String>,
        /// 仅导出应用主包类 (自动汇总 Manifest 包名、厂商根包与 Application/Launcher 业务包)
        #[arg(short = 'm', long = "main-pkg", default_value_t = false)]
        main_pkg: bool,
        /// 全选导出所有类别
        #[arg(short = 'a', long, default_value_t = false)]
        all: bool,
        /// 导出可导入 Android Studio 的 Gradle 工程 (gradle-project/)
        #[arg(short = 'g', long, default_value_t = false)]
        gradle: bool,
        /// 导出 Dalvik Smali 至 smali/
        #[arg(long, default_value_t = false)]
        smali: bool,
        /// 导出组件、导出面、DeepLink 与权限至 structure/
        #[arg(long, default_value_t = false)]
        components: bool,
        /// 导出包树与类继承结构索引至 structure/
        #[arg(long, default_value_t = false)]
        structure: bool,
        /// 导出 Native `.so` 基线与 JNI 绑定至 native/
        #[arg(long, default_value_t = false)]
        native: bool,
        /// 提取原始 `.so` 二进制库至 native/libs/
        #[arg(long, default_value_t = false)]
        native_libs: bool,
        /// 导出过滤去重后的 DEX 字符串常量表
        #[arg(long, default_value_t = false)]
        strings: bool,
        /// 导出应用情报与 SDK 画像报告
        #[arg(long, default_value_t = false)]
        report: bool,
        /// 导出深度静态安全审计报告
        #[arg(long, default_value_t = false)]
        audit: bool,
        /// 导出工作区批注/重命名/书签备份 (fe-notes.json)
        #[arg(long, default_value_t = false)]
        notes: bool,
        /// 跳过 Java 源码导出
        #[arg(long, default_value_t = false)]
        no_java: bool,
        /// 跳过静态资源与清单导出
        #[arg(long, default_value_t = false)]
        no_resources: bool,
        /// 不叠加工作区重命名与备注
        #[arg(long, default_value_t = false)]
        no_annotations: bool,
        /// 将内部类与匿名 Lambda 合并至外部类 `.java` 文件（与 `fe dec` 输出一致）
        #[arg(long = "merge-inner", default_value_t = false)]
        merge_inner: bool,
        /// 折叠 Kotlin 协程状态机样板 (L$N / label / COROUTINE_SUSPENDED)
        #[arg(long = "fold-coroutines", default_value_t = false)]
        fold_coroutines: bool,
        /// JSON 标准输出保留完整逐 DEX 分片统计数组 (默认 >8 个 DEX 时仅写入 export-manifest.json 以节省上下文)
        #[arg(long, default_value_t = false)]
        verbose: bool,
    },
    /// [构建] 编译明文 Android XML 为二进制 AXML (替代 aapt2，无需 Android SDK)
    #[command(visible_alias = "xc")]
    XmlCompile {
        /// 明文 XML 输入文件
        input: PathBuf,
        /// 输出二进制 AXML 路径
        #[arg(short = 'o', long)]
        out: PathBuf,
        /// 可选参考 APK：借用其 resources.arsc 解析 `@string/...` 符号引用
        #[arg(short = 'a', long)]
        apk: Option<PathBuf>,
    },
    /// [构建] 纯 Rust 汇编 `.smali` 文件或目录为 DEX 035 (替代 smali，兼容 baksmali 与 FE disasm)
    #[command(visible_alias = "asm")]
    SmaliAsm {
        /// `.smali` 文件或包含 `.smali` 文件的目录
        input: PathBuf,
        /// 输出 `.dex` 文件路径
        #[arg(short = 'o', long)]
        out: PathBuf,
    },
    /// [构建] 无损补丁二进制 resources.arsc (替代 apktool 改 strings/bools/integers/colors.xml)
    #[command(visible_alias = "ap")]
    ArscPatch {
        /// 输入 APK 或二进制 `resources.arsc` 文件
        input: PathBuf,
        /// 输出补丁后的 `resources.arsc` 文件路径
        #[arg(short = 'o', long)]
        out: PathBuf,
        /// 键值对修改 (可重复，如 `--set string/app_name=新名称`、`--set bool/debug=true`)
        #[arg(long = "set")]
        set: Vec<String>,
        /// 从 `res/values[-*]/*.xml` 文件读取修改条目 (可重复)
        #[arg(long = "values")]
        values: Vec<PathBuf>,
        /// 可选限定配置 (如 default / zh-rCN；省略时匹配全部配置)
        #[arg(long)]
        config: Option<String>,
    },
    /// [构建] 非破坏性重打包 APK (替代 apktool b + smali + zipalign：自动编 XML/ARSC/Smali + 对齐)
    Repack {
        /// 基准 APK (只读，绝不覆盖)
        apk: PathBuf,
        /// 覆盖目录 (存放 Manifest、res/xml、res/values/*.xml、*.smali、assets、classes*.dex 等)
        #[arg(short = 'O', long)]
        overlay: Option<PathBuf>,
        /// 新建输出 APK 路径
        #[arg(short = 'o', long)]
        out: PathBuf,
        /// 直接内联修改 resources.arsc 资源 (可重复，如 `--set-res string/app_name=新名称`)
        #[arg(long = "set-res")]
        set_res: Vec<String>,
        /// 重打包后立即执行 v1 + v2 签名 (RSA / ECDSA P-256/P-384)
        #[arg(short = 's', long, default_value_t = false)]
        sign: bool,
        /// Java KeyStore (.jks) 或 PKCS#12 (.p12 / .pfx) 密钥库路径
        #[arg(long)]
        ks: Option<PathBuf>,
        /// 密钥库密码 (与 --ks 同用)
        #[arg(long = "ks-pass")]
        ks_pass: Option<String>,
        /// 密钥别名 (可选，默认取密钥库内首个私钥条目)
        #[arg(long = "ks-alias")]
        ks_alias: Option<String>,
        /// 私钥密码 (可选，默认复用 --ks-pass)
        #[arg(long = "key-pass")]
        key_pass: Option<String>,
        /// 自定义私钥 PEM (RSA 或 EC P-256/P-384，省略则用本地 FE Debug 密钥)
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
        /// 自定义 X.509 证书 PEM/DER (与 -k 同用)
        #[arg(short = 'c', long)]
        cert: Option<PathBuf>,
    },
    /// [构建] 非破坏性 APK 重签名 (替代 apksigner sign + zipalign：支持 JKS/P12/PEM, RSA/ECDSA)
    Resign {
        /// 输入 APK (只读，绝不覆盖)
        apk: PathBuf,
        /// 签名后新 APK 输出路径
        #[arg(short = 'o', long)]
        out: PathBuf,
        /// Java KeyStore (.jks) 或 PKCS#12 (.p12 / .pfx) 密钥库路径
        #[arg(long)]
        ks: Option<PathBuf>,
        /// 密钥库密码 (与 --ks 同用)
        #[arg(long = "ks-pass")]
        ks_pass: Option<String>,
        /// 密钥别名 (可选，默认取密钥库内首个私钥条目)
        #[arg(long = "ks-alias")]
        ks_alias: Option<String>,
        /// 私钥密码 (可选，默认复用 --ks-pass)
        #[arg(long = "key-pass")]
        key_pass: Option<String>,
        /// 自定义私钥 PEM (RSA 或 EC P-256/P-384，省略则用本地 FE Debug 密钥)
        #[arg(short = 'k', long)]
        key: Option<PathBuf>,
        /// 自定义 X.509 证书 PEM/DER (与 -k 同用)
        #[arg(short = 'c', long)]
        cert: Option<PathBuf>,
    },

    // ── 5. 离线编解码、MCP/HTTP 服务与补全 ──
    /// [工具] 离线多格式智能解码 (Base64/Hex/Java byte[]/URL/Unicode/JWT/Gzip/XOR)
    Decode {
        /// 待解码内容，`-` 从 stdin 读取
        input: String,
        /// 附加循环 XOR 密钥 (文本或 0x.. 十六进制)
        #[arg(short = 'x', long)]
        xor: Option<String>,
    },
    /// [工具] 离线对称加解密 (AES-128/192/256、DES、3DES、RC4、XOR、自定义 Base64)
    Crypto {
        /// 算法: aes | des | 3des | rc4 | xor | base64-custom
        algorithm: String,
        /// 密文或明文，`-` 从 stdin 读取
        input: String,
        /// 密钥
        #[arg(short = 'k', long, default_value = "")]
        key: String,
        /// 初始向量 IV
        #[arg(long, default_value = "")]
        iv: String,
        /// 分组模式: cbc | ecb | ctr | cfb | ofb
        #[arg(short = 'm', long, default_value = "cbc")]
        mode: String,
        /// 填充: pkcs7 | zero | none
        #[arg(short = 'p', long, default_value = "pkcs7")]
        padding: String,
        /// 输入编码: auto | base64 | hex | utf8 | bytes
        #[arg(long = "in-fmt", alias = "input-format", default_value = "auto")]
        input_format: String,
        /// 密钥编码: utf8 | hex | base64 | bytes
        #[arg(long = "key-fmt", alias = "key-format", default_value = "utf8")]
        key_format: String,
        /// IV 编码: utf8 | hex | base64 | bytes
        #[arg(long = "iv-fmt", alias = "iv-format", default_value = "utf8")]
        iv_format: String,
        /// 切换为加密模式 (默认解密)
        #[arg(short = 'e', long, default_value_t = false)]
        encrypt: bool,
        /// 自定义 64 字符 Base64 码表
        #[arg(long)]
        alphabet: Option<String>,
    },
    /// [服务] 启动 JSON-RPC 2.0 stdio MCP 服务 (26 个逆向工具，供 AI Agent 调用)
    Mcp {
        /// 默认 APK 路径 (工具调用省略 apk 参数时生效)
        #[arg(long)]
        apk: Option<PathBuf>,
    },
    /// [服务] 启动本地回环 HTTP API 服务 (仅监听 127.0.0.1)
    Serve {
        /// 可选预加载的 APK 路径
        apk: Option<PathBuf>,
        /// 本地监听地址
        #[arg(short = 'a', long, default_value = "127.0.0.1:39290")]
        addr: String,
        /// 静态前端目录
        #[arg(short = 'd', long)]
        dist: Option<PathBuf>,
    },
    /// [服务] 管理本地 APK 索引缓存 (查看体积、14 天过期自动清理、按 APK 定向删除)
    Cache {
        #[command(subcommand)]
        action: CacheCommand,
    },
    /// [服务] 查看或管理最近打开的 APK 项目列表 (与桌面 GUI 共享持久化记录)
    Recent {
        #[command(subcommand)]
        action: Option<RecentCommand>,
    },
    /// [服务] 管理自定义 SAST 规则集 (列出 / 导入 / 导出 YAML·JSON / 生成模板 / 删除)
    Rules {
        #[command(subcommand)]
        action: Option<RulesCommand>,
    },
    /// [调试] 为指定类或 `类#方法` 生成只读观测型 Frida 日志脚本 (自动精确填充重载签名)
    Trace {
        /// APK / DEX / DEX目录路径
        apk: PathBuf,
        /// 目标类或方法 (如 com.foo.Bar 或 com.foo.Bar#sign)
        target: String,
        /// 在日志中附带 Java 调用栈
        #[arg(long, default_value_t = false)]
        stack: bool,
        /// 将生成的 JS 脚本直接写入指定文件 (省略则按输出格式打印)
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
    },
    /// [调试] 标准 Android SDK ADB 开发者 QA 助手 (设备列表 / 安装调试包 / 拉起组件与 DeepLink)
    Adb {
        #[command(subcommand)]
        action: AdbCommand,
    },
    /// [服务] 生成 Shell 自动补全脚本 (zsh | bash | fish | powershell)
    Completions {
        /// 目标 Shell: zsh | bash | fish | powershell
        shell: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum CacheCommand {
    /// 列出所有已缓存 APK 的索引体积、最后使用时间与批注数
    #[command(visible_alias = "list")]
    Ls,
    /// 按未使用天数 (默认 14 天) 与总容量上限 (默认 2048 MB) 自动清理过期索引 (保留批注)
    Prune {
        /// 覆盖闲置自动清理天数 (默认 14，0 表示禁用按时间清理)
        #[arg(long = "ttl-days")]
        ttl_days: Option<u64>,
        /// 覆盖缓存总大小上限 MB (默认 2048，0 表示不限)
        #[arg(long = "max-mb")]
        max_mb: Option<u64>,
    },
    /// 删除指定 APK (SHA-256 前缀 / 包名 / APK 文件路径) 或全部缓存的索引
    Clear {
        /// 目标 APK (SHA-256 前缀、包名或 APK 文件路径，可传多个)
        targets: Vec<String>,
        /// 清空全部缓存的索引
        #[arg(short = 'a', long, default_value_t = false)]
        all: bool,
        /// 同时删除 annotations.db 批注与重命名 (默认安全保留批注!)
        #[arg(long = "with-notes", default_value_t = false)]
        with_notes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RecentCommand {
    /// 列出最近打开的项目（默认操作）
    #[command(visible_alias = "list")]
    Ls,
    /// 从最近项目列表中移除指定路径
    Rm {
        /// APK / DEX 文件路径
        path: String,
    },
    /// 置顶或取消置顶指定最近项目
    Pin {
        /// APK / DEX 文件路径
        path: String,
        /// 取消置顶
        #[arg(long, default_value_t = false)]
        unpin: bool,
    },
    /// 清空最近项目记录（加 --missing 仅移除已删除/移动的失效文件）
    Clear {
        /// 仅清理本地文件已不存在的失效条目
        #[arg(long, default_value_t = false)]
        missing: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AdbCommand {
    /// 列出已连接的 Android 设备与模拟器 (`adb devices -l`)
    Devices,
    /// 通过 `adb install -r` 安装调试/重打包 APK 到设备
    Install {
        /// APK 文件路径
        apk: PathBuf,
        /// 可选目标设备序列号 (`adb -s <serial>`)
        #[arg(short = 's', long)]
        serial: Option<String>,
    },
    /// 通过 `adb shell am start` 验证 DeepLink 或导出 Activity 组件
    Launch {
        /// 应用包名 (与 --component 同用)
        #[arg(short = 'p', long, default_value = "")]
        package: String,
        /// 目标 Activity 组件名 (如 .MainActivity 或 com.foo.BarActivity)
        #[arg(short = 'c', long)]
        component: Option<String>,
        /// 要拉起的 DeepLink URI (如 myapp://open?tab=home)
        #[arg(short = 'u', long)]
        uri: Option<String>,
        /// 可选目标设备序列号
        #[arg(short = 's', long)]
        serial: Option<String>,
        /// 仅打印标准 ADB 命令而不实际执行
        #[arg(long = "dry-run", default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RulesCommand {
    /// 列出已安装的自定义 SAST 规则文件与规则明细（默认操作）
    #[command(visible_alias = "list")]
    Ls,
    /// 校验并导入 `.yaml` / `.yml` / `.json` 规则文件到规则目录（`-` 从 stdin 读取）
    Import {
        /// 规则文件路径（传 `-` 从 stdin 读取）
        file: String,
        /// 可选保存到规则目录中的文件名（如 team-rules.yaml）
        #[arg(short = 'n', long)]
        name: Option<String>,
    },
    /// 导出当前已安装的自定义规则集为 YAML 或 JSON（省略 `-o` 输出到 stdout）
    Export {
        /// 输出文件路径（如 my-rules.yaml 或 my-rules.json）
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        /// 导出格式: yaml | json（指定 `-o` 时默认按后缀自动推断）
        #[arg(short = 'F', long = "rule-format")]
        rule_format: Option<String>,
        /// 当前无自定义规则时导出内置示例模板
        #[arg(long, default_value_t = false)]
        template: bool,
    },
    /// 在规则目录生成示例模板 `example-rules.yaml`
    Init,
    /// 从规则目录删除指定规则文件（按文件名）
    Rm {
        /// 规则文件名（如 example-rules.yaml）
        filename: String,
    },
}

