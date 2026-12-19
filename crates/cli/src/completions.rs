//! Pure-Rust shell completion script generator (`zsh` / `bash` / `fish` / `powershell`) for the `fe` CLI.
//! Zero external crate dependencies — supports offline builds.

const SUBCOMMANDS: &[(&str, &str)] = &[
    ("inspect", "L0 摘要总览含内置/独立插件 DEX-JAR (alias: i)"),
    ("i", "inspect 简写"),
    ("manifest", "解析二进制 AndroidManifest.xml (alias: man)"),
    ("man", "manifest 简写"),
    ("size", "APK 体积与结构分析 (apkanalyzer)"),
    ("dexdump", "DEX 头结构与 Adler32/SHA-1 校验 (alias: dd)"),
    ("dd", "dexdump 简写"),
    ("sign", "检查 v1/v2/v3 签名与 RSA/ECDSA 公钥真验签"),
    ("res", "查询 resources.arsc 或解码 res/ 二进制 XML"),
    ("native", "解析 Native .so ELF 基线/FindCrypt 加密常量/动态 JNI/伪 C 与 IDA·Ghidra 脚本"),
    ("il2cpp", "解析 Unity IL2CPP global-metadata.dat (alias: unity)"),
    ("unity", "il2cpp 简写"),
    (
        "classes",
        "列出 DEX 与插件 JAR 类，支持 -p 包名 / -s 父类接口 / -f 关键字筛选 (alias: cls)",
    ),
    ("cls", "classes 简写"),
    ("outline", "L2 类骨架摘要 (alias: ol)"),
    ("ol", "outline 简写"),
    ("decompile", "反编译类或方法为 Java 伪代码，支持多目标批量与 DEX-JAR (alias: dec)"),
    ("dec", "decompile 简写"),
    (
        "disasm",
        "反汇编为 Smali，支持 CFG 与原始字节码 (alias: dis)",
    ),
    ("dis", "disasm 简写"),
    ("xref", "查询交叉引用 XRef (宿主+插件 DEX、Manifest 与 res XML)"),
    ("callgraph", "有界 BFS 方法调用图 (alias: cg)"),
    ("cg", "callgraph 简写"),
    ("hierarchy", "类继承树与全 DEX 接口实现 (alias: hier)"),
    ("hier", "hierarchy 简写"),
    ("strings", "DEX 字符串浏览器与 Micro-VM 静态密文解密 (alias: str)"),
    ("str", "strings 简写"),
    ("search", "全局搜索：FTS5 符号、文件名 (-f)、所有文件内容 (-a) 与反编译源码 (alias: s)"),
    ("s", "search 简写"),
    ("build-index", "预构建 SQLite 工作区索引 (alias: idx)"),
    ("idx", "build-index 简写"),
    ("cache", "管理本地 APK 索引缓存 (ls / prune / clear)"),
    ("recent", "查看或管理最近打开的 APK 项目列表 (ls / pin / rm / clear)"),
    ("rules", "管理与导入导出自定义 SAST 规则集 (ls / import / export / init / rm)"),
    ("intel", "自动化应用情报画像与 SDK 识别"),
    ("audit", "深度静态安全审计 (SAST/污点流/跨组件攻击链/插件 DEX/自定义规则)"),
    ("diff", "双版本 APK 静态补丁对比"),
    ("deobf", "ProGuard 映射导入或语义反混淆 (@SerializedName/TAG/SourceFile)"),
    ("annotate", "管理批注/重命名/书签与 JSON 同步 (alias: note)"),
    ("note", "annotate 简写"),
    ("export", "多类别并行导出代码/资源/Gradle 工程"),
    (
        "xml-compile",
        "编译明文 Android XML 为二进制 AXML (alias: xc)",
    ),
    ("xc", "xml-compile 简写"),
    (
        "smali-asm",
        "纯 Rust 汇编 .smali 文件或目录为 DEX 035 (alias: asm)",
    ),
    ("asm", "smali-asm 简写"),
    (
        "arsc-patch",
        "无损补丁 resources.arsc 字符串与配置值 (alias: ap)",
    ),
    ("ap", "arsc-patch 简写"),
    (
        "repack",
        "非破坏性重打包 (XML/ARSC/Smali 自动编译 + zipalign + 签名)",
    ),
    (
        "resign",
        "非破坏性 v1/v2 重签名 (支持 JKS/P12/PEM, RSA/ECDSA)",
    ),
    ("decode", "离线多格式智能解码 (支持 stdin)"),
    ("crypto", "离线 AES/DES/3DES/RC4/XOR 加解密"),
    ("mcp", "启动 JSON-RPC 2.0 stdio MCP 服务 (26 个工具)"),
    ("serve", "启动本地回环 HTTP API 服务"),
    ("trace", "生成精确重载的只读观测型 Frida 方法日志脚本"),
    ("adb", "标准 Android SDK ADB 开发者 QA 助手 (devices / install / launch)"),
    ("completions", "生成 zsh / bash / fish / powershell 自动补全脚本"),
];

pub fn generate_completion_script(shell: &str) -> Option<String> {
    match shell.to_ascii_lowercase().as_str() {
        "zsh" => Some(render_zsh()),
        "bash" => Some(render_bash()),
        "fish" => Some(render_fish()),
        "powershell" | "pwsh" | "ps" => Some(render_powershell()),
        _ => None,
    }
}

fn render_zsh() -> String {
    let mut out = String::from(
        "#compdef fe\n\n\
         # Install: fe completions zsh > ~/.zfunc/_fe && fpath=(~/.zfunc $fpath) && autoload -Uz compinit && compinit\n\n\
         _fe() {\n\
         \x20 local -a commands\n\
         \x20 commands=(\n",
    );
    for (name, desc) in SUBCOMMANDS {
        out.push_str(&format!("    '{name}:{desc}'\n"));
    }
    out.push_str(
        "  )\n\n\
         \x20 _arguments -C \\\n\
         \x20   '(-t --text)'{-t,--text}'[以人类可读文本格式输出]' \\\n\
         \x20   '--format[输出格式]:format:(json text)' \\\n\
         \x20   '--pretty[格式化缩进 JSON]' \\\n\
         \x20   '--max-bytes[JSON 最大字节预算]:bytes:' \\\n\
         \x20   '--spill-dir[spill 文件目录]:dir:_files -/' \\\n\
         \x20   '--cache-dir[缓存目录]:dir:_files -/' \\\n\
         \x20   '--no-cache[临时无落盘模式]' \\\n\
         \x20   '(-j --jobs)'{-j,--jobs}'[限制最大并发线程数]:jobs:' \\\n\
         \x20   '(-h --help)'{-h,--help}'[显示帮助]' \\\n\
         \x20   '(-V --version)'{-V,--version}'[显示版本]' \\\n\
         \x20   '1: :->cmd' \\\n\
         \x20   '*::arg:->args'\n\n\
         \x20 case $state in\n\
         \x20   cmd)\n\
         \x20     _describe -t commands 'fe commands' commands\n\
         \x20     ;;\n\
         \x20   args)\n\
         \x20     _files\n\
         \x20     ;;\n\
         \x20 esac\n\
         }\n\n\
         compdef _fe fe\n",
    );
    out
}

fn render_bash() -> String {
    let cmds = SUBCOMMANDS
        .iter()
        .map(|(n, _)| *n)
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "# Install: eval \"$(fe completions bash)\"\n\
         _fe_completions() {{\n\
         \x20 local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n\
         \x20 if [[ $COMP_CWORD -eq 1 ]]; then\n\
         \x20   COMPREPLY=( $(compgen -W \"{cmds} -t --text --format --pretty --max-bytes --spill-dir --cache-dir --no-cache -j --jobs --help --version\" -- \"$cur\") )\n\
         \x20 else\n\
         \x20   COMPREPLY=( $(compgen -f -- \"$cur\") )\n\
         \x20 fi\n\
         }}\n\
         complete -F _fe_completions fe\n"
    )
}

fn render_fish() -> String {
    let mut out = String::from(
        "# Install: fe completions fish > ~/.config/fish/completions/fe.fish\n\
         complete -c fe -s t -l text -d '以人类可读文本格式输出'\n\
         complete -c fe -l format -xa 'json text' -d '输出格式'\n\
         complete -c fe -l pretty -d '格式化缩进 JSON'\n\
         complete -c fe -l max-bytes -r -d 'JSON 最大字节预算'\n\
         complete -c fe -l spill-dir -r -d 'spill 文件目录'\n\
         complete -c fe -l cache-dir -r -d '缓存目录'\n\
         complete -c fe -l no-cache -d '临时无落盘模式'\n\
         complete -c fe -s j -l jobs -r -d '限制最大并发线程数'\n",
    );
    for (name, desc) in SUBCOMMANDS {
        out.push_str(&format!(
            "complete -c fe -n '__fish_use_subcommand' -a '{name}' -d '{desc}'\n"
        ));
    }
    out
}

fn render_powershell() -> String {
    let mut out = String::from(
        "# Install: fe completions powershell | Out-String | Invoke-Expression\n\
         Register-ArgumentCompleter -Native -CommandName @('fe', 'fe.exe') -ScriptBlock {\n\
         \x20   param($wordToComplete, $commandAst, $cursorPosition)\n\
         \x20   $commands = @(\n",
    );
    for (name, desc) in SUBCOMMANDS {
        let escaped = desc.replace('\'', "''");
        out.push_str(&format!(
            "        @{{ Name = '{name}'; Tip = '{escaped}' }}\n"
        ));
    }
    out.push_str(
        "    )\n\
         \x20   $commands | Where-Object { $_.Name -like \"$wordToComplete*\" } | ForEach-Object {\n\
         \x20       [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Tip)\n\
         \x20   }\n\
         }\n",
    );
    out
}
