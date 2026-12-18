import { Keyboard, X } from "lucide-react";
import { useI18n } from "../i18n";
import { IS_MAC, MOD_SHIFT, modKey } from "../utils/platform";

interface ShortcutsModalProps {
  open: boolean;
  onClose: () => void;
}

interface ShortcutRow {
  keys: string[];
  desc: string;
}

export function ShortcutsModal({ open, onClose }: ShortcutsModalProps) {
  const { bi } = useI18n();
  if (!open) return null;

  const groups: { title: string; items: ShortcutRow[] }[] = [
    {
      title: bi(
        "单键直达 · 编辑与逆向（代码页直接按）",
        "Single-Key · Editing & Reverse Engineering (in Code View)",
      ),
      items: [
        {
          keys: ["Space"],
          desc: bi(
            "修改光标处内容：快速重命名参数/变量/方法/字段/类，或切换加备注",
            "Annotate at cursor: rename parameter/local/method/field/class or add a comment",
          ),
        },
        {
          keys: ["Enter"],
          desc: bi(
            `跳转到光标处符号定义（也支持 ${IS_MAC ? "⌘+点击" : "Ctrl+点击"} / F12）`,
            `Go to definition at cursor (also ${IS_MAC ? "⌘+Click" : "Ctrl+Click"} / F12)`,
          ),
        },
        {
          keys: ["C"],
          desc: bi(
            "直接为当前行、方法、字段或类添加中文备注（也支持 ;）",
            "Add a comment to the current line, method, field, or class (also ;)",
          ),
        },
        {
          keys: ["X"],
          desc: bi(
            "查找光标处符号交叉引用（XRef）并自动展开引用面板",
            "Find cross-references (XRef) for symbol at cursor and open XRef panel",
          ),
        },
        {
          keys: ["B"],
          desc: bi("为当前类或光标所在行添加书签", "Toggle bookmark on current class or cursor line"),
        },
        {
          keys: ["D"],
          desc: bi(
            "打开多算法解密工具箱（自动带入选中密文或当前行字符串）",
            "Open Decoder & Cipher workbench (pre-fills selection or line string)",
          ),
        },
      ],
    },
    {
      title: bi("单键直达 · 浏览与工具", "Single-Key · Navigation & Tools"),
      items: [
        {
          keys: ["[", "]"],
          desc: bi("后退 / 前进到上一个或下一个浏览位置", "Navigate back / forward in browsing history"),
        },
        {
          keys: ["/"],
          desc: bi(
            `当前文件内查找（Enter 下一个 / Shift+Enter 上一个，也支持 ${modKey("F")}）`,
            `Find in current file (Enter next / Shift+Enter prev, also ${modKey("F")})`,
          ),
        },
        {
          keys: ["G"],
          desc: bi("跳转到当前文件指定行号", "Go to line number in current file"),
        },
        {
          keys: ["Tab"],
          desc: bi("在 Java 反编译与 Smali 字节码之间一键来回切换", "Toggle between decompiled Java and Smali bytecode"),
        },
        {
          keys: ["1 ~ 4"],
          desc: bi(
            "代码页直接切换视图（1 Java · 2 Smali · 3 双栏 · 4 CFG）",
            "Switch Code view mode (1 Java · 2 Smali · 3 Split · 4 CFG)",
          ),
        },
        {
          keys: ["S"],
          desc: bi("切换到「工具 → 字符串池」页面", "Switch to Tools → String Pool"),
        },
        {
          keys: ["H"],
          desc: bi("切换到「工具 → 类继承树」页面", "Switch to Tools → Type Hierarchy"),
        },
        {
          keys: ["?"],
          desc: bi("打开 / 关闭此快捷键速查面板", "Toggle this keyboard shortcuts modal"),
        },
      ],
    },
    {
      title: bi("全局与窗口常用键（兼容 IDEA / VS Code）", "Global & Window Shortcuts (IDEA / VS Code Style)"),
      items: [
        {
          keys: [modKey("K")],
          desc: bi(
            "全局全文搜索（类 / 方法 / 字段 / 字符串 / 资源 / Native）",
            "Global search (classes / methods / fields / strings / resources / Native)",
          ),
        },
        {
          keys: [modKey("P")],
          desc: bi("聚焦左侧目录树类名筛选框", "Focus class filter box in left explorer tree"),
        },
        {
          keys: [modKey("W")],
          desc: bi(
            `关闭当前标签页（${MOD_SHIFT}W 关闭其他标签页）`,
            `Close current tab (${MOD_SHIFT}W to close other tabs)`,
          ),
        },
        {
          keys: [modKey("O")],
          desc: bi("打开本地 APK 安装包", "Open local APK package"),
        },
        {
          keys: [`${MOD_SHIFT}O`],
          desc: bi("打开最近项目列表（支持筛选、置顶与快速切换）", "Open recent projects (filter, pin, and quick switch)"),
        },
        {
          keys: [modKey("E")],
          desc: bi("一键导出项目（源码 + 资源 + 报告）", "Export project (source + resources + reports)"),
        },
        {
          keys: [`${modKey("1")} ~ ${modKey("6")}`],
          desc: bi(
            "切换主页面（1 总览 · 2 代码 · 3 审计 · 4 诊断 · 5 对比 · 6 工具）",
            "Switch main tab (1 Overview · 2 Code · 3 Audit · 4 Diagnostics · 5 Diff · 6 Tools)",
          ),
        },
      ],
    },
  ];

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-box"
        style={{ width: "min(760px, 94vw)", maxHeight: "82vh" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "12px 16px",
            borderBottom: "1px solid var(--border)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
            <Keyboard size={15} color="var(--accent)" />
            <span>
              {bi("快捷键速查（极简单键直达 · 兼容 IDEA / JADX）", "Keyboard Shortcuts (Single-Key · IDEA / JADX Compatible)")}
            </span>
          </div>
          <button className="btn" onClick={onClose} style={{ padding: "3px 7px" }}>
            <X size={13} />
          </button>
        </div>

        <div
          style={{
            padding: 16,
            overflow: "auto",
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(330px, 1fr))",
            gap: 12,
          }}
        >
          {groups.map((group) => (
            <div
              key={group.title}
              style={{
                padding: 13,
                borderRadius: 7,
                background: "var(--bg)",
                border: "1px solid var(--border)",
              }}
            >
              <div style={{ fontWeight: 600, fontSize: 12.5, color: "var(--accent-bright)", marginBottom: 9 }}>
                {group.title}
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                {group.items.map((item) => (
                  <div
                    key={item.desc}
                    style={{
                      display: "flex",
                      alignItems: "flex-start",
                      justifyContent: "space-between",
                      gap: 10,
                      fontSize: 11.5,
                      lineHeight: 1.45,
                    }}
                  >
                    <span style={{ color: "var(--text-secondary)", flex: 1 }}>{item.desc}</span>
                    <div style={{ display: "flex", gap: 4, flexShrink: 0 }}>
                      {item.keys.map((k) => (
                        <kbd key={k} className="kbd-key">
                          {k}
                        </kbd>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
