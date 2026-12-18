import { useEffect, useRef, type Dispatch, type RefObject, type SetStateAction } from "react";
import { isTauriRuntime } from "../api/client";
import { biStatic } from "../i18n";
import type { AnnotateModalRequest } from "../components/AnnotateModal";
import type { CodeViewerHandle } from "../components/CodeViewer";
import type { ToolsSubTab } from "../components/ToolsWorkspace";
import { modKey } from "../utils/platform";

export interface ShortcutTabRef {
  id: string;
}

export interface WorkbenchShortcutOptions<
  TActiveTab extends string,
  TCodeMode extends string,
  TTab extends ShortcutTabRef,
> {
  parsingActive: boolean;
  hasInspect: boolean;
  activeTab: TActiveTab;
  paneKind: string;
  selectedClass: string | null;
  openTabs: TTab[];
  activeTabId: string | null;
  searchOpen: boolean;
  exportOpen: boolean;
  cacheOpen: boolean;
  recentOpen: boolean;
  quickRepackOpen: boolean;
  shortcutsOpen: boolean;
  annotateReq: AnnotateModalRequest | null;
  codeViewerRef: RefObject<CodeViewerHandle | null>;
  fileTreeInputRef: RefObject<HTMLInputElement | null>;
  setAnnotateReq: Dispatch<SetStateAction<AnnotateModalRequest | null>>;
  setCacheOpen: Dispatch<SetStateAction<boolean>>;
  setRecentOpen: Dispatch<SetStateAction<boolean>>;
  setQuickRepackOpen: Dispatch<SetStateAction<boolean>>;
  setShortcutsOpen: Dispatch<SetStateAction<boolean>>;
  setExportOpen: Dispatch<SetStateAction<boolean>>;
  setSearchOpen: Dispatch<SetStateAction<boolean>>;
  setActiveTab: Dispatch<SetStateAction<TActiveTab>>;
  setCodeMode: Dispatch<SetStateAction<TCodeMode>>;
  onBrowseApk: () => void | Promise<void>;
  onOpenRecent: () => void;
  onOpenDecoder: (initialText?: string) => void;
  onOpenToolsPage: (sub: ToolsSubTab) => void;
  onOpenHierarchy: () => void;
  onBookmarkCurrent: () => void | Promise<void>;
  onNavBack: () => void;
  onNavForward: () => void;
  onActivateTab: (tab: TTab) => void;
  onCloseTab: (tabId: string) => void;
  onCloseOtherTabs: () => void;
  onFindUsagesAtCursor: () => void | Promise<void>;
  onOpenAnnotateModal: (mode: "rename" | "comment") => void;
  onToast: (msg: string) => void;
}

/**
 * Unified JADX + IntelliJ IDEA + VS Code keyboard shortcut hub.
 * Keeps latest handler options in a ref so `window.addEventListener("keydown", ...)` is bound once.
 */
export function useWorkbenchShortcuts<
  TActiveTab extends string,
  TCodeMode extends string,
  TTab extends ShortcutTabRef,
>(options: WorkbenchShortcutOptions<TActiveTab, TCodeMode, TTab>) {
  const optRef = useRef(options);
  optRef.current = options;

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const o = optRef.current;
      if (o.parsingActive) return;

      const targetEl = e.target as HTMLElement | null;
      const inInput = Boolean(
        targetEl &&
          (targetEl.tagName === "INPUT" ||
            targetEl.tagName === "TEXTAREA" ||
            targetEl.tagName === "SELECT" ||
            targetEl.closest(".cm-editor-editing")),
      );
      const mod = e.metaKey || e.ctrlKey;
      const key = e.key.toLowerCase();
      const anyModalOpen =
        o.searchOpen ||
        o.exportOpen ||
        o.cacheOpen ||
        o.recentOpen ||
        o.quickRepackOpen ||
        o.shortcutsOpen ||
        Boolean(o.annotateReq);

      // 1. Escape closes active modals
      if (e.key === "Escape") {
        if (o.annotateReq) {
          e.preventDefault();
          o.setAnnotateReq(null);
          return;
        }
        if (o.recentOpen) {
          e.preventDefault();
          o.setRecentOpen(false);
          return;
        }
        if (o.cacheOpen) {
          e.preventDefault();
          o.setCacheOpen(false);
          return;
        }
        if (o.quickRepackOpen) {
          e.preventDefault();
          o.setQuickRepackOpen(false);
          return;
        }
        if (o.shortcutsOpen) {
          e.preventDefault();
          o.setShortcutsOpen(false);
          return;
        }
        if (o.exportOpen) {
          e.preventDefault();
          o.setExportOpen(false);
          return;
        }
        if (o.searchOpen) {
          e.preventDefault();
          o.setSearchOpen(false);
          return;
        }
      }

      // 2. Global shortcuts (work anywhere)
      if (
        (mod && e.key === "/") ||
        e.key === "F1" ||
        (!inInput && !mod && !e.altKey && !anyModalOpen && e.key === "?")
      ) {
        e.preventDefault();
        o.setShortcutsOpen((prev) => !prev);
        return;
      }
      if (
        !inInput &&
        !mod &&
        !e.altKey &&
        !e.shiftKey &&
        !anyModalOpen &&
        !o.hasInspect &&
        key === "d"
      ) {
        e.preventDefault();
        o.onOpenDecoder("");
        return;
      }
      if (mod && e.shiftKey && key === "o") {
        e.preventDefault();
        if (o.recentOpen) {
          o.setRecentOpen(false);
        } else {
          o.onOpenRecent();
        }
        return;
      }
      if (mod && !e.shiftKey && key === "o" && isTauriRuntime()) {
        e.preventDefault();
        void o.onBrowseApk();
        return;
      }
      if (
        o.hasInspect &&
        ((mod && !e.shiftKey && key === "k") || (mod && e.shiftKey && key === "f"))
      ) {
        e.preventDefault();
        o.setSearchOpen((prev) => !prev);
        return;
      }

      if (!o.hasInspect || anyModalOpen) return;

      // 3. Quick class jump (`⌘P` / `⌘N`, matching JADX Ctrl+N & VS Code ⌘P)
      if (mod && !e.shiftKey && (key === "p" || key === "n")) {
        e.preventDefault();
        o.setActiveTab("code" as TActiveTab);
        window.setTimeout(() => {
          o.fileTreeInputRef.current?.focus();
          o.fileTreeInputRef.current?.select();
        }, 25);
        return;
      }

      // 4. Export (`⌘E`), Deobf (`⌘⇧D`), Decoder (`⌘⇧E`), Strings (`⇧F12`/`⌘⇧S`), Hierarchy (`⌘H`), Bookmark (`⌘D`)
      if (mod && !e.shiftKey && key === "e") {
        e.preventDefault();
        o.setExportOpen(true);
        return;
      }
      if (mod && e.shiftKey && key === "e") {
        e.preventDefault();
        o.onOpenDecoder();
        return;
      }
      if (mod && e.shiftKey && key === "d") {
        e.preventDefault();
        o.onOpenToolsPage("deobf");
        return;
      }
      if (mod && !e.shiftKey && key === "d" && o.activeTab === "code" && o.selectedClass) {
        e.preventDefault();
        void o.onBookmarkCurrent();
        return;
      }
      if (mod && !e.shiftKey && key === "h") {
        e.preventDefault();
        o.onOpenHierarchy();
        return;
      }
      if ((e.shiftKey && e.key === "F12") || (mod && e.shiftKey && key === "s")) {
        e.preventDefault();
        o.onOpenToolsPage("strings");
        return;
      }

      // 5. Switch main tabs (`⌘1` ~ `⌘6`)
      if (mod && !e.shiftKey && !e.altKey) {
        const tabMap: Record<string, TActiveTab> = {
          "1": "overview" as TActiveTab,
          "2": "code" as TActiveTab,
          "3": "audit" as TActiveTab,
          "4": "diagnostics" as TActiveTab,
          "5": "diff" as TActiveTab,
          "6": "tools" as TActiveTab,
        };
        const nextTab = tabMap[e.key];
        if (nextTab) {
          e.preventDefault();
          o.setActiveTab(nextTab);
          return;
        }
      }

      // 6. Back / Forward navigation (`⌘[`/`⌘]` or `⌥←`/`⌥→`)
      if ((mod && !e.shiftKey && e.key === "[") || (e.altKey && e.key === "ArrowLeft")) {
        e.preventDefault();
        o.onNavBack();
        return;
      }
      if ((mod && !e.shiftKey && e.key === "]") || (e.altKey && e.key === "ArrowRight")) {
        e.preventDefault();
        o.onNavForward();
        return;
      }

      // 7. Editor tab switching (`⌘⇧[` / `⌘⇧]`) and closing (`⌘W` / `⌘⇧W`)
      if (
        mod &&
        e.shiftKey &&
        (e.key === "[" || e.key === "{") &&
        o.openTabs.length > 1 &&
        o.activeTabId
      ) {
        e.preventDefault();
        const cur = o.openTabs.findIndex((t) => t.id === o.activeTabId);
        if (cur !== -1) {
          o.onActivateTab(o.openTabs[(cur - 1 + o.openTabs.length) % o.openTabs.length]);
        }
        return;
      }
      if (
        mod &&
        e.shiftKey &&
        (e.key === "]" || e.key === "}") &&
        o.openTabs.length > 1 &&
        o.activeTabId
      ) {
        e.preventDefault();
        const cur = o.openTabs.findIndex((t) => t.id === o.activeTabId);
        if (cur !== -1) {
          o.onActivateTab(o.openTabs[(cur + 1) % o.openTabs.length]);
        }
        return;
      }
      if (mod && key === "w" && o.activeTab === "code" && o.activeTabId) {
        e.preventDefault();
        if (e.shiftKey) {
          o.onCloseOtherTabs();
        } else {
          o.onCloseTab(o.activeTabId);
        }
        return;
      }

      // 8. Code editor actions: In-file Find (`⌘F`), Go to Line (`⌘G`), Go to Definition (`⌘B` / `F12`)
      const hasCodeEditor =
        o.activeTab === "code" && (o.paneKind === "class" || o.paneKind === "text");
      if (hasCodeEditor && mod && !e.shiftKey && key === "f") {
        e.preventDefault();
        o.codeViewerRef.current?.openFind();
        return;
      }
      if (hasCodeEditor && mod && !e.shiftKey && key === "g") {
        e.preventDefault();
        const raw = window.prompt(biStatic("跳转到行号：", "Go to line number:"));
        const lineNo = raw ? Number.parseInt(raw.trim(), 10) : Number.NaN;
        if (Number.isFinite(lineNo) && lineNo > 0) {
          o.codeViewerRef.current?.goToLine(lineNo);
        }
        return;
      }
      if (
        hasCodeEditor &&
        ((mod && !e.shiftKey && key === "b") || (e.key === "F12" && !e.shiftKey))
      ) {
        e.preventDefault();
        const ok = o.codeViewerRef.current?.triggerGoToDefAtCursor();
        if (!ok) {
          o.onToast(
            biStatic(
              `请先将光标置于类名、方法、字段或资源符号上再按 ${modKey("B")} / F12 跳转`,
              `Place cursor on a class, method, field, or resource symbol before pressing ${modKey("B")} / F12`,
            ),
          );
        }
        return;
      }

      // 9. Switch code sub-mode (`⌥1` Java · `⌥2` Smali · `⌥3` 双栏 · `⌥4` CFG)
      if (o.activeTab === "code" && o.paneKind === "class" && e.altKey && !mod) {
        const modeMap: Record<string, TCodeMode> = {
          Digit1: "java" as TCodeMode,
          Digit2: "smali" as TCodeMode,
          Digit3: "split" as TCodeMode,
          Digit4: "cfg" as TCodeMode,
        };
        const m = modeMap[e.code];
        if (m) {
          e.preventDefault();
          o.setCodeMode(m);
          return;
        }
      }

      // 10. Single-key direct IDE shortcuts (active when not typing in inputs)
      if (o.activeTab === "code" && o.selectedClass && e.altKey && e.key === "F7") {
        e.preventDefault();
        void o.onFindUsagesAtCursor();
        return;
      }

      if (!inInput && !mod && !e.altKey) {
        const inButtonOrLink = Boolean(
          targetEl && (targetEl.tagName === "BUTTON" || targetEl.tagName === "A"),
        );

        if (e.key === "?") {
          e.preventDefault();
          o.setShortcutsOpen((prev) => !prev);
          return;
        }

        if (!e.shiftKey) {
          if (key === "s") {
            e.preventDefault();
            o.onOpenToolsPage("strings");
            return;
          }
          if (key === "h") {
            e.preventDefault();
            o.onOpenHierarchy();
            return;
          }
          if (key === "d") {
            e.preventDefault();
            o.onOpenDecoder();
            return;
          }

          if (hasCodeEditor) {
            if (e.key === "/") {
              e.preventDefault();
              o.codeViewerRef.current?.openFind();
              return;
            }
            if (key === "g") {
              e.preventDefault();
              const raw = window.prompt(biStatic("跳转到行号：", "Go to line number:"));
              const lineNo = raw ? Number.parseInt(raw.trim(), 10) : Number.NaN;
              if (Number.isFinite(lineNo) && lineNo > 0) {
                o.codeViewerRef.current?.goToLine(lineNo);
              }
              return;
            }
            if (e.key === "[") {
              e.preventDefault();
              o.onNavBack();
              return;
            }
            if (e.key === "]") {
              e.preventDefault();
              o.onNavForward();
              return;
            }
            if (e.key === "Enter" && !inButtonOrLink) {
              e.preventDefault();
              const ok = o.codeViewerRef.current?.triggerGoToDefAtCursor();
              if (!ok) {
                o.onToast(
                  biStatic(
                    "请将光标置于类名、方法、字段或资源符号上再按 Enter 跳转",
                    "Place cursor on a class, method, field, or resource symbol before pressing Enter",
                  ),
                );
              }
              return;
            }
          }

          if (o.activeTab === "code" && o.selectedClass) {
            if ((e.key === " " && !inButtonOrLink) || key === "n" || e.key === "F2") {
              e.preventDefault();
              o.onOpenAnnotateModal("rename");
              return;
            }
            if (key === "c" || e.key === ";") {
              e.preventDefault();
              o.onOpenAnnotateModal("comment");
              return;
            }
            if (key === "x") {
              e.preventDefault();
              void o.onFindUsagesAtCursor();
              return;
            }
            if (key === "b") {
              e.preventDefault();
              void o.onBookmarkCurrent();
              return;
            }
            if (e.key === "Tab" && !inButtonOrLink) {
              e.preventDefault();
              o.setCodeMode((prev) => (prev === "java" ? "smali" : "java") as TCodeMode);
              return;
            }
            const modeKeyMap: Record<string, TCodeMode> = {
              "1": "java" as TCodeMode,
              "2": "smali" as TCodeMode,
              "3": "split" as TCodeMode,
              "4": "cfg" as TCodeMode,
            };
            const mk = modeKeyMap[e.key];
            if (mk) {
              e.preventDefault();
              o.setCodeMode(mk);
              return;
            }
          }
        }
      }
    };

    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, []);
}
