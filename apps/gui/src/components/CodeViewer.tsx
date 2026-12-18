import { useCallback, useEffect, useImperativeHandle, useRef, useState, forwardRef } from "react";
import { Compartment, EditorState, StateEffect, StateField } from "@codemirror/state";
import {
  Decoration,
  type DecorationSet,
  EditorView,
  highlightActiveLine,
  keymap,
  lineNumbers,
} from "@codemirror/view";
import { java } from "@codemirror/lang-java";
import { xml } from "@codemirror/lang-xml";
import { HighlightStyle, syntaxHighlighting } from "@codemirror/language";
import { tags } from "@lezer/highlight";
import {
  BookmarkPlus,
  ChevronDown,
  ChevronUp,
  Copy,
  CornerDownRight,
  GitFork,
  KeyRound,
  MessageSquarePlus,
  Pencil,
  Radar,
  Search,
  X,
} from "lucide-react";
import {
  extractWordAtColumn,
  findMemberLineInJava,
  resolveSymbolAtPosition,
  type SymbolJumpTarget,
} from "../utils/symbolJump";
import { IS_MAC, modKey } from "../utils/platform";
import { useI18n } from "../i18n";

export type { SymbolJumpTarget };

export type CodeContextAction =
  | "goto_def"
  | "find_xrefs"
  | "type_hierarchy"
  | "rename"
  | "comment"
  | "bookmark"
  | "decode";

export interface CursorSnapshot {
  lineNumber: number;
  col: number;
  lineText: string;
  selectedText: string;
  word: string | null;
  target: SymbolJumpTarget | null;
}

export interface CodeViewerHandle {
  openFind: () => void;
  goToLine: (lineNumber: number) => void;
  jumpToMember: (memberName: string, preferMethod?: boolean) => boolean;
  jumpToSmaliMethod: (methodName: string) => boolean;
  triggerGoToDefAtCursor: () => boolean;
  getSymbolAtCursor: () => { target: SymbolJumpTarget | null; word: string | null };
  getCursorSnapshot: () => CursorSnapshot | null;
  focusEditor: () => void;
}

interface CodeViewerProps {
  value: string;
  language: "java" | "xml" | "smali";
  editable?: boolean;
  onChange?: (nextValue: string) => void;
  onSave?: () => void;
  onSymbolJump?: (target: SymbolJumpTarget) => void;
  onContextAction?: (action: CodeContextAction, snapshot: CursorSnapshot) => void;
}

// Decorations for hover jump-link, jump target line flash, and in-file find matches
const setHoverLinkEffect = StateEffect.define<{ from: number; to: number } | null>();
const setFlashLineEffect = StateEffect.define<number | null>();
const setFindHighlightsEffect = StateEffect.define<{
  matches: { from: number; to: number }[];
  activeIdx: number;
}>();

const hoverLinkMark = Decoration.mark({ class: "cm-jump-link" });
const flashLineDeco = Decoration.line({ class: "cm-jump-flash" });
const findMatchMark = Decoration.mark({ class: "cm-find-match" });
const findActiveMark = Decoration.mark({ class: "cm-find-match-active" });

const hoverLinkField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(decos, tr) {
    let next = decos.map(tr.changes);
    for (const eff of tr.effects) {
      if (eff.is(setHoverLinkEffect)) {
        if (eff.value && eff.value.from < eff.value.to && eff.value.to <= tr.state.doc.length) {
          next = Decoration.set([hoverLinkMark.range(eff.value.from, eff.value.to)]);
        } else {
          next = Decoration.none;
        }
      }
    }
    return next;
  },
  provide: (f) => EditorView.decorations.from(f),
});

const flashLineField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(decos, tr) {
    let next = decos.map(tr.changes);
    for (const eff of tr.effects) {
      if (eff.is(setFlashLineEffect)) {
        if (eff.value !== null && eff.value >= 1 && eff.value <= tr.state.doc.lines) {
          const line = tr.state.doc.line(eff.value);
          next = Decoration.set([flashLineDeco.range(line.from)]);
        } else {
          next = Decoration.none;
        }
      }
    }
    return next;
  },
  provide: (f) => EditorView.decorations.from(f),
});

const findHighlightsField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(decos, tr) {
    let next = decos.map(tr.changes);
    for (const eff of tr.effects) {
      if (eff.is(setFindHighlightsEffect)) {
        const { matches, activeIdx } = eff.value;
        const ranges = matches
          .filter((m) => m.from < m.to && m.to <= tr.state.doc.length)
          .map((m, idx) => (idx === activeIdx ? findActiveMark : findMatchMark).range(m.from, m.to));
        next = Decoration.set(ranges, true);
      }
    }
    return next;
  },
  provide: (f) => EditorView.decorations.from(f),
});

const darkHighlight = HighlightStyle.define([
  { tag: tags.keyword, color: "#e5a02c" },
  { tag: tags.typeName, color: "#9ac2e8" },
  { tag: tags.className, color: "#f3f4f6" },
  { tag: tags.string, color: "#85cfa5" },
  { tag: tags.number, color: "#e8b66f" },
  { tag: tags.comment, color: "#686e80", fontStyle: "italic" },
  { tag: tags.attributeName, color: "#d4b078" },
  { tag: tags.tagName, color: "#d6949e" },
  { tag: tags.operator, color: "#9ea4b5" },
]);

const darkTheme = EditorView.theme(
  {
    "&": {
      height: "100%",
      backgroundColor: "#121317",
      color: "#eceef2",
      fontFamily: "var(--mono)",
      fontSize: "12.5px",
    },
    ".cm-scroller": {
      overflow: "auto",
      fontFamily: "var(--mono)",
    },
    ".cm-gutters": {
      backgroundColor: "#14151a",
      color: "#575d6e",
      borderRight: "1px solid #22242d",
    },
    ".cm-activeLine": {
      backgroundColor: "#1a1c22",
    },
    ".cm-cursor, .cm-dropCursor": {
      borderLeftColor: "#f2b44b",
      borderLeftWidth: "2px",
    },
    "&.cm-focused .cm-selectionBackground, ::selection": {
      backgroundColor: "#2d3548",
    },
    ".cm-jump-link": {
      color: "#f2b44b !important",
      textDecoration: "underline",
      textUnderlineOffset: "2px",
      cursor: "pointer",
    },
    ".cm-jump-flash": {
      backgroundColor: "#2c2417 !important",
      transition: "background-color 0.4s ease",
    },
    ".cm-find-match": {
      backgroundColor: "#3b2f19",
      borderRadius: "2px",
    },
    ".cm-find-match-active": {
      backgroundColor: "#523e1a",
      outline: "1px solid #e5a02c",
      borderRadius: "2px",
    },
  },
  { dark: true },
);

export const CodeViewer = forwardRef<CodeViewerHandle, CodeViewerProps>(function CodeViewer(
  { value, language, editable = false, onChange, onSave, onSymbolJump, onContextAction },
  ref,
) {
  const { bi } = useI18n();
  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const findInputRef = useRef<HTMLInputElement | null>(null);
  const flashTimerRef = useRef<number | null>(null);
  const lastMouseRef = useRef<{ x: number; y: number } | null>(null);
  const editableCompRef = useRef<Compartment>(new Compartment());
  const readOnlyCompRef = useRef<Compartment>(new Compartment());
  const undoStackRef = useRef<string[]>([]);
  const redoStackRef = useRef<string[]>([]);
  const lastUndoAtRef = useRef<number>(0);
  const applyingExternalRef = useRef(false);

  const onJumpRef = useRef(onSymbolJump);
  onJumpRef.current = onSymbolJump;
  const onCtxRef = useRef(onContextAction);
  onCtxRef.current = onContextAction;
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const onSaveRef = useRef(onSave);
  onSaveRef.current = onSave;
  const editableRef = useRef(editable);
  editableRef.current = editable;
  const langRef = useRef(language);
  langRef.current = language;

  // IDE Right-Click Context Menu state
  const [ctxMenu, setCtxMenu] = useState<{
    x: number;
    y: number;
    snapshot: CursorSnapshot;
  } | null>(null);

  // In-file search bar state (`⌘F`)
  const [findOpen, setFindOpen] = useState(false);
  const [findQuery, setFindQuery] = useState("");
  const [caseSensitive, setCaseSensitive] = useState(false);
  const [matchPositions, setMatchPositions] = useState<{ from: number; to: number }[]>([]);
  const [activeMatchIdx, setActiveMatchIdx] = useState(0);

  const scrollAndFlashLine = useCallback((lineNumber: number) => {
    const view = viewRef.current;
    if (!view) return;
    const clamped = Math.max(1, Math.min(lineNumber, view.state.doc.lines));
    const line = view.state.doc.line(clamped);
    view.dispatch({
      selection: { anchor: line.from },
      effects: [
        EditorView.scrollIntoView(line.from, { y: "center" }),
        setFlashLineEffect.of(clamped),
      ],
    });
    if (flashTimerRef.current) window.clearTimeout(flashTimerRef.current);
    flashTimerRef.current = window.setTimeout(() => {
      viewRef.current?.dispatch({ effects: setFlashLineEffect.of(null) });
    }, 1500);
  }, []);

  const resolveAtPos = useCallback((view: EditorView, pos: number): SymbolJumpTarget | null => {
    const line = view.state.doc.lineAt(pos);
    const col = pos - line.from;
    return resolveSymbolAtPosition(view.state.doc.toString(), line.text, col, line.from, langRef.current);
  }, []);

  const triggerGoToDefAtCursor = useCallback((): boolean => {
    const view = viewRef.current;
    if (!view || !onJumpRef.current) return false;
    const head = view.state.selection.main.head;
    const resolved = resolveAtPos(view, head);
    if (!resolved) return false;
    onJumpRef.current(resolved);
    return true;
  }, [resolveAtPos]);

  const buildSnapshotFromView = useCallback((view: EditorView, posOverride?: number): CursorSnapshot => {
    const sel = view.state.selection.main;
    const pos = posOverride ?? sel.head;
    const line = view.state.doc.lineAt(pos);
    const col = pos - line.from;
    const selectedText = sel.empty ? "" : view.state.doc.sliceString(sel.from, sel.to);
    return {
      lineNumber: line.number,
      col,
      lineText: line.text,
      selectedText,
      word: extractWordAtColumn(line.text, col),
      target: resolveSymbolAtPosition(
        view.state.doc.toString(),
        line.text,
        col,
        line.from,
        langRef.current,
      ),
    };
  }, []);

  const getSymbolAtCursor = useCallback(() => {
    const view = viewRef.current;
    if (!view) return { target: null, word: null };
    const snap = buildSnapshotFromView(view);
    return { target: snap.target, word: snap.word };
  }, [buildSnapshotFromView]);

  const getCursorSnapshot = useCallback((): CursorSnapshot | null => {
    const view = viewRef.current;
    if (!view) return null;
    return buildSnapshotFromView(view);
  }, [buildSnapshotFromView]);

  useImperativeHandle(
    ref,
    () => ({
      openFind() {
        setFindOpen(true);
        window.setTimeout(() => {
          findInputRef.current?.focus();
          findInputRef.current?.select();
        }, 15);
      },
      goToLine(lineNumber: number) {
        scrollAndFlashLine(lineNumber);
      },
      jumpToMember(memberName: string, preferMethod = true) {
        const view = viewRef.current;
        if (!view) return false;
        const lineNo = findMemberLineInJava(view.state.doc.toString(), memberName, preferMethod);
        if (lineNo !== null) {
          scrollAndFlashLine(lineNo);
          return true;
        }
        return false;
      },
      jumpToSmaliMethod(methodName: string): boolean {
        const view = viewRef.current;
        if (!view || !methodName) return false;
        const lines = view.state.doc.toString().split("\n");
        const needle = ` ${methodName}(`;
        const idx = lines.findIndex((l) => l.startsWith(".method ") && l.includes(needle));
        if (idx === -1) return false;
        scrollAndFlashLine(idx + 1);
        return true;
      },
      focusEditor() {
        viewRef.current?.focus();
      },
      triggerGoToDefAtCursor,
      getSymbolAtCursor,
      getCursorSnapshot,
    }),
    [getCursorSnapshot, getSymbolAtCursor, scrollAndFlashLine, triggerGoToDefAtCursor],
  );

  // Recompute in-file find matches
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    if (!findOpen || !findQuery) {
      setMatchPositions([]);
      setActiveMatchIdx(0);
      view.dispatch({ effects: setFindHighlightsEffect.of({ matches: [], activeIdx: -1 }) });
      return;
    }
    const text = view.state.doc.toString();
    const hay = caseSensitive ? text : text.toLowerCase();
    const needle = caseSensitive ? findQuery : findQuery.toLowerCase();
    const hits: { from: number; to: number }[] = [];
    let idx = 0;
    while (hits.length < 1000) {
      const found = hay.indexOf(needle, idx);
      if (found === -1) break;
      hits.push({ from: found, to: found + needle.length });
      idx = found + Math.max(1, needle.length);
    }
    setMatchPositions(hits);
    const nextIdx = hits.length > 0 ? Math.min(activeMatchIdx, hits.length - 1) : 0;
    setActiveMatchIdx(nextIdx);
    view.dispatch({
      effects: [
        setFindHighlightsEffect.of({ matches: hits, activeIdx: nextIdx }),
        ...(hits[nextIdx]
          ? [EditorView.scrollIntoView(hits[nextIdx].from, { y: "center" })]
          : []),
      ],
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [findOpen, findQuery, caseSensitive, value]);

  const stepMatch = useCallback(
    (delta: number) => {
      const view = viewRef.current;
      if (!view || matchPositions.length === 0) return;
      const next = (activeMatchIdx + delta + matchPositions.length) % matchPositions.length;
      setActiveMatchIdx(next);
      view.dispatch({
        selection: { anchor: matchPositions[next].from, head: matchPositions[next].to },
        effects: [
          setFindHighlightsEffect.of({ matches: matchPositions, activeIdx: next }),
          EditorView.scrollIntoView(matchPositions[next].from, { y: "center" }),
        ],
      });
    },
    [activeMatchIdx, matchPositions],
  );

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    const updateHoverHighlight = (view: EditorView, x: number, y: number, modHeld: boolean) => {
      if (!modHeld || !onJumpRef.current) {
        view.dispatch({ effects: setHoverLinkEffect.of(null) });
        return;
      }
      const pos = view.posAtCoords({ x, y });
      if (pos === null) {
        view.dispatch({ effects: setHoverLinkEffect.of(null) });
        return;
      }
      const resolved = resolveAtPos(view, pos);
      if (resolved) {
        view.dispatch({ effects: setHoverLinkEffect.of({ from: resolved.from, to: resolved.to }) });
      } else {
        view.dispatch({ effects: setHoverLinkEffect.of(null) });
      }
    };

    const domEventsExt = EditorView.domEventHandlers({
      mousemove(event, view) {
        lastMouseRef.current = { x: event.clientX, y: event.clientY };
        updateHoverHighlight(view, event.clientX, event.clientY, event.metaKey || event.ctrlKey);
        return false;
      },
      mouseleave(_event, view) {
        lastMouseRef.current = null;
        view.dispatch({ effects: setHoverLinkEffect.of(null) });
        return false;
      },
      mousedown(event, view) {
        setCtxMenu(null);
        if (!(event.metaKey || event.ctrlKey) || event.button !== 0 || !onJumpRef.current) {
          return false;
        }
        const pos = view.posAtCoords({ x: event.clientX, y: event.clientY });
        if (pos === null) return false;
        const resolved = resolveAtPos(view, pos);
        if (resolved) {
          event.preventDefault();
          view.dispatch({ effects: setHoverLinkEffect.of(null) });
          onJumpRef.current(resolved);
          return true;
        }
        return false;
      },
      contextmenu(event, view) {
        if (!onCtxRef.current) return false;
        event.preventDefault();
        const pos = view.posAtCoords({ x: event.clientX, y: event.clientY });
        const sel = view.state.selection.main;
        let usePos = sel.head;
        if (pos !== null) {
          // Only move cursor if user right-clicked outside their current text selection
          if (sel.empty || pos < sel.from || pos > sel.to) {
            view.dispatch({ selection: { anchor: pos } });
          }
          usePos = pos;
        }
        const snap = buildSnapshotFromView(view, usePos);
        const menuW = 248;
        const menuH = 290;
        const clampedX = Math.min(event.clientX, Math.max(8, window.innerWidth - menuW - 10));
        const clampedY = Math.min(event.clientY, Math.max(8, window.innerHeight - menuH - 10));
        setCtxMenu({ x: clampedX, y: clampedY, snapshot: snap });
        return true;
      },
    });

    const runRedo = (view: EditorView) => {
      if (!editableRef.current) return false;
      const next = redoStackRef.current.pop();
      if (next === undefined) return true;
      const cur = view.state.doc.toString();
      undoStackRef.current.push(cur);
      applyingExternalRef.current = true;
      view.dispatch({ changes: { from: 0, to: cur.length, insert: next } });
      applyingExternalRef.current = false;
      onChangeRef.current?.(next);
      return true;
    };

    const editKeymap = keymap.of([
      {
        key: "Mod-s",
        run: () => {
          if (editableRef.current && onSaveRef.current) {
            onSaveRef.current();
            return true;
          }
          return false;
        },
      },
      {
        key: "Tab",
        run: (view) => {
          if (!editableRef.current) return false;
          const { from, to } = view.state.selection.main;
          view.dispatch({
            changes: { from, to, insert: "    " },
            selection: { anchor: from + 4 },
          });
          return true;
        },
      },
      {
        key: "Mod-z",
        run: (view) => {
          if (!editableRef.current) return false;
          const prev = undoStackRef.current.pop();
          if (prev === undefined) return true;
          const cur = view.state.doc.toString();
          redoStackRef.current.push(cur);
          applyingExternalRef.current = true;
          view.dispatch({ changes: { from: 0, to: cur.length, insert: prev } });
          applyingExternalRef.current = false;
          onChangeRef.current?.(prev);
          return true;
        },
      },
      { key: "Mod-Shift-z", run: runRedo },
      { key: "Mod-y", run: runRedo },
    ]);

    const updateExt = EditorView.updateListener.of((update) => {
      if (!update.docChanged || applyingExternalRef.current || !editableRef.current) return;
      const prevDoc = update.startState.doc.toString();
      const nextDoc = update.state.doc.toString();
      const now = Date.now();
      if (
        undoStackRef.current.length === 0 ||
        now - lastUndoAtRef.current > 350 ||
        Math.abs(nextDoc.length - prevDoc.length) > 8
      ) {
        undoStackRef.current.push(prevDoc);
        if (undoStackRef.current.length > 60) {
          undoStackRef.current.shift();
        }
        lastUndoAtRef.current = now;
      }
      redoStackRef.current = [];
      onChangeRef.current?.(nextDoc);
    });

    const extensions = [
      lineNumbers(),
      highlightActiveLine(),
      readOnlyCompRef.current.of(EditorState.readOnly.of(!editableRef.current)),
      editableCompRef.current.of(EditorView.editable.of(editableRef.current)),
      darkTheme,
      syntaxHighlighting(darkHighlight),
      hoverLinkField,
      flashLineField,
      findHighlightsField,
      editKeymap,
      updateExt,
      domEventsExt,
    ];
    if (language === "java") extensions.push(java());
    if (language === "xml") extensions.push(xml());

    undoStackRef.current = [];
    redoStackRef.current = [];

    const view = new EditorView({
      state: EditorState.create({ doc: value, extensions }),
      parent: host,
    });
    viewRef.current = view;

    const onWindowKeyDown = (e: KeyboardEvent) => {
      if ((e.key === "Meta" || e.key === "Control") && lastMouseRef.current && viewRef.current) {
        updateHoverHighlight(viewRef.current, lastMouseRef.current.x, lastMouseRef.current.y, true);
      }
    };
    const onWindowKeyUp = (e: KeyboardEvent) => {
      if ((e.key === "Meta" || e.key === "Control") && viewRef.current) {
        viewRef.current.dispatch({ effects: setHoverLinkEffect.of(null) });
      }
    };
    const onWindowBlur = () => {
      viewRef.current?.dispatch({ effects: setHoverLinkEffect.of(null) });
      setCtxMenu(null);
    };
    const onGlobalClick = () => setCtxMenu(null);
    window.addEventListener("keydown", onWindowKeyDown);
    window.addEventListener("keyup", onWindowKeyUp);
    window.addEventListener("blur", onWindowBlur);
    window.addEventListener("click", onGlobalClick);

    return () => {
      window.removeEventListener("keydown", onWindowKeyDown);
      window.removeEventListener("keyup", onWindowKeyUp);
      window.removeEventListener("blur", onWindowBlur);
      window.removeEventListener("click", onGlobalClick);
      if (flashTimerRef.current) window.clearTimeout(flashTimerRef.current);
      view.destroy();
      viewRef.current = null;
    };
  }, [buildSnapshotFromView, language, resolveAtPos]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: [
        readOnlyCompRef.current.reconfigure(EditorState.readOnly.of(!editable)),
        editableCompRef.current.reconfigure(EditorView.editable.of(editable)),
      ],
    });
  }, [editable]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (current !== value) {
      applyingExternalRef.current = true;
      view.dispatch({
        changes: { from: 0, to: current.length, insert: value },
        effects: [setHoverLinkEffect.of(null), setFlashLineEffect.of(null)],
      });
      applyingExternalRef.current = false;
    }
  }, [value]);

  return (
    <div
      className={`cm-wrapper ${editable ? "cm-editor-editing" : ""}`}
      style={editable ? { boxShadow: "inset 2px 0 0 var(--accent)" } : undefined}
    >
      {findOpen && (
        <div className="cm-find-bar">
          <Search size={13} color="var(--text-muted)" />
          <input
            ref={findInputRef}
            className="cm-find-input"
            placeholder={bi("当前文件查找… (Enter 下一个)", "Find in file… (Enter for next)")}
            value={findQuery}
            onChange={(e) => {
              setFindQuery(e.target.value);
              setActiveMatchIdx(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                stepMatch(e.shiftKey ? -1 : 1);
              } else if (e.key === "Escape") {
                e.preventDefault();
                setFindOpen(false);
              }
            }}
          />
          <button
            type="button"
            className={`tree-mini-btn mono ${caseSensitive ? "active-mini" : ""}`}
            title={bi("区分大小写", "Match case")}
            onClick={() => setCaseSensitive((v) => !v)}
          >
            Aa
          </button>
          <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)", minWidth: 44, textAlign: "center" }}>
            {matchPositions.length > 0 ? `${activeMatchIdx + 1}/${matchPositions.length}` : "0/0"}
          </span>
          <button
            type="button"
            className="tree-mini-btn"
            title={bi(
              `上一个 (${IS_MAC ? "⇧Enter" : "Shift+Enter"})`,
              `Previous (${IS_MAC ? "⇧Enter" : "Shift+Enter"})`,
            )}
            disabled={matchPositions.length === 0}
            onClick={() => stepMatch(-1)}
          >
            <ChevronUp size={12} />
          </button>
          <button
            type="button"
            className="tree-mini-btn"
            title={bi("下一个 (Enter)", "Next (Enter)")}
            disabled={matchPositions.length === 0}
            onClick={() => stepMatch(1)}
          >
            <ChevronDown size={12} />
          </button>
          <button
            type="button"
            className="tree-mini-btn"
            title={bi("关闭 (Esc)", "Close (Esc)")}
            onClick={() => setFindOpen(false)}
          >
            <X size={12} />
          </button>
        </div>
      )}
      <div ref={hostRef} className="cm-host" />
      {ctxMenu && (
        <div
          className="cm-context-menu"
          style={{ left: ctxMenu.x, top: ctxMenu.y }}
          onClick={(e) => e.stopPropagation()}
        >
          <div className="cm-ctx-head mono">
            {bi(`第 ${ctxMenu.snapshot.lineNumber} 行`, `Line ${ctxMenu.snapshot.lineNumber}`)}
            {ctxMenu.snapshot.word ? ` · ${ctxMenu.snapshot.word}` : ""}
          </div>
          {ctxMenu.snapshot.target && (
            <button
              className="cm-ctx-item"
              onClick={() => {
                const snap = ctxMenu.snapshot;
                setCtxMenu(null);
                onCtxRef.current?.("goto_def", snap);
              }}
            >
              <CornerDownRight size={13} />
              <span>{bi("跳转到定义", "Go to Definition")}</span>
              <kbd className="cm-ctx-kbd">Enter</kbd>
            </button>
          )}
          <button
            className="cm-ctx-item"
            onClick={() => {
              const snap = ctxMenu.snapshot;
              setCtxMenu(null);
              onCtxRef.current?.("find_xrefs", snap);
            }}
          >
            <Radar size={13} />
            <span>{bi("查找交叉引用 (XRef)", "Find Cross-References (XRef)")}</span>
            <kbd className="cm-ctx-kbd">X</kbd>
          </button>
          {language === "java" && (
            <>
              <button
                className="cm-ctx-item"
                onClick={() => {
                  const snap = ctxMenu.snapshot;
                  setCtxMenu(null);
                  onCtxRef.current?.("type_hierarchy", snap);
                }}
              >
                <GitFork size={13} />
                <span>{bi("查看类继承树", "Type Hierarchy")}</span>
                <kbd className="cm-ctx-kbd">H</kbd>
              </button>
              <div className="cm-ctx-sep" />
              <button
                className="cm-ctx-item"
                onClick={() => {
                  const snap = ctxMenu.snapshot;
                  setCtxMenu(null);
                  onCtxRef.current?.("rename", snap);
                }}
              >
                <Pencil size={13} />
                <span>{bi("修改 / 重命名符号、参数、变量…", "Rename Symbol, Parameter, Local…")}</span>
                <kbd className="cm-ctx-kbd">Space</kbd>
              </button>
              <button
                className="cm-ctx-item"
                onClick={() => {
                  const snap = ctxMenu.snapshot;
                  setCtxMenu(null);
                  onCtxRef.current?.("comment", snap);
                }}
              >
                <MessageSquarePlus size={13} />
                <span>{bi("添加行级 / 符号备注…", "Add Line / Symbol Comment…")}</span>
                <kbd className="cm-ctx-kbd">C</kbd>
              </button>
              <button
                className="cm-ctx-item"
                onClick={() => {
                  const snap = ctxMenu.snapshot;
                  setCtxMenu(null);
                  onCtxRef.current?.("bookmark", snap);
                }}
              >
                <BookmarkPlus size={13} />
                <span>{bi("加入书签", "Add Bookmark")}</span>
                <kbd className="cm-ctx-kbd">B</kbd>
              </button>
            </>
          )}
          <div className="cm-ctx-sep" />
          <button
            className="cm-ctx-item"
            onClick={() => {
              const snap = ctxMenu.snapshot;
              setCtxMenu(null);
              onCtxRef.current?.("decode", snap);
            }}
          >
            <KeyRound size={13} />
            <span>
              {ctxMenu.snapshot.selectedText
                ? bi("解密 / 解码选中文本…", "Decode / Decrypt Selection…")
                : bi("打开逆向解密工具箱…", "Open Crypto / Decoder Toolbox…")}
            </span>
            <kbd className="cm-ctx-kbd">D</kbd>
          </button>
          <button
            className="cm-ctx-item"
            onClick={async () => {
              const txt = ctxMenu.snapshot.selectedText || ctxMenu.snapshot.lineText;
              setCtxMenu(null);
              await navigator.clipboard?.writeText(txt);
            }}
          >
            <Copy size={13} />
            <span>
              {ctxMenu.snapshot.selectedText
                ? bi("复制选中文本", "Copy Selection")
                : bi("复制当前行", "Copy Current Line")}
            </span>
            <kbd className="cm-ctx-kbd">{modKey("C")}</kbd>
          </button>
        </div>
      )}
    </div>
  );
});
