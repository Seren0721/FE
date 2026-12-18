import { useCallback, useMemo, useState, type RefObject } from "react";
import { feApi } from "../api/client";
import { biStatic } from "../i18n";
import type { AnnotateModalRequest } from "../components/AnnotateModal";
import type { CodeViewerHandle, CursorSnapshot } from "../components/CodeViewer";
import type { AnnotationEntry, ClassOutlineData } from "../types";
import { inspectCursorContext } from "../utils/symbolJump";

interface UseAnnotationsOptions {
  selectedClass: string | null;
  javaCode: string;
  outline: ClassOutlineData | null;
  codeViewerRef: RefObject<CodeViewerHandle | null>;
  openClass: (
    cls: string,
    fromHistory?: boolean,
    member?: string,
    targetLine?: number,
  ) => Promise<void>;
  showToast: (msg: string) => void;
  setError: (msg: string | null) => void;
}

export function useAnnotations({
  selectedClass,
  javaCode,
  outline,
  codeViewerRef,
  openClass,
  showToast,
  setError,
}: UseAnnotationsOptions) {
  const [annotations, setAnnotations] = useState<AnnotationEntry[]>([]);
  const [annotateReq, setAnnotateReq] = useState<AnnotateModalRequest | null>(null);

  const refreshAnnotations = useCallback(async () => {
    try {
      const res = await feApi.listAnnotations();
      setAnnotations(res.data.items ?? []);
    } catch (err) {
      console.debug("[FE] listAnnotations skipped:", err);
    }
  }, []);

  const classAliases = useMemo(() => {
    const map: Record<string, string> = {};
    for (const a of annotations) {
      if (a.kind === "rename" && a.canonical_id.startsWith("class:")) {
        map[a.canonical_id.slice("class:".length)] = a.value;
      }
    }
    return map;
  }, [annotations]);

  const renameMap = useMemo(() => {
    const map: Record<string, string> = {};
    for (const a of annotations) {
      if (a.kind === "rename") {
        map[a.canonical_id] = a.value;
      }
    }
    return map;
  }, [annotations]);

  const existingAnnotationsMap = useMemo(() => {
    const map: Record<string, string> = {};
    for (const a of annotations) {
      map[`${a.kind}::${a.canonical_id}`] = a.value;
    }
    return map;
  }, [annotations]);

  const openAnnotateModal = useCallback(
    (mode: "rename" | "comment", snapshotOverride?: CursorSnapshot | null) => {
      if (!selectedClass) return;
      const snap = snapshotOverride ?? codeViewerRef.current?.getCursorSnapshot();
      const target = inspectCursorContext(
        javaCode,
        snap?.lineNumber ?? 1,
        snap?.col ?? 0,
        selectedClass,
        outline?.outline ?? null,
        renameMap,
      );
      setAnnotateReq({
        mode,
        className: selectedClass,
        target,
      });
    },
    [codeViewerRef, javaCode, outline, renameMap, selectedClass],
  );

  const handleSaveAnnotation = useCallback(
    async (canonicalId: string, kind: "rename" | "comment", value: string) => {
      try {
        await feApi.upsertAnnotation(canonicalId, kind, value);
        await refreshAnnotations();
        if (selectedClass) {
          await openClass(selectedClass, true);
        }
        showToast(
          kind === "rename"
            ? biStatic(`重命名「${value}」已保存并刷新`, `Renamed to "${value}" — saved & refreshed`)
            : biStatic("分析备注已保存并刷新", "Analysis note saved & refreshed"),
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    },
    [openClass, refreshAnnotations, selectedClass, setError, showToast],
  );

  const handleDeleteAnnotation = useCallback(
    async (canonicalId: string, kind: string, key?: string | null) => {
      try {
        await feApi.deleteAnnotation(canonicalId, kind, key ?? null);
        await refreshAnnotations();
        if (selectedClass) {
          await openClass(selectedClass, true);
        }
        showToast(biStatic("已撤销该条逆向记录并刷新视图", "Removed annotation and refreshed view"));
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    },
    [openClass, refreshAnnotations, selectedClass, setError, showToast],
  );

  const handleBookmarkCurrent = useCallback(
    async (snapshotOverride?: CursorSnapshot | null) => {
      if (!selectedClass) return;
      const snap = snapshotOverride ?? codeViewerRef.current?.getCursorSnapshot();
      const simpleClass = selectedClass.split(".").pop() || selectedClass;
      const lineNo = snap?.lineNumber ?? 1;
      const canonicalId = lineNo > 1 ? `line:${selectedClass}#${lineNo}` : `class:${selectedClass}`;
      const defaultLabel =
        lineNo > 1
          ? `${simpleClass}:${lineNo}${snap?.word ? ` (${snap.word})` : ""}`
          : simpleClass;
      const label = window.prompt(biStatic("请输入书签名称：", "Enter bookmark name:"), defaultLabel);
      if (!label || !label.trim()) return;
      try {
        await feApi.upsertAnnotation(canonicalId, "bookmark", label.trim(), "label");
        await refreshAnnotations();
        showToast(biStatic(`已添加书签：${label.trim()}`, `Bookmark added: ${label.trim()}`));
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    },
    [codeViewerRef, refreshAnnotations, selectedClass, setError, showToast],
  );

  const handleJumpToAnnotation = useCallback(
    (canonicalId: string) => {
      if (canonicalId.startsWith("line:")) {
        const rest = canonicalId.slice("line:".length);
        const hashIdx = rest.lastIndexOf("#");
        const cls = hashIdx >= 0 ? rest.slice(0, hashIdx) : rest;
        const ln = hashIdx >= 0 ? Number.parseInt(rest.slice(hashIdx + 1), 10) : undefined;
        void openClass(cls, false, undefined, Number.isFinite(ln) ? ln : undefined);
        return;
      }
      if (canonicalId.startsWith("param:") || canonicalId.startsWith("local:")) {
        const stripped = canonicalId.replace(/^(param|local):/, "").replace(/^method:/, "");
        const [cls, rest] = stripped.split("#");
        const member = rest?.split(/[(:]/)[0];
        void openClass(cls, false, member);
        return;
      }
      if (canonicalId.startsWith("method:") || canonicalId.startsWith("field:")) {
        const stripped = canonicalId.replace(/^(method|field):/, "");
        const [cls, rest] = stripped.split("#");
        const member = rest?.split(/[(:]/)[0];
        void openClass(cls, false, member);
        return;
      }
      if (canonicalId.startsWith("class:")) {
        void openClass(canonicalId.slice("class:".length));
      }
    },
    [openClass],
  );

  const clearAnnotations = useCallback(() => {
    setAnnotations([]);
  }, []);

  return {
    annotations,
    annotateReq,
    setAnnotateReq,
    classAliases,
    renameMap,
    existingAnnotationsMap,
    refreshAnnotations,
    clearAnnotations,
    openAnnotateModal,
    handleSaveAnnotation,
    handleDeleteAnnotation,
    handleBookmarkCurrent,
    handleJumpToAnnotation,
  };
}
