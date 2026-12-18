import { useCallback, useMemo, useState } from "react";
import { biStatic } from "../i18n";
import type { StagedArscPatch, StagedPatchSet } from "../types";

export const EMPTY_STAGED_PATCHES: StagedPatchSet = {
  textFiles: {},
  smaliClasses: {},
  arscEntries: {},
};

export function useStagedPatches(showToast: (msg: string) => void) {
  const [stagedPatches, setStagedPatches] = useState<StagedPatchSet>(EMPTY_STAGED_PATCHES);

  const resetStagedPatches = useCallback(() => {
    setStagedPatches(EMPTY_STAGED_PATCHES);
  }, []);

  const handleStageTextChange = useCallback(
    (path: string, original: string, nextContent: string, language: "xml" | "smali" | "java") => {
      setStagedPatches((prev) => {
        const nextFiles = { ...prev.textFiles };
        if (nextContent === original) {
          delete nextFiles[path];
        } else {
          nextFiles[path] = { path, original, content: nextContent, language };
        }
        return { ...prev, textFiles: nextFiles };
      });
    },
    [],
  );

  const handleStageSmaliChange = useCallback(
    (className: string, original: string, nextContent: string) => {
      setStagedPatches((prev) => {
        const nextSmali = { ...prev.smaliClasses };
        if (nextContent === original) {
          delete nextSmali[className];
        } else {
          nextSmali[className] = { className, original, content: nextContent };
        }
        return { ...prev, smaliClasses: nextSmali };
      });
    },
    [],
  );

  const handleStageArscPatch = useCallback((key: string, patch: StagedArscPatch) => {
    setStagedPatches((prev) => {
      const nextArsc = { ...prev.arscEntries };
      if (patch.newValue === patch.originalValue) {
        delete nextArsc[key];
      } else {
        nextArsc[key] = patch;
      }
      return { ...prev, arscEntries: nextArsc };
    });
  }, []);

  const handleRevertTextPatch = useCallback(
    (path: string) => {
      setStagedPatches((prev) => {
        const nextFiles = { ...prev.textFiles };
        delete nextFiles[path];
        return { ...prev, textFiles: nextFiles };
      });
      showToast(biStatic(`已还原 ${path} 为原始内容`, `Reverted ${path} to original content`));
    },
    [showToast],
  );

  const handleRevertSmaliPatch = useCallback(
    (className: string) => {
      setStagedPatches((prev) => {
        const nextSmali = { ...prev.smaliClasses };
        delete nextSmali[className];
        return { ...prev, smaliClasses: nextSmali };
      });
      showToast(biStatic(`已还原 ${className} 的 Smali 修改`, `Reverted Smali edits for ${className}`));
    },
    [showToast],
  );

  const handleRevertArscPatch = useCallback(
    (key: string) => {
      setStagedPatches((prev) => {
        const nextArsc = { ...prev.arscEntries };
        delete nextArsc[key];
        return { ...prev, arscEntries: nextArsc };
      });
      showToast(biStatic("已还原该资源项为原始值", "Reverted resource entry to original value"));
    },
    [showToast],
  );

  const modifiedClassesSet = useMemo(
    () => new Set(Object.keys(stagedPatches.smaliClasses)),
    [stagedPatches.smaliClasses],
  );

  const modifiedFilesSet = useMemo(
    () => new Set(Object.keys(stagedPatches.textFiles)),
    [stagedPatches.textFiles],
  );

  const arscModified = Object.keys(stagedPatches.arscEntries).length > 0;
  const totalStagedCount =
    Object.keys(stagedPatches.smaliClasses).length +
    Object.keys(stagedPatches.textFiles).length +
    Object.keys(stagedPatches.arscEntries).length;

  return {
    stagedPatches,
    modifiedClassesSet,
    modifiedFilesSet,
    arscModified,
    totalStagedCount,
    resetStagedPatches,
    handleStageTextChange,
    handleStageSmaliChange,
    handleStageArscPatch,
    handleRevertTextPatch,
    handleRevertSmaliPatch,
    handleRevertArscPatch,
  };
}
