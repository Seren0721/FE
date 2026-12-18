import { useCallback, useState } from "react";
import { feApi } from "../api/client";
import { biStatic } from "../i18n";
import type { RecentProjectEntry } from "../types";

export function useRecentProjects(
  openApkByPath: (path: string) => Promise<void>,
  showToast: (msg: string) => void,
) {
  const [recentOpen, setRecentOpen] = useState(false);
  const [recentProjects, setRecentProjects] = useState<RecentProjectEntry[]>([]);

  const refreshRecentProjects = useCallback(async () => {
    try {
      const items = await feApi.listRecent();
      setRecentProjects(items);
    } catch (err) {
      console.debug("[FE] listRecent failed:", err);
    }
  }, []);

  const handleOpenRecentModal = useCallback(() => {
    void refreshRecentProjects();
    setRecentOpen(true);
  }, [refreshRecentProjects]);

  const handleOpenRecentProject = useCallback(
    (entry: RecentProjectEntry) => {
      if (!entry.exists) {
        showToast(biStatic(`文件不存在或已被移动：${entry.file_name}`, `File missing or moved: ${entry.file_name}`));
        return;
      }
      setRecentOpen(false);
      void openApkByPath(entry.path);
    },
    [openApkByPath, showToast],
  );

  const handleTogglePinRecent = useCallback(
    async (entry: RecentProjectEntry) => {
      try {
        const updated = await feApi.pinRecent(entry.path, !entry.pinned);
        setRecentProjects(updated);
      } catch (err) {
        showToast(err instanceof Error ? err.message : String(err));
      }
    },
    [showToast],
  );

  const handleRemoveRecent = useCallback(
    async (entry: RecentProjectEntry) => {
      try {
        const updated = await feApi.removeRecent(entry.path);
        setRecentProjects(updated);
      } catch (err) {
        showToast(err instanceof Error ? err.message : String(err));
      }
    },
    [showToast],
  );

  const handleClearRecent = useCallback(
    async (missingOnly: boolean) => {
      try {
        const updated = await feApi.clearRecent(missingOnly);
        setRecentProjects(updated);
        showToast(
          missingOnly
            ? biStatic("已清理失效的最近项目记录", "Cleared missing recent projects")
            : biStatic("已清空最近项目记录", "Cleared all recent projects"),
        );
      } catch (err) {
        showToast(err instanceof Error ? err.message : String(err));
      }
    },
    [showToast],
  );

  return {
    recentOpen,
    setRecentOpen,
    recentProjects,
    refreshRecentProjects,
    handleOpenRecentModal,
    handleOpenRecentProject,
    handleTogglePinRecent,
    handleRemoveRecent,
    handleClearRecent,
  };
}
