import { type RefObject, useCallback, useEffect, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Cpu,
  Crosshair,
  Database,
  File,
  FileCode2,
  FileText,
  Folder,
  FolderCode,
  FolderOpen,
  Image as ImageIcon,
  Loader2,
  Minimize2,
  Music,
  Package,
  ShieldCheck,
  X,
} from "lucide-react";
import { feApi } from "../api/client";
import { useI18n } from "../i18n";
import type { ClassListItem, TreeNode } from "../types";
import { modKey } from "../utils/platform";

interface NodeBucket {
  items: TreeNode[];
  total: number;
  loading: boolean;
}

interface FileTreeProps {
  apkKey: string;
  mainPackage?: string | null;
  classAliases?: Record<string, string>;
  modifiedClasses?: Set<string>;
  modifiedFiles?: Set<string>;
  arscModified?: boolean;
  selectedNodeId: string | null;
  filterText: string;
  onFilterChange: (value: string) => void;
  filterInputRef?: RefObject<HTMLInputElement | null>;
  filteredClasses: ClassListItem[];
  filteredTotal: number;
  filteredHasMore: boolean;
  filteredLoading: boolean;
  onLoadMoreFiltered: () => void;
  onSelectClass: (className: string) => void;
  onSelectManifest: () => void;
  onSelectArsc: () => void;
  onSelectResourceFile: (filePath: string, kind: string) => void;
  onSelectNativeLib: (member: string) => void;
  onSelectSignatures: () => void;
}

function NodeIcon({ node, expanded }: { node: TreeNode; expanded: boolean }) {
  switch (node.kind) {
    case "root":
      if (node.id === "root:source") {
        return <FolderCode size={14} color="#c4c4cc" style={{ flexShrink: 0 }} />;
      }
      if (node.id === "root:native") {
        return <Cpu size={14} color="#a1a1aa" style={{ flexShrink: 0 }} />;
      }
      return expanded ? (
        <FolderOpen size={14} color="#a1a1aa" style={{ flexShrink: 0 }} />
      ) : (
        <Folder size={14} color="#a1a1aa" style={{ flexShrink: 0 }} />
      );
    case "package":
      return (
        <Package
          size={13}
          color={node.is_app_package ? "#e4e4e7" : "#7c7c86"}
          style={{ flexShrink: 0 }}
        />
      );
    case "class":
      return <span className="sym-badge sym-c">C</span>;
    case "interface":
      return <span className="sym-badge sym-i">I</span>;
    case "enum":
      return <span className="sym-badge sym-e">E</span>;
    case "xml":
      return <FileCode2 size={13} color="#a1a1aa" style={{ flexShrink: 0 }} />;
    case "arsc":
      return <Database size={13} color="#a1a1aa" style={{ flexShrink: 0 }} />;
    case "image":
      return <ImageIcon size={13} color="#8e8e98" style={{ flexShrink: 0 }} />;
    case "audio":
      return <Music size={13} color="#8e8e98" style={{ flexShrink: 0 }} />;
    case "sign":
      return <ShieldCheck size={13} color="#a1a1aa" style={{ flexShrink: 0 }} />;
    case "so":
      return <Cpu size={13} color="#a1a1aa" style={{ flexShrink: 0 }} />;
    case "text":
      return <FileText size={13} color="#8e8e98" style={{ flexShrink: 0 }} />;
    case "dir":
      return expanded ? (
        <FolderOpen size={13} color="#8e8e98" style={{ flexShrink: 0 }} />
      ) : (
        <Folder size={13} color="#7c7c86" style={{ flexShrink: 0 }} />
      );
    default:
      return <File size={13} color="#71717a" style={{ flexShrink: 0 }} />;
  }
}

export function FileTree({
  apkKey,
  mainPackage,
  classAliases,
  modifiedClasses,
  modifiedFiles,
  arscModified,
  selectedNodeId,
  filterText,
  onFilterChange,
  filterInputRef,
  filteredClasses,
  filteredTotal,
  filteredHasMore,
  filteredLoading,
  onLoadMoreFiltered,
  onSelectClass,
  onSelectManifest,
  onSelectArsc,
  onSelectResourceFile,
  onSelectNativeLib,
  onSelectSignatures,
}: FileTreeProps) {
  const { bi } = useI18n();
  const [roots, setRoots] = useState<TreeNode[]>([]);
  const [rootsLoading, setRootsLoading] = useState(false);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [buckets, setBuckets] = useState<Record<string, NodeBucket>>({});

  const displayNodeLabel = (node: TreeNode): string => {
    switch (node.id) {
      case "root:source":
        return bi("源代码", "Source Code");
      case "root:resources":
        return bi("资源与文件", "Resources & Files");
      case "root:native":
        return bi("Native 动态库", "Native Libraries");
      case "sign:signatures":
        return bi("APK 签名与证书", "APK Signatures & Certs");
      default:
        return node.label;
    }
  };

  const displayNodeSubtitle = (node: TreeNode): string | undefined => {
    if (!node.subtitle) return undefined;
    if (node.id === "manifest:AndroidManifest.xml") return bi("清单", "Manifest");
    if (node.id === "arsc:resources.arsc") return bi("资源表", "Resources");
    if (node.id === "sign:signatures" && node.subtitle !== "v2/v3") return bi("证书", "Certs");
    return node.subtitle;
  };

  const loadChildren = useCallback(async (parentId: string, offset = 0, append = false) => {
    setBuckets((prev) => ({
      ...prev,
      [parentId]: {
        items: prev[parentId]?.items ?? [],
        total: prev[parentId]?.total ?? 0,
        loading: true,
      },
    }));
    try {
      const res = await feApi.tree(parentId, offset, 500);
      setBuckets((prev) => ({
        ...prev,
        [parentId]: {
          items: append ? [...(prev[parentId]?.items ?? []), ...res.items] : res.items,
          total: res.total_children,
          loading: false,
        },
      }));
    } catch {
      setBuckets((prev) => ({
        ...prev,
        [parentId]: {
          items: prev[parentId]?.items ?? [],
          total: prev[parentId]?.total ?? 0,
          loading: false,
        },
      }));
    }
  }, []);

  // Reload tree whenever a new APK is opened; auto-expand `源代码` and the main app package!
  useEffect(() => {
    if (!apkKey) return;
    let cancelled = false;
    setExpanded({});
    setBuckets({});
    setRootsLoading(true);

    feApi
      .tree(null, 0, 100)
      .then(async (res) => {
        if (cancelled) return;
        setRoots(res.items);
        setRootsLoading(false);

        if (res.items.some((n) => n.id === "root:source" && n.has_children)) {
          setExpanded({ "root:source": true });
          const src = await feApi.tree("root:source", 0, 500);
          if (cancelled) return;
          setBuckets({
            "root:source": {
              items: src.items,
              total: src.total_children,
              loading: false,
            },
          });
        }
      })
      .catch(() => {
        if (!cancelled) {
          setRoots([]);
          setRootsLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [apkKey]);

  const toggleExpand = useCallback(
    (nodeId: string) => {
      setExpanded((prev) => {
        const nextOpen = !prev[nodeId];
        if (nextOpen && !buckets[nodeId]) {
          void loadChildren(nodeId, 0, false);
        }
        return { ...prev, [nodeId]: nextOpen };
      });
    },
    [buckets, loadChildren],
  );

  const handleCollapseAll = () => {
    setExpanded({ "root:source": true });
  };

  const handleFocusMainPackage = () => {
    if (!mainPackage) return;
    onFilterChange("");
    const pkgId = `pkg:${mainPackage}`;
    setExpanded((prev) => ({
      ...prev,
      "root:source": true,
      [pkgId]: true,
    }));
    if (!buckets["root:source"]) {
      void loadChildren("root:source", 0, false);
    }
    if (!buckets[pkgId]) {
      void loadChildren(pkgId, 0, false);
    }
  };

  const handleNodeClick = (node: TreeNode) => {
    if (node.has_children) {
      toggleExpand(node.id);
      return;
    }
    if (node.kind === "class" || node.kind === "interface" || node.kind === "enum") {
      if (node.target) onSelectClass(node.target);
    } else if (node.id === "manifest:AndroidManifest.xml") {
      onSelectManifest();
    } else if (node.id === "arsc:resources.arsc") {
      onSelectArsc();
    } else if (node.id === "sign:signatures" || node.kind === "sign") {
      onSelectSignatures();
    } else if (node.kind === "so" && node.target) {
      onSelectNativeLib(node.target);
    } else if (node.target) {
      onSelectResourceFile(node.target, node.kind);
    }
  };

  const renderNodes = (nodes: TreeNode[]) =>
    nodes.map((node) => {
      const isOpen = Boolean(expanded[node.id]);
      const bucket = buckets[node.id];
      const isSelected = selectedNodeId === node.id || (node.target && selectedNodeId === node.target);
      const alias =
        node.target && (node.kind === "class" || node.kind === "interface" || node.kind === "enum")
          ? classAliases?.[node.target]
          : undefined;
      const isModified =
        (node.id === "manifest:AndroidManifest.xml" && modifiedFiles?.has("AndroidManifest.xml")) ||
        (node.id === "arsc:resources.arsc" && Boolean(arscModified)) ||
        (node.target &&
          (node.kind === "class" || node.kind === "interface" || node.kind === "enum") &&
          modifiedClasses?.has(node.target)) ||
        (node.target && modifiedFiles?.has(node.target));

      const labelText = displayNodeLabel(node);
      const subtitleText = displayNodeSubtitle(node);

      return (
        <div key={node.id}>
          <button
            className={`jadx-node ${isSelected ? "selected" : ""}`}
            onClick={() => handleNodeClick(node)}
            title={alias ? `${node.target} → ${alias}` : (node.target ?? labelText)}
          >
            <span className="jadx-chevron">
              {node.has_children ? (
                bucket?.loading ? (
                  <Loader2 size={11} className="spin" />
                ) : isOpen ? (
                  <ChevronDown size={12} />
                ) : (
                  <ChevronRight size={12} />
                )
              ) : null}
            </span>
            <NodeIcon node={node} expanded={isOpen} />
            <span
              className={`jadx-label ${node.is_app_package ? "jadx-main-pkg" : ""}`}
              style={isModified ? { color: "var(--accent)" } : undefined}
            >
              {labelText}
            </span>
            {isModified && (
              <span
                className="mono"
                title={bi("已修改，待重打包", "Modified — staged for repack")}
                style={{
                  fontSize: 10,
                  fontWeight: 700,
                  color: "var(--accent)",
                  padding: "0 4px",
                  borderRadius: 3,
                  background: "rgba(229, 160, 44, 0.14)",
                  flexShrink: 0,
                }}
              >
                M
              </span>
            )}
            {alias && <span className="jadx-alias-tag">{alias}</span>}
            {node.is_app_package && <span className="jadx-tag-main">{bi("主包", "Main")}</span>}
            {node.has_children && node.child_count > 0 ? (
              <span className="jadx-meta">{node.child_count.toLocaleString()}</span>
            ) : subtitleText && !node.is_app_package ? (
              <span className="jadx-meta">{subtitleText}</span>
            ) : null}
          </button>

          {node.has_children && isOpen && (
            <div className="jadx-children">
              {bucket?.loading && bucket.items.length === 0 ? (
                <div className="jadx-empty-row">{bi("正在展开…", "Expanding…")}</div>
              ) : bucket && bucket.items.length > 0 ? (
                <>
                  {renderNodes(bucket.items)}
                  {bucket.items.length < bucket.total && (
                    <button
                      className="btn"
                      style={{
                        width: "calc(100% - 10px)",
                        justifyContent: "center",
                        margin: "4px 4px 6px",
                        fontSize: 11,
                        padding: "4px 8px",
                      }}
                      onClick={() => void loadChildren(node.id, bucket.items.length, true)}
                      disabled={bucket.loading}
                    >
                      {bucket.loading
                        ? bi("加载中…", "Loading…")
                        : bi(
                            `加载更多子项（剩余 ${(bucket.total - bucket.items.length).toLocaleString()} 项）`,
                            `Load more (${(bucket.total - bucket.items.length).toLocaleString()} remaining)`,
                          )}
                    </button>
                  )}
                </>
              ) : (
                <div className="jadx-empty-row">{bi("（空目录）", "(empty)")}</div>
              )}
            </div>
          )}
        </div>
      );
    });

  const isFiltering = filterText.trim().length > 0;

  return (
    <aside className="sidebar">
      <div className="sidebar-head">
        <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
          <input
            ref={filterInputRef}
            className="input"
            style={{ width: "100%", paddingRight: isFiltering ? 26 : 10 }}
            placeholder={bi(
              `过滤类名或包名… (${modKey("P")})`,
              `Filter class or package… (${modKey("P")})`,
            )}
            value={filterText}
            onChange={(e) => onFilterChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                onFilterChange("");
                e.currentTarget.blur();
              } else if (e.key === "Enter" && isFiltering && filteredClasses.length > 0) {
                onSelectClass(filteredClasses[0].name);
              }
            }}
          />
          {isFiltering && (
            <button
              type="button"
              onClick={() => onFilterChange("")}
              title={bi("清除筛选并回到目录树", "Clear filter and return to file tree")}
              style={{
                position: "absolute",
                right: 6,
                background: "none",
                border: "none",
                color: "var(--text-muted)",
                cursor: "pointer",
                padding: 2,
                display: "flex",
              }}
            >
              <X size={13} />
            </button>
          )}
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            marginTop: 7,
            gap: 6,
            fontSize: 11,
            color: "var(--text-muted)",
          }}
        >
          {isFiltering ? (
            <>
              <span>
                {bi(
                  `匹配 ${filteredClasses.length.toLocaleString()} / 共 ${filteredTotal.toLocaleString()} 个类`,
                  `Matched ${filteredClasses.length.toLocaleString()} / ${filteredTotal.toLocaleString()} classes`,
                )}
              </span>
              {filteredLoading && <Loader2 size={12} className="spin" />}
            </>
          ) : (
            <>
              <span style={{ fontWeight: 500 }}>{bi("APK 文件目录树", "APK Explorer")}</span>
              <div style={{ display: "flex", gap: 4 }}>
                {mainPackage && (
                  <button
                    type="button"
                    className="tree-mini-btn"
                    onClick={handleFocusMainPackage}
                    title={bi(`快速展开主包 ${mainPackage}`, `Expand main package ${mainPackage}`)}
                  >
                    <Crosshair size={11} /> {bi("主包", "Main")}
                  </button>
                )}
                <button
                  type="button"
                  className="tree-mini-btn"
                  onClick={handleCollapseAll}
                  title={bi("折叠全部目录", "Collapse all folders")}
                >
                  <Minimize2 size={11} /> {bi("折叠", "Collapse")}
                </button>
              </div>
            </>
          )}
        </div>
      </div>

      <div className="tree-scroll">
        {isFiltering ? (
          <>
            {filteredClasses.length === 0 && !filteredLoading && (
              <div style={{ padding: 12, color: "var(--text-muted)", fontSize: 12 }}>
                {bi(
                  `未找到匹配「${filterText.trim()}」的类。`,
                  `No classes matched "${filterText.trim()}".`,
                )}
              </div>
            )}
            {filteredClasses.map((c) => {
              const lastDot = c.name.lastIndexOf(".");
              const shortName = lastDot >= 0 ? c.name.slice(lastDot + 1) : c.name;
              const pkgName = lastDot >= 0 ? c.name.slice(0, lastDot) : "<default>";
              const isIface = c.access_flags.includes("interface");
              const isEnum = c.access_flags.includes("enum");
              const alias = classAliases?.[c.name];
              return (
                <button
                  key={`${c.dex}:${c.name}`}
                  className={`jadx-search-row ${selectedNodeId === c.name ? "selected" : ""}`}
                  onClick={() => onSelectClass(c.name)}
                  title={alias ? `${c.name} → ${alias}` : c.name}
                >
                  <span className={`sym-badge ${isIface ? "sym-i" : isEnum ? "sym-e" : "sym-c"}`}>
                    {isIface ? "I" : isEnum ? "E" : "C"}
                  </span>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="jadx-label" style={{ display: "flex", alignItems: "center", gap: 5 }}>
                      <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{shortName}</span>
                      {alias && <span className="jadx-alias-tag">{alias}</span>}
                    </div>
                    <div className="jadx-pkg-sub">{pkgName}</div>
                  </div>
                  <span className="jadx-meta">
                    {c.dex.replace("classes", "d").replace(".dex", "")}
                  </span>
                </button>
              );
            })}
            {filteredHasMore && (
              <button
                className="btn"
                style={{ width: "100%", justifyContent: "center", marginTop: 8 }}
                onClick={onLoadMoreFiltered}
                disabled={filteredLoading}
              >
                {filteredLoading
                  ? bi("正在加载更多类…", "Loading more classes…")
                  : bi(
                      `加载更多（剩余 ${(filteredTotal - filteredClasses.length).toLocaleString()} 个）`,
                      `Load more (${(filteredTotal - filteredClasses.length).toLocaleString()} remaining)`,
                    )}
              </button>
            )}
          </>
        ) : rootsLoading ? (
          <div style={{ padding: 14, color: "var(--text-muted)", display: "flex", gap: 6, alignItems: "center" }}>
            <Loader2 size={13} className="spin" /> {bi("正在构建目录树…", "Building file tree…")}
          </div>
        ) : (
          renderNodes(roots)
        )}
      </div>
    </aside>
  );
}
