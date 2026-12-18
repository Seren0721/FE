//! JADX-style hierarchical package & APK file directory tree builder with lazy per-node expansion.
//!
//! Built once per `ApkSession` from `CachedDexIndex` and ZIP Central Directory metadata so
//! expanding any package/folder on a 70,000+ class APK takes <1ms with zero DOM bloat.

use crate::{ApkSession, FastClassEntry};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Serialize)]
pub struct TreeNode {
    pub id: String,
    pub label: String,
    /// `root` | `package` | `class` | `interface` | `enum` | `dir` | `xml` | `arsc` | `text` | `so` | `file`
    pub kind: String,
    pub has_children: bool,
    pub child_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub is_app_package: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize)]
pub struct TreeChildrenResponse {
    pub parent_id: String,
    pub total_children: usize,
    pub offset: usize,
    pub limit: usize,
    pub items: Vec<TreeNode>,
}

pub(crate) struct CachedTreeIndex {
    /// Top-level JADX roots (`源代码`, `AndroidManifest.xml`, `resources.arsc`, `资源与文件`, `Native 动态库`).
    roots: Vec<TreeNode>,
    /// Map from parent node id (`root:source`, `pkg:...`, `root:resources`, `dir:...`, `root:native`, `abi:...`)
    /// to sorted child nodes.
    children_by_parent: HashMap<String, Vec<TreeNode>>,
}

#[derive(Default)]
struct PkgTrieNode {
    sub_pkgs: BTreeMap<String, PkgTrieNode>,
    classes: Vec<usize>, // indices into `CachedDexIndex.classes`
    total_classes: usize,
}

#[derive(Default)]
struct ZipDirNode {
    sub_dirs: BTreeMap<String, ZipDirNode>,
    files: Vec<(String, String, u64)>, // (display_name, full_path, uncompressed_size)
    total_files: usize,
}

impl ApkSession {
    pub(crate) fn ensure_tree_index(&self) -> &CachedTreeIndex {
        self.tree_cache.get_or_init(|| self.build_tree_index())
    }

    /// Returns paginated children for a JADX tree node (`parent_id = None` returns top-level roots).
    pub fn tree_children(
        &self,
        parent_id: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> TreeChildrenResponse {
        let index = self.ensure_tree_index();
        let lim = if limit == 0 { 500 } else { limit.min(2000) };

        let (key, slice): (String, &[TreeNode]) =
            match parent_id.map(str::trim).filter(|s| !s.is_empty()) {
                None | Some("root") => ("root".to_string(), &index.roots),
                Some(pid) => (
                    pid.to_string(),
                    index
                        .children_by_parent
                        .get(pid)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]),
                ),
            };

        let total_children = slice.len();
        let end = offset.saturating_add(lim).min(total_children);
        let items = if offset < total_children {
            slice[offset..end].to_vec()
        } else {
            Vec::new()
        };

        TreeChildrenResponse {
            parent_id: key,
            total_children,
            offset,
            limit: lim,
            items,
        }
    }

    fn build_tree_index(&self) -> CachedTreeIndex {
        let fast = self.ensure_fast_dex_index();
        let mut children_by_parent: HashMap<String, Vec<TreeNode>> = HashMap::new();

        // Detect main app package from AndroidManifest.xml so we can pin/highlight it at top.
        let mut tmp_a = Vec::new();
        let mut tmp_g = Vec::new();
        let main_pkg = self
            .load_manifest_internal(&mut tmp_a, &mut tmp_g)
            .map(|(info, _)| info.package)
            .filter(|p| !p.is_empty());

        // 1. Build Java package trie from all DEX classes
        let mut pkg_root = PkgTrieNode::default();
        for (idx, entry) in fast.classes.iter().enumerate() {
            let name = &entry.item.name;
            if let Some((pkg_part, _cls_part)) = name.rsplit_once('.') {
                let mut cur = &mut pkg_root;
                for seg in pkg_part.split('.') {
                    cur = cur.sub_pkgs.entry(seg.to_string()).or_default();
                }
                cur.classes.push(idx);
            } else {
                // Default (unnamed) package
                let cur = pkg_root
                    .sub_pkgs
                    .entry("<default>".to_string())
                    .or_default();
                cur.classes.push(idx);
            }
        }
        compute_pkg_totals(&mut pkg_root);

        // Materialize compacted package tree (`com.example.demo` collapses single-child chains)
        let mut source_top = Vec::new();
        materialize_pkg_children(
            &pkg_root,
            "",
            &fast.classes,
            main_pkg.as_deref(),
            &mut source_top,
            &mut children_by_parent,
        );

        // If the APK's main package exists deep inside e.g. `com` -> `example` -> `demo`,
        // pin a quick-jump shortcut node right at the top of `源代码` for fast navigation.
        if let Some(ref mp) = main_pkg {
            let main_key = format!("pkg:{mp}");
            if children_by_parent.contains_key(&main_key)
                && !source_top.iter().any(|n| n.id == main_key)
            {
                let count = count_pkg_classes(&pkg_root, mp);
                if count > 0 {
                    source_top.insert(
                        0,
                        TreeNode {
                            id: main_key,
                            label: mp.clone(),
                            kind: "package".into(),
                            has_children: true,
                            child_count: count,
                            subtitle: Some("主包".into()),
                            is_app_package: true,
                            target: None,
                        },
                    );
                }
            }
        }
        children_by_parent.insert("root:source".into(), source_top);

        // 2. Build ZIP Resource / Assets file tree + Native ABI tree
        let mut res_root = ZipDirNode::default();
        let mut native_by_abi: BTreeMap<String, Vec<(String, String, u64)>> = BTreeMap::new();
        let mut has_manifest = false;
        let mut has_arsc = false;

        for entry in self.archive.entries() {
            let name = entry.name.as_str();
            if name.ends_with('/') {
                continue;
            }
            if name == "AndroidManifest.xml" {
                has_manifest = true;
                continue;
            }
            if name == "resources.arsc" {
                has_arsc = true;
                continue;
            }
            if name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/') {
                continue;
            }
            if let Some(rest) = name.strip_prefix("lib/")
                && let Some((abi, fname)) = rest.split_once('/')
                && fname.ends_with(".so")
            {
                native_by_abi.entry(abi.to_string()).or_default().push((
                    fname.to_string(),
                    name.to_string(),
                    entry.uncompressed_size,
                ));
                continue;
            }

            let parts: Vec<&str> = name.split('/').collect();
            let mut cur = &mut res_root;
            for dir_seg in &parts[..parts.len() - 1] {
                cur = cur.sub_dirs.entry((*dir_seg).to_string()).or_default();
            }
            cur.files.push((
                parts[parts.len() - 1].to_string(),
                name.to_string(),
                entry.uncompressed_size,
            ));
        }
        compute_zip_totals(&mut res_root);

        let mut res_top = Vec::new();
        materialize_zip_children(&res_root, "", &mut res_top, &mut children_by_parent);
        children_by_parent.insert("root:resources".into(), res_top);

        // Native `.so` tree grouped by ABI
        let mut native_total = 0usize;
        let mut abi_nodes = Vec::new();
        for (abi, mut libs) in native_by_abi {
            libs.sort_by(|a, b| a.0.cmp(&b.0));
            native_total += libs.len();
            let abi_id = format!("abi:{abi}");
            let lib_nodes: Vec<TreeNode> = libs
                .into_iter()
                .map(|(fname, full, size)| TreeNode {
                    id: format!("so:{full}"),
                    label: fname,
                    kind: "so".into(),
                    has_children: false,
                    child_count: 0,
                    subtitle: Some(format_compact_size(size)),
                    is_app_package: false,
                    target: Some(full),
                })
                .collect();
            abi_nodes.push(TreeNode {
                id: abi_id.clone(),
                label: abi,
                kind: "dir".into(),
                has_children: true,
                child_count: lib_nodes.len(),
                subtitle: None,
                is_app_package: false,
                target: None,
            });
            children_by_parent.insert(abi_id, lib_nodes);
        }
        children_by_parent.insert("root:native".into(), abi_nodes);

        // 3. Assemble JADX-style top-level roots
        let mut roots = vec![TreeNode {
            id: "root:source".into(),
            label: "源代码".into(),
            kind: "root".into(),
            has_children: !fast.classes.is_empty(),
            child_count: fast.classes.len(),
            subtitle: Some(format!("{} DEX", fast.dex_files.len())),
            is_app_package: false,
            target: None,
        }];

        if has_manifest {
            roots.push(TreeNode {
                id: "manifest:AndroidManifest.xml".into(),
                label: "AndroidManifest.xml".into(),
                kind: "xml".into(),
                has_children: false,
                child_count: 0,
                subtitle: Some("清单".into()),
                is_app_package: false,
                target: Some("AndroidManifest.xml".into()),
            });
        }
        if has_arsc {
            roots.push(TreeNode {
                id: "arsc:resources.arsc".into(),
                label: "resources.arsc".into(),
                kind: "arsc".into(),
                has_children: false,
                child_count: 0,
                subtitle: Some("资源表".into()),
                is_app_package: false,
                target: Some("resources.arsc".into()),
            });
        }

        roots.push(TreeNode {
            id: "root:resources".into(),
            label: "资源与文件".into(),
            kind: "root".into(),
            has_children: res_root.total_files > 0,
            child_count: res_root.total_files,
            subtitle: None,
            is_app_package: false,
            target: None,
        });

        if native_total > 0 {
            roots.push(TreeNode {
                id: "root:native".into(),
                label: "Native 动态库".into(),
                kind: "root".into(),
                has_children: true,
                child_count: native_total,
                subtitle: Some(".so".into()),
                is_app_package: false,
                target: None,
            });
        }

        roots.push(TreeNode {
            id: "sign:signatures".into(),
            label: "APK 签名与证书".into(),
            kind: "sign".into(),
            has_children: false,
            child_count: 0,
            subtitle: Some(if self.archive.has_apk_sig_block() {
                "v2/v3".into()
            } else {
                "证书".into()
            }),
            is_app_package: false,
            target: Some("signatures".into()),
        });

        CachedTreeIndex {
            roots,
            children_by_parent,
        }
    }
}

fn compute_pkg_totals(node: &mut PkgTrieNode) -> usize {
    let mut sum = node.classes.len();
    for child in node.sub_pkgs.values_mut() {
        sum += compute_pkg_totals(child);
    }
    node.total_classes = sum;
    sum
}

fn count_pkg_classes(root: &PkgTrieNode, dotted: &str) -> usize {
    let mut cur = root;
    for seg in dotted.split('.') {
        let Some(next) = cur.sub_pkgs.get(seg) else {
            return 0;
        };
        cur = next;
    }
    cur.total_classes
}

fn materialize_pkg_children(
    node: &PkgTrieNode,
    parent_pkg: &str,
    all_classes: &[FastClassEntry],
    main_pkg: Option<&str>,
    out_list: &mut Vec<TreeNode>,
    children_map: &mut HashMap<String, Vec<TreeNode>>,
) {
    // 1. Sub-packages first (with JADX/IntelliJ single-child package compaction!)
    for (seg, child) in &node.sub_pkgs {
        let mut label = seg.clone();
        let mut full_pkg = if parent_pkg.is_empty() {
            seg.clone()
        } else {
            format!("{parent_pkg}.{seg}")
        };
        let mut cur = child;

        // Compact middle packages like `com` -> `example` -> `app` when there are no
        // direct classes and only a single sub-package (never compact `<default>`).
        while seg != "<default>" && cur.classes.is_empty() && cur.sub_pkgs.len() == 1 {
            // Stop compacting right at the app's main package boundary if reached
            if main_pkg == Some(full_pkg.as_str()) {
                break;
            }
            let (next_seg, next_node) = cur.sub_pkgs.iter().next().expect("len == 1");
            label.push('.');
            label.push_str(next_seg);
            full_pkg.push('.');
            full_pkg.push_str(next_seg);
            cur = next_node;
        }

        let pkg_id = format!("pkg:{full_pkg}");
        let is_main = main_pkg == Some(full_pkg.as_str());

        let mut grand_children = Vec::new();
        materialize_pkg_children(
            cur,
            &full_pkg,
            all_classes,
            main_pkg,
            &mut grand_children,
            children_map,
        );
        children_map.insert(pkg_id.clone(), grand_children);

        out_list.push(TreeNode {
            id: pkg_id,
            label,
            kind: "package".into(),
            has_children: cur.total_classes > 0,
            child_count: cur.total_classes,
            subtitle: if is_main { Some("主包".into()) } else { None },
            is_app_package: is_main,
            target: None,
        });
    }

    // 2. Direct classes in this package sorted alphabetically
    let mut class_nodes: Vec<TreeNode> = node
        .classes
        .iter()
        .map(|&idx| {
            let entry = &all_classes[idx];
            let c = &entry.item;
            let short_name = c.name.rsplit('.').next().unwrap_or(&c.name);
            let kind = if c.access_flags.iter().any(|f| f == "interface") {
                "interface"
            } else if c.access_flags.iter().any(|f| f == "enum") {
                "enum"
            } else {
                "class"
            };
            let dex_tag = entry.dex.replace("classes", "d").replace(".dex", "");
            TreeNode {
                id: c.canonical_id.clone(),
                label: short_name.to_string(),
                kind: kind.into(),
                has_children: false,
                child_count: 0,
                subtitle: Some(dex_tag),
                is_app_package: false,
                target: Some(c.name.clone()),
            }
        })
        .collect();
    class_nodes.sort_by(|a, b| a.label.cmp(&b.label));
    out_list.extend(class_nodes);
}

fn compute_zip_totals(node: &mut ZipDirNode) -> usize {
    let mut sum = node.files.len();
    for child in node.sub_dirs.values_mut() {
        sum += compute_zip_totals(child);
    }
    node.total_files = sum;
    sum
}

fn materialize_zip_children(
    node: &ZipDirNode,
    parent_path: &str,
    out_list: &mut Vec<TreeNode>,
    children_map: &mut HashMap<String, Vec<TreeNode>>,
) {
    for (dir_name, child) in &node.sub_dirs {
        let full = if parent_path.is_empty() {
            dir_name.clone()
        } else {
            format!("{parent_path}/{dir_name}")
        };
        let dir_id = format!("dir:{full}");
        let mut grand = Vec::new();
        materialize_zip_children(child, &full, &mut grand, children_map);
        children_map.insert(dir_id.clone(), grand);

        out_list.push(TreeNode {
            id: dir_id,
            label: dir_name.clone(),
            kind: "dir".into(),
            has_children: child.total_files > 0,
            child_count: child.total_files,
            subtitle: None,
            is_app_package: false,
            target: None,
        });
    }

    let mut files = node.files.clone();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    for (fname, full, size) in files {
        let lower = fname.to_ascii_lowercase();
        let kind = if lower.ends_with(".xml") {
            "xml"
        } else if lower.ends_with(".png")
            || lower.ends_with(".jpg")
            || lower.ends_with(".jpeg")
            || lower.ends_with(".webp")
            || lower.ends_with(".gif")
            || lower.ends_with(".bmp")
            || lower.ends_with(".ico")
            || lower.ends_with(".svg")
        {
            "image"
        } else if lower.ends_with(".mp3")
            || lower.ends_with(".wav")
            || lower.ends_with(".ogg")
            || lower.ends_with(".m4a")
        {
            "audio"
        } else if lower.ends_with(".json")
            || lower.ends_with(".txt")
            || lower.ends_with(".properties")
            || lower.ends_with(".mf")
            || lower.ends_with(".sf")
            || lower.ends_with(".js")
            || lower.ends_with(".html")
            || lower.ends_with(".css")
            || lower.ends_with(".pro")
            || lower.ends_with(".cfg")
            || lower.ends_with(".ini")
            || lower.ends_with(".md")
            || lower.ends_with(".version")
        {
            "text"
        } else {
            "file"
        };
        out_list.push(TreeNode {
            id: format!("file:{full}"),
            label: fname,
            kind: kind.into(),
            has_children: false,
            child_count: 0,
            subtitle: Some(format_compact_size(size)),
            is_app_package: false,
            target: Some(full),
        });
    }
}

fn format_compact_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1}M", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.0}K", bytes as f64 / 1024.0)
    } else {
        format!("{bytes}B")
    }
}
