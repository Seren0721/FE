//! Dominator tree, dominance frontiers, immediate post-dominators, and natural loop detection
//! for Dalvik CFGs (supporting Cytron SSA construction and JADX-grade Region Tree recovery).

use dex_core::ControlFlowGraph;
use std::collections::{BTreeSet, HashSet, VecDeque};

#[derive(Debug, Clone)]
pub struct DomInfo {
    pub rpo: Vec<usize>,
    /// Immediate dominator for each basic block (`idom[0] = Some(0)`).
    pub idom: Vec<Option<usize>>,
    /// Children of each block in the dominator tree (`dom_children[p]` contains `b` iff `idom[b] == Some(p)` and `b != p`).
    pub dom_children: Vec<Vec<usize>>,
    /// Dominance frontier `DF(b)` for each block (over normal + exception edges, used by Cytron SSA).
    pub dom_frontier: Vec<Vec<usize>>,
    /// Immediate post-dominator `post_idom[b]` (over normal edges, `None` for exit/unreachable blocks).
    pub post_idom: Vec<Option<usize>>,
    /// Maps loop header block -> set of blocks belonging to that natural loop.
    pub natural_loops: Vec<(usize, HashSet<usize>)>,
    pub back_edges: HashSet<(usize, usize)>,
}

impl DomInfo {
    pub fn compute(cfg: &ControlFlowGraph) -> Self {
        let n = cfg.blocks.len();
        if n == 0 {
            return Self {
                rpo: Vec::new(),
                idom: Vec::new(),
                dom_children: Vec::new(),
                dom_frontier: Vec::new(),
                post_idom: Vec::new(),
                natural_loops: Vec::new(),
                back_edges: HashSet::new(),
            };
        }
        // Fast-path: single acyclic basic block (no outgoing edges or exception handlers).
        if n == 1
            && cfg.blocks[0].succs.is_empty()
            && cfg.blocks[0].exception_succs.is_empty()
        {
            return Self {
                rpo: vec![0],
                idom: vec![Some(0)],
                dom_children: vec![Vec::new()],
                dom_frontier: vec![Vec::new()],
                post_idom: vec![None],
                natural_loops: Vec::new(),
                back_edges: HashSet::new(),
            };
        }

        // Build full CFG adjacency (normal + exception handler edges) for complete reachability & SSA.
        let mut all_succs: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut all_preds: Vec<Vec<usize>> = vec![Vec::new(); n];
        for b in 0..n {
            for &s in &cfg.blocks[b].succs {
                if s < n && !all_succs[b].contains(&s) {
                    all_succs[b].push(s);
                    all_preds[s].push(b);
                }
            }
            for e in &cfg.blocks[b].exception_succs {
                let s = e.target_block;
                if s < n && !all_succs[b].contains(&s) {
                    all_succs[b].push(s);
                    all_preds[s].push(b);
                }
            }
        }

        // Iterative DFS to compute Reverse Post-Order from entry block 0 (covering normal + exception edges).
        let mut visited = vec![false; n];
        let mut postorder = Vec::with_capacity(n);
        let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
        visited[0] = true;

        while let Some((b, next_i)) = stack.pop() {
            let succs = &all_succs[b];
            if next_i < succs.len() {
                stack.push((b, next_i + 1));
                let s = succs[next_i];
                if s < n && !visited[s] {
                    visited[s] = true;
                    stack.push((s, 0));
                }
            } else {
                postorder.push(b);
            }
        }
        postorder.reverse();
        let rpo = postorder;

        let mut rpo_pos = vec![None; n];
        for (pos, &b) in rpo.iter().enumerate() {
            rpo_pos[b] = Some(pos);
        }

        // Cooper-Harvey-Kennedy iterative dominator algorithm (over normal + exception edges).
        let mut idom: Vec<Option<usize>> = vec![None; n];
        idom[0] = Some(0);

        let mut changed = true;
        let mut guard = 0usize;
        while changed && guard < n.saturating_mul(4).max(16) {
            changed = false;
            guard += 1;
            for &b in rpo.iter().skip(1) {
                let mut new_idom: Option<usize> = None;
                for &p in &all_preds[b] {
                    if idom[p].is_some() {
                        new_idom = Some(match new_idom {
                            None => p,
                            Some(cur) => intersect(p, cur, &idom, &rpo_pos),
                        });
                    }
                }
                if new_idom.is_some() && idom[b] != new_idom {
                    idom[b] = new_idom;
                    changed = true;
                }
            }
        }

        // Dominator tree children
        let mut dom_children: Vec<Vec<usize>> = vec![Vec::new(); n];
        for &b in &rpo {
            if let Some(p) = idom[b]
                && p != b
            {
                dom_children[p].push(b);
            }
        }

        // Dominance Frontier DF(b) (Cooper-Harvey-Kennedy, O(E)) over normal + exception edges
        let mut df_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
        for &b in &rpo {
            if all_preds[b].len() < 2 {
                continue;
            }
            for &p in &all_preds[b] {
                if idom[p].is_none() {
                    continue;
                }
                let mut runner = p;
                let mut steps = 0usize;
                while Some(runner) != idom[b] && steps <= n {
                    df_sets[runner].insert(b);
                    steps += 1;
                    match idom[runner] {
                        Some(next) if next != runner => runner = next,
                        _ => break,
                    }
                }
            }
        }
        let dom_frontier: Vec<Vec<usize>> = df_sets
            .into_iter()
            .map(|s| s.into_iter().collect())
            .collect();

        // Immediate post-dominators over normal control-flow edges (with virtual exit node `n`).
        let post_idom = compute_post_dominators(cfg, n);

        // Detect back-edges (u -> h on normal edges where h dominates u) and collect natural loop bodies.
        let mut back_edges = HashSet::new();
        let mut loop_bodies: std::collections::BTreeMap<usize, HashSet<usize>> =
            std::collections::BTreeMap::new();

        for &u in &rpo {
            for &h in &cfg.blocks[u].succs {
                if dominates(h, u, &idom) {
                    back_edges.insert((u, h));
                    let body = loop_bodies.entry(h).or_default();
                    body.insert(h);
                    if u != h {
                        let mut work = VecDeque::new();
                        if body.insert(u) {
                            work.push_back(u);
                        }
                        while let Some(curr) = work.pop_front() {
                            for &p in &cfg.blocks[curr].preds {
                                if rpo_pos[p].is_some() && body.insert(p) {
                                    work.push_back(p);
                                }
                            }
                        }
                    }
                }
            }
        }

        let natural_loops = loop_bodies.into_iter().collect();

        Self {
            rpo,
            idom,
            dom_children,
            dom_frontier,
            post_idom,
            natural_loops,
            back_edges,
        }
    }

    pub fn loop_body_for_header(&self, header: usize) -> Option<&HashSet<usize>> {
        self.natural_loops
            .iter()
            .find(|(h, _)| *h == header)
            .map(|(_, body)| body)
    }

    pub fn dominates(&self, a: usize, b: usize) -> bool {
        dominates(a, b, &self.idom)
    }
}

/// Computes immediate post-dominators using a virtual exit node `v_exit = n` connected from all
/// normal-edge exit blocks (`succs.is_empty()`). Returns `None` when a block's immediate
/// post-dominator is the virtual exit (meaning branches diverge to separate returns/throws).
fn compute_post_dominators(cfg: &ControlFlowGraph, n: usize) -> Vec<Option<usize>> {
    let total = n + 1;
    let v_exit = n;
    let mut rev_succs: Vec<Vec<usize>> = vec![Vec::new(); total];
    let mut rev_preds: Vec<Vec<usize>> = vec![Vec::new(); total];

    for b in 0..n {
        if cfg.blocks[b].succs.is_empty() {
            rev_succs[v_exit].push(b);
            rev_preds[b].push(v_exit);
        } else {
            for &s in &cfg.blocks[b].succs {
                if s < n {
                    rev_succs[s].push(b);
                    rev_preds[b].push(s);
                }
            }
        }
    }

    // Reverse post-order from `v_exit` on the reversed CFG
    let mut visited = vec![false; total];
    let mut post = Vec::with_capacity(total);
    let mut stack = vec![(v_exit, 0usize)];
    visited[v_exit] = true;
    while let Some((u, idx)) = stack.pop() {
        if idx < rev_succs[u].len() {
            stack.push((u, idx + 1));
            let nxt = rev_succs[u][idx];
            if !visited[nxt] {
                visited[nxt] = true;
                stack.push((nxt, 0));
            }
        } else {
            post.push(u);
        }
    }
    post.reverse();
    let mut rpo_pos = vec![None; total];
    for (i, &u) in post.iter().enumerate() {
        rpo_pos[u] = Some(i);
    }

    let mut pidom: Vec<Option<usize>> = vec![None; total];
    pidom[v_exit] = Some(v_exit);

    let mut changed = true;
    let mut guard = 0usize;
    while changed && guard < total.saturating_mul(4).max(16) {
        changed = false;
        guard += 1;
        for &b in post.iter().skip(1) {
            let mut new_p: Option<usize> = None;
            for &s in &rev_preds[b] {
                if pidom[s].is_some() {
                    new_p = Some(match new_p {
                        None => s,
                        Some(cur) => intersect(s, cur, &pidom, &rpo_pos),
                    });
                }
            }
            if new_p.is_some() && pidom[b] != new_p {
                pidom[b] = new_p;
                changed = true;
            }
        }
    }

    (0..n)
        .map(|b| pidom[b].filter(|&p| p != v_exit && p != b))
        .collect()
}

fn dominates(a: usize, mut b: usize, idom: &[Option<usize>]) -> bool {
    let mut steps = 0;
    while steps <= idom.len() {
        if b == a {
            return true;
        }
        match idom.get(b).copied().flatten() {
            Some(parent) if parent != b => {
                b = parent;
                steps += 1;
            }
            _ => return false,
        }
    }
    false
}

fn intersect(
    mut b1: usize,
    mut b2: usize,
    idom: &[Option<usize>],
    rpo_pos: &[Option<usize>],
) -> usize {
    let mut guard = 0usize;
    while b1 != b2 && guard <= idom.len() * 2 {
        guard += 1;
        let p1 = rpo_pos[b1].unwrap_or(usize::MAX);
        let p2 = rpo_pos[b2].unwrap_or(usize::MAX);
        if p1 > p2 {
            b1 = idom[b1].unwrap_or(0);
        } else if p2 > p1 {
            b2 = idom[b2].unwrap_or(0);
        } else {
            break;
        }
    }
    b1
}
