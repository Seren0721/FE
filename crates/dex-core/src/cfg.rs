//! Control Flow Graph (CFG) construction from decoded Dalvik bytecode + try/catch edges.

use crate::bytecode::MethodCode;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize)]
pub struct ExceptionEdge {
    pub exception_type: Option<String>,
    pub target_block: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct BasicBlock {
    pub id: usize,
    pub start_pc: u32,
    pub end_pc: u32,
    pub insn_indices: Vec<usize>,
    pub succs: Vec<usize>,
    pub preds: Vec<usize>,
    pub exception_succs: Vec<ExceptionEdge>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ControlFlowGraph {
    pub blocks: Vec<BasicBlock>,
}

impl ControlFlowGraph {
    pub fn build(code: &MethodCode) -> Self {
        let exec_indices: Vec<usize> = code
            .insns
            .iter()
            .enumerate()
            .filter_map(|(i, insn)| (!insn.is_payload).then_some(i))
            .collect();
        if exec_indices.is_empty() {
            return Self { blocks: Vec::new() };
        }

        // Fast-path: straight-line single-block method (no tries, no internal branches/switches/exits).
        // Accounts for ~65-75% of all methods in commercial APKs (getters, setters, bridges, constructors).
        if code.tries.is_empty() {
            let last_pos = exec_indices.len() - 1;
            let is_single_block = exec_indices[..last_pos].iter().all(|&idx| {
                let insn = &code.insns[idx];
                insn.branch_target.is_none()
                    && insn.switch_cases.is_empty()
                    && !insn.is_unconditional_goto()
                    && !insn.is_conditional_branch()
                    && !insn.is_switch()
                    && !insn.is_return()
                    && !insn.is_throw()
            }) && {
                let last = &code.insns[exec_indices[last_pos]];
                last.branch_target.is_none() && last.switch_cases.is_empty()
            };
            if is_single_block {
                let first_insn = &code.insns[exec_indices[0]];
                let last_insn = &code.insns[exec_indices[last_pos]];
                return Self {
                    blocks: vec![BasicBlock {
                        id: 0,
                        start_pc: first_insn.pc,
                        end_pc: last_insn.pc + last_insn.width as u32,
                        insn_indices: exec_indices,
                        succs: Vec::new(),
                        preds: Vec::new(),
                        exception_succs: Vec::new(),
                    }],
                };
            }
        }

        let mut pc_to_exec_pos: BTreeMap<u32, usize> = BTreeMap::new();
        for (pos, &idx) in exec_indices.iter().enumerate() {
            pc_to_exec_pos.insert(code.insns[idx].pc, pos);
        }

        let mut leaders: BTreeSet<u32> = BTreeSet::new();
        leaders.insert(code.insns[exec_indices[0]].pc);

        for (pos, &idx) in exec_indices.iter().enumerate() {
            let insn = &code.insns[idx];
            if let Some(target) = insn.branch_target
                && pc_to_exec_pos.contains_key(&target)
            {
                leaders.insert(target);
            }
            for &(_, target) in &insn.switch_cases {
                if pc_to_exec_pos.contains_key(&target) {
                    leaders.insert(target);
                }
            }
            if (insn.is_unconditional_goto()
                || insn.is_conditional_branch()
                || insn.is_switch()
                || insn.is_return()
                || insn.is_throw())
                && let Some(&next_idx) = exec_indices.get(pos + 1)
            {
                leaders.insert(code.insns[next_idx].pc);
            }
        }

        for t in &code.tries {
            if pc_to_exec_pos.contains_key(&t.start_pc) {
                leaders.insert(t.start_pc);
            }
            if pc_to_exec_pos.contains_key(&t.end_pc) {
                leaders.insert(t.end_pc);
            }
            for h in &t.handlers {
                if pc_to_exec_pos.contains_key(&h.handler_pc) {
                    leaders.insert(h.handler_pc);
                }
            }
        }

        let mut blocks: Vec<BasicBlock> = Vec::new();
        let mut pc_to_block: BTreeMap<u32, usize> = BTreeMap::new();

        for &idx in &exec_indices {
            let insn = &code.insns[idx];
            if leaders.contains(&insn.pc) || blocks.is_empty() {
                let id = blocks.len();
                pc_to_block.insert(insn.pc, id);
                blocks.push(BasicBlock {
                    id,
                    start_pc: insn.pc,
                    end_pc: insn.pc + insn.width as u32,
                    insn_indices: vec![idx],
                    succs: Vec::new(),
                    preds: Vec::new(),
                    exception_succs: Vec::new(),
                });
            } else {
                let b = blocks.last_mut().unwrap();
                b.insn_indices.push(idx);
                b.end_pc = insn.pc + insn.width as u32;
            }
        }

        let block_count = blocks.len();
        for (bid, block) in blocks.iter_mut().enumerate() {
            let last_idx = *block.insn_indices.last().unwrap();
            let last = &code.insns[last_idx];
            let mut succs = Vec::new();

            if last.is_unconditional_goto() {
                if let Some(t) = last.branch_target
                    && let Some(&tb) = pc_to_block.get(&t)
                {
                    push_unique(&mut succs, tb);
                }
            } else if last.is_conditional_branch() {
                if let Some(t) = last.branch_target
                    && let Some(&tb) = pc_to_block.get(&t)
                {
                    push_unique(&mut succs, tb);
                }
                if bid + 1 < block_count {
                    push_unique(&mut succs, bid + 1);
                }
            } else if last.is_switch() {
                for &(_, t) in &last.switch_cases {
                    if let Some(&tb) = pc_to_block.get(&t) {
                        push_unique(&mut succs, tb);
                    }
                }
                if bid + 1 < block_count {
                    push_unique(&mut succs, bid + 1);
                }
            } else if !last.is_return() && !last.is_throw() && bid + 1 < block_count {
                push_unique(&mut succs, bid + 1);
            }

            let start_pc = block.start_pc;
            let end_pc = block.end_pc;
            let mut exc_succs = Vec::new();
            for t in &code.tries {
                if start_pc < t.end_pc && end_pc > t.start_pc {
                    for h in &t.handlers {
                        if let Some(&tb) = pc_to_block.get(&h.handler_pc) {
                            exc_succs.push(ExceptionEdge {
                                exception_type: h.exception_type.clone(),
                                target_block: tb,
                            });
                        }
                    }
                }
            }

            block.succs = succs;
            block.exception_succs = exc_succs;
        }

        // Populate predecessor links
        let mut pred_edges: Vec<(usize, usize)> = Vec::new();
        for b in &blocks {
            for &s in &b.succs {
                pred_edges.push((s, b.id));
            }
            for e in &b.exception_succs {
                pred_edges.push((e.target_block, b.id));
            }
        }
        for (target, pred) in pred_edges {
            push_unique(&mut blocks[target].preds, pred);
        }

        Self { blocks }
    }
}

fn push_unique(v: &mut Vec<usize>, item: usize) {
    if !v.contains(&item) {
        v.push(item);
    }
}
