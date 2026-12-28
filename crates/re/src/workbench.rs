//! Spec 03 Section 2 (`workbench.rs`): Navigation Band, Control Flow Graph (CFG), Call Graph,
//! synchronized 16-byte Hex + non-destructive PatchLedger, semantic disassembly tokens,
//! bounded recursive Xref tree with cycle detection, address expression evaluator, and
//! mutation undo/redo stack.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum bytes read per `read_bytes` slice (64 KiB).
pub const MAX_READ_SLICE_BYTES: usize = 64 * 1024;
/// Maximum recursion depth for `xref_tree` (Spec 03 invariant: default 4, max 8).
pub const MAX_XREF_DEPTH: usize = 8;
/// Maximum total nodes materialized in `xref_tree` (Spec 03 invariant: 512).
pub const MAX_XREF_NODES: usize = 512;
/// Maximum expression nesting depth for `eval_address_expr` (Spec 03 invariant: 32).
pub const MAX_EXPR_DEPTH: usize = 32;

#[derive(Debug, Error)]
pub enum WorkbenchError {
    #[error("expression error: {0}")]
    Expression(String),
    #[error("invalid read slice length {0} (max {MAX_READ_SLICE_BYTES})")]
    SliceTooLarge(usize),
}

/// Segment kind visualized in the top Navigation Band strip.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavBandKind {
    Code,
    Function,
    Data,
    Strings,
    Unexplored,
}

/// Address-range segment in the binary Navigation Band.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavBandSegment {
    pub start: u64,
    pub end: u64,
    pub kind: NavBandKind,
    pub label: String,
}

/// Build sorted, non-overlapping Navigation Band segments from sections and function ranges.
#[must_use]
pub fn build_nav_band(
    sections: &[(u64, u64, bool, String)],
    functions: &[(u64, u64, String)],
) -> Vec<NavBandSegment> {
    let mut out = Vec::new();
    for (start, size, is_exec, name) in sections {
        if *size == 0 {
            continue;
        }
        let end = start.saturating_add(*size);
        let lower = name.to_ascii_lowercase();
        let kind = if *is_exec || lower.contains("text") {
            NavBandKind::Code
        } else if lower.contains("str") || lower.contains("cstring") || lower.contains("rodata") {
            NavBandKind::Strings
        } else {
            NavBandKind::Data
        };
        out.push(NavBandSegment {
            start: *start,
            end,
            kind,
            label: name.clone(),
        });
    }
    for (start, size, name) in functions {
        if *size == 0 {
            continue;
        }
        out.push(NavBandSegment {
            start: *start,
            end: start.saturating_add(*size),
            kind: NavBandKind::Function,
            label: name.clone(),
        });
    }
    out.sort_by_key(|s| (s.start, s.end));
    out
}

/// Branch / control-transfer edge type in a function CFG.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CfgEdgeKind {
    Fallthrough,
    BranchTaken,
    Unconditional,
    Call,
}

/// Directed edge between two basic blocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgEdge {
    pub from_block: u64,
    pub to_block: u64,
    pub kind: CfgEdgeKind,
}

/// Decoded instruction input for CFG and semantic-token analysis.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisasmLine {
    pub address: u64,
    pub size: u8,
    pub mnemonic: String,
    pub operands: String,
    pub branch_target: Option<u64>,
    pub is_call: bool,
    pub is_unconditional_jump: bool,
    pub is_return: bool,
}

/// Basic block inside a function Control Flow Graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub instructions: Vec<DisasmLine>,
}

/// Function Control Flow Graph.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgGraph {
    pub function_start: u64,
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<CfgEdge>,
}

/// Split decoded function instructions into basic blocks and directed control-flow edges.
#[must_use]
pub fn build_cfg(function_start: u64, lines: &[DisasmLine]) -> CfgGraph {
    if lines.is_empty() {
        return CfgGraph {
            function_start,
            blocks: Vec::new(),
            edges: Vec::new(),
        };
    }
    let addr_set: BTreeSet<u64> = lines.iter().map(|l| l.address).collect();
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    leaders.insert(lines[0].address);

    for (i, line) in lines.iter().enumerate() {
        if let Some(target) = line.branch_target {
            if !line.is_call && addr_set.contains(&target) {
                leaders.insert(target);
            }
            if !line.is_call && i + 1 < lines.len() {
                leaders.insert(lines[i + 1].address);
            }
        } else if line.is_return && i + 1 < lines.len() {
            leaders.insert(lines[i + 1].address);
        }
    }

    let mut blocks: Vec<BasicBlock> = Vec::new();
    let mut current: Option<BasicBlock> = None;
    for line in lines {
        if leaders.contains(&line.address) {
            if let Some(prev) = current.take() {
                blocks.push(prev);
            }
            current = Some(BasicBlock {
                start: line.address,
                end: line.address.saturating_add(u64::from(line.size)),
                instructions: vec![line.clone()],
            });
        } else if let Some(ref mut blk) = current {
            blk.end = line.address.saturating_add(u64::from(line.size));
            blk.instructions.push(line.clone());
        }
    }
    if let Some(last) = current {
        blocks.push(last);
    }

    let mut edges = Vec::new();
    for (idx, blk) in blocks.iter().enumerate() {
        let Some(last) = blk.instructions.last() else {
            continue;
        };
        if last.is_call {
            if let Some(target) = last.branch_target {
                edges.push(CfgEdge {
                    from_block: blk.start,
                    to_block: target,
                    kind: CfgEdgeKind::Call,
                });
            }
            if let Some(next_blk) = blocks.get(idx + 1) {
                edges.push(CfgEdge {
                    from_block: blk.start,
                    to_block: next_blk.start,
                    kind: CfgEdgeKind::Fallthrough,
                });
            }
        } else if last.is_unconditional_jump {
            if let Some(target) = last.branch_target {
                edges.push(CfgEdge {
                    from_block: blk.start,
                    to_block: target,
                    kind: CfgEdgeKind::Unconditional,
                });
            }
        } else if let Some(target) = last.branch_target {
            edges.push(CfgEdge {
                from_block: blk.start,
                to_block: target,
                kind: CfgEdgeKind::BranchTaken,
            });
            if let Some(next_blk) = blocks.get(idx + 1) {
                edges.push(CfgEdge {
                    from_block: blk.start,
                    to_block: next_blk.start,
                    kind: CfgEdgeKind::Fallthrough,
                });
            }
        } else if !last.is_return
            && let Some(next_blk) = blocks.get(idx + 1)
        {
            edges.push(CfgEdge {
                from_block: blk.start,
                to_block: next_blk.start,
                kind: CfgEdgeKind::Fallthrough,
            });
        }
    }

    CfgGraph {
        function_start,
        blocks,
        edges,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraphNode {
    pub address: u64,
    pub name: String,
    pub depth: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraphEdge {
    pub caller: u64,
    pub callee: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraph {
    pub root: u64,
    pub nodes: Vec<CallGraphNode>,
    pub edges: Vec<CallGraphEdge>,
}

/// Extract a bounded BFS call graph (callers and callees up to `max_depth`) around `root`.
#[must_use]
pub fn build_call_graph(
    root: u64,
    names: &BTreeMap<u64, String>,
    calls: &[(u64, u64)],
    max_depth: usize,
) -> CallGraph {
    let depth_cap = max_depth.min(MAX_XREF_DEPTH);
    let edge_cap = MAX_XREF_NODES * 4;
    let mut visited: BTreeMap<u64, usize> = BTreeMap::new();
    let mut frontier = VecDeque::new();
    frontier.push_back((root, 0usize));
    visited.insert(root, 0);
    let mut edges: BTreeSet<(u64, u64)> = BTreeSet::new();

    while let Some((node, depth)) = frontier.pop_front() {
        if depth >= depth_cap || visited.len() >= MAX_XREF_NODES {
            continue;
        }
        for &(caller, callee) in calls {
            if edges.len() >= edge_cap {
                break;
            }
            if caller == node {
                if !visited.contains_key(&callee) && visited.len() < MAX_XREF_NODES {
                    visited.insert(callee, depth + 1);
                    frontier.push_back((callee, depth + 1));
                }
                if visited.contains_key(&callee) {
                    edges.insert((caller, callee));
                }
            } else if callee == node {
                if !visited.contains_key(&caller) && visited.len() < MAX_XREF_NODES {
                    visited.insert(caller, depth + 1);
                    frontier.push_back((caller, depth + 1));
                }
                if visited.contains_key(&caller) {
                    edges.insert((caller, callee));
                }
            }
        }
    }

    let nodes = visited
        .into_iter()
        .map(|(address, depth)| CallGraphNode {
            address,
            name: names
                .get(&address)
                .cloned()
                .unwrap_or_else(|| format!("sub_{address:x}")),
            depth,
        })
        .collect();
    let edges = edges
        .into_iter()
        .map(|(caller, callee)| CallGraphEdge { caller, callee })
        .collect();
    CallGraph { root, nodes, edges }
}

/// One 16-byte row in the synchronized Hex view with patched-byte highlight flags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexRow {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub ascii: String,
    pub patched: Vec<bool>,
}

/// Format a byte slice into 16-byte [`HexRow`] entries, overlaying non-destructive [`PatchLedger`] edits.
pub fn build_hex_rows(
    base_addr: u64,
    bytes: &[u8],
    patches: &PatchLedger,
) -> Result<Vec<HexRow>, WorkbenchError> {
    if bytes.len() > MAX_READ_SLICE_BYTES {
        return Err(WorkbenchError::SliceTooLarge(bytes.len()));
    }
    let mut rows = Vec::with_capacity(bytes.len().div_ceil(16));
    for (chunk_idx, chunk) in bytes.chunks(16).enumerate() {
        let row_addr = base_addr.saturating_add((chunk_idx * 16) as u64);
        let mut row_bytes = Vec::with_capacity(chunk.len());
        let mut patched = Vec::with_capacity(chunk.len());
        let mut ascii = String::with_capacity(chunk.len());
        for (offset, &orig) in chunk.iter().enumerate() {
            let ea = row_addr.saturating_add(offset as u64);
            let (b, is_patched) = match patches.byte_at(ea) {
                Some(p) => (p, true),
                None => (orig, false),
            };
            row_bytes.push(b);
            patched.push(is_patched);
            ascii.push(if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                '.'
            });
        }
        rows.push(HexRow {
            address: row_addr,
            bytes: row_bytes,
            ascii,
            patched,
        });
    }
    Ok(rows)
}

/// Semantic token category for syntax-colored, clickable disassembly lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsmTokenKind {
    Address,
    Mnemonic,
    BranchMnemonic,
    Register,
    Immediate,
    Symbol,
    Punctuation,
    Comment,
    Directive,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsmToken {
    pub kind: AsmTokenKind,
    pub text: String,
    pub target: Option<u64>,
}

/// Tokenize one disassembly line into semantic [`AsmToken`] spans.
#[must_use]
pub fn tokenize_instruction(
    address: u64,
    mnemonic: &str,
    operands: &str,
    comment: Option<&str>,
) -> Vec<AsmToken> {
    let mut tokens = vec![AsmToken {
        kind: AsmTokenKind::Address,
        text: format!("{address:016x}"),
        target: Some(address),
    }];
    let m_lower = mnemonic.to_ascii_lowercase();
    let is_branch = m_lower.starts_with('j')
        || m_lower.starts_with("b.")
        || matches!(
            m_lower.as_str(),
            "b" | "bl" | "blr" | "br" | "cbz" | "cbnz" | "call" | "ret" | "retn"
        );
    tokens.push(AsmToken {
        kind: if mnemonic.starts_with('.') {
            AsmTokenKind::Directive
        } else if is_branch {
            AsmTokenKind::BranchMnemonic
        } else {
            AsmTokenKind::Mnemonic
        },
        text: mnemonic.to_string(),
        target: None,
    });

    let mut cur = String::new();
    let flush = |buf: &mut String, out: &mut Vec<AsmToken>| {
        if buf.is_empty() {
            return;
        }
        let tok = std::mem::take(buf);
        let (kind, target) = classify_operand(&tok);
        out.push(AsmToken {
            kind,
            text: tok,
            target,
        });
    };
    for ch in operands.chars() {
        if matches!(ch, ',' | '[' | ']' | '+' | '-' | ':' | '(' | ')') {
            flush(&mut cur, &mut tokens);
            tokens.push(AsmToken {
                kind: AsmTokenKind::Punctuation,
                text: ch.to_string(),
                target: None,
            });
        } else if ch.is_whitespace() {
            flush(&mut cur, &mut tokens);
        } else {
            cur.push(ch);
        }
    }
    flush(&mut cur, &mut tokens);

    if let Some(c) = comment.filter(|s| !s.is_empty()) {
        tokens.push(AsmToken {
            kind: AsmTokenKind::Comment,
            text: format!("; {c}"),
            target: None,
        });
    }
    tokens
}

fn classify_operand(tok: &str) -> (AsmTokenKind, Option<u64>) {
    let clean = tok.trim_start_matches('#');
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
        && let Ok(val) = u64::from_str_radix(hex, 16)
    {
        return (AsmTokenKind::Immediate, Some(val));
    }
    if clean.chars().all(|c| c.is_ascii_digit())
        && let Ok(val) = clean.parse::<u64>()
    {
        return (AsmTokenKind::Immediate, Some(val));
    }
    let lower = tok.to_ascii_lowercase();
    let is_reg =
        matches!(
            lower.as_str(),
            "rax"
                | "rbx"
                | "rcx"
                | "rdx"
                | "rsi"
                | "rdi"
                | "rbp"
                | "rsp"
                | "rip"
                | "eax"
                | "ebx"
                | "ecx"
                | "edx"
                | "esi"
                | "edi"
                | "ebp"
                | "esp"
                | "eip"
                | "sp"
                | "lr"
                | "pc"
                | "xzr"
                | "wzr"
                | "fp"
        ) || ((lower.starts_with('r') || lower.starts_with('x') || lower.starts_with('w'))
            && lower[1..].parse::<u8>().is_ok_and(|n| n <= 31));
    if is_reg {
        (AsmTokenKind::Register, None)
    } else {
        (AsmTokenKind::Symbol, None)
    }
}

/// Direction of cross-reference traversal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XrefDirection {
    Incoming,
    Outgoing,
}

/// Node in a bounded recursive cross-reference tree (`xref_tree`) with explicit cycle flags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrefTreeNode {
    pub address: u64,
    pub label: String,
    pub cycle: bool,
    pub truncated: bool,
    pub children: Vec<XrefTreeNode>,
}

/// Build a bounded recursive xref tree enforcing `MAX_XREF_DEPTH` (8) and `MAX_XREF_NODES` (512).
#[must_use]
pub fn build_xref_tree(
    root: u64,
    direction: XrefDirection,
    edges: &[(u64, u64)],
    labels: &BTreeMap<u64, String>,
    max_depth: usize,
) -> XrefTreeNode {
    let depth_limit = max_depth.clamp(1, MAX_XREF_DEPTH);
    let mut node_budget = MAX_XREF_NODES;
    let mut ancestors = BTreeSet::new();
    build_xref_node(
        root,
        direction,
        edges,
        labels,
        0,
        depth_limit,
        &mut node_budget,
        &mut ancestors,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_xref_node(
    addr: u64,
    direction: XrefDirection,
    edges: &[(u64, u64)],
    labels: &BTreeMap<u64, String>,
    depth: usize,
    depth_limit: usize,
    budget: &mut usize,
    ancestors: &mut BTreeSet<u64>,
) -> XrefTreeNode {
    let label = labels
        .get(&addr)
        .cloned()
        .unwrap_or_else(|| format!("0x{addr:x}"));
    *budget = budget.saturating_sub(1);
    if !ancestors.insert(addr) {
        return XrefTreeNode {
            address: addr,
            label,
            cycle: true,
            truncated: false,
            children: Vec::new(),
        };
    }
    let mut children = Vec::new();
    let mut truncated = false;
    if depth < depth_limit {
        for &(from, to) in edges {
            let next = match direction {
                XrefDirection::Incoming if to == addr => Some(from),
                XrefDirection::Outgoing if from == addr => Some(to),
                _ => None,
            };
            let Some(child_addr) = next else {
                continue;
            };
            if *budget == 0 {
                truncated = true;
                break;
            }
            children.push(build_xref_node(
                child_addr,
                direction,
                edges,
                labels,
                depth + 1,
                depth_limit,
                budget,
                ancestors,
            ));
        }
    }
    ancestors.remove(&addr);
    XrefTreeNode {
        address: addr,
        label,
        cycle: false,
        truncated,
        children,
    }
}

/// Non-destructive byte patch record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchEntry {
    pub address: u64,
    pub original: u8,
    pub patched: u8,
}

/// Session-scoped non-destructive byte patch ledger (never mutates the source binary on disk).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchLedger {
    patches: BTreeMap<u64, PatchEntry>,
}

impl PatchLedger {
    pub fn apply_byte(&mut self, address: u64, original: u8, patched: u8) {
        if let Some(existing) = self.patches.get_mut(&address) {
            if existing.original == patched {
                self.patches.remove(&address);
            } else {
                existing.patched = patched;
            }
        } else if original != patched {
            self.patches.insert(
                address,
                PatchEntry {
                    address,
                    original,
                    patched,
                },
            );
        }
    }

    pub fn revert_byte(&mut self, address: u64) -> Option<PatchEntry> {
        self.patches.remove(&address)
    }

    #[must_use]
    pub fn byte_at(&self, address: u64) -> Option<u8> {
        self.patches.get(&address).map(|e| e.patched)
    }

    #[must_use]
    pub fn entries(&self) -> Vec<PatchEntry> {
        self.patches.values().cloned().collect()
    }

    /// Produce a patched copy of `source` starting at `base_addr` without mutating `source`.
    #[must_use]
    pub fn export_patched_copy(&self, base_addr: u64, source: &[u8]) -> Vec<u8> {
        let mut out = source.to_vec();
        for entry in self.patches.values() {
            if let Some(off) = entry.address.checked_sub(base_addr)
                && let Ok(idx) = usize::try_from(off)
                && idx < out.len()
            {
                out[idx] = entry.patched;
            }
        }
        out
    }
}

/// Reversible disassembler workbench mutation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReMutation {
    Rename {
        address: u64,
        before: Option<String>,
        after: Option<String>,
    },
    Comment {
        address: u64,
        before: Option<String>,
        after: Option<String>,
    },
    PatchByte {
        address: u64,
        before: u8,
        after: u8,
    },
}

/// Bounded undo/redo stack for reverse-engineering annotations and non-destructive patches.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReMutationUndoStack {
    undo_stack: Vec<ReMutation>,
    redo_stack: Vec<ReMutation>,
}

impl ReMutationUndoStack {
    pub fn record(&mut self, mutation: ReMutation) {
        self.undo_stack.push(mutation);
        self.redo_stack.clear();
        if self.undo_stack.len() > 500 {
            self.undo_stack.remove(0);
        }
    }

    pub fn undo(&mut self) -> Option<ReMutation> {
        let m = self.undo_stack.pop()?;
        self.redo_stack.push(m.clone());
        Some(m)
    }

    pub fn redo(&mut self) -> Option<ReMutation> {
        let m = self.redo_stack.pop()?;
        self.undo_stack.push(m.clone());
        Some(m)
    }

    #[must_use]
    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    #[must_use]
    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }
}

/// Evaluate an address arithmetic expression (`0x401000 + main - 0x10`, `*`, `&`, `|`, parentheses)
/// with recursion depth strictly capped at [`MAX_EXPR_DEPTH`] (32).
pub fn eval_address_expr(
    expr: &str,
    symbols: &BTreeMap<String, u64>,
) -> Result<u64, WorkbenchError> {
    let tokens = lex_expr(expr)?;
    let mut parser = ExprParser {
        tokens: &tokens,
        pos: 0,
        symbols,
    };
    let val = parser.parse_or(0)?;
    if parser.pos != parser.tokens.len() {
        return Err(WorkbenchError::Expression(format!(
            "unexpected trailing token `{}`",
            parser.tokens[parser.pos]
        )));
    }
    Ok(val)
}

fn lex_expr(expr: &str) -> Result<Vec<String>, WorkbenchError> {
    if expr.len() > 4096 {
        return Err(WorkbenchError::Expression(
            "expression exceeds 4096 byte limit".to_string(),
        ));
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in expr.chars() {
        if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else if matches!(ch, '+' | '-' | '*' | '&' | '|' | '(' | ')') {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            out.push(ch.to_string());
        } else if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':') {
            cur.push(ch);
        } else {
            return Err(WorkbenchError::Expression(format!(
                "invalid character `{ch}`"
            )));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    if out.is_empty() {
        return Err(WorkbenchError::Expression("empty expression".to_string()));
    }
    Ok(out)
}

struct ExprParser<'a> {
    tokens: &'a [String],
    pos: usize,
    symbols: &'a BTreeMap<String, u64>,
}

impl ExprParser<'_> {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(String::as_str)
    }

    fn parse_or(&mut self, depth: usize) -> Result<u64, WorkbenchError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(WorkbenchError::Expression(
                "expression nesting exceeds limit".to_string(),
            ));
        }
        let mut lhs = self.parse_and(depth)?;
        while self.peek() == Some("|") {
            self.pos += 1;
            lhs |= self.parse_and(depth)?;
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<u64, WorkbenchError> {
        let mut lhs = self.parse_add_sub(depth)?;
        while self.peek() == Some("&") {
            self.pos += 1;
            lhs &= self.parse_add_sub(depth)?;
        }
        Ok(lhs)
    }

    fn parse_add_sub(&mut self, depth: usize) -> Result<u64, WorkbenchError> {
        let mut lhs = self.parse_mul(depth)?;
        while let Some(op) = self.peek().filter(|op| *op == "+" || *op == "-") {
            let op = op.to_string();
            self.pos += 1;
            let rhs = self.parse_mul(depth)?;
            lhs = if op == "+" {
                lhs.wrapping_add(rhs)
            } else {
                lhs.wrapping_sub(rhs)
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self, depth: usize) -> Result<u64, WorkbenchError> {
        let mut lhs = self.parse_atom(depth)?;
        while self.peek() == Some("*") {
            self.pos += 1;
            let rhs = self.parse_atom(depth)?;
            lhs = lhs.wrapping_mul(rhs);
        }
        Ok(lhs)
    }

    fn parse_atom(&mut self, depth: usize) -> Result<u64, WorkbenchError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(WorkbenchError::Expression(
                "expression nesting exceeds limit".to_string(),
            ));
        }
        let Some(tok) = self.peek().map(ToOwned::to_owned) else {
            return Err(WorkbenchError::Expression(
                "unexpected end of expression".to_string(),
            ));
        };
        if tok == "(" {
            self.pos += 1;
            let val = self.parse_or(depth + 1)?;
            if self.peek() != Some(")") {
                return Err(WorkbenchError::Expression(
                    "missing closing parenthesis".to_string(),
                ));
            }
            self.pos += 1;
            return Ok(val);
        }
        self.pos += 1;
        if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
            return u64::from_str_radix(hex, 16)
                .map_err(|_| WorkbenchError::Expression(format!("invalid hex literal `{tok}`")));
        }
        if tok.chars().all(|c| c.is_ascii_digit()) {
            return tok
                .parse::<u64>()
                .map_err(|_| WorkbenchError::Expression(format!("invalid integer `{tok}`")));
        }
        self.symbols
            .get(&tok)
            .copied()
            .ok_or_else(|| WorkbenchError::Expression(format!("unknown symbol `{tok}`")))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn nav_band_cfg_call_graph_hex_tokens_xrefs_expr_and_undo_work() {
        let band = build_nav_band(
            &[
                (0x1000, 0x200, true, ".text".into()),
                (0x2000, 0x100, false, ".rodata".into()),
            ],
            &[(0x1000, 0x40, "main".into())],
        );
        assert_eq!(band.len(), 3);
        assert_eq!(band[0].kind, NavBandKind::Function);

        let lines = vec![
            DisasmLine {
                address: 0x1000,
                size: 4,
                mnemonic: "cmp".into(),
                operands: "rax, 0x1".into(),
                branch_target: None,
                is_call: false,
                is_unconditional_jump: false,
                is_return: false,
            },
            DisasmLine {
                address: 0x1004,
                size: 2,
                mnemonic: "je".into(),
                operands: "0x1010".into(),
                branch_target: Some(0x1010),
                is_call: false,
                is_unconditional_jump: false,
                is_return: false,
            },
            DisasmLine {
                address: 0x1006,
                size: 10,
                mnemonic: "call".into(),
                operands: "0x2000".into(),
                branch_target: Some(0x2000),
                is_call: true,
                is_unconditional_jump: false,
                is_return: false,
            },
            DisasmLine {
                address: 0x1010,
                size: 1,
                mnemonic: "ret".into(),
                operands: String::new(),
                branch_target: None,
                is_call: false,
                is_unconditional_jump: false,
                is_return: true,
            },
        ];
        let cfg = build_cfg(0x1000, &lines);
        assert_eq!(cfg.blocks.len(), 3);
        assert!(cfg.edges.iter().any(|e| e.kind == CfgEdgeKind::BranchTaken));
        assert!(cfg.edges.iter().any(|e| e.kind == CfgEdgeKind::Call));

        let mut names = BTreeMap::new();
        names.insert(0x1000, "main".into());
        names.insert(0x2000, "helper".into());
        let cg = build_call_graph(0x1000, &names, &[(0x1000, 0x2000)], 2);
        assert_eq!(cg.nodes.len(), 2);
        assert_eq!(cg.edges.len(), 1);

        let mut ledger = PatchLedger::default();
        ledger.apply_byte(0x1001, 0x90, 0xCC);
        let rows = build_hex_rows(0x1000, &[0x48, 0x90, 0x41], &ledger).expect("hex");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bytes, vec![0x48, 0xCC, 0x41]);
        assert_eq!(rows[0].patched, vec![false, true, false]);
        assert_eq!(
            ledger.export_patched_copy(0x1000, &[0x48, 0x90, 0x41]),
            vec![0x48, 0xCC, 0x41]
        );

        let toks = tokenize_instruction(0x1000, "jne", "rax, 0x1010", Some("loop"));
        assert_eq!(toks[1].kind, AsmTokenKind::BranchMnemonic);
        assert_eq!(toks[2].kind, AsmTokenKind::Register);
        assert_eq!(toks[4].kind, AsmTokenKind::Immediate);
        assert_eq!(toks[5].kind, AsmTokenKind::Comment);

        // Cycle termination in xref_tree
        let tree = build_xref_tree(
            0x1000,
            XrefDirection::Incoming,
            &[(0x2000, 0x1000), (0x1000, 0x2000)],
            &names,
            6,
        );
        assert!(tree.children[0].children[0].cycle);

        // Expression evaluator
        let mut syms = BTreeMap::new();
        syms.insert("main".into(), 0x401000);
        assert_eq!(
            eval_address_expr("(main + 0x20) & 0xffffffff", &syms).expect("expr"),
            0x401020
        );

        // Undo / Redo symmetry
        let mut stack = ReMutationUndoStack::default();
        let m = ReMutation::PatchByte {
            address: 0x1001,
            before: 0x90,
            after: 0xCC,
        };
        stack.record(m.clone());
        assert_eq!(stack.undo(), Some(m.clone()));
        assert!(!stack.can_undo());
        assert!(stack.can_redo());
        assert_eq!(stack.redo(), Some(m));
    }
}
