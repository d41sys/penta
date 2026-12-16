//! Interactive disassembler workbench primitives built on top of `penta_core::re::Binary`:
//! - Address-space Navigation Band (`NavBandSegment`)
//! - Call Graph (`CallGraph`)
//! - Semantic disassembly instruction tokenizing (`AsmToken`, `AsmTokenKind`)
//! - Synchronized 16-bytes/row Hex Dump (`HexRow`) + non-destructive `PatchLedger`
//! - Cycle-safe bounded recursive Xref Tree (`XrefTreeNode`)
//! - Address expression evaluator (`eval_address_expr`)
//! - Reversible mutation Undo/Redo stack (`ReUndoStack`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::static_re::{MAX_RE_PAGE_LIMIT, PagedReQuery};

use super::{Binary, Project, ReError, XrefKind};

/// Maximum nesting depth allowed in `eval_address_expr`.
pub const MAX_EXPR_DEPTH: usize = 32;
/// Maximum nodes returned by `build_xref_tree`.
pub const MAX_XREF_TREE_NODES: usize = 512;
/// Maximum recursion depth for `build_xref_tree`.
pub const MAX_XREF_TREE_DEPTH: usize = 8;

// ---- Navigation Band -----------------------------------------------------------------------

/// Semantic classification of a contiguous address span in the Navigation Band.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavBandKind {
    Function,
    Code,
    Data,
    Strings,
    Unexplored,
}

impl NavBandKind {
    pub fn label(self) -> &'static str {
        match self {
            NavBandKind::Function => "Functions",
            NavBandKind::Code => "Code",
            NavBandKind::Data => "Data",
            NavBandKind::Strings => "Strings",
            NavBandKind::Unexplored => "Unexplored",
        }
    }
}

/// One segment in the address-space overview band.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavBandSegment {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub kind: NavBandKind,
    pub function_count: usize,
}

/// Build an ordered navigation-band overview across mapped sections of `bin`.
pub fn build_nav_band(bin: &Binary, project: &Project) -> Vec<NavBandSegment> {
    let sections = bin
        .sections(PagedReQuery::clamped(0, MAX_RE_PAGE_LIMIT))
        .map(|r| r.items)
        .unwrap_or_default();
    let funcs = bin
        .functions(project, None, PagedReQuery::clamped(0, MAX_RE_PAGE_LIMIT))
        .map(|r| r.items)
        .unwrap_or_default();

    let mut out = Vec::with_capacity(sections.len());
    for sec in sections {
        let start = sec.addr;
        let end = sec.addr.saturating_add(sec.size);
        let fn_count = funcs
            .iter()
            .filter(|f| f.addr >= start && f.addr < end)
            .count();
        let low = sec.name.to_ascii_lowercase();
        let kind = if fn_count > 0 {
            NavBandKind::Function
        } else if sec.executable {
            NavBandKind::Code
        } else if low.contains("cstring") || low.contains("rodata") || low.contains("str") {
            NavBandKind::Strings
        } else if sec.size > 0 {
            NavBandKind::Data
        } else {
            NavBandKind::Unexplored
        };
        out.push(NavBandSegment {
            name: sec.name,
            start,
            end,
            kind,
            function_count: fn_count,
        });
    }
    out.sort_by_key(|s| s.start);
    out
}

// ---- Call Graph ----------------------------------------------------------------------------

/// Direct callers and callees around a function address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraph {
    pub root_addr: u64,
    pub root_name: String,
    pub callers: Vec<(u64, String)>,
    pub callees: Vec<(u64, String)>,
}

/// Extract direct callers and callees for the function containing `addr`.
pub fn build_call_graph(bin: &Binary, project: &Project, addr: u64) -> CallGraph {
    let root = bin.function_of(addr).unwrap_or(addr);
    let root_name = bin.function_name(project, root);

    let mut callers = BTreeMap::new();
    if let Ok(incoming) = bin.xrefs_to(project, root, PagedReQuery::clamped(0, 128)) {
        for x in incoming.items {
            if x.kind == XrefKind::Call
                && let Some(caller_fn) = x.from_function
            {
                callers.insert(caller_fn, bin.function_name(project, caller_fn));
            }
        }
    }

    let mut callees = BTreeMap::new();
    if let Ok(listing) =
        bin.disassemble_function(project, root, PagedReQuery::clamped(0, MAX_RE_PAGE_LIMIT))
    {
        for line in listing.items {
            if let Some(target) = line.target
                && is_call_mnemonic(&line.mnemonic)
            {
                let callee_fn = bin.function_of(target).unwrap_or(target);
                callees.insert(callee_fn, bin.function_name(project, callee_fn));
            }
        }
    }

    CallGraph {
        root_addr: root,
        root_name,
        callers: callers.into_iter().collect(),
        callees: callees.into_iter().collect(),
    }
}

fn is_call_mnemonic(mnemonic: &str) -> bool {
    let low = mnemonic.to_ascii_lowercase();
    matches!(low.as_str(), "call" | "bl" | "blr" | "blx" | "jal" | "jalr")
}

// ---- Semantic Disassembly Tokenizer --------------------------------------------------------

/// Semantic syntax category for one token of a disassembly instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsmTokenKind {
    Mnemonic,
    BranchMnemonic,
    Register,
    Immediate,
    Symbol,
    Punctuation,
}

/// One syntax-highlighted token inside a disassembled instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsmToken {
    pub kind: AsmTokenKind,
    pub text: String,
}

fn is_branch_mnemonic(mnemonic: &str) -> bool {
    let low = mnemonic.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "jmp"
            | "je"
            | "jne"
            | "jz"
            | "jnz"
            | "jg"
            | "jge"
            | "jl"
            | "jle"
            | "ja"
            | "jae"
            | "jb"
            | "jbe"
            | "js"
            | "jns"
            | "call"
            | "ret"
            | "retn"
            | "b"
            | "bl"
            | "br"
            | "blr"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
    ) || low.starts_with("b.")
}

fn is_register_token(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    let stripped = low.trim_start_matches('%');
    if matches!(
        stripped,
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
            | "ax"
            | "bx"
            | "cx"
            | "dx"
            | "al"
            | "bl"
            | "cl"
            | "dl"
            | "sp"
            | "lr"
            | "xzr"
            | "wzr"
            | "fp"
            | "pc"
    ) {
        return true;
    }
    if let Some(rest) = stripped
        .strip_prefix('x')
        .or_else(|| stripped.strip_prefix('w'))
        .or_else(|| stripped.strip_prefix('v'))
        .or_else(|| stripped.strip_prefix('q'))
        .or_else(|| stripped.strip_prefix('d'))
        && rest.parse::<u8>().is_ok_and(|n| n <= 31)
    {
        return true;
    }
    if let Some(rest) = stripped.strip_prefix('r')
        && rest
            .trim_end_matches(['d', 'w', 'b'])
            .parse::<u8>()
            .is_ok_and(|n| (8..=15).contains(&n))
    {
        return true;
    }
    false
}

/// Tokenize one disassembled instruction's mnemonic and operand text into semantic tokens.
pub fn tokenize_instruction(mnemonic: &str, operands: &str) -> Vec<AsmToken> {
    let mut tokens = Vec::new();
    if !mnemonic.is_empty() {
        tokens.push(AsmToken {
            kind: if is_branch_mnemonic(mnemonic) {
                AsmTokenKind::BranchMnemonic
            } else {
                AsmTokenKind::Mnemonic
            },
            text: mnemonic.to_string(),
        });
    }

    let mut cur = String::new();
    let flush_word = |word: &mut String, out: &mut Vec<AsmToken>| {
        if word.is_empty() {
            return;
        }
        let w = std::mem::take(word);
        let imm_str = w.trim_start_matches('#');
        let kind = if is_register_token(&w) {
            AsmTokenKind::Register
        } else if imm_str.starts_with("0x")
            || imm_str.starts_with("-0x")
            || imm_str.parse::<i64>().is_ok()
        {
            AsmTokenKind::Immediate
        } else {
            AsmTokenKind::Symbol
        };
        out.push(AsmToken { kind, text: w });
    };

    for ch in operands.chars() {
        if ch.is_whitespace() {
            flush_word(&mut cur, &mut tokens);
        } else if matches!(
            ch,
            ',' | '[' | ']' | '+' | '-' | '*' | '(' | ')' | ':' | '!'
        ) {
            if ch == '-' && cur.is_empty() {
                cur.push(ch);
            } else {
                flush_word(&mut cur, &mut tokens);
                tokens.push(AsmToken {
                    kind: AsmTokenKind::Punctuation,
                    text: ch.to_string(),
                });
            }
        } else {
            cur.push(ch);
        }
    }
    flush_word(&mut cur, &mut tokens);
    tokens
}

// ---- Non-Destructive Byte Patching & Synchronized Hex Dump ---------------------------------

/// Tracks non-destructive in-session byte patches (`addr -> (original_byte, patched_byte)`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchLedger {
    patches: BTreeMap<u64, (u8, u8)>,
}

impl PatchLedger {
    pub fn apply_patch(&mut self, addr: u64, original: u8, patched: u8) {
        let orig = self.patches.get(&addr).map(|(o, _)| *o).unwrap_or(original);
        if orig == patched {
            self.patches.remove(&addr);
        } else {
            self.patches.insert(addr, (orig, patched));
        }
    }

    pub fn revert_patch(&mut self, addr: u64) -> Option<(u8, u8)> {
        self.patches.remove(&addr)
    }

    pub fn revert_all(&mut self) {
        self.patches.clear();
    }

    pub fn patched_byte(&self, addr: u64) -> Option<u8> {
        self.patches.get(&addr).map(|(_, p)| *p)
    }

    pub fn len(&self) -> usize {
        self.patches.len()
    }

    pub fn is_empty(&self) -> bool {
        self.patches.is_empty()
    }

    pub fn list(&self) -> Vec<(u64, u8, u8)> {
        self.patches
            .iter()
            .map(|(a, (o, p))| (*a, *o, *p))
            .collect()
    }
}

/// Classic 16-bytes-per-line hex row synchronized with the binary cursor and patch overlay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexRow {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub patched_flags: Vec<bool>,
    pub hex_column: String,
    pub ascii_column: String,
}

/// Read up to `row_count` 16-byte rows starting at `start_addr` (aligned down to 16 bytes
/// when mapped), overlaying any active byte patches from `patches`.
pub fn read_hex_rows(
    bin: &Binary,
    patches: &PatchLedger,
    start_addr: u64,
    row_count: usize,
) -> Result<Vec<HexRow>, ReError> {
    let aligned = start_addr & !0x0f;
    let clamped_rows = row_count.clamp(1, 256);
    let want = clamped_rows * 16;
    let (base, raw) = match bin.read_mapped_bytes(aligned, want) {
        Ok(bytes) => (aligned, bytes),
        Err(ReError::NotFound(_)) => (start_addr, bin.read_mapped_bytes(start_addr, want)?),
        Err(e) => return Err(e),
    };
    let mut rows = Vec::new();
    for (idx, chunk) in raw.chunks(16).enumerate() {
        let row_addr = base.saturating_add((idx * 16) as u64);
        let mut bytes = Vec::with_capacity(chunk.len());
        let mut patched_flags = Vec::with_capacity(chunk.len());
        let mut hex_parts = Vec::with_capacity(chunk.len());
        let mut ascii = String::with_capacity(chunk.len());

        for (off, &orig) in chunk.iter().enumerate() {
            let ea = row_addr.saturating_add(off as u64);
            let (b, is_patched) = match patches.patched_byte(ea) {
                Some(p) => (p, true),
                None => (orig, false),
            };
            bytes.push(b);
            patched_flags.push(is_patched);
            hex_parts.push(if is_patched {
                format!("{b:02x}*")
            } else {
                format!("{b:02x}")
            });
            ascii.push(if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            });
        }
        rows.push(HexRow {
            addr: row_addr,
            bytes,
            patched_flags,
            hex_column: hex_parts.join(" "),
            ascii_column: ascii,
        });
    }
    Ok(rows)
}

// ---- Recursive Cross-Reference Tree --------------------------------------------------------

/// One node in a bounded recursive incoming cross-reference tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrefTreeNode {
    pub addr: u64,
    pub name: String,
    pub kind: Option<XrefKind>,
    pub cycle: bool,
    pub children: Vec<XrefTreeNode>,
}

/// Build a bounded, cycle-safe recursive incoming Xref tree rooted at `target_addr`.
pub fn build_xref_tree(
    bin: &Binary,
    project: &Project,
    target_addr: u64,
    max_depth: usize,
    max_nodes: usize,
) -> XrefTreeNode {
    let depth_cap = max_depth.clamp(1, MAX_XREF_TREE_DEPTH);
    let node_cap = max_nodes.clamp(1, MAX_XREF_TREE_NODES);
    let mut remaining = node_cap.saturating_sub(1);
    let mut ancestry = BTreeSet::new();
    build_xref_node(
        bin,
        project,
        target_addr,
        None,
        0,
        depth_cap,
        &mut remaining,
        &mut ancestry,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_xref_node(
    bin: &Binary,
    project: &Project,
    addr: u64,
    kind: Option<XrefKind>,
    depth: usize,
    max_depth: usize,
    remaining: &mut usize,
    ancestry: &mut BTreeSet<u64>,
) -> XrefTreeNode {
    let name = bin
        .name_of(project, addr)
        .unwrap_or_else(|| format!("0x{addr:x}"));
    if !ancestry.insert(addr) {
        return XrefTreeNode {
            addr,
            name,
            kind,
            cycle: true,
            children: Vec::new(),
        };
    }
    let mut children = Vec::new();
    if depth < max_depth
        && *remaining > 0
        && let Ok(xrefs) = bin.xrefs_to(project, addr, PagedReQuery::clamped(0, 32))
    {
        for x in xrefs.items {
            if *remaining == 0 {
                break;
            }
            *remaining = remaining.saturating_sub(1);
            let next_addr = x.from_function.unwrap_or(x.from);
            children.push(build_xref_node(
                bin,
                project,
                next_addr,
                Some(x.kind),
                depth + 1,
                max_depth,
                remaining,
                ancestry,
            ));
        }
    }
    ancestry.remove(&addr);
    XrefTreeNode {
        addr,
        name,
        kind,
        cycle: false,
        children,
    }
}

// ---- Address Expression Evaluator ----------------------------------------------------------

/// Evaluate a bounded arithmetic/symbol address expression (`0x401000 + 0x10`, `main + 8`, `(base | 0x10) & 0xffff`).
pub fn eval_address_expr(expr: &str, symbols: &BTreeMap<String, u64>) -> Result<u64, String> {
    let tokens = lex_expr(expr)?;
    let mut parser = ExprParser {
        tokens: &tokens,
        pos: 0,
        depth: 0,
        symbols,
    };
    let val = parser.parse_bitor()?;
    if parser.pos != parser.tokens.len() {
        return Err(format!(
            "unexpected trailing token `{}`",
            parser.tokens[parser.pos]
        ));
    }
    Ok(val)
}

fn lex_expr(input: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else if matches!(ch, '+' | '-' | '*' | '&' | '|' | '(' | ')') {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            out.push(ch.to_string());
        } else if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '@') {
            cur.push(ch);
        } else {
            return Err(format!("invalid character `{ch}` in expression"));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    if out.is_empty() {
        return Err("expression cannot be empty".to_string());
    }
    Ok(out)
}

struct ExprParser<'a> {
    tokens: &'a [String],
    pos: usize,
    depth: usize,
    symbols: &'a BTreeMap<String, u64>,
}

impl ExprParser<'_> {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(String::as_str)
    }

    fn parse_bitor(&mut self) -> Result<u64, String> {
        let mut lhs = self.parse_bitand()?;
        while self.peek() == Some("|") {
            self.pos += 1;
            lhs |= self.parse_bitand()?;
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<u64, String> {
        let mut lhs = self.parse_add_sub()?;
        while self.peek() == Some("&") {
            self.pos += 1;
            lhs &= self.parse_add_sub()?;
        }
        Ok(lhs)
    }

    fn parse_add_sub(&mut self) -> Result<u64, String> {
        let mut lhs = self.parse_mul()?;
        while let Some(is_add) = match self.peek() {
            Some("+") => Some(true),
            Some("-") => Some(false),
            _ => None,
        } {
            self.pos += 1;
            let rhs = self.parse_mul()?;
            lhs = if is_add {
                lhs.wrapping_add(rhs)
            } else {
                lhs.wrapping_sub(rhs)
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<u64, String> {
        let mut lhs = self.parse_atom()?;
        while self.peek() == Some("*") {
            self.pos += 1;
            let rhs = self.parse_atom()?;
            lhs = lhs.wrapping_mul(rhs);
        }
        Ok(lhs)
    }

    fn parse_atom(&mut self) -> Result<u64, String> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            return Err("expression nesting too deep".to_string());
        }
        let res = match self.peek() {
            Some("(") => {
                self.pos += 1;
                let inner = self.parse_bitor()?;
                if self.peek() != Some(")") {
                    Err("missing closing `)`".to_string())
                } else {
                    self.pos += 1;
                    Ok(inner)
                }
            }
            Some(tok) => {
                let s = tok.to_string();
                self.pos += 1;
                if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex literal `{s}`"))
                } else if s.bytes().all(|b| b.is_ascii_digit()) {
                    s.parse::<u64>()
                        .map_err(|_| format!("invalid integer literal `{s}`"))
                } else if let Some(&addr) = self.symbols.get(&s) {
                    Ok(addr)
                } else {
                    Err(format!("unknown symbol `{s}`"))
                }
            }
            None => Err("unexpected end of expression".to_string()),
        };
        self.depth = self.depth.saturating_sub(1);
        res
    }
}

// ---- Mutation Undo / Redo Stack ------------------------------------------------------------

/// One reversible mutation made in the disassembler workbench.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReMutation {
    Rename {
        addr: u64,
        before: Option<String>,
        after: Option<String>,
    },
    Comment {
        addr: u64,
        before: Option<String>,
        after: Option<String>,
    },
    PatchByte {
        addr: u64,
        original: u8,
        before: u8,
        after: u8,
    },
}

/// Bounded undo/redo stack for reverse-engineering annotations and byte patches.
#[derive(Clone, Debug, Default)]
pub struct ReUndoStack {
    undo_stack: Vec<ReMutation>,
    redo_stack: Vec<ReMutation>,
}

impl ReUndoStack {
    pub fn record(&mut self, mutation: ReMutation) {
        if self.undo_stack.len() >= 256 {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(mutation);
        self.redo_stack.clear();
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    pub fn undo(&mut self, project: &mut Project, patches: &mut PatchLedger) -> Option<ReMutation> {
        let m = self.undo_stack.pop()?;
        apply_mutation(&m, true, project, patches);
        self.redo_stack.push(m.clone());
        Some(m)
    }

    pub fn redo(&mut self, project: &mut Project, patches: &mut PatchLedger) -> Option<ReMutation> {
        let m = self.redo_stack.pop()?;
        apply_mutation(&m, false, project, patches);
        self.undo_stack.push(m.clone());
        Some(m)
    }

    pub fn clear(&mut self) {
        self.undo_stack.clear();
        self.redo_stack.clear();
    }
}

fn apply_mutation(m: &ReMutation, invert: bool, project: &mut Project, patches: &mut PatchLedger) {
    match m {
        ReMutation::Rename {
            addr,
            before,
            after,
        } => {
            let target = if invert { before } else { after };
            match target {
                Some(name) => {
                    project.names.insert(*addr, name.clone());
                }
                None => {
                    project.names.remove(addr);
                }
            }
        }
        ReMutation::Comment {
            addr,
            before,
            after,
        } => {
            let target = if invert { before } else { after };
            match target {
                Some(c) => {
                    project.comments.insert(*addr, c.clone());
                }
                None => {
                    project.comments.remove(addr);
                }
            }
        }
        ReMutation::PatchByte {
            addr,
            original,
            before,
            after,
        } => {
            let val = if invert { *before } else { *after };
            patches.apply_patch(*addr, *original, val);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_branch_registers_immediates_and_symbols() {
        let toks = tokenize_instruction("b.ne", "0x401080");
        assert_eq!(toks[0].kind, AsmTokenKind::BranchMnemonic);
        assert_eq!(toks[1].kind, AsmTokenKind::Immediate);

        let mov = tokenize_instruction("mov", "rax, [rbp - 0x10]");
        assert_eq!(mov[0].kind, AsmTokenKind::Mnemonic);
        assert_eq!(mov[1].kind, AsmTokenKind::Register);
        assert_eq!(mov[4].kind, AsmTokenKind::Register);
        assert_eq!(mov[6].kind, AsmTokenKind::Immediate);
    }

    #[test]
    fn evaluates_address_expressions_and_enforces_depth_limit() {
        let mut syms = BTreeMap::new();
        syms.insert("main".to_string(), 0x401000);
        assert_eq!(eval_address_expr("main + 0x20", &syms).unwrap(), 0x401020);
        assert_eq!(
            eval_address_expr("(main + 4) * 2 & 0xffffff", &syms).unwrap(),
            0x802008
        );
        assert!(eval_address_expr("unknown_sym + 1", &syms).is_err());

        let deep = format!("{}1{}", "(".repeat(40), ")".repeat(40));
        assert!(eval_address_expr(&deep, &syms).is_err());
    }

    #[test]
    fn undo_redo_restores_names_comments_and_byte_patches() {
        let mut proj = Project::new("test_hash");
        let mut patches = PatchLedger::default();
        let mut stack = ReUndoStack::default();

        proj.names.insert(0x1000, "verify_key".to_string());
        stack.record(ReMutation::Rename {
            addr: 0x1000,
            before: None,
            after: Some("verify_key".to_string()),
        });
        patches.apply_patch(0x1004, 0x74, 0x90);
        stack.record(ReMutation::PatchByte {
            addr: 0x1004,
            original: 0x74,
            before: 0x74,
            after: 0x90,
        });

        assert_eq!(patches.patched_byte(0x1004), Some(0x90));
        stack.undo(&mut proj, &mut patches);
        assert_eq!(patches.patched_byte(0x1004), None);
        stack.undo(&mut proj, &mut patches);
        assert!(!proj.names.contains_key(&0x1000));

        stack.redo(&mut proj, &mut patches);
        assert_eq!(
            proj.names.get(&0x1000).map(String::as_str),
            Some("verify_key")
        );
        stack.redo(&mut proj, &mut patches);
        assert_eq!(patches.patched_byte(0x1004), Some(0x90));
    }
}
