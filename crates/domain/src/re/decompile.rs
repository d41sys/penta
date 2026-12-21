//! Structured pseudo-C from a function's control-flow graph.
//!
//! What it does:
//! - Loops: a block that a later block jumps back to (and that dominates it) becomes
//!   `while (true) { … }`; reaching the header again is `continue;`, reaching the loop's single
//!   exit is `break;`.
//! - Branches: a conditional jump becomes `if (cond) { … } else { … }` joined at the immediate
//!   post-dominator. The condition comes from the compare/test in the same block; when there
//!   is none, the raw condition code is printed (`flags_ne`).
//! - Calls print the callee's resolved name (`puts();`); string literals replace the address
//!   an instruction loads.
//! - Simple moves and arithmetic print as assignments over the machine registers.
//!
//! What it does not do, and how that shows:
//! - No types, no variables, no argument or return-value recovery: registers keep their
//!   names, a call prints without arguments, `return;` has no value.
//! - Any instruction without a translation prints as `__asm("…");`.
//! - Any edge the structuring cannot express prints as `goto L_<addr>;` with the label on the
//!   target block. Nothing is guessed: every block appears exactly once.
//! - Indirect jumps print as `goto *(<operand>);` because their targets are unknown.

use std::collections::{BTreeMap, BTreeSet};

use super::ReError;
use super::analysis::Function;
use super::disasm::{self, Flow};
use super::loader::Arch;

/// Most lines one decompilation produces.
pub const MAX_DECOMPILE_LINES: usize = 20_000;
/// Most basic blocks in a function the decompiler takes.
pub const MAX_DECOMPILE_BLOCKS: usize = 4096;
/// Most control-flow edges in a function the decompiler takes.
pub const MAX_DECOMPILE_EDGES: usize = 4 * MAX_DECOMPILE_BLOCKS;
/// Most steps the dominator and loop analysis may take for one function.
const MAX_DECOMPILE_WORK: u64 = 20_000_000;

/// The steps the graph analysis has left; a function that needs more is refused.
struct Work(u64);

impl Work {
    fn spend(&mut self, n: u64) -> Result<(), ReError> {
        self.0 = self
            .0
            .checked_sub(n)
            .ok_or_else(|| too_large("its control flow"))?;
        Ok(())
    }
}

fn too_large(what: &str) -> ReError {
    ReError::Limit(format!(
        "the function is too large to decompile ({what} is past the decompiler's limit)"
    ))
}
/// Deepest nesting the structurer builds before it falls back to `goto`.
const MAX_DEPTH: usize = 48;

/// How the decompiler names addresses and shows strings.
pub trait Resolve {
    /// The name of `addr` (function, import, symbol, user name).
    fn name(&self, addr: u64) -> Option<String>;
    /// The string literal starting at `addr`, already escaped for C.
    fn literal(&self, addr: u64) -> Option<String>;
    /// The instruction bytes at `addr` (up to 16).
    fn bytes(&self, addr: u64) -> Option<&[u8]>;
}

struct LoopCtx<'c> {
    header: usize,
    exit: Option<usize>,
    body: &'c BTreeSet<usize>,
}

/// The instruction a pseudo-C line comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineSource {
    /// The lowest instruction address the line is built from.
    pub addr: u64,
    /// The line is built from more than this instruction (a condition made of a compare and
    /// the jump that tests it).
    pub merged: bool,
}

/// Why a decompilation is not the whole function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gap {
    IndirectJump,
    IndirectCall,
    Untranslated,
    OutsideCode,
}

/// A decompiled function: the lines, where each came from, and what is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decompiled {
    pub lines: Vec<String>,
    /// For each line the instruction it comes from; `None` for braces, labels and the signature.
    pub sources: Vec<Option<LineSource>>,
    /// What the pseudo-C leaves out or could not resolve, in words. Empty when nothing is.
    pub partial_reasons: Vec<String>,
}

struct Out {
    lines: Vec<String>,
    srcs: Vec<Option<LineSource>>,
    /// The instruction the next [`Out::push`] is attributed to.
    src: Option<LineSource>,
    gaps: Vec<(Gap, u64)>,
    /// `(line index, block)` of each label placeholder.
    label_lines: Vec<(usize, usize)>,
    gotos: BTreeSet<usize>,
    full: bool,
}

impl Out {
    fn push(&mut self, depth: usize, s: String) {
        let src = self.src;
        self.push_with(depth, s, src);
    }

    /// A line of structure (a brace, `else`, a jump to a label) that is no instruction's text.
    fn push_bare(&mut self, depth: usize, s: String) {
        self.push_with(depth, s, None);
    }

    fn push_with(&mut self, depth: usize, s: String, src: Option<LineSource>) {
        if self.lines.len() >= MAX_DECOMPILE_LINES {
            self.full = true;
            return;
        }
        self.lines.push(format!("{}{s}", "    ".repeat(depth + 1)));
        self.srcs.push(src);
    }

    fn gap(&mut self, kind: Gap, addr: u64) {
        self.gaps.push((kind, addr));
    }

    fn reasons(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (kind, what) in [
            (
                Gap::IndirectJump,
                "indirect jump(s) with unknown targets: code reached only through them is not shown",
            ),
            (
                Gap::IndirectCall,
                "indirect call(s): the callee is not resolved",
            ),
            (
                Gap::Untranslated,
                "instruction(s) without a translation, printed as __asm",
            ),
            (
                Gap::OutsideCode,
                "conditional jump(s) to a target outside the analysed code",
            ),
        ] {
            let sites: Vec<u64> = self
                .gaps
                .iter()
                .filter(|(k, _)| *k == kind)
                .map(|(_, a)| *a)
                .collect();
            if let Some(first) = sites.iter().min() {
                out.push(format!("{} {what} (first at {first:#x})", sites.len()));
            }
        }
        out
    }
}

struct Cfg {
    starts: Vec<u64>,
    succs: Vec<Vec<usize>>,
    ipdom: Vec<Option<usize>>,
    loops: BTreeMap<usize, BTreeSet<usize>>,
}

/// Decompile `f` to pseudo-C lines. The first line is the signature. A function with more
/// than [`MAX_DECOMPILE_BLOCKS`] blocks or [`MAX_DECOMPILE_EDGES`] edges, or whose control
/// flow takes too long to analyse, is refused with [`ReError::Limit`].
pub fn decompile(
    arch: Arch,
    f: &Function,
    fname: &str,
    r: &dyn Resolve,
) -> Result<Vec<String>, ReError> {
    decompile_traced(arch, f, fname, r).map(|d| d.lines)
}

/// [`decompile`] with, for each line, the instruction it comes from, and what the output
/// leaves out.
pub fn decompile_traced(
    arch: Arch,
    f: &Function,
    fname: &str,
    r: &dyn Resolve,
) -> Result<Decompiled, ReError> {
    if f.blocks.len() > MAX_DECOMPILE_BLOCKS {
        return Err(too_large(&format!(
            "{} blocks, more than {MAX_DECOMPILE_BLOCKS}",
            f.blocks.len()
        )));
    }
    let edges: usize = f.blocks.iter().map(|b| b.succs.len()).sum();
    if edges > MAX_DECOMPILE_EDGES {
        return Err(too_large(&format!(
            "{edges} edges, more than {MAX_DECOMPILE_EDGES}"
        )));
    }
    let cfg = build_cfg(f, &mut Work(MAX_DECOMPILE_WORK))?;
    let mut st = State {
        arch,
        f,
        r,
        cfg: &cfg,
        emitted: vec![false; f.blocks.len()],
        out: Out {
            lines: Vec::new(),
            srcs: Vec::new(),
            src: None,
            gaps: Vec::new(),
            label_lines: Vec::new(),
            gotos: BTreeSet::new(),
            full: false,
        },
        headers_open: BTreeSet::new(),
    };
    if !f.blocks.is_empty() {
        st.seq(Some(0), &[], None, 0);
    }
    // Blocks the structured walk did not reach (only reachable through an indirect jump, or
    // past a goto): print them labelled, in address order.
    while let Some(b) = st.emitted.iter().position(|e| !e) {
        st.out.gotos.insert(b);
        st.seq(Some(b), &[], None, 0);
        if st.out.full {
            break;
        }
    }
    let mut lines = Vec::with_capacity(st.out.lines.len() + 4);
    let mut sources: Vec<Option<LineSource>> = Vec::with_capacity(st.out.lines.len() + 4);
    lines.push(format!("void {fname}(void)"));
    lines.push("{".to_string());
    sources.extend([None, None]);
    let labels: BTreeMap<usize, usize> = st.out.label_lines.iter().copied().collect();
    let mut partial_reasons = st.out.reasons();
    let full = st.out.full;
    let srcs = std::mem::take(&mut st.out.srcs);
    for (i, line) in st.out.lines.into_iter().enumerate() {
        if let Some(&b) = labels.get(&i) {
            if !st.out.gotos.contains(&b) {
                continue;
            }
            lines.push(format!("L_{:x}:", cfg.starts[b]));
            sources.push(None);
            continue;
        }
        lines.push(line);
        sources.push(srcs.get(i).copied().flatten());
    }
    if full {
        lines.push(format!(
            "    /* output stops at {MAX_DECOMPILE_LINES} lines */"
        ));
        sources.push(None);
        partial_reasons.push(format!("output stops at {MAX_DECOMPILE_LINES} lines"));
    }
    if f.truncated {
        lines.push(
            "    /* the function was cut at the instruction limit; code after that is not shown */"
                .to_string(),
        );
        sources.push(None);
        partial_reasons.push(
            "the function was cut at the instruction limit; code after that is not shown"
                .to_string(),
        );
    }
    lines.push("}".to_string());
    sources.push(None);
    Ok(Decompiled {
        lines,
        sources,
        partial_reasons,
    })
}

fn build_cfg(f: &Function, work: &mut Work) -> Result<Cfg, ReError> {
    let n = f.blocks.len();
    let index: BTreeMap<u64, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();
    let succs: Vec<Vec<usize>> = f
        .blocks
        .iter()
        .map(|b| {
            b.succs
                .iter()
                .filter_map(|s| index.get(s).copied())
                .collect()
        })
        .collect();
    let mut preds = vec![Vec::new(); n];
    for (i, ss) in succs.iter().enumerate() {
        for &s in ss {
            preds[s].push(i);
        }
    }
    let entry = index.get(&f.start).copied().unwrap_or(0);
    let idom = dominators(n, entry, &succs, &preds, work)?;
    // Post-dominators: dominators of the reversed graph from a virtual exit node `n`.
    let mut rsuccs: Vec<Vec<usize>> = preds.clone();
    rsuccs.push((0..n).filter(|&i| succs[i].is_empty()).collect());
    let mut rpreds: Vec<Vec<usize>> = succs.clone();
    for &e in &rsuccs[n] {
        rpreds[e].push(n);
    }
    rpreds.push(Vec::new());
    let ipdom_full = dominators(n + 1, n, &rsuccs, &rpreds, work)?;
    let ipdom = (0..n).map(|i| ipdom_full[i].filter(|&p| p != n)).collect();
    let mut loops: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (b, ss) in succs.iter().enumerate() {
        for &h in ss {
            if dominates(&idom, h, b, work)? {
                let body = loops.entry(h).or_insert_with(|| BTreeSet::from([h]));
                let mut stack = vec![b];
                while let Some(x) = stack.pop() {
                    work.spend(1)?;
                    if body.insert(x) {
                        stack.extend(preds[x].iter().copied());
                    }
                }
            }
        }
    }
    // Finding a loop's exits reads its body once per header.
    work.spend(loops.values().map(|b| b.len() as u64).sum())?;
    Ok(Cfg {
        starts: f.blocks.iter().map(|b| b.start).collect(),
        succs,
        ipdom,
        loops,
    })
}

fn dominates(
    idom: &[Option<usize>],
    a: usize,
    mut b: usize,
    work: &mut Work,
) -> Result<bool, ReError> {
    for _ in 0..=idom.len() {
        work.spend(1)?;
        if a == b {
            return Ok(true);
        }
        match idom[b] {
            Some(p) if p != b => b = p,
            _ => return Ok(false),
        }
    }
    Ok(false)
}

/// Cooper–Harvey–Kennedy iterative dominators. `None` for nodes unreachable from `entry`.
fn dominators(
    n: usize,
    entry: usize,
    succs: &[Vec<usize>],
    preds: &[Vec<usize>],
    work: &mut Work,
) -> Result<Vec<Option<usize>>, ReError> {
    let mut idom: Vec<Option<usize>> = vec![None; n];
    if entry >= n {
        return Ok(idom);
    }
    let mut order = Vec::with_capacity(n);
    let mut seen = vec![false; n];
    let mut stack = vec![(entry, 0usize)];
    seen[entry] = true;
    while let Some((node, i)) = stack.pop() {
        if let Some(&s) = succs.get(node).and_then(|ss| ss.get(i)) {
            stack.push((node, i + 1));
            if !seen[s] {
                seen[s] = true;
                stack.push((s, 0));
            }
        } else {
            order.push(node);
        }
    }
    let mut rpo_num = vec![usize::MAX; n];
    for (k, &node) in order.iter().rev().enumerate() {
        rpo_num[node] = k;
    }
    idom[entry] = Some(entry);
    let mut changed = true;
    let mut rounds = 0usize;
    while changed && rounds < n + 2 {
        changed = false;
        rounds += 1;
        for &b in order.iter().rev() {
            if b == entry {
                continue;
            }
            let mut new: Option<usize> = None;
            for &p in &preds[b] {
                if idom[p].is_none() {
                    continue;
                }
                work.spend(1)?;
                new = Some(match new {
                    None => p,
                    Some(cur) => intersect(&idom, &rpo_num, p, cur, work)?,
                });
            }
            if new.is_some() && idom[b] != new {
                idom[b] = new;
                changed = true;
            }
        }
    }
    idom[entry] = None;
    // Keep the entry's own slot `None` but let `dominates` stop there.
    Ok(idom)
}

fn intersect(
    idom: &[Option<usize>],
    rpo: &[usize],
    mut a: usize,
    mut b: usize,
    work: &mut Work,
) -> Result<usize, ReError> {
    for _ in 0..(2 * idom.len() + 2) {
        if a == b {
            return Ok(a);
        }
        while rpo[a] > rpo[b] {
            work.spend(1)?;
            match idom[a] {
                Some(p) if p != a => a = p,
                _ => return Ok(b),
            }
        }
        while rpo[b] > rpo[a] {
            work.spend(1)?;
            match idom[b] {
                Some(p) if p != b => b = p,
                _ => return Ok(a),
            }
        }
    }
    Ok(a)
}

struct State<'a> {
    arch: Arch,
    f: &'a Function,
    r: &'a dyn Resolve,
    cfg: &'a Cfg,
    emitted: Vec<bool>,
    out: Out,
    headers_open: BTreeSet<usize>,
}

impl State<'_> {
    fn goto(&mut self, depth: usize, b: usize) {
        self.out.gotos.insert(b);
        self.out
            .push_bare(depth, format!("goto L_{:x};", self.cfg.starts[b]));
    }

    /// Emit blocks from `b` until reaching `stops.last()`, a block already emitted, or the end.
    fn seq(&mut self, mut b: Option<usize>, stops: &[usize], lp: Option<&LoopCtx>, depth: usize) {
        while let Some(cur) = b {
            if self.out.full {
                return;
            }
            if stops.last() == Some(&cur) {
                return;
            }
            if let Some(l) = lp {
                if cur == l.header && self.emitted[cur] {
                    self.out.push_bare(depth, "continue;".to_string());
                    return;
                }
                if Some(cur) == l.exit {
                    self.out.push_bare(depth, "break;".to_string());
                    return;
                }
                if !l.body.contains(&cur) {
                    self.goto(depth, cur);
                    return;
                }
            }
            if self.emitted[cur] || stops.contains(&cur) || depth > MAX_DEPTH {
                self.goto(depth, cur);
                return;
            }
            let cfg = self.cfg;
            if let Some(body) = cfg.loops.get(&cur)
                && !self.headers_open.contains(&cur)
            {
                let exits: BTreeSet<usize> = body
                    .iter()
                    .flat_map(|&x| cfg.succs[x].iter().copied())
                    .filter(|s| !body.contains(s))
                    .collect();
                let exit = if exits.len() == 1 {
                    exits.iter().next().copied()
                } else {
                    None
                };
                let ctx = LoopCtx {
                    header: cur,
                    exit,
                    body,
                };
                self.headers_open.insert(cur);
                self.out.push_bare(depth, "while (true) {".to_string());
                let next = self.block(cur, stops, Some(&ctx), depth + 1);
                self.seq(next, stops, Some(&ctx), depth + 1);
                self.out.push_bare(depth, "}".to_string());
                self.headers_open.remove(&cur);
                b = exit.filter(|&e| !self.emitted[e]);
                if let Some(e) = exit
                    && self.emitted[e]
                {
                    self.goto(depth, e);
                }
                continue;
            }
            b = self.block(cur, stops, lp, depth);
        }
    }

    /// Emit one block and its terminator; returns where the sequence continues.
    fn block(
        &mut self,
        cur: usize,
        stops: &[usize],
        lp: Option<&LoopCtx>,
        depth: usize,
    ) -> Option<usize> {
        let f = self.f;
        self.emitted[cur] = true;
        let label_at = self.out.lines.len();
        self.out.label_lines.push((label_at, cur));
        self.out.lines.push(String::new());
        self.out.srcs.push(None);
        let blk = &f.blocks[cur];
        // The instructions are sorted by address.
        let first = f.insns.partition_point(|d| d.addr < blk.start);
        let last = f.insns.partition_point(|d| d.addr < blk.end);
        let insns: Vec<_> = f.insns[first..last.max(first)].to_vec();
        let last = insns.last().copied()?;
        let texts: Vec<(String, String)> = insns
            .iter()
            .map(|d| {
                let (m, o) = self
                    .r
                    .bytes(d.addr)
                    .and_then(|b| disasm::format(self.arch, b, d.addr))
                    .unwrap_or_else(|| ("??".to_string(), String::new()));
                (m, resolve_operands(&o, d, self.r, true))
            })
            .collect();
        let body_end = if last.flow.ends_block() {
            insns.len() - 1
        } else {
            insns.len()
        };
        // The compare feeding a conditional jump is printed as its condition, not a statement.
        let cond_src = if last.flow == Flow::CondJump {
            (0..body_end)
                .rev()
                .find(|&i| sets_flags(self.arch, &texts[i].0))
                .filter(|&i| ((i + 1)..body_end).all(|k| !sets_flags(self.arch, &texts[k].0)))
        } else {
            None
        };
        for (i, d) in insns.iter().enumerate().take(body_end) {
            if Some(i) == cond_src && is_compare(self.arch, &texts[i].0) {
                continue;
            }
            let (m, o) = &texts[i];
            if let Some(s) = statement(self.arch, m, o, d, self.r) {
                if s.starts_with("__asm(") {
                    self.out.gap(Gap::Untranslated, d.addr);
                }
                if d.flow == Flow::IndirectCall {
                    self.out.gap(Gap::IndirectCall, d.addr);
                }
                self.out.src = Some(LineSource {
                    addr: d.addr,
                    merged: false,
                });
                self.out.push(depth, s);
            }
        }
        // What follows is the block's last instruction, with the compare that feeds a
        // conditional jump folded into its condition.
        self.out.src = Some(match cond_src {
            Some(i) if is_compare(self.arch, &texts[i].0) => LineSource {
                addr: insns[i].addr,
                merged: true,
            },
            _ => LineSource {
                addr: last.addr,
                merged: false,
            },
        });
        let succs = self.cfg.succs[cur].clone();
        // The blocks are sorted by start address.
        let next = |s: &Self, a: u64| -> Option<usize> { s.cfg.starts.binary_search(&a).ok() };
        let (lm, lo) = &texts[insns.len() - 1];
        match last.flow {
            Flow::Return => {
                self.out.push(depth, "return;".to_string());
                None
            }
            Flow::Stop => {
                self.out.push(
                    depth,
                    format!("__trap(); /* {lm} {lo} */").trim_end().to_string(),
                );
                None
            }
            Flow::IndirectJump => {
                if self.thunk_name().is_none() {
                    self.out.gap(Gap::IndirectJump, last.addr);
                }
                if let Some(name) = self.thunk_name() {
                    self.out
                        .push(depth, format!("{name}(); /* tail call through import */"));
                    self.out.push(depth, "return;".to_string());
                } else {
                    self.out.push(
                        depth,
                        format!("goto *({}); /* indirect jump, targets unknown */", lo),
                    );
                }
                None
            }
            Flow::Jump => {
                let blk = &self.f.blocks[cur];
                if let Some(t) = blk.tail {
                    let name = self.r.name(t).unwrap_or_else(|| format!("FUN_{t:x}"));
                    self.out.push(depth, format!("{name}(); /* tail call */"));
                    self.out.push(depth, "return;".to_string());
                    return None;
                }
                last.target.and_then(|t| next(self, t))
            }
            Flow::CondJump => {
                let taken = last.target.and_then(|t| next(self, t));
                let fall = next(self, blk.end).filter(|f| succs.contains(f));
                let cond = condition(self.arch, &texts, cond_src, lm, lo);
                let merge = self.cfg.ipdom[cur];
                let tail = blk.tail;
                match (taken, fall) {
                    (Some(t), Some(fl)) => {
                        let mut inner: Vec<usize> = stops.to_vec();
                        if let Some(m) = merge {
                            inner.push(m);
                        }
                        if Some(t) == merge {
                            self.out.push(depth, format!("if (!({cond})) {{"));
                            self.seq(Some(fl), &inner, lp, depth + 1);
                            self.out.push_bare(depth, "}".to_string());
                        } else {
                            self.out.push(depth, format!("if ({cond}) {{"));
                            self.seq(Some(t), &inner, lp, depth + 1);
                            if Some(fl) != merge {
                                self.out.push_bare(depth, "} else {".to_string());
                                self.seq(Some(fl), &inner, lp, depth + 1);
                            }
                            self.out.push_bare(depth, "}".to_string());
                        }
                        merge
                    }
                    (None, Some(fl)) => {
                        if let Some(t) = tail {
                            let name = self.r.name(t).unwrap_or_else(|| format!("FUN_{t:x}"));
                            self.out.push(depth, format!("if ({cond}) {{"));
                            self.out
                                .push(depth + 1, format!("{name}(); /* tail call */"));
                            self.out.push(depth + 1, "return;".to_string());
                            self.out.push_bare(depth, "}".to_string());
                        } else {
                            self.out.gap(Gap::OutsideCode, last.addr);
                            self.out.push(
                                depth,
                                format!("if ({cond}) goto *({lo}); /* target outside code */"),
                            );
                        }
                        Some(fl)
                    }
                    (Some(t), None) => {
                        self.out.push(depth, format!("if ({cond}) {{"));
                        self.seq(Some(t), stops, lp, depth + 1);
                        self.out.push_bare(depth, "}".to_string());
                        None
                    }
                    (None, None) => None,
                }
            }
            Flow::Next | Flow::Call | Flow::IndirectCall => {
                if let Some(t) = self.f.blocks[cur].tail {
                    let name = self.r.name(t).unwrap_or_else(|| format!("FUN_{t:x}"));
                    self.out
                        .push(depth, format!("/* falls through into {name} */"));
                    return None;
                }
                succs.first().copied()
            }
        }
    }

    fn thunk_name(&self) -> Option<String> {
        self.f.thunk_of?;
        self.r.name(self.f.start)
    }
}

/// Replace address tokens in operand text with names (and, when `literals`, string literals).
#[must_use]
pub fn resolve_operands(
    ops: &str,
    d: &super::disasm::Decoded,
    r: &dyn Resolve,
    literals: bool,
) -> String {
    let mut s = ops.to_string();
    for a in [d.target, d.data, d.imm].into_iter().flatten() {
        let rep = if literals {
            r.literal(a).or_else(|| r.name(a))
        } else {
            r.name(a)
        };
        if let Some(rep) = rep {
            s = replace_hex_token(&s, a, &rep);
        }
    }
    s
}

/// Replace the whole token `0x<addr>` in `s` with `rep`.
#[must_use]
pub fn replace_hex_token(s: &str, addr: u64, rep: &str) -> String {
    let token = format!("{addr:#x}");
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(&token) {
        let after = &rest[pos + token.len()..];
        let whole = !after.chars().next().is_some_and(|c| c.is_ascii_hexdigit());
        out.push_str(&rest[..pos]);
        if whole {
            out.push_str(rep);
        } else {
            out.push_str(&token);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

fn sets_flags(arch: Arch, m: &str) -> bool {
    match arch {
        Arch::Aarch64 => matches!(
            m,
            "cmp" | "cmn" | "tst" | "adds" | "subs" | "ands" | "ccmp" | "ccmn" | "fcmp"
        ),
        _ => matches!(
            m,
            "cmp"
                | "test"
                | "sub"
                | "add"
                | "and"
                | "or"
                | "xor"
                | "inc"
                | "dec"
                | "neg"
                | "sar"
                | "shl"
                | "shr"
                | "bt"
                | "ucomiss"
                | "ucomisd"
                | "comiss"
                | "comisd"
        ),
    }
}

fn is_compare(arch: Arch, m: &str) -> bool {
    match arch {
        Arch::Aarch64 => matches!(m, "cmp" | "cmn" | "tst"),
        _ => matches!(m, "cmp" | "test"),
    }
}

/// Split operand text at top-level commas.
#[must_use]
pub fn split_operands(o: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in o.chars() {
        match c {
            '[' | '{' | '(' => depth += 1,
            ']' | '}' | ')' => depth -= 1,
            _ => {}
        }
        if c == ',' && depth == 0 {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// A memory operand as a C expression: `qword ptr [rbp-0x8]` → `*(uint64_t *)(rbp - 0x8)`.
fn mem_expr(arch: Arch, op: &str, reg_hint: Option<&str>) -> String {
    match arch {
        Arch::Aarch64 => {
            let inner = op.trim_start_matches('[').trim_end_matches(']');
            let parts = split_operands(inner);
            let addr = match parts.as_slice() {
                [base] => base.clone(),
                [base, off] => {
                    let off = off.trim_start_matches('#');
                    match off.strip_prefix('-') {
                        Some(neg) => format!("{base} - {neg}"),
                        None => format!("{base} + {off}"),
                    }
                }
                _ => inner.to_string(),
            };
            let ty = match reg_hint.and_then(|r| r.chars().next()) {
                Some('w') => "uint32_t",
                Some('b') => "uint8_t",
                Some('h') => "uint16_t",
                Some('s') => "float",
                Some('d') => "double",
                Some('q') => "uint128_t",
                _ => "uint64_t",
            };
            format!("*({ty} *)({addr})")
        }
        _ => {
            let (ty, rest) = if let Some(r) = op.strip_prefix("qword ptr ") {
                ("uint64_t", r)
            } else if let Some(r) = op.strip_prefix("dword ptr ") {
                ("uint32_t", r)
            } else if let Some(r) = op.strip_prefix("word ptr ") {
                ("uint16_t", r)
            } else if let Some(r) = op.strip_prefix("byte ptr ") {
                ("uint8_t", r)
            } else {
                ("void", op)
            };
            let inner = rest
                .trim_start_matches("ds:")
                .trim_start_matches('[')
                .trim_end_matches(']')
                .replace('+', " + ")
                .replace('-', " - ");
            if ty == "void" {
                format!("*({inner})")
            } else {
                format!("*({ty} *)({inner})")
            }
        }
    }
}

fn is_mem(op: &str) -> bool {
    op.contains('[')
}

fn operand_expr(arch: Arch, op: &str, hint: Option<&str>) -> String {
    if is_mem(op) {
        mem_expr(arch, op, hint)
    } else {
        op.trim_start_matches('#').to_string()
    }
}

fn statement(
    arch: Arch,
    m: &str,
    o: &str,
    d: &super::disasm::Decoded,
    r: &dyn Resolve,
) -> Option<String> {
    let ops = split_operands(o);
    let asm = || {
        Some(
            format!(
                "__asm(\"{} {}\");",
                m,
                o.replace('\\', "\\\\").replace('"', "\\\"")
            )
            .replace(" \")", "\")"),
        )
    };
    let callee = |d: &super::disasm::Decoded| -> String {
        d.target
            .or(d.data)
            .and_then(|a| r.name(a))
            .unwrap_or_else(|| match d.target {
                Some(t) => format!("FUN_{t:x}"),
                None => format!("(*({}))", operand_expr(arch, o, None)),
            })
    };
    if matches!(d.flow, Flow::Call | Flow::IndirectCall) {
        return Some(format!("{}();", callee(d)));
    }
    let lit_or_name = |a: Option<u64>| {
        a.and_then(|a| r.literal(a).or_else(|| r.name(a).map(|n| format!("&{n}"))))
    };
    match arch {
        Arch::Aarch64 => {
            let dst = ops.first().map(String::as_str).unwrap_or("");
            match (m, ops.len()) {
                ("nop" | "pacibsp" | "autibsp" | "paciasp" | "autiasp" | "bti" | "hint", _) => None,
                ("mov" | "movz", 2) => {
                    Some(format!("{dst} = {};", operand_expr(arch, &ops[1], None)))
                }
                ("adr", 2) | ("add", 3) if lit_or_name(d.data).is_some() => Some(format!(
                    "{dst} = {};",
                    lit_or_name(d.data).unwrap_or_default()
                )),
                ("adrp", 2) => Some(format!("{dst} = {};", ops[1])),
                ("add" | "sub" | "and" | "orr" | "eor" | "lsl" | "lsr" | "asr" | "mul", 3)
                    if !is_mem(&ops[2]) =>
                {
                    let op = match m {
                        "add" => "+",
                        "sub" => "-",
                        "and" => "&",
                        "orr" => "|",
                        "eor" => "^",
                        "lsl" => "<<",
                        "lsr" | "asr" => ">>",
                        _ => "*",
                    };
                    Some(format!(
                        "{dst} = {} {op} {};",
                        ops[1],
                        operand_expr(arch, &ops[2], None)
                    ))
                }
                ("neg", 2) => Some(format!("{dst} = -{};", ops[1])),
                ("mvn", 2) => Some(format!("{dst} = ~{};", ops[1])),
                ("ldr" | "ldur" | "ldrsw" | "ldrb" | "ldrh" | "ldurb" | "ldurh", 2)
                    if ops[1].starts_with('[') && ops[1].ends_with(']') =>
                {
                    let hint = match m {
                        "ldrb" | "ldurb" => Some("b"),
                        "ldrh" | "ldurh" => Some("h"),
                        "ldrsw" => Some("w"),
                        _ => Some(dst),
                    };
                    if let Some(v) = lit_or_name(d.data) {
                        return Some(format!("{dst} = *({v});"));
                    }
                    Some(format!("{dst} = {};", mem_expr(arch, &ops[1], hint)))
                }
                ("ldr" | "ldrsw", 2) if !ops[1].starts_with('[') => {
                    let v = lit_or_name(d.data).unwrap_or_else(|| ops[1].clone());
                    Some(format!("{dst} = *({v});"))
                }
                ("str" | "stur" | "strb" | "strh" | "sturb" | "sturh", 2)
                    if ops[1].starts_with('[') && ops[1].ends_with(']') =>
                {
                    let hint = match m {
                        "strb" | "sturb" => Some("b"),
                        "strh" | "sturh" => Some("h"),
                        _ => Some(dst),
                    };
                    Some(format!("{} = {dst};", mem_expr(arch, &ops[1], hint)))
                }
                _ => asm(),
            }
        }
        _ => {
            let dst = ops.first().map(String::as_str).unwrap_or("");
            match (m, ops.len()) {
                ("nop" | "endbr64" | "endbr32", _) => None,
                ("mov" | "movzx" | "movsx" | "movsxd" | "movabs", 2) => Some(format!(
                    "{} = {};",
                    operand_expr(arch, dst, None),
                    lit_or_name(d.imm).unwrap_or_else(|| operand_expr(arch, &ops[1], None))
                )),
                ("lea", 2) => {
                    let v = lit_or_name(d.data).unwrap_or_else(|| {
                        ops[1]
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .replace('+', " + ")
                            .replace('-', " - ")
                    });
                    Some(format!("{dst} = {v};"))
                }
                ("xor", 2) if ops[0] == ops[1] => Some(format!("{dst} = 0;")),
                ("add" | "sub" | "and" | "or" | "xor" | "shl" | "shr" | "sar" | "imul", 2) => {
                    let op = match m {
                        "add" => "+=",
                        "sub" => "-=",
                        "and" => "&=",
                        "or" => "|=",
                        "xor" => "^=",
                        "shl" => "<<=",
                        "shr" | "sar" => ">>=",
                        _ => "*=",
                    };
                    Some(format!(
                        "{} {op} {};",
                        operand_expr(arch, dst, None),
                        operand_expr(arch, &ops[1], None)
                    ))
                }
                ("inc", 1) => Some(format!("{}++;", operand_expr(arch, dst, None))),
                ("dec", 1) => Some(format!("{}--;", operand_expr(arch, dst, None))),
                ("neg", 1) => {
                    let e = operand_expr(arch, dst, None);
                    Some(format!("{e} = -{e};"))
                }
                ("not", 1) => {
                    let e = operand_expr(arch, dst, None);
                    Some(format!("{e} = ~{e};"))
                }
                ("push", 1) => Some(format!("push({});", operand_expr(arch, dst, None))),
                ("pop", 1) => Some(format!("{} = pop();", operand_expr(arch, dst, None))),
                ("leave", 0) => Some("rsp = rbp; rbp = pop();".to_string()),
                _ => asm(),
            }
        }
    }
}

fn condition(
    arch: Arch,
    texts: &[(String, String)],
    src: Option<usize>,
    jm: &str,
    jo: &str,
) -> String {
    match arch {
        Arch::Aarch64 => {
            let ops = split_operands(jo);
            match jm {
                "cbz" => return format!("{} == 0", ops.first().cloned().unwrap_or_default()),
                "cbnz" => return format!("{} != 0", ops.first().cloned().unwrap_or_default()),
                "tbz" | "tbnz" => {
                    let reg = ops.first().cloned().unwrap_or_default();
                    let bit = ops
                        .get(1)
                        .map_or("0", |b| b.trim_start_matches('#'))
                        .to_string();
                    let eq = if jm == "tbz" { "==" } else { "!=" };
                    return format!("({reg} & (1 << {bit})) {eq} 0");
                }
                _ => {}
            }
            let cc = jm.trim_start_matches("b.");
            compare_expr(texts, src, cc, true)
        }
        _ => {
            let cc = jm.trim_start_matches('j');
            compare_expr(texts, src, cc, false)
        }
    }
}

fn compare_expr(texts: &[(String, String)], src: Option<usize>, cc: &str, arm: bool) -> String {
    let rel = match cc {
        "e" | "z" | "eq" => Some(("==", false)),
        "ne" | "nz" => Some(("!=", false)),
        "l" | "nge" | "lt" => Some(("<", false)),
        "le" | "ng" => Some(("<=", false)),
        "g" | "nle" | "gt" => Some((">", false)),
        "ge" | "nl" => Some((">=", false)),
        "b" | "c" | "nae" | "lo" | "cc" => Some(("<", true)),
        "be" | "na" | "ls" => Some(("<=", true)),
        "a" | "nbe" | "hi" => Some((">", true)),
        "ae" | "nb" | "nc" | "hs" | "cs" => Some((">=", true)),
        _ => None,
    };
    let Some(i) = src else {
        return format!("flags_{cc}");
    };
    let (m, o) = &texts[i];
    let ops = split_operands(o);
    let arch = if arm { Arch::Aarch64 } else { Arch::X86_64 };
    let (a, b) = match (m.as_str(), ops.as_slice()) {
        ("cmp" | "cmn", [x, y]) => (
            operand_expr(arch, x, None),
            if m == "cmn" {
                format!("-{}", operand_expr(arch, y, None))
            } else {
                operand_expr(arch, y, None)
            },
        ),
        ("test" | "tst", [x, y]) if x == y => (operand_expr(arch, x, None), "0".to_string()),
        ("test" | "tst", [x, y]) => (
            format!(
                "({} & {})",
                operand_expr(arch, x, None),
                operand_expr(arch, y, None)
            ),
            "0".to_string(),
        ),
        _ => return format!("flags_{cc} /* from {m} {o} */"),
    };
    let tested_against_zero = matches!(m.as_str(), "test" | "tst");
    match rel {
        Some((op, unsigned)) if !(tested_against_zero && unsigned) => {
            if unsigned {
                format!("(uint64_t){a} {op} (uint64_t){b}")
            } else {
                format!("{a} {op} {b}")
            }
        }
        _ => format!("flags_{cc} /* from {m} {o} */"),
    }
}
