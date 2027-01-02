//! Function discovery, basic blocks, control-flow edges, cross-references and strings.
//!
//! Functions are seeded from the entry point, symbols, exports, Mach-O function starts and
//! import stubs, then grown by recursive descent: every direct call target in code becomes a
//! function, conditional branches are followed both ways, an unconditional jump to another
//! function's start is a tail call. After that pass, gaps in code are scanned for common
//! prologues (`endbr64`, `push rbp; mov rbp, rsp`, `stp x29, x30, [sp, #-N]!`, `pacibsp`).
//! Indirect jumps end a block: jump tables are not followed, so code reached only through one
//! is not part of any function.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::disasm::{Decoded, Decoder, Flow};
use super::loader::{Arch, Image, SymbolKind};
use super::{MAX_LITERAL_CHARS, ReError};
use crate::masked::{Mask, Masked, is_text};

/// Most functions kept from one image.
pub const MAX_RE_FUNCTIONS: usize = 100_000;
/// Most instructions traced in one function.
pub const MAX_RE_FUNCTION_INSNS: usize = 50_000;
/// Most instructions traced in the whole image.
pub const MAX_RE_TOTAL_INSNS: usize = 4_000_000;
/// Most strings kept from one image.
pub const MAX_RE_STRINGS: usize = 200_000;
/// Longest string value kept, in bytes.
pub const MAX_RE_STRING_BYTES: usize = 1024;
/// Shortest string kept, in characters.
pub const MIN_RE_STRING_CHARS: usize = 4;

/// Where a function start came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionSource {
    Entry,
    Symbol,
    Export,
    FunctionStarts,
    ImportStub,
    CallTarget,
    Prologue,
}

/// A basic block: instructions from `start` up to `end` (exclusive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub start: u64,
    pub end: u64,
    /// Successor blocks inside the same function.
    pub succs: Vec<u64>,
    /// A jump out of the function (tail call), when the block ends in one.
    pub tail: Option<u64>,
}

/// A discovered function.
#[derive(Debug, Clone)]
pub struct Function {
    pub start: u64,
    /// Highest instruction end; `end - start` is the extent shown as the size.
    pub end: u64,
    pub source: FunctionSource,
    /// The import this function is a stub for, by index into [`Image::imports`].
    pub thunk_of: Option<usize>,
    pub blocks: Vec<Block>,
    pub insns: Vec<Decoded>,
    /// Tracing stopped at [`MAX_RE_FUNCTION_INSNS`].
    pub truncated: bool,
}

/// Kind of cross-reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XrefKind {
    Call,
    Jump,
    Data,
    String,
}

/// A reference from the instruction at `from` to address `to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Xref {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
}

/// A string found in the image's data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReString {
    pub addr: u64,
    /// Length in bytes in the file, without the terminator.
    pub len: u64,
    pub utf16: bool,
    /// The text, sanitised and capped at [`MAX_RE_STRING_BYTES`].
    pub value: String,
}

/// Most memory one analysis may allocate for what it keeps, unless its [`Control`] sets
/// another budget.
pub const MAX_RE_ANALYSIS_BYTES: u64 = 1024 * 1024 * 1024;
/// Most cross-references one analysis keeps; later ones are not listed.
pub const MAX_RE_XREFS: usize = 8_000_000;

/// Progress, cancellation and the memory budget shared with a running analysis.
#[derive(Debug, Default)]
pub struct Control {
    cancel: AtomicBool,
    stage: AtomicU8,
    done: AtomicU64,
    total: AtomicU64,
    /// Bytes the analysis may hold; 0 means [`MAX_RE_ANALYSIS_BYTES`].
    budget: AtomicU64,
    /// Bytes charged so far.
    used: AtomicU64,
}

/// Stage of a running analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Loading,
    Functions,
    References,
    Strings,
}

impl Control {
    /// A control whose analysis may hold at most `bytes`: it stops with [`ReError::Limit`]
    /// as soon as what it has collected would pass that, before allocating more.
    #[must_use]
    pub fn with_budget(bytes: u64) -> Self {
        let c = Self::default();
        c.budget.store(bytes.max(1), Ordering::Relaxed);
        c
    }

    /// Start a further analysis under this control, which may hold at most `bytes`. A stop asked
    /// for already holds for it too.
    pub fn restart_with_budget(&self, bytes: u64) {
        self.budget.store(bytes.max(1), Ordering::Relaxed);
        self.used.store(0, Ordering::Relaxed);
    }

    /// Count `bytes` the analysis is about to keep against its budget.
    pub(crate) fn charge(&self, bytes: u64) -> Result<(), ReError> {
        let budget = match self.budget.load(Ordering::Relaxed) {
            0 => MAX_RE_ANALYSIS_BYTES,
            b => b,
        };
        let used = self
            .used
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        if used > budget {
            return Err(ReError::Limit(format!(
                "analysing this binary needs more than the {} MiB of memory allowed",
                budget >> 20
            )));
        }
        Ok(())
    }

    /// Ask the analysis to stop; it returns [`ReError::Cancelled`] at its next check.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// The current stage and how far through it the analysis is (`done` of `total`).
    #[must_use]
    pub fn progress(&self) -> (Stage, u64, u64) {
        let stage = match self.stage.load(Ordering::Relaxed) {
            1 => Stage::Functions,
            2 => Stage::References,
            3 => Stage::Strings,
            _ => Stage::Loading,
        };
        (
            stage,
            self.done.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn set(&self, stage: Stage, done: u64, total: u64) {
        let s = match stage {
            Stage::Loading => 0,
            Stage::Functions => 1,
            Stage::References => 2,
            Stage::Strings => 3,
        };
        self.stage.store(s, Ordering::Relaxed);
        self.done.store(done, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }

    pub(crate) fn check(&self) -> Result<(), ReError> {
        if self.is_cancelled() {
            Err(ReError::Cancelled)
        } else {
            Ok(())
        }
    }
}

/// What discovery produced.
#[derive(Debug)]
pub struct Discovery {
    pub functions: Vec<Function>,
    pub notes: Vec<String>,
}

/// Find the functions of `image`.
pub fn discover(image: &mut Image, file: &[u8], ctl: &Control) -> Result<Discovery, ReError> {
    let mut notes = Vec::new();
    if !image.arch.disassembles() {
        notes.push(format!(
            "no disassembler for {}: functions, listings and references are not available",
            image.machine
        ));
        return Ok(Discovery {
            functions: Vec::new(),
            notes,
        });
    }
    let mut seeds: BTreeMap<u64, FunctionSource> = BTreeMap::new();
    let mut thunk_hint: BTreeMap<u64, usize> = BTreeMap::new();
    let seed = |seeds: &mut BTreeMap<u64, FunctionSource>, addr: u64, src: FunctionSource| {
        if image.is_code(addr) {
            let e = seeds.entry(addr).or_insert(src);
            if src < *e {
                *e = src;
            }
        }
    };
    if let Some(e) = image.entry {
        seed(&mut seeds, e, FunctionSource::Entry);
    }
    for s in &image.symbols {
        if s.kind != SymbolKind::Data {
            seed(&mut seeds, s.addr, FunctionSource::Symbol);
        }
    }
    for e in &image.exports {
        seed(&mut seeds, e.addr, FunctionSource::Export);
    }
    for &a in &image.function_starts {
        seed(&mut seeds, a, FunctionSource::FunctionStarts);
    }
    for (i, imp) in image.imports.iter().enumerate() {
        if let Some(stub) = imp.stub {
            seed(&mut seeds, stub, FunctionSource::ImportStub);
            thunk_hint.insert(stub, i);
        }
    }
    let slots: BTreeMap<u64, usize> = image
        .imports
        .iter()
        .enumerate()
        .filter_map(|(i, imp)| imp.slot.map(|s| (s, i)))
        .collect();

    let mut known: BTreeSet<u64> = seeds.keys().copied().collect();
    let mut queue: Vec<(u64, FunctionSource)> = seeds.iter().rev().map(|(&a, &s)| (a, s)).collect();
    let mut done: BTreeMap<u64, Function> = BTreeMap::new();
    let mut total_insns = 0usize;
    let mut limited = false;
    let mut prologue_pass = false;

    loop {
        while let Some((addr, source)) = queue.pop() {
            if done.contains_key(&addr) {
                continue;
            }
            if done.len() >= MAX_RE_FUNCTIONS || total_insns >= MAX_RE_TOTAL_INSNS {
                limited = true;
                queue.clear();
                break;
            }
            if done.len().is_multiple_of(64) {
                ctl.check()?;
                ctl.set(
                    Stage::Functions,
                    done.len() as u64,
                    (done.len() + queue.len() + 1) as u64,
                );
            }
            let f = trace(image, file, addr, source, &known);
            ctl.charge(function_bytes(&f) as u64)?;
            total_insns += f.insns.len();
            for d in &f.insns {
                if d.flow == Flow::Call
                    && let Some(t) = d.target
                    && image.is_code(t)
                    && known.insert(t)
                {
                    queue.push((t, FunctionSource::CallTarget));
                }
            }
            done.insert(addr, f);
        }
        if prologue_pass || limited {
            break;
        }
        prologue_pass = true;
        for addr in prologue_candidates(image, file, &done, ctl)? {
            if known.insert(addr) {
                queue.push((addr, FunctionSource::Prologue));
            }
        }
        if queue.is_empty() {
            break;
        }
    }
    if limited {
        notes.push(format!(
            "analysis stopped at {} functions or {} instructions; later code is not listed",
            MAX_RE_FUNCTIONS, MAX_RE_TOTAL_INSNS
        ));
    }

    let mut functions: Vec<Function> = done.into_values().collect();
    // Stubs: a short function that ends in a jump through an import slot.
    for f in &mut functions {
        if let Some(&i) = thunk_hint.get(&f.start) {
            f.thunk_of = Some(i);
            continue;
        }
        if f.insns.len() <= 4
            && f.insns.last().is_some_and(|d| d.flow == Flow::IndirectJump)
            && let Some(i) = f
                .insns
                .iter()
                .find_map(|d| d.data.and_then(|a| slots.get(&a)).copied())
        {
            f.thunk_of = Some(i);
            if let Some(imp) = image.imports.get_mut(i) {
                imp.stub.get_or_insert(f.start);
            }
        }
    }
    if functions.iter().any(|f| f.truncated) {
        notes.push(format!(
            "some functions are longer than {MAX_RE_FUNCTION_INSNS} instructions and are cut there"
        ));
    }
    Ok(Discovery { functions, notes })
}

/// Trace one function from `start` by recursive descent.
fn trace(
    image: &Image,
    file: &[u8],
    start: u64,
    source: FunctionSource,
    known: &BTreeSet<u64>,
) -> Function {
    let mut dec = Decoder::new(image.arch).position_independent(image.position_independent);
    let mut insns: BTreeMap<u64, Decoded> = BTreeMap::new();
    let mut leaders: BTreeSet<u64> = BTreeSet::from([start]);
    let mut work = vec![start];
    let mut truncated = false;
    'outer: while let Some(pc) = work.pop() {
        if insns.contains_key(&pc) {
            continue;
        }
        dec.reset();
        let mut a = pc;
        loop {
            if insns.len() >= MAX_RE_FUNCTION_INSNS {
                truncated = true;
                break 'outer;
            }
            if a != pc && insns.contains_key(&a) {
                leaders.insert(a);
                break;
            }
            if a != start && a != pc && known.contains(&a) {
                break;
            }
            if !image.is_code(a) {
                break;
            }
            let Some(bytes) = image.bytes_at(file, a, 16) else {
                break;
            };
            let Some(d) = dec.decode(bytes, a) else {
                break;
            };
            insns.insert(a, d);
            let next = a.saturating_add(u64::from(d.len));
            match d.flow {
                Flow::CondJump => {
                    if let Some(t) = d.target.filter(|&t| image.is_code(t)) {
                        leaders.insert(t);
                        work.push(t);
                    }
                    leaders.insert(next);
                    work.push(next);
                    break;
                }
                Flow::Jump => {
                    if let Some(t) = d.target
                        && image.is_code(t)
                        && !(t != start && known.contains(&t))
                    {
                        leaders.insert(t);
                        work.push(t);
                    }
                    break;
                }
                Flow::IndirectJump | Flow::Return | Flow::Stop => break,
                Flow::Next | Flow::Call | Flow::IndirectCall => {}
            }
            if next <= a {
                break;
            }
            a = next;
        }
    }
    let insns: Vec<Decoded> = insns.into_values().collect();
    let blocks = build_blocks(&insns, &leaders);
    let end = insns
        .iter()
        .map(|d| d.addr.saturating_add(u64::from(d.len)))
        .max()
        .unwrap_or(start);
    Function {
        start,
        end,
        source,
        thunk_of: None,
        blocks,
        insns,
        truncated,
    }
}

fn build_blocks(insns: &[Decoded], leaders: &BTreeSet<u64>) -> Vec<Block> {
    let starts: BTreeSet<u64> = insns.iter().map(|d| d.addr).collect();
    let mut blocks: Vec<Block> = Vec::new();
    let mut cur: Option<(u64, u64)> = None;
    let mut prev: Option<&Decoded> = None;
    for d in insns {
        let contiguous = prev.is_some_and(|p| p.addr.saturating_add(u64::from(p.len)) == d.addr);
        let new_block = cur.is_none()
            || leaders.contains(&d.addr)
            || !contiguous
            || prev.is_some_and(|p| p.flow.ends_block());
        if new_block {
            if let (Some((s, e)), Some(p)) = (cur, prev) {
                blocks.push(finish_block(s, e, p, &starts));
            }
            cur = Some((d.addr, d.addr));
        }
        if let Some(c) = cur.as_mut() {
            c.1 = d.addr.saturating_add(u64::from(d.len));
        }
        prev = Some(d);
    }
    if let (Some((s, e)), Some(p)) = (cur, prev) {
        blocks.push(finish_block(s, e, p, &starts));
    }
    blocks
}

fn finish_block(start: u64, end: u64, last: &Decoded, starts: &BTreeSet<u64>) -> Block {
    let mut succs = Vec::new();
    let mut tail = None;
    let inside = |a: u64| starts.contains(&a);
    match last.flow {
        Flow::CondJump => {
            if let Some(t) = last.target {
                if inside(t) {
                    succs.push(t);
                } else {
                    tail = Some(t);
                }
            }
            if inside(end) && !succs.contains(&end) {
                succs.push(end);
            }
        }
        Flow::Jump => {
            if let Some(t) = last.target {
                if inside(t) {
                    succs.push(t);
                } else {
                    tail = Some(t);
                }
            }
        }
        Flow::Next | Flow::Call | Flow::IndirectCall => {
            if inside(end) {
                succs.push(end);
            } else {
                tail = Some(end);
            }
        }
        Flow::IndirectJump | Flow::Return | Flow::Stop => {}
    }
    Block {
        start,
        end,
        succs,
        tail,
    }
}

/// The memory a traced function holds.
pub(crate) fn function_bytes(f: &Function) -> usize {
    use std::mem::size_of;
    size_of::<Function>()
        + f.insns.capacity() * size_of::<Decoded>()
        + f.blocks.capacity() * size_of::<Block>()
        + f.blocks
            .iter()
            .map(|b| b.succs.capacity() * 8)
            .sum::<usize>()
}

/// Addresses in code not covered by any function where a common prologue starts. Each code
/// address is read once, however many sections cover it.
fn prologue_candidates(
    image: &Image,
    file: &[u8],
    done: &BTreeMap<u64, Function>,
    ctl: &Control,
) -> Result<Vec<u64>, ReError> {
    let mut covered: Vec<(u64, u64)> = done.values().map(|f| (f.start, f.end)).collect();
    covered.sort_unstable();
    let in_function = |a: u64| {
        let i = covered.partition_point(|r| r.0 <= a);
        covered[..i].iter().rev().take(64).any(|r| a < r.1)
    };
    let mut out = Vec::new();
    let pieces = image
        .code_ranges()
        .into_iter()
        .flat_map(|(lo, hi)| image.file_pieces(file, lo, hi));
    for (lo, bytes) in pieces {
        match image.arch {
            Arch::X86_64 | Arch::X86 => {
                let mut i = 0usize;
                while i + 4 <= bytes.len() {
                    if i.is_multiple_of(SCAN_CHECK_BYTES) {
                        ctl.check()?;
                    }
                    let Some(a) = lo.checked_add(i as u64) else {
                        break;
                    };
                    let w = &bytes[i..i + 4];
                    let hit = (w == [0xf3, 0x0f, 0x1e, 0xfa] || w == [0xf3, 0x0f, 0x1e, 0xfb])
                        || (image.arch == Arch::X86_64
                            && bytes.get(i..i + 4) == Some(&[0x55, 0x48, 0x89, 0xe5]))
                        || (image.arch == Arch::X86
                            && bytes.get(i..i + 3) == Some(&[0x55, 0x89, 0xe5]));
                    if hit && a.is_multiple_of(16) && !in_function(a) {
                        out.push(a);
                    }
                    i += 1;
                }
            }
            Arch::Aarch64 => {
                let mut i = 0usize;
                while i + 4 <= bytes.len() {
                    if i.is_multiple_of(SCAN_CHECK_BYTES) {
                        ctl.check()?;
                    }
                    let Some(a) = lo.checked_add(i as u64) else {
                        break;
                    };
                    let w =
                        u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
                    let stp_fp_lr = w & 0xffc0_7fff == 0xa980_7bfd;
                    let pac = w == 0xd503_237f || w == 0xd503_233f;
                    if (stp_fp_lr || pac) && !in_function(a) {
                        out.push(a);
                    }
                    i += 4;
                }
            }
            Arch::Other => {}
        }
    }
    Ok(out)
}

/// The first allocation for the references.
const XREF_CHUNK: usize = 4096;

/// Every cross-reference made by the functions' instructions, sorted and without repeats,
/// and whether [`MAX_RE_XREFS`] cut the list. Memory is charged to `ctl` as they are
/// collected.
pub fn xrefs(
    image: &Image,
    functions: &[Function],
    ctl: &Control,
) -> Result<(Vec<Xref>, bool), ReError> {
    let mut out: Vec<Xref> = Vec::new();
    let mut capped = false;
    'all: for (n, f) in functions.iter().enumerate() {
        if n.is_multiple_of(256) {
            ctl.check()?;
            ctl.set(Stage::References, n as u64, functions.len() as u64);
        }
        for d in &f.insns {
            let target = d.target.map(|t| {
                let kind = if d.flow == Flow::Call {
                    XrefKind::Call
                } else {
                    XrefKind::Jump
                };
                (t, kind)
            });
            let data = d.data.filter(|&a| image.is_mapped(a));
            let imm = d.imm.filter(|&a| image.is_mapped(a) && !image.is_code(a));
            let found = [
                target,
                data.map(|a| (a, XrefKind::Data)),
                imm.map(|a| (a, XrefKind::Data)),
            ];
            for (to, kind) in found.into_iter().flatten() {
                if out.len() >= MAX_RE_XREFS {
                    capped = true;
                    break 'all;
                }
                if out.len() == out.capacity() {
                    // Grow by doubling, charging the new room before it is allocated.
                    let cap = out.capacity();
                    let next = (cap * 2).clamp(XREF_CHUNK, MAX_RE_XREFS);
                    ctl.charge(((next - cap) * std::mem::size_of::<Xref>()) as u64)?;
                    out.reserve_exact(next - cap);
                }
                out.push(Xref {
                    from: d.addr,
                    to,
                    kind,
                });
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok((out, capped))
}

/// Printable strings (ASCII and UTF-16LE, NUL-terminated, at least
/// [`MIN_RE_STRING_CHARS`] characters) in the image's non-code sections.
pub fn strings(
    image: &Image,
    file: &[u8],
    ctl: &Control,
    mask: Mask<'_>,
) -> Result<(Vec<ReString>, bool), ReError> {
    let mut out = Vec::new();
    let data = |s: (u64, u64, bool)| (!s.2 && s.1 > 0).then(|| (s.0, s.0.saturating_add(s.1)));
    // Overlapping sections are one region, so each address is scanned once.
    let regions = super::loader::disjoint(if image.sections.is_empty() {
        image
            .segments
            .iter()
            .filter_map(|s| data((s.addr, s.file_size, s.executable)))
            .collect()
    } else {
        image
            .sections
            .iter()
            .filter_map(|s| data((s.addr, s.file_size, s.executable)))
            .collect()
    });
    let total = regions.len() as u64;
    for (n, (lo, hi)) in regions.into_iter().enumerate() {
        ctl.check()?;
        ctl.set(Stage::Strings, n as u64, total);
        for (addr, bytes) in image.file_pieces(file, lo, hi) {
            if scan_ascii(bytes, addr, &mut out, ctl, mask)?
                || scan_utf16(bytes, addr, &mut out, ctl, mask)?
            {
                return Ok((sorted(out), true));
            }
        }
    }
    Ok((sorted(out), false))
}

fn sorted(mut v: Vec<ReString>) -> Vec<ReString> {
    v.sort_by_key(|s| s.addr);
    v.dedup_by_key(|s| s.addr);
    v
}

/// The string `raw` as the list holds it. The listing and the pseudo-C cut a string shorter than
/// the list does, so one that they would cut is masked already.
fn cap_value(raw: &str, mask: Mask<'_>) -> String {
    let text = Masked::before_cut(MAX_LITERAL_CHARS, raw, mask);
    let shown = text.cut(MAX_RE_STRING_BYTES);
    crate::static_re::sanitize_re_text(&shown.replace(['\n', '\r', '\t'], " "))
}

/// The memory one listed string holds, counting its share of the list's spare room.
fn string_bytes(value: &str) -> u64 {
    (2 * std::mem::size_of::<ReString>() + value.len()) as u64
}

/// Bytes a string scan reads between cancel checks.
const SCAN_CHECK_BYTES: usize = 1 << 20;

/// Every byte is read once: a run is walked to its end, and the next run starts after it.
/// Returns `true` when the cap was reached.
pub(super) fn scan_ascii(
    bytes: &[u8],
    base: u64,
    out: &mut Vec<ReString>,
    ctl: &Control,
    mask: Mask<'_>,
) -> Result<bool, ReError> {
    let mut i = 0usize;
    let mut next_check = 0usize;
    while i < bytes.len() {
        if i >= next_check {
            ctl.check()?;
            next_check = i.saturating_add(SCAN_CHECK_BYTES);
        }
        if !is_text(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_text(bytes[i]) {
            i += 1;
        }
        let terminated = bytes.get(i) == Some(&0);
        if terminated && i - start >= MIN_RE_STRING_CHARS {
            if out.len() >= MAX_RE_STRINGS {
                return Ok(true);
            }
            let Some(addr) = base.checked_add(start as u64) else {
                return Ok(false);
            };
            let value = cap_value(&String::from_utf8_lossy(&bytes[start..i]), mask);
            ctl.charge(string_bytes(&value))?;
            out.push(ReString {
                addr,
                len: (i - start) as u64,
                utf16: false,
                value,
            });
        }
    }
    Ok(false)
}

/// UTF-16LE strings at even offsets. A run that does not end in `00 00` is skipped whole:
/// every later start inside it ends at the same place, so each byte is read once.
/// Returns `true` when the cap was reached.
pub(super) fn scan_utf16(
    bytes: &[u8],
    base: u64,
    out: &mut Vec<ReString>,
    ctl: &Control,
    mask: Mask<'_>,
) -> Result<bool, ReError> {
    let mut i = 0usize;
    let mut next_check = 0usize;
    while i + 1 < bytes.len() {
        if i >= next_check {
            ctl.check()?;
            next_check = i.saturating_add(SCAN_CHECK_BYTES);
        }
        let mut j = i;
        while j + 1 < bytes.len() && bytes[j + 1] == 0 && is_text(bytes[j]) {
            j += 2;
        }
        let chars = (j - i) / 2;
        let terminated = bytes.get(j..j + 2) == Some(&[0, 0]);
        if chars >= MIN_RE_STRING_CHARS && terminated {
            if out.len() >= MAX_RE_STRINGS {
                return Ok(true);
            }
            let Some(addr) = base.checked_add(i as u64) else {
                return Ok(false);
            };
            let text: String = bytes[i..j]
                .iter()
                .step_by(2)
                .map(|&b| char::from(b))
                .collect();
            let value = cap_value(&text, mask);
            ctl.charge(string_bytes(&value))?;
            out.push(ReString {
                addr,
                len: (j - i) as u64,
                utf16: true,
                value,
            });
            i = j + 2;
        } else {
            i = j.max(i + 2);
        }
    }
    Ok(false)
}
