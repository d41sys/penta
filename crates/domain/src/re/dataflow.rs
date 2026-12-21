//! Where a value comes from: a backward search over a function's instructions (x86-64 and
//! AArch64), bounded, with one level into the callers.
//!
//! [`Binary::value_origin`] asks where a register holds its value just before an instruction:
//! the search walks back through the function's blocks and stops at what produces the value, a
//! constant, a load, a call's result, or the function's entry, where an argument register is a
//! parameter. Copies (`mov rdi, rax`) and arithmetic (`add rax, 4`) are followed and listed as
//! the steps between. Locals the compiler keeps at a fixed offset from the frame pointer
//! (`[rbp-8]`, `[sp, #8]`) are followed through stores and loads. A parameter lists, with
//! `follow_callers`, what each direct caller passes there. [`Binary::caller_args`] asks the
//! same for one argument of one function.
//!
//! What this is not: it is no SSA and no alias analysis. Every instruction cited is read from
//! the file; that a source reaches the instruction is inferred from the text of the
//! instructions, and the answer says `partial` whenever a path was cut or guessed: more than
//! the search limit, an indirect jump, a second register operand ignored, a clobber by a call,
//! callers that are not direct calls.

use std::collections::{BTreeSet, HashSet};

use serde::Serialize;

use super::analysis::{Function, XrefKind};
use super::decompile::Resolve;
use super::disasm::{Decoded, Flow};
use super::evidence::{InsnCite, Status};
use super::loader::{Arch, Format};
use super::{Binary, Project, ReError};

/// Most instructions one search looks at.
pub const MAX_DATAFLOW_STEPS: usize = 50_000;
/// Most sources one search reports.
pub const MAX_DATAFLOW_SOURCES: usize = 32;
/// Most callers followed for a parameter.
pub const MAX_DATAFLOW_CALLERS: usize = 16;

/// What a value is, at the instruction that makes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ValueSource {
    /// A number or an address written into the register.
    Constant {
        value: u64,
        /// The string literal at `value`, when it is one.
        literal: Option<String>,
        /// The name of `value`, when it is a function, import or symbol.
        name: Option<String>,
    },
    /// An argument the function received: the register or stack slot it arrived in.
    Parameter {
        index: Option<usize>,
        location: String,
    },
    /// What a call returned.
    CallResult {
        callee: Option<String>,
        target: Option<u64>,
    },
    /// A value read from memory the search does not track.
    Load {
        memory: String,
        address: Option<u64>,
        name: Option<String>,
    },
    /// The search could not say, and why.
    Unknown { reason: String },
}

/// One possible source of a value, with the instructions that show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Origin {
    #[serde(flatten)]
    pub source: ValueSource,
    /// The instruction that makes the value; for a parameter, none.
    pub produced_by: Option<InsnCite>,
    /// The copies and arithmetic between that instruction and the question, in execution order.
    pub via: Vec<InsnCite>,
    /// For a parameter, what each direct caller passes there (when asked for).
    pub callers: Vec<CallerArg>,
}

/// What one call site passes in one argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallerArg {
    pub call_site: InsnCite,
    /// `call`, or `tail_jump` when the function is entered by a jump from another function.
    pub via_kind: String,
    pub caller: u64,
    pub caller_name: String,
    pub sources: Vec<Origin>,
}

/// The answer to [`Binary::value_origin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValueOrigin {
    pub function: u64,
    pub function_name: String,
    /// The instruction the question is asked before.
    pub address: u64,
    /// The register or argument asked about.
    pub location: String,
    pub sources: Vec<Origin>,
    #[serde(flatten)]
    pub status: Status,
    /// What is inferred.
    pub inferred: Vec<String>,
    /// What is read from the file.
    pub observed: Vec<String>,
}

/// The answer to [`Binary::caller_args`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallerArgs {
    pub function: u64,
    pub function_name: String,
    pub arg_index: usize,
    pub register: String,
    pub call_sites: Vec<CallerArg>,
    #[serde(flatten)]
    pub status: Status,
    pub inferred: Vec<String>,
    pub observed: Vec<String>,
}

/// What a value-origin question is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A register by name (`rdi`, `edi`, `x0`, `w0`).
    Register(String),
    /// Argument `n` (from 0) in the platform's calling convention.
    Arg(usize),
}

fn inferred() -> Vec<String> {
    vec![
        "that a source reaches the instruction (read from the instruction text, not emulated)"
            .to_string(),
        "which register an argument is passed in (the platform's calling convention)".to_string(),
    ]
}

fn observed() -> Vec<String> {
    [
        "instruction addresses",
        "instruction bytes",
        "constants and string bytes",
        "symbol names",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Loc {
    Reg(String),
    /// A frame slot, as `<base><±offset>` (`rbp-0x8`, `sp+0x10`), and the bytes read from it
    /// (0 when the width is not known).
    Mem(String, u8),
}

#[derive(Debug)]
enum Effect {
    None,
    Const(u64),
    Copy(Loc),
    /// The value is computed from `Loc`; `lost` when another operand also feeds it.
    Derive(Loc, bool),
    Load {
        memory: String,
        address: Option<u64>,
    },
    CallResult,
    Unknown(String),
    /// Unknown because the local's address was taken: something else may have written it.
    /// Also recorded as a reason the answer is partial.
    Escaped(String),
}

/// How far above a taken frame address a local still counts as reachable through it (a buffer's
/// later bytes), in bytes.
const ESCAPE_SPAN: i64 = 64;

/// A store set against the local a search follows.
enum Overlap {
    None,
    Exact,
    Partial(String),
}

fn ptr_width(op: &str) -> Option<u8> {
    [
        ("byte ptr ", 1),
        ("word ptr ", 2),
        ("dword ptr ", 4),
        ("qword ptr ", 8),
        ("xmmword ptr ", 16),
    ]
    .iter()
    .find_map(|(p, w)| op.trim_start().starts_with(p).then_some(*w))
}

/// The base and signed offset of a slot key built by [`slot_key`].
fn key_parts(key: &str) -> (String, i64) {
    let cut = key
        .char_indices()
        .skip(1)
        .find(|(_, c)| matches!(c, '+' | '-'))
        .map_or(key.len(), |(i, _)| i);
    let (base, rest) = key.split_at(cut);
    let off = rest
        .strip_prefix('-')
        .map(|d| (true, d))
        .or_else(|| rest.strip_prefix('+').map(|d| (false, d)))
        .and_then(|(neg, d)| parse_imm(d).map(|v| if neg { -(v as i64) } else { v as i64 }))
        .unwrap_or(0);
    (base.to_string(), off)
}

struct Abi {
    args: &'static [&'static str],
    volatile: &'static [&'static str],
    ret: &'static str,
}

const SYSV: Abi = Abi {
    args: &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
    volatile: &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
    ret: "rax",
};
const WIN64: Abi = Abi {
    args: &["rcx", "rdx", "r8", "r9"],
    volatile: &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
    ret: "rax",
};
const AAPCS64: Abi = Abi {
    args: &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
    volatile: &[
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
        "x14", "x15", "x16", "x17",
    ],
    ret: "x0",
};

fn abi_of(arch: Arch, format: Format) -> Result<&'static Abi, ReError> {
    match (arch, format) {
        (Arch::X86_64, Format::Pe) => Ok(&WIN64),
        (Arch::X86_64, _) => Ok(&SYSV),
        (Arch::Aarch64, _) => Ok(&AAPCS64),
        _ => Err(ReError::Unsupported(
            "data-flow queries cover x86-64 and AArch64 only".to_string(),
        )),
    }
}

/// The 64-bit name of an x86-64 register and the width of the name given.
fn x86_reg(name: &str) -> Option<(String, u8)> {
    let n = name.trim().to_ascii_lowercase();
    let legacy = [("a", "rax"), ("b", "rbx"), ("c", "rcx"), ("d", "rdx")];
    for (l, full) in legacy {
        if n == format!("r{l}x") {
            return Some((full.to_string(), 64));
        }
        if n == format!("e{l}x") {
            return Some((full.to_string(), 32));
        }
        if n == format!("{l}x") {
            return Some((full.to_string(), 16));
        }
        if n == format!("{l}l") || n == format!("{l}h") {
            return Some((full.to_string(), 8));
        }
    }
    for base in ["si", "di", "bp", "sp"] {
        if n == format!("r{base}") {
            return Some((n, 64));
        }
        if n == format!("e{base}") {
            return Some((format!("r{base}"), 32));
        }
        if n == base {
            return Some((format!("r{base}"), 16));
        }
        if n == format!("{base}l") {
            return Some((format!("r{base}"), 8));
        }
    }
    let rest = n.strip_prefix('r')?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let num: u8 = digits.parse().ok()?;
    if !(8..=15).contains(&num) {
        return None;
    }
    let width = match &rest[digits.len()..] {
        "" => 64,
        "d" => 32,
        "w" => 16,
        "b" => 8,
        _ => return None,
    };
    Some((format!("r{num}"), width))
}

/// The 64-bit name of an AArch64 register and the width of the name given.
fn a64_reg(name: &str) -> Option<(String, u8)> {
    let n = name.trim().to_ascii_lowercase();
    match n.as_str() {
        "sp" => return Some(("sp".to_string(), 64)),
        "wsp" => return Some(("sp".to_string(), 32)),
        "fp" => return Some(("x29".to_string(), 64)),
        "lr" => return Some(("x30".to_string(), 64)),
        "xzr" => return Some(("xzr".to_string(), 64)),
        "wzr" => return Some(("xzr".to_string(), 32)),
        _ => {}
    }
    let (w, rest) = match n.chars().next()? {
        'x' => (64, &n[1..]),
        'w' => (32, &n[1..]),
        _ => return None,
    };
    let num: u8 = rest.parse().ok()?;
    (num <= 30).then(|| (format!("x{num}"), w))
}

fn reg(arch: Arch, name: &str) -> Option<(String, u8)> {
    match arch {
        Arch::Aarch64 => a64_reg(name),
        _ => x86_reg(name),
    }
}

fn parse_imm(op: &str) -> Option<u64> {
    let t = op.trim().trim_start_matches('#');
    let (neg, t) = t.strip_prefix('-').map_or((false, t), |r| (true, r));
    let v = if let Some(h) = t.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()?
    } else if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        t.parse::<u64>().ok()?
    } else {
        return None;
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

fn is_mem(op: &str) -> bool {
    op.contains('[')
}

/// A frame slot `[base±offset]` as a stable key, when the base is the frame pointer (or the
/// stack pointer on AArch64) and there is no index and no write-back.
fn frame_slot(arch: Arch, op: &str) -> Option<(String, i64)> {
    let open = op.find('[')?;
    let close = op.rfind(']')?;
    if close < open || op[close..].contains('!') {
        return None;
    }
    let inner = &op[open + 1..close];
    let (base, off) = match arch {
        Arch::Aarch64 => {
            let mut parts = inner.split(',').map(str::trim);
            let base = parts.next()?;
            let off = match parts.next() {
                None => 0,
                Some(o) => parse_imm(o)? as i64,
            };
            if parts.next().is_some() {
                return None;
            }
            (base.to_string(), off)
        }
        _ => {
            let inner: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
            let split = inner.find(['+', '-']).unwrap_or(inner.len());
            let (base, rest) = inner.split_at(split);
            let off = if rest.is_empty() {
                0
            } else {
                let (neg, digits) = rest
                    .strip_prefix('-')
                    .map_or((false, &rest[1..]), |d| (true, d));
                let v = parse_imm(digits)? as i64;
                if neg { -v } else { v }
            };
            (base.to_string(), off)
        }
    };
    let (canon, _) = reg(arch, &base)?;
    let ok = match arch {
        Arch::Aarch64 => canon == "x29" || canon == "sp",
        _ => canon == "rbp",
    };
    ok.then_some((canon, off))
}

fn slot_key(base: &str, off: i64) -> String {
    if off < 0 {
        format!("{base}-{:#x}", off.unsigned_abs())
    } else {
        format!("{base}+{off:#x}")
    }
}

/// Mnemonics whose first operand is only read (x86-64).
fn x86_reads_only(m: &str) -> bool {
    matches!(
        m,
        "cmp"
            | "test"
            | "push"
            | "nop"
            | "jmp"
            | "ret"
            | "retn"
            | "bt"
            | "ucomiss"
            | "ucomisd"
            | "comiss"
            | "comisd"
            | "endbr64"
            | "int3"
            | "ud2"
            | "hlt"
            | "prefetcht0"
            | "leave"
    ) || m.starts_with('j')
}

/// Registers an x86-64 instruction writes without naming them.
fn x86_implicit(m: &str, ops: usize) -> &'static [&'static str] {
    match m {
        "mul" | "div" | "idiv" => &["rax", "rdx"],
        "imul" if ops == 1 => &["rax", "rdx"],
        "cdq" | "cqo" | "cwd" => &["rdx"],
        "cdqe" | "cwde" | "cbw" => &["rax"],
        "cpuid" => &["rax", "rbx", "rcx", "rdx"],
        "syscall" => &["rax", "rcx", "r11"],
        "rdtsc" => &["rax", "rdx"],
        "xadd" | "cmpxchg" => &["rax"],
        _ if m.contains("movs") && !m.starts_with("movsx") && m != "movsd" && m != "movss"
            || m.contains("stos")
            || m.contains("lods")
            || m.contains("scas")
            || m.contains("cmps") =>
        {
            &["rax", "rsi", "rdi", "rcx"]
        }
        _ => &[],
    }
}

fn a64_reads_only(m: &str) -> bool {
    matches!(
        m,
        "cmp"
            | "cmn"
            | "tst"
            | "ccmp"
            | "ccmn"
            | "nop"
            | "ret"
            | "br"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
            | "stp"
            | "bti"
            | "hint"
            | "pacibsp"
            | "autibsp"
            | "paciasp"
            | "autiasp"
            | "fcmp"
    ) || m.starts_with("str")
        || m.starts_with("stur")
        || m.starts_with("b.")
        || m == "b"
}

struct Insn {
    m: String,
    ops: Vec<String>,
}

struct Tracer<'a> {
    bin: &'a Binary,
    project: &'a Project,
    f: &'a Function,
    arch: Arch,
    abi: &'static Abi,
    insns: Vec<Insn>,
    /// First instruction index of each block.
    block_first: Vec<usize>,
    preds: Vec<Vec<usize>>,
    steps: usize,
    reasons: BTreeSet<String>,
    /// Frame addresses the function takes (`lea reg, [rbp-8]`, `add x0, sp, #8`).
    taken: Vec<(String, i64)>,
}

struct Pending {
    loc: Loc,
    block: usize,
    /// Scan instructions `..end` of the block's range, backwards.
    end: usize,
    via: Vec<usize>,
}

impl<'a> Tracer<'a> {
    fn new(bin: &'a Binary, project: &'a Project, f: &'a Function) -> Result<Self, ReError> {
        let arch = bin.image.arch;
        let abi = abi_of(arch, bin.image.format)?;
        let insns: Vec<Insn> = f
            .insns
            .iter()
            .map(|d| {
                let (m, o) = bin
                    .image
                    .bytes_at(&bin.file, d.addr, super::disasm::MAX_INSN_BYTES)
                    .and_then(|b| super::disasm::format(arch, b, d.addr))
                    .unwrap_or_else(|| ("??".to_string(), String::new()));
                Insn {
                    m,
                    ops: super::decompile::split_operands(&o),
                }
            })
            .collect();
        let block_first: Vec<usize> = f
            .blocks
            .iter()
            .map(|b| f.insns.partition_point(|d| d.addr < b.start))
            .collect();
        let mut preds = vec![Vec::new(); f.blocks.len()];
        for (i, b) in f.blocks.iter().enumerate() {
            for s in &b.succs {
                if let Ok(j) = f.blocks.binary_search_by_key(s, |x| x.start) {
                    preds[j].push(i);
                }
            }
        }
        let taken: Vec<(String, i64)> = insns
            .iter()
            .filter_map(|x| match arch {
                Arch::Aarch64 if x.m == "add" && x.ops.len() == 3 => {
                    let (base, _) = reg(arch, &x.ops[1])?;
                    (base == "sp" || base == "x29")
                        .then(|| parse_imm(&x.ops[2]).map(|o| (base, o as i64)))
                        .flatten()
                }
                Arch::Aarch64 => None,
                _ if x.m == "lea" && x.ops.len() == 2 => {
                    frame_slot(arch, &x.ops[1]).map(|(b, o)| (reg(arch, &b).map_or(b, |r| r.0), o))
                }
                _ => None,
            })
            .collect();
        let mut reasons = BTreeSet::new();
        if f.insns.iter().any(|d| d.flow == Flow::IndirectJump) {
            reasons.insert(
                "the function has an indirect jump: code reached only through it is not searched"
                    .to_string(),
            );
        }
        if f.truncated {
            reasons.insert("the function was cut at the instruction limit".to_string());
        }
        Ok(Self {
            bin,
            project,
            f,
            arch,
            abi,
            insns,
            block_first,
            preds,
            steps: 0,
            reasons,
            taken,
        })
    }

    fn view(&self) -> super::View<'_> {
        self.bin.view(self.project)
    }

    fn constant(&self, value: u64) -> ValueSource {
        let v = self.view();
        ValueSource::Constant {
            value,
            literal: v.literal(value),
            name: v.name(value),
        }
    }

    fn block_end(&self, b: usize) -> usize {
        self.block_first
            .get(b + 1)
            .copied()
            .unwrap_or(self.f.insns.len())
    }

    fn block_of(&self, idx: usize) -> Option<usize> {
        let p = self.block_first.partition_point(|&s| s <= idx);
        p.checked_sub(1)
    }

    fn arg_reg(&self, index: usize) -> Option<&'static str> {
        self.abi.args.get(index).copied()
    }

    fn reg(&self, op: &str) -> Option<(String, u8)> {
        reg(self.arch, op)
    }

    fn reg_name(&self, op: &str) -> Option<String> {
        self.reg(op).map(|r| r.0)
    }

    /// Whether the function takes the address of the local `slot`: a call or a store through
    /// a pointer may then have written it.
    fn escaped(&self, slot: &str) -> bool {
        let (base, off) = key_parts(slot);
        self.taken
            .iter()
            .any(|(b, a)| *b == base && (0..ESCAPE_SPAN).contains(&(off - a)))
    }

    /// Bytes a memory operand moves: its size prefix, else the register's width.
    fn mem_width(&self, mem: &str, reg_op: Option<&str>) -> u8 {
        ptr_width(mem)
            .or_else(|| reg_op.and_then(|o| self.reg(o)).map(|(_, bits)| bits / 8))
            .unwrap_or(0)
    }

    /// A store of `width` bytes at `base+off` against the local `slot` read with `read` bytes.
    fn overlap(&self, base: &str, off: i64, width: u8, slot: &str, read: u8) -> Overlap {
        let (lb, lo) = key_parts(slot);
        let canon = reg(self.arch, base).map_or_else(|| base.to_string(), |r| r.0);
        if canon != lb {
            return Overlap::None;
        }
        let sw = i64::from(if width == 0 { read.max(1) } else { width });
        let rw = if read == 0 { sw } else { i64::from(read) };
        if !(off < lo + rw && lo < off + sw) {
            return Overlap::None;
        }
        if off == lo && sw == rw {
            Overlap::Exact
        } else {
            Overlap::Partial(format!(
                "a {sw}-byte store at {} overlaps the {rw}-byte local at [{slot}]",
                slot_key(&canon, off)
            ))
        }
    }

    /// The effect of the instruction `i` on `loc` (x86-64).
    fn effect(&self, loc: &Loc, i: usize) -> Effect {
        let d = self.f.insns[i];
        if let Loc::Reg(r) = loc
            && matches!(d.flow, Flow::Call | Flow::IndirectCall)
        {
            return self.call_effect(r, &d, i);
        }
        if matches!(d.flow, Flow::Call | Flow::IndirectCall) {
            return match loc {
                Loc::Mem(slot, _) if self.escaped(slot) => Effect::Escaped(format!(
                    "the address of the local [{slot}] is taken, so the call to {} may have written it",
                    self.callee_name(&d, i)
                )),
                _ => Effect::None,
            };
        }
        match self.arch {
            Arch::Aarch64 => self.a64_effect(loc, &d, i),
            _ => self.x86_effect(loc, &d, i),
        }
    }

    fn call_effect(&self, r: &str, d: &Decoded, i: usize) -> Effect {
        if r == self.abi.ret {
            return Effect::CallResult;
        }
        if self.abi.volatile.contains(&r) {
            return Effect::Unknown(format!(
                "`{r}` is clobbered by the call to {}",
                self.callee_name(d, i)
            ));
        }
        Effect::None
    }

    fn callee_name(&self, d: &Decoded, i: usize) -> String {
        d.target
            .and_then(|t| self.view().name(t))
            .or_else(|| {
                d.data
                    .and_then(|a| self.view().name(a))
                    .map(|n| n.trim_start_matches("__imp_").to_string())
            })
            .unwrap_or_else(|| {
                d.target.map_or_else(
                    || format!("`{}`", self.insns[i].ops.join(", ")),
                    |t| format!("FUN_{t:x}"),
                )
            })
    }

    /// The effect of copying `src` (an operand) into the destination.
    fn effect_of_operand(&self, src: &str, d: &Decoded, dst: Option<&str>) -> Effect {
        if let Some(r) = self.reg_name(src) {
            return if r == "xzr" {
                Effect::Const(0)
            } else {
                Effect::Copy(Loc::Reg(r))
            };
        }
        if is_mem(src) {
            if let Some((b, o)) = frame_slot(self.arch, src) {
                return Effect::Copy(Loc::Mem(slot_key(&b, o), self.mem_width(src, dst)));
            }
            return Effect::Load {
                memory: src.to_string(),
                address: d.data,
            };
        }
        parse_imm(src).map_or_else(
            || Effect::Unknown(format!("operand `{src}` is not understood")),
            Effect::Const,
        )
    }

    fn x86_effect(&self, loc: &Loc, d: &Decoded, i: usize) -> Effect {
        let (m, ops) = {
            let x = &self.insns[i];
            (x.m.clone(), x.ops.clone())
        };
        let m = m.as_str();
        match loc {
            Loc::Reg(r) => {
                if x86_implicit(m, ops.len()).contains(&r.as_str()) {
                    return Effect::Unknown(format!("`{r}` is written implicitly by `{m}`"));
                }
                let dst = ops.first().and_then(|o| self.reg(o));
                let writes0 = dst.as_ref().is_some_and(|(c, _)| c == r);
                let writes1 = matches!(m, "xchg" | "xadd")
                    && ops
                        .get(1)
                        .and_then(|o| self.reg_name(o))
                        .is_some_and(|c| c == *r);
                if writes1 {
                    return Effect::Unknown(format!("`{r}` is exchanged by `{m}`"));
                }
                if !writes0 {
                    return Effect::None;
                }
                let width = dst.map_or(64, |(_, w)| w);
                match m {
                    "mov" | "movabs" | "movzx" | "movsx" | "movsxd" if ops.len() == 2 => {
                        if width < 32 {
                            return Effect::Derive(loc.clone(), false);
                        }
                        self.effect_of_operand(&ops[1], d, Some(&ops[0]))
                    }
                    "lea" if ops.len() == 2 => {
                        if let Some(a) = d.data {
                            Effect::Const(a)
                        } else if let Some((b, o)) = frame_slot(self.arch, &ops[1]) {
                            Effect::Unknown(format!(
                                "the address of the local at [{}]",
                                slot_key(&b, o)
                            ))
                        } else if let Some(base) = regs_in(self.arch, &ops[1]).first() {
                            let several = regs_in(self.arch, &ops[1]).len() > 1;
                            Effect::Derive(Loc::Reg(base.clone()), several)
                        } else {
                            Effect::Unknown("an address built from no register".to_string())
                        }
                    }
                    "xor" | "sub" if ops.len() == 2 && ops[0] == ops[1] => Effect::Const(0),
                    // `imul r, src, imm`: the result is `src * imm`; the old `r` plays no part.
                    "imul" if ops.len() == 3 => {
                        match self.effect_of_operand(&ops[1], d, Some(&ops[0])) {
                            Effect::Copy(l) => Effect::Derive(l, false),
                            e => e,
                        }
                    }
                    "add" | "sub" | "and" | "or" | "xor" | "shl" | "shr" | "sar" | "sal"
                    | "rol" | "ror" | "adc" | "sbb" | "imul" | "inc" | "dec" | "neg" | "not"
                    | "bswap" => {
                        let lost = ops.get(1).is_some_and(|o| {
                            is_mem(o) || self.reg_name(o).is_some_and(|c| c != *r)
                        });
                        Effect::Derive(loc.clone(), lost)
                    }
                    "pop" => Effect::Unknown(format!("`{r}` is popped from the stack")),
                    _ if m.starts_with("set") => {
                        Effect::Unknown("a flag turned into a value".to_string())
                    }
                    _ if m.starts_with("cmov") => {
                        Effect::Unknown("a conditional move: either of two values".to_string())
                    }
                    _ if x86_reads_only(m) => Effect::None,
                    _ => {
                        Effect::Unknown(format!("`{r}` is written by `{m}`, which is not modelled"))
                    }
                }
            }
            Loc::Mem(slot, read) => {
                let Some(dst) = ops.first().filter(|o| is_mem(o)) else {
                    return Effect::None;
                };
                if x86_reads_only(m) {
                    return Effect::None;
                }
                let Some((b, o)) = frame_slot(self.arch, dst) else {
                    return if self.escaped(slot) {
                        Effect::Escaped(format!(
                            "the address of the local [{slot}] is taken, so the store `{m} {}` through a pointer may have written it",
                            ops.join(", ")
                        ))
                    } else {
                        Effect::None
                    };
                };
                let width = self.mem_width(dst, ops.get(1).map(String::as_str));
                match self.overlap(&b, o, width, slot, *read) {
                    Overlap::None => return Effect::None,
                    Overlap::Partial(why) => return Effect::Unknown(why),
                    Overlap::Exact => {}
                }
                match m {
                    "mov" | "movabs" if ops.len() == 2 => {
                        if is_mem(&ops[1]) {
                            Effect::Unknown("a memory-to-memory move".to_string())
                        } else {
                            self.effect_of_operand(&ops[1], d, None)
                        }
                    }
                    "add" | "sub" | "and" | "or" | "xor" | "shl" | "shr" | "sar" | "inc"
                    | "dec" | "neg" | "not" => {
                        let lost = ops.get(1).is_some_and(|o| self.reg_name(o).is_some());
                        Effect::Derive(loc.clone(), lost)
                    }
                    _ => Effect::Unknown(format!(
                        "the local is written by `{m}`, which is not modelled"
                    )),
                }
            }
        }
    }

    fn a64_effect(&self, loc: &Loc, d: &Decoded, i: usize) -> Effect {
        let (m, ops) = {
            let x = &self.insns[i];
            (x.m.clone(), x.ops.clone())
        };
        let m = m.as_str();
        match loc {
            Loc::Reg(r) => {
                let writes = |k: usize| {
                    ops.get(k)
                        .and_then(|o| self.reg_name(o))
                        .is_some_and(|c| c == *r)
                };
                if m == "ldp" || m == "ldpsw" {
                    return if writes(0) || writes(1) {
                        Effect::Load {
                            memory: ops.last().cloned().unwrap_or_default(),
                            address: d.data,
                        }
                    } else {
                        Effect::None
                    };
                }
                if !writes(0) || a64_reads_only(m) {
                    return Effect::None;
                }
                match m {
                    "mov" | "movz" | "movn" if ops.len() == 2 => {
                        let e = self.effect_of_operand(&ops[1], d, None);
                        match (m, e) {
                            ("movn", Effect::Const(v)) => Effect::Const(!v),
                            (_, e) => e,
                        }
                    }
                    "movk" => {
                        Effect::Unknown("built from several immediates (movz and movk)".to_string())
                    }
                    "adrp" | "adr" => d
                        .data
                        .or_else(|| ops.get(1).and_then(|o| parse_imm(o)))
                        .map_or_else(
                            || Effect::Unknown("a page address that is not resolved".to_string()),
                            Effect::Const,
                        ),
                    "add" if d.data.is_some() => d.data.map_or(Effect::None, Effect::Const),
                    "add" | "sub" | "and" | "orr" | "eor" | "lsl" | "lsr" | "asr" | "mul"
                    | "neg" | "mvn" | "sxtw" | "uxtw" | "uxtb" | "uxth" | "sxtb" | "sxth"
                    | "ubfx" | "sbfx" | "bfi" | "bfxil" | "ror" => {
                        let Some(src) = ops.get(1).and_then(|o| self.reg_name(o)) else {
                            return Effect::Unknown(format!("`{m}` has no register source"));
                        };
                        if src == "xzr" && !matches!(m, "bfi" | "bfxil") {
                            return Effect::Const(0);
                        }
                        // `bfi`/`bfxil` keep the destination's other bits: both registers feed it.
                        let lost = matches!(m, "bfi" | "bfxil")
                            || ops.get(2).is_some_and(|o| self.reg_name(o).is_some());
                        Effect::Derive(Loc::Reg(src), lost)
                    }
                    _ if m.starts_with("ldr") || m.starts_with("ldur") || m.starts_with("ldar") => {
                        let Some(mem) = ops.get(1) else {
                            return Effect::Unknown("a load without an address".to_string());
                        };
                        if (m == "ldr" || m == "ldur")
                            && let Some((b, o)) = frame_slot(self.arch, mem)
                        {
                            let width = match m.trim_start_matches("ldur").trim_start_matches("ldr")
                            {
                                "b" | "sb" => 1,
                                "h" | "sh" => 2,
                                "sw" => 4,
                                _ => self.mem_width(mem, Some(&ops[0])),
                            };
                            return Effect::Copy(Loc::Mem(slot_key(&b, o), width));
                        }
                        Effect::Load {
                            memory: mem.clone(),
                            address: d.data,
                        }
                    }
                    _ => {
                        Effect::Unknown(format!("`{r}` is written by `{m}`, which is not modelled"))
                    }
                }
            }
            Loc::Mem(slot, read) => {
                if !(m.starts_with("str") || m.starts_with("stur") || m == "stp") {
                    return Effect::None;
                }
                let Some(mem) = ops.last() else {
                    return Effect::None;
                };
                let Some((b, o)) = frame_slot(self.arch, mem) else {
                    return if self.escaped(slot) {
                        Effect::Escaped(format!(
                            "the address of the local [{slot}] is taken, so the store `{m} {}` through a pointer may have written it",
                            ops.join(", ")
                        ))
                    } else {
                        Effect::None
                    };
                };
                let width_of = |src: &str| -> u8 {
                    if m.ends_with('b') {
                        1
                    } else if m.ends_with('h') {
                        2
                    } else {
                        self.mem_width("", Some(src))
                    }
                };
                let mut stores: Vec<(i64, &String)> = Vec::new();
                if let Some(first) = ops.first() {
                    stores.push((o, first));
                    if m == "stp"
                        && let Some(second) = ops.get(1)
                    {
                        stores.push((o + i64::from(width_of(first).max(1)), second));
                    }
                }
                for (so, src) in stores {
                    match self.overlap(&b, so, width_of(src), slot, *read) {
                        Overlap::None => {}
                        Overlap::Partial(why) => return Effect::Unknown(why),
                        Overlap::Exact => return self.effect_of_operand(src, d, None),
                    }
                }
                Effect::None
            }
        }
    }

    /// The sources of `loc` just before instruction `idx` of the function.
    fn trace(&mut self, loc: Loc, idx: usize) -> Vec<Origin> {
        let Some(block) = self.block_of(idx).or(if self.f.blocks.is_empty() {
            None
        } else {
            Some(0)
        }) else {
            return vec![self.unknown("the instruction is in no block", None, Vec::new())];
        };
        let mut out: Vec<Origin> = Vec::new();
        let mut seen: HashSet<(usize, Loc)> = HashSet::new();
        let mut stack = vec![Pending {
            loc,
            block,
            end: idx,
            via: Vec::new(),
        }];
        while let Some(mut p) = stack.pop() {
            if out.len() >= MAX_DATAFLOW_SOURCES || self.steps >= MAX_DATAFLOW_STEPS {
                self.reasons
                    .insert("the search limit was reached: more sources may exist".to_string());
                break;
            }
            let first = self.block_first[p.block];
            let mut done = false;
            let mut i = p.end;
            while i > first {
                i -= 1;
                self.steps += 1;
                match self.effect(&p.loc, i) {
                    Effect::None => {}
                    Effect::Copy(l) => {
                        p.via.push(i);
                        p.loc = l;
                    }
                    Effect::Derive(l, lost) => {
                        if lost {
                            self.reasons.insert(
                                "an arithmetic step also depends on a second operand that is not followed"
                                    .to_string(),
                            );
                        }
                        p.via.push(i);
                        p.loc = l;
                    }
                    Effect::Const(v) => {
                        let s = self.constant(v);
                        out.push(self.origin(s, Some(i), &p.via));
                        done = true;
                    }
                    Effect::Load { memory, address } => {
                        let name = address.and_then(|a| self.view().name(a));
                        out.push(self.origin(
                            ValueSource::Load {
                                memory,
                                address,
                                name,
                            },
                            Some(i),
                            &p.via,
                        ));
                        done = true;
                    }
                    Effect::CallResult => {
                        let d = self.f.insns[i];
                        let callee = Some(self.callee_name(&d, i));
                        out.push(self.origin(
                            ValueSource::CallResult {
                                callee,
                                target: d.target,
                            },
                            Some(i),
                            &p.via,
                        ));
                        done = true;
                    }
                    Effect::Unknown(reason) => {
                        out.push(self.origin(ValueSource::Unknown { reason }, Some(i), &p.via));
                        done = true;
                    }
                    Effect::Escaped(reason) => {
                        self.reasons.insert(
                            "the address of a local is taken: calls and stores through pointers may change it, so its origin across them is unknown"
                                .to_string(),
                        );
                        out.push(self.origin(ValueSource::Unknown { reason }, Some(i), &p.via));
                        done = true;
                    }
                }
                if done {
                    break;
                }
            }
            if done {
                continue;
            }
            let at_entry = self.f.blocks[p.block].start == self.f.start;
            let preds = self.preds[p.block].clone();
            if at_entry {
                let s = self.entry_source(&p.loc);
                out.push(self.origin(s, None, &p.via));
            } else if preds.is_empty() {
                self.reasons.insert(
                    "a block with no predecessor (reached through an indirect jump, or unreachable) was reached"
                        .to_string(),
                );
                out.push(self.origin(
                    ValueSource::Unknown {
                        reason: "the path leads to a block with no known predecessor".to_string(),
                    },
                    None,
                    &p.via,
                ));
            }
            for q in preds {
                if seen.insert((q, p.loc.clone())) {
                    stack.push(Pending {
                        loc: p.loc.clone(),
                        block: q,
                        end: self.block_end(q),
                        via: p.via.clone(),
                    });
                }
            }
        }
        out
    }

    fn entry_source(&self, loc: &Loc) -> ValueSource {
        match loc {
            Loc::Reg(r) => match self.abi.args.iter().position(|a| a == r) {
                Some(i) => ValueSource::Parameter {
                    index: Some(i),
                    location: r.clone(),
                },
                None => ValueSource::Unknown {
                    reason: format!(
                        "`{r}` is not set in the function and is not an argument register"
                    ),
                },
            },
            Loc::Mem(slot, _) => {
                let positive = slot
                    .split_once('+')
                    .is_some_and(|(b, _)| b == "rbp" || b == "x29");
                if positive {
                    ValueSource::Parameter {
                        index: None,
                        location: format!("stack slot [{slot}]"),
                    }
                } else {
                    ValueSource::Unknown {
                        reason: format!(
                            "the local [{slot}] is read before any write in the function"
                        ),
                    }
                }
            }
        }
    }

    fn unknown(&self, reason: &str, at: Option<usize>, via: Vec<usize>) -> Origin {
        self.origin(
            ValueSource::Unknown {
                reason: reason.to_string(),
            },
            at,
            &via,
        )
    }

    fn origin(&self, source: ValueSource, at: Option<usize>, via: &[usize]) -> Origin {
        let cite = |i: usize| self.bin.cite(self.project, &self.f.insns[i]);
        Origin {
            source,
            produced_by: at.map(cite),
            // Collected walking backwards: show them in execution order.
            via: via.iter().rev().map(|&i| cite(i)).collect(),
            callers: Vec::new(),
        }
    }
}

/// The registers a memory operand names, in order.
fn regs_in(arch: Arch, op: &str) -> Vec<String> {
    let Some(open) = op.find('[') else {
        return Vec::new();
    };
    op[open + 1..]
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .filter_map(|t| reg(arch, t).map(|r| r.0))
        .collect()
}

impl Binary {
    /// Where the value in `target` comes from just before the instruction at `addr`.
    /// With `follow_callers`, each parameter source lists what the direct callers pass there.
    pub fn value_origin(
        &self,
        project: &Project,
        addr: u64,
        target: &Target,
        follow_callers: bool,
    ) -> Result<ValueOrigin, ReError> {
        let f = self.need_function(addr)?;
        let mut t = Tracer::new(self, project, f)?;
        let idx = f
            .insns
            .binary_search_by_key(&addr, |d| d.addr)
            .map_err(|_| ReError::NotFound(format!("no instruction starts at {addr:#x}")))?;
        let (reg_name, location) = match target {
            Target::Register(name) => {
                let (c, _) = t.reg(name).ok_or_else(|| {
                    ReError::InvalidQuery(format!("'{name}' is not a register of this binary"))
                })?;
                (c, name.trim().to_ascii_lowercase())
            }
            Target::Arg(n) => {
                let r = t.arg_reg(*n).ok_or_else(|| {
                    ReError::InvalidQuery(format!(
                        "this calling convention passes {} arguments in registers; arg {n} is out of range",
                        t.abi.args.len()
                    ))
                })?;
                (r.to_string(), format!("arg {n} ({r})"))
            }
        };
        let mut sources = t.trace(Loc::Reg(reg_name), idx);
        let mut reasons = t.reasons.clone();
        if follow_callers {
            let mut capped = false;
            for o in &mut sources {
                if let ValueSource::Parameter { index: Some(i), .. } = o.source {
                    let (callers, why, cap) = self.callers_of(project, f, i)?;
                    o.callers = callers;
                    reasons.extend(why);
                    capped |= cap;
                }
            }
            if capped {
                reasons.insert(format!(
                    "more than {MAX_DATAFLOW_CALLERS} callers: the first {MAX_DATAFLOW_CALLERS} are shown"
                ));
            }
        }
        Ok(ValueOrigin {
            function: f.start,
            function_name: self.function_name(project, f.start),
            address: addr,
            location,
            sources,
            status: self.status().with(reasons),
            inferred: inferred(),
            observed: observed(),
        })
    }

    /// What each direct caller of the function holding `func` passes in argument `arg_index`.
    pub fn caller_args(
        &self,
        project: &Project,
        func: u64,
        arg_index: usize,
    ) -> Result<CallerArgs, ReError> {
        let f = self.need_function(func)?;
        let abi = abi_of(self.image.arch, self.image.format)?;
        let reg = abi.args.get(arg_index).ok_or_else(|| {
            ReError::InvalidQuery(format!(
                "this calling convention passes {} arguments in registers; arg {arg_index} is out of range",
                abi.args.len()
            ))
        })?;
        let (call_sites, reasons, capped) = self.callers_of(project, f, arg_index)?;
        let mut reasons = reasons;
        if capped {
            reasons.insert(format!(
                "more than {MAX_DATAFLOW_CALLERS} callers: the first {MAX_DATAFLOW_CALLERS} are shown"
            ));
        }
        Ok(CallerArgs {
            function: f.start,
            function_name: self.function_name(project, f.start),
            arg_index,
            register: (*reg).to_string(),
            call_sites,
            status: self.status().with(reasons),
            inferred: inferred(),
            observed: observed(),
        })
    }

    /// The direct call sites of `f` with what each passes in argument `arg_index`, the reasons
    /// the list may be incomplete, and whether it was cut at [`MAX_DATAFLOW_CALLERS`].
    fn callers_of(
        &self,
        project: &Project,
        f: &Function,
        arg_index: usize,
    ) -> Result<(Vec<CallerArg>, BTreeSet<String>, bool), ReError> {
        let mut reasons = BTreeSet::new();
        let abi = abi_of(self.image.arch, self.image.format)?;
        let Some(reg) = abi.args.get(arg_index) else {
            return Ok((Vec::new(), reasons, false));
        };
        let mut sites = Vec::new();
        let mut capped = false;
        let mut address_taken = false;
        for x in self.refs_to(f.start) {
            match x.kind {
                XrefKind::Data | XrefKind::String => address_taken = true,
                XrefKind::Call | XrefKind::Jump => {
                    let Some(cf) = self.function_containing(x.from) else {
                        continue;
                    };
                    if cf.start == f.start && x.kind == XrefKind::Jump {
                        continue;
                    }
                    if sites.len() >= MAX_DATAFLOW_CALLERS {
                        capped = true;
                        continue;
                    }
                    sites.push((cf, x.from, x.kind));
                }
            }
        }
        if address_taken {
            reasons.insert(
                "the function's address is stored in data: callers through a pointer are not listed"
                    .to_string(),
            );
        }
        if self.image.exports.iter().any(|e| e.addr == f.start) || self.image.entry == Some(f.start)
        {
            reasons.insert(
                "the function is exported or the entry point: callers outside the binary are not listed"
                    .to_string(),
            );
        }
        if sites.is_empty() {
            reasons.insert("no direct caller was found".to_string());
        }
        let mut out = Vec::new();
        for (cf, from, kind) in sites {
            let Some(idx) = cf.insns.binary_search_by_key(&from, |d| d.addr).ok() else {
                continue;
            };
            let mut t = Tracer::new(self, project, cf)?;
            let sources = t.trace(Loc::Reg((*reg).to_string()), idx);
            reasons.extend(t.reasons);
            out.push(CallerArg {
                call_site: self.cite(project, &cf.insns[idx]),
                via_kind: if kind == XrefKind::Call {
                    "call".to_string()
                } else {
                    "tail_jump".to_string()
                },
                caller: cf.start,
                caller_name: self.function_name(project, cf.start),
                sources,
            });
        }
        Ok((out, reasons, capped))
    }
}
