//! Container loaders for the reverse-engineering engine: ELF (32/64, either byte order),
//! Mach-O (thin and fat, 32/64) and PE (PE32/PE32+).
//!
//! Every count and offset read from the file is checked against the file before it is used.
//! A count larger than the caps below, a table that runs past the end of the file, or two
//! segments that claim the same addresses is a [`ReError::Malformed`] or [`ReError::Limit`],
//! never a panic or a silent truncation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::ReError;
use super::analysis::Control;
use super::security::{
    CANARY_NAMES, Protection, Signature, names_any, parse_signature, signature_rows,
};
use crate::masked::{Mask, Masked};
use crate::static_re::sanitize_re_text;

/// Most sections or segments one image may declare.
pub const MAX_RE_SECTIONS: usize = 4096;
/// Most symbol-table entries read from one image (all tables together).
pub const MAX_RE_SYMBOLS: usize = 1_000_000;
/// Most imports or exports read from one image.
pub const MAX_RE_IMPORTS: usize = 200_000;
/// Most Mach-O load commands walked.
pub const MAX_RE_LOAD_COMMANDS: usize = 4096;
/// Most slices accepted in a Mach-O fat header.
pub const MAX_RE_FAT_ARCHS: usize = 32;
/// Longest symbol name kept; a longer one is cut at a character boundary.
pub const MAX_RE_NAME_BYTES: usize = 512;
/// Most libraries one image may name.
pub const MAX_RE_LIBRARIES: usize = 1024;

/// Container format of a loaded image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Elf,
    MachO,
    Pe,
}

/// Instruction set of a loaded image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    X86_64,
    X86,
    Aarch64,
    /// A machine this tool reads the structure of but cannot disassemble.
    Other,
}

impl Arch {
    /// Whether the engine can decode this instruction set.
    #[must_use]
    pub const fn disassembles(self) -> bool {
        !matches!(self, Self::Other)
    }
}

/// A section (ELF section, Mach-O section, PE section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    /// File offset of the section's bytes, relative to the start of the loaded image.
    pub file_offset: u64,
    /// Bytes present in the file; 0 for zero-fill sections such as `.bss`.
    pub file_size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

/// A loadable segment (ELF `PT_LOAD`, Mach-O `LC_SEGMENT*`; for PE the sections themselves).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

/// What a symbol names, as far as the container says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Data,
    Unknown,
}

/// A defined symbol with an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub kind: SymbolKind,
}

/// A symbol the image takes from a library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    pub name: String,
    /// The library it comes from, when the container records it (Mach-O, PE).
    pub library: Option<String>,
    /// Address of the pointer the loader fills in (GOT entry, IAT entry, Mach-O symbol pointer).
    pub slot: Option<u64>,
    /// Address of the stub that jumps through the slot, when the container records it
    /// (Mach-O `__stubs`) or analysis found it (ELF PLT, PE thunks).
    pub stub: Option<u64>,
}

/// A symbol the image offers to others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    pub name: String,
    pub addr: u64,
}

/// A Mach-O fat slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FatSlice {
    pub arch: String,
    pub offset: u64,
    pub size: u64,
}

/// A parsed image: the structure the analysis works from.
#[derive(Debug, Clone)]
pub struct Image {
    pub format: Format,
    pub arch: Arch,
    pub machine: String,
    pub bits: u8,
    pub big_endian: bool,
    pub entry: Option<u64>,
    pub base: u64,
    /// Byte range of the analysed slice within the file (the whole file unless Mach-O fat).
    pub slice_start: usize,
    pub slice_len: usize,
    pub fat_slices: Vec<FatSlice>,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub libraries: Vec<String>,
    /// Function starts the container lists outright (Mach-O `LC_FUNCTION_STARTS`).
    pub function_starts: Vec<u64>,
    /// The mitigations the container records, in the order shown.
    pub protections: Vec<Protection>,
    /// The Mach-O code signature, when there is one this tool could read.
    pub signature: Option<Signature>,
    /// The fat slice analysed (an index into `fat_slices`).
    pub selected_slice: Option<usize>,
    /// Things the loader could not read but went on without.
    pub notes: Vec<String>,
    /// The code can be loaded anywhere (an ELF shared object, PIE or relocatable file).
    pub position_independent: bool,
    /// Address lookups over the sections and segments, built once by [`load`].
    index: Index,
}

/// A region's id in a [`Ranges`] map when it has none.
const NO_REGION: u32 = u32::MAX;

/// Disjoint address intervals, each owned by the lowest id among the regions covering it:
/// a lookup is one binary search however many regions overlap.
#[derive(Debug, Clone, Default)]
struct Ranges {
    /// Interval `k` is `bounds[k]..bounds[k + 1]`; the last runs to the end of the space.
    bounds: Vec<u64>,
    owner: Vec<u32>,
}

impl Ranges {
    /// From `(start, end, id)` regions; empty ones are dropped.
    fn build(regions: impl IntoIterator<Item = (u64, u64, u32)>) -> Self {
        let mut events: Vec<(u64, bool, u32)> = Vec::new();
        for (start, end, id) in regions {
            if start < end {
                events.push((start, true, id));
                events.push((end, false, id));
            }
        }
        events.sort_unstable();
        let mut active: BTreeMap<u32, usize> = BTreeMap::new();
        let mut out = Self::default();
        let mut i = 0;
        while i < events.len() {
            let pos = events[i].0;
            while i < events.len() && events[i].0 == pos {
                let (_, start, id) = events[i];
                if start {
                    *active.entry(id).or_insert(0) += 1;
                } else if let Some(n) = active.get_mut(&id) {
                    *n -= 1;
                    if *n == 0 {
                        active.remove(&id);
                    }
                }
                i += 1;
            }
            let owner = active.keys().next().copied().unwrap_or(NO_REGION);
            if out.owner.last() != Some(&owner) {
                out.bounds.push(pos);
                out.owner.push(owner);
            }
        }
        out
    }

    fn find(&self, addr: u64) -> Option<u32> {
        let k = self.bounds.partition_point(|&b| b <= addr);
        let owner = *self.owner.get(k.checked_sub(1)?)?;
        (owner != NO_REGION).then_some(owner)
    }
}

/// The lookups [`Image`] answers per instruction during analysis.
#[derive(Debug, Clone, Default)]
struct Index {
    /// File-backed bytes: segments (ids `0..n`) before sections (ids `n..`).
    file: Ranges,
    mapped: Ranges,
    code: Ranges,
}

impl Image {
    /// Refuse regions whose addresses wrap past `u64::MAX`, then build the lookups. Every
    /// address inside a region is then `start + offset` without overflow.
    fn finish(&mut self) -> Result<(), ReError> {
        let regions = self
            .segments
            .iter()
            .map(|s| (s.name.as_str(), s.addr, s.size, s.file_size))
            .chain(
                self.sections
                    .iter()
                    .map(|s| (s.name.as_str(), s.addr, s.size, s.file_size)),
            );
        for (name, addr, size, file_size) in regions {
            if addr.checked_add(size.max(file_size)).is_none() {
                return Err(ReError::Malformed(format!(
                    "region '{name}' at {addr:#x} runs past the end of the address space"
                )));
            }
        }
        // The scans read every file-backed address once; regions that map the same file
        // bytes at many addresses would multiply that work.
        let backed: u64 = disjoint(
            self.segments
                .iter()
                .map(|s| (s.addr, s.addr + s.file_size))
                .chain(self.sections.iter().map(|s| (s.addr, s.addr + s.file_size)))
                .collect(),
        )
        .iter()
        .map(|(a, b)| b - a)
        .sum();
        let allowed = (self.slice_len as u64)
            .saturating_mul(MAX_RE_MAPPED_RATIO)
            .max(1 << 20);
        if backed > allowed {
            return Err(ReError::Limit(format!(
                "the sections map {backed} bytes of file data, more than {MAX_RE_MAPPED_RATIO} times the file's size"
            )));
        }
        let file = self
            .segments
            .iter()
            .map(|s| (s.addr, s.file_size))
            .chain(self.sections.iter().map(|s| (s.addr, s.file_size)))
            .enumerate()
            .map(|(i, (a, n))| (a, a + n, i as u32));
        let mapped = self
            .segments
            .iter()
            .map(|s| (s.addr, s.addr + s.size, 0))
            .chain(self.sections.iter().map(|s| (s.addr, s.addr + s.size, 0)));
        let code: Vec<(u64, u64, u32)> = if self.sections.iter().any(|s| s.size > 0) {
            self.sections
                .iter()
                .filter(|s| s.executable)
                .map(|s| (s.addr, s.addr + s.size, 0))
                .collect()
        } else {
            self.segments
                .iter()
                .filter(|s| s.executable)
                .map(|s| (s.addr, s.addr + s.size, 0))
                .collect()
        };
        self.index = Index {
            file: Ranges::build(file),
            mapped: Ranges::build(mapped),
            code: Ranges::build(code),
        };
        Ok(())
    }

    /// The analysed slice's bytes.
    #[must_use]
    pub fn slice<'a>(&self, file: &'a [u8]) -> &'a [u8] {
        file.get(self.slice_start..self.slice_start.saturating_add(self.slice_len))
            .unwrap_or(&[])
    }

    /// The file-backed bytes from `addr` to the end of the region that holds it, at most
    /// `max` of them. `None` when `addr` is not backed by file bytes.
    #[must_use]
    pub fn bytes_at<'a>(&self, file: &'a [u8], addr: u64, max: usize) -> Option<&'a [u8]> {
        let data = self.slice(file);
        let (off, avail) = self.file_offset_of(addr)?;
        let start = usize::try_from(off).ok()?;
        let len = usize::try_from(avail).ok()?.min(max);
        data.get(start..start.checked_add(len)?)
    }

    /// File offset of `addr` and how many file-backed bytes follow it in its region.
    #[must_use]
    pub fn file_offset_of(&self, addr: u64) -> Option<(u64, u64)> {
        let id = self.index.file.find(addr)? as usize;
        let (start, off, file_size) = match self.segments.get(id) {
            Some(s) => (s.addr, s.file_offset, s.file_size),
            None => {
                let s = self.sections.get(id - self.segments.len())?;
                (s.addr, s.file_offset, s.file_size)
            }
        };
        let delta = addr.checked_sub(start)?;
        Some((off.checked_add(delta)?, file_size.checked_sub(delta)?))
    }

    /// Whether `addr` lies in an executable section (or segment, when there are no sections).
    #[must_use]
    pub fn is_code(&self, addr: u64) -> bool {
        self.index.code.find(addr).is_some()
    }

    /// Whether `addr` lies in any mapped region.
    #[must_use]
    pub fn is_mapped(&self, addr: u64) -> bool {
        self.index.mapped.find(addr).is_some()
    }

    /// Executable file-backed addresses as disjoint, sorted `(start, end)` ranges: from the
    /// sections, or the segments when no section is executable. Overlapping sections are
    /// one range, so a scan reads each address once.
    #[must_use]
    pub fn code_ranges(&self) -> Vec<(u64, u64)> {
        let from_sections: Vec<(u64, u64)> = self
            .sections
            .iter()
            .filter(|s| s.executable && s.file_size > 0)
            .map(|s| (s.addr, s.addr.saturating_add(s.file_size.min(s.size))))
            .collect();
        if !from_sections.is_empty() {
            return disjoint(from_sections);
        }
        disjoint(
            self.segments
                .iter()
                .filter(|s| s.executable && s.file_size > 0)
                .map(|s| (s.addr, s.addr.saturating_add(s.file_size.min(s.size))))
                .collect(),
        )
    }
}

/// Most file-backed address space an image may map, as a multiple of its file size.
pub const MAX_RE_MAPPED_RATIO: u64 = 4;

/// `(start, end)` ranges merged where they overlap or touch, sorted; empty ones dropped.
pub(crate) fn disjoint(mut v: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    v.retain(|(a, b)| a < b);
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(v.len());
    for (a, b) in v {
        match out.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

impl Ranges {
    fn footprint(&self) -> usize {
        self.bounds.capacity() * 8 + self.owner.capacity() * 4
    }
}

/// Heap bytes of a `String` plus its header.
pub(crate) fn string_bytes(s: &str, capacity: usize) -> usize {
    std::mem::size_of::<String>() + capacity.max(s.len())
}

impl Image {
    /// About how many bytes of memory this image holds: every table entry with its struct and
    /// `String` overhead, the libraries, the function starts and the address lookups.
    #[must_use]
    pub fn footprint(&self) -> usize {
        use std::mem::size_of;
        let name = |s: &String| s.capacity().max(s.len());
        let sections: usize = self
            .sections
            .iter()
            .map(|s| size_of::<Section>() + name(&s.name))
            .sum();
        let segments: usize = self
            .segments
            .iter()
            .map(|s| size_of::<Segment>() + name(&s.name))
            .sum();
        let symbols: usize = self
            .symbols
            .iter()
            .map(|s| size_of::<Symbol>() + name(&s.name))
            .sum();
        let imports: usize = self
            .imports
            .iter()
            .map(|i| size_of::<Import>() + name(&i.name) + i.library.as_ref().map_or(0, name))
            .sum();
        let exports: usize = self
            .exports
            .iter()
            .map(|e| size_of::<Export>() + name(&e.name))
            .sum();
        let libraries: usize = self
            .libraries
            .iter()
            .map(|l| string_bytes(l, l.capacity()))
            .sum();
        let slices: usize = self
            .fat_slices
            .iter()
            .map(|f| size_of::<FatSlice>() + name(&f.arch))
            .sum();
        let index = self.index.file.footprint()
            + self.index.mapped.footprint()
            + self.index.code.footprint();
        size_of::<Self>()
            + name(&self.machine)
            + sections
            + segments
            + symbols
            + imports
            + exports
            + libraries
            + slices
            + self.function_starts.capacity() * 8
            + index
    }

    /// The file bytes of the addresses `lo..hi`, in pieces as the regions holding them
    /// give them; stops at the first address not backed by the file.
    #[must_use]
    pub fn file_pieces<'a>(&self, file: &'a [u8], lo: u64, hi: u64) -> Vec<(u64, &'a [u8])> {
        let mut out = Vec::new();
        let mut at = lo;
        while at < hi {
            let want = usize::try_from(hi - at).unwrap_or(usize::MAX);
            let Some(bytes) = self.bytes_at(file, at, want).filter(|b| !b.is_empty()) else {
                break;
            };
            out.push((at, bytes));
            at = at.saturating_add(bytes.len() as u64);
        }
        out
    }
}

/// Most table entries one load reads, across every table of every kind.
pub const MAX_RE_LOAD_STEPS: u64 = 16_000_000;
/// Table entries read between cancel checks.
const LOAD_CHECK_EVERY: u64 = 1 << 14;

/// The table entries a load has read, against [`MAX_RE_LOAD_STEPS`], with a cancel check
/// every [`LOAD_CHECK_EVERY`] of them. Every loop over a table in the file takes a step, so
/// no shape of file makes the load run longer than this or past a cancel.
struct Steps<'a> {
    ctl: &'a Control,
    n: u64,
    mask: Mask<'a>,
}

impl Steps<'_> {
    fn step(&mut self) -> Result<(), ReError> {
        self.n += 1;
        if self.n.is_multiple_of(LOAD_CHECK_EVERY) {
            self.ctl.check()?;
            if self.n > MAX_RE_LOAD_STEPS {
                return Err(ReError::Limit(format!(
                    "reading this binary's tables takes more than {MAX_RE_LOAD_STEPS} entries"
                )));
            }
        }
        Ok(())
    }
}

/// Load an image from `file`, choosing the format from its magic bytes. `ctl` cancels it, and
/// `mask` hides the secrets of a name that is cut.
pub fn load(file: &[u8], ctl: &Control, mask: Mask<'_>) -> Result<Image, ReError> {
    load_slice(file, None, ctl, mask)
}

/// [`load`], analysing slice `slice` of a Mach-O fat file instead of the default one.
pub fn load_slice(
    file: &[u8],
    slice: Option<usize>,
    ctl: &Control,
    mask: Mask<'_>,
) -> Result<Image, ReError> {
    ctl.check()?;
    let mut st = Steps { ctl, n: 0, mask };
    let mut image = parse(file, slice, &mut st)?;
    image.finish()?;
    Ok(image)
}

fn parse(file: &[u8], slice: Option<usize>, st: &mut Steps<'_>) -> Result<Image, ReError> {
    if slice.is_some() && !matches!(file, [0xca, 0xfe, 0xba, 0xbe | 0xbf, ..]) {
        return Err(ReError::Unsupported(
            "this file is not a Mach-O universal file: it has no slices to choose from".to_string(),
        ));
    }
    match file {
        [0x7f, b'E', b'L', b'F', ..] => parse_elf(file, st),
        [b'M', b'Z', ..] => parse_pe(file, st),
        [0xca, 0xfe, 0xba, 0xbe, ..] | [0xca, 0xfe, 0xba, 0xbf, ..] => parse_fat(file, slice, st),
        [0xce, 0xfa, 0xed, 0xfe, ..]
        | [0xcf, 0xfa, 0xed, 0xfe, ..]
        | [0xfe, 0xed, 0xfa, 0xce, ..]
        | [0xfe, 0xed, 0xfa, 0xcf, ..] => parse_macho(file, 0, file.len(), Vec::new(), st),
        _ => Err(ReError::Unsupported(
            "not an ELF, Mach-O or PE file (unknown magic bytes)".to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Bounds-checked reader
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub(super) struct Rd<'a> {
    pub(super) b: &'a [u8],
    pub(super) be: bool,
}

fn short(what: &str) -> ReError {
    ReError::Malformed(format!("{what} runs past the end of the file"))
}

impl<'a> Rd<'a> {
    pub(super) fn bytes(&self, off: u64, len: u64, what: &str) -> Result<&'a [u8], ReError> {
        let start = usize::try_from(off).map_err(|_| short(what))?;
        let len = usize::try_from(len).map_err(|_| short(what))?;
        let end = start.checked_add(len).ok_or_else(|| short(what))?;
        self.b.get(start..end).ok_or_else(|| short(what))
    }

    pub(super) fn arr<const N: usize>(&self, off: u64, what: &str) -> Result<[u8; N], ReError> {
        let s = self.bytes(off, N as u64, what)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    pub(super) fn u8(&self, off: u64, what: &str) -> Result<u8, ReError> {
        Ok(self.arr::<1>(off, what)?[0])
    }

    pub(super) fn u16(&self, off: u64, what: &str) -> Result<u16, ReError> {
        let a = self.arr::<2>(off, what)?;
        Ok(if self.be {
            u16::from_be_bytes(a)
        } else {
            u16::from_le_bytes(a)
        })
    }

    pub(super) fn u32(&self, off: u64, what: &str) -> Result<u32, ReError> {
        let a = self.arr::<4>(off, what)?;
        Ok(if self.be {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    }

    pub(super) fn u64(&self, off: u64, what: &str) -> Result<u64, ReError> {
        let a = self.arr::<8>(off, what)?;
        Ok(if self.be {
            u64::from_be_bytes(a)
        } else {
            u64::from_le_bytes(a)
        })
    }

    /// A pointer-sized word: 8 bytes when `wide`, else 4.
    pub(super) fn word(&self, off: u64, wide: bool, what: &str) -> Result<u64, ReError> {
        if wide {
            self.u64(off, what)
        } else {
            self.u32(off, what).map(u64::from)
        }
    }

    /// Check that `count` entries of `size` bytes fit at `off`.
    pub(super) fn table(&self, off: u64, count: u64, size: u64, what: &str) -> Result<(), ReError> {
        let total = count.checked_mul(size).ok_or_else(|| short(what))?;
        self.bytes(off, total, what).map(|_| ())
    }
}

fn add(a: u64, b: u64, what: &str) -> Result<u64, ReError> {
    a.checked_add(b)
        .ok_or_else(|| ReError::Malformed(format!("{what} offset overflows")))
}

fn mul(a: u64, b: u64, what: &str) -> Result<u64, ReError> {
    a.checked_mul(b)
        .ok_or_else(|| ReError::Malformed(format!("{what} offset overflows")))
}

fn limit(count: u64, max: usize, what: &str) -> Result<(), ReError> {
    if count > max as u64 {
        return Err(ReError::Limit(format!(
            "the file declares {count} {what}, more than the {max} this tool reads"
        )));
    }
    Ok(())
}

/// Most name bytes one image may hold across its symbols, imports and exports.
pub const MAX_RE_NAME_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// How far a name's terminating NUL is looked for: a longer run is cut there.
const MAX_RE_NAME_SCAN: usize = MAX_RE_NAME_BYTES * 4;

/// The name bytes an image has taken so far, against [`MAX_RE_NAME_TOTAL_BYTES`].
pub(super) struct Names<'a> {
    used: usize,
    pub(super) mask: Mask<'a>,
}

impl<'a> Names<'a> {
    pub(super) fn new(mask: Mask<'a>) -> Self {
        Self { used: 0, mask }
    }

    fn charge(&mut self, name: &str) -> Result<(), ReError> {
        self.used = self.used.saturating_add(name.len());
        if self.used > MAX_RE_NAME_TOTAL_BYTES {
            return Err(ReError::Limit(format!(
                "the symbol names take more than {} MiB",
                MAX_RE_NAME_TOTAL_BYTES >> 20
            )));
        }
        Ok(())
    }

    /// [`cstr`], charged.
    pub(super) fn cstr(&mut self, table: &[u8], off: u64) -> Result<Option<String>, ReError> {
        let name = cstr(table, off, self.mask);
        if let Some(n) = &name {
            self.charge(n)?;
        }
        Ok(name)
    }

    /// A copy of `name`, charged.
    fn copy(&mut self, name: &str) -> Result<String, ReError> {
        self.charge(name)?;
        Ok(name.to_string())
    }
}

#[cfg(test)]
thread_local! {
    /// The bytes this thread has searched for the end of a name: what a test of hostile tables
    /// counts in place of the time.
    pub(super) static NAME_BYTES_SCANNED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A NUL-terminated name inside `table` at `off`, sanitised and capped. The NUL is looked
/// for in the next [`MAX_RE_NAME_SCAN`] bytes only.
fn cstr(table: &[u8], off: u64, mask: Mask<'_>) -> Option<String> {
    let start = usize::try_from(off).ok()?;
    let rest = table.get(start..)?;
    let rest = &rest[..rest.len().min(MAX_RE_NAME_SCAN)];
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    #[cfg(test)]
    NAME_BYTES_SCANNED.with(|n| n.set(n.get() + end));
    let raw = rest.get(..end)?;
    if raw.is_empty() {
        return None;
    }
    Some(clean_name(&String::from_utf8_lossy(raw), mask))
}

/// A name in a field of 8 or 16 bytes, sanitised.
fn fixed_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    sanitize_re_text(&String::from_utf8_lossy(raw.get(..end).unwrap_or(&[])))
}

/// Sanitise a name from the file: no control or bidi characters, at most
/// [`MAX_RE_NAME_BYTES`] bytes.
fn clean_name(raw: &str, mask: Mask<'_>) -> String {
    Masked::before_cut(MAX_RE_NAME_BYTES, &sanitize_re_text(raw), mask)
        .cut(MAX_RE_NAME_BYTES)
        .to_string()
}

fn check_file_range(off: u64, size: u64, file_len: usize, what: &str) -> Result<(), ReError> {
    let end = add(off, size, what)?;
    if end > file_len as u64 {
        return Err(ReError::Malformed(format!(
            "{what} claims file bytes {off:#x}..{end:#x} but the file is {file_len:#x} bytes"
        )));
    }
    Ok(())
}

fn check_no_overlap(ranges: &mut Vec<(u64, u64, String)>, what: &str) -> Result<(), ReError> {
    ranges.retain(|r| r.1 > 0);
    ranges.sort_by_key(|r| r.0);
    for pair in ranges.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        if a.0.saturating_add(a.1) > b.0 {
            return Err(ReError::Malformed(format!(
                "{what} '{}' and '{}' overlap at {:#x}",
                a.2, b.2, b.0
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const DT_NEEDED: u64 = 1;

struct ElfShdr {
    name: String,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

fn parse_elf(file: &[u8], st: &mut Steps<'_>) -> Result<Image, ReError> {
    let class = Rd { b: file, be: false }.u8(4, "ELF identification")?;
    let data = Rd { b: file, be: false }.u8(5, "ELF identification")?;
    let wide = match class {
        1 => false,
        2 => true,
        other => {
            return Err(ReError::Malformed(format!("unknown ELF class {other}")));
        }
    };
    let be = match data {
        1 => false,
        2 => true,
        other => {
            return Err(ReError::Malformed(format!(
                "unknown ELF data encoding {other}"
            )));
        }
    };
    let r = Rd { b: file, be };
    let machine = r.u16(18, "ELF header")?;
    let (entry, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if wide {
        (
            r.u64(24, "ELF header")?,
            r.u64(32, "ELF header")?,
            r.u64(40, "ELF header")?,
            r.u16(54, "ELF header")?,
            r.u16(56, "ELF header")?,
            r.u16(58, "ELF header")?,
            r.u16(60, "ELF header")?,
            r.u16(62, "ELF header")?,
        )
    } else {
        (
            u64::from(r.u32(24, "ELF header")?),
            u64::from(r.u32(28, "ELF header")?),
            u64::from(r.u32(32, "ELF header")?),
            r.u16(42, "ELF header")?,
            r.u16(44, "ELF header")?,
            r.u16(46, "ELF header")?,
            r.u16(48, "ELF header")?,
            r.u16(50, "ELF header")?,
        )
    };
    let arch = match machine {
        0x3e => Arch::X86_64,
        0x03 => Arch::X86,
        0xb7 => Arch::Aarch64,
        _ => Arch::Other,
    };
    let machine_name = match machine {
        0x3e => "x86-64".to_string(),
        0x03 => "x86".to_string(),
        0xb7 => "AArch64".to_string(),
        0x28 => "ARM".to_string(),
        0xf3 => "RISC-V".to_string(),
        0x08 => "MIPS".to_string(),
        0x14 | 0x15 => "PowerPC".to_string(),
        other => format!("ELF machine {other:#x}"),
    };

    // Program headers.
    let mut segments = Vec::new();
    let elf_type = r.u16(16, "ELF header")?;
    let (mut interp, mut relro) = (false, false);
    let mut stack_flags: Option<u32> = None;
    let mut dynamic: Option<(u64, u64)> = None;
    if phnum > 0 {
        let min = if wide { 56 } else { 32 };
        if u64::from(phentsize) < min {
            return Err(ReError::Malformed(format!(
                "ELF program header size {phentsize} is smaller than {min}"
            )));
        }
        r.table(
            phoff,
            u64::from(phnum),
            u64::from(phentsize),
            "ELF program headers",
        )?;
        for i in 0..u64::from(phnum) {
            st.step()?;
            let h = add(phoff, i * u64::from(phentsize), "ELF program header")?;
            let kind = r.u32(h, "ELF program header")?;
            if kind != PT_LOAD {
                let flags_at = if wide { h + 4 } else { h + 24 };
                match kind {
                    PT_INTERP => interp = true,
                    PT_GNU_RELRO => relro = true,
                    PT_GNU_STACK => stack_flags = Some(r.u32(flags_at, "ELF program header")?),
                    PT_DYNAMIC => {
                        dynamic = Some(if wide {
                            (
                                r.u64(h + 8, "ELF program header")?,
                                r.u64(h + 32, "ELF program header")?,
                            )
                        } else {
                            (
                                u64::from(r.u32(h + 4, "ELF program header")?),
                                u64::from(r.u32(h + 16, "ELF program header")?),
                            )
                        });
                    }
                    _ => {}
                }
                continue;
            }
            limit(
                segments.len() as u64 + 1,
                MAX_RE_SECTIONS,
                "ELF load segments",
            )?;
            let (flags, offset, vaddr, filesz, memsz) = if wide {
                (
                    r.u32(h + 4, "ELF program header")?,
                    r.u64(h + 8, "ELF program header")?,
                    r.u64(h + 16, "ELF program header")?,
                    r.u64(h + 32, "ELF program header")?,
                    r.u64(h + 40, "ELF program header")?,
                )
            } else {
                (
                    r.u32(h + 24, "ELF program header")?,
                    u64::from(r.u32(h + 4, "ELF program header")?),
                    u64::from(r.u32(h + 8, "ELF program header")?),
                    u64::from(r.u32(h + 16, "ELF program header")?),
                    u64::from(r.u32(h + 20, "ELF program header")?),
                )
            };
            check_file_range(offset, filesz, file.len(), "an ELF load segment")?;
            segments.push(Segment {
                name: format!("LOAD{}", segments.len()),
                addr: vaddr,
                size: memsz.max(filesz),
                file_offset: offset,
                file_size: filesz,
                readable: flags & 4 != 0,
                writable: flags & 2 != 0,
                executable: flags & 1 != 0,
            });
        }
    }
    let mut ranges: Vec<_> = segments
        .iter()
        .map(|s| (s.addr, s.size, s.name.clone()))
        .collect();
    check_no_overlap(&mut ranges, "ELF load segments")?;

    // Section headers.
    let mut shdrs: Vec<ElfShdr> = Vec::new();
    if shnum > 0 && shoff != 0 {
        limit(u64::from(shnum), MAX_RE_SECTIONS, "ELF sections")?;
        let min = if wide { 64 } else { 40 };
        if u64::from(shentsize) < min {
            return Err(ReError::Malformed(format!(
                "ELF section header size {shentsize} is smaller than {min}"
            )));
        }
        r.table(
            shoff,
            u64::from(shnum),
            u64::from(shentsize),
            "ELF section headers",
        )?;
        let mut raw = Vec::with_capacity(usize::from(shnum));
        for i in 0..u64::from(shnum) {
            let h = add(shoff, i * u64::from(shentsize), "ELF section header")?;
            let w = "ELF section header";
            let name_off = r.u32(h, w)?;
            let kind = r.u32(h + 4, w)?;
            let (flags, addr, offset, size, link, entsize) = if wide {
                (
                    r.u64(h + 8, w)?,
                    r.u64(h + 16, w)?,
                    r.u64(h + 24, w)?,
                    r.u64(h + 32, w)?,
                    r.u32(h + 40, w)?,
                    r.u64(h + 56, w)?,
                )
            } else {
                (
                    u64::from(r.u32(h + 8, w)?),
                    u64::from(r.u32(h + 12, w)?),
                    u64::from(r.u32(h + 16, w)?),
                    u64::from(r.u32(h + 20, w)?),
                    r.u32(h + 24, w)?,
                    u64::from(r.u32(h + 36, w)?),
                )
            };
            if kind != SHT_NOBITS && kind != 0 {
                check_file_range(offset, size, file.len(), "an ELF section")?;
            }
            raw.push((name_off, kind, flags, addr, offset, size, link, entsize));
        }
        let names: &[u8] = match raw.get(usize::from(shstrndx)) {
            Some(s) if s.1 != SHT_NOBITS => r.bytes(s.4, s.5, "ELF section names")?,
            _ => &[],
        };
        for (name_off, kind, flags, addr, offset, size, link, entsize) in raw {
            shdrs.push(ElfShdr {
                name: cstr(names, u64::from(name_off), st.mask).unwrap_or_default(),
                kind,
                flags,
                addr,
                offset,
                size,
                link,
                entsize,
            });
        }
    }

    let sections: Vec<Section> = shdrs
        .iter()
        .filter(|s| s.flags & 2 != 0 && s.size > 0)
        .map(|s| Section {
            name: s.name.clone(),
            addr: s.addr,
            size: s.size,
            file_offset: s.offset,
            file_size: if s.kind == SHT_NOBITS { 0 } else { s.size },
            readable: true,
            writable: s.flags & 1 != 0,
            executable: s.flags & 4 != 0,
        })
        .collect();

    // Symbols.
    let sym_size: u64 = if wide { 24 } else { 16 };
    let mut symbols = Vec::new();
    let mut exports = Vec::new();
    let mut imports = Vec::new();
    // Undefined dynamic symbols by index, for relocation slots.
    let mut dyn_undef: BTreeMap<(usize, u64), usize> = BTreeMap::new();
    let mut total_syms: u64 = 0;
    let mut names = Names::new(st.mask);
    for (sec_index, sh) in shdrs.iter().enumerate() {
        if sh.kind != SHT_SYMTAB && sh.kind != SHT_DYNSYM {
            continue;
        }
        let entsize = if sh.entsize == 0 {
            sym_size
        } else {
            sh.entsize
        };
        if entsize < sym_size {
            return Err(ReError::Malformed(format!(
                "ELF symbol entry size {entsize} is smaller than {sym_size}"
            )));
        }
        let count = sh.size / entsize;
        total_syms = total_syms.saturating_add(count);
        limit(total_syms, MAX_RE_SYMBOLS, "symbols")?;
        let strtab: &[u8] = match shdrs.get(sh.link as usize) {
            Some(s) if s.kind != SHT_NOBITS => r.bytes(s.offset, s.size, "ELF string table")?,
            _ => &[],
        };
        let dynamic = sh.kind == SHT_DYNSYM;
        for i in 0..count {
            st.step()?;
            let e = add(sh.offset, mul(i, entsize, "ELF symbol")?, "ELF symbol")?;
            let w = "ELF symbol";
            let (name_off, info, shndx, value, size) = if wide {
                (
                    r.u32(e, w)?,
                    r.u8(e + 4, w)?,
                    r.u16(e + 6, w)?,
                    r.u64(e + 8, w)?,
                    r.u64(e + 16, w)?,
                )
            } else {
                (
                    r.u32(e, w)?,
                    r.u8(e + 12, w)?,
                    r.u16(e + 14, w)?,
                    u64::from(r.u32(e + 4, w)?),
                    u64::from(r.u32(e + 8, w)?),
                )
            };
            let Some(name) = names.cstr(strtab, u64::from(name_off))? else {
                continue;
            };
            let st_type = info & 0xf;
            let bind = info >> 4;
            if shndx == 0 {
                if dynamic {
                    limit(imports.len() as u64 + 1, MAX_RE_IMPORTS, "imports")?;
                    dyn_undef.insert((sec_index, i), imports.len());
                    imports.push(Import {
                        name,
                        library: None,
                        slot: None,
                        stub: None,
                    });
                }
                continue;
            }
            if matches!(st_type, 3 | 4) || name.starts_with('$') || value == 0 {
                continue;
            }
            let kind = match st_type {
                2 | 10 => SymbolKind::Function,
                1 | 6 => SymbolKind::Data,
                _ => SymbolKind::Unknown,
            };
            if dynamic && matches!(bind, 1 | 2) {
                limit(exports.len() as u64 + 1, MAX_RE_IMPORTS, "exports")?;
                exports.push(Export {
                    name: names.copy(&name)?,
                    addr: value,
                });
            }
            symbols.push(Symbol {
                name,
                addr: value,
                size,
                kind,
            });
        }
    }

    // Relocation slots for imports (JUMP_SLOT and GLOB_DAT).
    let mut total_relocs: u64 = 0;
    for sh in &shdrs {
        if sh.kind != SHT_RELA && sh.kind != SHT_REL {
            continue;
        }
        let Some(target) = shdrs.get(sh.link as usize) else {
            continue;
        };
        if target.kind != SHT_DYNSYM {
            continue;
        }
        let rela = sh.kind == SHT_RELA;
        let default = match (wide, rela) {
            (true, true) => 24,
            (true, false) => 16,
            (false, true) => 12,
            (false, false) => 8,
        };
        let entsize = if sh.entsize == 0 { default } else { sh.entsize };
        if entsize < default {
            return Err(ReError::Malformed(format!(
                "ELF relocation entry size {entsize} is smaller than {default}"
            )));
        }
        let count = sh.size / entsize;
        total_relocs = total_relocs.saturating_add(count);
        limit(total_relocs, MAX_RE_SYMBOLS, "relocations")?;
        for i in 0..count {
            st.step()?;
            let e = add(
                sh.offset,
                mul(i, entsize, "ELF relocation")?,
                "ELF relocation",
            )?;
            let (offset, sym, kind) = if wide {
                let info = r.u64(e + 8, "ELF relocation")?;
                (r.u64(e, "ELF relocation")?, info >> 32, info & 0xffff_ffff)
            } else {
                let info = u64::from(r.u32(e + 4, "ELF relocation")?);
                (
                    u64::from(r.u32(e, "ELF relocation")?),
                    info >> 8,
                    info & 0xff,
                )
            };
            let slot_kind = match arch {
                Arch::X86_64 | Arch::X86 => matches!(kind, 6 | 7),
                Arch::Aarch64 => matches!(kind, 1025 | 1026),
                Arch::Other => false,
            };
            if !slot_kind {
                continue;
            }
            if let Some(&idx) = dyn_undef.get(&(sh.link as usize, sym))
                && let Some(imp) = imports.get_mut(idx)
                && imp.slot.is_none()
            {
                imp.slot = Some(offset);
            }
        }
    }

    // Needed libraries, from each dynamic table once.
    let mut libraries = Vec::new();
    let mut dynamic_tables = std::collections::BTreeSet::new();
    for sh in &shdrs {
        if sh.kind != SHT_DYNAMIC || !dynamic_tables.insert(sh.offset) {
            continue;
        }
        let strtab: &[u8] = match shdrs.get(sh.link as usize) {
            Some(s) if s.kind != SHT_NOBITS => r.bytes(s.offset, s.size, "ELF string table")?,
            _ => &[],
        };
        let ent = if wide { 16 } else { 8 };
        let count = (sh.size / ent).min(MAX_RE_IMPORTS as u64);
        for i in 0..count {
            st.step()?;
            let e = add(sh.offset, i * ent, "ELF dynamic entry")?;
            let tag = r.word(e, wide, "ELF dynamic entry")?;
            if tag == 0 {
                break;
            }
            if tag == DT_NEEDED {
                let val = r.word(e + if wide { 8 } else { 4 }, wide, "ELF dynamic entry")?;
                if let Some(lib) = names.cstr(strtab, val)? {
                    limit(libraries.len() as u64 + 1, MAX_RE_LIBRARIES, "libraries")?;
                    libraries.push(lib);
                }
            }
        }
    }

    let protections = elf_protections(
        &r,
        wide,
        &ElfFacts {
            elf_type,
            interp,
            relro,
            stack_flags,
            dynamic,
            canary: names_any(
                imports
                    .iter()
                    .map(|i| i.name.as_str())
                    .chain(symbols.iter().map(|s| s.name.as_str())),
                &CANARY_NAMES,
            ),
        },
        st,
    );
    Ok(Image {
        position_independent: matches!(elf_type, 1 | 3),
        format: Format::Elf,
        arch,
        machine: machine_name,
        bits: if wide { 64 } else { 32 },
        big_endian: be,
        entry: (entry != 0).then_some(entry),
        base: segments.iter().map(|s| s.addr).min().unwrap_or(0),
        slice_start: 0,
        slice_len: file.len(),
        fat_slices: Vec::new(),
        sections,
        segments,
        symbols,
        imports,
        exports,
        libraries,
        function_starts: Vec::new(),
        protections,
        signature: None,
        selected_slice: None,
        notes: Vec::new(),
        index: Index::default(),
    })
}

/// What the ELF program headers and dynamic table say about mitigations.
struct ElfFacts {
    elf_type: u16,
    interp: bool,
    relro: bool,
    stack_flags: Option<u32>,
    dynamic: Option<(u64, u64)>,
    canary: bool,
}

const DT_BIND_NOW: u64 = 24;
const DT_FLAGS: u64 = 30;
const DT_FLAGS_1: u64 = 0x6fff_fffb;

/// The mitigations of an ELF image. The dynamic table is read from `PT_DYNAMIC`, a table that
/// cannot be read counts as having no flags: these rows are advice, never a reason to refuse
/// the file.
fn elf_protections(r: &Rd<'_>, wide: bool, f: &ElfFacts, st: &mut Steps<'_>) -> Vec<Protection> {
    let (mut bind_now, mut pie_flag) = (false, false);
    if let Some((off, size)) = f.dynamic {
        let ent: u64 = if wide { 16 } else { 8 };
        let count = (size / ent).min(MAX_RE_IMPORTS as u64);
        for i in 0..count {
            if st.step().is_err() {
                break;
            }
            let e = off.saturating_add(i * ent);
            let (Ok(tag), Ok(val)) = (
                r.word(e, wide, "ELF dynamic entry"),
                r.word(e + if wide { 8 } else { 4 }, wide, "ELF dynamic entry"),
            ) else {
                break;
            };
            match tag {
                0 => break,
                DT_BIND_NOW => bind_now = true,
                DT_FLAGS if val & 0x8 != 0 => bind_now = true,
                DT_FLAGS_1 => {
                    bind_now |= val & 0x1 != 0;
                    pie_flag = val & 0x0800_0000 != 0;
                }
                _ => {}
            }
        }
    }
    let pie = match f.elf_type {
        3 if f.interp || pie_flag => Protection::new(
            "PIE",
            Some(true),
            "position-independent executable: loads at a random address",
        ),
        3 => Protection::new("PIE", Some(true), "a shared object: loads at any address"),
        2 => Protection::new("PIE", Some(false), "fixed load address"),
        _ => Protection::new("PIE", None, "not an executable or a shared object"),
    };
    let nx = match f.stack_flags {
        Some(flags) if flags & 1 == 0 => Protection::new(
            "NX",
            Some(true),
            "the stack is not executable (PT_GNU_STACK)",
        ),
        Some(_) => Protection::new("NX", Some(false), "the stack is executable (PT_GNU_STACK)"),
        None => Protection::new(
            "NX",
            Some(false),
            "no PT_GNU_STACK header: the stack may be executable",
        ),
    };
    let canary = Protection::new(
        "Stack canary",
        Some(f.canary),
        if f.canary {
            "references __stack_chk_fail or __stack_chk_guard"
        } else {
            "no reference to __stack_chk_fail or __stack_chk_guard"
        },
    );
    let relro = match (f.relro, bind_now) {
        (true, true) => Protection::new(
            "RELRO",
            Some(true),
            "full: the GOT is read-only after binding",
        ),
        (true, false) => Protection::new(
            "RELRO",
            Some(true),
            "partial: lazy binding keeps part of the GOT writable",
        ),
        (false, _) => Protection::new("RELRO", Some(false), "no PT_GNU_RELRO header"),
    };
    vec![pie, nx, canary, relro]
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------

const CPU_X86_64: u32 = 0x0100_0007;
const CPU_X86: u32 = 7;
const CPU_ARM64: u32 = 0x0100_000c;
const CPU_ARM64_32: u32 = 0x0200_000c;
const CPU_ARM: u32 = 12;
const CPU_PPC: u32 = 18;
const CPU_PPC64: u32 = 0x0100_0012;

fn macho_cpu(cpu: u32) -> (Arch, String) {
    match cpu {
        CPU_X86_64 => (Arch::X86_64, "x86-64".to_string()),
        CPU_X86 => (Arch::X86, "x86".to_string()),
        CPU_ARM64 => (Arch::Aarch64, "arm64".to_string()),
        CPU_ARM64_32 => (Arch::Other, "arm64_32".to_string()),
        CPU_ARM => (Arch::Other, "arm".to_string()),
        CPU_PPC => (Arch::Other, "ppc".to_string()),
        CPU_PPC64 => (Arch::Other, "ppc64".to_string()),
        other => (Arch::Other, format!("cpu type {other:#x}")),
    }
}

fn parse_fat(file: &[u8], want: Option<usize>, st: &mut Steps<'_>) -> Result<Image, ReError> {
    let r = Rd { b: file, be: true };
    let magic = r.u32(0, "fat header")?;
    let wide = magic == 0xcafe_babf;
    let n = r.u32(4, "fat header")?;
    if n == 0 {
        return Err(ReError::Malformed(
            "fat header lists no architectures".to_string(),
        ));
    }
    limit(u64::from(n), MAX_RE_FAT_ARCHS, "fat architectures")?;
    let ent: u64 = if wide { 32 } else { 20 };
    r.table(8, u64::from(n), ent, "fat architecture table")?;
    let mut slices = Vec::new();
    let mut raw = Vec::new();
    for i in 0..u64::from(n) {
        let e = 8 + i * ent;
        let cpu = r.u32(e, "fat architecture")?;
        let subtype = r.u32(e + 4, "fat architecture")? & 0xff;
        let (offset, size) = if wide {
            (
                r.u64(e + 8, "fat architecture")?,
                r.u64(e + 16, "fat architecture")?,
            )
        } else {
            (
                u64::from(r.u32(e + 8, "fat architecture")?),
                u64::from(r.u32(e + 12, "fat architecture")?),
            )
        };
        check_file_range(offset, size, file.len(), "a fat slice")?;
        let arch = if cpu == CPU_ARM64 && subtype == 2 {
            "arm64e".to_string()
        } else {
            macho_cpu(cpu).1
        };
        slices.push(FatSlice { arch, offset, size });
        raw.push((cpu, offset, size));
    }
    let index = match want {
        Some(i) if i < raw.len() => i,
        Some(i) => {
            return Err(ReError::Unsupported(format!(
                "this universal file has {} slices; slice {i} does not exist",
                raw.len()
            )));
        }
        None => [CPU_ARM64, CPU_X86_64, CPU_X86]
            .iter()
            .find_map(|cpu| raw.iter().position(|s| s.0 == *cpu))
            .unwrap_or(0),
    };
    let pick = raw[index];
    let start = usize::try_from(pick.1).map_err(|_| short("fat slice"))?;
    let len = usize::try_from(pick.2).map_err(|_| short("fat slice"))?;
    let mut image = parse_macho(file, start, len, slices, st)?;
    image.selected_slice = Some(index);
    Ok(image)
}

#[derive(Clone, Copy)]
struct MachSect {
    addr: u64,
    size: u64,
    flags: u32,
    reserved1: u32,
    reserved2: u32,
    index: usize,
}

fn parse_macho(
    file: &[u8],
    start: usize,
    len: usize,
    fat_slices: Vec<FatSlice>,
    st: &mut Steps<'_>,
) -> Result<Image, ReError> {
    let data = file
        .get(
            start
                ..start
                    .checked_add(len)
                    .ok_or_else(|| short("Mach-O slice"))?,
        )
        .ok_or_else(|| short("Mach-O slice"))?;
    let le = Rd { b: data, be: false };
    let magic = le.u32(0, "Mach-O header")?;
    let (wide, be) = match magic {
        0xfeed_face => (false, false),
        0xfeed_facf => (true, false),
        0xcefa_edfe => (false, true),
        0xcffa_edfe => (true, true),
        other => {
            return Err(ReError::Malformed(format!(
                "unknown Mach-O magic {other:#x}"
            )));
        }
    };
    let r = Rd { b: data, be };
    let cpu = r.u32(4, "Mach-O header")?;
    let ncmds = r.u32(16, "Mach-O header")?;
    let sizeofcmds = r.u32(20, "Mach-O header")?;
    let header: u64 = if wide { 32 } else { 28 };
    limit(u64::from(ncmds), MAX_RE_LOAD_COMMANDS, "load commands")?;
    r.bytes(header, u64::from(sizeofcmds), "Mach-O load commands")?;
    let cmds_end = header + u64::from(sizeofcmds);
    let (arch, machine) = macho_cpu(cpu);

    let mut segments = Vec::new();
    let mut sections = Vec::new();
    let mut msects: Vec<MachSect> = Vec::new();
    let mut symtab: Option<(u64, u64, u64, u64)> = None;
    let mut indirect: Option<(u64, u64)> = None;
    let mut entryoff: Option<u64> = None;
    let mut fstarts: Option<(u64, u64)> = None;
    let mut dylibs: Vec<String> = Vec::new();
    let mut names = Names::new(st.mask);
    let mut signature_at: Option<(u64, u64)> = None;
    let mut encrypted = false;
    let mut off = header;
    for _ in 0..ncmds {
        st.step()?;
        let cmd = r.u32(off, "Mach-O load command")?;
        let size = u64::from(r.u32(off + 4, "Mach-O load command")?);
        if size < 8 || add(off, size, "Mach-O load command")? > cmds_end {
            return Err(ReError::Malformed(format!(
                "Mach-O load command at {off:#x} has size {size}, outside the command area"
            )));
        }
        match cmd {
            0x19 | 0x1 => {
                let w64 = cmd == 0x19;
                let w = "Mach-O segment";
                let need = if w64 { 72 } else { 56 };
                if size < need {
                    return Err(ReError::Malformed(format!(
                        "Mach-O segment command is {size} bytes, less than {need}"
                    )));
                }
                let segname = fixed_name(r.bytes(off + 8, 16, w)?);
                let (vmaddr, vmsize, fileoff, filesize, initprot, nsects) = if w64 {
                    (
                        r.u64(off + 24, w)?,
                        r.u64(off + 32, w)?,
                        r.u64(off + 40, w)?,
                        r.u64(off + 48, w)?,
                        r.u32(off + 60, w)?,
                        r.u32(off + 64, w)?,
                    )
                } else {
                    (
                        u64::from(r.u32(off + 24, w)?),
                        u64::from(r.u32(off + 28, w)?),
                        u64::from(r.u32(off + 32, w)?),
                        u64::from(r.u32(off + 36, w)?),
                        r.u32(off + 44, w)?,
                        r.u32(off + 48, w)?,
                    )
                };
                check_file_range(fileoff, filesize, data.len(), "a Mach-O segment")?;
                limit(
                    (segments.len() + sections.len()) as u64 + u64::from(nsects),
                    MAX_RE_SECTIONS,
                    "sections",
                )?;
                let sect_size: u64 = if w64 { 80 } else { 68 };
                if need + u64::from(nsects) * sect_size > size {
                    return Err(ReError::Malformed(format!(
                        "Mach-O segment '{segname}' lists {nsects} sections that do not fit in its command"
                    )));
                }
                let seg_exec = initprot & 4 != 0;
                segments.push(Segment {
                    name: segname.clone(),
                    addr: vmaddr,
                    size: vmsize,
                    file_offset: fileoff,
                    file_size: filesize.min(vmsize),
                    readable: initprot & 1 != 0,
                    writable: initprot & 2 != 0,
                    executable: seg_exec,
                });
                for s in 0..u64::from(nsects) {
                    st.step()?;
                    let so = off + need + s * sect_size;
                    let sectname = fixed_name(r.bytes(so, 16, w)?);
                    let (addr, ssize, offset, flags, reserved1, reserved2) = if w64 {
                        (
                            r.u64(so + 32, w)?,
                            r.u64(so + 40, w)?,
                            u64::from(r.u32(so + 48, w)?),
                            r.u32(so + 64, w)?,
                            r.u32(so + 68, w)?,
                            r.u32(so + 72, w)?,
                        )
                    } else {
                        (
                            u64::from(r.u32(so + 32, w)?),
                            u64::from(r.u32(so + 36, w)?),
                            u64::from(r.u32(so + 40, w)?),
                            r.u32(so + 56, w)?,
                            r.u32(so + 60, w)?,
                            r.u32(so + 64, w)?,
                        )
                    };
                    let kind = flags & 0xff;
                    let zerofill = matches!(kind, 0x1 | 0xc | 0x12);
                    if !zerofill && ssize > 0 {
                        check_file_range(offset, ssize, data.len(), "a Mach-O section")?;
                    }
                    let code = flags & 0x8000_0000 != 0
                        || flags & 0x400 != 0
                        || (seg_exec && sectname == "__text");
                    msects.push(MachSect {
                        addr,
                        size: ssize,
                        flags,
                        reserved1,
                        reserved2,
                        index: sections.len(),
                    });
                    sections.push(Section {
                        name: format!("{segname},{sectname}"),
                        addr,
                        size: ssize,
                        file_offset: offset,
                        file_size: if zerofill { 0 } else { ssize },
                        readable: initprot & 1 != 0,
                        writable: initprot & 2 != 0,
                        executable: code,
                    });
                }
            }
            0x2 => {
                let w = "Mach-O symbol table command";
                symtab = Some((
                    u64::from(r.u32(off + 8, w)?),
                    u64::from(r.u32(off + 12, w)?),
                    u64::from(r.u32(off + 16, w)?),
                    u64::from(r.u32(off + 20, w)?),
                ));
            }
            0xb => {
                let w = "Mach-O dynamic symbol command";
                indirect = Some((
                    u64::from(r.u32(off + 56, w)?),
                    u64::from(r.u32(off + 60, w)?),
                ));
            }
            0x8000_0028 => entryoff = Some(r.u64(off + 8, "Mach-O main command")?),
            0x1d => {
                let w = "Mach-O code signature command";
                signature_at = Some((
                    u64::from(r.u32(off + 8, w)?),
                    u64::from(r.u32(off + 12, w)?),
                ));
            }
            0x21 | 0x2c => {
                encrypted |= r.u32(off + 16, "Mach-O encryption command")? != 0;
            }
            0x26 => {
                let w = "Mach-O function starts command";
                fstarts = Some((
                    u64::from(r.u32(off + 8, w)?),
                    u64::from(r.u32(off + 12, w)?),
                ));
            }
            0xc | 0x8000_0018 | 0x8000_001f | 0x20 | 0x8000_0023 => {
                let name_off = u64::from(r.u32(off + 8, "Mach-O dylib command")?);
                let cmd_bytes = r.bytes(off, size, "Mach-O dylib command")?;
                limit(dylibs.len() as u64 + 1, MAX_RE_LIBRARIES, "libraries")?;
                dylibs.push(names.cstr(cmd_bytes, name_off)?.unwrap_or_default());
            }
            _ => {}
        }
        off += size;
    }

    let mut ranges: Vec<_> = segments
        .iter()
        .map(|s| (s.addr, s.size, s.name.clone()))
        .collect();
    check_no_overlap(&mut ranges, "Mach-O segments")?;

    let text_base = segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .map_or(0, |s| s.addr);

    // Symbols.
    let mut symbols = Vec::new();
    let mut exports = Vec::new();
    let mut imports = Vec::new();
    // The import each symbol index names, for the indirect symbol table.
    let mut import_of_symbol: Vec<Option<u32>> = Vec::new();
    if let Some((symoff, nsyms, stroff, strsize)) = symtab {
        limit(nsyms, MAX_RE_SYMBOLS, "symbols")?;
        let ent: u64 = if wide { 16 } else { 12 };
        r.table(symoff, nsyms, ent, "Mach-O symbol table")?;
        let strtab = r.bytes(stroff, strsize, "Mach-O string table")?;
        import_of_symbol.reserve(usize::try_from(nsyms).unwrap_or(0));
        let msect_at = Ranges::build(
            msects
                .iter()
                .enumerate()
                .map(|(i, s)| (s.addr, s.addr.saturating_add(s.size.max(1)), i as u32)),
        );
        for i in 0..nsyms {
            st.step()?;
            let e = symoff + i * ent;
            let w = "Mach-O symbol";
            let strx = r.u32(e, w)?;
            let n_type = r.u8(e + 4, w)?;
            let n_desc = r.u16(e + 6, w)?;
            let value = r.word(e + 8, wide, w)?;
            import_of_symbol.push(None);
            let Some(name) = names.cstr(strtab, u64::from(strx))? else {
                continue;
            };
            if n_type & 0xe0 != 0 {
                continue;
            }
            match n_type & 0x0e {
                0x0 if n_type & 1 != 0 => {
                    limit(imports.len() as u64 + 1, MAX_RE_IMPORTS, "imports")?;
                    let ordinal = usize::from((n_desc >> 8) & 0xff);
                    let library = match ordinal {
                        0 | 0xfe | 0xff => None,
                        n => dylibs.get(n - 1).cloned(),
                    };
                    if let Some(slot) = import_of_symbol.last_mut() {
                        *slot = Some(imports.len() as u32);
                    }
                    imports.push(Import {
                        name,
                        library,
                        slot: None,
                        stub: None,
                    });
                }
                0xe => {
                    let kind = match msect_at.find(value).and_then(|i| msects.get(i as usize)) {
                        Some(s) if sections.get(s.index).is_some_and(|x| x.executable) => {
                            SymbolKind::Function
                        }
                        Some(_) => SymbolKind::Data,
                        None => SymbolKind::Unknown,
                    };
                    if n_type & 1 != 0 {
                        limit(exports.len() as u64 + 1, MAX_RE_IMPORTS, "exports")?;
                        exports.push(Export {
                            name: names.copy(&name)?,
                            addr: value,
                        });
                    }
                    symbols.push(Symbol {
                        name,
                        addr: value,
                        size: 0,
                        kind,
                    });
                }
                _ => {}
            }
        }
    }

    // Stubs and pointer slots through the indirect symbol table.
    if let Some((ioff, n)) = indirect
        && n > 0
    {
        limit(n, MAX_RE_SYMBOLS, "indirect symbols")?;
        r.table(ioff, n, 4, "Mach-O indirect symbol table")?;
        let ptr: u64 = if wide { 8 } else { 4 };
        // Sections may name overlapping parts of the table: the entries read are counted
        // across all of them.
        let mut read: u64 = 0;
        for s in &msects {
            let kind = s.flags & 0xff;
            let stride = match kind {
                6 | 7 => ptr,
                8 => u64::from(s.reserved2),
                _ => continue,
            };
            if stride == 0 {
                continue;
            }
            let count = s.size / stride;
            for k in 0..count {
                let idx = u64::from(s.reserved1).saturating_add(k);
                if idx >= n {
                    break;
                }
                st.step()?;
                read += 1;
                limit(read, MAX_RE_SYMBOLS, "indirect symbol entries")?;
                let sym = r.u32(ioff + idx * 4, "Mach-O indirect symbol")?;
                if sym & 0xc000_0000 != 0 {
                    continue;
                }
                let Some(&Some(imp)) = import_of_symbol.get(sym as usize) else {
                    continue;
                };
                let at = s.addr.saturating_add(k * stride);
                if let Some(imp) = imports.get_mut(imp as usize) {
                    if kind == 8 {
                        imp.stub.get_or_insert(at);
                    } else {
                        imp.slot.get_or_insert(at);
                    }
                }
            }
        }
    }

    // Function starts: ULEB128 deltas from the __TEXT base.
    let mut function_starts = Vec::new();
    if let Some((foff, fsize)) = fstarts {
        let blob = r.bytes(foff, fsize, "Mach-O function starts")?;
        let mut addr = text_base;
        let mut i = 0usize;
        while i < blob.len() {
            st.step()?;
            let mut value: u64 = 0;
            let mut shift = 0u32;
            loop {
                let b = *blob
                    .get(i)
                    .ok_or_else(|| short("Mach-O function starts entry"))?;
                i += 1;
                if shift >= 64 {
                    return Err(ReError::Malformed(
                        "Mach-O function starts entry is longer than 64 bits".to_string(),
                    ));
                }
                value |= u64::from(b & 0x7f) << shift;
                shift += 7;
                if b & 0x80 == 0 {
                    break;
                }
            }
            if value == 0 {
                break;
            }
            addr = addr.saturating_add(value);
            limit(
                function_starts.len() as u64 + 1,
                MAX_RE_SYMBOLS,
                "function starts",
            )?;
            function_starts.push(addr);
        }
    }

    // Protections and the code signature. A signature that cannot be read is a note, not a
    // refusal: the rest of the image is still worth reading.
    let mut notes = Vec::new();
    let mut signature = None;
    if let Some((dataoff, datasize)) = signature_at {
        match r
            .bytes(dataoff, datasize, "Mach-O code signature")
            .and_then(|blob| parse_signature(blob, &mut names))
        {
            Ok(sig) => signature = sig,
            Err(e) => notes.push(format!("the code signature could not be read: {e}")),
        }
    }
    let flags = r.u32(24, "Mach-O header")?;
    let filetype = r.u32(12, "Mach-O header")?;
    let mut protections = vec![
        if filetype == 2 {
            Protection::new(
                "PIE",
                Some(flags & 0x20_0000 != 0),
                if flags & 0x20_0000 != 0 {
                    "MH_PIE: loads at a random address"
                } else {
                    "MH_PIE is not set: fixed load address"
                },
            )
        } else {
            Protection::new(
                "PIE",
                Some(true),
                "a library or bundle: loads at any address",
            )
        },
        Protection::new(
            "NX",
            Some(flags & 0x2_0000 == 0),
            format!(
                "the stack is {}executable; the heap is {}executable",
                if flags & 0x2_0000 == 0 { "not " } else { "" },
                if flags & 0x100_0000 != 0 { "not " } else { "" },
            ),
        ),
        {
            let canary = names_any(
                imports
                    .iter()
                    .map(|i| i.name.as_str())
                    .chain(symbols.iter().map(|s| s.name.as_str())),
                &CANARY_NAMES,
            );
            Protection::new(
                "Stack canary",
                Some(canary),
                if canary {
                    "references ___stack_chk_fail or ___stack_chk_guard"
                } else {
                    "no reference to ___stack_chk_fail or ___stack_chk_guard"
                },
            )
        },
    ];
    if encrypted {
        protections.push(Protection::new(
            "Encrypted",
            Some(true),
            "the image has an encrypted range (cryptid is not 0): its code cannot be read here",
        ));
    }
    signature_rows(signature.as_ref(), &mut protections);

    Ok(Image {
        position_independent: false,
        format: Format::MachO,
        arch,
        machine,
        bits: if wide { 64 } else { 32 },
        big_endian: be,
        entry: entryoff.map(|e| text_base.saturating_add(e)),
        base: text_base,
        slice_start: start,
        slice_len: len,
        fat_slices,
        sections,
        segments,
        symbols,
        imports,
        exports,
        libraries: dylibs,
        function_starts,
        protections,
        signature,
        selected_slice: None,
        notes,
        index: Index::default(),
    })
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

struct PeSect {
    rva: u64,
    raw_off: u64,
    raw_size: u64,
}

/// `sects` is sorted by RVA and its sections do not overlap, so the only candidate is the
/// last one starting at or below `rva`: one binary search per lookup.
fn rva_to_off(sects: &[PeSect], rva: u64, headers: u64) -> Option<u64> {
    if rva < headers {
        return Some(rva);
    }
    let k = sects.partition_point(|s| s.rva <= rva).checked_sub(1)?;
    let s = &sects[k];
    (rva - s.rva < s.raw_size).then(|| s.raw_off + (rva - s.rva))
}

fn parse_pe(file: &[u8], st: &mut Steps<'_>) -> Result<Image, ReError> {
    let r = Rd { b: file, be: false };
    let lfanew = u64::from(r.u32(0x3c, "DOS header")?);
    if r.bytes(lfanew, 4, "PE signature")? != b"PE\0\0" {
        return Err(ReError::Malformed(
            "MZ file without a PE signature".to_string(),
        ));
    }
    let coff = lfanew + 4;
    let machine = r.u16(coff, "COFF header")?;
    let nsect = r.u16(coff + 2, "COFF header")?;
    let opt_size = u64::from(r.u16(coff + 16, "COFF header")?);
    let opt = coff + 20;
    let magic = r.u16(opt, "PE optional header")?;
    let wide = match magic {
        0x20b => true,
        0x10b => false,
        other => {
            return Err(ReError::Malformed(format!(
                "unknown PE optional header magic {other:#x}"
            )));
        }
    };
    let w = "PE optional header";
    let entry_rva = u64::from(r.u32(opt + 16, w)?);
    let (image_base, ndirs_off, dirs) = if wide {
        (r.u64(opt + 24, w)?, opt + 108, opt + 112)
    } else {
        (u64::from(r.u32(opt + 28, w)?), opt + 92, opt + 96)
    };
    let headers_size = u64::from(r.u32(opt + 60, w)?);
    let ndirs = u64::from(r.u32(ndirs_off, w)?).min(16);
    let dir = |i: u64| -> Result<(u64, u64), ReError> {
        if i >= ndirs || dirs + i * 8 + 8 > opt + opt_size {
            return Ok((0, 0));
        }
        Ok((
            u64::from(r.u32(dirs + i * 8, "PE data directory")?),
            u64::from(r.u32(dirs + i * 8 + 4, "PE data directory")?),
        ))
    };
    let (arch, machine_name) = match machine {
        0x8664 => (Arch::X86_64, "x86-64".to_string()),
        0x14c => (Arch::X86, "x86".to_string()),
        0xaa64 => (Arch::Aarch64, "AArch64".to_string()),
        0x1c0 | 0x1c4 => (Arch::Other, "ARM".to_string()),
        other => (Arch::Other, format!("PE machine {other:#x}")),
    };
    limit(u64::from(nsect), MAX_RE_SECTIONS, "sections")?;
    let sect_table = opt + opt_size;
    r.table(sect_table, u64::from(nsect), 40, "PE section table")?;
    let mut sections = Vec::new();
    let mut psects = Vec::new();
    for i in 0..u64::from(nsect) {
        let s = sect_table + i * 40;
        let w = "PE section header";
        let name = fixed_name(r.bytes(s, 8, w)?);
        let vsize = u64::from(r.u32(s + 8, w)?);
        let rva = u64::from(r.u32(s + 12, w)?);
        let raw_size = u64::from(r.u32(s + 16, w)?);
        let raw_off = u64::from(r.u32(s + 20, w)?);
        let ch = r.u32(s + 36, w)?;
        let file_size = if vsize > 0 {
            raw_size.min(vsize)
        } else {
            raw_size
        };
        if file_size > 0 {
            check_file_range(raw_off, file_size, file.len(), "a PE section")?;
        }
        psects.push(PeSect {
            rva,
            raw_off,
            raw_size: file_size,
        });
        sections.push(Section {
            name,
            addr: image_base.saturating_add(rva),
            size: vsize.max(raw_size),
            file_offset: raw_off,
            file_size,
            readable: ch & 0x4000_0000 != 0,
            writable: ch & 0x8000_0000 != 0,
            executable: ch & 0x2000_0000 != 0 || ch & 0x20 != 0,
        });
    }
    let mut ranges: Vec<_> = sections
        .iter()
        .map(|s| (s.addr, s.size, s.name.clone()))
        .collect();
    check_no_overlap(&mut ranges, "PE sections")?;
    // A section with no file bytes backs no RVA, and could shadow one at the same address.
    psects.retain(|s| s.raw_size > 0);
    psects.sort_unstable_by_key(|s| s.rva);
    let segments: Vec<Segment> = sections
        .iter()
        .map(|s| Segment {
            name: s.name.clone(),
            addr: s.addr,
            size: s.size,
            file_offset: s.file_offset,
            file_size: s.file_size,
            readable: s.readable,
            writable: s.writable,
            executable: s.executable,
        })
        .collect();
    let at = |rva: u64, what: &str| -> Result<u64, ReError> {
        rva_to_off(&psects, rva, headers_size).ok_or_else(|| {
            ReError::Malformed(format!("{what} RVA {rva:#x} is not backed by the file"))
        })
    };

    // Imports.
    let mut budget = Names::new(st.mask);
    let mut imports = Vec::new();
    let mut libraries = Vec::new();
    let (imp_rva, imp_size) = dir(1)?;
    if imp_rva != 0 && imp_size != 0 {
        let base = at(imp_rva, "import directory")?;
        let ptr: u64 = if wide { 8 } else { 4 };
        let mut d = 0u64;
        loop {
            let e = add(base, d * 20, "import descriptor")?;
            let oft = u64::from(r.u32(e, "import descriptor")?);
            let name_rva = u64::from(r.u32(e + 12, "import descriptor")?);
            let ft = u64::from(r.u32(e + 16, "import descriptor")?);
            if oft == 0 && name_rva == 0 && ft == 0 {
                break;
            }
            d += 1;
            limit(d, MAX_RE_SECTIONS, "import descriptors")?;
            let lib = budget
                .cstr(file, at(name_rva, "import library name")?)?
                .unwrap_or_default();
            limit(libraries.len() as u64 + 1, MAX_RE_LIBRARIES, "libraries")?;
            libraries.push(lib.clone());
            let lookup = if oft != 0 { oft } else { ft };
            let lo = at(lookup, "import lookup table")?;
            let mut k = 0u64;
            loop {
                st.step()?;
                let v = r.word(add(lo, k * ptr, "import thunk")?, wide, "import thunk")?;
                if v == 0 {
                    break;
                }
                let ordinal_flag = if wide { 1u64 << 63 } else { 1u64 << 31 };
                let name = if v & ordinal_flag != 0 {
                    format!("{lib}#{}", v & 0xffff)
                } else {
                    let hint = at(v & 0x7fff_ffff, "import name")?;
                    budget
                        .cstr(file, add(hint, 2, "import name")?)?
                        .unwrap_or_else(|| format!("{lib}#?"))
                };
                limit(imports.len() as u64 + 1, MAX_RE_IMPORTS, "imports")?;
                imports.push(Import {
                    name,
                    library: Some(budget.copy(&lib)?),
                    slot: Some(image_base.saturating_add(ft).saturating_add(k * ptr)),
                    stub: None,
                });
                k += 1;
            }
        }
    }

    // Exports.
    let mut exports = Vec::new();
    let (exp_rva, exp_size) = dir(0)?;
    if exp_rva != 0 && exp_size != 0 {
        let e = at(exp_rva, "export directory")?;
        let w = "export directory";
        let nfuncs = u64::from(r.u32(e + 20, w)?);
        let nnames = u64::from(r.u32(e + 24, w)?);
        let funcs = u64::from(r.u32(e + 28, w)?);
        let names = u64::from(r.u32(e + 32, w)?);
        let ords = u64::from(r.u32(e + 36, w)?);
        limit(nfuncs, MAX_RE_IMPORTS, "exports")?;
        limit(nnames, MAX_RE_IMPORTS, "export names")?;
        if nnames > 0 {
            let fo = at(funcs, "export address table")?;
            let no = at(names, "export name table")?;
            let oo = at(ords, "export ordinal table")?;
            r.table(fo, nfuncs, 4, "export address table")?;
            r.table(no, nnames, 4, "export name table")?;
            r.table(oo, nnames, 2, "export ordinal table")?;
            for i in 0..nnames {
                st.step()?;
                let name_rva = u64::from(r.u32(no + i * 4, w)?);
                let ord = u64::from(r.u16(oo + i * 2, w)?);
                if ord >= nfuncs {
                    return Err(ReError::Malformed(format!(
                        "export ordinal {ord} is outside the {nfuncs} exported addresses"
                    )));
                }
                let rva = u64::from(r.u32(fo + ord * 4, w)?);
                if rva >= exp_rva && rva < exp_rva + exp_size {
                    continue;
                }
                let name = budget
                    .cstr(file, at(name_rva, "export name")?)?
                    .unwrap_or_default();
                exports.push(Export {
                    name,
                    addr: image_base.saturating_add(rva),
                });
            }
        }
    }
    let code = Ranges::build(
        sections
            .iter()
            .filter(|s| s.executable)
            .map(|s| (s.addr, s.addr.saturating_add(s.size), 0)),
    );
    let symbols = exports
        .iter()
        .map(|e| {
            Ok(Symbol {
                name: budget.copy(&e.name)?,
                addr: e.addr,
                size: 0,
                kind: if code.find(e.addr).is_some() {
                    SymbolKind::Function
                } else {
                    SymbolKind::Data
                },
            })
        })
        .collect::<Result<_, ReError>>()?;

    let dll = r.u16(opt + 70, w)?;
    let characteristics = r.u16(coff + 18, "COFF header")?;
    let signed = dir(4)?.1 != 0;
    let flag = |bit: u16| dll & bit != 0;
    let protections = vec![
        Protection::new(
            "ASLR",
            Some(flag(0x40)),
            match (flag(0x40), flag(0x20), characteristics & 1 != 0) {
                (true, true, _) => "dynamic base with high-entropy addresses",
                (true, false, true) => "dynamic base is set but relocations are stripped",
                (true, false, false) => "dynamic base: loads at a random address",
                (false, ..) => "no dynamic base: fixed load address",
            },
        ),
        Protection::new(
            "NX",
            Some(flag(0x100)),
            if flag(0x100) {
                "DEP compatible (NX_COMPAT)"
            } else {
                "not marked DEP compatible"
            },
        ),
        Protection::new(
            "Control Flow Guard",
            Some(flag(0x4000)),
            if flag(0x4000) {
                "GUARD_CF is set"
            } else {
                "GUARD_CF is not set"
            },
        ),
        Protection::new("Stack canary", None, "not checked for PE files"),
        Protection::new(
            "Code signature",
            Some(signed),
            if signed {
                "an Authenticode certificate table is present; not verified"
            } else {
                "unsigned: no certificate table"
            },
        ),
    ];

    Ok(Image {
        position_independent: false,
        format: Format::Pe,
        arch,
        machine: machine_name,
        bits: if wide { 64 } else { 32 },
        big_endian: false,
        entry: (entry_rva != 0).then(|| image_base.saturating_add(entry_rva)),
        base: image_base,
        slice_start: 0,
        slice_len: file.len(),
        fat_slices: Vec::new(),
        sections,
        segments,
        symbols,
        imports,
        exports,
        libraries,
        function_starts: Vec::new(),
        protections,
        signature: None,
        selected_slice: None,
        notes: Vec::new(),
        index: Index::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::Ranges;

    /// The region a linear scan finds: the lowest id covering `addr`.
    fn brute(regions: &[(u64, u64, u32)], addr: u64) -> Option<u32> {
        regions
            .iter()
            .filter(|(s, e, _)| *s <= addr && addr < *e)
            .map(|r| r.2)
            .min()
    }

    #[test]
    fn re_ranges_give_the_lowest_overlapping_region() {
        let regions = [
            (0x1000, 0x2000, 3),
            (0x1800, 0x1900, 1),
            (0x1800, 0x1900, 1),
            (0x1f00, 0x3000, 2),
            (0x5000, 0x5000, 0),
            (u64::MAX - 0x10, u64::MAX, 4),
        ];
        let r = Ranges::build(regions);
        for addr in [
            0,
            0xfff,
            0x1000,
            0x17ff,
            0x1800,
            0x18ff,
            0x1900,
            0x1eff,
            0x1f00,
            0x1fff,
            0x2000,
            0x2fff,
            0x3000,
            0x5000,
            u64::MAX - 0x11,
            u64::MAX - 0x10,
            u64::MAX - 1,
            u64::MAX,
        ] {
            assert_eq!(r.find(addr), brute(&regions, addr), "{addr:#x}");
        }
    }

    #[test]
    fn re_ranges_answer_in_logarithmic_time() {
        // 4096 overlapping sections x 1M lookups: a scan per lookup is 4G compares.
        let regions: Vec<(u64, u64, u32)> = (0..4096u32)
            .map(|i| {
                let start = u64::from(i) * 0x1000;
                (start, start + 0x3000, i)
            })
            .collect();
        let started = std::time::Instant::now();
        let r = Ranges::build(regions.iter().copied());
        let mut hits = 0u64;
        for k in 0..1_000_000u64 {
            let addr = k.wrapping_mul(0x9e37_79b9) % (4097 * 0x1000);
            if let Some(id) = r.find(addr) {
                hits += u64::from(id) & 1;
            }
            if k % 50_000 == 0 {
                assert_eq!(r.find(addr), brute(&regions, addr), "{addr:#x}");
            }
        }
        assert!(hits > 0);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
    }
}
