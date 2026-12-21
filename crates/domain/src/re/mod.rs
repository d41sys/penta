//! Static reverse engineering in the spirit of Ghidra's CodeBrowser: load an ELF, Mach-O or
//! PE image, find its functions, disassemble x86, x86-64 and AArch64, follow references,
//! search, and print a structured pseudo-C of a function.
//!
//! The engine is pure: bytes in, results out. It never reads or writes files; callers read
//! the binary and store the [`Project`] of names and comments through
//! `policy::WorkspaceRoot`. Every list is paged with [`PagedReQuery`] and capped, and
//! hostile input (truncated tables, overlapping segments, huge counts) is an error.
//!
//! Limits (also stated in the MCP tool descriptions):
//! - Disassembly: x86, x86-64, AArch64 only. Other machines get structure, symbols, imports,
//!   exports and strings.
//! - Jump tables are not followed, so code reached only through an indirect jump is missing.
//! - The pseudo-C has no types, variables or call arguments; see [`decompile`].
//! - Mach-O: the entry comes from `LC_MAIN` only; ELF: imports have no library name; PE: the
//!   COFF symbol table is not read.

pub mod analysis;
pub mod dataflow;
pub mod decompile;
pub mod disasm;
pub mod evidence;
pub mod loader;
pub mod project;
#[cfg(any(test, feature = "samples"))]
pub mod samples;
pub mod security;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::static_re::{PagedReQuery, PagedReResult, ReQueryError};
pub use analysis::{
    Block, Control, FunctionSource, MAX_RE_ANALYSIS_BYTES, MAX_RE_FUNCTIONS, MAX_RE_STRINGS,
    MAX_RE_XREFS, ReString, Stage, Xref, XrefKind,
};
pub use dataflow::{CallerArg, CallerArgs, Origin, Target, ValueOrigin, ValueSource};
pub use evidence::{
    Completeness, DecompileEvidence, EvidenceLine, InsnCite, NameSource, Status, absence_note,
};
pub use loader::{Arch, Export, FatSlice, Format, Import, Section, Segment, Symbol, SymbolKind};
pub use project::{MAX_RE_PROJECT_BYTES, Project, project_path, validate_name};
pub use security::{MAX_RE_ENTITLEMENT_BYTES, Protection, Signature, SignatureKind};

use analysis::Function;
use decompile::Resolve;
use disasm::Decoder;

/// The BLAKE3 hex digest that names a binary's project file.
#[must_use]
pub fn content_hash(file: &[u8]) -> String {
    blake3::hash(file).to_hex().to_string()
}

/// Largest binary accepted (256 MiB).
pub const MAX_RE_BINARY_BYTES: usize = 256 * 1024 * 1024;
/// Most blocks the whole-file entropy map has.
pub const MAX_RE_ENTROPY_BLOCKS: usize = 256;
/// How many times the file's size the section and segment entropy readings may read in all.
pub const MAX_RE_ENTROPY_PASSES: usize = 4;
/// Largest address range one disassembly request covers.
pub const MAX_RE_RANGE_BYTES: u64 = 64 * 1024;
/// Most search hits collected for one search.
pub const MAX_RE_SEARCH_HITS: usize = 1000;
/// Longest byte pattern accepted by a byte search.
pub const MAX_RE_PATTERN_BYTES: usize = 64;
/// Longest text accepted by a string or instruction search.
pub const MAX_RE_SEARCH_TEXT: usize = 256;
/// Most blocks returned with one function.
pub const MAX_RE_BLOCKS: usize = 4096;

/// Errors from the reverse-engineering engine.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReError {
    #[error("the binary is {actual} bytes, more than the {max} this tool reads")]
    TooLarge { actual: usize, max: usize },
    #[error("{0}")]
    Unsupported(String),
    #[error("malformed binary: {0}")]
    Malformed(String),
    #[error("{0}")]
    Limit(String),
    #[error("analysis cancelled")]
    Cancelled,
    #[error("{0}")]
    InvalidQuery(String),
    #[error("{0}")]
    NotFound(String),
}

impl From<ReQueryError> for ReError {
    fn from(e: ReQueryError) -> Self {
        Self::InvalidQuery(e.to_string())
    }
}

/// What was loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub binary_blake3: String,
    pub size: u64,
    pub format: Format,
    pub arch: Arch,
    pub machine: String,
    pub bits: u8,
    pub big_endian: bool,
    pub entry: Option<u64>,
    pub base: u64,
    pub fat_slices: Vec<FatSlice>,
    pub sections: usize,
    pub segments: usize,
    pub symbols: usize,
    pub functions: usize,
    pub imports: usize,
    pub exports: usize,
    pub strings: usize,
    pub xrefs: usize,
    pub libraries: Vec<String>,
    /// The mitigations the container records (PIE, NX, canary, RELRO, signature and so on).
    pub protections: Vec<Protection>,
    /// The fat slice analysed, an index into `fat_slices`.
    pub selected_slice: Option<usize>,
    /// What the analysis could not do, in words.
    pub notes: Vec<String>,
}

/// A function as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionInfo {
    pub addr: u64,
    pub name: String,
    pub size: u64,
    pub blocks: usize,
    pub instructions: usize,
    pub source: FunctionSource,
    /// The function only jumps to an import.
    pub thunk: bool,
    /// Where `name` comes from.
    pub named_by: NameSource,
}

/// One line of a disassembly listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingLine {
    pub addr: u64,
    /// Length of the instruction in bytes.
    pub size: u8,
    /// Where the instruction's first byte is in the file.
    pub file_offset: Option<u64>,
    /// Instruction bytes in lowercase hex, space-separated.
    pub bytes: String,
    pub mnemonic: String,
    /// Operands with known addresses replaced by names.
    pub operands: String,
    /// Label of the address when it starts a function or is a jump target.
    pub label: Option<String>,
    /// The user's comment.
    pub comment: Option<String>,
    /// What a referenced address holds (a string literal, a name).
    pub auto_comment: Option<String>,
    /// Direct branch or call target, for navigation.
    pub target: Option<u64>,
    /// Referenced data address, for navigation.
    pub data: Option<u64>,
}

/// A cross-reference with names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrefInfo {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
    /// The function holding `from`.
    pub from_function: Option<u64>,
    pub from_name: Option<String>,
    pub to_name: Option<String>,
}

/// A string with how often code refers to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringInfo {
    pub addr: u64,
    pub len: u64,
    pub utf16: bool,
    pub value: String,
    pub xrefs: usize,
}

/// What a search looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchKind {
    /// Hex bytes, `??` for any byte: `48 8b ?? 05`.
    Bytes,
    /// A substring of a found string, any case.
    String,
    /// A substring of an instruction's text, any case.
    Instruction,
}

/// One search hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub addr: u64,
    pub text: String,
    pub function: Option<u64>,
}

/// A function's blocks and edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionGraph {
    pub function: FunctionInfo,
    pub blocks: Vec<Block>,
    /// More blocks exist than [`MAX_RE_BLOCKS`].
    pub blocks_truncated: bool,
}

/// An analysed binary.
#[derive(Debug)]
pub struct Binary {
    file: Vec<u8>,
    image: loader::Image,
    blake3: String,
    functions: Vec<Function>,
    /// Indexes into `by_from`, ordered by target.
    by_to: Vec<u32>,
    by_from: Vec<Xref>,
    strings: Vec<ReString>,
    stub_names: BTreeMap<u64, usize>,
    slot_names: BTreeMap<u64, usize>,
    symbol_names: BTreeMap<u64, String>,
    /// What the analysis could not cover (functions cut or not found, references or strings
    /// past a cap); every answer from this binary is partial because of them.
    coverage: Vec<String>,
    /// Shannon entropy of each section's file bytes, in thousandths of a bit per byte, in the
    /// order of the image's sections.
    section_entropy: Vec<u32>,
    /// The same for each segment.
    segment_entropy: Vec<u32>,
    /// The same for [`MAX_RE_ENTROPY_BLOCKS`] equal blocks of the whole file.
    entropy_map: Vec<u16>,
    notes: Vec<String>,
}

impl Binary {
    /// Load and analyse `file`. `ctl` reports progress and can cancel.
    pub fn analyze(file: Vec<u8>, ctl: &Control) -> Result<Self, ReError> {
        Self::analyze_slice(file, None, ctl)
    }

    /// [`Self::analyze`], reading slice `slice` of a Mach-O universal file (an index into
    /// [`Summary::fat_slices`]) instead of the default one.
    pub fn analyze_slice(
        file: Vec<u8>,
        slice: Option<usize>,
        ctl: &Control,
    ) -> Result<Self, ReError> {
        if file.len() > MAX_RE_BINARY_BYTES {
            return Err(ReError::TooLarge {
                actual: file.len(),
                max: MAX_RE_BINARY_BYTES,
            });
        }
        ctl.set(Stage::Loading, 0, 1);
        ctl.charge(file.capacity() as u64)?;
        let blake3 = content_hash(&file);
        let mut image = loader::load_slice(&file, slice, ctl)?;
        ctl.charge(image.footprint() as u64)?;
        ctl.check()?;
        let discovery = analysis::discover(&mut image, &file, ctl)?;
        let (mut by_from, xrefs_capped) = analysis::xrefs(&image, &discovery.functions, ctl)?;
        let (strings, capped) = analysis::strings(&image, &file, ctl)?;
        let mut notes = std::mem::take(&mut image.notes);
        let mut coverage = discovery.notes;
        if xrefs_capped {
            coverage.push(format!(
                "more than {MAX_RE_XREFS} references: later ones are not listed"
            ));
        }
        if capped {
            coverage.push(format!(
                "more than {MAX_RE_STRINGS} strings: later ones are not listed"
            ));
        }
        notes.extend(coverage.iter().cloned());
        let mut retyped = false;
        for x in &mut by_from {
            if x.kind == XrefKind::Data && strings.binary_search_by_key(&x.to, |s| s.addr).is_ok() {
                x.kind = XrefKind::String;
                retyped = true;
            }
        }
        if retyped {
            by_from.sort_unstable();
        }
        // The by-target order is an index into `by_from`, not a second copy.
        ctl.charge((by_from.len() * size_of::<u32>()) as u64)?;
        let mut by_to: Vec<u32> = (0..by_from.len())
            .map(|i| u32::try_from(i).unwrap_or(u32::MAX))
            .collect();
        by_to.sort_unstable_by_key(|&i| {
            let x = &by_from[i as usize];
            (x.to, x.from, x.kind)
        });
        ctl.charge(
            ((image.imports.len() * 2 + image.symbols.len()) * (16 + 3 * size_of::<usize>()))
                as u64,
        )?;
        let stub_names = image
            .imports
            .iter()
            .enumerate()
            .filter_map(|(i, imp)| imp.stub.map(|s| (s, i)))
            .collect();
        let slot_names = image
            .imports
            .iter()
            .enumerate()
            .filter_map(|(i, imp)| imp.slot.map(|s| (s, i)))
            .collect();
        let mut symbol_names = BTreeMap::new();
        for s in &image.symbols {
            symbol_names.entry(s.addr).or_insert_with(|| s.name.clone());
        }
        ctl.check()?;
        // A range is read once however many sections name it, and all of them together read no
        // more than `MAX_RE_ENTROPY_PASSES` times the file: sections may repeat and overlap
        // without limit.
        let (section_entropy, segment_entropy, unread) = {
            let mut left = file.len().saturating_mul(MAX_RE_ENTROPY_PASSES);
            let mut read: HashMap<(u64, u64), u32> = HashMap::new();
            let mut unread = 0usize;
            let mut entropy_of = |file_offset: u64, file_size: u64| {
                if let Some(&known) = read.get(&(file_offset, file_size)) {
                    return known;
                }
                let bytes = usize::try_from(file_offset)
                    .ok()
                    .zip(usize::try_from(file_size).ok())
                    .and_then(|(off, len)| image.slice(&file).get(off..off.checked_add(len)?));
                let entropy = match bytes {
                    Some(bytes) if bytes.len() <= left => {
                        left -= bytes.len();
                        entropy_milli(bytes)
                    }
                    Some(_) => {
                        unread += 1;
                        0
                    }
                    None => 0,
                };
                read.insert((file_offset, file_size), entropy);
                entropy
            };
            let sections: Vec<u32> = image
                .sections
                .iter()
                .map(|s| entropy_of(s.file_offset, s.file_size))
                .collect();
            let segments: Vec<u32> = image
                .segments
                .iter()
                .map(|s| entropy_of(s.file_offset, s.file_size))
                .collect();
            (sections, segments, unread)
        };
        if unread > 0 {
            notes.push(format!(
                "entropy is not measured for {unread} section or segment ranges: together they \
                 name more than {MAX_RE_ENTROPY_PASSES} times the file"
            ));
        }
        let entropy_map = entropy_blocks(&file);
        ctl.set(Stage::Strings, 1, 1);
        Ok(Self {
            file,
            image,
            blake3,
            functions: discovery.functions,
            by_to,
            by_from,
            strings,
            stub_names,
            slot_names,
            symbol_names,
            coverage,
            section_entropy,
            segment_entropy,
            entropy_map,
            notes,
        })
    }

    #[must_use]
    pub fn blake3(&self) -> &str {
        &self.blake3
    }

    /// About how many bytes of memory this analysis holds once done: the file, the image's
    /// tables and lookups, the functions' instructions and blocks, the references, strings,
    /// name maps and notes, each with its struct, `String` and map-node overhead. A caller
    /// holding several binaries bounds the sum of these.
    #[must_use]
    pub fn footprint(&self) -> usize {
        use std::mem::size_of;
        /// Bytes a B-tree map spends per entry beyond the key and value.
        const NODE: usize = 16;
        let code: usize = self
            .functions
            .iter()
            .map(|f| {
                size_of::<Function>()
                    + f.insns.capacity() * size_of::<disasm::Decoded>()
                    + f.blocks.capacity() * size_of::<Block>()
                    + f.blocks
                        .iter()
                        .map(|b| b.succs.capacity() * 8)
                        .sum::<usize>()
            })
            .sum();
        let strings: usize = self
            .strings
            .iter()
            .map(|s| size_of::<ReString>() + s.value.capacity())
            .sum();
        let index_maps =
            (self.stub_names.len() + self.slot_names.len()) * (size_of::<(u64, usize)>() + NODE);
        let symbol_names: usize = self
            .symbol_names
            .values()
            .map(|n| 8 + NODE + loader::string_bytes(n, n.capacity()))
            .sum();
        let notes: usize = self
            .notes
            .iter()
            .map(|n| loader::string_bytes(n, n.capacity()))
            .sum();
        size_of::<Self>()
            + self.file.capacity()
            + self.image.footprint()
            + self.blake3.capacity()
            + code
            + (self.section_entropy.capacity() + self.segment_entropy.capacity()) * size_of::<u32>()
            + self.entropy_map.capacity() * size_of::<u16>()
            + self.by_to.capacity() * size_of::<u32>()
            + self.by_from.capacity() * size_of::<Xref>()
            + strings
            + index_maps
            + symbol_names
            + notes
    }

    #[must_use]
    pub fn arch(&self) -> Arch {
        self.image.arch
    }

    #[must_use]
    pub fn summary(&self) -> Summary {
        let i = &self.image;
        Summary {
            binary_blake3: self.blake3.clone(),
            size: self.file.len() as u64,
            format: i.format,
            arch: i.arch,
            machine: i.machine.clone(),
            bits: i.bits,
            big_endian: i.big_endian,
            entry: i.entry,
            base: i.base,
            fat_slices: i.fat_slices.clone(),
            sections: i.sections.len(),
            segments: i.segments.len(),
            symbols: i.symbols.len(),
            functions: self.functions.len(),
            imports: i.imports.len(),
            exports: i.exports.len(),
            strings: self.strings.len(),
            xrefs: self.by_to.len(),
            libraries: i.libraries.iter().take(256).cloned().collect(),
            protections: i.protections.clone(),
            selected_slice: i.selected_slice,
            notes: self.notes.clone(),
        }
    }

    /// Whether `addr` lies in the image.
    #[must_use]
    pub fn is_mapped(&self, addr: u64) -> bool {
        self.image.is_mapped(addr)
    }

    fn view<'a>(&'a self, project: &'a Project) -> View<'a> {
        View { bin: self, project }
    }

    /// The name shown for `addr`: the user's, else the function's, import's or symbol's,
    /// else `FUN_<addr>` for a function start or `LAB_<addr>` for a jump target.
    #[must_use]
    pub fn name_of(&self, project: &Project, addr: u64) -> Option<String> {
        self.view(project).name(addr)
    }

    /// The function name shown for `start` (`FUN_<addr>` when it has none).
    #[must_use]
    pub fn function_name(&self, project: &Project, start: u64) -> String {
        self.name_of(project, start)
            .unwrap_or_else(|| format!("FUN_{start:x}"))
    }

    fn info(&self, project: &Project, f: &Function) -> FunctionInfo {
        FunctionInfo {
            addr: f.start,
            name: self.function_name(project, f.start),
            size: f.end.saturating_sub(f.start),
            blocks: f.blocks.len(),
            instructions: f.insns.len(),
            source: f.source,
            thunk: f.thunk_of.is_some(),
            named_by: self.view(project).name_source(f.start),
        }
    }

    /// Functions whose name or address contains `filter` (any case), by address.
    pub fn functions(
        &self,
        project: &Project,
        filter: Option<&str>,
        q: PagedReQuery,
    ) -> Result<PagedReResult<FunctionInfo>, ReError> {
        let q = q.validate()?;
        let needle = filter
            .map(|f| f.trim().to_ascii_lowercase())
            .filter(|f| !f.is_empty());
        if needle
            .as_ref()
            .is_some_and(|n| n.len() > MAX_RE_SEARCH_TEXT)
        {
            return Err(ReError::InvalidQuery(format!(
                "the filter is longer than {MAX_RE_SEARCH_TEXT} bytes"
            )));
        }
        let matches = |f: &Function| -> bool {
            let Some(n) = &needle else { return true };
            let hex = format!("{:x}", f.start);
            let name = self.function_name(project, f.start).to_ascii_lowercase();
            name.contains(n.as_str()) || hex.contains(n.trim_start_matches("0x"))
        };
        let mut total = 0usize;
        let mut items = Vec::new();
        for f in self.functions.iter().filter(|f| matches(f)) {
            if total >= q.offset && items.len() < q.limit {
                items.push(self.info(project, f));
            }
            total += 1;
        }
        Ok(PagedReResult {
            total,
            offset: q.offset,
            limit: q.limit,
            has_more: q.offset.saturating_add(items.len()) < total,
            items,
            binary_blake3: self.blake3.clone(),
        })
    }

    fn function_starting(&self, addr: u64) -> Option<&Function> {
        self.functions
            .binary_search_by_key(&addr, |f| f.start)
            .ok()
            .and_then(|i| self.functions.get(i))
    }

    /// The function that starts at `addr`, else one whose instructions include `addr`.
    #[must_use]
    fn function_containing(&self, addr: u64) -> Option<&Function> {
        if let Some(f) = self.function_starting(addr) {
            return Some(f);
        }
        let upto = self.functions.partition_point(|f| f.start <= addr);
        self.functions[..upto].iter().rev().take(512).find(|f| {
            addr < f.end
                && f.insns
                    .binary_search_by(|d| {
                        if d.addr.saturating_add(u64::from(d.len)) <= addr {
                            std::cmp::Ordering::Less
                        } else if d.addr > addr {
                            std::cmp::Ordering::Greater
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .is_ok()
        })
    }

    /// The start of the function holding `addr`.
    #[must_use]
    pub fn function_of(&self, addr: u64) -> Option<u64> {
        self.function_containing(addr).map(|f| f.start)
    }

    fn need_function(&self, addr: u64) -> Result<&Function, ReError> {
        self.function_containing(addr)
            .ok_or_else(|| ReError::NotFound(format!("no function holds {addr:#x}")))
    }

    /// The blocks and control-flow edges of the function holding `addr`.
    pub fn graph(&self, project: &Project, addr: u64) -> Result<FunctionGraph, ReError> {
        let f = self.need_function(addr)?;
        Ok(FunctionGraph {
            function: self.info(project, f),
            blocks: f.blocks.iter().take(MAX_RE_BLOCKS).cloned().collect(),
            blocks_truncated: f.blocks.len() > MAX_RE_BLOCKS,
        })
    }

    fn line(&self, v: &View<'_>, d: &disasm::Decoded, label_starts: &BTreeSet<u64>) -> ListingLine {
        let raw = self
            .image
            .bytes_at(&self.file, d.addr, usize::from(d.len))
            .unwrap_or(&[]);
        let (mnemonic, operands) = self
            .image
            .bytes_at(&self.file, d.addr, disasm::MAX_INSN_BYTES)
            .and_then(|b| disasm::format(self.image.arch, b, d.addr))
            .unwrap_or_else(|| ("??".to_string(), String::new()));
        let operands = decompile::resolve_operands(&operands, d, v, false);
        let label = if self.function_starting(d.addr).is_some() {
            Some(self.function_name(v.project, d.addr))
        } else if label_starts.contains(&d.addr) || v.project.names.contains_key(&d.addr) {
            Some(
                v.name(d.addr)
                    .unwrap_or_else(|| format!("LAB_{:x}", d.addr)),
            )
        } else {
            None
        };
        let auto_comment = d
            .data
            .or(d
                .imm
                .filter(|&a| self.image.is_mapped(a) && !self.image.is_code(a)))
            .and_then(|a| {
                v.literal(a)
                    .or_else(|| v.name(a).map(|n| format!("-> {n}")))
            });
        ListingLine {
            addr: d.addr,
            size: d.len,
            file_offset: self.file_offset_of(d.addr),
            bytes: hex_bytes(raw),
            mnemonic,
            operands,
            label,
            comment: v.project.comments.get(&d.addr).cloned(),
            auto_comment,
            target: d.target,
            data: d.data,
        }
    }

    /// The listing of the function holding `addr`, in address order.
    pub fn disassemble_function(
        &self,
        project: &Project,
        addr: u64,
        q: PagedReQuery,
    ) -> Result<PagedReResult<ListingLine>, ReError> {
        let q = q.validate()?;
        let f = self.need_function(addr)?;
        let v = self.view(project);
        let labels: BTreeSet<u64> = f
            .blocks
            .iter()
            .map(|b| b.start)
            .filter(|&s| self.is_jump_target(s))
            .collect();
        let total = f.insns.len();
        let start = q.offset.min(total);
        let end = start.saturating_add(q.limit).min(total);
        let items = f.insns[start..end]
            .iter()
            .map(|d| self.line(&v, d, &labels))
            .collect();
        Ok(PagedReResult {
            total,
            offset: q.offset,
            limit: q.limit,
            has_more: end < total,
            items,
            binary_blake3: self.blake3.clone(),
        })
    }

    fn is_jump_target(&self, addr: u64) -> bool {
        self.refs_to(addr).any(|x| x.kind == XrefKind::Jump)
    }

    /// References to `addr`, in source order.
    fn refs_to(&self, addr: u64) -> impl Iterator<Item = &Xref> {
        let i = self
            .by_to
            .partition_point(|&k| self.by_from[k as usize].to < addr);
        self.by_to[i..]
            .iter()
            .map(|&k| &self.by_from[k as usize])
            .take_while(move |x| x.to == addr)
    }

    /// A linear listing of `len` bytes from `addr` (at most [`MAX_RE_RANGE_BYTES`]). Bytes
    /// that do not decode are listed as `.byte`.
    pub fn disassemble_range(
        &self,
        project: &Project,
        addr: u64,
        len: u64,
        q: PagedReQuery,
    ) -> Result<PagedReResult<ListingLine>, ReError> {
        let q = q.validate()?;
        if len == 0 || len > MAX_RE_RANGE_BYTES {
            return Err(ReError::InvalidQuery(format!(
                "length must be 1 to {MAX_RE_RANGE_BYTES} bytes"
            )));
        }
        if !self.image.arch.disassembles() {
            return Err(ReError::Unsupported(format!(
                "no disassembler for {}",
                self.image.machine
            )));
        }
        let bytes = self
            .image
            .bytes_at(&self.file, addr, usize::try_from(len).unwrap_or(0))
            .ok_or_else(|| {
                ReError::NotFound(format!("{addr:#x} is not backed by bytes in the file"))
            })?;
        let v = self.view(project);
        let mut dec = Decoder::new(self.image.arch);
        let step = if self.image.arch == Arch::Aarch64 {
            4
        } else {
            1
        };
        let mut lines = Vec::new();
        let mut off = 0usize;
        let labels = BTreeSet::new();
        while off < bytes.len() {
            let Some(a) = addr.checked_add(off as u64) else {
                break;
            };
            let rest = &bytes[off..];
            match dec.decode(rest, a) {
                Some(d) if usize::from(d.len) <= rest.len() => {
                    lines.push(self.line(&v, &d, &labels));
                    off += usize::from(d.len);
                    if d.flow.ends_block() {
                        dec.reset();
                    }
                }
                _ => {
                    let n = step.min(rest.len());
                    lines.push(ListingLine {
                        addr: a,
                        size: u8::try_from(n).unwrap_or(u8::MAX),
                        file_offset: self.file_offset_of(a),
                        bytes: hex_bytes(&rest[..n]),
                        mnemonic: ".byte".to_string(),
                        operands: rest[..n]
                            .iter()
                            .map(|b| format!("{b:#04x}"))
                            .collect::<Vec<_>>()
                            .join(", "),
                        label: None,
                        comment: project.comments.get(&a).cloned(),
                        auto_comment: None,
                        target: None,
                        data: None,
                    });
                    off += n;
                    dec.reset();
                }
            }
        }
        page_vec(lines, q, &self.blake3)
    }

    /// The pseudo-C of the function holding `addr`, all lines (capped by the decompiler).
    pub fn decompile_lines(&self, project: &Project, addr: u64) -> Result<Vec<String>, ReError> {
        let f = self.need_function(addr)?;
        let name = self.function_name(project, f.start);
        decompile::decompile(self.image.arch, f, &name, &self.view(project))
    }

    fn decompile_traced(
        &self,
        project: &Project,
        addr: u64,
    ) -> Result<(&Function, decompile::Decompiled), ReError> {
        let f = self.need_function(addr)?;
        let name = self.function_name(project, f.start);
        let d = decompile::decompile_traced(self.image.arch, f, &name, &self.view(project))?;
        Ok((f, d))
    }

    /// The pseudo-C of the function holding `addr`, paged by line.
    pub fn decompile(
        &self,
        project: &Project,
        addr: u64,
        q: PagedReQuery,
    ) -> Result<PagedReResult<String>, ReError> {
        let q = q.validate()?;
        page_vec(self.decompile_lines(project, addr)?, q, &self.blake3)
    }

    fn xref_info(&self, v: &View<'_>, x: &Xref) -> XrefInfo {
        let from_function = self.function_of(x.from);
        XrefInfo {
            from: x.from,
            to: x.to,
            kind: x.kind,
            from_function,
            from_name: from_function.map(|f| self.function_name(v.project, f)),
            to_name: v.name(x.to),
        }
    }

    /// References to `addr`.
    pub fn xrefs_to(
        &self,
        project: &Project,
        addr: u64,
        q: PagedReQuery,
    ) -> Result<PagedReResult<XrefInfo>, ReError> {
        let q = q.validate()?;
        let all: Vec<&Xref> = self.refs_to(addr).collect();
        let v = self.view(project);
        page_mapped(&all, q, &self.blake3, |x| self.xref_info(&v, x))
    }

    /// References made by the instruction at `addr`, or by every instruction of the function
    /// that starts at `addr`.
    pub fn xrefs_from(
        &self,
        project: &Project,
        addr: u64,
        q: PagedReQuery,
    ) -> Result<PagedReResult<XrefInfo>, ReError> {
        let q = q.validate()?;
        let all: Vec<&Xref> = if let Some(f) = self.function_starting(addr) {
            f.insns
                .iter()
                .flat_map(|d| {
                    let i = self.by_from.partition_point(|x| x.from < d.addr);
                    self.by_from[i..]
                        .iter()
                        .take_while(move |x| x.from == d.addr)
                })
                .collect()
        } else {
            let i = self.by_from.partition_point(|x| x.from < addr);
            self.by_from[i..]
                .iter()
                .take_while(|x| x.from == addr)
                .collect()
        };
        let v = self.view(project);
        page_mapped(&all, q, &self.blake3, |x| self.xref_info(&v, x))
    }

    /// Strings containing `filter` (any case), by address.
    pub fn strings(
        &self,
        filter: Option<&str>,
        q: PagedReQuery,
    ) -> Result<PagedReResult<StringInfo>, ReError> {
        let q = q.validate()?;
        let needle = text_needle(filter)?;
        let all: Vec<&ReString> = self
            .strings
            .iter()
            .filter(|s| {
                needle
                    .as_ref()
                    .is_none_or(|n| s.value.to_ascii_lowercase().contains(n.as_str()))
            })
            .collect();
        page_mapped(&all, q, &self.blake3, |s| StringInfo {
            addr: s.addr,
            len: s.len,
            utf16: s.utf16,
            value: s.value.clone(),
            xrefs: self.count_to(s.addr),
        })
    }

    fn count_to(&self, addr: u64) -> usize {
        self.refs_to(addr).count()
    }

    pub fn imports(&self, q: PagedReQuery) -> Result<PagedReResult<Import>, ReError> {
        page_slice(&self.image.imports, q, &self.blake3)
    }

    pub fn exports(&self, q: PagedReQuery) -> Result<PagedReResult<Export>, ReError> {
        page_slice(&self.image.exports, q, &self.blake3)
    }

    pub fn sections(&self, q: PagedReQuery) -> Result<PagedReResult<Section>, ReError> {
        page_slice(&self.image.sections, q, &self.blake3)
    }

    /// Every defined symbol, in the order the container lists them.
    #[must_use]
    pub fn symbol_table(&self) -> &[Symbol] {
        &self.image.symbols
    }

    /// Every import.
    #[must_use]
    pub fn import_table(&self) -> &[Import] {
        &self.image.imports
    }

    /// Every export.
    #[must_use]
    pub fn export_table(&self) -> &[Export] {
        &self.image.exports
    }

    /// Every string found, by address.
    #[must_use]
    pub fn string_table(&self) -> &[ReString] {
        &self.strings
    }

    /// How many references point at `addr`.
    #[must_use]
    pub fn reference_count(&self, addr: u64) -> usize {
        self.count_to(addr)
    }

    /// The Mach-O code signature, when the file has one this tool could read. Read, never
    /// verified.
    #[must_use]
    pub fn signature(&self) -> Option<&Signature> {
        self.image.signature.as_ref()
    }

    /// The Shannon entropy of each section's file bytes, in thousandths of a bit per byte
    /// (8000 is random), in the order of [`Self::sections`].
    #[must_use]
    pub fn section_entropy(&self) -> &[u32] {
        &self.section_entropy
    }

    /// The same for each segment, in the order of [`Self::segments`].
    #[must_use]
    pub fn segment_entropy(&self) -> &[u32] {
        &self.segment_entropy
    }

    /// The entropy, in the same unit, of up to [`MAX_RE_ENTROPY_BLOCKS`] equal blocks of the
    /// whole file.
    #[must_use]
    pub fn entropy_map(&self) -> &[u16] {
        &self.entropy_map
    }

    /// The whole file's length (a fat file's other slices included).
    #[must_use]
    pub fn file_len(&self) -> u64 {
        self.file.len() as u64
    }

    /// Where the analysed slice starts in the file: add it to a section's or segment's
    /// `file_offset` (which counts from the slice) to get a file offset.
    #[must_use]
    pub fn slice_start(&self) -> u64 {
        self.image.slice_start as u64
    }

    /// The file offset of the byte at `addr`, when the file backs it.
    #[must_use]
    pub fn file_offset_of(&self, addr: u64) -> Option<u64> {
        self.image
            .file_offset_of(addr)
            .map(|(off, _)| off + self.image.slice_start as u64)
    }

    /// The file's bytes from `offset`, at most `len`, borrowed: shorter at the end of the
    /// file and empty past it.
    #[must_use]
    pub fn file_bytes(&self, offset: u64, len: usize) -> &[u8] {
        let Ok(start) = usize::try_from(offset) else {
            return &[];
        };
        let Some(rest) = self.file.get(start..) else {
            return &[];
        };
        &rest[..rest.len().min(len)]
    }

    pub fn segments(&self, q: PagedReQuery) -> Result<PagedReResult<Segment>, ReError> {
        page_slice(&self.image.segments, q, &self.blake3)
    }

    /// Search the image. At most [`MAX_RE_SEARCH_HITS`] hits are collected.
    pub fn search(
        &self,
        project: &Project,
        kind: SearchKind,
        pattern: &str,
        q: PagedReQuery,
    ) -> Result<PagedReResult<SearchHit>, ReError> {
        let q = q.validate()?;
        let mut hits = Vec::new();
        match kind {
            SearchKind::Bytes => {
                let pat = parse_byte_pattern(pattern)?;
                let regions: Vec<(u64, u64)> = if self.image.segments.is_empty() {
                    self.image
                        .sections
                        .iter()
                        .map(|s| (s.addr, s.file_size))
                        .collect()
                } else {
                    self.image
                        .segments
                        .iter()
                        .map(|s| (s.addr, s.file_size))
                        .collect()
                };
                'outer: for (addr, size) in regions {
                    let Some(bytes) =
                        self.image
                            .bytes_at(&self.file, addr, usize::try_from(size).unwrap_or(0))
                    else {
                        continue;
                    };
                    if bytes.len() < pat.len() {
                        continue;
                    }
                    for i in 0..=bytes.len() - pat.len() {
                        if pat
                            .iter()
                            .zip(&bytes[i..])
                            .all(|(p, b)| p.is_none_or(|p| p == *b))
                        {
                            let Some(a) = addr.checked_add(i as u64) else {
                                break;
                            };
                            hits.push(SearchHit {
                                addr: a,
                                text: hex_bytes(&bytes[i..i + pat.len()]),
                                function: self.function_of(a),
                            });
                            if hits.len() >= MAX_RE_SEARCH_HITS {
                                break 'outer;
                            }
                        }
                    }
                }
            }
            SearchKind::String => {
                let n = text_needle(Some(pattern))?
                    .ok_or_else(|| ReError::InvalidQuery("the search text is empty".to_string()))?;
                for s in &self.strings {
                    if s.value.to_ascii_lowercase().contains(n.as_str()) {
                        hits.push(SearchHit {
                            addr: s.addr,
                            text: s.value.clone(),
                            function: None,
                        });
                        if hits.len() >= MAX_RE_SEARCH_HITS {
                            break;
                        }
                    }
                }
            }
            SearchKind::Instruction => {
                let n = text_needle(Some(pattern))?
                    .ok_or_else(|| ReError::InvalidQuery("the search text is empty".to_string()))?;
                let v = self.view(project);
                let mut seen = BTreeSet::new();
                'funcs: for f in &self.functions {
                    for d in &f.insns {
                        if !seen.insert(d.addr) {
                            continue;
                        }
                        let Some((m, o)) = self
                            .image
                            .bytes_at(&self.file, d.addr, disasm::MAX_INSN_BYTES)
                            .and_then(|b| disasm::format(self.image.arch, b, d.addr))
                        else {
                            continue;
                        };
                        let text = format!("{m} {}", decompile::resolve_operands(&o, d, &v, false));
                        if text.to_ascii_lowercase().contains(n.as_str()) {
                            hits.push(SearchHit {
                                addr: d.addr,
                                text: text.trim_end().to_string(),
                                function: Some(f.start),
                            });
                            if hits.len() >= MAX_RE_SEARCH_HITS {
                                break 'funcs;
                            }
                        }
                    }
                }
                hits.sort_by_key(|h| h.addr);
            }
        }
        page_vec(hits, q, &self.blake3)
    }
}

struct View<'a> {
    bin: &'a Binary,
    project: &'a Project,
}

impl View<'_> {
    /// The name of `addr` and where it comes from.
    fn named(&self, addr: u64) -> Option<(String, NameSource)> {
        if let Some(n) = self.project.names.get(&addr) {
            return Some((n.clone(), NameSource::User));
        }
        let b = self.bin;
        if let Some(f) = b.function_starting(addr)
            && let Some(i) = f.thunk_of
            && let Some(imp) = b.image.imports.get(i)
        {
            return Some((imp.name.clone(), NameSource::Import));
        }
        if let Some(imp) = b
            .stub_names
            .get(&addr)
            .and_then(|&i| b.image.imports.get(i))
        {
            return Some((imp.name.clone(), NameSource::Import));
        }
        if let Some(s) = b.symbol_names.get(&addr) {
            return Some((s.clone(), NameSource::SymbolTable));
        }
        if let Some(imp) = b
            .slot_names
            .get(&addr)
            .and_then(|&i| b.image.imports.get(i))
        {
            return Some((format!("__imp_{}", imp.name), NameSource::Import));
        }
        if b.function_starting(addr).is_some() {
            return Some((format!("FUN_{addr:x}"), NameSource::Heuristic));
        }
        b.is_jump_target(addr)
            .then(|| (format!("LAB_{addr:x}"), NameSource::Heuristic))
    }

    fn name_source(&self, addr: u64) -> NameSource {
        self.named(addr)
            .map_or(NameSource::Heuristic, |(_, source)| source)
    }
}

impl Resolve for View<'_> {
    fn name(&self, addr: u64) -> Option<String> {
        self.named(addr).map(|(name, _)| name)
    }

    fn literal(&self, addr: u64) -> Option<String> {
        let i = self
            .bin
            .strings
            .binary_search_by_key(&addr, |s| s.addr)
            .ok()?;
        let s = self.bin.strings.get(i)?;
        Some(c_literal(&s.value, s.utf16))
    }

    fn bytes(&self, addr: u64) -> Option<&[u8]> {
        self.bin
            .image
            .bytes_at(&self.bin.file, addr, disasm::MAX_INSN_BYTES)
    }
}

fn c_literal(value: &str, utf16: bool) -> String {
    let mut out = String::with_capacity(value.len() + 3);
    if utf16 {
        out.push('L');
    }
    out.push('"');
    for c in value.chars().take(120) {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    if value.chars().count() > 120 {
        out.push_str("...");
    }
    out.push('"');
    out
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn text_needle(filter: Option<&str>) -> Result<Option<String>, ReError> {
    let n = filter
        .map(|f| f.trim().to_ascii_lowercase())
        .filter(|f| !f.is_empty());
    if n.as_ref().is_some_and(|n| n.len() > MAX_RE_SEARCH_TEXT) {
        return Err(ReError::InvalidQuery(format!(
            "the search text is longer than {MAX_RE_SEARCH_TEXT} bytes"
        )));
    }
    Ok(n)
}

/// Parse `48 8b ?? 05` (spaces optional) into bytes with wildcards.
pub fn parse_byte_pattern(p: &str) -> Result<Vec<Option<u8>>, ReError> {
    let compact: String = p.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() || !compact.len().is_multiple_of(2) {
        return Err(ReError::InvalidQuery(
            "a byte pattern is pairs of hex digits or ??, like 48 8b ?? 05".to_string(),
        ));
    }
    let n = compact.len() / 2;
    if n > MAX_RE_PATTERN_BYTES {
        return Err(ReError::InvalidQuery(format!(
            "a byte pattern is at most {MAX_RE_PATTERN_BYTES} bytes"
        )));
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let pair = &compact[i * 2..i * 2 + 2];
        if pair == "??" {
            out.push(None);
        } else {
            out.push(Some(u8::from_str_radix(pair, 16).map_err(|_| {
                ReError::InvalidQuery(format!("'{pair}' is not a hex byte or ??"))
            })?));
        }
    }
    if out.iter().all(Option::is_none) {
        return Err(ReError::InvalidQuery(
            "a byte pattern needs at least one fixed byte".to_string(),
        ));
    }
    Ok(out)
}

fn page_vec<T>(
    mut items: Vec<T>,
    q: PagedReQuery,
    blake3: &str,
) -> Result<PagedReResult<T>, ReError> {
    let q = q.validate()?;
    let total = items.len();
    let start = q.offset.min(total);
    let end = start.saturating_add(q.limit).min(total);
    items.truncate(end);
    let items: Vec<T> = items.drain(start..).collect();
    Ok(PagedReResult {
        total,
        offset: q.offset,
        limit: q.limit,
        has_more: end < total,
        items,
        binary_blake3: blake3.to_string(),
    })
}

/// Entropy of `bytes` in thousandths of a bit per byte.
fn entropy_milli(bytes: &[u8]) -> u32 {
    (crate::static_re::shannon_entropy(bytes) * 1000.0).round() as u32
}

/// The entropy of up to [`MAX_RE_ENTROPY_BLOCKS`] equal blocks of `file`, at least 1 KiB each.
fn entropy_blocks(file: &[u8]) -> Vec<u16> {
    if file.is_empty() {
        return Vec::new();
    }
    let size = file.len().div_ceil(MAX_RE_ENTROPY_BLOCKS).max(1024);
    file.chunks(size)
        .map(|c| u16::try_from(entropy_milli(c)).unwrap_or(u16::MAX))
        .collect()
}

fn page_slice<T: Clone>(
    all: &[T],
    q: PagedReQuery,
    blake3: &str,
) -> Result<PagedReResult<T>, ReError> {
    let q = q.validate()?;
    let total = all.len();
    let start = q.offset.min(total);
    let end = start.saturating_add(q.limit).min(total);
    Ok(PagedReResult {
        total,
        offset: q.offset,
        limit: q.limit,
        has_more: end < total,
        items: all[start..end].to_vec(),
        binary_blake3: blake3.to_string(),
    })
}

fn page_mapped<S, T>(
    all: &[S],
    q: PagedReQuery,
    blake3: &str,
    f: impl Fn(&S) -> T,
) -> Result<PagedReResult<T>, ReError> {
    let total = all.len();
    let start = q.offset.min(total);
    let end = start.saturating_add(q.limit).min(total);
    Ok(PagedReResult {
        total,
        offset: q.offset,
        limit: q.limit,
        has_more: end < total,
        items: all[start..end].iter().map(f).collect(),
        binary_blake3: blake3.to_string(),
    })
}

#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod tests;
