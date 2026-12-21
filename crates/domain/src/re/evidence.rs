//! What a reverse-engineering answer says about itself: whether it is complete, which of its
//! facts are read from the file and which are inferred, where each name comes from, and which
//! instruction (address, size, bytes, file offset) each line of pseudo-C comes from.
//!
//! Addresses, sizes, bytes and file offsets are read from the file. The structure of the
//! pseudo-C, its expressions and every heuristic name are inferred.

use serde::{Deserialize, Serialize};

use super::analysis::Function;
use super::{Binary, FunctionInfo, Project, ReError, hex_bytes};
use crate::static_re::{PagedReQuery, PagedReResult};

/// Whether an answer covers everything the question asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    Partial,
}

/// Completeness with the reasons for `Partial`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub status: Completeness,
    pub partial_reasons: Vec<String>,
}

impl Status {
    /// Complete when `reasons` is empty, else partial because of them.
    #[must_use]
    pub fn from_reasons(reasons: Vec<String>) -> Self {
        Self {
            status: if reasons.is_empty() {
                Completeness::Complete
            } else {
                Completeness::Partial
            },
            partial_reasons: reasons,
        }
    }

    /// This status with more reasons (partial if any are added).
    #[must_use]
    pub fn with(mut self, more: impl IntoIterator<Item = String>) -> Self {
        for r in more {
            if !self.partial_reasons.contains(&r) {
                self.partial_reasons.push(r);
            }
        }
        Self::from_reasons(self.partial_reasons)
    }

    #[must_use]
    pub fn is_partial(&self) -> bool {
        self.status == Completeness::Partial
    }
}

/// The note an empty answer carries: nothing found is not proof that nothing exists.
#[must_use]
pub fn absence_note(status: &Status) -> String {
    let mut note = String::from(
        "An empty result is not proof of absence: it means this analysis found nothing, not \
         that the binary has nothing.",
    );
    if status.is_partial() {
        note.push_str(" This analysis is partial: ");
        note.push_str(&status.partial_reasons.join("; "));
        note.push('.');
    }
    note
}

/// Where a name comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    /// The user named it (`re_rename`).
    User,
    /// An import's name, through its stub or slot.
    Import,
    /// The binary's symbol table.
    SymbolTable,
    /// Made up from the address (`FUN_<addr>`, `LAB_<addr>`) or absent.
    Heuristic,
}

/// An instruction as the file holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsnCite {
    pub addr: u64,
    pub size: u8,
    /// Lowercase hex, space-separated.
    pub bytes: String,
    pub file_offset: Option<u64>,
    /// Mnemonic and operands, with names resolved.
    pub text: String,
}

/// One line of pseudo-C and the instruction it comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceLine {
    pub text: String,
    /// The lowest instruction address the line is built from; `None` for braces, labels and
    /// the signature, which are no instruction's text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<u64>,
    /// `lowest_cited_instruction` when the line is built from several instructions: the
    /// citation is the lowest of them, not all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_is: Option<String>,
}

/// A function's pseudo-C with its evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecompileEvidence {
    pub function: FunctionInfo,
    #[serde(flatten)]
    pub status: Status,
    /// Conventions and omissions the pseudo-C rests on.
    pub assumes: Vec<String>,
    /// What is inferred and not read from the file.
    pub inferred: Vec<String>,
    /// What is read from the file.
    pub observed: Vec<String>,
    /// The pseudo-C lines of the page, as text.
    pub lines: PagedReResult<String>,
    /// What each line of `lines.items` is read from, in the same order and of the same length.
    pub evidence: Vec<EvidenceLine>,
}

const ASSUMES: [&str; 3] = [
    "no types, variables or call arguments are recovered: registers keep their machine names",
    "a condition is built from the nearest flag-setting instruction in the same block",
    "instructions without a translation are printed as __asm",
];

impl Binary {
    /// What limits every answer from this binary: functions or references the analysis did
    /// not reach, and an instruction set it cannot read.
    #[must_use]
    pub fn status(&self) -> Status {
        Status::from_reasons(self.coverage.clone())
    }

    /// An instruction as the file holds it.
    pub(super) fn cite(&self, project: &Project, d: &super::disasm::Decoded) -> InsnCite {
        let v = self.view(project);
        let l = self.line(&v, d, &std::collections::BTreeSet::new());
        InsnCite {
            addr: l.addr,
            size: l.size,
            bytes: l.bytes,
            file_offset: l.file_offset,
            text: if l.operands.is_empty() {
                l.mnemonic
            } else {
                format!("{} {}", l.mnemonic, l.operands)
            },
        }
    }

    /// The instruction of `f` that starts at `addr`.
    pub(super) fn insn_at(f: &Function, addr: u64) -> Option<&super::disasm::Decoded> {
        f.insns
            .binary_search_by_key(&addr, |d| d.addr)
            .ok()
            .and_then(|i| f.insns.get(i))
    }

    /// The instruction that starts at `addr`, and the start of the function holding it.
    #[must_use]
    pub fn instruction_at(&self, project: &Project, addr: u64) -> Option<(InsnCite, u64)> {
        let f = self.function_containing(addr)?;
        let d = Self::insn_at(f, addr)?;
        Some((self.cite(project, d), f.start))
    }

    /// The instruction that ends at `addr`: the call a return address follows. With it, the
    /// start of the function holding it.
    #[must_use]
    pub fn instruction_before(&self, project: &Project, addr: u64) -> Option<(InsnCite, u64)> {
        let f = self.function_containing(addr.checked_sub(1)?)?;
        let d = f
            .insns
            .iter()
            .find(|d| d.addr.saturating_add(u64::from(d.len)) == addr)?;
        Some((self.cite(project, d), f.start))
    }

    /// The only instruction of the function at `function` whose address, or (with `ending`)
    /// whose end, has the same low twelve bits as `pc`: for a runtime address from a
    /// position-independent run whose load base is not known (it is a multiple of a page).
    /// `None` when no instruction, or more than one, matches.
    #[must_use]
    pub fn instruction_by_page_offset(
        &self,
        project: &Project,
        function: u64,
        pc: u64,
        ending: bool,
    ) -> Option<InsnCite> {
        let f = self.function_starting(function)?;
        let key = |d: &super::disasm::Decoded| {
            let a = if ending {
                d.addr.saturating_add(u64::from(d.len))
            } else {
                d.addr
            };
            a & 0xfff
        };
        let mut hits = f.insns.iter().filter(|d| key(d) == pc & 0xfff);
        let first = hits.next()?;
        hits.next().is_none().then(|| self.cite(project, first))
    }

    /// The address the image's first segment is linked at; the base a module offset from a
    /// position-independent run is added to.
    #[must_use]
    pub fn image_base(&self) -> u64 {
        self.image.base
    }

    /// The function symbol called `name`, with its size, when the symbol table has one.
    #[must_use]
    pub fn function_symbol(&self, name: &str) -> Option<&super::Symbol> {
        self.image
            .symbols
            .iter()
            .find(|s| s.kind == super::SymbolKind::Function && s.size > 0 && s.name == name)
    }

    /// The pseudo-C of the function holding `addr`, each line with the address, size, bytes
    /// and file offset of the instruction it comes from, and what the pseudo-C leaves out.
    pub fn decompile_evidence(
        &self,
        project: &Project,
        addr: u64,
        q: PagedReQuery,
    ) -> Result<DecompileEvidence, ReError> {
        let q = q.validate()?;
        let (f, d) = self.decompile_traced(project, addr)?;
        let total = d.lines.len();
        let start = q.offset.min(total);
        let end = start.saturating_add(q.limit).min(total);
        let evidence: Vec<EvidenceLine> = (start..end)
            .map(|i| {
                let text = d.lines[i].clone();
                let Some(src) = d.sources[i] else {
                    return EvidenceLine {
                        text,
                        addr: None,
                        size: None,
                        bytes: None,
                        file_offset: None,
                        source_is: None,
                    };
                };
                let insn = Self::insn_at(f, src.addr);
                let size = insn.map(|x| x.len);
                let bytes = size
                    .and_then(|n| self.image.bytes_at(&self.file, src.addr, usize::from(n)))
                    .map(hex_bytes);
                EvidenceLine {
                    text,
                    addr: Some(src.addr),
                    size,
                    bytes,
                    file_offset: self.file_offset_of(src.addr),
                    source_is: src.merged.then(|| "lowest_cited_instruction".to_string()),
                }
            })
            .collect();
        let status = self.status().with(d.partial_reasons);
        Ok(DecompileEvidence {
            function: self.info(project, f),
            status,
            assumes: ASSUMES.iter().map(|s| (*s).to_string()).collect(),
            inferred: ["pseudocode_structure", "expressions", "heuristic_names"]
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            observed: ["addr", "size", "bytes", "file_offset"]
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            lines: PagedReResult {
                total,
                offset: q.offset,
                limit: q.limit,
                has_more: end < total,
                items: evidence.iter().map(|l| l.text.clone()).collect(),
                binary_blake3: self.blake3.clone(),
            },
            evidence,
        })
    }
}
