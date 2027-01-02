//! Evidence by address: the place in a binary a finding cites, and whether the text quoted
//! from it stands there.

use std::fmt;
use std::path::{Component, Path};

use thiserror::Error;

use super::disasm::MAX_INSN_BYTES;
use super::{Binary, Project, c_literal};
use crate::masked::{Mask, Masked};
use crate::static_re::{PagedReQuery, sanitize_re_text};

/// Fewest characters a quote has, white space aside: less is found almost anywhere.
pub const MIN_QUOTE_CHARS: usize = 6;
/// Fewest characters of a quote that is looked for in a whole function's pseudo-C.
pub const MIN_PSEUDO_C_QUOTE_CHARS: usize = 12;
/// Longest quote accepted.
pub const MAX_QUOTE_CHARS: usize = 500;
/// Fewest bytes of a quote written as hex pairs.
pub const MIN_QUOTE_BYTES: usize = 4;
/// Most instructions one quote runs over.
const QUOTE_INSTRUCTIONS: usize = 32;
/// Most bytes of what really stands at an address a refusal shows.
const SHOWN_BYTES: usize = 160;

const PREFIX: &str = "binary:";
const HASH_MARK: &str = "#blake3=";

/// Where in a binary a finding is. Its text, `binary:<file>@0x<address>#blake3=<hash>`, is the
/// finding's asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryPlace {
    /// Path of the file in the workspace.
    pub file: String,
    /// BLAKE3 of the file, 64 lowercase hex digits.
    pub blake3: String,
    pub address: u64,
}

impl BinaryPlace {
    /// The place `asset` names; `None` for any other asset.
    #[must_use]
    pub fn parse(asset: &str) -> Option<Self> {
        let (place, blake3) = asset.strip_prefix(PREFIX)?.rsplit_once(HASH_MARK)?;
        let (file, address) = place.rsplit_once("@0x")?;
        // A finding can come from elsewhere: its path must not lead out of the workspace.
        let inside = Path::new(file)
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
        if file.is_empty() || !inside || !is_blake3(blake3) {
            return None;
        }
        Some(Self {
            file: file.to_string(),
            blake3: blake3.to_string(),
            address: u64::from_str_radix(address, 16).ok()?,
        })
    }

    /// The file and the address, without the hash and without words of any language.
    #[must_use]
    pub fn label(&self) -> String {
        format!("{} @ {:#x}", self.file, self.address)
    }
}

impl fmt::Display for BinaryPlace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PREFIX}{}@{:#x}{HASH_MARK}{}",
            self.file, self.address, self.blake3
        )
    }
}

/// Whether `hash` is written as [`super::content_hash`] writes one.
#[must_use]
pub fn is_blake3(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Why a quote is not evidence for an address.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QuoteError {
    #[error("the quote needs at least {MIN_QUOTE_CHARS} characters, white space aside")]
    TooShort,
    #[error("the quote is longer than {MAX_QUOTE_CHARS} characters")]
    TooLong,
    #[error("{0:#x} is not mapped in this file")]
    Unmapped(u64),
    #[error(
        "the quote does not stand at {address:#x}: {found}. Quote the instructions from that \
         address on, the string that starts there, at least {MIN_QUOTE_BYTES} bytes from there as \
         hex pairs, or at least {MIN_PSEUDO_C_QUOTE_CHARS} characters of the body of the pseudo-C \
         of the function that starts there. Names and comments added with re_rename and \
         re_comment do not count"
    )]
    NotThere { address: u64, found: String },
}

fn folded(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn shown(text: &str, mask: Mask<'_>) -> String {
    let text = Masked::new(text, mask);
    let head = text.cut(SHOWN_BYTES);
    let more = if head.len() < text.len() { "…" } else { "" };
    format!("{head}{more}")
}

/// The bytes `quote` writes as hex pairs; `None` when it is anything else, or too short.
fn hex_quote(quote: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = quote.bytes().filter(|b| *b != b' ').collect();
    let (pairs, rest) = digits.as_chunks::<2>();
    if pairs.len() < MIN_QUOTE_BYTES || !rest.is_empty() {
        return None;
    }
    let digit = |b: u8| char::from(b).to_digit(16);
    pairs
        .iter()
        .map(|&[high, low]| u8::try_from(digit(high)? * 16 + digit(low)?).ok())
        .collect()
}

impl Binary {
    /// Checks that `quote` stands at `address`, white space aside, and returns it folded to
    /// one line. It may be the disassembly from `address` on, the string that starts there, the
    /// bytes from there on as hex pairs, or part of the body of the pseudo-C of the function that
    /// starts there. Only names the file itself gives count, so nobody can name a place to make a
    /// quote true. `mask` hides secrets as the reader's tools do: a quote of what they showed
    /// counts too, and a refusal shows nothing else.
    ///
    /// # Errors
    /// The quote is too short or too long, or it does not stand there.
    pub fn check_quote(
        &self,
        address: u64,
        quote: &str,
        mask: Mask<'_>,
    ) -> Result<String, QuoteError> {
        let quote = folded(&sanitize_re_text(&quote.replace(['\n', '\r', '\t'], " ")));
        let chars = quote.chars().filter(|c| *c != ' ').count();
        if chars < MIN_QUOTE_CHARS {
            return Err(QuoteError::TooShort);
        }
        if quote.chars().count() > MAX_QUOTE_CHARS {
            return Err(QuoteError::TooLong);
        }
        if !self.is_mapped(address) {
            return Err(QuoteError::Unmapped(address));
        }
        let unnamed = Project::new(self.blake3());
        let mut found = None;

        let string = self
            .string_table()
            .binary_search_by_key(&address, |s| s.addr)
            .ok()
            .and_then(|i| self.string_table().get(i));
        if let Some(s) = string {
            let value = folded(&s.value);
            // As it is, or as the pseudo-C writes it, with or without the opening mark.
            let literal = folded(&c_literal(&s.value, s.utf16));
            let body = literal.split_once('"').map_or("", |(_, body)| body);
            if [value.as_str(), literal.as_str(), body]
                .iter()
                .any(|text| text.starts_with(&quote) || folded(&mask(text)).starts_with(&quote))
            {
                return Ok(quote);
            }
            found = Some(format!("the string there is \"{}\"", shown(&value, mask)));
        }

        // An address inside an instruction reads as code that never runs.
        let inside = self
            .function_containing(address)
            .is_some_and(|f| f.start != address && f.insns.iter().all(|d| d.addr != address));
        if inside {
            return Err(QuoteError::NotThere {
                address,
                found: found.unwrap_or_else(|| {
                    "it is inside an instruction, not at the start of one".to_string()
                }),
            });
        }

        if let Some(bytes) = hex_quote(&quote)
            && self.image.bytes_at(&self.file, address, bytes.len()) == Some(&bytes[..])
        {
            return Ok(quote);
        }

        let (plain, noted) = self.instructions_from(&unnamed, address);
        if let Some(first) = plain.first() {
            // The quote has to begin in the instruction at the address, not somewhere after it.
            let begins_here = |lines: &[String]| {
                let text = lines.join("\n");
                [mask(&text), text].iter().any(|text| {
                    let head = text.find('\n').unwrap_or(text.len());
                    let at = text.replace('\n', " ").find(&quote);
                    at.is_some_and(|at| at < head)
                })
            };
            if begins_here(&plain) || begins_here(&noted) {
                return Ok(quote);
            }
            found.get_or_insert_with(|| {
                if self.hold_secrets(&[(address, MAX_INSN_BYTES)], mask) == [true] {
                    "the bytes there are a secret, which is not shown".to_string()
                } else {
                    format!("the instruction there is `{}`", shown(first, mask))
                }
            });
        }

        if chars >= MIN_PSEUDO_C_QUOTE_CHARS
            && self.function_starting(address).is_some()
            && let Ok(lines) = self.decompile_lines(&unnamed, address)
            // The heading and its brace say nothing about what the function does.
            && let Some(body) = lines.get(2..)
        {
            let text = body.join("\n");
            if folded(&text).contains(&quote) || folded(&mask(&text)).contains(&quote) {
                return Ok(quote);
            }
        }
        Err(QuoteError::NotThere {
            address,
            found: found.unwrap_or_else(|| "no instruction or string starts there".to_string()),
        })
    }

    /// The instructions from `address` on, as text: without and with what the address each
    /// refers to holds. They are those of the function there, or, where no function is, what the
    /// bytes read as, as `disassemble_range` lists them. Empty when nothing there can be
    /// disassembled.
    fn instructions_from(&self, project: &Project, address: u64) -> (Vec<String>, Vec<String>) {
        let in_function = self.function_containing(address).and_then(|f| {
            let at = f.insns.iter().position(|d| d.addr == address)?;
            let view = self.view(project);
            let labels = std::collections::BTreeSet::new();
            let insns = f.insns.iter().skip(at).take(QUOTE_INSTRUCTIONS);
            Some(insns.map(|d| self.line(&view, d, &labels)).collect())
        });
        let lines: Vec<_> = in_function.unwrap_or_else(|| {
            let page = PagedReQuery {
                offset: 0,
                limit: QUOTE_INSTRUCTIONS,
            };
            let bytes = (QUOTE_INSTRUCTIONS * MAX_INSN_BYTES) as u64;
            self.disassemble_range(project, address, bytes, page)
                .map_or_else(|_| Vec::new(), |listed| listed.items)
        });
        lines
            .iter()
            .map(|line| {
                let plain = folded(&format!("{} {}", line.mnemonic, line.operands));
                let noted = match &line.auto_comment {
                    Some(note) => folded(&format!("{plain} ; {note}")),
                    None => plain.clone(),
                };
                (plain, noted)
            })
            .unzip()
    }
}
