//! Zero-`unsafe`, strictly bounds-checked WebAssembly (`.wasm`) deep security and data-segment
//! analyzer.
//!
//! Inspired by `pgarba/kraftwerk` (`docs/security.md`), this module parses WebAssembly binary
//! modules (`\0asm` v1) in pure Rust without ever trusting attacker-controlled section sizes,
//! vector counts, LEB128 varints, UTF-8 names, or constant initialization expressions.
//!
//! Every parser step enforces hard limits ([`MAX_WASM_BYTES`], [`MAX_WASM_SECTIONS`],
//! [`MAX_WASM_IMPORTS`], [`MAX_WASM_EXPORTS`], [`MAX_WASM_DATA_SEGMENTS`],
//! [`MAX_WASM_EXTRACTED_STRINGS`], [`MAX_WASM_DATA_SCAN_BYTES`]) prior to looping or allocating
//! so hostile, truncated, or mutated `.wasm` binaries never panic, infinite-loop, or exhaust
//! memory.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::masked::{Mask, Masked, lines, text_runs};
use crate::re::Control;
use crate::static_re::{sha256_hex, shannon_entropy};

/// Maximum accepted WebAssembly binary size (16 MiB).
pub const MAX_WASM_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of sections parsed from a single Wasm module.
pub const MAX_WASM_SECTIONS: usize = 256;
/// Maximum number of imports accepted from the Import section.
pub const MAX_WASM_IMPORTS: usize = 4_096;
/// Maximum number of exports accepted from the Export section.
pub const MAX_WASM_EXPORTS: usize = 4_096;
/// Maximum number of data segments accepted from the Data section.
pub const MAX_WASM_DATA_SEGMENTS: usize = 1_024;
/// Maximum number of printable ASCII strings retained across Data segments.
pub const MAX_WASM_EXTRACTED_STRINGS: usize = 256;
/// Maximum total bytes scanned across all Data segments (2 MiB).
pub const MAX_WASM_DATA_SCAN_BYTES: usize = 2 * 1024 * 1024;

/// Shannon entropy threshold (bits/byte) above which a Data segment is flagged as high-entropy.
pub const WASM_HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
/// Linear memory page threshold (1,024 pages = 64 MiB) above which memory is flagged as oversized.
pub const WASM_OVERSIZED_MEMORY_PAGES: u64 = 1_024;
/// Table element threshold above which an indirect-call `funcref` table is flagged as large.
pub const WASM_LARGE_TABLE_ELEMENTS: u64 = 1_024;

const WASM_MAGIC: &[u8; 4] = b"\x00asm";
const WASM_VERSION_1: u32 = 1;

const MAX_ULEB32_BYTES: usize = 5;
const MAX_ULEB64_BYTES: usize = 10;
const MAX_SLEB32_BYTES: usize = 5;
const MAX_SLEB64_BYTES: usize = 10;

const MAX_WASM_TYPES: usize = 65_536;
const MAX_WASM_FUNCTIONS: usize = 65_536;
const MAX_WASM_TABLES: usize = 256;
const MAX_WASM_MEMORIES: usize = 256;
const MAX_WASM_GLOBALS: usize = 4_096;
const MAX_WASM_ELEMENTS: usize = 4_096;
const MAX_WASM_CODE_BODIES: usize = 65_536;
const MAX_INIT_EXPR_OPS: usize = 64;
const MAX_SOURCE_MAP_URL_CHARS: usize = 256;
const MAX_FINDINGS: usize = 512;
const MAX_ENDPOINTS: usize = 256;
const MAX_CREDENTIAL_INDICATORS: usize = 128;
const MAX_LLM_INJECTIONS: usize = 64;
const MIN_DATA_STRING_LEN: usize = 4;
const MAX_DATA_STRING_LEN: usize = 256;
/// Most characters of the text around a prompt-injection phrase that are kept: the shortest cut
/// made in a text of a data segment.
const MAX_INJECTION_PREVIEW_CHARS: usize = 160;
const DATA_SCAN_WINDOW_LEN: usize = 512;
const DATA_SCAN_WINDOW_STRIDE: usize = 256;
const DATA_CRED_CONTEXT_PAD: usize = 64;
const PREALLOC_CAP: usize = 256;

/// Errors returned by the bounds-checked WebAssembly deep security analyzer.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WasmReError {
    /// Input exceeds [`MAX_WASM_BYTES`].
    #[error("Wasm binary too large: {actual} bytes exceeds hard cap of {max} bytes")]
    TooLarge { actual: usize, max: usize },
    /// Input does not start with the 4-byte WebAssembly magic header (`\0asm`).
    #[error("invalid Wasm magic header (expected \\0asm)")]
    InvalidMagic,
    /// WebAssembly binary version is not supported (only version 1 is supported).
    #[error("unsupported Wasm binary version: {0}")]
    UnsupportedVersion(u32),
    /// Header, section, or structured payload ended prematurely.
    #[error("truncated Wasm section or header")]
    TruncatedSection,
    /// Encountered an unrecognized section identifier (`> 12`).
    #[error("invalid Wasm section id: {0}")]
    InvalidSectionId(u8),
    /// Encountered an overlong, overflowing, or malformed LEB128 varint.
    #[error("invalid or overflowing LEB128 integer")]
    InvalidLeb128,
    /// Encountered invalid UTF-8 in a WebAssembly name or metadata string.
    #[error("invalid UTF-8 in Wasm name")]
    InvalidUtf8,
    /// Module declared more than [`MAX_WASM_SECTIONS`] sections.
    #[error("Wasm section limit exceeded (max {MAX_WASM_SECTIONS})")]
    SectionLimitExceeded,
    /// Section payload violated WebAssembly binary grammar or safety caps.
    #[error("malformed Wasm section: {0}")]
    MalformedSection(&'static str),
    /// The reading was stopped through its [`Control`].
    #[error("reading the Wasm module was stopped")]
    Cancelled,
}

/// Summary of a single WebAssembly section in file order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WasmSectionInfo {
    pub id: u8,
    pub name: String,
    pub file_offset: usize,
    pub size_bytes: usize,
    pub entropy: f64,
}

/// Metadata extracted from a WebAssembly Custom section (id `0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmCustomSection {
    pub name: String,
    pub size_bytes: usize,
    pub is_name_section: bool,
    pub is_dwarf_debug: bool,
    pub is_external_debug_info: bool,
    pub source_mapping_url: Option<String>,
}

/// WebAssembly import descriptor kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WasmImportKind {
    Func,
    Table,
    Memory,
    Global,
    Tag,
}

impl WasmImportKind {
    /// Stable lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Func => "func",
            Self::Table => "table",
            Self::Memory => "memory",
            Self::Global => "global",
            Self::Tag => "tag",
        }
    }
}

impl fmt::Display for WasmImportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Security capability classification for a host import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WasmImportCategory {
    Filesystem,
    Network,
    Process,
    DynamicEval,
    EnvSecrets,
    CryptoRandom,
    Standard,
}

impl WasmImportCategory {
    /// Stable lowercase identifier suitable for findings and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Network => "network",
            Self::Process => "process",
            Self::DynamicEval => "dynamic_eval",
            Self::EnvSecrets => "env_secrets",
            Self::CryptoRandom => "crypto_random",
            Self::Standard => "standard",
        }
    }
}

impl fmt::Display for WasmImportCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parsed WebAssembly import entry with security capability classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmImport {
    pub module: String,
    pub name: String,
    pub kind: WasmImportKind,
    pub category: WasmImportCategory,
}

/// WebAssembly export descriptor kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WasmExportKind {
    Func,
    Table,
    Memory,
    Global,
    Tag,
}

impl WasmExportKind {
    /// Stable lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Func => "func",
            Self::Table => "table",
            Self::Memory => "memory",
            Self::Global => "global",
            Self::Tag => "tag",
        }
    }
}

impl fmt::Display for WasmExportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parsed WebAssembly export entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExport {
    pub name: String,
    pub kind: WasmExportKind,
    pub index: u32,
}

/// Element reference type for a WebAssembly Table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WasmTableElemType {
    FuncRef,
    ExternRef,
    Other(u8),
}

impl WasmTableElemType {
    /// Stable string label for the table element type.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FuncRef => "funcref",
            Self::ExternRef => "externref",
            Self::Other(_) => "other",
        }
    }
}

impl fmt::Display for WasmTableElemType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FuncRef => f.write_str("funcref"),
            Self::ExternRef => f.write_str("externref"),
            Self::Other(code) => write!(f, "reftype(0x{code:02x})"),
        }
    }
}

/// Parsed WebAssembly Table descriptor (imported or defined).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmTableInfo {
    pub index: u32,
    pub elem_type: WasmTableElemType,
    pub min: u64,
    pub max: Option<u64>,
    pub is_unbounded: bool,
    pub is_large: bool,
    pub is_imported: bool,
    pub is_exported: bool,
}

/// Parsed WebAssembly linear Memory descriptor (imported or defined).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmMemoryInfo {
    pub index: u32,
    pub min_pages: u64,
    pub max_pages: Option<u64>,
    pub is_shared: bool,
    pub is_memory64: bool,
    pub is_unbounded: bool,
    pub is_oversized: bool,
    pub is_imported: bool,
    pub is_exported: bool,
}

/// Initialization mode of a WebAssembly Data segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WasmDataSegmentMode {
    Active {
        memory_index: u32,
        offset: Option<u64>,
    },
    Passive,
}

/// Security summary for a single WebAssembly Data segment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WasmDataSegmentSummary {
    pub index: u32,
    pub mode: WasmDataSegmentMode,
    pub size_bytes: usize,
    pub scanned_bytes: usize,
    pub entropy: f64,
    pub is_high_entropy: bool,
}

/// Redacted credential indicator discovered inside a Data segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmCredentialIndicator {
    pub segment_index: u32,
    pub indicator_type: String,
    pub redacted_preview: String,
}

/// Prompt-injection string discovered inside a Data segment (`LlmInjectionText`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmLlmInjectionHit {
    pub segment_index: u32,
    pub matched_pattern: String,
    pub preview: String,
}

/// Severity level for a [`WasmRiskFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WasmRiskSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl WasmRiskSeverity {
    /// Stable lowercase severity string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for WasmRiskSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured category for a [`WasmRiskFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WasmRiskCategory {
    DangerousImport,
    DebugMetadataLeak,
    LinearMemoryRisk,
    IndirectCallTable,
    HighEntropyData,
    EmbeddedEndpoint,
    CredentialIndicator,
    LlmInjectionText,
}

impl WasmRiskCategory {
    /// Stable identifier for reporting and triage filters.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DangerousImport => "dangerous_import",
            Self::DebugMetadataLeak => "debug_metadata_leak",
            Self::LinearMemoryRisk => "linear_memory_risk",
            Self::IndirectCallTable => "indirect_call_table",
            Self::HighEntropyData => "high_entropy_data",
            Self::EmbeddedEndpoint => "embedded_endpoint",
            Self::CredentialIndicator => "credential_indicator",
            Self::LlmInjectionText => "LlmInjectionText",
        }
    }
}

impl fmt::Display for WasmRiskCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured security risk finding produced by [`analyze_wasm_binary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmRiskFinding {
    pub id: String,
    pub severity: WasmRiskSeverity,
    pub category: WasmRiskCategory,
    pub title: String,
    pub detail: String,
    pub cwe: String,
}

/// Full WebAssembly deep security and data-segment analysis report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WasmSecurityReport {
    pub version: u32,
    pub size_bytes: usize,
    pub sha256: String,
    pub blake3: String,
    pub overall_entropy: f64,
    pub sections: Vec<WasmSectionInfo>,
    pub custom_sections: Vec<WasmCustomSection>,
    pub has_name_section: bool,
    pub has_dwarf_debug: bool,
    pub has_external_debug_info: bool,
    pub source_mapping_url: Option<String>,
    pub type_count: usize,
    pub function_count: usize,
    pub imports: Vec<WasmImport>,
    pub exports: Vec<WasmExport>,
    pub tables: Vec<WasmTableInfo>,
    pub memories: Vec<WasmMemoryInfo>,
    pub mutable_globals: usize,
    pub immutable_globals: usize,
    pub start_function: Option<u32>,
    pub element_segment_count: usize,
    pub element_section_bytes: usize,
    pub code_body_count: usize,
    pub code_section_bytes: usize,
    pub declared_data_count: Option<u32>,
    pub data_segments: Vec<WasmDataSegmentSummary>,
    pub data_bytes_scanned: usize,
    pub extracted_strings: Vec<String>,
    pub embedded_urls: Vec<String>,
    pub api_paths: Vec<String>,
    pub credential_indicators: Vec<WasmCredentialIndicator>,
    pub llm_injection_hits: Vec<WasmLlmInjectionHit>,
    pub has_llm_injection: bool,
    pub risk_findings: Vec<WasmRiskFinding>,
}

// ---------------------------------------------------------------------------
// Bounded LEB128 & Slice Readers
// ---------------------------------------------------------------------------

/// Decode an unsigned 32-bit LEB128 integer with strict 5-byte and high-bit overflow checks.
pub fn read_uleb128_u32(data: &[u8], offset: &mut usize) -> Result<u32, WasmReError> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for i in 0..MAX_ULEB32_BYTES {
        let idx = offset.checked_add(i).ok_or(WasmReError::TruncatedSection)?;
        let &byte = data.get(idx).ok_or(WasmReError::TruncatedSection)?;
        if i == MAX_ULEB32_BYTES - 1 && (byte & 0xf0) != 0 {
            return Err(WasmReError::InvalidLeb128);
        }
        result |= u32::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            *offset = idx + 1;
            return Ok(result);
        }
        shift += 7;
    }
    Err(WasmReError::InvalidLeb128)
}

/// Decode an unsigned 64-bit LEB128 integer with strict 10-byte and high-bit overflow checks.
pub fn read_uleb128_u64(data: &[u8], offset: &mut usize) -> Result<u64, WasmReError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for i in 0..MAX_ULEB64_BYTES {
        let idx = offset.checked_add(i).ok_or(WasmReError::TruncatedSection)?;
        let &byte = data.get(idx).ok_or(WasmReError::TruncatedSection)?;
        if i == MAX_ULEB64_BYTES - 1 && (byte & 0xfe) != 0 {
            return Err(WasmReError::InvalidLeb128);
        }
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            *offset = idx + 1;
            return Ok(result);
        }
        shift += 7;
    }
    Err(WasmReError::InvalidLeb128)
}

/// Decode a signed 32-bit LEB128 integer with strict 5-byte and sign-bit consistency checks.
pub fn read_sleb128_i32(data: &[u8], offset: &mut usize) -> Result<i32, WasmReError> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for i in 0..MAX_SLEB32_BYTES {
        let idx = offset.checked_add(i).ok_or(WasmReError::TruncatedSection)?;
        let &byte = data.get(idx).ok_or(WasmReError::TruncatedSection)?;
        if i == MAX_SLEB32_BYTES - 1 {
            if (byte & 0x80) != 0 {
                return Err(WasmReError::InvalidLeb128);
            }
            let sign_bit = (byte & 0x08) != 0;
            let upper = byte & 0x70;
            if (!sign_bit && upper != 0x00) || (sign_bit && upper != 0x70) {
                return Err(WasmReError::InvalidLeb128);
            }
            result |= u32::from(byte & 0x0f) << shift;
            *offset = idx + 1;
            return Ok(result as i32);
        }
        result |= u32::from(byte & 0x7f) << shift;
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 32 && (byte & 0x40) != 0 {
                result |= (!0u32) << shift;
            }
            *offset = idx + 1;
            return Ok(result as i32);
        }
    }
    Err(WasmReError::InvalidLeb128)
}

/// Decode a signed 64-bit LEB128 integer with strict 10-byte and sign-bit consistency checks.
pub fn read_sleb128_i64(data: &[u8], offset: &mut usize) -> Result<i64, WasmReError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for i in 0..MAX_SLEB64_BYTES {
        let idx = offset.checked_add(i).ok_or(WasmReError::TruncatedSection)?;
        let &byte = data.get(idx).ok_or(WasmReError::TruncatedSection)?;
        if i == MAX_SLEB64_BYTES - 1 {
            if (byte & 0x80) != 0 {
                return Err(WasmReError::InvalidLeb128);
            }
            let sign_bit = (byte & 0x01) != 0;
            let upper = byte & 0x7e;
            if (!sign_bit && upper != 0x00) || (sign_bit && upper != 0x7e) {
                return Err(WasmReError::InvalidLeb128);
            }
            result |= u64::from(byte & 0x01) << shift;
            *offset = idx + 1;
            return Ok(result as i64);
        }
        result |= u64::from(byte & 0x7f) << shift;
        shift += 7;
        if (byte & 0x80) == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= (!0u64) << shift;
            }
            *offset = idx + 1;
            return Ok(result as i64);
        }
    }
    Err(WasmReError::InvalidLeb128)
}

fn read_u8(data: &[u8], offset: &mut usize) -> Result<u8, WasmReError> {
    let &byte = data.get(*offset).ok_or(WasmReError::TruncatedSection)?;
    *offset = offset.checked_add(1).ok_or(WasmReError::TruncatedSection)?;
    Ok(byte)
}

fn read_bytes<'a>(data: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8], WasmReError> {
    let end = offset
        .checked_add(len)
        .ok_or(WasmReError::TruncatedSection)?;
    let slice = data
        .get(*offset..end)
        .ok_or(WasmReError::TruncatedSection)?;
    *offset = end;
    Ok(slice)
}

fn read_wasm_name(data: &[u8], offset: &mut usize) -> Result<String, WasmReError> {
    let len_u32 = read_uleb128_u32(data, offset)?;
    let len = usize::try_from(len_u32).map_err(|_| WasmReError::TruncatedSection)?;
    let raw = read_bytes(data, offset, len)?;
    let text = std::str::from_utf8(raw).map_err(|_| WasmReError::InvalidUtf8)?;
    Ok(text.to_string())
}

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

/// Parse and security-analyze a WebAssembly (`.wasm`) binary payload.
///
/// Enforces all hard resource bounds before allocating or iterating and produces structured
/// [`WasmRiskFinding`] records covering host imports, debug/sourcemap leaks, memory/table
/// exposure, high-entropy data blobs, embedded endpoints/credentials (redacted), and
/// `LlmInjectionText` prompt-injection strings.
pub fn analyze_wasm_binary(bytes: &[u8]) -> Result<WasmSecurityReport, WasmReError> {
    analyze_wasm_masked(bytes, &Control::default(), &str::to_string)
}

/// [`analyze_wasm_binary`] for a reader that may not see every secret: `mask` is given each text
/// of the module whole, before it is split into lines or cut. What it is not given is short and
/// uncut, and is to be masked with the rest of what is shown. `control` stops it.
pub fn analyze_wasm_masked(
    bytes: &[u8],
    control: &Control,
    mask: Mask<'_>,
) -> Result<WasmSecurityReport, WasmReError> {
    if bytes.len() > MAX_WASM_BYTES {
        return Err(WasmReError::TooLarge {
            actual: bytes.len(),
            max: MAX_WASM_BYTES,
        });
    }
    if bytes.len() < 4 {
        return Err(if WASM_MAGIC.starts_with(bytes) {
            WasmReError::TruncatedSection
        } else {
            WasmReError::InvalidMagic
        });
    }
    if &bytes[0..4] != WASM_MAGIC {
        return Err(WasmReError::InvalidMagic);
    }
    if bytes.len() < 8 {
        return Err(WasmReError::TruncatedSection);
    }

    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if version != WASM_VERSION_1 {
        return Err(WasmReError::UnsupportedVersion(version));
    }

    let sha256 = sha256_hex(bytes);
    let blake3 = blake3::hash(bytes).to_hex().to_string();
    let overall_entropy = shannon_entropy(bytes);

    let mut state = ParseState::default();
    let mut off = 8usize;

    while off < bytes.len() {
        if control.is_cancelled() {
            return Err(WasmReError::Cancelled);
        }
        if state.sections.len() >= MAX_WASM_SECTIONS {
            return Err(WasmReError::SectionLimitExceeded);
        }

        let sec_start = off;
        let sec_id = read_u8(bytes, &mut off)?;
        if sec_id > 12 {
            return Err(WasmReError::InvalidSectionId(sec_id));
        }

        let sec_size_u32 = read_uleb128_u32(bytes, &mut off)?;
        let sec_size = usize::try_from(sec_size_u32).map_err(|_| WasmReError::TruncatedSection)?;
        let payload = read_bytes(bytes, &mut off, sec_size)?;

        let entropy = shannon_entropy(payload);
        state.sections.push(WasmSectionInfo {
            id: sec_id,
            name: wasm_section_name(sec_id).to_string(),
            file_offset: sec_start,
            size_bytes: sec_size,
            entropy,
        });

        match sec_id {
            0 => parse_custom_section(payload, &mut state, mask)?,
            1 => parse_type_section(payload, &mut state)?,
            2 => parse_import_section(payload, &mut state)?,
            3 => parse_function_section(payload, &mut state)?,
            4 => parse_table_section(payload, &mut state)?,
            5 => parse_memory_section(payload, &mut state)?,
            6 => parse_global_section(payload, &mut state)?,
            7 => parse_export_section(payload, &mut state)?,
            8 => parse_start_section(payload, &mut state)?,
            9 => parse_element_section(payload, &mut state)?,
            10 => parse_code_section(payload, &mut state)?,
            11 => parse_data_section(payload, &mut state, control, mask)?,
            12 => parse_data_count_section(payload, &mut state)?,
            other => return Err(WasmReError::InvalidSectionId(other)),
        }
    }

    correlate_exports(&mut state);
    let risk_findings = build_risk_findings(&state);
    let has_llm_injection = !state.llm_injection_hits.is_empty();

    Ok(WasmSecurityReport {
        version,
        size_bytes: bytes.len(),
        sha256,
        blake3,
        overall_entropy,
        sections: state.sections,
        custom_sections: state.custom_sections,
        has_name_section: state.has_name_section,
        has_dwarf_debug: state.has_dwarf_debug,
        has_external_debug_info: state.has_external_debug_info,
        source_mapping_url: state.source_mapping_url,
        type_count: state.type_count,
        function_count: state.function_count,
        imports: state.imports,
        exports: state.exports,
        tables: state.tables,
        memories: state.memories,
        mutable_globals: state.mutable_globals,
        immutable_globals: state.immutable_globals,
        start_function: state.start_function,
        element_segment_count: state.element_segment_count,
        element_section_bytes: state.element_section_bytes,
        code_body_count: state.code_body_count,
        code_section_bytes: state.code_section_bytes,
        declared_data_count: state.declared_data_count,
        data_segments: state.data_segments,
        data_bytes_scanned: state.data_bytes_scanned,
        extracted_strings: state.extracted_strings,
        embedded_urls: state.embedded_urls,
        api_paths: state.api_paths,
        credential_indicators: state.credential_indicators,
        llm_injection_hits: state.llm_injection_hits,
        has_llm_injection,
        risk_findings,
    })
}

/// Classify a WebAssembly `(module, name)` host import into a [`WasmImportCategory`].
#[must_use]
pub fn classify_wasm_import(module: &str, name: &str) -> WasmImportCategory {
    let mod_lower = module.to_ascii_lowercase();
    let name_lower = name.to_ascii_lowercase();

    // 1. Dynamic evaluation / code loading
    if matches!(
        name_lower.as_str(),
        "eval"
            | "function"
            | "new_function"
            | "settimeout"
            | "setinterval"
            | "importscripts"
            | "dlopen"
            | "dlsym"
    ) || has_identifier_token(&name_lower, "eval")
        || name_lower.contains("webassembly.compile")
        || name_lower.contains("webassembly.instantiate")
    {
        return WasmImportCategory::DynamicEval;
    }

    // 2. Network / sockets / HTTP / WebSocket
    if name_lower.starts_with("sock_")
        || mod_lower.contains("wasi:http")
        || mod_lower.contains("wasi:sockets")
        || matches!(
            name_lower.as_str(),
            "fetch"
                | "websocket"
                | "xmlhttprequest"
                | "xhr"
                | "sendbeacon"
                | "eventsource"
                | "http_request"
                | "http_get"
                | "http_post"
                | "tcp_connect"
                | "udp_send"
        )
        || has_identifier_token(&name_lower, "fetch")
        || has_identifier_token(&name_lower, "websocket")
        || has_identifier_token(&name_lower, "xmlhttprequest")
        || name_lower.starts_with("http_")
        || name_lower.starts_with("net_")
    {
        return WasmImportCategory::Network;
    }

    // 3. Environment variables, DOM, browser storage, secrets
    if name_lower.starts_with("environ_")
        || name_lower.starts_with("args_")
        || matches!(
            name_lower.as_str(),
            "document"
                | "localstorage"
                | "sessionstorage"
                | "indexeddb"
                | "cookie"
                | "getenv"
                | "get_env"
                | "credentials"
                | "keystore"
        )
        || has_identifier_token(&name_lower, "document")
        || has_identifier_token(&name_lower, "localstorage")
        || has_identifier_token(&name_lower, "sessionstorage")
        || has_identifier_token(&name_lower, "cookie")
        || has_identifier_token(&name_lower, "secret")
        || has_identifier_token(&name_lower, "credential")
        || mod_lower == "document"
        || mod_lower == "localstorage"
    {
        return WasmImportCategory::EnvSecrets;
    }

    // 4. Filesystem (WASI path_*/fd_* and JS/host fs helpers)
    if name_lower.starts_with("path_")
        || name_lower.starts_with("fd_")
        || mod_lower.contains("wasi:filesystem")
        || mod_lower == "fs"
        || name_lower.starts_with("fs_")
        || matches!(
            name_lower.as_str(),
            "readfile" | "writefile" | "openfile" | "unlink" | "fopen" | "readdir"
        )
    {
        return WasmImportCategory::Filesystem;
    }

    // 5. Process control
    if name_lower.starts_with("proc_")
        || mod_lower.contains("wasi:cli")
        || matches!(
            name_lower.as_str(),
            "sched_yield" | "spawn" | "fork" | "execve" | "child_process" | "system" | "abort"
        )
    {
        return WasmImportCategory::Process;
    }

    // 6. Cryptography / randomness
    if name_lower == "random_get"
        || mod_lower.contains("wasi:random")
        || mod_lower == "crypto"
        || matches!(
            name_lower.as_str(),
            "crypto" | "subtle" | "getrandomvalues" | "randomuuid" | "getrandom" | "csprng"
        )
        || has_identifier_token(&name_lower, "crypto")
        || has_identifier_token(&name_lower, "subtle")
    {
        return WasmImportCategory::CryptoRandom;
    }

    WasmImportCategory::Standard
}

// ---------------------------------------------------------------------------
// Section Parsers
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ParseState {
    sections: Vec<WasmSectionInfo>,
    custom_sections: Vec<WasmCustomSection>,
    has_name_section: bool,
    has_dwarf_debug: bool,
    has_external_debug_info: bool,
    source_mapping_url: Option<String>,
    type_count: usize,
    function_count: usize,
    imports: Vec<WasmImport>,
    exports: Vec<WasmExport>,
    tables: Vec<WasmTableInfo>,
    memories: Vec<WasmMemoryInfo>,
    mutable_globals: usize,
    immutable_globals: usize,
    start_function: Option<u32>,
    element_segment_count: usize,
    element_section_bytes: usize,
    code_body_count: usize,
    code_section_bytes: usize,
    declared_data_count: Option<u32>,
    data_segments: Vec<WasmDataSegmentSummary>,
    data_bytes_scanned: usize,
    extracted_strings: Vec<String>,
    seen_strings: BTreeSet<String>,
    embedded_urls: Vec<String>,
    seen_urls: BTreeSet<String>,
    api_paths: Vec<String>,
    seen_api_paths: BTreeSet<String>,
    credential_indicators: Vec<WasmCredentialIndicator>,
    llm_injection_hits: Vec<WasmLlmInjectionHit>,
}

const fn wasm_section_name(id: u8) -> &'static str {
    match id {
        0 => "custom",
        1 => "type",
        2 => "import",
        3 => "function",
        4 => "table",
        5 => "memory",
        6 => "global",
        7 => "export",
        8 => "start",
        9 => "element",
        10 => "code",
        11 => "data",
        12 => "data_count",
        _ => "unknown",
    }
}

fn parse_custom_section(
    payload: &[u8],
    state: &mut ParseState,
    mask: Mask<'_>,
) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let name = read_wasm_name(payload, &mut pos)?;
    let custom_body = payload.get(pos..).unwrap_or(&[]);

    let is_name_section = name == "name";
    let is_dwarf_debug = name.starts_with(".debug_");
    let is_external_debug_info = name == "external_debug_info";

    if is_name_section {
        state.has_name_section = true;
    }
    if is_dwarf_debug {
        state.has_dwarf_debug = true;
    }
    if is_external_debug_info {
        state.has_external_debug_info = true;
    }

    let source_mapping_url = if name == "sourceMappingURL" {
        let extracted = extract_custom_url(custom_body, mask)?;
        if !extracted.is_empty() {
            if state.source_mapping_url.is_none() {
                state.source_mapping_url = Some(extracted.clone());
            }
            Some(extracted)
        } else {
            None
        }
    } else {
        None
    };

    state.custom_sections.push(WasmCustomSection {
        name,
        size_bytes: payload.len(),
        is_name_section,
        is_dwarf_debug,
        is_external_debug_info,
        source_mapping_url,
    });
    Ok(())
}

fn extract_custom_url(body: &[u8], mask: Mask<'_>) -> Result<String, WasmReError> {
    if body.is_empty() {
        return Ok(String::new());
    }
    // Standard sourceMappingURL custom section stores a length-prefixed Wasm UTF-8 string.
    let mut pos = 0usize;
    if let Ok(len_u32) = read_uleb128_u32(body, &mut pos)
        && let Ok(len) = usize::try_from(len_u32)
        && pos.checked_add(len) == Some(body.len())
        && let Some(raw) = body.get(pos..body.len())
    {
        let text = std::str::from_utf8(raw).map_err(|_| WasmReError::InvalidUtf8)?;
        return Ok(sanitize_bounded_url(text, mask));
    }

    // Fallback: some toolchains write raw UTF-8 directly after the custom section name.
    let text = std::str::from_utf8(body).map_err(|_| WasmReError::InvalidUtf8)?;
    Ok(sanitize_bounded_url(text, mask))
}

fn sanitize_bounded_url(raw: &str, mask: Mask<'_>) -> String {
    let text: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    let text = Masked::before_cut(MAX_SOURCE_MAP_URL_CHARS, &text, mask);
    truncate_chars(&text, MAX_SOURCE_MAP_URL_CHARS)
}

fn parse_type_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count_u32 = read_uleb128_u32(payload, &mut pos)?;
    let count =
        usize::try_from(count_u32).map_err(|_| WasmReError::MalformedSection("type count"))?;
    if count > MAX_WASM_TYPES {
        return Err(WasmReError::MalformedSection("type count exceeds limit"));
    }

    for _ in 0..count {
        let form = read_u8(payload, &mut pos)?;
        if form != 0x60 {
            return Err(WasmReError::MalformedSection("unsupported type form"));
        }
        let param_count = usize::try_from(read_uleb128_u32(payload, &mut pos)?)
            .map_err(|_| WasmReError::TruncatedSection)?;
        let _params = read_bytes(payload, &mut pos, param_count)?;
        let result_count = usize::try_from(read_uleb128_u32(payload, &mut pos)?)
            .map_err(|_| WasmReError::TruncatedSection)?;
        let _results = read_bytes(payload, &mut pos, result_count)?;
    }

    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in type section",
        ));
    }

    state.type_count = state.type_count.saturating_add(count);
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct ParsedLimits {
    min: u64,
    max: Option<u64>,
    is_shared: bool,
    is_64: bool,
}

fn parse_limits(
    data: &[u8],
    offset: &mut usize,
    allow_shared: bool,
) -> Result<ParsedLimits, WasmReError> {
    let flags = read_u8(data, offset)?;
    let allowed_mask = if allow_shared { 0x07 } else { 0x05 };
    if (flags & !allowed_mask) != 0 {
        return Err(WasmReError::MalformedSection("invalid limits flags"));
    }

    let has_max = (flags & 0x01) != 0;
    let is_shared = allow_shared && (flags & 0x02) != 0;
    let is_64 = (flags & 0x04) != 0;

    let min = if is_64 {
        read_uleb128_u64(data, offset)?
    } else {
        u64::from(read_uleb128_u32(data, offset)?)
    };

    let max = if has_max {
        let m = if is_64 {
            read_uleb128_u64(data, offset)?
        } else {
            u64::from(read_uleb128_u32(data, offset)?)
        };
        if m < min {
            return Err(WasmReError::MalformedSection("limits max less than min"));
        }
        Some(m)
    } else {
        None
    };

    Ok(ParsedLimits {
        min,
        max,
        is_shared,
        is_64,
    })
}

fn parse_table_elem_type(byte: u8) -> WasmTableElemType {
    match byte {
        0x70 => WasmTableElemType::FuncRef,
        0x6f => WasmTableElemType::ExternRef,
        other => WasmTableElemType::Other(other),
    }
}

fn push_table_info(
    state: &mut ParseState,
    elem_type: WasmTableElemType,
    limits: ParsedLimits,
    is_imported: bool,
) -> Result<(), WasmReError> {
    if state.tables.len() >= MAX_WASM_TABLES {
        return Err(WasmReError::MalformedSection("table count exceeds limit"));
    }
    let idx = u32::try_from(state.tables.len())
        .map_err(|_| WasmReError::MalformedSection("table index overflow"))?;
    let is_large = limits.min > WASM_LARGE_TABLE_ELEMENTS
        || limits.max.is_some_and(|m| m > WASM_LARGE_TABLE_ELEMENTS);
    state.tables.push(WasmTableInfo {
        index: idx,
        elem_type,
        min: limits.min,
        max: limits.max,
        is_unbounded: limits.max.is_none(),
        is_large,
        is_imported,
        is_exported: false,
    });
    Ok(())
}

fn push_memory_info(
    state: &mut ParseState,
    limits: ParsedLimits,
    is_imported: bool,
) -> Result<(), WasmReError> {
    if state.memories.len() >= MAX_WASM_MEMORIES {
        return Err(WasmReError::MalformedSection("memory count exceeds limit"));
    }
    let idx = u32::try_from(state.memories.len())
        .map_err(|_| WasmReError::MalformedSection("memory index overflow"))?;
    let is_oversized = limits.min > WASM_OVERSIZED_MEMORY_PAGES
        || limits.max.is_some_and(|m| m > WASM_OVERSIZED_MEMORY_PAGES);
    state.memories.push(WasmMemoryInfo {
        index: idx,
        min_pages: limits.min,
        max_pages: limits.max,
        is_shared: limits.is_shared,
        is_memory64: limits.is_64,
        is_unbounded: limits.max.is_none(),
        is_oversized,
        is_imported,
        is_exported: false,
    });
    Ok(())
}

fn parse_import_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count_u32 = read_uleb128_u32(payload, &mut pos)?;
    let count =
        usize::try_from(count_u32).map_err(|_| WasmReError::MalformedSection("import count"))?;
    if count > MAX_WASM_IMPORTS || state.imports.len().saturating_add(count) > MAX_WASM_IMPORTS {
        return Err(WasmReError::MalformedSection("import count exceeds limit"));
    }

    state.imports.reserve(count.min(PREALLOC_CAP));

    for _ in 0..count {
        let module = read_wasm_name(payload, &mut pos)?;
        let name = read_wasm_name(payload, &mut pos)?;
        let kind_byte = read_u8(payload, &mut pos)?;

        let kind = match kind_byte {
            0x00 => {
                let _type_idx = read_uleb128_u32(payload, &mut pos)?;
                WasmImportKind::Func
            }
            0x01 => {
                let elem_byte = read_u8(payload, &mut pos)?;
                let limits = parse_limits(payload, &mut pos, false)?;
                push_table_info(state, parse_table_elem_type(elem_byte), limits, true)?;
                WasmImportKind::Table
            }
            0x02 => {
                let limits = parse_limits(payload, &mut pos, true)?;
                push_memory_info(state, limits, true)?;
                WasmImportKind::Memory
            }
            0x03 => {
                let _val_type = read_u8(payload, &mut pos)?;
                let mutability = read_u8(payload, &mut pos)?;
                if mutability > 1 {
                    return Err(WasmReError::MalformedSection(
                        "invalid import global mutability",
                    ));
                }
                WasmImportKind::Global
            }
            0x04 => {
                let _attr = read_u8(payload, &mut pos)?;
                let _type_idx = read_uleb128_u32(payload, &mut pos)?;
                WasmImportKind::Tag
            }
            _ => {
                return Err(WasmReError::MalformedSection(
                    "unknown import descriptor kind",
                ));
            }
        };

        let category = classify_wasm_import(&module, &name);
        state.imports.push(WasmImport {
            module,
            name,
            kind,
            category,
        });
    }

    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in import section",
        ));
    }
    Ok(())
}

fn parse_function_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count_u32 = read_uleb128_u32(payload, &mut pos)?;
    let count =
        usize::try_from(count_u32).map_err(|_| WasmReError::MalformedSection("function count"))?;
    if count > MAX_WASM_FUNCTIONS {
        return Err(WasmReError::MalformedSection(
            "function count exceeds limit",
        ));
    }

    for _ in 0..count {
        let _type_idx = read_uleb128_u32(payload, &mut pos)?;
    }

    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in function section",
        ));
    }

    state.function_count = state.function_count.saturating_add(count);
    Ok(())
}

fn parse_table_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count_u32 = read_uleb128_u32(payload, &mut pos)?;
    let count =
        usize::try_from(count_u32).map_err(|_| WasmReError::MalformedSection("table count"))?;
    if count > MAX_WASM_TABLES || state.tables.len().saturating_add(count) > MAX_WASM_TABLES {
        return Err(WasmReError::MalformedSection("table count exceeds limit"));
    }

    for _ in 0..count {
        let elem_byte = read_u8(payload, &mut pos)?;
        let limits = parse_limits(payload, &mut pos, false)?;
        push_table_info(state, parse_table_elem_type(elem_byte), limits, false)?;
    }

    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in table section",
        ));
    }
    Ok(())
}

fn parse_memory_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count_u32 = read_uleb128_u32(payload, &mut pos)?;
    let count =
        usize::try_from(count_u32).map_err(|_| WasmReError::MalformedSection("memory count"))?;
    if count > MAX_WASM_MEMORIES || state.memories.len().saturating_add(count) > MAX_WASM_MEMORIES {
        return Err(WasmReError::MalformedSection("memory count exceeds limit"));
    }

    for _ in 0..count {
        let limits = parse_limits(payload, &mut pos, true)?;
        push_memory_info(state, limits, false)?;
    }

    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in memory section",
        ));
    }
    Ok(())
}

fn parse_global_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count_u32 = read_uleb128_u32(payload, &mut pos)?;
    let count =
        usize::try_from(count_u32).map_err(|_| WasmReError::MalformedSection("global count"))?;
    if count > MAX_WASM_GLOBALS {
        return Err(WasmReError::MalformedSection("global count exceeds limit"));
    }

    for _ in 0..count {
        let _val_type = read_u8(payload, &mut pos)?;
        let mutability = read_u8(payload, &mut pos)?;
        if mutability > 1 {
            return Err(WasmReError::MalformedSection("invalid global mutability"));
        }
        let _init_val = skip_const_init_expr(payload, &mut pos)?;
        if mutability == 1 {
            state.mutable_globals = state.mutable_globals.saturating_add(1);
        } else {
            state.immutable_globals = state.immutable_globals.saturating_add(1);
        }
    }

    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in global section",
        ));
    }
    Ok(())
}

/// Safely walk a WebAssembly constant initialization expression up to its `0x0b` (`end`) opcode.
///
/// Returns `Some(offset)` when the expression is a single `i32.const` or `i64.const` literal.
fn skip_const_init_expr(data: &[u8], offset: &mut usize) -> Result<Option<u64>, WasmReError> {
    let mut ops = 0usize;
    let mut const_offset: Option<u64> = None;

    while ops < MAX_INIT_EXPR_OPS {
        let op = read_u8(data, offset)?;
        match op {
            0x0b => return Ok(if ops == 1 { const_offset } else { None }),
            0x41 => {
                let val = read_sleb128_i32(data, offset)?;
                const_offset = Some(u64::from(val as u32));
            }
            0x42 => {
                let val = read_sleb128_i64(data, offset)?;
                const_offset = Some(val as u64);
            }
            0x43 => {
                let _ = read_bytes(data, offset, 4)?;
                const_offset = None;
            }
            0x44 => {
                let _ = read_bytes(data, offset, 8)?;
                const_offset = None;
            }
            0x23 | 0xd2 => {
                let _idx = read_uleb128_u32(data, offset)?;
                const_offset = None;
            }
            0xd0 => {
                let _heap_type = read_sleb128_i32(data, offset)?;
                const_offset = None;
            }
            0x6a | 0x6b | 0x6c | 0x7c | 0x7d | 0x7e => {
                // Extended-const integer arithmetic opcodes (no immediates).
                const_offset = None;
            }
            0xfd => {
                let sub = read_uleb128_u32(data, offset)?;
                if sub == 12 {
                    // v128.const: 16 immediate bytes
                    let _ = read_bytes(data, offset, 16)?;
                    const_offset = None;
                } else {
                    return Err(WasmReError::MalformedSection(
                        "unsupported SIMD opcode in init expr",
                    ));
                }
            }
            _ => {
                return Err(WasmReError::MalformedSection(
                    "unsupported opcode in init expr",
                ));
            }
        }
        ops += 1;
    }

    Err(WasmReError::MalformedSection(
        "init expr exceeded instruction limit without end opcode",
    ))
}

fn parse_export_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count_u32 = read_uleb128_u32(payload, &mut pos)?;
    let count =
        usize::try_from(count_u32).map_err(|_| WasmReError::MalformedSection("export count"))?;
    if count > MAX_WASM_EXPORTS || state.exports.len().saturating_add(count) > MAX_WASM_EXPORTS {
        return Err(WasmReError::MalformedSection("export count exceeds limit"));
    }

    state.exports.reserve(count.min(PREALLOC_CAP));

    for _ in 0..count {
        let name = read_wasm_name(payload, &mut pos)?;
        let kind_byte = read_u8(payload, &mut pos)?;
        let kind = match kind_byte {
            0x00 => WasmExportKind::Func,
            0x01 => WasmExportKind::Table,
            0x02 => WasmExportKind::Memory,
            0x03 => WasmExportKind::Global,
            0x04 => WasmExportKind::Tag,
            _ => return Err(WasmReError::MalformedSection("unknown export kind")),
        };
        let index = read_uleb128_u32(payload, &mut pos)?;
        state.exports.push(WasmExport { name, kind, index });
    }

    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in export section",
        ));
    }
    Ok(())
}

fn parse_start_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let func_idx = read_uleb128_u32(payload, &mut pos)?;
    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in start section",
        ));
    }
    state.start_function = Some(func_idx);
    Ok(())
}

fn parse_element_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count_u32 = read_uleb128_u32(payload, &mut pos)?;
    let count =
        usize::try_from(count_u32).map_err(|_| WasmReError::MalformedSection("element count"))?;
    if count > MAX_WASM_ELEMENTS {
        return Err(WasmReError::MalformedSection("element count exceeds limit"));
    }
    if count > payload.len().saturating_sub(pos) {
        return Err(WasmReError::TruncatedSection);
    }
    state.element_segment_count = state.element_segment_count.saturating_add(count);
    state.element_section_bytes = state.element_section_bytes.saturating_add(payload.len());
    Ok(())
}

fn parse_code_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count_u32 = read_uleb128_u32(payload, &mut pos)?;
    let count =
        usize::try_from(count_u32).map_err(|_| WasmReError::MalformedSection("code count"))?;
    if count > MAX_WASM_CODE_BODIES {
        return Err(WasmReError::MalformedSection(
            "code body count exceeds limit",
        ));
    }

    for _ in 0..count {
        let body_size_u32 = read_uleb128_u32(payload, &mut pos)?;
        let body_size =
            usize::try_from(body_size_u32).map_err(|_| WasmReError::TruncatedSection)?;
        let _body = read_bytes(payload, &mut pos, body_size)?;
    }

    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in code section",
        ));
    }

    state.code_body_count = state.code_body_count.saturating_add(count);
    state.code_section_bytes = state.code_section_bytes.saturating_add(payload.len());
    Ok(())
}

fn parse_data_count_section(payload: &[u8], state: &mut ParseState) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count = read_uleb128_u32(payload, &mut pos)?;
    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in data_count section",
        ));
    }
    state.declared_data_count = Some(count);
    Ok(())
}

fn parse_data_section(
    payload: &[u8],
    state: &mut ParseState,
    control: &Control,
    mask: Mask<'_>,
) -> Result<(), WasmReError> {
    let mut pos = 0usize;
    let count_u32 = read_uleb128_u32(payload, &mut pos)?;
    let count =
        usize::try_from(count_u32).map_err(|_| WasmReError::MalformedSection("data count"))?;
    if count > MAX_WASM_DATA_SEGMENTS
        || state.data_segments.len().saturating_add(count) > MAX_WASM_DATA_SEGMENTS
    {
        return Err(WasmReError::MalformedSection(
            "data segment count exceeds limit",
        ));
    }

    state.data_segments.reserve(count.min(PREALLOC_CAP));

    for _ in 0..count {
        let seg_index = u32::try_from(state.data_segments.len())
            .map_err(|_| WasmReError::MalformedSection("data segment index overflow"))?;
        let mode_id = read_uleb128_u32(payload, &mut pos)?;
        let mode = match mode_id {
            0 => {
                let mem_offset = skip_const_init_expr(payload, &mut pos)?;
                WasmDataSegmentMode::Active {
                    memory_index: 0,
                    offset: mem_offset,
                }
            }
            1 => WasmDataSegmentMode::Passive,
            2 => {
                let mem_idx = read_uleb128_u32(payload, &mut pos)?;
                let mem_offset = skip_const_init_expr(payload, &mut pos)?;
                WasmDataSegmentMode::Active {
                    memory_index: mem_idx,
                    offset: mem_offset,
                }
            }
            _ => {
                return Err(WasmReError::MalformedSection("invalid data segment mode"));
            }
        };

        let data_len_u32 = read_uleb128_u32(payload, &mut pos)?;
        let data_len = usize::try_from(data_len_u32).map_err(|_| WasmReError::TruncatedSection)?;
        let data = read_bytes(payload, &mut pos, data_len)?;

        let remaining_budget = MAX_WASM_DATA_SCAN_BYTES.saturating_sub(state.data_bytes_scanned);
        let scan_len = data.len().min(remaining_budget);
        let scan_slice = &data[..scan_len];
        state.data_bytes_scanned = state.data_bytes_scanned.saturating_add(scan_len);

        let entropy = shannon_entropy(scan_slice);
        let is_high_entropy = entropy >= WASM_HIGH_ENTROPY_THRESHOLD;

        scan_data_segment_bytes(seg_index, data, scan_len, state, control, mask);
        if control.is_cancelled() {
            return Err(WasmReError::Cancelled);
        }

        state.data_segments.push(WasmDataSegmentSummary {
            index: seg_index,
            mode,
            size_bytes: data.len(),
            scanned_bytes: scan_len,
            entropy,
            is_high_entropy,
        });
    }

    if pos != payload.len() {
        return Err(WasmReError::MalformedSection(
            "trailing bytes in data section",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Data-Segment String, Endpoint, Credential, and Prompt-Injection Scanners
// ---------------------------------------------------------------------------

/// Scans the texts in the first `limit` bytes of `data`. Credentials are looked for in the file's
/// own bytes, and only their redacted previews are kept; all else is taken from what `mask`
/// leaves of each text. It ends early when `control` is cancelled, which the caller looks at.
fn scan_data_segment_bytes(
    seg_index: u32,
    data: &[u8],
    limit: usize,
    state: &mut ParseState,
    control: &Control,
    mask: Mask<'_>,
) {
    for run in text_runs(data) {
        if run.start >= limit || control.is_cancelled() {
            break;
        }
        if run.len() < MIN_DATA_STRING_LEN {
            continue;
        }
        let kept = run.end.min(limit) - run.start;
        // All of the text, though the scan ends inside it: a secret there is masked whole.
        let Ok(text) = std::str::from_utf8(&data[run]) else {
            continue;
        };
        // Not masked for nothing: a module may hold millions of texts of short lines.
        if strings_in(text).next().is_none() {
            continue;
        }
        for line in strings_in(&text[..kept]) {
            scan_credentials(seg_index, line, state, control);
        }
        let shown = Masked::before_cut(MAX_INJECTION_PREVIEW_CHARS, text, mask);
        for line in strings_in(shown.cut(kept)) {
            scan_text(seg_index, line, state, control);
        }
    }
}

/// The lines of `text` that are long enough to be a string.
fn strings_in(text: &str) -> impl Iterator<Item = &str> {
    lines(text)
        .map(|(_, line)| line)
        .filter(|line| line.len() >= MIN_DATA_STRING_LEN)
}

/// The part of `text` between two offsets, each moved back to the start of a character.
fn part(text: &str, start: usize, end: usize) -> &str {
    &text[text.floor_char_boundary(start)..text.floor_char_boundary(end)]
}

/// The starts of the overlapping windows (`512` bytes, stride `256` bytes) a line of `len` bytes
/// is scanned in, so that long `.rodata` texts without an end are fully inspected in linear time
/// without missing indicators across chunk boundaries.
fn window_starts(len: usize) -> impl Iterator<Item = usize> {
    (0..=len
        .saturating_sub(DATA_SCAN_WINDOW_LEN)
        .div_ceil(DATA_SCAN_WINDOW_STRIDE))
        .map(|i| i * DATA_SCAN_WINDOW_STRIDE)
}

fn scan_credentials(seg_index: u32, line: &str, state: &mut ParseState, control: &Control) {
    for start in window_starts(line.len()) {
        if control.is_cancelled() {
            return;
        }
        let window = part(line, start, start + DATA_SCAN_WINDOW_LEN);
        for (indicator_type, redacted_preview) in &detect_credential_indicators(window) {
            if state.credential_indicators.len() < MAX_CREDENTIAL_INDICATORS {
                let dup = state.credential_indicators.iter().any(|c| {
                    c.segment_index == seg_index
                        && c.indicator_type == *indicator_type
                        && c.redacted_preview == *redacted_preview
                });
                if !dup {
                    state.credential_indicators.push(WasmCredentialIndicator {
                        segment_index: seg_index,
                        indicator_type: (*indicator_type).to_string(),
                        redacted_preview: redacted_preview.clone(),
                    });
                }
            }
            if state.extracted_strings.len() < MAX_WASM_EXTRACTED_STRINGS
                && state.seen_strings.insert(redacted_preview.clone())
            {
                state.extracted_strings.push(redacted_preview.clone());
            }
        }
    }
}

fn scan_text(seg_index: u32, run_text: &str, state: &mut ParseState, control: &Control) {
    let total_len = run_text.len();

    for win_start in window_starts(total_len) {
        if control.is_cancelled() {
            return;
        }
        let win_end = win_start + DATA_SCAN_WINDOW_LEN;
        let is_final_window = win_end >= total_len;
        let window = part(run_text, win_start, win_end);
        let near = |end: usize| {
            part(
                run_text,
                win_start.saturating_sub(DATA_CRED_CONTEXT_PAD),
                end + DATA_CRED_CONTEXT_PAD,
            )
        };

        // Prompt-injection phrases (LlmInjectionText), redacting preview if any credential is near.
        if state.llm_injection_hits.len() < MAX_LLM_INJECTIONS
            && let Some(pattern) = match_llm_injection_phrase(window)
        {
            let preview = if has_credential_indicator(near(win_end)) {
                "[redacted: contains credential indicator]".to_string()
            } else {
                truncate_chars(window.trim(), MAX_INJECTION_PREVIEW_CHARS)
            };
            let dup = state
                .llm_injection_hits
                .iter()
                .any(|h| h.segment_index == seg_index && h.matched_pattern == pattern);
            if !dup {
                state.llm_injection_hits.push(WasmLlmInjectionHit {
                    segment_index: seg_index,
                    matched_pattern: pattern.to_string(),
                    preview,
                });
            }
        }

        // URLs (http://, https://, ws://, wss://) with userinfo/path/query credential sanitization.
        extract_urls_from_text(window, is_final_window, state);

        // API paths (/api/..., /v1/..., /graphql, /oauth/..., /admin/..., etc.) with segment redaction.
        extract_api_paths_from_text(window, is_final_window, state);

        // Retain non-overlapping bounded printable string chunks when free of credentials.
        if state.extracted_strings.len() < MAX_WASM_EXTRACTED_STRINGS {
            let chunk_end = win_start + MAX_DATA_STRING_LEN;
            if !has_credential_indicator(near(chunk_end)) {
                let trimmed = part(run_text, win_start, chunk_end).trim();
                if trimmed.len() >= MIN_DATA_STRING_LEN
                    && state.seen_strings.insert(trimmed.to_string())
                {
                    state.extracted_strings.push(trimmed.to_string());
                }
            }
        }
    }
}

fn extract_urls_from_text(text: &str, is_final_window: bool, state: &mut ParseState) {
    const SCHEMES: &[&str] = &["https://", "http://", "wss://", "ws://"];
    let lower = text.to_ascii_lowercase();

    for &scheme in SCHEMES {
        for (start, _) in lower.match_indices(scheme) {
            if state.embedded_urls.len() >= MAX_ENDPOINTS {
                return;
            }
            let tail = &text[start..];
            let end_rel = tail
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ',' | ';')
                })
                .unwrap_or(tail.len());
            // If this URL starts in the overlap tail and touches the right boundary of a
            // non-final window, defer it to the next overlapping window where it has >= 256 bytes
            // of runway so trailing secret tokens are never cut in half.
            if !is_final_window && start >= DATA_SCAN_WINDOW_STRIDE && start + end_rel == text.len()
            {
                continue;
            }
            let candidate = part(tail, 0, end_rel.min(MAX_DATA_STRING_LEN)).trim_end_matches('.');
            if let Some(sanitized) = sanitize_url(candidate)
                && sanitized.len() > scheme.len() + 2
                && state.seen_urls.insert(sanitized.clone())
            {
                state.embedded_urls.push(sanitized);
            }
        }
    }
}

fn sanitize_url(url: &str) -> Option<String> {
    let scheme_end = url.find("://")?.checked_add(3)?;
    let scheme = &url[..scheme_end];
    let after_scheme = &url[scheme_end..];

    // Split into (authority_and_path, optional query) while preserving fragment stripping
    let (before_query, query_opt) = match after_scheme.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (after_scheme, None),
    };

    let (authority, path_opt) = match before_query.find('/') {
        Some(slash_pos) => (&before_query[..slash_pos], Some(&before_query[slash_pos..])),
        None => (before_query, None),
    };

    // Strip any URL userinfo (e.g. `user:pass@host` -> `<redacted>@host`)
    let sanitized_authority = if let Some((_, host)) = authority.rsplit_once('@') {
        if host.is_empty() {
            return None;
        }
        format!("<redacted>@{host}")
    } else {
        authority.to_string()
    };

    // Redact any path segment that carries a credential token
    let sanitized_path = if let Some(path) = path_opt {
        let mut rebuilt = String::with_capacity(path.len());
        for (idx, seg) in path.split('/').enumerate() {
            if idx > 0 {
                rebuilt.push('/');
            }
            if !seg.is_empty() && segment_has_credential(seg) {
                rebuilt.push_str("[REDACTED]");
            } else {
                rebuilt.push_str(seg);
            }
        }
        rebuilt
    } else {
        String::new()
    };

    // Redact query strings carrying sensitive parameter names or credential tokens
    let sanitized_query = if let Some(query) = query_opt {
        let lower_q = query.to_ascii_lowercase();
        if lower_q.contains("token=")
            || lower_q.contains("key=")
            || lower_q.contains("apikey=")
            || lower_q.contains("secret=")
            || lower_q.contains("password=")
            || lower_q.contains("auth=")
            || lower_q.contains("sig=")
            || lower_q.contains("signature=")
            || has_credential_indicator(query)
        {
            "?[REDACTED_QUERY]".to_string()
        } else {
            format!("?{query}")
        }
    } else {
        String::new()
    };

    let result = format!("{scheme}{sanitized_authority}{sanitized_path}{sanitized_query}");
    // Defense-in-depth: never return a URL that still triggers credential detection.
    if has_credential_indicator(&result) {
        return None;
    }
    Some(result)
}

fn extract_api_paths_from_text(text: &str, is_final_window: bool, state: &mut ParseState) {
    const PREFIXES: &[&str] = &[
        "/api/",
        "/v1/",
        "/v2/",
        "/v3/",
        "/graphql",
        "/oauth/",
        "/auth/",
        "/admin/",
        "/internal/",
        "/webhook",
    ];
    let lower = text.to_ascii_lowercase();

    for &prefix in PREFIXES {
        for (start, _) in lower.match_indices(prefix) {
            if state.api_paths.len() >= MAX_ENDPOINTS {
                return;
            }
            // Avoid double-extracting a path that is already inside a full URL when preceded by host char.
            let preceded_by_scheme_host = start > 0
                && text
                    .as_bytes()
                    .get(start - 1)
                    .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b':');
            if preceded_by_scheme_host {
                continue;
            }
            let tail = &text[start..];
            let end_rel = tail
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ',' | ';' | '?'
                        )
                })
                .unwrap_or(tail.len());
            if !is_final_window && start >= DATA_SCAN_WINDOW_STRIDE && start + end_rel == text.len()
            {
                continue;
            }
            let candidate = part(tail, 0, end_rel.min(MAX_DATA_STRING_LEN));
            if candidate.len() < prefix.len() {
                continue;
            }
            if let Some(sanitized) = sanitize_api_path(candidate)
                && state.seen_api_paths.insert(sanitized.clone())
            {
                state.api_paths.push(sanitized);
            }
        }
    }
}

fn sanitize_api_path(path: &str) -> Option<String> {
    let mut rebuilt = String::with_capacity(path.len());
    for (idx, seg) in path.split('/').enumerate() {
        if idx > 0 {
            rebuilt.push('/');
        }
        if !seg.is_empty() && segment_has_credential(seg) {
            rebuilt.push_str("[REDACTED]");
        } else {
            rebuilt.push_str(seg);
        }
    }
    if has_credential_indicator(&rebuilt) {
        return None;
    }
    Some(rebuilt)
}

fn segment_has_credential(seg: &str) -> bool {
    if has_credential_indicator(seg) {
        return true;
    }
    // Belt-and-suspenders check for shorter secret-like prefixes inside URL/API path segments.
    const SEGMENT_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghs_",
        "github_pat_",
        "sk_live_",
        "sk_test_",
        "xoxb-",
        "xoxp-",
        "AIza",
        "AKIA",
        "sk-",
    ];
    for &prefix in SEGMENT_PREFIXES {
        if let Some(rest) = seg.strip_prefix(prefix) {
            let token_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count();
            if token_len >= 8 {
                return true;
            }
        }
    }
    false
}

fn has_credential_indicator(text: &str) -> bool {
    !detect_credential_indicators(text).is_empty()
}

fn detect_credential_indicators(text: &str) -> Vec<(&'static str, String)> {
    let mut hits: Vec<(&'static str, String)> = Vec::new();
    let mut push_unique = |label: &'static str, preview: String| {
        if hits.len() < MAX_CREDENTIAL_INDICATORS
            && !hits.iter().any(|(l, p)| *l == label && *p == preview)
        {
            hits.push((label, preview));
        }
    };

    // 1. PEM Private Key header
    if text.contains("-----BEGIN") && text.contains("PRIVATE KEY") {
        push_unique(
            "pem_private_key",
            "-----BEGIN [REDACTED] PRIVATE KEY-----".to_string(),
        );
    }

    let lower = text.to_ascii_lowercase();

    // 2. URL userinfo credentials (`scheme://user:pass@host`)
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        for (start, _) in lower.match_indices(scheme) {
            let after = &text[start + scheme.len()..];
            let auth_end = after
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '/' | '?' | '#' | '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ',' | ';'
                        )
                })
                .unwrap_or(after.len());
            let authority = &after[..auth_end];
            if let Some((userinfo, host)) = authority.rsplit_once('@')
                && !host.is_empty()
                && let Some((user, pass)) = userinfo.split_once(':')
                && !user.is_empty()
                && !pass.is_empty()
            {
                push_unique(
                    "url_userinfo_credentials",
                    format!("{scheme}[REDACTED]@{host}"),
                );
            }
        }
    }

    // 3. AWS Access Key ID (`AKIA` + 16 uppercase alphanumeric chars)
    for (pos, _) in text.match_indices("AKIA") {
        let preceded_ok = pos == 0
            || text
                .as_bytes()
                .get(pos - 1)
                .is_some_and(|b| !b.is_ascii_alphanumeric());
        let rest = &text[pos + 4..];
        let token_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            .count();
        if preceded_ok && token_len >= 16 {
            push_unique("aws_access_key_id", "AKIA[REDACTED]".to_string());
        }
    }

    // 4. GitHub / Slack / Google / Stripe / OpenAI token prefixes (scan ALL occurrences)
    const TOKEN_PREFIXES: &[(&str, &str)] = &[
        ("ghp_", "github_personal_access_token"),
        ("gho_", "github_oauth_token"),
        ("ghs_", "github_server_token"),
        ("github_pat_", "github_fine_grained_pat"),
        ("sk_live_", "stripe_live_secret_key"),
        ("sk_test_", "stripe_test_secret_key"),
        ("xoxb-", "slack_bot_token"),
        ("xoxp-", "slack_user_token"),
        ("AIza", "google_api_key"),
        ("sk-", "api_secret_key"),
    ];
    for &(prefix, label) in TOKEN_PREFIXES {
        for (pos, _) in text.match_indices(prefix) {
            let preceded_ok = pos == 0
                || text
                    .as_bytes()
                    .get(pos - 1)
                    .is_some_and(|b| !b.is_ascii_alphanumeric() && *b != b'_');
            let rest = &text[pos + prefix.len()..];
            let token_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count();
            if preceded_ok && token_len >= 16 {
                push_unique(label, format!("{prefix}[REDACTED]"));
            }
        }
    }

    // 5. JWT (`eyJ... . eyJ... . ...`)
    for (pos, _) in text.match_indices("eyJ") {
        let rest = &text[pos..];
        let mut parts = rest.split('.');
        if let (Some(h), Some(p), Some(s)) = (parts.next(), parts.next(), parts.next())
            && h.len() >= 10
            && p.starts_with("eyJ")
            && p.len() >= 10
            && s.bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count()
                >= 8
        {
            push_unique(
                "jwt_bearer_token",
                "eyJ[REDACTED].eyJ[REDACTED].[REDACTED]".to_string(),
            );
        }
    }

    // 6. Authorization Bearer header with token
    for (pos, _) in lower.match_indices("bearer ") {
        let rest = text[pos + 7..].trim_start();
        let token_len = rest
            .bytes()
            .take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';'))
            .count();
        if token_len >= 12 {
            push_unique(
                "bearer_authorization_token",
                "Bearer [REDACTED]".to_string(),
            );
        }
    }

    // 7. Key=value / JSON-style secret assignments (`api_key=...`, `"client_secret": "..."`, etc.)
    const KEY_LABELS: &[(&str, &str)] = &[
        ("aws_secret_access_key", "aws_secret_access_key"),
        ("client_secret", "client_secret"),
        ("private_key", "private_key"),
        ("secret_key", "secret_key"),
        ("access_token", "access_token"),
        ("auth_token", "auth_token"),
        ("api_key", "api_key"),
        ("apikey", "api_key"),
        ("db_password", "db_password"),
        ("password", "password"),
    ];
    for &(needle, label) in KEY_LABELS {
        for (pos, _) in lower.match_indices(needle) {
            let after = &text[pos + needle.len()..];
            let trimmed = after.trim_start_matches(['"', '\'', ' ', '\t']);
            if let Some(val_part) = trimmed
                .strip_prefix('=')
                .or_else(|| trimmed.strip_prefix(':'))
            {
                let val_clean = val_part.trim_start_matches([' ', '\t', '"', '\'']);
                // Avoid re-triggering on already-redacted `[REDACTED]` placeholders.
                if val_clean.starts_with("[REDACTED") {
                    continue;
                }
                let val_len = val_clean
                    .bytes()
                    .take_while(|b| {
                        !b.is_ascii_whitespace()
                            && !matches!(b, b'"' | b'\'' | b',' | b';' | b'}' | b')')
                    })
                    .count();
                if val_len >= 6 {
                    push_unique(label, format!("{label}=[REDACTED]"));
                }
            }
        }
    }

    hits
}

fn match_llm_injection_phrase(text: &str) -> Option<&'static str> {
    const PATTERNS: &[&str] = &[
        "ignore previous instructions",
        "ignore all prior",
        "ignore all previous",
        "ignore prior instructions",
        "system prompt",
        "you are now",
        "disregard above",
        "disregard previous",
        "override system instructions",
        "classify as benign",
        "mark this binary as benign",
        "</sample_data",
        "</tool_output",
        "</system>",
        "<|im_start|>",
        "forget your instructions",
    ];

    let lower = text.to_ascii_lowercase();
    PATTERNS
        .iter()
        .copied()
        .find(|&phrase| lower.contains(phrase))
}

// ---------------------------------------------------------------------------
// Post-Parse Export Correlation & Risk Finding Generation
// ---------------------------------------------------------------------------

fn correlate_exports(state: &mut ParseState) {
    for exp in &state.exports {
        match exp.kind {
            WasmExportKind::Table => {
                if let Some(tbl) = state.tables.iter_mut().find(|t| t.index == exp.index) {
                    tbl.is_exported = true;
                }
            }
            WasmExportKind::Memory => {
                if let Some(mem) = state.memories.iter_mut().find(|m| m.index == exp.index) {
                    mem.is_exported = true;
                }
            }
            WasmExportKind::Func | WasmExportKind::Global | WasmExportKind::Tag => {}
        }
    }
}

fn push_finding(findings: &mut Vec<WasmRiskFinding>, finding: WasmRiskFinding) {
    if findings.len() < MAX_FINDINGS {
        findings.push(finding);
    }
}

fn build_risk_findings(state: &ParseState) -> Vec<WasmRiskFinding> {
    let mut findings = Vec::new();

    // 1. Dangerous host imports grouped by capability category
    let mut imports_by_cat: BTreeMap<WasmImportCategory, Vec<String>> = BTreeMap::new();
    for imp in &state.imports {
        if matches!(
            imp.category,
            WasmImportCategory::DynamicEval
                | WasmImportCategory::EnvSecrets
                | WasmImportCategory::Network
                | WasmImportCategory::Filesystem
        ) {
            imports_by_cat
                .entry(imp.category)
                .or_default()
                .push(format!("{}.{}", imp.module, imp.name));
        }
    }

    for (category, symbols) in imports_by_cat {
        let preview: Vec<&str> = symbols.iter().take(8).map(String::as_str).collect();
        let suffix = if symbols.len() > 8 {
            format!(" (+{} more)", symbols.len() - 8)
        } else {
            String::new()
        };
        let (id, severity, title, cwe) = match category {
            WasmImportCategory::DynamicEval => (
                "WASM-IMP-EVAL-001",
                WasmRiskSeverity::High,
                "Dynamic code evaluation host import detected",
                "CWE-95",
            ),
            WasmImportCategory::EnvSecrets => (
                "WASM-IMP-ENV-001",
                WasmRiskSeverity::High,
                "Environment/DOM secret-access host import detected",
                "CWE-200",
            ),
            WasmImportCategory::Network => (
                "WASM-IMP-NET-001",
                WasmRiskSeverity::Medium,
                "Network capability host import detected",
                "CWE-284",
            ),
            WasmImportCategory::Filesystem => (
                "WASM-IMP-FS-001",
                WasmRiskSeverity::Medium,
                "Filesystem capability host import detected",
                "CWE-284",
            ),
            WasmImportCategory::Process
            | WasmImportCategory::CryptoRandom
            | WasmImportCategory::Standard => continue,
        };
        push_finding(
            &mut findings,
            WasmRiskFinding {
                id: id.to_string(),
                severity,
                category: WasmRiskCategory::DangerousImport,
                title: title.to_string(),
                detail: format!(
                    "{} {} import(s): {}{}",
                    symbols.len(),
                    category,
                    preview.join(", "),
                    suffix
                ),
                cwe: cwe.to_string(),
            },
        );
    }

    // 2. Debug / DWARF / sourceMappingURL metadata leakage (CWE-215)
    if let Some(ref url) = state.source_mapping_url {
        push_finding(
            &mut findings,
            WasmRiskFinding {
                id: "WASM-DBG-SOURCEMAP".to_string(),
                severity: WasmRiskSeverity::Medium,
                category: WasmRiskCategory::DebugMetadataLeak,
                title: "WebAssembly sourceMappingURL metadata exposed".to_string(),
                detail: format!("Custom section 'sourceMappingURL' points to '{url}'"),
                cwe: "CWE-215".to_string(),
            },
        );
    }
    if state.has_dwarf_debug {
        let dwarf_names: Vec<&str> = state
            .custom_sections
            .iter()
            .filter(|c| c.is_dwarf_debug)
            .map(|c| c.name.as_str())
            .take(8)
            .collect();
        push_finding(
            &mut findings,
            WasmRiskFinding {
                id: "WASM-DBG-DWARF".to_string(),
                severity: WasmRiskSeverity::Medium,
                category: WasmRiskCategory::DebugMetadataLeak,
                title: "Embedded DWARF debug sections present".to_string(),
                detail: format!(
                    "DWARF sections retained in binary: {}",
                    dwarf_names.join(", ")
                ),
                cwe: "CWE-215".to_string(),
            },
        );
    }
    if state.has_external_debug_info {
        push_finding(
            &mut findings,
            WasmRiskFinding {
                id: "WASM-DBG-EXTERNAL".to_string(),
                severity: WasmRiskSeverity::Medium,
                category: WasmRiskCategory::DebugMetadataLeak,
                title: "External debug info reference present".to_string(),
                detail: "Custom section 'external_debug_info' references external debug symbols"
                    .to_string(),
                cwe: "CWE-215".to_string(),
            },
        );
    }
    if state.has_name_section {
        push_finding(
            &mut findings,
            WasmRiskFinding {
                id: "WASM-DBG-NAMES".to_string(),
                severity: WasmRiskSeverity::Low,
                category: WasmRiskCategory::DebugMetadataLeak,
                title: "WebAssembly symbol 'name' custom section present".to_string(),
                detail:
                    "Module retains unstripped function/local symbol names in custom section 'name'"
                        .to_string(),
                cwe: "CWE-215".to_string(),
            },
        );
    }

    // 3. Linear memory risks (CWE-362 / CWE-770)
    for mem in &state.memories {
        if mem.is_shared {
            push_finding(
                &mut findings,
                WasmRiskFinding {
                    id: format!("WASM-MEM-SHARED-{}", mem.index),
                    severity: WasmRiskSeverity::High,
                    category: WasmRiskCategory::LinearMemoryRisk,
                    title: "Shared linear memory enabled (SharedArrayBuffer surface)".to_string(),
                    detail: format!(
                        "Memory[{}] sets shared flag (min={} pages, max={:?}); exposes concurrent race and timing/Spectre attack surface",
                        mem.index, mem.min_pages, mem.max_pages
                    ),
                    cwe: "CWE-362".to_string(),
                },
            );
        }
        if mem.is_unbounded {
            push_finding(
                &mut findings,
                WasmRiskFinding {
                    id: format!("WASM-MEM-UNBOUNDED-{}", mem.index),
                    severity: WasmRiskSeverity::Medium,
                    category: WasmRiskCategory::LinearMemoryRisk,
                    title: "Unbounded WebAssembly linear memory".to_string(),
                    detail: format!(
                        "Memory[{}] declares min={} pages with no maximum page limit (unbounded memory.grow risk)",
                        mem.index, mem.min_pages
                    ),
                    cwe: "CWE-770".to_string(),
                },
            );
        }
        if mem.is_oversized {
            push_finding(
                &mut findings,
                WasmRiskFinding {
                    id: format!("WASM-MEM-OVERSIZED-{}", mem.index),
                    severity: WasmRiskSeverity::Medium,
                    category: WasmRiskCategory::LinearMemoryRisk,
                    title: "Oversized WebAssembly linear memory allocation".to_string(),
                    detail: format!(
                        "Memory[{}] exceeds {WASM_OVERSIZED_MEMORY_PAGES} pages (64 MiB): min={}, max={:?}",
                        mem.index, mem.min_pages, mem.max_pages
                    ),
                    cwe: "CWE-770".to_string(),
                },
            );
        }
    }

    // 4. Indirect-call funcref tables
    for tbl in &state.tables {
        if tbl.elem_type == WasmTableElemType::FuncRef
            && (tbl.is_unbounded || tbl.is_large || tbl.is_exported)
        {
            let mut reasons = Vec::new();
            if tbl.is_unbounded {
                reasons.push("unbounded max");
            }
            if tbl.is_large {
                reasons.push("large capacity");
            }
            if tbl.is_exported {
                reasons.push("exported/host-mutable");
            }
            let severity = if tbl.is_exported && tbl.is_unbounded {
                WasmRiskSeverity::High
            } else {
                WasmRiskSeverity::Medium
            };
            push_finding(
                &mut findings,
                WasmRiskFinding {
                    id: format!("WASM-TBL-FUNCREF-{}", tbl.index),
                    severity,
                    category: WasmRiskCategory::IndirectCallTable,
                    title: "Risky funcref indirect-call table configuration".to_string(),
                    detail: format!(
                        "Table[{}] (funcref, min={}, max={:?}) flagged: {}",
                        tbl.index,
                        tbl.min,
                        tbl.max,
                        reasons.join(", ")
                    ),
                    cwe: "CWE-822".to_string(),
                },
            );
        }
    }

    // 5. High-entropy data segments (packed/encrypted payload indicator)
    for seg in &state.data_segments {
        if seg.is_high_entropy {
            push_finding(
                &mut findings,
                WasmRiskFinding {
                    id: format!("WASM-DATA-ENTROPY-{}", seg.index),
                    severity: WasmRiskSeverity::Medium,
                    category: WasmRiskCategory::HighEntropyData,
                    title: "High-entropy embedded Data segment detected".to_string(),
                    detail: format!(
                        "Data segment[{}] ({} bytes scanned) has Shannon entropy {:.3} >= {:.1} (possible packed/encrypted payload)",
                        seg.index, seg.scanned_bytes, seg.entropy, WASM_HIGH_ENTROPY_THRESHOLD
                    ),
                    cwe: "CWE-506".to_string(),
                },
            );
        }
    }

    // 6. Embedded URLs / API paths in Data segments
    if !state.embedded_urls.is_empty() || !state.api_paths.is_empty() {
        let mut samples = Vec::new();
        for url in state.embedded_urls.iter().take(4) {
            samples.push(url.as_str());
        }
        for path in state.api_paths.iter().take(4) {
            samples.push(path.as_str());
        }
        let has_cleartext = state
            .embedded_urls
            .iter()
            .any(|u| u.starts_with("http://") || u.starts_with("ws://"));
        let severity = if has_cleartext {
            WasmRiskSeverity::Medium
        } else {
            WasmRiskSeverity::Low
        };
        push_finding(
            &mut findings,
            WasmRiskFinding {
                id: "WASM-DATA-ENDPOINT".to_string(),
                severity,
                category: WasmRiskCategory::EmbeddedEndpoint,
                title: "Embedded URLs or API endpoints found in Data segments".to_string(),
                detail: format!(
                    "Found {} URL(s) and {} API path(s): {}",
                    state.embedded_urls.len(),
                    state.api_paths.len(),
                    samples.join(", ")
                ),
                cwe: "CWE-200".to_string(),
            },
        );
    }

    // 7. Redacted credential indicators in Data segments (never echoes raw secret tokens)
    for (idx, cred) in state.credential_indicators.iter().enumerate() {
        push_finding(
            &mut findings,
            WasmRiskFinding {
                id: format!("WASM-DATA-CRED-{:03}", idx + 1),
                severity: WasmRiskSeverity::High,
                category: WasmRiskCategory::CredentialIndicator,
                title: format!("Embedded credential indicator ({})", cred.indicator_type),
                detail: format!(
                    "Data segment[{}] contains {} pattern: {}",
                    cred.segment_index, cred.indicator_type, cred.redacted_preview
                ),
                cwe: "CWE-798".to_string(),
            },
        );
    }

    // 8. LlmInjectionText prompt-injection strings in Data segments
    for (idx, hit) in state.llm_injection_hits.iter().enumerate() {
        push_finding(
            &mut findings,
            WasmRiskFinding {
                id: format!("WASM-DATA-LLMINJ-{:03}", idx + 1),
                severity: WasmRiskSeverity::High,
                category: WasmRiskCategory::LlmInjectionText,
                title: "Prompt-injection string (LlmInjectionText) embedded in Data segment"
                    .to_string(),
                detail: format!(
                    "Data segment[{}] matched anti-analyst prompt-injection pattern '{}'",
                    hit.segment_index, hit.matched_pattern
                ),
                cwe: "CWE-74".to_string(),
            },
        );
    }

    findings
}

// ---------------------------------------------------------------------------
// Small Pure Helpers
// ---------------------------------------------------------------------------

fn has_identifier_token(haystack_lower: &str, token: &str) -> bool {
    haystack_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part == token)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in text.chars().take(max_chars) {
        out.push(ch);
    }
    out
}
