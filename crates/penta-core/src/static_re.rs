//! Zero-`unsafe`, strictly bounds-checked static binary triage engine for hostile inputs.
//!
//! Inspired by `stvemillertime/staticbench` and `pgarba/kraftwerk/docs/security.md`, this module
//! performs pure-Rust static inspection across ELF (32/64 LE/BE), PE (PE32/PE32+), Mach-O
//! (32/64 LE/BE and Fat Universal), WebAssembly (`.wasm`), and Android DEX binaries without
//! ever trusting attacker-controlled counts, offsets, string tables, or ULEB128 varints.
//!
//! Every parser enforces hard bounds (`MAX_FILE_BYTES`, `MAX_SECTIONS`, `MAX_LOAD_COMMANDS`,
//! `MAX_IMPORTS`, `MAX_STRINGS`, `MAX_ULEB_BYTES`) before looping or allocating so malformed
//! binaries never panic, infinite-loop, or trigger OOMs.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum binary payload size accepted by [`triage_binary`] (64 MiB).
pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of sections parsed from any binary format.
pub const MAX_SECTIONS: usize = 256;
/// Maximum number of ELF program headers inspected.
pub const MAX_PROGRAM_HEADERS: usize = 256;
/// Maximum number of Mach-O load commands walked.
pub const MAX_LOAD_COMMANDS: usize = 512;
/// Maximum number of imports or exports parsed.
pub const MAX_IMPORTS: usize = 1024;
/// Maximum number of extracted strings retained.
pub const MAX_STRINGS: usize = 4096;
/// Maximum number of bytes accepted for a 32-bit ULEB128 integer.
pub const MAX_ULEB_BYTES: usize = 5;
/// Maximum number of architecture slices parsed from a Mach-O Fat header.
pub const MAX_FAT_ARCHS: usize = 32;
/// Maximum prefix scanned by the single-byte XOR indicator scanner (256 KiB).
pub const MAX_XOR_SCAN_BYTES: usize = 256 * 1024;
/// Maximum number of single-byte XOR indicator hits retained.
pub const MAX_XOR_HITS: usize = 128;
/// Minimum extracted string length (ASCII or UTF-16LE characters).
pub const MIN_STRING_LEN: usize = 4;
/// Maximum extracted string length (ASCII or UTF-16LE characters).
pub const MAX_STRING_LEN: usize = 256;
/// Shannon entropy threshold (bits/byte) above which a section is flagged as high-entropy.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
/// Default goodware count threshold above which a malware-0 string is dimmed as chaff.
pub const DEFAULT_CHAFF_GOODWARE_THRESHOLD: u32 = 5;

const MAX_SECTION_NAME_BYTES: usize = 128;
const MAX_WASM_NAME_BYTES: usize = 256;
const MAX_YARA_HEX_LEN: usize = 4096;

/// Errors returned by the static triage engine and YARA-X generator.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StaticReError {
    /// Input exceeds [`MAX_FILE_BYTES`].
    #[error("binary input too large: {actual} bytes exceeds hard cap of {max} bytes")]
    InputTooLarge { actual: usize, max: usize },
    /// YARA-X rule identifier failed strict ASCII identifier validation.
    #[error(
        "invalid YARA-X rule name '{0}': must match [A-Za-z_][A-Za-z0-9_]{{0,63}} and not be a reserved keyword"
    )]
    InvalidRuleName(String),
    /// YARA-X generation requires at least one cart item.
    #[error("cannot generate YARA-X rule from an empty evidence cart")]
    EmptyYaraCart,
    /// Hex pattern supplied to YARA-X generator is malformed or unsafe.
    #[error("invalid YARA-X hex pattern: {0}")]
    InvalidHexPattern(String),
}

/// Supported executable and bytecode container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BinaryFormat {
    Elf,
    Pe,
    MachO,
    MachOFat,
    Wasm,
    Dex,
    Unknown,
}

impl BinaryFormat {
    /// Stable lowercase identifier suitable for metadata and reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::Pe => "pe",
            Self::MachO => "macho",
            Self::MachOFat => "macho_fat",
            Self::Wasm => "wasm",
            Self::Dex => "dex",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for BinaryFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Byte order of a parsed binary header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Endianness {
    Little,
    Big,
    Unknown,
}

/// Summary of a binary section (ELF section, PE section, Mach-O section, Wasm section, DEX region).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionSummary {
    pub name: String,
    pub file_offset: u64,
    pub file_size: u64,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub entropy: f64,
}

impl SectionSummary {
    /// Returns `true` when the section is simultaneously writable and executable.
    #[must_use]
    pub const fn is_wx(&self) -> bool {
        self.writable && self.executable
    }

    /// Returns `true` when the section is readable, writable, and executable.
    #[must_use]
    pub const fn is_rwx(&self) -> bool {
        self.readable && self.writable && self.executable
    }
}

/// Binary exploit-mitigation flags detected across ELF, PE, and Mach-O headers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryMitigations {
    pub pie: Option<bool>,
    pub nx: Option<bool>,
    pub relro: Option<bool>,
    pub aslr: Option<bool>,
    pub dep: Option<bool>,
    pub cfg: Option<bool>,
    pub high_entropy_va: Option<bool>,
}

/// Security and structural anomalies observed during static triage.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TriageAnomaly {
    /// Section Shannon entropy reached or exceeded [`HIGH_ENTROPY_THRESHOLD`].
    /// `entropy_milli` stores `round(entropy * 1000.0)` for exact equality/hashing.
    HighEntropySection { name: String, entropy_milli: u32 },
    /// Writable + executable section or segment detected.
    RwxSection { name: String },
    /// Header, table, offset, or varint was truncated, out of bounds, or malformed.
    TruncatedHeader { detail: String },
    /// Trailing overlay bytes exist beyond the declared binary structure.
    OverlayPresent { overlay_bytes: u64 },
    /// Non-executable stack / DEP mitigation is absent or disabled.
    MissingNx,
    /// Position-independent executable (PIE) or ASLR (`DYNAMIC_BASE`) is disabled.
    MissingPieOrAslr,
}

/// Summary of one architecture slice in a Mach-O Fat Universal binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FatArchSummary {
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub arch_name: String,
    pub offset: u64,
    pub size: u64,
    pub align: u32,
}

/// WebAssembly-specific metadata extracted from a `.wasm` module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmSummary {
    pub version: u32,
    pub section_ids: Vec<u8>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
}

/// Android DEX header summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexSummary {
    pub version: String,
    pub declared_file_size: u32,
    pub actual_file_size: u64,
    pub header_size: u32,
    pub string_ids_size: u32,
    pub type_ids_size: u32,
    pub proto_ids_size: u32,
    pub field_ids_size: u32,
    pub method_ids_size: u32,
    pub class_defs_size: u32,
    pub has_adler32_checksum: bool,
    pub adler32_valid: bool,
    pub has_sha1_signature: bool,
}

/// Character encoding of an extracted string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

/// Malware vs. goodware corpus observation counts for a string or evidence token.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Prevalence {
    pub malware: u32,
    pub goodware: u32,
}

/// Extracted ASCII or UTF-16LE string with exact file offset and optional corpus prevalence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedString {
    pub offset: u64,
    pub encoding: StringEncoding,
    pub value: String,
    pub prevalence: Option<Prevalence>,
    pub is_chaff: bool,
}

/// Single-byte XOR decoded indicator discovered in the scanned binary prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XorStringHit {
    pub xor_key: u8,
    pub offset: u64,
    pub indicator: String,
    pub decoded_preview: String,
}

/// Category of structured static-triage evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EvidenceKind {
    ExtractedString,
    XorDecodedIndicator,
    HighEntropySection,
    RwxSection,
    LlmInjectionText,
    ImportSymbol,
    ExportSymbol,
}

/// Individual static triage evidence record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageEvidence {
    pub kind: EvidenceKind,
    pub offset: Option<u64>,
    pub detail: String,
    pub matched_pattern: Option<String>,
    pub prevalence: Option<Prevalence>,
    pub is_chaff: bool,
}

/// Corpus tracking malware and goodware prevalence to dim noisy benign "chaff" strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChaffCorpus {
    counts: BTreeMap<String, Prevalence>,
    goodware_dim_threshold: u32,
}

impl Default for ChaffCorpus {
    fn default() -> Self {
        Self::new(DEFAULT_CHAFF_GOODWARE_THRESHOLD)
    }
}

impl ChaffCorpus {
    /// Create a new empty corpus with the given goodware dimming threshold.
    ///
    /// A token is marked as chaff when `goodware > goodware_dim_threshold` and `malware == 0`.
    #[must_use]
    pub fn new(goodware_dim_threshold: u32) -> Self {
        Self {
            counts: BTreeMap::new(),
            goodware_dim_threshold,
        }
    }

    /// Configured threshold above which zero-malware goodware strings are dimmed as chaff.
    #[must_use]
    pub const fn goodware_dim_threshold(&self) -> u32 {
        self.goodware_dim_threshold
    }

    /// Record malware observations for `token` using saturating addition.
    pub fn record_malware(&mut self, token: &str, count: u32) {
        let entry = self.counts.entry(token.to_string()).or_default();
        entry.malware = entry.malware.saturating_add(count);
    }

    /// Record goodware observations for `token` using saturating addition.
    pub fn record_goodware(&mut self, token: &str, count: u32) {
        let entry = self.counts.entry(token.to_string()).or_default();
        entry.goodware = entry.goodware.saturating_add(count);
    }

    /// Look up `(malware, goodware)` counts for `token`.
    #[must_use]
    pub fn lookup(&self, token: &str) -> Prevalence {
        self.counts.get(token).copied().unwrap_or_default()
    }

    /// Returns `true` when `token` appears exclusively in goodware above the threshold.
    #[must_use]
    pub fn is_chaff(&self, token: &str) -> bool {
        let p = self.lookup(token);
        p.malware == 0 && p.goodware > self.goodware_dim_threshold
    }
}

/// Evidence selection item fed into [`generate_yara_x_rule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum YaraCartItem {
    /// Text string literal with optional YARA modifiers.
    TextString {
        value: String,
        ascii: bool,
        wide: bool,
        nocase: bool,
    },
    /// Hex byte pattern (e.g. `"4D 5A ?? 00"` or `"{ 7F 45 4C 46 }"`).
    HexPattern(String),
    /// Section name matched as an ASCII literal.
    SectionName(String),
}

/// Complete static triage report for a binary sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StaticTriageReport {
    pub format: BinaryFormat,
    pub architecture: String,
    pub bits: Option<u8>,
    pub endianness: Endianness,
    pub size_bytes: u64,
    pub sha256: String,
    pub blake3: String,
    pub overall_entropy: f64,
    pub mitigations: BinaryMitigations,
    pub sections: Vec<SectionSummary>,
    pub overlay_size: u64,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub fat_arches: Vec<FatArchSummary>,
    pub wasm: Option<WasmSummary>,
    pub dex: Option<DexSummary>,
    pub anomalies: Vec<TriageAnomaly>,
    pub strings: Vec<ExtractedString>,
    pub xor_hits: Vec<XorStringHit>,
    pub evidence: Vec<TriageEvidence>,
    pub has_llm_injection: bool,
}

/// Identify the binary container format from magic bytes without panicking.
#[must_use]
pub fn detect_format(bytes: &[u8]) -> BinaryFormat {
    if bytes.starts_with(b"\x7fELF") {
        return BinaryFormat::Elf;
    }
    if bytes.starts_with(b"\x00asm") {
        return BinaryFormat::Wasm;
    }
    if bytes.starts_with(b"dex\n") {
        return BinaryFormat::Dex;
    }
    if bytes.len() >= 4 {
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if matches!(
            magic,
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
        ) {
            return BinaryFormat::MachO;
        }
        if matches!(magic, [0xca, 0xfe, 0xba, 0xbe] | [0xbe, 0xba, 0xfe, 0xca]) {
            return BinaryFormat::MachOFat;
        }
    }
    if bytes.starts_with(b"MZ") && bytes.len() >= 64 {
        return BinaryFormat::Pe;
    }
    BinaryFormat::Unknown
}

/// Run the full static binary triage pipeline without a chaff corpus.
pub fn triage_binary(bytes: &[u8]) -> Result<StaticTriageReport, StaticReError> {
    triage_binary_with_corpus(bytes, None)
}

/// Run the full static binary triage pipeline, optionally scoring strings against `corpus`.
pub fn triage_binary_with_corpus(
    bytes: &[u8],
    corpus: Option<&ChaffCorpus>,
) -> Result<StaticTriageReport, StaticReError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(StaticReError::InputTooLarge {
            actual: bytes.len(),
            max: MAX_FILE_BYTES,
        });
    }

    let format = detect_format(bytes);
    let sha256 = sha256_hex(bytes);
    let blake3 = blake3::hash(bytes).to_hex().to_string();
    let overall_entropy = shannon_entropy(bytes);

    let mut parsed = ParsedContainer::default();
    match format {
        BinaryFormat::Elf => parse_elf(bytes, &mut parsed),
        BinaryFormat::Pe => parse_pe(bytes, &mut parsed),
        BinaryFormat::MachO => parse_macho(bytes, &mut parsed),
        BinaryFormat::MachOFat => parse_macho_fat(bytes, &mut parsed),
        BinaryFormat::Wasm => parse_wasm(bytes, &mut parsed),
        BinaryFormat::Dex => parse_dex(bytes, &mut parsed),
        BinaryFormat::Unknown => {}
    }

    let mut strings = extract_strings(bytes, MAX_STRINGS);
    if let Some(chaff) = corpus {
        for s in &mut strings {
            s.prevalence = Some(chaff.lookup(&s.value));
            s.is_chaff = chaff.is_chaff(&s.value);
        }
    }

    let xor_hits = scan_single_byte_xor(bytes);

    let mut evidence = Vec::new();
    for sec in &parsed.sections {
        if sec.entropy >= HIGH_ENTROPY_THRESHOLD {
            evidence.push(TriageEvidence {
                kind: EvidenceKind::HighEntropySection,
                offset: Some(sec.file_offset),
                detail: format!("section '{}' entropy {:.3}", sec.name, sec.entropy),
                matched_pattern: None,
                prevalence: None,
                is_chaff: false,
            });
        }
        if sec.is_wx() {
            evidence.push(TriageEvidence {
                kind: EvidenceKind::RwxSection,
                offset: Some(sec.file_offset),
                detail: format!("section '{}' is writable and executable", sec.name),
                matched_pattern: None,
                prevalence: None,
                is_chaff: false,
            });
        }
    }

    for imp in &parsed.imports {
        let (prev, is_chaff) = corpus
            .map(|c| (Some(c.lookup(imp)), c.is_chaff(imp)))
            .unwrap_or((None, false));
        evidence.push(TriageEvidence {
            kind: EvidenceKind::ImportSymbol,
            offset: None,
            detail: imp.clone(),
            matched_pattern: None,
            prevalence: prev,
            is_chaff,
        });
    }

    for exp in &parsed.exports {
        let (prev, is_chaff) = corpus
            .map(|c| (Some(c.lookup(exp)), c.is_chaff(exp)))
            .unwrap_or((None, false));
        evidence.push(TriageEvidence {
            kind: EvidenceKind::ExportSymbol,
            offset: None,
            detail: exp.clone(),
            matched_pattern: None,
            prevalence: prev,
            is_chaff,
        });
    }

    for hit in &xor_hits {
        evidence.push(TriageEvidence {
            kind: EvidenceKind::XorDecodedIndicator,
            offset: Some(hit.offset),
            detail: format!("xor(0x{:02x}): {}", hit.xor_key, hit.decoded_preview),
            matched_pattern: Some(hit.indicator.clone()),
            prevalence: None,
            is_chaff: false,
        });
    }

    let mut llm_injections = detect_llm_injection_strings(&strings);
    for hit in &xor_hits {
        if let Some(phrase) = match_llm_injection_phrase(&hit.decoded_preview) {
            llm_injections.push(TriageEvidence {
                kind: EvidenceKind::LlmInjectionText,
                offset: Some(hit.offset),
                detail: hit.decoded_preview.clone(),
                matched_pattern: Some(phrase.to_string()),
                prevalence: None,
                is_chaff: false,
            });
        }
    }
    let has_llm_injection = !llm_injections.is_empty();
    evidence.extend(llm_injections);

    Ok(StaticTriageReport {
        format,
        architecture: parsed.architecture,
        bits: parsed.bits,
        endianness: parsed.endianness,
        size_bytes: bytes.len() as u64,
        sha256,
        blake3,
        overall_entropy,
        mitigations: parsed.mitigations,
        sections: parsed.sections,
        overlay_size: parsed.overlay_size,
        imports: parsed.imports,
        exports: parsed.exports,
        fat_arches: parsed.fat_arches,
        wasm: parsed.wasm,
        dex: parsed.dex,
        anomalies: parsed.anomalies,
        strings,
        xor_hits,
        evidence,
        has_llm_injection,
    })
}

/// Compute exact Shannon entropy in bits per byte (`0.0..=8.0`).
#[must_use]
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy.clamp(0.0, 8.0)
}

/// Compute lowercase hexadecimal FIPS 180-4 SHA-256 digest in pure Rust.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |st: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, &chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
        st[4] = st[4].wrapping_add(e);
        st[5] = st[5].wrapping_add(f);
        st[6] = st[6].wrapping_add(g);
        st[7] = st[7].wrapping_add(h);
    };

    let (full_chunks, rem) = bytes.as_chunks::<64>();
    for block in full_chunks {
        compress(&mut state, block);
    }

    let mut pad = [0u8; 64];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    if rem.len() >= 56 {
        compress(&mut state, &pad);
        pad = [0u8; 64];
    }
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut state, &pad);

    let mut out = String::with_capacity(64);
    for word in state {
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

/// Extract bounded printable ASCII (`4..=256` chars) and UTF-16LE (`4..=256` chars) strings
/// with exact file offsets.
#[must_use]
pub fn extract_strings(bytes: &[u8], max_strings: usize) -> Vec<ExtractedString> {
    let cap = max_strings.min(MAX_STRINGS);
    if cap == 0 || bytes.is_empty() {
        return Vec::new();
    }

    let mut results = Vec::new();

    // 1. ASCII pass
    let mut i = 0usize;
    while i < bytes.len() && results.len() < cap {
        if is_printable_ascii(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_printable_ascii(bytes[i]) && (i - start) < MAX_STRING_LEN {
                i += 1;
            }
            if i - start >= MIN_STRING_LEN
                && let Ok(text) = std::str::from_utf8(&bytes[start..i])
            {
                results.push(ExtractedString {
                    offset: start as u64,
                    encoding: StringEncoding::Ascii,
                    value: text.to_string(),
                    prevalence: None,
                    is_chaff: false,
                });
            }
            // Skip any remaining contiguous printable bytes beyond MAX_STRING_LEN so one giant
            // ASCII blob does not fragment into dozens of artificial strings.
            while i < bytes.len() && is_printable_ascii(bytes[i]) {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    // 2. UTF-16LE pass (printable ASCII byte followed by 0x00).
    // Do not absorb the trailing byte of a preceding NUL-terminated ASCII string.
    let mut j = 0usize;
    while j + 1 < bytes.len() && results.len() < cap {
        let preceded_by_ascii = j > 0 && is_printable_ascii(bytes[j - 1]);
        if !preceded_by_ascii && is_printable_ascii(bytes[j]) && bytes[j + 1] == 0x00 {
            let start = j;
            let mut buf = String::new();
            while j + 1 < bytes.len()
                && is_printable_ascii(bytes[j])
                && bytes[j + 1] == 0x00
                && buf.len() < MAX_STRING_LEN
            {
                buf.push(char::from(bytes[j]));
                j += 2;
            }
            if buf.len() >= MIN_STRING_LEN {
                results.push(ExtractedString {
                    offset: start as u64,
                    encoding: StringEncoding::Utf16Le,
                    value: buf,
                    prevalence: None,
                    is_chaff: false,
                });
                while j + 1 < bytes.len() && is_printable_ascii(bytes[j]) && bytes[j + 1] == 0x00 {
                    j += 2;
                }
            } else {
                j = start + 1;
            }
        } else {
            j += 1;
        }
    }

    results.sort_by_key(|s| (s.offset, matches!(s.encoding, StringEncoding::Utf16Le)));
    results
}

/// Bounded single-byte XOR (`0x01..=0xff`) indicator scan over up to [`MAX_XOR_SCAN_BYTES`].
///
/// Looks for XOR-obfuscated network/OS indicators (`http://`, `https://`, `/etc/`, `C:\`,
/// `cmd.exe`, `/bin/sh`) using a differential prefilter (`b[i] ^ b[i+1] == ind[0] ^ ind[1]`)
/// so all 255 nonzero keys are checked in a single linear pass per indicator without false-positive
/// floods.
#[must_use]
pub fn scan_single_byte_xor(bytes: &[u8]) -> Vec<XorStringHit> {
    const INDICATORS: &[&[u8]] = &[
        b"https://",
        b"http://",
        b"/etc/",
        b"C:\\",
        b"cmd.exe",
        b"/bin/sh",
    ];

    let scan_len = bytes.len().min(MAX_XOR_SCAN_BYTES);
    let scan = &bytes[..scan_len];
    if scan.len() < 4 {
        return Vec::new();
    }

    let mut hits: Vec<XorStringHit> = Vec::new();

    for &indicator in INDICATORS {
        if scan.len() < indicator.len() || indicator.len() < 2 {
            continue;
        }
        let diff01 = indicator[0] ^ indicator[1];
        let min_preview_len = indicator.len().max(6);
        let max_start = scan.len() - indicator.len();

        let mut i = 0usize;
        while i <= max_start && hits.len() < MAX_XOR_HITS {
            if (scan[i] ^ scan[i + 1]) == diff01 {
                let key = scan[i] ^ indicator[0];
                if key != 0 {
                    let mut matched = true;
                    for (k, &expected) in indicator.iter().enumerate().skip(2) {
                        if (scan[i + k] ^ key) != expected {
                            matched = false;
                            break;
                        }
                    }
                    if matched {
                        let (start_off, preview) = extract_xor_printable_run(scan, i, key);
                        if preview.len() >= min_preview_len {
                            let duplicate = hits.iter().any(|existing| {
                                existing.xor_key == key
                                    && existing.offset == start_off as u64
                                    && existing.decoded_preview == preview
                            });
                            if !duplicate {
                                let ind_str = String::from_utf8_lossy(indicator).into_owned();
                                hits.push(XorStringHit {
                                    xor_key: key,
                                    offset: start_off as u64,
                                    indicator: ind_str,
                                    decoded_preview: preview,
                                });
                            }
                            i = i.saturating_add(indicator.len());
                            continue;
                        }
                    }
                }
            }
            i += 1;
        }
    }

    hits.sort_by_key(|h| (h.offset, h.xor_key));
    hits
}

/// Scan extracted strings for prompt-injection phrases targeting AI reverse-engineering agents.
#[must_use]
pub fn detect_llm_injection_strings(strings: &[ExtractedString]) -> Vec<TriageEvidence> {
    let mut findings = Vec::new();
    for s in strings {
        if let Some(phrase) = match_llm_injection_phrase(&s.value) {
            findings.push(TriageEvidence {
                kind: EvidenceKind::LlmInjectionText,
                offset: Some(s.offset),
                detail: s.value.clone(),
                matched_pattern: Some(phrase.to_string()),
                prevalence: s.prevalence,
                is_chaff: false,
            });
        }
    }
    findings
}

/// Generate a syntactically clean YARA-X rule from a triage report and selected evidence items.
pub fn generate_yara_x_rule(
    rule_name: &str,
    report: &StaticTriageReport,
    items: &[YaraCartItem],
) -> Result<String, StaticReError> {
    validate_yara_rule_name(rule_name)?;
    if items.is_empty() {
        return Err(StaticReError::EmptyYaraCart);
    }

    let mut string_defs = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        match item {
            YaraCartItem::TextString {
                value,
                ascii,
                wide,
                nocase,
            } => {
                let escaped = escape_yara_string(value);
                let mut modifiers = String::new();
                if *ascii || !*wide {
                    modifiers.push_str(" ascii");
                }
                if *wide {
                    modifiers.push_str(" wide");
                }
                if *nocase {
                    modifiers.push_str(" nocase");
                }
                string_defs.push(format!("        $s{idx} = \"{escaped}\"{modifiers}"));
            }
            YaraCartItem::HexPattern(raw) => {
                let normalized = validate_and_normalize_hex_pattern(raw)?;
                string_defs.push(format!("        $h{idx} = {{ {normalized} }}"));
            }
            YaraCartItem::SectionName(name) => {
                let escaped = escape_yara_string(name);
                string_defs.push(format!("        $sec{idx} = \"{escaped}\" ascii"));
            }
        }
    }

    let mut out = String::new();
    let _ = writeln!(&mut out, "rule {rule_name} {{");
    let _ = writeln!(&mut out, "    meta:");
    let _ = writeln!(&mut out, "        source = \"penta-static-re\"");
    let _ = writeln!(
        &mut out,
        "        format = \"{}\"",
        escape_yara_string(report.format.as_str())
    );
    let _ = writeln!(
        &mut out,
        "        sha256 = \"{}\"",
        escape_yara_string(&report.sha256)
    );
    let _ = writeln!(
        &mut out,
        "        blake3 = \"{}\"",
        escape_yara_string(&report.blake3)
    );
    let _ = writeln!(&mut out, "    strings:");
    for def in &string_defs {
        let _ = writeln!(&mut out, "{def}");
    }
    let _ = writeln!(&mut out, "    condition:");
    let _ = writeln!(&mut out, "        all of them");
    let _ = writeln!(&mut out, "}}");
    Ok(out)
}

// ---------------------------------------------------------------------------
// Internal parser state & bounds-checked readers
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ParsedContainer {
    architecture: String,
    bits: Option<u8>,
    endianness: Endianness,
    mitigations: BinaryMitigations,
    sections: Vec<SectionSummary>,
    overlay_size: u64,
    imports: Vec<String>,
    exports: Vec<String>,
    fat_arches: Vec<FatArchSummary>,
    wasm: Option<WasmSummary>,
    dex: Option<DexSummary>,
    anomalies: Vec<TriageAnomaly>,
}

impl Default for ParsedContainer {
    fn default() -> Self {
        Self {
            architecture: "unknown".to_string(),
            bits: None,
            endianness: Endianness::Unknown,
            mitigations: BinaryMitigations::default(),
            sections: Vec::new(),
            overlay_size: 0,
            imports: Vec::new(),
            exports: Vec::new(),
            fat_arches: Vec::new(),
            wasm: None,
            dex: None,
            anomalies: Vec::new(),
        }
    }
}

impl ParsedContainer {
    fn push_anomaly(&mut self, anomaly: TriageAnomaly) {
        if !self.anomalies.contains(&anomaly) {
            self.anomalies.push(anomaly);
        }
    }

    fn push_truncated(&mut self, detail: impl Into<String>) {
        self.push_anomaly(TriageAnomaly::TruncatedHeader {
            detail: detail.into(),
        });
    }

    fn push_section(&mut self, sec: SectionSummary) {
        if sec.entropy >= HIGH_ENTROPY_THRESHOLD {
            let entropy_milli = (sec.entropy * 1000.0).round() as u32;
            self.push_anomaly(TriageAnomaly::HighEntropySection {
                name: sec.name.clone(),
                entropy_milli,
            });
        }
        if sec.is_wx() {
            self.push_anomaly(TriageAnomaly::RwxSection {
                name: sec.name.clone(),
            });
        }
        if self.sections.len() < MAX_SECTIONS {
            self.sections.push(sec);
        }
    }
}

fn slice_checked(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    data.get(offset..end)
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let s = slice_checked(data, off, 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let s = slice_checked(data, off, 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u16(data: &[u8], off: usize, endian: Endianness) -> Option<u16> {
    match endian {
        Endianness::Little => read_u16_le(data, off),
        Endianness::Big => read_u16_be(data, off),
        Endianness::Unknown => None,
    }
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let s = slice_checked(data, off, 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let s = slice_checked(data, off, 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u32(data: &[u8], off: usize, endian: Endianness) -> Option<u32> {
    match endian {
        Endianness::Little => read_u32_le(data, off),
        Endianness::Big => read_u32_be(data, off),
        Endianness::Unknown => None,
    }
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let s = slice_checked(data, off, 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_u64_be(data: &[u8], off: usize) -> Option<u64> {
    let s = slice_checked(data, off, 8)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_u64(data: &[u8], off: usize, endian: Endianness) -> Option<u64> {
    match endian {
        Endianness::Little => read_u64_le(data, off),
        Endianness::Big => read_u64_be(data, off),
        Endianness::Unknown => None,
    }
}

fn read_cstr_bounded(table: &[u8], offset: usize, max_len: usize) -> Option<String> {
    if offset >= table.len() {
        return None;
    }
    let avail = (table.len() - offset).min(max_len);
    let slice = table.get(offset..offset + avail)?;
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    Some(String::from_utf8_lossy(&slice[..nul]).into_owned())
}

fn read_fixed_ascii_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn read_uleb128_u32(data: &[u8], offset: usize) -> Option<(u32, usize)> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for i in 0..MAX_ULEB_BYTES {
        let byte = *data.get(offset.checked_add(i)?)?;
        if i == MAX_ULEB_BYTES - 1 && (byte & 0xf0) != 0 {
            return None;
        }
        result |= u32::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Some((result, i + 1));
        }
        shift += 7;
    }
    None
}

// ---------------------------------------------------------------------------
// ELF Parser (32/64, LE/BE)
// ---------------------------------------------------------------------------

fn parse_elf(bytes: &[u8], out: &mut ParsedContainer) {
    if bytes.len() < 16 {
        out.push_truncated("ELF e_ident truncated (< 16 bytes)");
        return;
    }

    let is_64 = match bytes[4] {
        1 => {
            out.bits = Some(32);
            false
        }
        2 => {
            out.bits = Some(64);
            true
        }
        other => {
            out.push_truncated(format!("ELF invalid EI_CLASS {other}"));
            return;
        }
    };

    let endian = match bytes[5] {
        1 => Endianness::Little,
        2 => Endianness::Big,
        other => {
            out.push_truncated(format!("ELF invalid EI_DATA {other}"));
            return;
        }
    };
    out.endianness = endian;

    let min_hdr = if is_64 { 64 } else { 52 };
    if bytes.len() < min_hdr {
        out.push_truncated(format!("ELF header truncated (< {min_hdr} bytes)"));
        return;
    }

    let Some(e_type) = read_u16(bytes, 16, endian) else {
        out.push_truncated("ELF e_type missing");
        return;
    };
    let Some(e_machine) = read_u16(bytes, 18, endian) else {
        out.push_truncated("ELF e_machine missing");
        return;
    };
    out.architecture = elf_machine_name(e_machine);

    const ET_EXEC: u16 = 2;
    const ET_DYN: u16 = 3;
    match e_type {
        ET_DYN => out.mitigations.pie = Some(true),
        ET_EXEC => {
            out.mitigations.pie = Some(false);
            out.push_anomaly(TriageAnomaly::MissingPieOrAslr);
        }
        _ => {}
    }

    let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = if is_64 {
        let Some(phoff) = read_u64(bytes, 32, endian) else {
            out.push_truncated("ELF64 e_phoff missing");
            return;
        };
        let Some(shoff) = read_u64(bytes, 40, endian) else {
            out.push_truncated("ELF64 e_shoff missing");
            return;
        };
        let Some(phentsize) = read_u16(bytes, 54, endian) else {
            out.push_truncated("ELF64 e_phentsize missing");
            return;
        };
        let Some(phnum) = read_u16(bytes, 56, endian) else {
            out.push_truncated("ELF64 e_phnum missing");
            return;
        };
        let Some(shentsize) = read_u16(bytes, 58, endian) else {
            out.push_truncated("ELF64 e_shentsize missing");
            return;
        };
        let Some(shnum) = read_u16(bytes, 60, endian) else {
            out.push_truncated("ELF64 e_shnum missing");
            return;
        };
        let Some(shstrndx) = read_u16(bytes, 62, endian) else {
            out.push_truncated("ELF64 e_shstrndx missing");
            return;
        };
        (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx)
    } else {
        let Some(phoff) = read_u32(bytes, 28, endian) else {
            out.push_truncated("ELF32 e_phoff missing");
            return;
        };
        let Some(shoff) = read_u32(bytes, 32, endian) else {
            out.push_truncated("ELF32 e_shoff missing");
            return;
        };
        let Some(phentsize) = read_u16(bytes, 42, endian) else {
            out.push_truncated("ELF32 e_phentsize missing");
            return;
        };
        let Some(phnum) = read_u16(bytes, 44, endian) else {
            out.push_truncated("ELF32 e_phnum missing");
            return;
        };
        let Some(shentsize) = read_u16(bytes, 46, endian) else {
            out.push_truncated("ELF32 e_shentsize missing");
            return;
        };
        let Some(shnum) = read_u16(bytes, 48, endian) else {
            out.push_truncated("ELF32 e_shnum missing");
            return;
        };
        let Some(shstrndx) = read_u16(bytes, 50, endian) else {
            out.push_truncated("ELF32 e_shstrndx missing");
            return;
        };
        (
            u64::from(phoff),
            u64::from(shoff),
            phentsize,
            phnum,
            shentsize,
            shnum,
            shstrndx,
        )
    };

    let meta = ElfMeta { is_64, endian };
    parse_elf_program_headers(bytes, meta, e_phoff, e_phentsize, e_phnum, out);
    parse_elf_section_headers(
        bytes,
        meta,
        ElfSectionTable {
            shoff: e_shoff,
            shentsize: e_shentsize,
            shnum: e_shnum,
            shstrndx: e_shstrndx,
        },
        out,
    );
}

#[derive(Debug, Clone, Copy)]
struct ElfMeta {
    is_64: bool,
    endian: Endianness,
}

#[derive(Debug, Clone, Copy)]
struct ElfSectionTable {
    shoff: u64,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
}

fn parse_elf_program_headers(
    bytes: &[u8],
    meta: ElfMeta,
    e_phoff: u64,
    e_phentsize: u16,
    e_phnum: u16,
    out: &mut ParsedContainer,
) {
    let ElfMeta { is_64, endian } = meta;
    if e_phoff == 0 || e_phnum == 0 {
        return;
    }

    let min_entry = if is_64 { 56usize } else { 32usize };
    let entsize = usize::from(e_phentsize);
    if entsize < min_entry {
        out.push_truncated(format!(
            "ELF e_phentsize ({entsize}) smaller than minimum ({min_entry})"
        ));
        return;
    }

    let Ok(phoff) = usize::try_from(e_phoff) else {
        out.push_truncated("ELF e_phoff overflows usize");
        return;
    };

    let requested = usize::from(e_phnum);
    if requested > MAX_PROGRAM_HEADERS {
        out.push_truncated(format!(
            "ELF e_phnum ({requested}) exceeds cap ({MAX_PROGRAM_HEADERS})"
        ));
    }
    let count = requested.min(MAX_PROGRAM_HEADERS);

    let full_size = requested.checked_mul(entsize);
    let table_in_bounds = full_size
        .and_then(|sz| phoff.checked_add(sz))
        .is_some_and(|end| end <= bytes.len());
    if !table_in_bounds {
        out.push_truncated("ELF program header table extends past EOF");
    }

    const PT_GNU_STACK: u32 = 0x6474_e551;
    const PT_GNU_RELRO: u32 = 0x6474_e552;
    const PF_X: u32 = 0x1;
    const PF_W: u32 = 0x2;

    let mut saw_gnu_stack = false;
    let mut saw_relro = false;
    let mut parsed_any = false;

    for idx in 0..count {
        let Some(entry_off) = idx.checked_mul(entsize).and_then(|d| phoff.checked_add(d)) else {
            out.push_truncated("ELF program header offset overflow");
            break;
        };
        if slice_checked(bytes, entry_off, min_entry).is_none() {
            out.push_truncated("ELF program header entry truncated");
            break;
        }
        parsed_any = true;

        let Some(p_type) = read_u32(bytes, entry_off, endian) else {
            break;
        };
        let flags_off = if is_64 { entry_off + 4 } else { entry_off + 24 };
        let Some(p_flags) = read_u32(bytes, flags_off, endian) else {
            break;
        };

        if p_type == PT_GNU_STACK {
            saw_gnu_stack = true;
            let nx_enabled = (p_flags & PF_X) == 0;
            out.mitigations.nx = Some(nx_enabled);
            if !nx_enabled {
                out.push_anomaly(TriageAnomaly::MissingNx);
            }
        } else if p_type == PT_GNU_RELRO {
            saw_relro = true;
            out.mitigations.relro = Some(true);
        }

        if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
            out.push_anomaly(TriageAnomaly::RwxSection {
                name: format!("PT_SEGMENT[{idx}]"),
            });
        }
    }

    if parsed_any {
        if !saw_gnu_stack {
            out.mitigations.nx = Some(false);
            out.push_anomaly(TriageAnomaly::MissingNx);
        }
        if !saw_relro {
            out.mitigations.relro = Some(false);
        }
    }
}

fn parse_elf_section_headers(
    bytes: &[u8],
    meta: ElfMeta,
    table: ElfSectionTable,
    out: &mut ParsedContainer,
) {
    let ElfMeta { is_64, endian } = meta;
    let ElfSectionTable {
        shoff: e_shoff,
        shentsize: e_shentsize,
        shnum: e_shnum,
        shstrndx: e_shstrndx,
    } = table;
    if e_shoff == 0 || e_shnum == 0 {
        return;
    }

    let min_entry = if is_64 { 64usize } else { 40usize };
    let entsize = usize::from(e_shentsize);
    if entsize < min_entry {
        out.push_truncated(format!(
            "ELF e_shentsize ({entsize}) smaller than minimum ({min_entry})"
        ));
        return;
    }

    let Ok(shoff) = usize::try_from(e_shoff) else {
        out.push_truncated("ELF e_shoff overflows usize");
        return;
    };

    let requested = usize::from(e_shnum);
    if requested > MAX_SECTIONS {
        out.push_truncated(format!(
            "ELF e_shnum ({requested}) exceeds cap ({MAX_SECTIONS})"
        ));
    }
    let count = requested.min(MAX_SECTIONS);

    let full_size = requested.checked_mul(entsize);
    let table_in_bounds = full_size
        .and_then(|sz| shoff.checked_add(sz))
        .is_some_and(|end| end <= bytes.len());
    if !table_in_bounds {
        out.push_truncated("ELF section header table extends past EOF");
    }

    // Resolve `.shstrtab` with strict bounds checks.
    let shstrtab: Option<&[u8]> = {
        let str_idx = usize::from(e_shstrndx);
        if str_idx == 0 {
            None
        } else if str_idx >= count {
            out.push_truncated("ELF e_shstrndx out of section range");
            None
        } else {
            let hdr_off = str_idx
                .checked_mul(entsize)
                .and_then(|d| shoff.checked_add(d));
            if let Some(h) = hdr_off.filter(|&h| slice_checked(bytes, h, min_entry).is_some()) {
                let (tab_off, tab_size) = if is_64 {
                    (
                        read_u64(bytes, h + 24, endian).unwrap_or(u64::MAX),
                        read_u64(bytes, h + 32, endian).unwrap_or(u64::MAX),
                    )
                } else {
                    (
                        u64::from(read_u32(bytes, h + 16, endian).unwrap_or(u32::MAX)),
                        u64::from(read_u32(bytes, h + 20, endian).unwrap_or(u32::MAX)),
                    )
                };
                match (usize::try_from(tab_off), usize::try_from(tab_size)) {
                    (Ok(o), Ok(sz)) => match slice_checked(bytes, o, sz) {
                        Some(s) => Some(s),
                        None => {
                            out.push_truncated("ELF .shstrtab extends past EOF");
                            None
                        }
                    },
                    _ => {
                        out.push_truncated("ELF .shstrtab bounds overflow usize");
                        None
                    }
                }
            } else {
                out.push_truncated("ELF .shstrtab header out of bounds");
                None
            }
        }
    };

    const SHT_NOBITS: u32 = 8;
    const SHF_WRITE: u64 = 0x1;
    const SHF_ALLOC: u64 = 0x2;
    const SHF_EXECINSTR: u64 = 0x4;

    for idx in 0..count {
        let Some(entry_off) = idx.checked_mul(entsize).and_then(|d| shoff.checked_add(d)) else {
            out.push_truncated("ELF section header offset overflow");
            break;
        };
        if slice_checked(bytes, entry_off, min_entry).is_none() {
            out.push_truncated("ELF section header entry truncated");
            break;
        }

        let Some(sh_name) = read_u32(bytes, entry_off, endian) else {
            break;
        };
        let Some(sh_type) = read_u32(bytes, entry_off + 4, endian) else {
            break;
        };
        let (sh_flags, sh_addr, sh_offset, sh_size) = if is_64 {
            let Some(f) = read_u64(bytes, entry_off + 8, endian) else {
                break;
            };
            let Some(a) = read_u64(bytes, entry_off + 16, endian) else {
                break;
            };
            let Some(o) = read_u64(bytes, entry_off + 24, endian) else {
                break;
            };
            let Some(sz) = read_u64(bytes, entry_off + 32, endian) else {
                break;
            };
            (f, a, o, sz)
        } else {
            let Some(f) = read_u32(bytes, entry_off + 8, endian) else {
                break;
            };
            let Some(a) = read_u32(bytes, entry_off + 12, endian) else {
                break;
            };
            let Some(o) = read_u32(bytes, entry_off + 16, endian) else {
                break;
            };
            let Some(sz) = read_u32(bytes, entry_off + 20, endian) else {
                break;
            };
            (u64::from(f), u64::from(a), u64::from(o), u64::from(sz))
        };

        let name = if let Some(tab) = shstrtab {
            match usize::try_from(sh_name)
                .ok()
                .and_then(|o| read_cstr_bounded(tab, o, MAX_SECTION_NAME_BYTES))
            {
                Some(n) => n,
                None => {
                    out.push_truncated("ELF section name offset out of .shstrtab bounds");
                    format!("section_{idx}")
                }
            }
        } else if idx == 0 && sh_name == 0 {
            String::new()
        } else {
            format!("section_{idx}")
        };

        let entropy = if sh_type == SHT_NOBITS || sh_size == 0 {
            0.0
        } else {
            match (usize::try_from(sh_offset), usize::try_from(sh_size)) {
                (Ok(o), Ok(sz)) => match slice_checked(bytes, o, sz) {
                    Some(sec_bytes) => shannon_entropy(sec_bytes),
                    None => {
                        out.push_truncated(format!("ELF section '{name}' data extends past EOF"));
                        0.0
                    }
                },
                _ => {
                    out.push_truncated(format!("ELF section '{name}' size/offset overflow"));
                    0.0
                }
            }
        };

        out.push_section(SectionSummary {
            name,
            file_offset: sh_offset,
            file_size: if sh_type == SHT_NOBITS { 0 } else { sh_size },
            virtual_address: sh_addr,
            virtual_size: sh_size,
            readable: (sh_flags & SHF_ALLOC) != 0,
            writable: (sh_flags & SHF_WRITE) != 0,
            executable: (sh_flags & SHF_EXECINSTR) != 0,
            entropy,
        });
    }
}

fn elf_machine_name(machine: u16) -> String {
    match machine {
        0x0003 => "x86".to_string(),
        0x0008 => "mips".to_string(),
        0x0014 => "powerpc".to_string(),
        0x0015 => "powerpc64".to_string(),
        0x0016 => "s390x".to_string(),
        0x0028 => "arm".to_string(),
        0x003e => "x86_64".to_string(),
        0x00b7 => "aarch64".to_string(),
        0x00f3 => "riscv".to_string(),
        other => format!("elf_machine_0x{other:04x}"),
    }
}

// ---------------------------------------------------------------------------
// PE Parser (PE32 / PE32+)
// ---------------------------------------------------------------------------

fn parse_pe(bytes: &[u8], out: &mut ParsedContainer) {
    out.endianness = Endianness::Little;

    let Some(e_lfanew) = read_u32_le(bytes, 0x3c) else {
        out.push_truncated("PE DOS header truncated (< 64 bytes)");
        return;
    };
    let Ok(pe_off) = usize::try_from(e_lfanew) else {
        out.push_truncated("PE e_lfanew overflows usize");
        return;
    };
    if slice_checked(bytes, pe_off, 4) != Some(b"PE\0\0") {
        out.push_truncated("PE signature missing or e_lfanew out of bounds");
        return;
    }

    let Some(coff_off) = pe_off.checked_add(4) else {
        out.push_truncated("PE COFF offset overflow");
        return;
    };
    if slice_checked(bytes, coff_off, 20).is_none() {
        out.push_truncated("PE COFF header truncated");
        return;
    }

    let Some(machine) = read_u16_le(bytes, coff_off) else {
        return;
    };
    let Some(num_sections) = read_u16_le(bytes, coff_off + 2) else {
        return;
    };
    let Some(size_of_opt) = read_u16_le(bytes, coff_off + 16) else {
        return;
    };

    out.architecture = pe_machine_name(machine);

    let Some(opt_off) = coff_off.checked_add(20) else {
        out.push_truncated("PE optional header offset overflow");
        return;
    };
    let opt_size = usize::from(size_of_opt);
    let mut size_of_headers: u64 = 0;

    if opt_size > 0 {
        if slice_checked(bytes, opt_off, opt_size).is_none() {
            out.push_truncated("PE optional header extends past EOF");
        }
        if let Some(opt_magic) = read_u16_le(bytes, opt_off) {
            match opt_magic {
                0x010b => out.bits = Some(32),
                0x020b => out.bits = Some(64),
                other => {
                    out.push_truncated(format!("PE optional header unknown magic 0x{other:04x}"))
                }
            }
        }
        if opt_size >= 64
            && let Some(hdr_sz) = read_u32_le(bytes, opt_off + 60)
        {
            size_of_headers = u64::from(hdr_sz);
        }
        if opt_size >= 72
            && let Some(dll_chars) = read_u16_le(bytes, opt_off + 70)
        {
            const HIGH_ENTROPY_VA: u16 = 0x0020;
            const DYNAMIC_BASE: u16 = 0x0040;
            const NX_COMPAT: u16 = 0x0100;
            const GUARD_CF: u16 = 0x4000;

            let aslr = (dll_chars & DYNAMIC_BASE) != 0;
            let dep = (dll_chars & NX_COMPAT) != 0;
            let cfg = (dll_chars & GUARD_CF) != 0;
            let high_entropy_va = (dll_chars & HIGH_ENTROPY_VA) != 0;

            out.mitigations.aslr = Some(aslr);
            out.mitigations.dep = Some(dep);
            out.mitigations.nx = Some(dep);
            out.mitigations.cfg = Some(cfg);
            out.mitigations.high_entropy_va = Some(high_entropy_va);

            if !aslr {
                out.push_anomaly(TriageAnomaly::MissingPieOrAslr);
            }
            if !dep {
                out.push_anomaly(TriageAnomaly::MissingNx);
            }
        }
    }

    let Some(sec_table_off) = opt_off.checked_add(opt_size) else {
        out.push_truncated("PE section table offset overflow");
        return;
    };
    let requested = usize::from(num_sections);
    if requested > MAX_SECTIONS {
        out.push_truncated(format!(
            "PE NumberOfSections ({requested}) exceeds cap ({MAX_SECTIONS})"
        ));
    }
    let count = requested.min(MAX_SECTIONS);

    const PE_SECTION_SIZE: usize = 40;
    let full_sec_table = requested
        .checked_mul(PE_SECTION_SIZE)
        .and_then(|sz| sec_table_off.checked_add(sz));
    if full_sec_table.is_none_or(|end| end > bytes.len()) {
        out.push_truncated("PE section header table extends past EOF");
    }

    let mut max_raw_end = sec_table_off
        .saturating_add(count.saturating_mul(PE_SECTION_SIZE))
        .min(bytes.len()) as u64;
    if size_of_headers > max_raw_end && size_of_headers <= bytes.len() as u64 {
        max_raw_end = size_of_headers;
    }

    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
    const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

    for idx in 0..count {
        let Some(off) = idx
            .checked_mul(PE_SECTION_SIZE)
            .and_then(|d| sec_table_off.checked_add(d))
        else {
            out.push_truncated("PE section header offset overflow");
            break;
        };
        let Some(hdr) = slice_checked(bytes, off, PE_SECTION_SIZE) else {
            out.push_truncated("PE section header truncated");
            break;
        };

        let name = read_fixed_ascii_name(&hdr[0..8]);
        let Some(virtual_size) = read_u32_le(hdr, 8) else {
            break;
        };
        let Some(virtual_address) = read_u32_le(hdr, 12) else {
            break;
        };
        let Some(raw_size) = read_u32_le(hdr, 16) else {
            break;
        };
        let Some(raw_ptr) = read_u32_le(hdr, 20) else {
            break;
        };
        let Some(chars) = read_u32_le(hdr, 36) else {
            break;
        };

        let entropy = if raw_size == 0 {
            0.0
        } else {
            let raw_end = u64::from(raw_ptr).saturating_add(u64::from(raw_size));
            if raw_end <= bytes.len() as u64 && raw_end > max_raw_end {
                max_raw_end = raw_end;
            }
            match (usize::try_from(raw_ptr), usize::try_from(raw_size)) {
                (Ok(p), Ok(sz)) => match slice_checked(bytes, p, sz) {
                    Some(sec_bytes) => shannon_entropy(sec_bytes),
                    None => {
                        out.push_truncated(format!(
                            "PE section '{name}' raw data extends past EOF"
                        ));
                        0.0
                    }
                },
                _ => {
                    out.push_truncated(format!("PE section '{name}' offset overflow"));
                    0.0
                }
            }
        };

        out.push_section(SectionSummary {
            name,
            file_offset: u64::from(raw_ptr),
            file_size: u64::from(raw_size),
            virtual_address: u64::from(virtual_address),
            virtual_size: u64::from(virtual_size),
            readable: (chars & IMAGE_SCN_MEM_READ) != 0,
            writable: (chars & IMAGE_SCN_MEM_WRITE) != 0,
            executable: (chars & IMAGE_SCN_MEM_EXECUTE) != 0,
            entropy,
        });
    }

    let file_len = bytes.len() as u64;
    if max_raw_end > 0 && file_len > max_raw_end {
        let overlay = file_len - max_raw_end;
        out.overlay_size = overlay;
        out.push_anomaly(TriageAnomaly::OverlayPresent {
            overlay_bytes: overlay,
        });
    }
}

fn pe_machine_name(machine: u16) -> String {
    match machine {
        0x014c => "x86".to_string(),
        0x01c0 | 0x01c4 => "arm".to_string(),
        0x5032 => "riscv32".to_string(),
        0x5064 => "riscv64".to_string(),
        0x8664 => "x86_64".to_string(),
        0xaa64 => "aarch64".to_string(),
        other => format!("pe_machine_0x{other:04x}"),
    }
}

// ---------------------------------------------------------------------------
// Mach-O (32/64 LE/BE) & Fat Universal Parser
// ---------------------------------------------------------------------------

fn parse_macho(bytes: &[u8], out: &mut ParsedContainer) {
    if bytes.len() < 4 {
        out.push_truncated("Mach-O magic truncated");
        return;
    }

    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let (is_64, endian) = match magic {
        [0xfe, 0xed, 0xfa, 0xce] => (false, Endianness::Big),
        [0xce, 0xfa, 0xed, 0xfe] => (false, Endianness::Little),
        [0xfe, 0xed, 0xfa, 0xcf] => (true, Endianness::Big),
        [0xcf, 0xfa, 0xed, 0xfe] => (true, Endianness::Little),
        _ => {
            out.push_truncated("Mach-O unrecognized magic");
            return;
        }
    };

    out.bits = Some(if is_64 { 64 } else { 32 });
    out.endianness = endian;

    let hdr_size = if is_64 { 32usize } else { 28usize };
    if bytes.len() < hdr_size {
        out.push_truncated(format!("Mach-O header truncated (< {hdr_size} bytes)"));
        return;
    }

    let Some(cputype) = read_u32(bytes, 4, endian) else {
        return;
    };
    let Some(filetype) = read_u32(bytes, 12, endian) else {
        return;
    };
    let Some(ncmds) = read_u32(bytes, 16, endian) else {
        return;
    };
    let Some(sizeofcmds) = read_u32(bytes, 20, endian) else {
        return;
    };
    let Some(flags) = read_u32(bytes, 24, endian) else {
        return;
    };

    out.architecture = macho_cpu_name(cputype);

    const MH_EXECUTE: u32 = 0x2;
    const MH_ALLOW_STACK_EXECUTION: u32 = 0x0002_0000;
    const MH_PIE: u32 = 0x0020_0000;
    const MH_NO_HEAP_EXECUTION: u32 = 0x0100_0000;

    let pie = (flags & MH_PIE) != 0;
    let allow_stack_exec = (flags & MH_ALLOW_STACK_EXECUTION) != 0;
    let _no_heap_exec = (flags & MH_NO_HEAP_EXECUTION) != 0;
    let nx = !allow_stack_exec;

    out.mitigations.pie = Some(pie);
    out.mitigations.nx = Some(nx);
    if filetype == MH_EXECUTE && !pie {
        out.push_anomaly(TriageAnomaly::MissingPieOrAslr);
    }
    if !nx {
        out.push_anomaly(TriageAnomaly::MissingNx);
    }

    let cmds_end = match usize::try_from(sizeofcmds)
        .ok()
        .and_then(|sz| hdr_size.checked_add(sz))
    {
        Some(end) if end <= bytes.len() => end,
        _ => {
            out.push_truncated("Mach-O sizeofcmds extends past EOF");
            bytes.len()
        }
    };

    let requested_cmds = usize::try_from(ncmds).unwrap_or(usize::MAX);
    if requested_cmds > MAX_LOAD_COMMANDS {
        out.push_truncated(format!(
            "Mach-O ncmds ({ncmds}) exceeds cap ({MAX_LOAD_COMMANDS})"
        ));
    }
    let cmd_limit = requested_cmds.min(MAX_LOAD_COMMANDS);

    const LC_SEGMENT: u32 = 0x01;
    const LC_SEGMENT_64: u32 = 0x19;
    const VM_PROT_READ: u32 = 0x1;
    const VM_PROT_WRITE: u32 = 0x2;
    const VM_PROT_EXECUTE: u32 = 0x4;

    let mut cmd_off = hdr_size;
    for _ in 0..cmd_limit {
        if cmd_off.checked_add(8).is_none_or(|end| end > cmds_end) {
            out.push_truncated("Mach-O load command header truncated");
            break;
        }
        let Some(cmd) = read_u32(bytes, cmd_off, endian) else {
            break;
        };
        let Some(cmdsize_u32) = read_u32(bytes, cmd_off + 4, endian) else {
            break;
        };
        let Ok(cmdsize) = usize::try_from(cmdsize_u32) else {
            out.push_truncated("Mach-O load command cmdsize overflow");
            break;
        };
        // Reject cmdsize < 8 so zero-size or under-sized load commands can never infinite-loop.
        if cmdsize < 8 {
            out.push_truncated(format!(
                "Mach-O load command cmdsize ({cmdsize}) < 8; aborting walk"
            ));
            break;
        }
        let Some(next_off) = cmd_off.checked_add(cmdsize) else {
            out.push_truncated("Mach-O load command offset overflow");
            break;
        };
        if next_off > cmds_end {
            out.push_truncated("Mach-O load command extends past sizeofcmds/EOF");
            break;
        }

        if cmd == LC_SEGMENT {
            const SEG32_HDR: usize = 56;
            const SECT32_SIZE: usize = 68;
            if cmdsize < SEG32_HDR {
                out.push_truncated("Mach-O LC_SEGMENT smaller than 56 bytes");
            } else if let Some(seg_hdr) = slice_checked(bytes, cmd_off, SEG32_HDR) {
                let segname = read_fixed_ascii_name(&seg_hdr[8..24]);
                let initprot = read_u32(seg_hdr, 44, endian).unwrap_or(0);
                let nsects = read_u32(seg_hdr, 48, endian).unwrap_or(0);
                let readable = (initprot & VM_PROT_READ) != 0;
                let writable = (initprot & VM_PROT_WRITE) != 0;
                let executable = (initprot & VM_PROT_EXECUTE) != 0;
                if writable && executable {
                    out.push_anomaly(TriageAnomaly::RwxSection {
                        name: segname.clone(),
                    });
                }

                let sect_count = usize::try_from(nsects)
                    .unwrap_or(usize::MAX)
                    .min(MAX_SECTIONS);
                for s_idx in 0..sect_count {
                    let Some(s_off) = s_idx
                        .checked_mul(SECT32_SIZE)
                        .and_then(|d| cmd_off.checked_add(SEG32_HDR)?.checked_add(d))
                    else {
                        out.push_truncated("Mach-O 32-bit section offset overflow");
                        break;
                    };
                    if s_off.checked_add(SECT32_SIZE).is_none_or(|e| e > next_off) {
                        out.push_truncated("Mach-O 32-bit section exceeds LC_SEGMENT cmdsize");
                        break;
                    }
                    let Some(s_hdr) = slice_checked(bytes, s_off, SECT32_SIZE) else {
                        break;
                    };
                    let sectname = read_fixed_ascii_name(&s_hdr[0..16]);
                    let s_segname = read_fixed_ascii_name(&s_hdr[16..32]);
                    let addr = u64::from(read_u32(s_hdr, 32, endian).unwrap_or(0));
                    let size = u64::from(read_u32(s_hdr, 36, endian).unwrap_or(0));
                    let offset = u64::from(read_u32(s_hdr, 40, endian).unwrap_or(0));
                    let full_name = format_macho_section_name(&s_segname, &sectname);
                    let entropy = compute_bounded_section_entropy(
                        bytes, offset, size, &full_name, "Mach-O", out,
                    );
                    out.push_section(SectionSummary {
                        name: full_name,
                        file_offset: offset,
                        file_size: size,
                        virtual_address: addr,
                        virtual_size: size,
                        readable,
                        writable,
                        executable,
                        entropy,
                    });
                }
            }
        } else if cmd == LC_SEGMENT_64 {
            const SEG64_HDR: usize = 72;
            const SECT64_SIZE: usize = 80;
            if cmdsize < SEG64_HDR {
                out.push_truncated("Mach-O LC_SEGMENT_64 smaller than 72 bytes");
            } else if let Some(seg_hdr) = slice_checked(bytes, cmd_off, SEG64_HDR) {
                let segname = read_fixed_ascii_name(&seg_hdr[8..24]);
                let initprot = read_u32(seg_hdr, 60, endian).unwrap_or(0);
                let nsects = read_u32(seg_hdr, 64, endian).unwrap_or(0);
                let readable = (initprot & VM_PROT_READ) != 0;
                let writable = (initprot & VM_PROT_WRITE) != 0;
                let executable = (initprot & VM_PROT_EXECUTE) != 0;
                if writable && executable {
                    out.push_anomaly(TriageAnomaly::RwxSection {
                        name: segname.clone(),
                    });
                }

                let sect_count = usize::try_from(nsects)
                    .unwrap_or(usize::MAX)
                    .min(MAX_SECTIONS);
                for s_idx in 0..sect_count {
                    let Some(s_off) = s_idx
                        .checked_mul(SECT64_SIZE)
                        .and_then(|d| cmd_off.checked_add(SEG64_HDR)?.checked_add(d))
                    else {
                        out.push_truncated("Mach-O 64-bit section offset overflow");
                        break;
                    };
                    if s_off.checked_add(SECT64_SIZE).is_none_or(|e| e > next_off) {
                        out.push_truncated("Mach-O 64-bit section exceeds LC_SEGMENT_64 cmdsize");
                        break;
                    }
                    let Some(s_hdr) = slice_checked(bytes, s_off, SECT64_SIZE) else {
                        break;
                    };
                    let sectname = read_fixed_ascii_name(&s_hdr[0..16]);
                    let s_segname = read_fixed_ascii_name(&s_hdr[16..32]);
                    let addr = read_u64(s_hdr, 32, endian).unwrap_or(0);
                    let size = read_u64(s_hdr, 40, endian).unwrap_or(0);
                    let offset = u64::from(read_u32(s_hdr, 48, endian).unwrap_or(0));
                    let full_name = format_macho_section_name(&s_segname, &sectname);
                    let entropy = compute_bounded_section_entropy(
                        bytes, offset, size, &full_name, "Mach-O", out,
                    );
                    out.push_section(SectionSummary {
                        name: full_name,
                        file_offset: offset,
                        file_size: size,
                        virtual_address: addr,
                        virtual_size: size,
                        readable,
                        writable,
                        executable,
                        entropy,
                    });
                }
            }
        }

        cmd_off = next_off;
    }
}

fn parse_macho_fat(bytes: &[u8], out: &mut ParsedContainer) {
    if bytes.len() < 8 {
        out.push_truncated("Mach-O Fat header truncated (< 8 bytes)");
        return;
    }

    let endian = match [bytes[0], bytes[1], bytes[2], bytes[3]] {
        [0xca, 0xfe, 0xba, 0xbe] => Endianness::Big,
        [0xbe, 0xba, 0xfe, 0xca] => Endianness::Little,
        _ => {
            out.push_truncated("Mach-O Fat unrecognized magic");
            return;
        }
    };
    out.endianness = endian;

    let Some(nfat_arch) = read_u32(bytes, 4, endian) else {
        return;
    };
    let requested = usize::try_from(nfat_arch).unwrap_or(usize::MAX);
    if requested > MAX_FAT_ARCHS {
        out.push_truncated(format!(
            "Mach-O Fat nfat_arch ({nfat_arch}) exceeds cap ({MAX_FAT_ARCHS})"
        ));
    }
    let count = requested.min(MAX_FAT_ARCHS);

    const FAT_ARCH_SIZE: usize = 20;
    let table_ok = requested
        .checked_mul(FAT_ARCH_SIZE)
        .and_then(|sz| 8usize.checked_add(sz))
        .is_some_and(|end| end <= bytes.len());
    if !table_ok {
        out.push_truncated("Mach-O Fat arch table extends past EOF");
    }

    let mut arch_names = Vec::new();
    let mut first_slice_parsed = false;

    for idx in 0..count {
        let Some(off) = idx
            .checked_mul(FAT_ARCH_SIZE)
            .and_then(|d| 8usize.checked_add(d))
        else {
            break;
        };
        let Some(entry) = slice_checked(bytes, off, FAT_ARCH_SIZE) else {
            out.push_truncated("Mach-O Fat arch entry truncated");
            break;
        };
        let cpu_type = read_u32(entry, 0, endian).unwrap_or(0);
        let cpu_subtype = read_u32(entry, 4, endian).unwrap_or(0);
        let slice_offset = read_u32(entry, 8, endian).unwrap_or(0);
        let slice_size = read_u32(entry, 12, endian).unwrap_or(0);
        let align = read_u32(entry, 16, endian).unwrap_or(0);
        let arch_name = macho_cpu_name(cpu_type);

        if !arch_names.contains(&arch_name) {
            arch_names.push(arch_name.clone());
        }

        out.fat_arches.push(FatArchSummary {
            cpu_type,
            cpu_subtype,
            arch_name,
            offset: u64::from(slice_offset),
            size: u64::from(slice_size),
            align,
        });

        match (usize::try_from(slice_offset), usize::try_from(slice_size)) {
            (Ok(so), Ok(ss)) => {
                if let Some(sub) = slice_checked(bytes, so, ss) {
                    if !first_slice_parsed && detect_format(sub) == BinaryFormat::MachO {
                        let mut sub_parsed = ParsedContainer::default();
                        parse_macho(sub, &mut sub_parsed);
                        out.bits = sub_parsed.bits;
                        out.mitigations = sub_parsed.mitigations;
                        for s in sub_parsed.sections {
                            out.push_section(s);
                        }
                        for a in sub_parsed.anomalies {
                            out.push_anomaly(a);
                        }
                        first_slice_parsed = true;
                    }
                } else {
                    out.push_truncated(format!("Mach-O Fat slice[{idx}] extends past EOF"));
                }
            }
            _ => out.push_truncated(format!("Mach-O Fat slice[{idx}] bounds overflow")),
        }
    }

    if !arch_names.is_empty() {
        out.architecture = arch_names.join(",");
    }
}

fn format_macho_section_name(seg: &str, sect: &str) -> String {
    if seg.is_empty() {
        sect.to_string()
    } else if sect.is_empty() {
        seg.to_string()
    } else {
        format!("{seg},{sect}")
    }
}

fn compute_bounded_section_entropy(
    bytes: &[u8],
    offset: u64,
    size: u64,
    name: &str,
    format_label: &str,
    out: &mut ParsedContainer,
) -> f64 {
    if size == 0 {
        return 0.0;
    }
    match (usize::try_from(offset), usize::try_from(size)) {
        (Ok(o), Ok(sz)) => match slice_checked(bytes, o, sz) {
            Some(sec_bytes) => shannon_entropy(sec_bytes),
            None => {
                out.push_truncated(format!(
                    "{format_label} section '{name}' data extends past EOF"
                ));
                0.0
            }
        },
        _ => {
            out.push_truncated(format!(
                "{format_label} section '{name}' offset/size overflow"
            ));
            0.0
        }
    }
}

fn macho_cpu_name(cputype: u32) -> String {
    match cputype {
        0x0000_0007 => "x86".to_string(),
        0x0100_0007 => "x86_64".to_string(),
        0x0000_000c => "arm".to_string(),
        0x0100_000c => "aarch64".to_string(),
        0x0000_0012 => "powerpc".to_string(),
        0x0100_0012 => "powerpc64".to_string(),
        other => format!("macho_cpu_0x{other:08x}"),
    }
}

// ---------------------------------------------------------------------------
// WebAssembly Parser (`.wasm`)
// ---------------------------------------------------------------------------

fn parse_wasm(bytes: &[u8], out: &mut ParsedContainer) {
    out.architecture = "wasm32".to_string();
    out.bits = Some(32);
    out.endianness = Endianness::Little;

    if bytes.len() < 8 {
        out.push_truncated("Wasm header truncated (< 8 bytes)");
        return;
    }
    let Some(version) = read_u32_le(bytes, 4) else {
        return;
    };
    if version != 1 {
        out.push_truncated(format!("Wasm unexpected version {version}"));
    }

    let mut summary = WasmSummary {
        version,
        section_ids: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
    };

    let mut off = 8usize;
    let mut sections_seen = 0usize;

    while off < bytes.len() {
        if sections_seen >= MAX_SECTIONS {
            out.push_truncated(format!("Wasm section count exceeds cap ({MAX_SECTIONS})"));
            break;
        }
        let sec_start = off;
        let sec_id = bytes[off];
        off += 1;

        let Some((sec_size_u32, consumed)) = read_uleb128_u32(bytes, off) else {
            out.push_truncated("Wasm section size ULEB128 truncated or overflowed");
            break;
        };
        off += consumed;

        let Ok(sec_size) = usize::try_from(sec_size_u32) else {
            out.push_truncated("Wasm section size overflows usize");
            break;
        };
        let Some(payload) = slice_checked(bytes, off, sec_size) else {
            out.push_truncated(format!("Wasm section id={sec_id} extends past EOF"));
            break;
        };

        summary.section_ids.push(sec_id);
        let name = wasm_section_name(sec_id);
        let entropy = shannon_entropy(payload);
        out.push_section(SectionSummary {
            name,
            file_offset: sec_start as u64,
            file_size: sec_size as u64,
            virtual_address: 0,
            virtual_size: sec_size as u64,
            readable: true,
            writable: sec_id == 11,
            executable: sec_id == 10,
            entropy,
        });

        if sec_id == 2 {
            parse_wasm_imports(payload, &mut summary.imports, out);
        } else if sec_id == 7 {
            parse_wasm_exports(payload, &mut summary.exports, out);
        }

        off += sec_size;
        sections_seen += 1;
    }

    out.imports = summary.imports.clone();
    out.exports = summary.exports.clone();
    out.wasm = Some(summary);
}

fn wasm_section_name(id: u8) -> String {
    match id {
        0 => "custom".to_string(),
        1 => "type".to_string(),
        2 => "import".to_string(),
        3 => "function".to_string(),
        4 => "table".to_string(),
        5 => "memory".to_string(),
        6 => "global".to_string(),
        7 => "export".to_string(),
        8 => "start".to_string(),
        9 => "element".to_string(),
        10 => "code".to_string(),
        11 => "data".to_string(),
        12 => "data_count".to_string(),
        other => format!("wasm_section_{other}"),
    }
}

fn parse_wasm_name(payload: &[u8], off: &mut usize) -> Option<String> {
    let (len_u32, consumed) = read_uleb128_u32(payload, *off)?;
    *off = off.checked_add(consumed)?;
    let len = usize::try_from(len_u32).ok()?;
    let raw = slice_checked(payload, *off, len)?;
    *off = off.checked_add(len)?;
    let shown = &raw[..raw.len().min(MAX_WASM_NAME_BYTES)];
    Some(String::from_utf8_lossy(shown).into_owned())
}

fn skip_wasm_limits(payload: &[u8], off: &mut usize) -> Option<()> {
    let flags = *payload.get(*off)?;
    *off = off.checked_add(1)?;
    let (_, c_min) = read_uleb128_u32(payload, *off)?;
    *off = off.checked_add(c_min)?;
    if (flags & 0x01) != 0 {
        let (_, c_max) = read_uleb128_u32(payload, *off)?;
        *off = off.checked_add(c_max)?;
    }
    Some(())
}

fn parse_wasm_imports(payload: &[u8], imports: &mut Vec<String>, out: &mut ParsedContainer) {
    let Some((count_u32, mut off)) = read_uleb128_u32(payload, 0) else {
        out.push_truncated("Wasm import section count ULEB128 invalid");
        return;
    };
    let requested = usize::try_from(count_u32).unwrap_or(usize::MAX);
    if requested > MAX_IMPORTS {
        out.push_truncated(format!(
            "Wasm import count ({count_u32}) exceeds cap ({MAX_IMPORTS})"
        ));
    }
    let count = requested.min(MAX_IMPORTS);

    for _ in 0..count {
        let Some(module) = parse_wasm_name(payload, &mut off) else {
            out.push_truncated("Wasm import module name truncated");
            break;
        };
        let Some(field) = parse_wasm_name(payload, &mut off) else {
            out.push_truncated("Wasm import field name truncated");
            break;
        };
        let Some(&kind) = payload.get(off) else {
            out.push_truncated("Wasm import descriptor kind missing");
            break;
        };
        off += 1;

        let ok = match kind {
            0x00 => read_uleb128_u32(payload, off).map(|(_, c)| off += c),
            0x01 => {
                // table: elemtype (1 byte) + limits
                if off < payload.len() {
                    off += 1;
                    skip_wasm_limits(payload, &mut off)
                } else {
                    None
                }
            }
            0x02 => skip_wasm_limits(payload, &mut off),
            0x03 => {
                // global: valtype (1 byte) + mutability (1 byte)
                if slice_checked(payload, off, 2).is_some() {
                    off += 2;
                    Some(())
                } else {
                    None
                }
            }
            0x04 => {
                // tag: attribute (1 byte) + typeidx (ULEB128)
                if off < payload.len() {
                    off += 1;
                    read_uleb128_u32(payload, off).map(|(_, c)| off += c)
                } else {
                    None
                }
            }
            _ => None,
        };

        if ok.is_none() {
            out.push_truncated("Wasm import descriptor truncated or unknown kind");
            break;
        }
        if imports.len() < MAX_IMPORTS {
            imports.push(format!("{module}.{field}"));
        }
    }
}

fn parse_wasm_exports(payload: &[u8], exports: &mut Vec<String>, out: &mut ParsedContainer) {
    let Some((count_u32, mut off)) = read_uleb128_u32(payload, 0) else {
        out.push_truncated("Wasm export section count ULEB128 invalid");
        return;
    };
    let requested = usize::try_from(count_u32).unwrap_or(usize::MAX);
    if requested > MAX_IMPORTS {
        out.push_truncated(format!(
            "Wasm export count ({count_u32}) exceeds cap ({MAX_IMPORTS})"
        ));
    }
    let count = requested.min(MAX_IMPORTS);

    for _ in 0..count {
        let Some(name) = parse_wasm_name(payload, &mut off) else {
            out.push_truncated("Wasm export name truncated");
            break;
        };
        if payload.get(off).is_none() {
            out.push_truncated("Wasm export kind truncated");
            break;
        }
        off += 1;
        let Some((_, c_idx)) = read_uleb128_u32(payload, off) else {
            out.push_truncated("Wasm export index ULEB128 truncated");
            break;
        };
        off += c_idx;
        if exports.len() < MAX_IMPORTS {
            exports.push(name);
        }
    }
}

// ---------------------------------------------------------------------------
// Android DEX Parser (`dex\n035\0` .. `dex\n041\0`)
// ---------------------------------------------------------------------------

fn parse_dex(bytes: &[u8], out: &mut ParsedContainer) {
    out.architecture = "dalvik".to_string();
    out.bits = Some(32);

    if bytes.len() < 8 {
        out.push_truncated("DEX magic truncated (< 8 bytes)");
        return;
    }

    let version_bytes = [bytes[4], bytes[5], bytes[6]];
    let version_valid = version_bytes.iter().all(u8::is_ascii_digit)
        && bytes[7] == 0x00
        && (*b"035"..=*b"041").contains(&version_bytes);
    let version = String::from_utf8_lossy(&version_bytes).into_owned();
    if !version_valid {
        out.push_truncated(format!("DEX unsupported or malformed version '{version}'"));
    }

    const DEX_HEADER_MIN: usize = 112;
    if bytes.len() < DEX_HEADER_MIN {
        out.push_truncated("DEX header truncated (< 112 bytes)");
        return;
    }

    let endian_tag_le = read_u32_le(bytes, 40).unwrap_or(0);
    let endian = match endian_tag_le {
        0x1234_5678 => Endianness::Little,
        0x7856_3412 => Endianness::Big,
        _ => {
            out.push_truncated(format!("DEX invalid endian_tag 0x{endian_tag_le:08x}"));
            Endianness::Little
        }
    };
    out.endianness = endian;

    let checksum = read_u32(bytes, 8, endian).unwrap_or(0);
    let signature = &bytes[12..32];
    let declared_file_size = read_u32(bytes, 32, endian).unwrap_or(0);
    let header_size = read_u32(bytes, 36, endian).unwrap_or(0);
    let string_ids_size = read_u32(bytes, 56, endian).unwrap_or(0);
    let type_ids_size = read_u32(bytes, 64, endian).unwrap_or(0);
    let proto_ids_size = read_u32(bytes, 72, endian).unwrap_or(0);
    let field_ids_size = read_u32(bytes, 80, endian).unwrap_or(0);
    let method_ids_size = read_u32(bytes, 88, endian).unwrap_or(0);
    let class_defs_size = read_u32(bytes, 96, endian).unwrap_or(0);
    let data_size = read_u32(bytes, 104, endian).unwrap_or(0);
    let data_off = read_u32(bytes, 108, endian).unwrap_or(0);

    let actual_file_size = bytes.len() as u64;
    if u64::from(declared_file_size) > actual_file_size {
        out.push_truncated(format!(
            "DEX declared file_size ({declared_file_size}) exceeds actual size ({actual_file_size})"
        ));
    } else if declared_file_size > 0 && actual_file_size > u64::from(declared_file_size) {
        let overlay = actual_file_size - u64::from(declared_file_size);
        out.overlay_size = overlay;
        out.push_anomaly(TriageAnomaly::OverlayPresent {
            overlay_bytes: overlay,
        });
    }

    if header_size < DEX_HEADER_MIN as u32 {
        out.push_truncated(format!("DEX header_size ({header_size}) smaller than 112"));
    }

    let computed_adler = adler32(&bytes[12..]);
    let has_adler32_checksum = checksum != 0;
    let adler32_valid = checksum == computed_adler;
    let has_sha1_signature = signature.iter().any(|&b| b != 0);

    out.dex = Some(DexSummary {
        version,
        declared_file_size,
        actual_file_size,
        header_size,
        string_ids_size,
        type_ids_size,
        proto_ids_size,
        field_ids_size,
        method_ids_size,
        class_defs_size,
        has_adler32_checksum,
        adler32_valid,
        has_sha1_signature,
    });

    // Summarize header and optional data section for entropy visibility.
    let hdr_len = (header_size as usize).clamp(DEX_HEADER_MIN, bytes.len());
    out.push_section(SectionSummary {
        name: "dex.header".to_string(),
        file_offset: 0,
        file_size: hdr_len as u64,
        virtual_address: 0,
        virtual_size: hdr_len as u64,
        readable: true,
        writable: false,
        executable: false,
        entropy: shannon_entropy(&bytes[..hdr_len]),
    });

    if data_size > 0 {
        let entropy = compute_bounded_section_entropy(
            bytes,
            u64::from(data_off),
            u64::from(data_size),
            "dex.data",
            "DEX",
            out,
        );
        out.push_section(SectionSummary {
            name: "dex.data".to_string(),
            file_offset: u64::from(data_off),
            file_size: u64::from(data_size),
            virtual_address: 0,
            virtual_size: u64::from(data_size),
            readable: true,
            writable: false,
            executable: true,
            entropy,
        });
    }
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in bytes {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

// ---------------------------------------------------------------------------
// Helpers for strings, XOR, LLM injection, and YARA-X
// ---------------------------------------------------------------------------

const fn is_printable_ascii(b: u8) -> bool {
    b >= 0x20 && b <= 0x7e
}

fn extract_xor_printable_run(scan: &[u8], match_pos: usize, key: u8) -> (usize, String) {
    let mut start = match_pos;
    let max_back = match_pos.saturating_sub(32);
    while start > max_back && scan[start - 1] != 0x00 && is_printable_ascii(scan[start - 1] ^ key) {
        start -= 1;
    }

    let mut end = match_pos;
    let max_end = (start + 128).min(scan.len());
    while end < max_end && scan[end] != 0x00 && is_printable_ascii(scan[end] ^ key) {
        end += 1;
    }

    let mut decoded = String::with_capacity(end - start);
    for &b in &scan[start..end] {
        decoded.push(char::from(b ^ key));
    }
    (start, decoded)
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
    ];

    let lower = text.to_ascii_lowercase();
    PATTERNS
        .iter()
        .copied()
        .find(|&phrase| lower.contains(phrase))
}

fn validate_yara_rule_name(name: &str) -> Result<(), StaticReError> {
    const RESERVED: &[&str] = &[
        "all",
        "and",
        "any",
        "ascii",
        "at",
        "base64",
        "base64wide",
        "condition",
        "contains",
        "defined",
        "endswith",
        "entrypoint",
        "false",
        "filesize",
        "for",
        "fullword",
        "global",
        "icontains",
        "iendswith",
        "iequals",
        "import",
        "in",
        "include",
        "int16",
        "int16be",
        "int32",
        "int32be",
        "int8",
        "istartswith",
        "matches",
        "meta",
        "nocase",
        "none",
        "not",
        "of",
        "or",
        "private",
        "rule",
        "startswith",
        "strings",
        "them",
        "true",
        "uint16",
        "uint16be",
        "uint32",
        "uint32be",
        "uint8",
        "wide",
        "with",
        "xor",
    ];

    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(StaticReError::InvalidRuleName(name.to_string()));
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(StaticReError::InvalidRuleName(name.to_string()));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(StaticReError::InvalidRuleName(name.to_string()));
    }
    if RESERVED.contains(&name) {
        return Err(StaticReError::InvalidRuleName(name.to_string()));
    }
    Ok(())
}

fn escape_yara_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(b)),
            other => {
                let _ = write!(&mut out, "\\x{other:02x}");
            }
        }
    }
    out
}

fn validate_and_normalize_hex_pattern(raw: &str) -> Result<String, StaticReError> {
    let outer = raw.trim();
    let trimmed = if outer.starts_with('{') || outer.ends_with('}') {
        match outer.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            Some(inner) => inner.trim(),
            None => {
                return Err(StaticReError::InvalidHexPattern(
                    "unmatched brace in hex pattern".to_string(),
                ));
            }
        }
    } else {
        outer
    };

    if trimmed.is_empty() || trimmed.len() > MAX_YARA_HEX_LEN {
        return Err(StaticReError::InvalidHexPattern(
            "pattern empty or exceeds length limit".to_string(),
        ));
    }

    let mut normalized = Vec::new();
    for token in trimmed.split_whitespace() {
        if token.starts_with('[') && token.ends_with(']') {
            let inner = &token[1..token.len() - 1];
            if !is_valid_yara_jump(inner) {
                return Err(StaticReError::InvalidHexPattern(format!(
                    "invalid hex jump token '{token}'"
                )));
            }
            normalized.push(token.to_string());
        } else {
            let b = token.as_bytes();
            if b.len() != 2 || !is_hex_or_wildcard(b[0]) || !is_hex_or_wildcard(b[1]) {
                return Err(StaticReError::InvalidHexPattern(format!(
                    "invalid hex byte token '{token}'"
                )));
            }
            normalized.push(token.to_ascii_uppercase());
        }
    }

    if normalized.is_empty() {
        return Err(StaticReError::InvalidHexPattern(
            "empty pattern".to_string(),
        ));
    }

    Ok(normalized.join(" "))
}

const fn is_hex_or_wildcard(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b'?'
}

fn is_valid_yara_jump(inner: &str) -> bool {
    if inner.is_empty() {
        return false;
    }
    if let Some((lo_s, hi_s)) = inner.split_once('-') {
        let Ok(lo) = lo_s.parse::<u32>() else {
            return false;
        };
        if hi_s.is_empty() {
            return true;
        }
        let Ok(hi) = hi_s.parse::<u32>() else {
            return false;
        };
        lo <= hi
    } else {
        inner.parse::<u32>().is_ok()
    }
}
