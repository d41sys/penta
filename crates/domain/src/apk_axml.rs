//! Zero-`unsafe`, strictly bounds-checked Android Binary XML (`AXML`) parser and OWASP MASVS
//! static manifest security analyzer.
//!
//! Inspired by `pgarba/kraftwerk` and OWASP MASVS v2, this module parses compiled
//! `AndroidManifest.xml` (`RES_XML_TYPE = 0x0003`) directly in pure Rust without trusting
//! attacker-controlled chunk sizes, string pool counts, offsets, attribute counts, or element
//! nesting depth.
//!
//! All structural limits ([`MAX_AXML_BYTES`], [`MAX_AXML_CHUNKS`], [`MAX_AXML_STRINGS`],
//! [`MAX_AXML_ATTRS_PER_ELEM`], [`MAX_AXML_DEPTH`]) are enforced prior to looping or allocating
//! so hostile or fuzzed AXML inputs never panic, infinite-loop, or trigger OOMs.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::masked::{Mask, Masked};
use crate::re::Control;

/// Maximum accepted binary AXML payload size (8 MiB).
pub const MAX_AXML_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of AXML chunks processed in a single document.
pub const MAX_AXML_CHUNKS: usize = 8_192;
/// Maximum number of strings accepted in a `RES_STRING_POOL_TYPE` chunk.
pub const MAX_AXML_STRINGS: usize = 65_536;
/// Maximum number of attributes accepted on a single XML start element.
pub const MAX_AXML_ATTRS_PER_ELEM: usize = 256;
/// Maximum XML element nesting depth.
pub const MAX_AXML_DEPTH: usize = 64;
/// Most bytes kept of one string. Names are far shorter.
const MAX_AXML_NAME_BYTES: usize = 1_024;

/// Minimum `minSdkVersion` considered baseline-safe (Android 6.0 / API 23 runtime permissions).
pub const MIN_SAFE_SDK_VERSION: u32 = 23;
/// Number of distinct dangerous permissions at or above which `CWE-250` is flagged.
pub const EXCESSIVE_DANGEROUS_PERMISSIONS_THRESHOLD: usize = 3;

/// Android resource chunk type: string pool.
pub const RES_STRING_POOL_TYPE: u16 = 0x0001;
/// Android resource chunk type: binary XML document root.
pub const RES_XML_TYPE: u16 = 0x0003;
/// Android resource chunk type: XML start namespace.
pub const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
/// Android resource chunk type: XML end namespace.
pub const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
/// Android resource chunk type: XML start element.
pub const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
/// Android resource chunk type: XML end element.
pub const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
/// Android resource chunk type: XML CDATA node.
pub const RES_XML_CDATA_TYPE: u16 = 0x0104;
/// Android resource chunk type: attribute resource ID map.
pub const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

/// String pool flag indicating UTF-8 string encoding (otherwise UTF-16LE).
pub const UTF8_FLAG: u32 = 0x0100;

/// Typed attribute value: string pool index.
pub const TYPE_STRING: u8 = 0x03;
/// Typed attribute value: signed decimal integer.
pub const TYPE_INT_DEC: u8 = 0x10;
/// Typed attribute value: hexadecimal integer.
pub const TYPE_INT_HEX: u8 = 0x11;
/// Typed attribute value: boolean (`0` = false, non-zero = true).
pub const TYPE_INT_BOOLEAN: u8 = 0x12;

const NO_INDEX: u32 = 0xFFFF_FFFF;
const MAX_AXML_STRING_BYTES: usize = 65_536;
const MAX_AXML_TOTAL_STRING_BYTES: usize = 8 * 1024 * 1024;
const MAX_PERMISSIONS: usize = 1_024;
const MAX_EXPORTED_COMPONENTS: usize = 1_024;
const MAX_SECURITY_FINDINGS: usize = 1_024;
const MAX_FILTER_ENTRIES: usize = 64;

const DANGEROUS_PERMISSIONS: &[&str] = &[
    "READ_SMS",
    "RECEIVE_SMS",
    "SEND_SMS",
    "RECEIVE_WAP_PUSH",
    "RECEIVE_MMS",
    "READ_CONTACTS",
    "WRITE_CONTACTS",
    "GET_ACCOUNTS",
    "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION",
    "RECORD_AUDIO",
    "CAMERA",
    "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE",
    "MANAGE_EXTERNAL_STORAGE",
    "READ_PHONE_STATE",
    "READ_CALL_LOG",
    "WRITE_CALL_LOG",
    "CALL_PHONE",
    "PROCESS_OUTGOING_CALLS",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
    "BIND_ACCESSIBILITY_SERVICE",
    "QUERY_ALL_PACKAGES",
];

/// Errors returned by the bounds-checked Android Binary XML (`AXML`) parser.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AxmlError {
    /// Input exceeds [`MAX_AXML_BYTES`].
    #[error("AXML input too large: {actual} bytes exceeds hard cap of {max} bytes")]
    InputTooLarge { actual: usize, max: usize },
    /// Root chunk type is not [`RES_XML_TYPE`] (`0x0003`).
    #[error("invalid AXML root magic: expected 0x0003 (RES_XML_TYPE), found 0x{found:04x}")]
    InvalidMagic { found: u16 },
    /// Input ended before a required header, offset table, string, or chunk payload completed.
    #[error("truncated AXML structure: {detail}")]
    Truncated { detail: String },
    /// Chunk declared a size below 8 bytes or smaller than its own header size.
    #[error("invalid AXML chunk size {size} at offset {offset}")]
    InvalidChunkSize { offset: usize, size: u32 },
    /// Document exceeded [`MAX_AXML_CHUNKS`].
    #[error("AXML chunk limit exceeded: maximum {max} chunks")]
    TooManyChunks { max: usize },
    /// String pool or resource map declared more entries than [`MAX_AXML_STRINGS`].
    #[error("AXML string count {actual} exceeds hard cap of {max}")]
    TooManyStrings { actual: u32, max: usize },
    /// Start element declared more attributes than [`MAX_AXML_ATTRS_PER_ELEM`].
    #[error("AXML element attribute count {actual} exceeds hard cap of {max}")]
    TooManyAttributes { actual: u16, max: usize },
    /// Element nesting exceeded [`MAX_AXML_DEPTH`].
    #[error("AXML element nesting exceeded hard cap of {max}")]
    MaxDepthExceeded { max: usize },
    /// String pool metadata, offsets, lengths, or total decoded bytes were invalid.
    #[error("malformed AXML string pool: {detail}")]
    MalformedStringPool { detail: String },
    /// The reading was stopped.
    #[error("reading the manifest was stopped")]
    Cancelled,
}

/// Exported Android component discovered in `AndroidManifest.xml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedComponent {
    pub kind: String,
    pub name: String,
    pub permission: Option<String>,
    pub has_intent_filter: bool,
}

/// OWASP MASVS / CWE security finding derived from `AndroidManifest.xml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkSecurityFinding {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub masvs_ref: String,
    pub cwe: String,
    pub detail: String,
}

/// Parsed Android manifest security summary and OWASP MASVS findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkManifestReport {
    pub package: Option<String>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub debuggable: bool,
    pub allow_backup: bool,
    pub uses_cleartext_traffic: Option<bool>,
    pub permissions: Vec<String>,
    pub dangerous_permissions: Vec<String>,
    pub exported_components: Vec<ExportedComponent>,
    pub security_findings: Vec<ApkSecurityFinding>,
}

/// Returns `true` when `permission` matches a high-risk/dangerous Android permission name
/// (with or without the `android.permission.` prefix).
#[must_use]
pub fn is_dangerous_android_permission(permission: &str) -> bool {
    let short = permission
        .strip_prefix("android.permission.")
        .unwrap_or(permission);
    DANGEROUS_PERMISSIONS.contains(&short)
}

/// Parse an Android Binary XML (`AXML`) `AndroidManifest.xml` payload and evaluate OWASP MASVS
/// security checks.
pub fn parse_apk_manifest_axml(bytes: &[u8]) -> Result<ApkManifestReport, AxmlError> {
    parse_apk_manifest_masked(bytes, &Control::default(), &str::to_string)
}

/// [`parse_apk_manifest_axml`], stopped through `control`, for a reader that may not see every
/// secret: `mask` is given each string whole before it is cut. The report is to be masked as well.
pub fn parse_apk_manifest_masked(
    bytes: &[u8],
    control: &Control,
    mask: Mask<'_>,
) -> Result<ApkManifestReport, AxmlError> {
    if bytes.len() > MAX_AXML_BYTES {
        return Err(AxmlError::InputTooLarge {
            actual: bytes.len(),
            max: MAX_AXML_BYTES,
        });
    }
    if bytes.len() < 8 {
        return Err(AxmlError::Truncated {
            detail: "AXML root chunk header requires at least 8 bytes".to_string(),
        });
    }

    let root_type = read_u16_le(bytes, 0).ok_or_else(|| AxmlError::Truncated {
        detail: "missing root chunk type".to_string(),
    })?;
    if root_type != RES_XML_TYPE {
        return Err(AxmlError::InvalidMagic { found: root_type });
    }
    let root_header_size = read_u16_le(bytes, 2).ok_or_else(|| AxmlError::Truncated {
        detail: "missing root header size".to_string(),
    })?;
    let root_size = read_u32_le(bytes, 4).ok_or_else(|| AxmlError::Truncated {
        detail: "missing root chunk size".to_string(),
    })?;

    if root_header_size < 8 || root_size < u32::from(root_header_size) {
        return Err(AxmlError::InvalidChunkSize {
            offset: 0,
            size: root_size,
        });
    }
    let xml_end = usize::try_from(root_size).map_err(|_| AxmlError::InvalidChunkSize {
        offset: 0,
        size: root_size,
    })?;
    if xml_end > bytes.len() {
        return Err(AxmlError::Truncated {
            detail: format!(
                "root chunk declares {xml_end} bytes but input is {} bytes",
                bytes.len()
            ),
        });
    }

    let mut string_pool: Vec<String> = Vec::new();
    // Over every pool of the document, so that many pools do not each take the whole of it.
    let mut decoded_bytes = 0usize;
    let mut resource_map: Vec<u32> = Vec::new();
    let mut state = ManifestExtractor::default();

    let mut offset = usize::from(root_header_size);
    let mut chunks_seen = 0usize;

    while offset < xml_end {
        if control.is_cancelled() {
            return Err(AxmlError::Cancelled);
        }
        if chunks_seen >= MAX_AXML_CHUNKS {
            return Err(AxmlError::TooManyChunks {
                max: MAX_AXML_CHUNKS,
            });
        }
        chunks_seen += 1;

        if xml_end - offset < 8 {
            return Err(AxmlError::Truncated {
                detail: format!("truncated chunk header at offset {offset}"),
            });
        }

        let chunk_type = read_u16_le(bytes, offset).ok_or_else(|| AxmlError::Truncated {
            detail: format!("missing chunk type at offset {offset}"),
        })?;
        let chunk_header_size =
            read_u16_le(bytes, offset + 2).ok_or_else(|| AxmlError::Truncated {
                detail: format!("missing chunk header size at offset {offset}"),
            })?;
        let chunk_size = read_u32_le(bytes, offset + 4).ok_or_else(|| AxmlError::Truncated {
            detail: format!("missing chunk size at offset {offset}"),
        })?;

        if chunk_size < 8 || chunk_header_size < 8 || u32::from(chunk_header_size) > chunk_size {
            return Err(AxmlError::InvalidChunkSize {
                offset,
                size: chunk_size,
            });
        }

        let chunk_len = usize::try_from(chunk_size).map_err(|_| AxmlError::InvalidChunkSize {
            offset,
            size: chunk_size,
        })?;
        let next_offset = offset
            .checked_add(chunk_len)
            .ok_or(AxmlError::InvalidChunkSize {
                offset,
                size: chunk_size,
            })?;
        if next_offset > xml_end {
            return Err(AxmlError::Truncated {
                detail: format!(
                    "chunk 0x{chunk_type:04x} at offset {offset} extends to {next_offset} past end {xml_end}"
                ),
            });
        }

        let chunk = &bytes[offset..next_offset];
        let hdr_len = usize::from(chunk_header_size);

        match chunk_type {
            RES_STRING_POOL_TYPE => {
                string_pool = parse_string_pool(chunk, hdr_len, &mut decoded_bytes, control, mask)?;
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                resource_map = parse_resource_map(chunk, hdr_len)?;
            }
            RES_XML_START_ELEMENT_TYPE => {
                parse_start_element(chunk, hdr_len, &string_pool, &resource_map, &mut state)?;
            }
            RES_XML_END_ELEMENT_TYPE => {
                parse_end_element(chunk, hdr_len, &mut state)?;
            }
            RES_XML_START_NAMESPACE_TYPE | RES_XML_END_NAMESPACE_TYPE | RES_XML_CDATA_TYPE => {}
            _ => {}
        }

        offset = next_offset;
    }

    Ok(state.finalize())
}

// ---------------------------------------------------------------------------
// Bounds-checked primitive & chunk parsers
// ---------------------------------------------------------------------------

fn slice_checked(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    data.get(offset..end)
}

fn read_u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let s = slice_checked(data, offset, 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let s = slice_checked(data, offset, 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn parse_string_pool(
    chunk: &[u8],
    header_size: usize,
    total_decoded_bytes: &mut usize,
    control: &Control,
    mask: Mask<'_>,
) -> Result<Vec<String>, AxmlError> {
    if header_size < 28 || chunk.len() < 28 {
        return Err(AxmlError::MalformedStringPool {
            detail: "string pool header requires at least 28 bytes".to_string(),
        });
    }

    let string_count_u32 = read_u32_le(chunk, 8).ok_or_else(|| AxmlError::MalformedStringPool {
        detail: "missing stringCount".to_string(),
    })?;
    let _style_count = read_u32_le(chunk, 12).ok_or_else(|| AxmlError::MalformedStringPool {
        detail: "missing styleCount".to_string(),
    })?;
    let flags = read_u32_le(chunk, 16).ok_or_else(|| AxmlError::MalformedStringPool {
        detail: "missing flags".to_string(),
    })?;
    let strings_start_u32 =
        read_u32_le(chunk, 20).ok_or_else(|| AxmlError::MalformedStringPool {
            detail: "missing stringsStart".to_string(),
        })?;
    let _styles_start = read_u32_le(chunk, 24).ok_or_else(|| AxmlError::MalformedStringPool {
        detail: "missing stylesStart".to_string(),
    })?;

    let string_count =
        usize::try_from(string_count_u32).map_err(|_| AxmlError::TooManyStrings {
            actual: string_count_u32,
            max: MAX_AXML_STRINGS,
        })?;
    if string_count > MAX_AXML_STRINGS {
        return Err(AxmlError::TooManyStrings {
            actual: string_count_u32,
            max: MAX_AXML_STRINGS,
        });
    }

    if string_count == 0 {
        return Ok(Vec::new());
    }

    let offsets_bytes =
        string_count
            .checked_mul(4)
            .ok_or_else(|| AxmlError::MalformedStringPool {
                detail: "string offset table size overflow".to_string(),
            })?;
    let offsets_end =
        header_size
            .checked_add(offsets_bytes)
            .ok_or_else(|| AxmlError::MalformedStringPool {
                detail: "string offset table end overflow".to_string(),
            })?;
    if offsets_end > chunk.len() {
        return Err(AxmlError::Truncated {
            detail: format!(
                "string offset table ends at {offsets_end} past chunk length {}",
                chunk.len()
            ),
        });
    }

    let strings_start =
        usize::try_from(strings_start_u32).map_err(|_| AxmlError::MalformedStringPool {
            detail: "stringsStart overflows usize".to_string(),
        })?;
    if strings_start > chunk.len() {
        return Err(AxmlError::MalformedStringPool {
            detail: format!(
                "stringsStart {strings_start} exceeds string pool chunk length {}",
                chunk.len()
            ),
        });
    }

    let is_utf8 = (flags & UTF8_FLAG) != 0;
    let mut strings = Vec::with_capacity(string_count.min(1_024));

    for idx in 0..string_count {
        if control.is_cancelled() {
            return Err(AxmlError::Cancelled);
        }
        let entry_pos = header_size + idx * 4;
        let rel_off_u32 =
            read_u32_le(chunk, entry_pos).ok_or_else(|| AxmlError::MalformedStringPool {
                detail: format!("missing string offset entry {idx}"),
            })?;
        let rel_off = usize::try_from(rel_off_u32).map_err(|_| AxmlError::MalformedStringPool {
            detail: format!("string offset {idx} overflows usize"),
        })?;
        let str_pos =
            strings_start
                .checked_add(rel_off)
                .ok_or_else(|| AxmlError::MalformedStringPool {
                    detail: format!("string offset {idx} arithmetic overflow"),
                })?;
        if str_pos >= chunk.len() {
            return Err(AxmlError::MalformedStringPool {
                detail: format!(
                    "string {idx} offset {str_pos} out of bounds for chunk length {}",
                    chunk.len()
                ),
            });
        }

        let decoded = if is_utf8 {
            decode_utf8_pool_string(chunk, str_pos)?
        } else {
            decode_utf16_pool_string(chunk, str_pos)?
        };

        *total_decoded_bytes = total_decoded_bytes.saturating_add(decoded.len());
        if *total_decoded_bytes > MAX_AXML_TOTAL_STRING_BYTES {
            return Err(AxmlError::MalformedStringPool {
                detail: format!(
                    "decoded string pool exceeds total byte budget of {MAX_AXML_TOTAL_STRING_BYTES}"
                ),
            });
        }
        strings.push(if decoded.len() > MAX_AXML_NAME_BYTES {
            Masked::new(&decoded, mask)
                .cut(MAX_AXML_NAME_BYTES)
                .to_string()
        } else {
            decoded
        });
    }

    Ok(strings)
}

fn decode_utf8_len(chunk: &[u8], pos: usize) -> Result<(usize, usize), AxmlError> {
    let b0 = *chunk.get(pos).ok_or_else(|| AxmlError::Truncated {
        detail: format!("truncated UTF-8 string length at {pos}"),
    })?;
    if (b0 & 0x80) != 0 {
        let b1 = *chunk
            .get(pos.checked_add(1).ok_or_else(|| AxmlError::Truncated {
                detail: "UTF-8 length offset overflow".to_string(),
            })?)
            .ok_or_else(|| AxmlError::Truncated {
                detail: format!("truncated 2-byte UTF-8 string length at {pos}"),
            })?;
        let len = (usize::from(b0 & 0x7F) << 8) | usize::from(b1);
        let next = pos.checked_add(2).ok_or_else(|| AxmlError::Truncated {
            detail: "UTF-8 length offset overflow".to_string(),
        })?;
        Ok((len, next))
    } else {
        let next = pos.checked_add(1).ok_or_else(|| AxmlError::Truncated {
            detail: "UTF-8 length offset overflow".to_string(),
        })?;
        Ok((usize::from(b0), next))
    }
}

fn decode_utf8_pool_string(chunk: &[u8], pos: usize) -> Result<String, AxmlError> {
    // First varint is UTF-16 character count; second varint is UTF-8 byte length.
    let (_utf16_len, after_char_len) = decode_utf8_len(chunk, pos)?;
    let (byte_len, data_start) = decode_utf8_len(chunk, after_char_len)?;
    if byte_len > MAX_AXML_STRING_BYTES {
        return Err(AxmlError::MalformedStringPool {
            detail: format!("UTF-8 string length {byte_len} exceeds cap {MAX_AXML_STRING_BYTES}"),
        });
    }
    let raw = slice_checked(chunk, data_start, byte_len).ok_or_else(|| AxmlError::Truncated {
        detail: format!("UTF-8 string of {byte_len} bytes at {data_start} exceeds chunk"),
    })?;
    Ok(String::from_utf8_lossy(raw).into_owned())
}

fn decode_utf16_len(chunk: &[u8], pos: usize) -> Result<(usize, usize), AxmlError> {
    let w0 = read_u16_le(chunk, pos).ok_or_else(|| AxmlError::Truncated {
        detail: format!("truncated UTF-16LE string length at {pos}"),
    })?;
    if (w0 & 0x8000) != 0 {
        let pos1 = pos.checked_add(2).ok_or_else(|| AxmlError::Truncated {
            detail: "UTF-16LE length offset overflow".to_string(),
        })?;
        let w1 = read_u16_le(chunk, pos1).ok_or_else(|| AxmlError::Truncated {
            detail: format!("truncated 4-byte UTF-16LE string length at {pos}"),
        })?;
        let len = (usize::from(w0 & 0x7FFF) << 16) | usize::from(w1);
        let next = pos.checked_add(4).ok_or_else(|| AxmlError::Truncated {
            detail: "UTF-16LE length offset overflow".to_string(),
        })?;
        Ok((len, next))
    } else {
        let next = pos.checked_add(2).ok_or_else(|| AxmlError::Truncated {
            detail: "UTF-16LE length offset overflow".to_string(),
        })?;
        Ok((usize::from(w0), next))
    }
}

fn decode_utf16_pool_string(chunk: &[u8], pos: usize) -> Result<String, AxmlError> {
    let (unit_len, data_start) = decode_utf16_len(chunk, pos)?;
    let max_units = MAX_AXML_STRING_BYTES / 2;
    if unit_len > max_units {
        return Err(AxmlError::MalformedStringPool {
            detail: format!("UTF-16LE string length {unit_len} units exceeds cap {max_units}"),
        });
    }
    let byte_len = unit_len
        .checked_mul(2)
        .ok_or_else(|| AxmlError::MalformedStringPool {
            detail: "UTF-16LE byte length overflow".to_string(),
        })?;
    let raw = slice_checked(chunk, data_start, byte_len).ok_or_else(|| AxmlError::Truncated {
        detail: format!("UTF-16LE string of {byte_len} bytes at {data_start} exceeds chunk"),
    })?;

    let mut units = Vec::with_capacity(unit_len);
    for &pair in raw.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes(pair));
    }
    Ok(String::from_utf16_lossy(&units))
}

fn parse_resource_map(chunk: &[u8], header_size: usize) -> Result<Vec<u32>, AxmlError> {
    let payload = chunk
        .get(header_size..)
        .ok_or_else(|| AxmlError::Truncated {
            detail: "resource map header exceeds chunk size".to_string(),
        })?;
    let count = payload.len() / 4;
    if count > MAX_AXML_STRINGS {
        return Err(AxmlError::TooManyStrings {
            actual: u32::try_from(count).unwrap_or(u32::MAX),
            max: MAX_AXML_STRINGS,
        });
    }
    let mut ids = Vec::with_capacity(count.min(1_024));
    for &word in payload.as_chunks::<4>().0 {
        ids.push(u32::from_le_bytes(word));
    }
    Ok(ids)
}

/// The value of an attribute. Its text stays in the string pool, which any number of attributes
/// may point into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AxmlValue<'a> {
    String(&'a str),
    Int(u32),
    Bool(bool),
    Other,
}

impl AxmlValue<'_> {
    fn is_str(self, text: &str) -> bool {
        matches!(self, Self::String(s) if s == text)
    }

    fn as_string(self) -> Option<String> {
        match self {
            Self::String(s) => Some(s.to_string()),
            Self::Int(v) => Some(v.to_string()),
            Self::Bool(b) => Some(b.to_string()),
            Self::Other => None,
        }
    }

    fn as_bool(self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(b),
            Self::Int(v) => Some(v != 0),
            Self::String(s) => match s.trim() {
                "1" => Some(true),
                "0" => Some(false),
                s if s.eq_ignore_ascii_case("true") => Some(true),
                s if s.eq_ignore_ascii_case("false") => Some(false),
                _ => None,
            },
            Self::Other => None,
        }
    }

    fn as_u32(self) -> Option<u32> {
        match self {
            Self::Int(v) => Some(v),
            Self::String(s) => {
                let trimmed = s.trim();
                if let Some(hex) = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    trimmed.parse::<u32>().ok()
                }
            }
            Self::Bool(_) | Self::Other => None,
        }
    }
}

#[derive(Debug)]
struct ParsedAttr<'a> {
    name: &'a str,
    value: AxmlValue<'a>,
}

fn known_android_attr_name(res_id: u32) -> Option<&'static str> {
    match res_id {
        0x0101_0003 => Some("name"),
        0x0101_0006 => Some("permission"),
        0x0101_0007 => Some("readPermission"),
        0x0101_0008 => Some("writePermission"),
        0x0101_000f => Some("debuggable"),
        0x0101_0010 => Some("exported"),
        0x0101_020c => Some("minSdkVersion"),
        0x0101_0270 => Some("targetSdkVersion"),
        0x0101_0280 => Some("allowBackup"),
        0x0101_04ec => Some("usesCleartextTraffic"),
        _ => None,
    }
}

fn resolve_pool_string(pool: &[String], idx: u32) -> Option<&str> {
    if idx == NO_INDEX {
        return None;
    }
    let i = usize::try_from(idx).ok()?;
    pool.get(i).map(String::as_str)
}

fn resolve_attr_name<'a>(pool: &'a [String], resource_map: &[u32], idx: u32) -> Option<&'a str> {
    if idx == NO_INDEX {
        return None;
    }
    let i = usize::try_from(idx).ok()?;
    if let Some(&res_id) = resource_map.get(i)
        && let Some(canonical) = known_android_attr_name(res_id)
    {
        return Some(canonical);
    }
    pool.get(i).map(String::as_str).filter(|s| !s.is_empty())
}

fn parse_start_element(
    chunk: &[u8],
    header_size: usize,
    string_pool: &[String],
    resource_map: &[u32],
    state: &mut ManifestExtractor,
) -> Result<(), AxmlError> {
    if state.stack.len() >= MAX_AXML_DEPTH {
        return Err(AxmlError::MaxDepthExceeded {
            max: MAX_AXML_DEPTH,
        });
    }
    if header_size < 16 {
        return Err(AxmlError::Truncated {
            detail: "start element header requires at least 16 bytes".to_string(),
        });
    }
    let ext = slice_checked(chunk, header_size, 20).ok_or_else(|| AxmlError::Truncated {
        detail: "start element attribute extension truncated (< 20 bytes)".to_string(),
    })?;

    let name_idx = read_u32_le(ext, 4).ok_or_else(|| AxmlError::Truncated {
        detail: "missing start element name index".to_string(),
    })?;
    let attr_start = read_u16_le(ext, 8).ok_or_else(|| AxmlError::Truncated {
        detail: "missing attributeStart".to_string(),
    })?;
    let attr_size = read_u16_le(ext, 10).ok_or_else(|| AxmlError::Truncated {
        detail: "missing attributeSize".to_string(),
    })?;
    let attr_count = read_u16_le(ext, 12).ok_or_else(|| AxmlError::Truncated {
        detail: "missing attributeCount".to_string(),
    })?;

    if usize::from(attr_count) > MAX_AXML_ATTRS_PER_ELEM {
        return Err(AxmlError::TooManyAttributes {
            actual: attr_count,
            max: MAX_AXML_ATTRS_PER_ELEM,
        });
    }

    let mut attrs = Vec::with_capacity(usize::from(attr_count));
    if attr_count > 0 {
        if attr_size < 20 {
            return Err(AxmlError::InvalidChunkSize {
                offset: header_size,
                size: u32::from(attr_size),
            });
        }
        let attrs_base = header_size
            .checked_add(usize::from(attr_start))
            .ok_or_else(|| AxmlError::Truncated {
                detail: "attributeStart offset overflow".to_string(),
            })?;
        let total_attrs_bytes = usize::from(attr_count)
            .checked_mul(usize::from(attr_size))
            .ok_or_else(|| AxmlError::Truncated {
                detail: "attribute table byte size overflow".to_string(),
            })?;
        let attrs_end =
            attrs_base
                .checked_add(total_attrs_bytes)
                .ok_or_else(|| AxmlError::Truncated {
                    detail: "attribute table end overflow".to_string(),
                })?;
        if attrs_end > chunk.len() {
            return Err(AxmlError::Truncated {
                detail: format!(
                    "attribute table ends at {attrs_end} past chunk length {}",
                    chunk.len()
                ),
            });
        }

        for i in 0..usize::from(attr_count) {
            let off = attrs_base + i * usize::from(attr_size);
            let entry = slice_checked(chunk, off, 20).ok_or_else(|| AxmlError::Truncated {
                detail: format!("truncated attribute {i}"),
            })?;
            let attr_name_idx = read_u32_le(entry, 4).ok_or_else(|| AxmlError::Truncated {
                detail: "missing attribute name index".to_string(),
            })?;
            let raw_value_idx = read_u32_le(entry, 8).ok_or_else(|| AxmlError::Truncated {
                detail: "missing attribute raw value index".to_string(),
            })?;
            let data_type = entry[15];
            let data = read_u32_le(entry, 16).ok_or_else(|| AxmlError::Truncated {
                detail: "missing attribute typed data".to_string(),
            })?;

            let value = match data_type {
                TYPE_STRING => resolve_pool_string(string_pool, data)
                    .or_else(|| resolve_pool_string(string_pool, raw_value_idx))
                    .map_or(AxmlValue::Other, AxmlValue::String),
                TYPE_INT_DEC | TYPE_INT_HEX => AxmlValue::Int(data),
                TYPE_INT_BOOLEAN => AxmlValue::Bool(data != 0),
                _ => resolve_pool_string(string_pool, raw_value_idx)
                    .map_or(AxmlValue::Other, AxmlValue::String),
            };

            if let Some(name) = resolve_attr_name(string_pool, resource_map, attr_name_idx) {
                attrs.push(ParsedAttr { name, value });
            }
        }
    }

    let tag = resolve_pool_string(string_pool, name_idx).unwrap_or_default();
    state.on_start_element(tag, &attrs);
    Ok(())
}

fn parse_end_element(
    chunk: &[u8],
    header_size: usize,
    state: &mut ManifestExtractor,
) -> Result<(), AxmlError> {
    if header_size < 16 || chunk.len() < header_size {
        return Err(AxmlError::Truncated {
            detail: "end element header truncated".to_string(),
        });
    }
    state.on_end_element();
    Ok(())
}

// ---------------------------------------------------------------------------
// Manifest semantic extraction & OWASP MASVS security rule evaluation
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PendingIntentFilter {
    depth: usize,
    has_main_action: bool,
    has_launcher_category: bool,
    action_count: usize,
}

#[derive(Debug)]
struct PendingComponent {
    depth: usize,
    kind: String,
    name: String,
    exported: Option<bool>,
    permission: Option<String>,
    read_permission: Option<String>,
    write_permission: Option<String>,
    has_intent_filter: bool,
    has_non_launcher_intent_filter: bool,
}

#[derive(Debug)]
struct RecordedComponent {
    component: ExportedComponent,
    unprotected_exposed: bool,
}

#[derive(Debug, Default)]
struct ManifestExtractor {
    /// Whether each open element is the `application`.
    stack: Vec<bool>,
    package: Option<String>,
    min_sdk: Option<u32>,
    target_sdk: Option<u32>,
    debuggable: bool,
    allow_backup: bool,
    uses_cleartext_traffic: Option<bool>,
    application_permission: Option<String>,
    permissions: BTreeSet<String>,
    active_component: Option<PendingComponent>,
    active_intent_filter: Option<PendingIntentFilter>,
    recorded_components: Vec<RecordedComponent>,
}

impl ManifestExtractor {
    fn on_start_element(&mut self, tag: &str, attrs: &[ParsedAttr<'_>]) {
        let parent_is_app_or_root = self.stack.last().is_none_or(|is_app| *is_app);
        self.stack.push(tag == "application");
        let depth = self.stack.len();

        match tag {
            "manifest" => {
                if let Some(pkg) = find_attr(attrs, "package").and_then(AxmlValue::as_string)
                    && !pkg.is_empty()
                {
                    self.package = Some(pkg);
                }
            }
            "uses-sdk" => {
                if let Some(v) = find_attr(attrs, "minSdkVersion").and_then(AxmlValue::as_u32) {
                    self.min_sdk = Some(v);
                }
                if let Some(v) = find_attr(attrs, "targetSdkVersion").and_then(AxmlValue::as_u32) {
                    self.target_sdk = Some(v);
                }
            }
            "uses-permission" | "uses-permission-sdk-23" => {
                if self.permissions.len() < MAX_PERMISSIONS
                    && let Some(perm) = find_attr(attrs, "name").and_then(AxmlValue::as_string)
                    && !perm.is_empty()
                {
                    self.permissions.insert(perm);
                }
            }
            "application" => {
                if let Some(v) = find_attr(attrs, "debuggable").and_then(AxmlValue::as_bool) {
                    self.debuggable = v;
                }
                if let Some(v) = find_attr(attrs, "allowBackup").and_then(AxmlValue::as_bool) {
                    self.allow_backup = v;
                }
                if let Some(v) =
                    find_attr(attrs, "usesCleartextTraffic").and_then(AxmlValue::as_bool)
                {
                    self.uses_cleartext_traffic = Some(v);
                }
                if let Some(perm) = find_attr(attrs, "permission").and_then(AxmlValue::as_string)
                    && !perm.is_empty()
                {
                    self.application_permission = Some(perm);
                }
            }
            "activity" | "activity-alias" | "service" | "receiver" | "provider"
                if parent_is_app_or_root =>
            {
                self.finish_active_component();
                let name = find_attr(attrs, "name")
                    .and_then(AxmlValue::as_string)
                    .unwrap_or_default();
                let exported = find_attr(attrs, "exported").and_then(AxmlValue::as_bool);
                let permission = find_attr(attrs, "permission")
                    .and_then(AxmlValue::as_string)
                    .filter(|s| !s.is_empty());
                let read_permission = find_attr(attrs, "readPermission")
                    .and_then(AxmlValue::as_string)
                    .filter(|s| !s.is_empty());
                let write_permission = find_attr(attrs, "writePermission")
                    .and_then(AxmlValue::as_string)
                    .filter(|s| !s.is_empty());

                self.active_component = Some(PendingComponent {
                    depth,
                    kind: tag.to_string(),
                    name,
                    exported,
                    permission,
                    read_permission,
                    write_permission,
                    has_intent_filter: false,
                    has_non_launcher_intent_filter: false,
                });
            }
            "intent-filter" => {
                if let Some(comp) = self.active_component.as_mut() {
                    comp.has_intent_filter = true;
                    self.active_intent_filter = Some(PendingIntentFilter {
                        depth,
                        has_main_action: false,
                        has_launcher_category: false,
                        action_count: 0,
                    });
                }
            }
            "action" => {
                if let Some(filter) = self.active_intent_filter.as_mut()
                    && filter.action_count < MAX_FILTER_ENTRIES
                    && let Some(action) = find_attr(attrs, "name")
                    && action != AxmlValue::Other
                {
                    filter.action_count += 1;
                    if action.is_str("android.intent.action.MAIN") {
                        filter.has_main_action = true;
                    }
                }
            }
            "category" => {
                if let Some(filter) = self.active_intent_filter.as_mut()
                    && let Some(category) = find_attr(attrs, "name")
                    && category.is_str("android.intent.category.LAUNCHER")
                {
                    filter.has_launcher_category = true;
                }
            }
            _ => {}
        }
    }

    fn on_end_element(&mut self) {
        let closing_depth = self.stack.len();
        if closing_depth == 0 {
            return;
        }

        if let Some(filter) = &self.active_intent_filter
            && filter.depth == closing_depth
        {
            self.finish_active_intent_filter();
        }

        if let Some(comp) = &self.active_component
            && comp.depth == closing_depth
        {
            self.finish_active_component();
        }

        self.stack.pop();
    }

    fn finish_active_intent_filter(&mut self) {
        let Some(filter) = self.active_intent_filter.take() else {
            return;
        };
        let is_launcher_only =
            filter.has_main_action && filter.has_launcher_category && filter.action_count == 1;
        if !is_launcher_only && let Some(comp) = self.active_component.as_mut() {
            comp.has_non_launcher_intent_filter = true;
        }
    }

    fn finish_active_component(&mut self) {
        self.finish_active_intent_filter();
        let Some(comp) = self.active_component.take() else {
            return;
        };
        if self.recorded_components.len() >= MAX_EXPORTED_COMPONENTS {
            return;
        }

        let explicitly_exported = comp.exported == Some(true);
        let implicitly_exported = comp.exported.is_none() && comp.has_intent_filter;
        if !explicitly_exported && !implicitly_exported {
            return;
        }

        let effective_permission = comp
            .permission
            .or_else(|| {
                if comp.kind == "provider" {
                    match (comp.read_permission, comp.write_permission) {
                        (Some(r), Some(w)) => Some(format!("{r},{w}")),
                        _ => None,
                    }
                } else {
                    None
                }
            })
            .or_else(|| self.application_permission.clone());

        let exposed = explicitly_exported
            || (comp.has_non_launcher_intent_filter && comp.exported != Some(false));
        let unprotected_exposed = exposed && effective_permission.is_none();

        self.recorded_components.push(RecordedComponent {
            component: ExportedComponent {
                kind: comp.kind,
                name: comp.name,
                permission: effective_permission,
                has_intent_filter: comp.has_intent_filter,
            },
            unprotected_exposed,
        });
    }

    fn finalize(mut self) -> ApkManifestReport {
        self.finish_active_component();

        let permissions: Vec<String> = self.permissions.into_iter().collect();
        let dangerous_permissions: Vec<String> = permissions
            .iter()
            .filter(|p| is_dangerous_android_permission(p))
            .cloned()
            .collect();

        let mut security_findings = Vec::new();

        if self.debuggable {
            security_findings.push(ApkSecurityFinding {
                id: "APK-DEBUGGABLE".to_string(),
                title: "Application is debuggable".to_string(),
                severity: "high".to_string(),
                masvs_ref: "MASVS-RESILIENCE-1".to_string(),
                cwe: "CWE-489".to_string(),
                detail: "android:debuggable=\"true\" allows attaching a debugger and inspecting runtime memory or app-private data.".to_string(),
            });
        }

        if self.uses_cleartext_traffic == Some(true) {
            security_findings.push(ApkSecurityFinding {
                id: "APK-CLEARTEXT-TRAFFIC".to_string(),
                title: "Application permits cleartext network traffic".to_string(),
                severity: "high".to_string(),
                masvs_ref: "MASVS-NETWORK-1".to_string(),
                cwe: "CWE-319".to_string(),
                detail: "android:usesCleartextTraffic=\"true\" permits unencrypted HTTP traffic vulnerable to eavesdropping and tampering.".to_string(),
            });
        }

        if self.allow_backup {
            security_findings.push(ApkSecurityFinding {
                id: "APK-ALLOW-BACKUP".to_string(),
                title: "Application data backup is enabled".to_string(),
                severity: "medium".to_string(),
                masvs_ref: "MASVS-STORAGE-2".to_string(),
                cwe: "CWE-921".to_string(),
                detail: "android:allowBackup=\"true\" allows extraction of private application data via device backups.".to_string(),
            });
        }

        let mut exported_components = Vec::with_capacity(self.recorded_components.len());
        for rec in self.recorded_components {
            if rec.unprotected_exposed && security_findings.len() < MAX_SECURITY_FINDINGS {
                let comp_label = if rec.component.name.is_empty() {
                    "<unnamed>"
                } else {
                    rec.component.name.as_str()
                };
                security_findings.push(ApkSecurityFinding {
                    id: format!("APK-EXPORTED-{}", rec.component.kind.to_ascii_uppercase()),
                    title: format!(
                        "Unprotected exported {} component: {comp_label}",
                        rec.component.kind
                    ),
                    severity: "high".to_string(),
                    masvs_ref: "MASVS-PLATFORM-1".to_string(),
                    cwe: "CWE-926".to_string(),
                    detail: format!(
                        "{} '{comp_label}' is exported without an android:permission guard (has_intent_filter={}).",
                        rec.component.kind, rec.component.has_intent_filter
                    ),
                });
            }
            exported_components.push(rec.component);
        }

        if let Some(sdk) = self.min_sdk
            && sdk < MIN_SAFE_SDK_VERSION
            && security_findings.len() < MAX_SECURITY_FINDINGS
        {
            security_findings.push(ApkSecurityFinding {
                id: "APK-LOW-MIN-SDK".to_string(),
                title: format!("Legacy minSdkVersion ({sdk} < {MIN_SAFE_SDK_VERSION})"),
                severity: "medium".to_string(),
                masvs_ref: "MASVS-PLATFORM-1".to_string(),
                cwe: "CWE-250".to_string(),
                detail: format!(
                    "android:minSdkVersion={sdk} targets pre-Android 6.0 devices lacking runtime permissions and modern sandbox hardening."
                ),
            });
        }

        if dangerous_permissions.len() >= EXCESSIVE_DANGEROUS_PERMISSIONS_THRESHOLD
            && security_findings.len() < MAX_SECURITY_FINDINGS
        {
            security_findings.push(ApkSecurityFinding {
                id: "APK-EXCESSIVE-DANGEROUS-PERMISSIONS".to_string(),
                title: format!(
                    "Excessive dangerous permissions requested ({})",
                    dangerous_permissions.len()
                ),
                severity: "medium".to_string(),
                masvs_ref: "MASVS-PLATFORM-1".to_string(),
                cwe: "CWE-250".to_string(),
                detail: format!(
                    "Manifest requests {} dangerous permissions: {}",
                    dangerous_permissions.len(),
                    dangerous_permissions.join(", ")
                ),
            });
        }

        ApkManifestReport {
            package: self.package,
            min_sdk: self.min_sdk,
            target_sdk: self.target_sdk,
            debuggable: self.debuggable,
            allow_backup: self.allow_backup,
            uses_cleartext_traffic: self.uses_cleartext_traffic,
            permissions,
            dangerous_permissions,
            exported_components,
            security_findings,
        }
    }
}

fn find_attr<'a>(attrs: &[ParsedAttr<'a>], name: &str) -> Option<AxmlValue<'a>> {
    attrs
        .iter()
        .find(|attr| attr.name == name)
        .map(|attr| attr.value)
}
