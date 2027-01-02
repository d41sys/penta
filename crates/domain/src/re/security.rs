//! What the container says about an image's protections, and Mach-O code signatures.
//!
//! Everything here reads flags and tables the loader already bounds-checked, or reads a
//! signature blob through the same bounds-checked reader. A signature is **parsed, never
//! verified**: no hash is checked and no certificate chain is followed.

use serde::{Deserialize, Serialize};

use super::ReError;
use super::loader::{Names, Rd};
use crate::masked::Masked;

/// Most blobs one signature's index may list.
const MAX_SIGNATURE_BLOBS: u64 = 64;
/// Longest entitlements text kept, in bytes.
pub const MAX_RE_ENTITLEMENT_BYTES: usize = 64 * 1024;
/// Most bytes of a signature's SuperBlob read.
const MAX_SIGNATURE_BYTES: u64 = 16 * 1024 * 1024;

/// One exploit mitigation, as the container records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Protection {
    pub name: String,
    /// `Some(true)` when it is on, `Some(false)` when it is off, `None` when this tool cannot
    /// tell for this format.
    pub on: Option<bool>,
    /// Why, in a few words.
    pub detail: String,
}

impl Protection {
    pub fn new(name: &str, on: Option<bool>, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            on,
            detail: detail.into(),
        }
    }
}

/// How a Mach-O image is signed, as far as its signature blob says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureKind {
    /// A code directory with the ad-hoc flag and no certificate signature.
    AdHoc,
    /// A code directory with a CMS signature blob.
    Signed,
}

/// A Mach-O code signature (`LC_CODE_SIGNATURE`), read, not verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub kind: SignatureKind,
    pub identifier: String,
    pub team_id: Option<String>,
    /// The code directory's flags (`CS_*`).
    pub flags: u32,
    pub hardened_runtime: bool,
    pub library_validation: bool,
    /// The entitlements property list, at most [`MAX_RE_ENTITLEMENT_BYTES`] of it.
    pub entitlements: Option<String>,
    /// The entitlements were longer than that and cut.
    pub entitlements_cut: bool,
}

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;
const CS_ADHOC: u32 = 0x2;
const CS_FORCED_LV: u32 = 0x10;
const CS_REQUIRE_LV: u32 = 0x2000;
const CS_RUNTIME: u32 = 0x1_0000;

/// Read the SuperBlob in `blob` (the bytes `LC_CODE_SIGNATURE` points at). `Ok(None)` when it
/// holds no code directory.
pub(super) fn parse_signature(
    blob: &[u8],
    names: &mut Names<'_>,
) -> Result<Option<Signature>, ReError> {
    let r = Rd { b: blob, be: true };
    if blob.len() as u64 > MAX_SIGNATURE_BYTES {
        return Err(ReError::Limit(
            "the code signature is too large".to_string(),
        ));
    }
    let w = "code signature";
    if r.u32(0, w)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return Ok(None);
    }
    let count = u64::from(r.u32(8, w)?);
    if count > MAX_SIGNATURE_BLOBS {
        return Err(ReError::Limit(format!(
            "the code signature lists {count} blobs, more than the {MAX_SIGNATURE_BLOBS} this tool reads"
        )));
    }
    r.table(12, count, 8, "code signature index")?;
    let mut directory: Option<&[u8]> = None;
    let mut entitlements: Option<&[u8]> = None;
    let mut cms = false;
    for i in 0..count {
        let off = u64::from(r.u32(12 + i * 8 + 4, "code signature index")?);
        let magic = r.u32(off, "code signature blob")?;
        let len = u64::from(r.u32(off + 4, "code signature blob")?);
        if len < 8 {
            return Err(ReError::Malformed(
                "a code signature blob is shorter than its header".to_string(),
            ));
        }
        let body = r.bytes(off, len, "code signature blob")?;
        match magic {
            CSMAGIC_CODEDIRECTORY if directory.is_none() => directory = Some(body),
            CSMAGIC_EMBEDDED_ENTITLEMENTS if entitlements.is_none() => {
                entitlements = Some(&body[8..]);
            }
            CSMAGIC_BLOBWRAPPER if len > 8 => cms = true,
            _ => {}
        }
    }
    let Some(dir) = directory else {
        return Ok(None);
    };
    let d = Rd { b: dir, be: true };
    let w = "code directory";
    let version = d.u32(8, w)?;
    let flags = d.u32(12, w)?;
    let ident_off = u64::from(d.u32(20, w)?);
    let identifier = names
        .cstr(dir, ident_off)?
        .ok_or_else(|| ReError::Malformed("the code directory has no identifier".to_string()))?;
    let team_id = if version >= 0x2_0200 {
        match u64::from(d.u32(48, w)?) {
            0 => None,
            off => names.cstr(dir, off)?,
        }
    } else {
        None
    };
    let (entitlements, entitlements_cut) = match entitlements {
        Some(bytes) => {
            let cut = bytes.len() > MAX_RE_ENTITLEMENT_BYTES;
            let text = crate::static_re::sanitize_re_text(&String::from_utf8_lossy(bytes));
            let text = Masked::before_cut(MAX_RE_ENTITLEMENT_BYTES, &text, names.mask);
            (Some(text.cut(MAX_RE_ENTITLEMENT_BYTES).to_string()), cut)
        }
        None => (None, false),
    };
    Ok(Some(Signature {
        kind: if flags & CS_ADHOC != 0 && !cms {
            SignatureKind::AdHoc
        } else {
            SignatureKind::Signed
        },
        identifier,
        team_id,
        flags,
        hardened_runtime: flags & CS_RUNTIME != 0,
        library_validation: flags & (CS_REQUIRE_LV | CS_FORCED_LV) != 0,
        entitlements,
        entitlements_cut,
    }))
}

/// Whether any of `names` is among the image's imported or defined symbol names, with the
/// leading underscores Mach-O adds ignored.
pub(super) fn names_any<'a>(mut have: impl Iterator<Item = &'a str>, names: &[&str]) -> bool {
    have.any(|n| names.contains(&n.trim_start_matches('_')))
}

pub(super) const CANARY_NAMES: [&str; 2] = ["stack_chk_fail", "stack_chk_guard"];

/// The signature's protections as rows.
pub(super) fn signature_rows(sig: Option<&Signature>, out: &mut Vec<Protection>) {
    match sig {
        None => out.push(Protection::new(
            "Code signature",
            Some(false),
            "unsigned: no signature in the file",
        )),
        Some(s) => {
            let who = match (&s.kind, &s.team_id) {
                (SignatureKind::AdHoc, _) => "ad-hoc".to_string(),
                (SignatureKind::Signed, Some(t)) => format!("signed, team {t}"),
                (SignatureKind::Signed, None) => "signed".to_string(),
            };
            out.push(Protection::new(
                "Code signature",
                Some(true),
                format!(
                    "{who}, identifier {}; present, not verified (run codesign --verify)",
                    s.identifier
                ),
            ));
            out.push(Protection::new(
                "Hardened runtime",
                Some(s.hardened_runtime),
                if s.hardened_runtime {
                    "the runtime flag is set"
                } else {
                    "the runtime flag is not set"
                },
            ));
            out.push(Protection::new(
                "Library validation",
                Some(s.library_validation),
                if s.library_validation {
                    "only libraries signed by the same team or Apple load"
                } else {
                    "libraries from any signer may load"
                },
            ));
        }
    }
}
