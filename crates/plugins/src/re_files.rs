//! The file analyzers behind the `re_*` tools and `penta-cli re`: WebAssembly, JavaScript and
//! Android manifests read on their own, and two executables compared. They take bytes, run
//! nothing and write nothing.

use domain::binary_diff::{DiffStatus, MitigationDelta, SectionDiff, diff_binary_reports};
use domain::js_deobf::{JsAnalysisReport, deobfuscate_js_masked};
use domain::re::{Binary, Control, Summary};
use domain::static_re::{
    BinaryFormat, MAX_IMPORTS, MAX_SECTIONS, MAX_STRINGS, StaticTriageReport, detect_format,
    triage_binary_masked,
};
use domain::wasm_re::{WasmSecurityReport, analyze_wasm_masked};
use domain::{ApkManifestReport, MAX_AXML_BYTES, Mask, parse_apk_manifest_masked};
use serde::Serialize;

use crate::installer::read_zip_member;

const MANIFEST: &str = "AndroidManifest.xml";
/// Most memory the analysis of one executable may take ([`inspect`]).
const MAX_INSPECT_BYTES: u64 = 512 * 1024 * 1024;

/// What a file turned out to be, and what it says.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "report", rename_all = "snake_case")]
pub enum Inspection {
    Wasm(Box<WasmSecurityReport>),
    Android(ApkManifestReport),
    Javascript(JsAnalysisReport),
    Executable(Box<Summary>),
}

/// Reads `bytes` as what their content says they are: a WebAssembly module, an Android package
/// or its binary manifest, an ELF, PE or Mach-O executable, or else text read as JavaScript.
///
/// # Errors
/// The content is none of these, or is malformed or too large.
pub fn inspect(bytes: Vec<u8>) -> Result<Inspection, String> {
    match detect_format(&bytes) {
        BinaryFormat::Wasm => {
            return wasm(&bytes, &Control::default(), &str::to_string)
                .map(|report| Inspection::Wasm(Box::new(report)));
        }
        BinaryFormat::Elf | BinaryFormat::Pe | BinaryFormat::MachO | BinaryFormat::MachOFat => {
            return Binary::analyze(bytes, &Control::with_budget(MAX_INSPECT_BYTES))
                .map(|bin| Inspection::Executable(Box::new(bin.summary())))
                .map_err(|e| e.to_string());
        }
        BinaryFormat::Dex | BinaryFormat::Unknown => {}
    }
    if is_zip(&bytes) || is_axml(&bytes) {
        return android_manifest(&bytes, &Control::default(), &str::to_string)
            .map(Inspection::Android);
    }
    if text(&bytes).is_none() {
        return Err(
            "the content is not WebAssembly, an Android package or manifest, an executable or text"
                .to_string(),
        );
    }
    javascript(&bytes, &Control::default(), &str::to_string).map(Inspection::Javascript)
}

/// `bytes` as text; `None` when they are none.
fn text(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    (!text.is_empty() && !text.contains('\0')).then_some(text)
}

/// A WebAssembly module. `mask` hides the secrets of each text before it is split or cut, and
/// the report is to be masked as a whole as well.
///
/// # Errors
/// The bytes are not a WebAssembly module, or are malformed or too large, or the reading was
/// stopped through `control`.
pub fn wasm(bytes: &[u8], control: &Control, mask: Mask<'_>) -> Result<WasmSecurityReport, String> {
    analyze_wasm_masked(bytes, control, mask).map_err(|e| e.to_string())
}

/// JavaScript, or the inline scripts of an HTML page, with its obfuscation undone. Everything in
/// the report is taken from what `mask` leaves of the whole source.
///
/// # Errors
/// The content is not UTF-8 text or is too large, or the analysis was stopped through `control`.
pub fn javascript(
    bytes: &[u8],
    control: &Control,
    mask: Mask<'_>,
) -> Result<JsAnalysisReport, String> {
    let source = text(bytes).ok_or("the content is not UTF-8 text")?;
    deobfuscate_js_masked(source, control, mask).map_err(|e| e.to_string())
}

/// The manifest of an `.apk`, or a binary `AndroidManifest.xml` taken out of one. `mask` works as
/// in [`wasm`].
///
/// # Errors
/// The archive is unsafe or holds no manifest, the manifest is malformed, or the reading was
/// stopped through `control`.
pub fn android_manifest(
    bytes: &[u8],
    control: &Control,
    mask: Mask<'_>,
) -> Result<ApkManifestReport, String> {
    let parsed = if is_zip(bytes) {
        let axml =
            read_zip_member(bytes, MANIFEST, MAX_AXML_BYTES as u64).map_err(|e| e.to_string())?;
        parse_apk_manifest_masked(&axml, control, mask)
    } else {
        parse_apk_manifest_masked(bytes, control, mask)
    };
    parsed.map_err(|e| e.to_string())
}

/// Whether `bytes` start as an archive does: with a file, with its end when it is empty, or with
/// the mark of one written in parts.
fn is_zip(bytes: &[u8]) -> bool {
    [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"]
        .iter()
        .any(|magic| bytes.starts_with(*magic))
}

fn is_axml(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x03, 0x00, 0x08, 0x00])
}

/// One of the two files of a [`Comparison`].
#[derive(Debug, Serialize)]
pub struct ComparedFile {
    pub blake3: String,
    pub format: BinaryFormat,
    pub architecture: String,
    pub size_bytes: u64,
}

impl ComparedFile {
    fn of(report: &StaticTriageReport) -> Self {
        Self {
            blake3: report.blake3.clone(),
            format: report.format,
            architecture: report.architecture.clone(),
            size_bytes: report.size_bytes,
        }
    }
}

/// What differs between two executables. What both have is counted, not listed.
#[derive(Debug, Serialize)]
pub struct Comparison {
    pub old: ComparedFile,
    pub new: ComparedFile,
    pub identical: bool,
    pub added_imports: Vec<String>,
    pub removed_imports: Vec<String>,
    pub mitigations: Vec<MitigationDelta>,
    /// Sections added, removed or changed.
    pub sections: Vec<SectionDiff>,
    pub added_strings: Vec<String>,
    pub removed_strings: Vec<String>,
    pub common_imports: usize,
    pub common_strings: usize,
    /// Where a list was read only up to its limit, so an item said to be added or removed may
    /// only have moved past it.
    pub incomplete: Vec<String>,
}

/// Two versions of an executable. `mask` works as in [`wasm`].
///
/// # Errors
/// A file is not an executable this reads, or is too large, or the reading was stopped through
/// `control`.
pub fn compare(
    old: &[u8],
    new: &[u8],
    control: &Control,
    mask: Mask<'_>,
) -> Result<Comparison, String> {
    let read = |which: &str, bytes: &[u8]| {
        let report = triage_binary_masked(bytes, control, mask)
            .map_err(|e| format!("the {which} file: {e}"))?;
        if report.format == BinaryFormat::Unknown {
            return Err(format!(
                "the {which} file is not ELF, PE, Mach-O, WebAssembly or DEX"
            ));
        }
        Ok(report)
    };
    let (old, new) = (read("old", old)?, read("new", new)?);
    let diff = diff_binary_reports(&old, &new);
    let mut incomplete = Vec::new();
    for (list, limit, longest) in [
        (
            "imports",
            MAX_IMPORTS,
            old.imports.len().max(new.imports.len()),
        ),
        (
            "strings",
            MAX_STRINGS,
            old.strings.len().max(new.strings.len()),
        ),
        (
            "sections",
            MAX_SECTIONS,
            old.sections.len().max(new.sections.len()),
        ),
    ] {
        if longest >= limit {
            incomplete.push(format!("only the first {limit} {list} of a file are read"));
        }
    }
    Ok(Comparison {
        identical: old.blake3 == new.blake3,
        old: ComparedFile::of(&old),
        new: ComparedFile::of(&new),
        added_imports: diff.added_imports,
        removed_imports: diff.removed_imports,
        mitigations: diff.mitigation_deltas,
        sections: diff
            .section_diffs
            .into_iter()
            .filter(|s| s.status != DiffStatus::Unchanged)
            .collect(),
        added_strings: diff.added_strings,
        removed_strings: diff.removed_strings,
        common_imports: diff.common_imports.len(),
        common_strings: diff.common_strings.len(),
        incomplete,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write as _};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const EMPTY_MANIFEST: &[u8] = b"\x03\x00\x08\x00\x08\x00\x00\x00";

    /// An archive that holds `name`, then `manifest`.
    fn zip_with(
        name: &str,
        content: &[u8],
        manifest: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer.start_file(name, stored)?;
        writer.write_all(content)?;
        writer.start_file(MANIFEST, stored)?;
        writer.write_all(manifest)?;
        Ok(writer.finish()?.into_inner())
    }

    fn android_manifest(bytes: &[u8]) -> Result<ApkManifestReport, String> {
        super::android_manifest(bytes, &Control::default(), &str::to_string)
    }

    fn zip(name: &str, content: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        zip_with(name, content, EMPTY_MANIFEST)
    }

    /// Sets the size the central directory gives for the last entry, which is the manifest.
    fn claim_size(zip: &mut [u8], size: u32) -> TestResult {
        let entry = zip
            .windows(4)
            .rposition(|w| w == b"PK\x01\x02")
            .ok_or("no central directory")?;
        zip[entry + 24..entry + 28].copy_from_slice(&size.to_le_bytes());
        Ok(())
    }

    #[test]
    fn an_apk_that_lies_about_a_size_or_names_a_file_outside_itself_is_refused() -> TestResult {
        let good = zip("classes.dex", b"dex")?;
        android_manifest(&good)?;

        let mut huge = good;
        claim_size(&mut huge, u32::MAX - 1)?;
        let why = android_manifest(&huge)
            .err()
            .ok_or("a huge entry was read")?;
        assert!(why.contains("limit"), "{why}");

        let mut small = zip_with("classes.dex", b"dex", &vec![0; MAX_AXML_BYTES + 2])?;
        claim_size(&mut small, 8)?;
        let why = android_manifest(&small)
            .err()
            .ok_or("an entry longer than it says was read")?;
        assert!(why.contains("larger than its declared"), "{why}");

        // Each header makes an entry of several hundred bytes, whatever count the archive ends with.
        let mut crowded = zip("classes.dex", b"dex")?;
        crowded.extend(b"PK\x01\x02".repeat(100_001));
        let why = android_manifest(&crowded)
            .err()
            .ok_or("a directory of 100,001 entries was read")?;
        assert!(why.contains("limit"), "{why}");

        for name in ["../escape", "a/../../escape", "..\\escape", "/etc/passwd"] {
            let why = android_manifest(&zip(name, b"x")?)
                .err()
                .ok_or_else(|| format!("{name} was accepted"))?;
            assert!(why.contains("security violation"), "{name}: {why}");
        }
        Ok(())
    }
}
