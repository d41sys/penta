//! Evidence cited by a finding, checked in code before the finding is stored. A model's claim
//! that "traffic #12 shows it" or "the bug is at `src/a.rs:40`" counts only if the store, the
//! blob store and the repository bear it out.

use std::path::Path;

use domain::WorkspaceStore;
use domain::blobs::BlobStore;
use policy::WorkspaceRoot;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_TRAFFIC_IDS: usize = 32;
pub const MAX_CODE_REFS: usize = 16;
pub const MAX_BLOB_HASHES: usize = 16;
/// A cited range may not cover more than this many lines.
pub const MAX_CODE_REF_LINES: u32 = 200;
const MAX_CODE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// A source range and the text the claim says is there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeRef {
    /// Path relative to the repository root.
    pub path: String,
    /// First line, 1-based.
    pub line_start: u32,
    /// Last line, inclusive.
    pub line_end: u32,
    pub excerpt: String,
}

/// Everything a finding cites. At least one item is required.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceClaim {
    #[serde(default)]
    pub traffic_ids: Vec<i64>,
    #[serde(default)]
    pub code_refs: Vec<CodeRef>,
    /// BLAKE3 hex hashes of blobs in the workspace blob store.
    #[serde(default)]
    pub blob_hashes: Vec<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    #[error("no evidence cited: a finding needs at least one traffic id, code reference or blob")]
    Empty,
    #[error("too many {what} cited ({count}; at most {max})")]
    TooMany {
        what: &'static str,
        count: usize,
        max: usize,
    },
    #[error("traffic id {0} is not in the workspace")]
    TrafficMissing(i64),
    #[error("traffic id {id} could not be read: {reason}")]
    TrafficUnreadable { id: i64, reason: String },
    #[error("code reference '{path}' cannot be checked: no repository root is configured")]
    NoRepoRoot { path: String },
    #[error("code reference '{path}' cannot be read: {reason}")]
    CodeFile { path: String, reason: String },
    #[error(
        "code reference '{path}' lines {start}-{end} are not a valid range (1-based, at most {MAX_CODE_REF_LINES} lines)"
    )]
    BadRange { path: String, start: u32, end: u32 },
    #[error(
        "code reference '{path}' lines {start}-{end} are outside the file ({file_lines} lines)"
    )]
    LineOutOfRange {
        path: String,
        start: u32,
        end: u32,
        file_lines: usize,
    },
    #[error("excerpt of '{path}' lines {start}-{end} does not match the file")]
    ExcerptMismatch { path: String, start: u32, end: u32 },
    #[error("blob {0} cannot be checked: no blob store is available")]
    NoBlobStore(String),
    #[error("blob {0} is not in the blob store")]
    BlobMissing(String),
    #[error("blob {0} does not hash to its name")]
    BlobHashMismatch(String),
}

fn normalized(text: &str) -> String {
    text.lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Check every cited item and return every failure at once. Traffic ids are deduplicated and
/// looked up in the store; code references are read through the confined [`WorkspaceRoot`] of
/// `repo_root` and their excerpt must hash to the cited lines; blobs must exist and hash to their
/// names.
pub fn check_evidence(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    repo_root: Option<&Path>,
    claim: &EvidenceClaim,
) -> Result<(), Vec<EvidenceError>> {
    let mut errors = Vec::new();
    if claim.traffic_ids.is_empty() && claim.code_refs.is_empty() && claim.blob_hashes.is_empty() {
        return Err(vec![EvidenceError::Empty]);
    }
    for (what, count, max) in [
        ("traffic ids", claim.traffic_ids.len(), MAX_TRAFFIC_IDS),
        ("code references", claim.code_refs.len(), MAX_CODE_REFS),
        ("blobs", claim.blob_hashes.len(), MAX_BLOB_HASHES),
    ] {
        if count > max {
            errors.push(EvidenceError::TooMany { what, count, max });
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    let mut ids = claim.traffic_ids.clone();
    ids.sort_unstable();
    ids.dedup();
    for id in ids {
        match store.get_traffic_by_id(id) {
            Ok(Some(_)) => {}
            Ok(None) => errors.push(EvidenceError::TrafficMissing(id)),
            Err(e) => errors.push(EvidenceError::TrafficUnreadable {
                id,
                reason: e.to_string(),
            }),
        }
    }

    let root = repo_root.map(WorkspaceRoot::open);
    for r in &claim.code_refs {
        check_code_ref(root.as_ref(), r, &mut errors);
    }

    for hash in &claim.blob_hashes {
        let Some(blobs) = blobs else {
            errors.push(EvidenceError::NoBlobStore(hash.clone()));
            continue;
        };
        match blobs.get(hash) {
            Err(_) => errors.push(EvidenceError::BlobMissing(hash.clone())),
            Ok(bytes) if blake3::hash(&bytes).to_hex().as_str() != hash.as_str() => {
                errors.push(EvidenceError::BlobHashMismatch(hash.clone()));
            }
            Ok(_) => {}
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn check_code_ref(
    root: Option<&Result<WorkspaceRoot, policy::FsConfinementError>>,
    r: &CodeRef,
    errors: &mut Vec<EvidenceError>,
) {
    let path = r.path.clone();
    if r.line_start == 0
        || r.line_end < r.line_start
        || r.line_end - r.line_start >= MAX_CODE_REF_LINES
        || r.excerpt.trim().is_empty()
    {
        errors.push(EvidenceError::BadRange {
            path,
            start: r.line_start,
            end: r.line_end,
        });
        return;
    }
    let root = match root {
        None => {
            errors.push(EvidenceError::NoRepoRoot { path });
            return;
        }
        Some(Err(e)) => {
            errors.push(EvidenceError::CodeFile {
                path,
                reason: e.to_string(),
            });
            return;
        }
        Some(Ok(root)) => root,
    };
    let bytes = match root.read_bytes(&r.path, MAX_CODE_FILE_BYTES) {
        Ok(b) => b,
        Err(e) => {
            errors.push(EvidenceError::CodeFile {
                path,
                reason: e.to_string(),
            });
            return;
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let (start, end) = (r.line_start as usize, r.line_end as usize);
    if end > lines.len() {
        errors.push(EvidenceError::LineOutOfRange {
            path,
            start: r.line_start,
            end: r.line_end,
            file_lines: lines.len(),
        });
        return;
    }
    let actual = normalized(&lines[start - 1..end].join("\n"));
    let claimed = normalized(&r.excerpt);
    if blake3::hash(actual.as_bytes()) != blake3::hash(claimed.as_bytes()) {
        errors.push(EvidenceError::ExcerptMismatch {
            path,
            start: r.line_start,
            end: r.line_end,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::{TrafficRecord, TrafficScheme, TrafficState, TrafficTool};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn traffic() -> TrafficRecord {
        TrafficRecord {
            id: 0,
            timestamp_ms: 1,
            method: "GET".to_string(),
            host: "127.0.0.1".to_string(),
            path: "/".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            scheme: TrafficScheme::Http,
            tool: TrafficTool::default(),
            http_version: String::new(),
            state: TrafficState::default(),
            state_reason: String::new(),
        }
    }

    fn claim_with_code(path: &str, start: u32, end: u32, excerpt: &str) -> EvidenceClaim {
        EvidenceClaim {
            code_refs: vec![CodeRef {
                path: path.to_string(),
                line_start: start,
                line_end: end,
                excerpt: excerpt.to_string(),
            }],
            ..EvidenceClaim::default()
        }
    }

    #[test]
    fn existing_traffic_passes_and_a_missing_id_is_named() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let id = store.record_traffic(&traffic())?;
        let ok = EvidenceClaim {
            traffic_ids: vec![id, id],
            ..EvidenceClaim::default()
        };
        assert_eq!(check_evidence(&store, None, None, &ok), Ok(()));

        let bad = EvidenceClaim {
            traffic_ids: vec![id, 9_999],
            ..EvidenceClaim::default()
        };
        assert_eq!(
            check_evidence(&store, None, None, &bad),
            Err(vec![EvidenceError::TrafficMissing(9_999)])
        );
        Ok(())
    }

    #[test]
    fn an_empty_or_oversized_claim_is_refused() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        assert_eq!(
            check_evidence(&store, None, None, &EvidenceClaim::default()),
            Err(vec![EvidenceError::Empty])
        );
        let many = EvidenceClaim {
            traffic_ids: (0..=i64::try_from(MAX_TRAFFIC_IDS)?).collect(),
            ..EvidenceClaim::default()
        };
        assert!(matches!(
            check_evidence(&store, None, None, &many),
            Err(e) if matches!(e[0], EvidenceError::TooMany { .. })
        ));
        Ok(())
    }

    #[test]
    fn code_refs_must_exist_hash_to_the_cited_lines_and_stay_in_the_repo() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let dir = tempfile_dir()?;
        std::fs::create_dir_all(dir.join("src"))?;
        std::fs::write(
            dir.join("src/a.rs"),
            "fn a() {}\r\nlet q = sql(user);  \nfn b() {}\n",
        )?;
        let root = Some(dir.as_path());

        // Trailing whitespace and CRLF do not matter; the text does.
        let good = claim_with_code("src/a.rs", 2, 2, "let q = sql(user);");
        assert_eq!(check_evidence(&store, None, root, &good), Ok(()));

        let wrong_text = claim_with_code("src/a.rs", 2, 2, "let q = safe(user);");
        assert!(matches!(
            check_evidence(&store, None, root, &wrong_text),
            Err(e) if matches!(e[0], EvidenceError::ExcerptMismatch { .. })
        ));

        let past_end = claim_with_code("src/a.rs", 3, 9, "fn b() {}");
        assert!(matches!(
            check_evidence(&store, None, root, &past_end),
            Err(e) if matches!(e[0], EvidenceError::LineOutOfRange { file_lines: 3, .. })
        ));

        let reversed = claim_with_code("src/a.rs", 3, 2, "x");
        assert!(matches!(
            check_evidence(&store, None, root, &reversed),
            Err(e) if matches!(e[0], EvidenceError::BadRange { .. })
        ));

        let missing = claim_with_code("src/none.rs", 1, 1, "x");
        assert!(matches!(
            check_evidence(&store, None, root, &missing),
            Err(e) if matches!(e[0], EvidenceError::CodeFile { .. })
        ));

        let escape = claim_with_code("../outside.rs", 1, 1, "x");
        assert!(matches!(
            check_evidence(&store, None, root, &escape),
            Err(e) if matches!(e[0], EvidenceError::CodeFile { .. })
        ));

        assert!(matches!(
            check_evidence(&store, None, None, &good),
            Err(e) if matches!(e[0], EvidenceError::NoRepoRoot { .. })
        ));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn blobs_must_exist_and_a_store_is_required() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let dir = tempfile_dir()?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let pin = domain::blobs::pin();
        let hash = blobs.put(b"response bytes", &pin)?;
        drop(pin);
        let claim = EvidenceClaim {
            blob_hashes: vec![hash.clone()],
            ..EvidenceClaim::default()
        };
        assert_eq!(check_evidence(&store, Some(&blobs), None, &claim), Ok(()));
        assert!(matches!(
            check_evidence(&store, None, None, &claim),
            Err(e) if matches!(e[0], EvidenceError::NoBlobStore(_))
        ));
        let unknown = EvidenceClaim {
            blob_hashes: vec!["0".repeat(64)],
            ..EvidenceClaim::default()
        };
        assert!(matches!(
            check_evidence(&store, Some(&blobs), None, &unknown),
            Err(e) if matches!(e[0], EvidenceError::BlobMissing(_))
        ));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    fn tempfile_dir() -> Result<std::path::PathBuf, std::io::Error> {
        let dir = std::env::temp_dir().join(format!(
            "penta-evidence-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }
}
