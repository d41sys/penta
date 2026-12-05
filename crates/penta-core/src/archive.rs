//! Portable checksum-verified `.tar.gz` Workspace Archive export and safe path-traversal-guarded
//! verification/restore inspired by ARTEX (`traffic/archive.go`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("archive I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("archive JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsafe path in archive rejected: '{0}'")]
    UnsafePath(String),
    #[error("checksum mismatch for archived file '{path}'")]
    ChecksumMismatch { path: String },
    #[error("archive missing manifest.json")]
    MissingManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveManifest {
    pub schema: String,
    pub created_at_ms: i64,
    pub file_digests: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSummary {
    pub archive_path: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub archive_blake3: String,
}

/// Export workspace files (`workspace.db`, `notes.md`, `penta.yaml`, and `blobs/`) into a
/// portable `.tar.gz` archive containing a BLAKE3 `manifest.json`.
pub fn export_workspace_archive(
    workspace_dir: &Path,
    output_tar_gz: &Path,
    created_at_ms: i64,
) -> Result<ArchiveSummary, ArchiveError> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut digests = BTreeMap::new();

    for name in ["workspace.db", "notes.md", "penta.yaml"] {
        let full = workspace_dir.join(name);
        if full.is_file() {
            let bytes = fs::read(&full)?;
            digests.insert(name.to_string(), blake3::hash(&bytes).to_hex().to_string());
            files.push((name.to_string(), bytes));
        }
    }

    let blobs_dir = workspace_dir.join("blobs");
    if blobs_dir.is_dir() {
        for pref in fs::read_dir(&blobs_dir)?.flatten() {
            let p_path = pref.path();
            if !p_path.is_dir() {
                continue;
            }
            let pref_name = pref.file_name().to_string_lossy().to_string();
            for entry in fs::read_dir(&p_path)?.flatten() {
                let e_path = entry.path();
                if !e_path.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().to_string();
                let rel = format!("blobs/{pref_name}/{fname}");
                let bytes = fs::read(&e_path)?;
                digests.insert(rel.clone(), blake3::hash(&bytes).to_hex().to_string());
                files.push((rel, bytes));
            }
        }
    }

    let manifest = ArchiveManifest {
        schema: "penta.archive.v1".to_string(),
        created_at_ms,
        file_digests: digests,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

    if let Some(parent) = output_tar_gz.parent() {
        fs::create_dir_all(parent)?;
    }
    let out_file = File::create(output_tar_gz)?;
    let encoder = GzEncoder::new(out_file, Compression::default());
    let mut builder = tar::Builder::new(encoder);

    append_bytes(&mut builder, "manifest.json", &manifest_bytes)?;
    for (rel, data) in &files {
        append_bytes(&mut builder, rel, data)?;
    }
    let gz = builder.into_inner()?;
    gz.finish()?;

    let archive_bytes = fs::read(output_tar_gz)?;
    let total_bytes = u64::try_from(archive_bytes.len()).unwrap_or(0);
    let archive_blake3 = blake3::hash(&archive_bytes).to_hex().to_string();

    Ok(ArchiveSummary {
        archive_path: output_tar_gz.display().to_string(),
        file_count: files.len(),
        total_bytes,
        archive_blake3,
    })
}

/// Safely verify and restore a `.tar.gz` workspace archive into `target_dir`,
/// blocking path traversal, absolute paths, symlinks, and tampered file digests.
pub fn restore_workspace_archive(
    archive_path: &Path,
    target_dir: &Path,
) -> Result<ArchiveSummary, ArchiveError> {
    let file = File::open(archive_path)?;
    let dec = GzDecoder::new(file);
    let mut archive = tar::Archive::new(dec);

    let mut extracted: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?.into_owned();
        validate_archive_rel_path(&path)?;
        let rel_str = path.to_string_lossy().replace('\\', "/");
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        extracted.insert(rel_str, buf);
    }

    let manifest_raw = extracted
        .remove("manifest.json")
        .ok_or(ArchiveError::MissingManifest)?;
    let manifest: ArchiveManifest = serde_json::from_slice(&manifest_raw)?;

    for (rel, expected_hash) in &manifest.file_digests {
        let Some(data) = extracted.get(rel) else {
            return Err(ArchiveError::ChecksumMismatch { path: rel.clone() });
        };
        let actual = blake3::hash(data).to_hex().to_string();
        if &actual != expected_hash {
            return Err(ArchiveError::ChecksumMismatch { path: rel.clone() });
        }
    }

    fs::create_dir_all(target_dir)?;
    for (rel, data) in &extracted {
        if !manifest.file_digests.contains_key(rel) {
            continue;
        }
        let dest = target_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, data)?;
    }

    let archive_bytes = fs::read(archive_path)?;
    Ok(ArchiveSummary {
        archive_path: archive_path.display().to_string(),
        file_count: manifest.file_digests.len(),
        total_bytes: u64::try_from(archive_bytes.len()).unwrap_or(0),
        archive_blake3: blake3::hash(&archive_bytes).to_hex().to_string(),
    })
}

fn append_bytes<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    rel_path: &str,
    data: &[u8],
) -> Result<(), ArchiveError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(u64::try_from(data.len()).unwrap_or(0));
    header.set_mode(0o600);
    header.set_cksum();
    builder.append_data(&mut header, rel_path, data)?;
    Ok(())
}

fn validate_archive_rel_path(path: &Path) -> Result<(), ArchiveError> {
    if path.is_absolute() {
        return Err(ArchiveError::UnsafePath(path.display().to_string()));
    }
    for comp in path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(ArchiveError::UnsafePath(path.display().to_string()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn exports_and_restores_workspace_archive_with_blake3_verification()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let src = std::env::temp_dir().join(format!("penta-arch-src-{nanos}"));
        let dst = std::env::temp_dir().join(format!("penta-arch-dst-{nanos}"));
        let tar_path = std::env::temp_dir().join(format!("penta-arch-{nanos}.tar.gz"));

        fs::create_dir_all(src.join("blobs/ab"))?;
        fs::write(src.join("notes.md"), b"# Engagement Notes\n")?;
        fs::write(src.join("blobs/ab/deadbeef"), b"blob-payload")?;

        let exported = export_workspace_archive(&src, &tar_path, 1234)?;
        assert_eq!(exported.file_count, 2);

        let restored = restore_workspace_archive(&tar_path, &dst)?;
        assert_eq!(restored.file_count, 2);
        assert_eq!(
            fs::read_to_string(dst.join("notes.md"))?,
            "# Engagement Notes\n"
        );

        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_file(&tar_path);
        Ok(())
    }
}
