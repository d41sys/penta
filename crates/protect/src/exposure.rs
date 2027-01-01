//! Whether a secret of the vault also lies in plain text in some folders. A pattern scan
//! ([`crate::scanner`]) finds what looks like a secret; this finds the vault's own, whatever they
//! look like.

use std::path::{Path, PathBuf};

use policy::{EntryKind, FsConfinementError, WorkspaceRoot};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::vault::SecretVault;

/// A shorter secret turns up by chance.
pub const MIN_SECRET_CHARS: usize = 8;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_FILES: usize = 50_000;
const MAX_DIR_ENTRIES: usize = 50_000;
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExposedSecret {
    /// Vault key of the secret; its value is nowhere in the report.
    pub secret: String,
    pub file: PathBuf,
    pub line: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ExposureReport {
    pub found: Vec<ExposedSecret>,
    pub files_read: usize,
    /// Files over 8 MiB, with more than one hard link or unreadable, and folders too deep.
    pub not_read: usize,
    /// Secrets too short to look for.
    pub too_short: Vec<String>,
    /// The folders hold more files than one run reads.
    pub cut_short: bool,
}

/// Look for every live secret of `vault` in the files of `folders`. Links are not followed and
/// `.git` is left out: it holds its files compressed.
///
/// # Errors
/// One of `folders` cannot be opened.
pub fn find_exposed_secrets(
    vault: &SecretVault,
    folders: &[PathBuf],
) -> Result<ExposureReport, FsConfinementError> {
    let mut report = ExposureReport::default();
    let mut secrets: Vec<(String, Zeroizing<String>)> = Vec::new();
    for held in vault.list_metadata(None) {
        if let Ok(value) = vault.unseal_active(&held.canonical_key) {
            if value.trim().len() < MIN_SECRET_CHARS {
                report.too_short.push(held.canonical_key);
            } else {
                secrets.push((held.canonical_key, value));
            }
        }
    }
    for folder in folders {
        let root = WorkspaceRoot::open(folder)?;
        let mut left = vec![(PathBuf::new(), 0)];
        while let Some((dir, depth)) = left.pop() {
            let rel = (depth > 0).then_some(dir.as_path());
            let entries = match root.read_dir(rel, MAX_DIR_ENTRIES) {
                Ok(entries) => entries,
                Err(err) if depth == 0 => return Err(err),
                Err(_) => {
                    report.not_read += 1;
                    continue;
                }
            };
            for entry in entries {
                let path = dir.join(&entry.name);
                match entry.kind {
                    EntryKind::Dir if entry.name == ".git" => {}
                    EntryKind::Dir if depth >= MAX_DEPTH => report.not_read += 1,
                    EntryKind::Dir => left.push((path, depth + 1)),
                    EntryKind::File if report.files_read >= MAX_FILES => {
                        report.cut_short = true;
                        return Ok(report);
                    }
                    EntryKind::File => match root.read_bytes_no_links(&path, MAX_FILE_BYTES) {
                        Ok(bytes) => {
                            report.files_read += 1;
                            let bytes = Zeroizing::new(bytes);
                            look_in(&bytes, &folder.join(&path), &secrets, &mut report.found);
                        }
                        Err(_) => report.not_read += 1,
                    },
                }
            }
        }
    }
    report
        .found
        .sort_by(|a, b| (&a.file, a.line, &a.secret).cmp(&(&b.file, b.line, &b.secret)));
    Ok(report)
}

/// Each secret once for a file, at the first line that holds it.
fn look_in(
    bytes: &[u8],
    file: &Path,
    secrets: &[(String, Zeroizing<String>)],
    found: &mut Vec<ExposedSecret>,
) {
    let text = String::from_utf8_lossy(bytes);
    for (key, value) in secrets {
        if let Some(at) = text.find(value.trim()) {
            found.push(ExposedSecret {
                secret: key.clone(),
                file: file.to_path_buf(),
                line: text[..at].matches('\n').count() + 1,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::AccessBundle;

    #[test]
    fn a_vault_secret_left_in_a_file_is_found_and_its_value_is_not_told()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let secret = "just ordinary words";
        std::fs::create_dir(dir.path().join("deploy"))?;
        std::fs::write(
            dir.path().join("deploy/app.env"),
            format!("A=1\nPASS='{secret}'\n"),
        )?;
        std::fs::write(outside.path().join("elsewhere"), secret)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link"))?;

        let mut vault = SecretVault::from_master_key([5_u8; 32]);
        vault.put_secret("prod", "", "pass", secret, AccessBundle::deny_all())?;
        vault.put_secret("prod", "", "pin", "1", AccessBundle::deny_all())?;
        let report = find_exposed_secrets(&vault, &[dir.path().to_path_buf()])?;
        assert_eq!(
            report.found,
            [ExposedSecret {
                secret: "prod/pass".to_string(),
                file: dir.path().join("deploy/app.env"),
                line: 2,
            }]
        );
        assert_eq!(report.too_short, ["prod/pin"]);
        assert!(!serde_json::to_string(&report)?.contains(secret));
        Ok(())
    }
}
