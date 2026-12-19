//! Download cache for the upstream feeds. Files are fetched with `curl` and repositories with a
//! sparse, blob-filtered `git` checkout pinned to an exact commit.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

pub(crate) struct Feeds {
    root: PathBuf,
    offline: bool,
    /// What each cached feed hashed to when it was read, by cache name.
    digests: Mutex<BTreeMap<String, String>>,
}

impl Feeds {
    pub(crate) fn new(root: &Path, offline: bool) -> Self {
        Self {
            root: root.to_path_buf(),
            offline,
            digests: Mutex::new(BTreeMap::new()),
        }
    }

    fn note(&self, name: &str, digest: String) {
        self.digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name.to_string(), digest);
    }

    /// SHA-256 of every feed read so far (git checkouts by their pinned commit), keyed by cache
    /// name. The manifest records these so `--check` fails when the cache is not the data the
    /// committed index was built from.
    pub(crate) fn digests(&self) -> BTreeMap<String, String> {
        self.digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn cached(
        &self,
        name: &str,
        fetch: impl FnOnce(&Path) -> Result<(), String>,
    ) -> Result<PathBuf, String> {
        let path = self.root.join(name);
        if path.exists() {
            return Ok(path);
        }
        if self.offline {
            return Err(format!(
                "`{name}` is not in the cache {} and --offline forbids downloading it",
                self.root.display()
            ));
        }
        std::fs::create_dir_all(&self.root).map_err(|e| e.to_string())?;
        let partial = self.root.join(format!("{name}.part"));
        fetch(&partial)?;
        std::fs::rename(&partial, &path).map_err(|e| e.to_string())?;
        Ok(path)
    }

    /// Bytes of `url`, cached as `name`.
    pub(crate) fn bytes(&self, name: &str, url: &str) -> Result<Vec<u8>, String> {
        let path = self.cached(name, |dest| curl(url, dest, None))?;
        let bytes =
            std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        self.note(name, hex(&Sha256::digest(&bytes)));
        Ok(bytes)
    }

    pub(crate) fn text(&self, name: &str, url: &str) -> Result<String, String> {
        Ok(String::from_utf8_lossy(&self.bytes(name, url)?).into_owned())
    }

    /// Only the first `len` bytes of `url`, for feeds whose version sits in the header.
    pub(crate) fn head(&self, name: &str, url: &str, len: u32) -> Result<String, String> {
        let path = self.cached(name, |dest| curl(url, dest, Some(len)))?;
        let bytes =
            std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        self.note(name, hex(&Sha256::digest(&bytes)));
        let cut = bytes.len().min(len as usize);
        Ok(String::from_utf8_lossy(&bytes[..cut]).into_owned())
    }

    /// Checkout of `rev` from `url`, limited to `patterns`, cached under `git/<name>`.
    pub(crate) fn git(
        &self,
        name: &str,
        url: &str,
        rev: &str,
        patterns: &[&str],
    ) -> Result<PathBuf, String> {
        let dir = self.root.join("git").join(name);
        let stamp = dir.join(".kb-pin");
        if std::fs::read_to_string(&stamp).is_ok_and(|s| s.trim() == rev) {
            self.note(&format!("git/{name}"), rev.to_string());
            return Ok(dir);
        }
        if self.offline {
            return Err(format!(
                "`git/{name}` at {rev} is not in the cache and --offline forbids cloning it"
            ));
        }
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
        }
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        git(&dir, &["init", "-q"])?;
        git(&dir, &["remote", "add", "origin", url])?;
        git(
            &dir,
            &[
                "fetch",
                "-q",
                "--depth",
                "1",
                "--filter=blob:none",
                "origin",
                rev,
            ],
        )?;
        let mut sparse = vec!["sparse-checkout", "set", "--no-cone"];
        sparse.extend_from_slice(patterns);
        git(&dir, &sparse)?;
        git(&dir, &["checkout", "-q", "FETCH_HEAD"])?;
        let head = git(&dir, &["rev-parse", "HEAD"])?;
        if head.trim() != rev {
            return Err(format!("{url}: expected commit {rev}, got {}", head.trim()));
        }
        std::fs::write(&stamp, rev).map_err(|e| e.to_string())?;
        self.note(&format!("git/{name}"), rev.to_string());
        Ok(dir)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn curl(url: &str, dest: &Path, range: Option<u32>) -> Result<(), String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--retry",
        "3",
    ])
    .args(["--max-time", "900", "--output"])
    .arg(dest);
    if let Some(len) = range {
        cmd.args(["--range", &format!("0-{}", len.saturating_sub(1))]);
    }
    let out = cmd
        .arg(url)
        .output()
        .map_err(|e| format!("failed to launch curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl {url} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("failed to launch git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
