//! The shared CA on disk. Every read and change happens under one cross-process lock.
//!
//! The key file holds the private key followed by its certificate, so replacing it (one rename)
//! replaces the CA; [`CA_CERT_FILE`] is the public copy clients import, rewritten from it when a
//! run stopped in between. Older versions stored one item per file, which is still read.

use std::path::{Path, PathBuf};
use std::time::Duration;

use policy::{FsConfinementError, WorkspaceLock, WorkspaceRoot};

use crate::ca::{CA_CERT_FILE, CaError, WorkspaceCa};

const CA_KEY_FILE: &str = "penta-proxy-ca.key.pem";
const CA_LOCK_FILE: &str = ".penta-proxy-ca.lock";
/// How long to wait for another run that is creating or replacing the CA.
const CA_LOCK_WAIT: Duration = Duration::from_secs(10);
/// Suffix of the copy kept of a file that could not be used.
const BROKEN_SUFFIX: &str = ".broken";
const CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
/// A CA folder holds a handful of files.
const MAX_LISTED_FILES: usize = 256;

/// Why no CA is kept from one run to the next.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoSharedCa {
    #[error("there is no home folder to keep it in")]
    NoHome,
    #[error("Penta's folder {0} is not a full path")]
    Relative(String),
    #[error("Penta's folder {0} belongs to another user")]
    AnothersHome(String),
}

/// The folder of the CA that every workspace and every way of running Penta shares, so a
/// certificate trusted once stays trusted: `proxy-ca` in Penta's own folder.
///
/// # Errors
/// Why there is none: a key is not left in the current folder, nor in another user's (as
/// under `sudo`) for its owner to be unable to read.
pub fn shared_ca_dir() -> Result<PathBuf, NoSharedCa> {
    own_ca_dir(os::penta_home().ok_or(NoSharedCa::NoHome)?)
}

fn own_ca_dir(home: PathBuf) -> Result<PathBuf, NoSharedCa> {
    let shown = || home.display().to_string();
    if !home.is_absolute() {
        Err(NoSharedCa::Relative(shown()))
    } else if belongs_to_another(&home) {
        Err(NoSharedCa::AnothersHome(shown()))
    } else {
        Ok(home.join("proxy-ca"))
    }
}

/// Whether `home` is another user's or, not made yet, would be made in a folder of another
/// user that is not the system's.
fn belongs_to_another(home: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let me = policy::effective_user();
        home.ancestors()
            .find_map(|at| Some((at == home, std::fs::metadata(at).ok()?.uid())))
            .is_some_and(|(there, owner)| Some(owner) != me && (there || owner != 0))
    }
    #[cfg(not(unix))]
    false
}

/// The CA folder, locked until dropped.
struct CaStore {
    root: WorkspaceRoot,
    _lock: WorkspaceLock,
}

impl CaStore {
    /// Lock the CA folder `dir`, creating it, and make it and its key owner-only.
    fn lock(dir: &Path) -> Result<Self, CaError> {
        policy::fs_root::create_private_dir(dir)?;
        let root = WorkspaceRoot::open(dir)?;
        let lock = root.lock_exclusive(CA_LOCK_FILE, CA_LOCK_WAIT)?;
        let key = dir.join(CA_KEY_FILE);
        if key.is_file() {
            policy::fs_root::restrict_to_owner(&key)?;
        }
        Ok(Self { root, _lock: lock })
    }

    /// The file's text, `None` when there is no such file. Bytes that are no text are kept as
    /// replacement characters, so they fail to parse.
    fn read(&self, name: &str) -> Result<Option<String>, CaError> {
        match self.root.read_bytes(name, crate::ca::MAX_STORED_CA_BYTES) {
            Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            Err(FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn publish_certificate(&self, ca: &WorkspaceCa) -> Result<(), CaError> {
        self.root
            .write_bytes_atomic(CA_CERT_FILE, ca.ca_cert_pem().as_bytes())?;
        Ok(())
    }

    /// Store `ca`, replacing whatever is there.
    fn commit(&self, ca: &WorkspaceCa) -> Result<(), CaError> {
        self.root
            .write_private_atomic(CA_KEY_FILE, ca.key_file_contents().as_bytes())?;
        self.publish_certificate(ca)
    }

    /// Delete the files an interrupted write leaves behind, which may hold a private key: the
    /// temporaries of every file written here, `.broken` copies included, and the staged files
    /// of older versions.
    fn remove_leftovers(&self) -> Result<(), CaError> {
        for entry in self.root.read_dir(None, MAX_LISTED_FILES)? {
            let name = entry.name.as_str();
            let temporary = name.starts_with(".penta-proxy-ca.") && name.contains(".tmp-");
            let staged = name.starts_with("penta-proxy-ca.") && name.ends_with(".tmp");
            if temporary || staged {
                self.root.remove_file(name)?;
            }
        }
        Ok(())
    }

    fn remove_if_present(&self, name: &str) -> Result<bool, CaError> {
        match self.root.remove_file(name) {
            Ok(()) => Ok(true),
            Err(FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// The stored CA, or `Err` with why the files cannot be used. An interrupted update is
    /// completed here.
    fn stored(
        &self,
        key: &str,
        cert: Option<&str>,
    ) -> Result<Result<WorkspaceCa, String>, CaError> {
        let why = match WorkspaceCa::from_stored(key, cert) {
            Ok(ca) => {
                if cert != Some(ca.ca_cert_pem()) {
                    self.publish_certificate(&ca)?;
                }
                return Ok(Ok(ca));
            }
            Err(why) => why.to_string(),
        };
        // Older versions renamed the key into place first: the new certificate is still here.
        if let Some(staged) = self.read(&format!("{CA_CERT_FILE}.tmp"))?
            && let Ok(ca) = WorkspaceCa::from_stored(key, Some(&staged))
        {
            self.publish_certificate(&ca)?;
            return Ok(Ok(ca));
        }
        Ok(Err(why))
    }

    /// Keep the unusable files aside and store a new CA that says why it exists.
    fn recover(
        &self,
        why: &str,
        key: Option<&str>,
        cert: Option<&str>,
        workspace_name: &str,
    ) -> Result<WorkspaceCa, CaError> {
        for (name, text) in [(CA_KEY_FILE, key), (CA_CERT_FILE, cert)] {
            if let Some(text) = text {
                self.root
                    .write_private_atomic(format!("{name}{BROKEN_SUFFIX}"), text.as_bytes())?;
            }
        }
        let mut ca = WorkspaceCa::generate(workspace_name)?;
        self.commit(&ca)?;
        ca.set_recovery(format!(
            "The stored proxy CA could not be used ({why}). A new CA was created and has to be \
             trusted again; the old files are kept with the {BROKEN_SUFFIX} suffix."
        ));
        Ok(ca)
    }
}

impl WorkspaceCa {
    /// Load the CA stored in `dir`, or generate one and store it there, so the CA a browser
    /// or OS trusts stays the same across proxy restarts. The folder and private key are
    /// owner-only.
    ///
    /// Files that do not form a usable CA are replaced; [`Self::recovery`] then says why.
    ///
    /// # Errors
    /// The folder cannot be read, written or locked.
    pub fn load_or_generate(dir: &Path, workspace_name: &str) -> Result<Self, CaError> {
        Self::load_in(dir, workspace_name).map_err(|source| CaError::Folder {
            dir: dir.display().to_string(),
            source: Box::new(source),
        })
    }

    fn load_in(dir: &Path, workspace_name: &str) -> Result<Self, CaError> {
        let store = CaStore::lock(dir)?;
        let key = store.read(CA_KEY_FILE)?;
        let cert = store.read(CA_CERT_FILE)?;
        let unusable = match &key {
            Some(key) => match store.stored(key, cert.as_deref())? {
                Ok(ca) => {
                    store.remove_leftovers()?;
                    return Ok(ca);
                }
                Err(why) => Some(why),
            },
            None => cert
                .as_ref()
                .map(|_| "its private key is missing".to_string()),
        };
        let ca = if let Some(why) = unusable {
            store.recover(&why, key.as_deref(), cert.as_deref(), workspace_name)?
        } else {
            let ca = Self::generate(workspace_name)?;
            store.commit(&ca)?;
            ca
        };
        store.remove_leftovers()?;
        Ok(ca)
    }

    /// Rotate: replace the CA stored in `dir` with a new one. Every client that trusted the old
    /// CA must trust the new certificate before intercepted HTTPS works again.
    ///
    /// # Errors
    /// The folder cannot be written or locked.
    pub fn regenerate(dir: &Path, workspace_name: &str) -> Result<Self, CaError> {
        let store = CaStore::lock(dir)?;
        let ca = Self::generate(workspace_name)?;
        store.commit(&ca)?;
        store.remove_leftovers()?;
        Ok(ca)
    }

    /// Delete the CA stored in `dir`, its private key and any copy kept aside. Returns whether
    /// there was a CA. The next [`Self::load_or_generate`] makes a new one.
    ///
    /// # Errors
    /// The folder cannot be changed or locked.
    pub fn remove(dir: &Path) -> Result<bool, CaError> {
        if !dir.is_dir() {
            return Ok(false);
        }
        let store = CaStore::lock(dir)?;
        let mut removed = false;
        for name in [CA_KEY_FILE, CA_CERT_FILE] {
            removed |= store.remove_if_present(name)?;
            store.remove_if_present(&format!("{name}{BROKEN_SUFFIX}"))?;
        }
        store.remove_leftovers()?;
        Ok(removed)
    }

    /// What [`Self::from_stored`] reads back: the key, then its certificate.
    fn key_file_contents(&self) -> zeroize::Zeroizing<String> {
        let mut text = zeroize::Zeroizing::new(self.key_pem());
        text.push_str(self.ca_cert_pem());
        text
    }

    /// The CA in a key file and, when that holds no certificate, the certificate file. The key
    /// must be the certificate's.
    fn from_stored(key_file: &str, cert_file: Option<&str>) -> Result<Self, CaError> {
        let bundled = key_file.find(CERT_BEGIN);
        let (key_pem, cert_pem) = match bundled {
            Some(at) => key_file.split_at(at),
            None => (
                key_file,
                cert_file
                    .ok_or_else(|| CaError::StoredCert("the certificate is missing".to_string()))?,
            ),
        };
        Self::from_pem(cert_pem, key_pem)
    }
}

#[cfg(test)]
mod tests {
    use super::{NoSharedCa, own_ca_dir};
    use std::path::PathBuf;

    #[test]
    fn the_ca_is_kept_only_in_an_absolute_home_of_this_user() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let new = dir.path().join("not-made-yet");
        assert_eq!(own_ca_dir(new.clone()), Ok(new.join("proxy-ca")));
        assert_eq!(
            own_ca_dir(PathBuf::from("relative/home")),
            Err(NoSharedCa::Relative("relative/home".into()))
        );
        // The root folder is another user's to everyone but root.
        if policy::effective_user().is_some_and(|user| user != 0) {
            let others = Err(NoSharedCa::AnothersHome("/".into()));
            assert_eq!(own_ca_dir(PathBuf::from("/")), others);
        }
        // A folder that cannot be made or used is named.
        std::fs::write(&new, b"a file")?;
        let refused = crate::ca::WorkspaceCa::load_or_generate(&new.join("proxy-ca"), "t");
        let why = refused.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(why.contains("not-made-yet"), "{why}");
        Ok(())
    }
}
