//! The identity a PoC run gives its script so the proxy can tell the run's own traffic from
//! everything else.
//!
//! A run registers a random secret in a private directory (mode 0700, one 0600 file per run)
//! and puts it in the script's proxy URL as `penta-poc:<secret>`. The proxy accepts the
//! credential only if the secret matches a registered file, compared in constant time, and
//! removes the header either way. The file goes when the run's [`PocIdentity`] is dropped, so a
//! secret that leaks later identifies nothing. Browsing, another tool, or a client that sends
//! `penta-poc:<anything>` is tagged as ordinary proxy traffic.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq as _;

/// The user name of the credential.
pub const POC_PROXY_USER: &str = "penta-poc";

/// Registrations a crashed run left behind are swept after this long.
const STALE_AFTER: Duration = Duration::from_secs(24 * 3600);

/// One run's registered secret. Dropping it unregisters the secret.
#[derive(Debug)]
pub struct PocIdentity {
    secret: String,
    path: PathBuf,
}

fn default_dir() -> std::io::Result<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".penta").join("poc-identities"))
        .ok_or_else(|| std::io::Error::other("HOME is not set"))
}

impl PocIdentity {
    /// Registers a fresh secret where the proxy of this user looks for it.
    pub fn register() -> std::io::Result<Self> {
        Self::register_in(&default_dir()?)
    }

    /// Registers a fresh secret in `dir`.
    pub fn register_in(dir: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        sweep(dir);
        let mut raw = [0_u8; 32];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| std::io::Error::other("no secure random source"))?;
        let secret = hex::encode(raw);
        let path = dir.join(format!("{}.secret", &secret[..16]));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&path)?.write_all(secret.as_bytes())?;
        Ok(Self { secret, path })
    }

    /// `proxy_url` with this run's credential.
    #[must_use]
    pub fn proxy_url(&self, proxy_url: &str) -> String {
        let Ok(mut u) = url::Url::parse(proxy_url) else {
            return proxy_url.to_string();
        };
        let set =
            u.set_username(POC_PROXY_USER).is_ok() && u.set_password(Some(&self.secret)).is_ok();
        if set {
            u.to_string()
        } else {
            proxy_url.to_string()
        }
    }
}

impl Drop for PocIdentity {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn sweep(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > STALE_AFTER);
        if old {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Whether `secret` is registered in `dir`. Every registration is compared, in constant time
/// each, so the answer does not depend on which one matched.
fn registered_in(dir: &Path, secret: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut found = false;
    for e in entries.flatten() {
        if let Ok(stored) = std::fs::read(e.path()) {
            found |= bool::from(stored.as_slice().ct_eq(secret.as_bytes()));
        }
    }
    found
}

/// `Basic` credentials from a `Proxy-Authorization` value; the scheme is case-insensitive.
fn basic_credentials(value: &str) -> Option<(String, String)> {
    let (scheme, rest) = value.trim().split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(rest.trim())
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

fn identifies_in<'a>(dir: &Path, values: impl IntoIterator<Item = &'a str>) -> bool {
    values.into_iter().any(|v| {
        basic_credentials(v)
            .is_some_and(|(user, pass)| user == POC_PROXY_USER && registered_in(dir, &pass))
    })
}

/// Whether any of these `Proxy-Authorization` values is a registered run's credential.
pub(crate) fn identifies_run<'a>(values: impl IntoIterator<Item = &'a str>) -> bool {
    default_dir().is_ok_and(|dir| identifies_in(&dir, values))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(user: &str, pass: &str, scheme: &str) -> String {
        format!(
            "{scheme} {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
        )
    }

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("penta-poc-id-{name}-{}", std::process::id()))
    }

    #[test]
    fn only_a_registered_secret_identifies_a_run_and_only_until_it_is_dropped()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = scratch("reg");
        let id = PocIdentity::register_in(&dir)?;
        let other = PocIdentity::register_in(&dir)?;
        let ok = header(POC_PROXY_USER, &id.secret, "Basic");
        assert!(identifies_in(&dir, [ok.as_str()]));
        assert!(identifies_in(
            &dir,
            [header(POC_PROXY_USER, &other.secret, "basic").as_str()]
        ));
        assert!(identifies_in(
            &dir,
            [header(POC_PROXY_USER, &id.secret, "BASIC").as_str()]
        ));
        // A forged password, the wrong user, another scheme.
        assert!(!identifies_in(
            &dir,
            [header(POC_PROXY_USER, "anything", "Basic").as_str()]
        ));
        assert!(!identifies_in(
            &dir,
            [header(POC_PROXY_USER, "", "Basic").as_str()]
        ));
        assert!(!identifies_in(
            &dir,
            [header("someone", &id.secret, "Basic").as_str()]
        ));
        assert!(!identifies_in(
            &dir,
            [format!("Bearer {}", id.secret).as_str()]
        ));
        drop(id);
        assert!(!identifies_in(&dir, [ok.as_str()]));
        drop(other);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn the_registration_is_private_and_the_url_carries_the_credential()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = scratch("mode");
        let id = PocIdentity::register_in(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dir)?.permissions().mode() & 0o777, 0o700);
            assert_eq!(
                std::fs::metadata(&id.path)?.permissions().mode() & 0o777,
                0o600
            );
        }
        let url = id.proxy_url("http://127.0.0.1:8080");
        assert!(url.starts_with(&format!(
            "http://{POC_PROXY_USER}:{}@127.0.0.1:8080",
            id.secret
        )));
        drop(id);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
