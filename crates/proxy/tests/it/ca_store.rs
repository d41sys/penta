//! The shared CA on disk: owner-only, consistent, and recovered after an interrupted update.
//! Every case uses a folder of its own under the temp folder.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use base64::Engine as _;
use proxy::{CA_CERT_FILE, WorkspaceCa};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use sha2::Digest as _;

type TestResult = Result<(), Box<dyn Error>>;

const KEY_FILE: &str = "penta-proxy-ca.key.pem";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "penta-ca-store-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn read(&self, name: &str) -> std::io::Result<String> {
        fs::read_to_string(self.0.join(name))
    }

    fn write(&self, name: &str, text: &str) -> std::io::Result<()> {
        fs::write(self.0.join(name), text)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn load(dir: &TempDir) -> Result<WorkspaceCa, proxy::CaError> {
    WorkspaceCa::load_or_generate(&dir.0, "store-test")
}

/// The CA answered with is the one in the certificate file, and its key signs for it.
fn assert_consistent(dir: &TempDir, ca: &WorkspaceCa) -> TestResult {
    let on_disk = dir.read(CA_CERT_FILE)?;
    assert_eq!(on_disk, ca.ca_cert_pem());
    let der = CertificateDer::from_pem_slice(on_disk.as_bytes())?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref())?;
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .encode(sha2::Sha256::digest(cert.public_key().raw)),
        ca.spki_sha256_base64()
    );
    ca.server_config_for_host("shop.test")?;
    Ok(())
}

/// A key and certificate pair as older versions stored them: one item per file.
fn legacy_pair(name: &str) -> Result<(String, String), Box<dyn Error>> {
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    Ok((key.serialize_pem(), cert.pem()))
}

#[cfg(unix)]
fn mode(path: &Path) -> std::io::Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

#[cfg(unix)]
#[test]
fn the_folder_and_key_are_owner_only_even_if_they_were_not() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new()?;
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755))?;
    load(&dir)?;
    assert_eq!(mode(&dir.0)?, 0o700);
    assert_eq!(mode(&dir.0.join(KEY_FILE))?, 0o600);

    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(dir.0.join(KEY_FILE), fs::Permissions::from_mode(0o644))?;
    load(&dir)?;
    assert_eq!(mode(&dir.0)?, 0o700);
    assert_eq!(mode(&dir.0.join(KEY_FILE))?, 0o600);

    // The folder may not exist yet.
    let nested = dir.0.join("home/.penta/proxy-ca");
    WorkspaceCa::load_or_generate(&nested, "store-test")?;
    assert_eq!(mode(&nested)?, 0o700);
    Ok(())
}

#[test]
fn a_pair_from_an_older_version_is_used_as_it_is() -> TestResult {
    let dir = TempDir::new()?;
    let (key, cert) = legacy_pair("older")?;
    dir.write(KEY_FILE, &key)?;
    dir.write(CA_CERT_FILE, &cert)?;
    let ca = load(&dir)?;
    assert_eq!(ca.ca_cert_pem(), cert);
    assert_eq!(ca.recovery(), None);
    Ok(())
}

#[test]
fn a_key_that_does_not_match_the_certificate_is_replaced_and_reported() -> TestResult {
    let dir = TempDir::new()?;
    let (key, _) = legacy_pair("one")?;
    let (_, cert) = legacy_pair("two")?;
    dir.write(KEY_FILE, &key)?;
    dir.write(CA_CERT_FILE, &cert)?;
    let ca = load(&dir)?;
    assert_consistent(&dir, &ca)?;
    assert_ne!(ca.ca_cert_pem(), cert);
    assert!(ca.recovery().is_some());
    // What was there is kept aside, and the next load is quiet.
    assert_eq!(dir.read(&format!("{KEY_FILE}.broken"))?, key);
    let again = load(&dir)?;
    assert_eq!(again.ca_cert_pem(), ca.ca_cert_pem());
    assert_eq!(again.recovery(), None);
    Ok(())
}

#[test]
fn damaged_or_half_present_files_are_recovered() -> TestResult {
    let (key, cert) = legacy_pair("whole")?;
    for (stored_key, stored_cert) in [
        (Some(&key[..40]), Some(cert.as_str())),
        (Some(key.as_str()), None),
        (None, Some(cert.as_str())),
        (Some(key.as_str()), Some("not a certificate")),
    ] {
        let dir = TempDir::new()?;
        if let Some(text) = stored_key {
            dir.write(KEY_FILE, text)?;
        }
        if let Some(text) = stored_cert {
            dir.write(CA_CERT_FILE, text)?;
        }
        let ca = load(&dir)?;
        assert_consistent(&dir, &ca)?;
        assert!(ca.recovery().is_some());
    }
    Ok(())
}

/// Older versions renamed the key into place before the certificate.
#[test]
fn an_interrupted_two_rename_rotation_is_finished() -> TestResult {
    let dir = TempDir::new()?;
    let (_, old_cert) = legacy_pair("old")?;
    let (new_key, new_cert) = legacy_pair("new")?;
    dir.write(KEY_FILE, &new_key)?;
    dir.write(CA_CERT_FILE, &old_cert)?;
    dir.write(&format!("{CA_CERT_FILE}.tmp"), &new_cert)?;
    let ca = load(&dir)?;
    assert_eq!(ca.ca_cert_pem(), new_cert);
    assert_consistent(&dir, &ca)?;
    Ok(())
}

#[test]
fn a_rotation_stopped_before_the_certificate_was_published_is_completed() -> TestResult {
    let dir = TempDir::new()?;
    let first = load(&dir)?;
    let rotated = WorkspaceCa::regenerate(&dir.0, "store-test")?;
    assert_ne!(rotated.ca_cert_pem(), first.ca_cert_pem());
    dir.write(CA_CERT_FILE, first.ca_cert_pem())?;

    let ca = load(&dir)?;
    assert_eq!(ca.ca_cert_pem(), rotated.ca_cert_pem());
    assert_eq!(ca.recovery(), None);
    assert_consistent(&dir, &ca)?;
    Ok(())
}

#[test]
fn concurrent_first_uses_and_rotations_agree_on_one_ca() -> TestResult {
    let dir = TempDir::new()?;
    let pems = std::thread::scope(|scope| {
        let loads: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| load(&dir).map(|ca| ca.ca_cert_pem().to_string())))
            .collect();
        loads.into_iter().map(|t| t.join()).collect::<Vec<_>>()
    });
    let mut seen = Vec::new();
    for pem in pems {
        seen.push(pem.map_err(|_| "a load panicked")??);
    }
    seen.dedup();
    assert_eq!(seen.len(), 1);

    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| WorkspaceCa::regenerate(&dir.0, "store-test"));
            scope.spawn(|| load(&dir));
        }
    });
    let ca = load(&dir)?;
    assert_eq!(ca.recovery(), None);
    assert_consistent(&dir, &ca)?;
    Ok(())
}

#[test]
fn removing_the_ca_deletes_its_key_and_the_next_use_makes_a_new_one() -> TestResult {
    let dir = TempDir::new()?;
    let first = load(&dir)?;
    assert!(WorkspaceCa::remove(&dir.0)?);
    assert!(!dir.0.join(KEY_FILE).exists());
    assert!(!dir.0.join(CA_CERT_FILE).exists());
    assert!(!WorkspaceCa::remove(&dir.0)?);
    assert!(!WorkspaceCa::remove(&dir.0.join("never-made"))?);
    let next = load(&dir)?;
    assert_ne!(next.ca_cert_pem(), first.ca_cert_pem());
    assert_eq!(next.recovery(), None);
    Ok(())
}

/// A run that died while writing left temporaries, any of which may hold a private key.
#[test]
fn temporaries_of_interrupted_writes_are_deleted_on_load_and_removal() -> TestResult {
    let dir = TempDir::new()?;
    load(&dir)?;
    let leftovers = [
        format!(".{KEY_FILE}.tmp-1-0"),
        format!(".{CA_CERT_FILE}.tmp-1-1"),
        format!(".{KEY_FILE}.broken.tmp-1-2"),
        format!(".{CA_CERT_FILE}.broken.tmp-1-3"),
        format!("{KEY_FILE}.tmp"),
        format!("{CA_CERT_FILE}.tmp"),
    ];
    let plant = || -> std::io::Result<()> {
        for name in &leftovers {
            dir.write(name, "private key material")?;
        }
        Ok(())
    };

    plant()?;
    load(&dir)?;
    for name in &leftovers {
        assert!(!dir.0.join(name).exists(), "load kept {name}");
    }

    plant()?;
    dir.write(&format!("{KEY_FILE}.broken"), "private key material")?;
    assert!(WorkspaceCa::remove(&dir.0)?);
    let left = fs::read_dir(&dir.0)?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(left, [".penta-proxy-ca.lock"]);
    Ok(())
}

#[tokio::test]
async fn starting_the_proxy_says_that_the_stored_ca_was_replaced() -> TestResult {
    let dir = TempDir::new()?;
    dir.write(KEY_FILE, "damaged")?;
    let bus = domain::EventBus::new();
    let mut events = bus.subscribe();
    let running = proxy::start_proxy_with_options(
        proxy::ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..proxy::ProxyConfig::default()
        },
        policy::ScopePolicy::default(),
        domain::WorkspaceStore::open_in_memory()?,
        domain::BlobStore::open(dir.0.join("blobs"))?,
        bus,
        "store-test",
        proxy::ProxyStartOptions::default().with_ca_dir(dir.0.join("ca")),
    )
    .await?;
    running.shutdown().await;
    assert!(events.try_recv().is_err(), "a first CA is no recovery");

    dir.write("ca/penta-proxy-ca.key.pem", "damaged")?;
    let bus = domain::EventBus::new();
    let mut events = bus.subscribe();
    let running = proxy::start_proxy_with_options(
        proxy::ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..proxy::ProxyConfig::default()
        },
        policy::ScopePolicy::default(),
        domain::WorkspaceStore::open_in_memory()?,
        domain::BlobStore::open(dir.0.join("blobs"))?,
        bus,
        "store-test",
        proxy::ProxyStartOptions::default().with_ca_dir(dir.0.join("ca")),
    )
    .await?;
    running.shutdown().await;
    let said = events.try_recv()?;
    assert!(said.summary.contains("trusted again"), "{said:?}");
    Ok(())
}
