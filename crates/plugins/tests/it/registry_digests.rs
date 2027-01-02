//! Signed plugin registry integrity (strict SHA-256 + Ed25519 `verify_strict`) and live
//! offline loopback install progress streaming tests (`EventBus` lifecycle + pre-write abort).

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use domain::EventBus;
use flate2::Compression;
use flate2::write::GzEncoder;
use plugins::{
    ArtifactDownloadPolicy, EphemeralPluginDir, InstallError, InstallProgressEvent,
    InstallProgressStage, PluginRegistry, PluginSignature, ProvenanceError, RegistryError,
    RegistrySignature, TrustRoots, TrustedKey, Unsigned, install_artifact_from_url_with_progress,
    sha256_hex, sign_registry_trusting, validate_oci_image_digest, validate_sha256_digest_strict,
    verify_plugin_bundle,
};
use policy::SigningKeyPair;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Ed25519 basepoint order `L = 2^252 + 27742317777372353535851937790883648493` (little-endian).
/// No trusted keys and unsigned content allowed: these tests are about the archive checks.
fn unsigned(sha256: &str) -> plugins::ExpectedArtifact<'_> {
    static NO_KEYS: std::sync::LazyLock<plugins::TrustRoots> =
        std::sync::LazyLock::new(plugins::TrustRoots::default);
    plugins::ExpectedArtifact {
        sha256,
        signature: None,
        check: plugins::ProvenanceCheck {
            trust: &NO_KEYS,
            unsigned: plugins::Unsigned::Allow,
        },
    }
}

const ED25519_ORDER_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn add_le_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    out
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn build_valid_tar_gz(
    entry_path: &str,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    {
        let enc = GzEncoder::new(&mut out, Compression::default());
        let mut tb = tar::Builder::new(enc);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(payload.len() as u64);
        hdr.set_mode(0o755);
        hdr.set_cksum();
        tb.append_data(&mut hdr, entry_path, payload)?;
        tb.finish()?;
    }
    Ok(out)
}

/// A tier 1 bundle staged in a workspace, and its manifest with the program's https address
/// (the only kind a manifest may name) replaced by the loopback `url` serving it.
fn staged_tier1(
    ws: &Path,
    url: &str,
    sha256: &str,
) -> Result<
    (
        plugins::installer::IncomingInstall,
        plugins::PluginManifest,
        plugins::PluginManifest,
    ),
    Box<dyn std::error::Error>,
> {
    let bundle = ws.join("bundle");
    fs::create_dir_all(&bundle)?;
    fs::write(bundle.join("GUIDE.md"), "# Guide\n")?;
    fs::write(
        bundle.join("plugin.yaml"),
        format!(
            "apiVersion: penta/v1\nid: mock-tool\nname: Mock\nversion: 1.0.0\nsummary: A tool.\nlicense: MIT\nrisk: passive\nguide: GUIDE.md\nruntime:\n  tier: 1\n  network: none\n  binary:\n    entrypoint: mock-tool\n    artifacts:\n      {}:\n        url: https://example.com/mock-tool\n        sha256: \"{sha256}\"\nactions:\n  - name: scan\n    description: Scan.\n    risk: passive\n    args_template: []\n",
            plugins::current_platform_key()
        ),
    )?;
    let incoming = plugins::installer::stage_install(ws)?;
    let manifest = plugins::installer::stage_bundle_files(&incoming, &bundle)?;
    let mut served = manifest.clone();
    for artifact in served
        .runtime
        .binary
        .iter_mut()
        .flat_map(|b| b.artifacts.values_mut())
    {
        artifact.url = url.to_string();
    }
    Ok((incoming, manifest, served))
}

/// Folders under `<ws>/plugins`, staging ones included.
fn plugin_folders(ws: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(ws.join("plugins"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn an_install_publishes_the_program_its_manifest_pins()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let mut archive = Vec::new();
    {
        let mut tb = tar::Builder::new(GzEncoder::new(&mut archive, Compression::default()));
        for (path, mode) in [
            ("tool-1.0/bin/mock-tool", 0o755),
            ("tool-1.0/bin/helper", 0o755),
            ("tool-1.0/README.md", 0o644),
        ] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(2);
            hdr.set_mode(mode);
            hdr.set_cksum();
            tb.append_data(&mut hdr, path, &b"hi"[..])?;
        }
        tb.finish()?;
    }
    let sha256 = sha256_hex(&archive);
    let (addr, server) = spawn_single_response_server(archive, "application/gzip", None).await?;
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "fetch-program")?;
    let ws = fs::canonicalize(temp.path())?;
    // `.gzip` is how YARA-X names its tar archives.
    let (mut incoming, manifest, served) =
        staged_tier1(&ws, &format!("http://{addr}/mock-tool.gzip"), &sha256)?;
    let check = unsigned(&sha256).check;
    let loopback = ArtifactDownloadPolicy::allowing_loopback();
    plugins::installer::fetch_program(&ws, &mut incoming, &served, check, loopback).await?;
    let dir = plugins::installer::finalize_install(&ws, &incoming, &manifest, false, check)?;
    let _ = server.await;

    let program = plugins::installed_program(&dir, &manifest).ok_or("no program")?;
    assert_eq!(fs::read(&program)?, b"hi");
    let mode = |name: &str| -> std::io::Result<u32> {
        let file = dir.join("program/tool-1.0").join(name);
        Ok(fs::metadata(file)?.permissions().mode() & 0o111)
    };
    assert_ne!(mode("bin/mock-tool")?, 0);
    assert_ne!(mode("bin/helper")?, 0, "a program its entrypoint starts");
    assert_eq!(mode("README.md")?, 0);
    assert_eq!(plugin_folders(&ws), ["mock-tool"]);
    Ok(())
}

#[tokio::test]
async fn a_program_with_other_bytes_or_a_refused_bundle_installs_nothing()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "fetch-program-bad")?;
    let ws = fs::canonicalize(temp.path())?;
    let loopback = ArtifactDownloadPolicy::allowing_loopback();
    let pinned = sha256_hex(b"the pinned program");
    let (addr, server) =
        spawn_single_response_server(b"other bytes".to_vec(), "application/octet-stream", None)
            .await?;
    let url = format!("http://{addr}/mock-tool");

    // Unsigned and not allowed: refused before anything is fetched.
    let (mut incoming, _, served) = staged_tier1(&ws, &url, &pinned)?;
    let allow = unsigned(&pinned).check;
    let refuse = plugins::ProvenanceCheck {
        trust: allow.trust,
        unsigned: plugins::Unsigned::Refuse,
    };
    let refused =
        plugins::installer::fetch_program(&ws, &mut incoming, &served, refuse, loopback).await;
    assert!(
        matches!(refused, Err(InstallError::Provenance(_))),
        "{refused:?}"
    );
    assert!(
        !server.is_finished(),
        "the refused bundle was still fetched"
    );

    let wrong =
        plugins::installer::fetch_program(&ws, &mut incoming, &served, allow, loopback).await;
    assert!(matches!(wrong, Err(InstallError::Checksum(_))), "{wrong:?}");
    let _ = server.await;
    plugins::installer::discard_incoming(&ws, &incoming);
    assert!(plugin_folders(&ws).is_empty());
    Ok(())
}

fn build_zip_with_zip_slip() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        zw.start_file("bin/benign.txt", zip::write::SimpleFileOptions::default())?;
        zw.write_all(b"should-never-hit-dest")?;
        zw.start_file("../../evil.txt", zip::write::SimpleFileOptions::default())?;
        zw.write_all(b"zip-slip-escape")?;
        zw.finish()?;
    }
    Ok(buf.into_inner())
}

fn build_zip_with_symlink() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        zw.add_symlink(
            "mock-tool",
            "/etc/passwd",
            zip::write::SimpleFileOptions::default(),
        )?;
        zw.finish()?;
    }
    Ok(buf.into_inner())
}

fn build_tar_gz_with_symlink() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    {
        let enc = GzEncoder::new(&mut out, Compression::default());
        let mut tb = tar::Builder::new(enc);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        tb.append_link(&mut hdr, "mock-tool", "/etc/passwd")?;
        tb.finish()?;
    }
    Ok(out)
}

fn collect_progress_events(bus: &EventBus, plugin_id: &str) -> Vec<InstallProgressStage> {
    bus.snapshot()
        .iter()
        .filter_map(InstallProgressEvent::from_workspace_event)
        .filter(|ev| ev.plugin_id == plugin_id)
        .map(|ev| ev.stage)
        .collect()
}

async fn spawn_single_response_server(
    body: Vec<u8>,
    content_type: &'static str,
    chunk_size: Option<usize>,
) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0_u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            if let Some(size) = chunk_size {
                for chunk in body.chunks(size.max(1)) {
                    let _ = sock.write_all(chunk).await;
                    let _ = sock.flush().await;
                    tokio::task::yield_now().await;
                }
            } else {
                let _ = sock.write_all(&body).await;
            }
        }
    });
    Ok((addr, handle))
}

#[test]
fn shipped_registry_entries_pass_strict_sha256_and_match_repo_files()
-> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root();
    let reg_path = root.join("registry/registry.json");
    let (reg, _) = PluginRegistry::load(&reg_path)?;
    assert!(!reg.plugins.is_empty());

    for entry in &reg.plugins {
        let manifest_path = root.join(&entry.manifest_path);
        let manifest_bytes = fs::read(&manifest_path)?;
        let actual_manifest_sha = sha256_hex(&manifest_bytes);
        assert_eq!(
            entry.manifest_sha256.as_deref(),
            Some(actual_manifest_sha.as_str()),
            "registry entry '{}' manifest_sha256 must match exact file bytes of {}",
            entry.id,
            entry.manifest_path
        );

        let bundle_dir = manifest_path
            .parent()
            .ok_or_else(|| format!("manifest '{}' has no parent dir", entry.manifest_path))?;
        let bundle_report = verify_plugin_bundle(bundle_dir);
        assert!(
            bundle_report.passed,
            "bundle '{}' failed conformance: {:?}",
            entry.id, bundle_report.issues
        );
        assert_eq!(
            entry.bundle_sha256.as_deref(),
            bundle_report.bundle_sha256.as_deref(),
            "registry entry '{}' bundle_sha256 must match deterministic conformance bundle hash",
            entry.id
        );
    }
    Ok(())
}

#[test]
fn strict_digest_and_oci_validation_rejects_placeholders_uppercase_and_malformed() {
    let valid_sha = "3548f431ddbde0018bc23e53208e3bbbdbf9a9379b093bdccf91a7c607cbad91";
    assert!(validate_sha256_digest_strict(valid_sha).is_ok());
    assert!(
        validate_oci_image_digest(&format!(
            "ghcr.io/penta-plugins/playwright@sha256:{valid_sha}"
        ))
        .is_ok()
    );

    let bad_digests = [
        "",
        "   ",
        "deadbeef",
        "REPLACE_WITH_VERIFIED_SHA256",
        "TODO",
        &valid_sha.to_ascii_uppercase(),
        &format!(" {valid_sha} "),
        &format!("sha256:{valid_sha}"),
        &"0".repeat(64),
        &"1".repeat(64),
        &"a".repeat(64),
        &"f".repeat(64),
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0000000000000000000000000000000000000000000000000000000000000010",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "3548f431ddbde0018bc23e53208e3bbbdbf9a9379b093bdccf91a7c607cbad9g",
    ];
    for bad in bad_digests {
        assert!(
            matches!(
                validate_sha256_digest_strict(bad),
                Err(RegistryError::InvalidDigest(_))
            ),
            "expected validate_sha256_digest_strict to reject '{bad}'"
        );
    }

    let bad_oci = [
        "ghcr.io/penta-plugins/playwright:latest",
        "@sha256:3548f431ddbde0018bc23e53208e3bbbdbf9a9379b093bdccf91a7c607cbad91",
        "ghcr.io/penta-plugins/playwright@sha256:0000000000000000000000000000000000000000000000000000000000000006",
        "ghcr.io/penta-plugins/playwright@sha256:3548F431DDBDE0018BC23E53208E3BBBDBF9A9379B093BDCCF91A7C607CBAD91",
        "ghcr.io/penta-plugins/playwright@sha256:not-hex",
    ];
    for img in bad_oci {
        assert!(
            matches!(
                validate_oci_image_digest(img),
                Err(RegistryError::InvalidDigest(_))
            ),
            "expected validate_oci_image_digest to reject '{img}'"
        );
    }
}

/// A build that trusts a registry key reads the registry it came with only as it was signed.
#[test]
fn a_registry_that_is_changed_unsigned_or_signed_by_another_key_is_refused()
-> Result<(), Box<dyn std::error::Error>> {
    let shipped = fs::read(repo_root().join("registry/registry.json"))?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("registry.json");
    let sig_file = dir.path().join("registry.json.sig");
    fs::write(&file, &shipped)?;

    let key = SigningKeyPair::generate();
    let plugin_key = SigningKeyPair::generate();
    let trusted = |id: &str, key: &SigningKeyPair| TrustedKey {
        id: id.to_string(),
        public_key: key.public_key_hex(),
    };
    let trust = TrustRoots {
        keys: vec![trusted("plugin-key", &plugin_key)],
        registry_keys: vec![trusted("registry-key", &key)],
        ..TrustRoots::default()
    };
    // As a release loads it: what is not signed is refused.
    let load = || PluginRegistry::load_trusting(&file, &trust, Unsigned::Refuse);

    assert!(matches!(load(), Err(RegistryError::Unsigned)));
    // A key for plugins cannot sign the registry, and nothing is written for it.
    assert!(matches!(
        sign_registry_trusting(&file, &plugin_key, &trust),
        Err(RegistryError::UnknownKey(_))
    ));
    assert!(!sig_file.exists());

    assert_eq!(sign_registry_trusting(&file, &key, &trust)?, "registry-key");
    let (registry, signature) = load()?;
    assert!(!registry.plugins.is_empty());
    assert_eq!(
        signature,
        RegistrySignature::Signed {
            key_id: "registry-key".to_string()
        }
    );

    // One byte more, and the same with the digest in the signature file changed to match.
    let good = fs::read(&sig_file)?;
    let mut changed = shipped.clone();
    changed.push(b'\n');
    fs::write(&file, &changed)?;
    assert!(matches!(
        load(),
        Err(RegistryError::Signature(
            ProvenanceError::DigestMismatch { .. }
        ))
    ));
    let mut relabelled: PluginSignature = serde_json::from_slice(&good)?;
    relabelled.sha256 = sha256_hex(&changed);
    fs::write(&sig_file, serde_json::to_vec(&relabelled)?)?;
    assert!(matches!(
        load(),
        Err(RegistryError::Signature(ProvenanceError::BadSignature))
    ));
    // A wrong signature is refused by a debug build too.
    assert!(PluginRegistry::load_trusting(&file, &trust, Unsigned::Allow).is_err());

    // The second encoding of the same signature (S + L) is no signature.
    fs::write(&file, &shipped)?;
    let mut malleated: PluginSignature = serde_json::from_slice(&good)?;
    let mut raw = hex::decode(&malleated.signature)?;
    let s: [u8; 32] = raw[32..64].try_into()?;
    raw[32..64].copy_from_slice(&add_le_32(&s, &ED25519_ORDER_L_LE));
    malleated.signature = hex::encode(raw);
    fs::write(&sig_file, serde_json::to_vec(&malleated)?)?;
    assert!(matches!(
        load(),
        Err(RegistryError::Signature(ProvenanceError::BadSignature))
    ));
    Ok(())
}

#[test]
fn a_registry_entry_without_a_real_digest_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let (registry, _) = PluginRegistry::load(repo_root().join("registry/registry.json"))?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("registry.json");
    for digest in [
        None,
        Some("0000000000000000000000000000000000000000000000000000000000000001".to_string()),
    ] {
        let (mut manifest, mut bundle) = (registry.clone(), registry.clone());
        manifest.plugins[0].manifest_sha256.clone_from(&digest);
        bundle.plugins[0].bundle_sha256 = digest;
        for bad in [manifest, bundle] {
            fs::write(&file, serde_json::to_vec(&bad)?)?;
            assert!(matches!(
                PluginRegistry::load(&file),
                Err(RegistryError::InvalidDigest(_))
            ));
        }
    }
    Ok(())
}

#[tokio::test]
async fn live_loopback_valid_download_emits_ordered_progress_and_extracts_verified_binary()
-> Result<(), Box<dyn std::error::Error>> {
    let payload = b"#!/bin/sh\necho verified-plugin\n";
    let archive = build_valid_tar_gz("bin/mock-tool", payload)?;
    let expected_sha = sha256_hex(&archive);
    let archive_len = archive.len() as u64;

    let (addr, server) =
        spawn_single_response_server(archive, "application/gzip", Some(64)).await?;

    let bus = EventBus::new();
    let mut rx = bus.subscribe();
    let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "reg-digest-valid")?;
    let install_dir = temp.path().join("installed-tool");

    let installed = install_artifact_from_url_with_progress(
        "httpx",
        &format!("http://{addr}/releases/mock-tool.tar.gz"),
        unsigned(&expected_sha),
        &install_dir,
        "mock-tool",
        ArtifactDownloadPolicy::allowing_loopback(),
        Some(&bus),
    )
    .await?;

    let _ = server.await;
    assert!(installed.entrypoint_path.is_file());
    assert_eq!(fs::read(&installed.entrypoint_path)?, payload);
    assert_eq!(installed.sha256, expected_sha);

    // Drain broadcast receiver to verify live streaming delivery order.
    let mut streamed = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let Some(progress) = InstallProgressEvent::from_workspace_event(&ev) {
            assert_eq!(progress.plugin_id, "httpx");
            streamed.push(progress.stage);
        }
    }

    let snapshot_stages = collect_progress_events(&bus, "httpx");
    assert_eq!(streamed, snapshot_stages);
    assert!(
        streamed.len() >= 4,
        "expected Downloading -> VerifyingSha256 -> Extracting -> Ready, got {streamed:?}"
    );

    // Verify strict stage ordering: one or more Downloading, then VerifyingSha256, Extracting, Ready.
    let n = streamed.len();
    assert_eq!(streamed[n - 3], InstallProgressStage::VerifyingSha256);
    assert_eq!(streamed[n - 2], InstallProgressStage::Extracting);
    assert_eq!(streamed[n - 1], InstallProgressStage::Ready);
    for stage in &streamed[..n - 3] {
        assert!(
            matches!(stage, InstallProgressStage::Downloading { .. }),
            "expected Downloading before VerifyingSha256, got {stage:?}"
        );
    }
    assert!(matches!(
        streamed[n - 4],
        InstallProgressStage::Downloading {
            bytes_downloaded,
            total_bytes: Some(total),
        } if bytes_downloaded == archive_len && total == archive_len
    ));

    Ok(())
}

#[tokio::test]
async fn live_loopback_tampered_sha256_aborts_before_disk_write_and_emits_failed()
-> Result<(), Box<dyn std::error::Error>> {
    let legitimate = build_valid_tar_gz("bin/mock-tool", b"#!/bin/sh\necho good\n")?;
    let expected_sha = sha256_hex(&legitimate);
    let tampered = build_valid_tar_gz("bin/mock-tool", b"#!/bin/sh\necho TAMPERED\n")?;

    // Case 1: target install directory does not yet exist -> must NOT be created!
    let (addr1, server1) =
        spawn_single_response_server(tampered.clone(), "application/gzip", None).await?;
    let bus1 = EventBus::new();
    let temp1 = EphemeralPluginDir::create(&std::env::temp_dir(), "reg-digest-tamper-new")?;
    let install_dir1 = temp1.path().join("must-not-exist");

    let res1 = install_artifact_from_url_with_progress(
        "nuclei",
        &format!("http://{addr1}/releases/nuclei.tar.gz"),
        unsigned(&expected_sha),
        &install_dir1,
        "mock-tool",
        ArtifactDownloadPolicy::allowing_loopback(),
        Some(&bus1),
    )
    .await;
    let _ = server1.await;

    assert!(matches!(
        res1,
        Err(InstallError::Checksum(
            RegistryError::ChecksumMismatch { .. }
        ))
    ));
    assert!(
        !install_dir1.exists(),
        "tampered download must abort before creating or writing to target install dir"
    );

    let stages1 = collect_progress_events(&bus1, "nuclei");
    assert!(
        stages1
            .iter()
            .any(|s| matches!(s, InstallProgressStage::Downloading { .. }))
    );
    assert!(
        stages1
            .iter()
            .any(|s| matches!(s, InstallProgressStage::VerifyingSha256))
    );
    assert!(
        !stages1.iter().any(|s| matches!(
            s,
            InstallProgressStage::Extracting | InstallProgressStage::Ready
        )),
        "tampered download must never reach Extracting or Ready: {stages1:?}"
    );
    assert!(
        matches!(stages1.last(), Some(InstallProgressStage::Failed { reason }) if reason.contains("SHA-256")),
        "expected Failed stage with SHA-256 reason, got {stages1:?}"
    );

    // Case 2: pre-existing empty target directory must remain completely empty!
    let (addr2, server2) = spawn_single_response_server(tampered, "application/gzip", None).await?;
    let bus2 = EventBus::new();
    let temp2 = EphemeralPluginDir::create(&std::env::temp_dir(), "reg-digest-tamper-empty")?;
    let install_dir2 = temp2.path().join("existing-empty");
    fs::create_dir_all(&install_dir2)?;

    let res2 = install_artifact_from_url_with_progress(
        "nuclei",
        &format!("http://{addr2}/releases/nuclei.tar.gz"),
        unsigned(&expected_sha),
        &install_dir2,
        "mock-tool",
        ArtifactDownloadPolicy::allowing_loopback(),
        Some(&bus2),
    )
    .await;
    let _ = server2.await;

    assert!(matches!(
        res2,
        Err(InstallError::Checksum(
            RegistryError::ChecksumMismatch { .. }
        ))
    ));
    assert_eq!(
        fs::read_dir(&install_dir2)?.count(),
        0,
        "pre-existing target dir must remain untouched on tampered SHA-256"
    );
    assert!(matches!(
        collect_progress_events(&bus2, "nuclei").last(),
        Some(InstallProgressStage::Failed { .. })
    ));

    Ok(())
}

#[tokio::test]
async fn live_loopback_zip_slip_and_symlink_archives_are_rejected_without_touching_dest_and_emit_failed()
-> Result<(), Box<dyn std::error::Error>> {
    let cases: Vec<(&str, &str, &str, Vec<u8>)> = vec![
        (
            "zip-slip",
            "/evil.zip",
            "application/zip",
            build_zip_with_zip_slip()?,
        ),
        (
            "zip-symlink",
            "/sym.zip",
            "application/zip",
            build_zip_with_symlink()?,
        ),
        (
            "tar-symlink",
            "/sym.tar.gz",
            "application/gzip",
            build_tar_gz_with_symlink()?,
        ),
    ];

    for (plugin_id, path, content_type, archive_bytes) in cases {
        let valid_sha = sha256_hex(&archive_bytes);
        let (addr, server) =
            spawn_single_response_server(archive_bytes, content_type, None).await?;
        let bus = EventBus::new();
        let temp = EphemeralPluginDir::create(&std::env::temp_dir(), "reg-digest-escape")?;
        let install_dir = temp.path().join("nested").join("dest");

        let res = install_artifact_from_url_with_progress(
            plugin_id,
            &format!("http://{addr}{path}"),
            unsigned(&valid_sha),
            &install_dir,
            "mock-tool",
            ArtifactDownloadPolicy::allowing_loopback(),
            Some(&bus),
        )
        .await;
        let _ = server.await;

        assert!(
            matches!(res, Err(InstallError::ArchiveEscape(_))),
            "case '{plugin_id}' must fail with ArchiveEscape, got {res:?}"
        );
        assert!(
            !install_dir.exists(),
            "case '{plugin_id}' must leave destination dir untouched (staged extraction failed)"
        );
        assert!(
            !temp.path().join("evil.txt").exists(),
            "case '{plugin_id}' must never write zip-slip target outside dest"
        );

        let stages = collect_progress_events(&bus, plugin_id);
        assert!(
            stages
                .iter()
                .any(|s| matches!(s, InstallProgressStage::Extracting)),
            "case '{plugin_id}' should enter Extracting before rejecting archive: {stages:?}"
        );
        assert!(
            !stages
                .iter()
                .any(|s| matches!(s, InstallProgressStage::Ready)),
            "case '{plugin_id}' must never emit Ready: {stages:?}"
        );
        assert!(
            matches!(stages.last(), Some(InstallProgressStage::Failed { .. })),
            "case '{plugin_id}' must terminate with Failed on EventBus: {stages:?}"
        );
    }

    Ok(())
}
