//! Adversarial supply-chain integration tests for `plugins::installer` (Issue #99):
//! - Redirect SSRF & HTTPS-to-HTTP downgrade prevention
//! - Bounded redirect hop cap (max 5) & loop detection
//! - Private/loopback/link-local/IPv4-mapped IPv6 & userinfo URL rejection
//! - Entrypoint escape & symlink confinement blocking
//! - Query-string & fragment archive extension extraction

use std::fs;
use std::io::{Cursor, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use flate2::Compression;
use flate2::write::GzEncoder;
use plugins::installer::{
    ArtifactDownloadPolicy, InstallError, install_artifact_bytes, install_artifact_from_url,
    install_artifact_from_url_with_policy, validate_artifact_url,
};
use plugins::{EphemeralPluginDir, sha256_hex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

fn build_valid_zip(
    entry_path: &str,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        zw.start_file(entry_path, zip::write::SimpleFileOptions::default())?;
        zw.write_all(payload)?;
        zw.finish()?;
    }
    Ok(buf.into_inner())
}

#[test]
fn validate_artifact_url_rejects_private_metadata_mapped_ipv6_userinfo_and_plain_http() {
    let rejected = [
        "https://169.254.169.254/x.tgz",
        "https://10.0.0.1/x.tgz",
        "https://172.16.0.1/x.tgz",
        "https://192.168.1.1/x.tgz",
        "https://100.64.0.1/x.tgz",
        "https://0.0.0.0/x.tgz",
        "https://127.0.0.1/x.tgz",
        "https://[::1]/x.tgz",
        "https://[::ffff:127.0.0.1]/x.tgz",
        "https://[::ffff:169.254.169.254]/x.tgz",
        "https://[fe80::1]/x.tgz",
        "https://[fc00::1]/x.tgz",
        "https://[fd00:ec2::254]/x.tgz",
        "https://[2001:db8::1]/x.tgz",
        "https://[::]/x.tgz",
        "https://localhost/x.tgz",
        "https://sub.localhost/x.tgz",
        "http://127.0.0.1:8080/x.tgz",
        "https://user:pass@example.com/x.tgz",
        "https://user@example.com/x.tgz",
        "https://:secret@example.com/x.tgz",
        "http://example.com/x.tgz",
        "file:///etc/passwd",
        "ftp://example.com/x.tgz",
    ];

    for url in rejected {
        assert!(
            matches!(
                validate_artifact_url(url),
                Err(InstallError::InsecureUrl(_))
            ),
            "expected validate_artifact_url to reject '{url}'"
        );
    }

    for allowed in [
        "https://releases.example.com/tool.tar.gz",
        "https://releases.example/tool.tar.gz?sig=abc#v1",
        "https://93.184.216.34/tool.tar.gz",
    ] {
        assert!(
            validate_artifact_url(allowed).is_ok(),
            "expected validate_artifact_url to allow '{allowed}'"
        );
    }
}

#[tokio::test]
async fn production_install_from_url_blocks_loopback_before_connecting()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    let dest = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-prod-loopback")?;
    let res = install_artifact_from_url(
        &format!("http://{addr}/tool.tar.gz"),
        unsigned("0000000000000000000000000000000000000000000000000000000000000000"),
        dest.path(),
        "tool",
    )
    .await;

    assert!(matches!(res, Err(InstallError::InsecureUrl(_))));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    server.abort();
    Ok(())
}

#[tokio::test]
async fn loopback_redirect_to_imds_or_http_or_private_ip_fails_closed_without_following()
-> Result<(), Box<dyn std::error::Error>> {
    let malicious_locations = [
        "http://169.254.169.254/latest/meta-data",
        "http://example.com/evil.tgz",
        "https://10.0.0.1/evil.tgz",
        "https://[::ffff:127.0.0.1]/evil.tgz",
        "//169.254.169.254/latest/meta-data",
        "https://user:pass@example.com/evil.tgz",
        "file:///etc/passwd",
    ];

    for target in malicious_locations {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let location = target.to_string();

        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut req_buf = [0_u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let dest = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-redir-ssrf")?;
        let res = install_artifact_from_url_with_policy(
            &format!("http://{addr}/start.tar.gz"),
            unsigned("0000000000000000000000000000000000000000000000000000000000000000"),
            dest.path(),
            "tool",
            ArtifactDownloadPolicy::allowing_loopback(),
        )
        .await;

        assert!(
            matches!(res, Err(InstallError::InsecureUrl(_))),
            "expected redirect to '{target}' to fail closed with InsecureUrl, got: {res:?}"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let _ = server.await;
    }

    Ok(())
}

#[tokio::test]
async fn loopback_redirect_chain_exceeding_five_hops_and_self_loop_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Chain exceeding 5 hops: /hop/0 -> /hop/1 -> ... -> /hop/6
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = tokio::spawn(async move {
        for step in 1..=10_usize {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut req_buf = [0_u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: /hop/{step}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let dest = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-redir-hops")?;
    let res = install_artifact_from_url_with_policy(
        &format!("http://{addr}/hop/0"),
        unsigned("0000000000000000000000000000000000000000000000000000000000000000"),
        dest.path(),
        "tool",
        ArtifactDownloadPolicy::allowing_loopback(),
    )
    .await;

    assert!(matches!(res, Err(InstallError::InsecureUrl(_))));
    // Initial request + 5 redirects followed = 6 total requests; 6th redirect must not be followed.
    assert_eq!(hits.load(Ordering::SeqCst), 6);
    server.abort();

    // 2. Immediate self-loop: /loop -> /loop
    let loop_listener = TcpListener::bind("127.0.0.1:0").await?;
    let loop_addr = loop_listener.local_addr()?;
    let loop_hits = Arc::new(AtomicUsize::new(0));
    let loop_hits_srv = Arc::clone(&loop_hits);

    let loop_server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = loop_listener.accept().await {
            loop_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut req_buf = [0_u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let loop_dest = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-redir-selfloop")?;
    let loop_res = install_artifact_from_url_with_policy(
        &format!("http://{loop_addr}/loop"),
        unsigned("0000000000000000000000000000000000000000000000000000000000000000"),
        loop_dest.path(),
        "tool",
        ArtifactDownloadPolicy::allowing_loopback(),
    )
    .await;

    assert!(matches!(loop_res, Err(InstallError::InsecureUrl(_))));
    assert_eq!(loop_hits.load(Ordering::SeqCst), 1);
    let _ = loop_server.await;
    Ok(())
}

#[tokio::test]
async fn loopback_valid_relative_redirect_downloads_verifies_and_extracts_signed_url()
-> Result<(), Box<dyn std::error::Error>> {
    let payload = b"#!/bin/sh\necho redirected-ok\n";
    let archive_bytes = build_valid_tar_gz("bin/mock-tool", payload)?;
    let digest = sha256_hex(&archive_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let archive_srv = archive_bytes.clone();

    let server = tokio::spawn(async move {
        // Request 1: redirect to relative signed tar.gz URL with query string + fragment
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0_u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: /releases/tool.tar.gz?sig=abc#v1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
        // Request 2: serve the tar.gz archive
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0_u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                archive_srv.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&archive_srv).await;
        }
    });

    let dest = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-redir-valid")?;
    let installed = install_artifact_from_url_with_policy(
        &format!("http://{addr}/latest"),
        unsigned(&digest),
        dest.path(),
        "mock-tool",
        ArtifactDownloadPolicy::allowing_loopback(),
    )
    .await?;

    let canonical_dest = fs::canonicalize(dest.path())?;
    assert!(installed.entrypoint_path.starts_with(&canonical_dest));
    assert_eq!(fs::read(&installed.entrypoint_path)?, payload);
    let _ = server.await;
    Ok(())
}

#[test]
fn install_artifact_bytes_blocks_entrypoint_escape_and_symlinks_across_tar_zip_and_raw()
-> Result<(), Box<dyn std::error::Error>> {
    let payload = b"#!/bin/sh\necho benign\n";
    let tar_bytes = build_valid_tar_gz("bin/mock-tool", payload)?;
    let tar_sha = sha256_hex(&tar_bytes);
    let zip_bytes = build_valid_zip("bin/mock-tool", payload)?;
    let zip_sha = sha256_hex(&zip_bytes);
    let raw_sha = sha256_hex(payload);

    for bad_entrypoint in [
        "/bin/sh",
        "../../etc/hosts",
        "bin/../../etc/hosts",
        r"..\evil",
        "",
    ] {
        let dest_tar = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-esc-tar")?;
        assert!(
            matches!(
                install_artifact_bytes(
                    "tool.tar.gz",
                    &tar_bytes,
                    unsigned(&tar_sha),
                    dest_tar.path(),
                    bad_entrypoint
                ),
                Err(InstallError::ArchiveEscape(_))
            ),
            "expected tar.gz install to reject entrypoint '{bad_entrypoint}'"
        );

        let dest_zip = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-esc-zip")?;
        assert!(
            matches!(
                install_artifact_bytes(
                    "tool.zip",
                    &zip_bytes,
                    unsigned(&zip_sha),
                    dest_zip.path(),
                    bad_entrypoint
                ),
                Err(InstallError::ArchiveEscape(_))
            ),
            "expected zip install to reject entrypoint '{bad_entrypoint}'"
        );

        let dest_raw = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-esc-raw")?;
        assert!(
            matches!(
                install_artifact_bytes(
                    "tool-bin",
                    payload,
                    unsigned(&raw_sha),
                    dest_raw.path(),
                    bad_entrypoint
                ),
                Err(InstallError::ArchiveEscape(_))
            ),
            "expected raw binary install to reject entrypoint '{bad_entrypoint}'"
        );
    }

    // Archive containing a symlink entry inside tar.gz
    let mut tar_symlink_bytes = Vec::new();
    {
        let enc = GzEncoder::new(&mut tar_symlink_bytes, Compression::default());
        let mut tb = tar::Builder::new(enc);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        tb.append_link(&mut hdr, "mock-tool", "/bin/sh")?;
        tb.finish()?;
    }
    let tar_symlink_sha = sha256_hex(&tar_symlink_bytes);
    let dest_tar_sym = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-sym-tar")?;
    assert!(matches!(
        install_artifact_bytes(
            "tool.tar.gz",
            &tar_symlink_bytes,
            unsigned(&tar_symlink_sha),
            dest_tar_sym.path(),
            "mock-tool"
        ),
        Err(InstallError::ArchiveEscape(_))
    ));

    // Archive containing a symlink entry inside zip
    let mut zip_symlink_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_symlink_buf);
        zw.add_symlink(
            "mock-tool",
            "/bin/sh",
            zip::write::SimpleFileOptions::default(),
        )?;
        zw.finish()?;
    }
    let zip_symlink_bytes = zip_symlink_buf.into_inner();
    let zip_symlink_sha = sha256_hex(&zip_symlink_bytes);
    let dest_zip_sym = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-sym-zip")?;
    assert!(matches!(
        install_artifact_bytes(
            "tool.zip",
            &zip_symlink_bytes,
            unsigned(&zip_symlink_sha),
            dest_zip_sym.path(),
            "mock-tool"
        ),
        Err(InstallError::ArchiveEscape(_))
    ));

    // Pre-existing symlink in dest_dir pointing outside dest_dir must be rejected by find_entrypoint
    #[cfg(unix)]
    {
        let dest_pre_sym = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-pre-sym")?;
        std::os::unix::fs::symlink("/bin/sh", dest_pre_sym.path().join("mock-tool"))?;
        let other_tar = build_valid_tar_gz("README.txt", b"docs")?;
        let other_sha = sha256_hex(&other_tar);
        assert!(matches!(
            install_artifact_bytes(
                "tool.tar.gz",
                &other_tar,
                unsigned(&other_sha),
                dest_pre_sym.path(),
                "mock-tool"
            ),
            Err(InstallError::ArchiveEscape(_))
        ));

        // Pre-existing symlinked directory inside dest_dir pointing to /bin
        let dest_dir_sym = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-dir-sym")?;
        std::os::unix::fs::symlink("/bin", dest_dir_sym.path().join("linked-bin"))?;
        assert!(matches!(
            install_artifact_bytes(
                "tool.tar.gz",
                &other_tar,
                unsigned(&other_sha),
                dest_dir_sym.path(),
                "sh"
            ),
            Err(InstallError::ArchiveEscape(_))
        ));
    }

    Ok(())
}

#[test]
fn install_artifact_bytes_extracts_archives_with_query_strings_and_fragments()
-> Result<(), Box<dyn std::error::Error>> {
    let payload = b"#!/bin/sh\necho extracted-ok\n";
    let tar_bytes = build_valid_tar_gz("bin/mock-tool", payload)?;
    let tar_sha = sha256_hex(&tar_bytes);
    let zip_bytes = build_valid_zip("bin/mock-tool", payload)?;
    let zip_sha = sha256_hex(&zip_bytes);

    for (source, bytes, sha) in [
        (
            "https://releases.example/tool.tar.gz?sig=abc#frag",
            &tar_bytes,
            &tar_sha,
        ),
        (
            "https://releases.example/tool.tgz?token=xyz#v1",
            &tar_bytes,
            &tar_sha,
        ),
        (
            "https://releases.example/tool.zip?X-Amz-Signature=deadbeef#release",
            &zip_bytes,
            &zip_sha,
        ),
    ] {
        let dest = EphemeralPluginDir::create(&std::env::temp_dir(), "inst-query-ext")?;
        let installed =
            install_artifact_bytes(source, bytes, unsigned(sha), dest.path(), "mock-tool")?;
        let canonical_dest = fs::canonicalize(dest.path())?;
        assert!(
            installed.entrypoint_path.starts_with(&canonical_dest),
            "entrypoint '{}' must stay confined within '{}'",
            installed.entrypoint_path.display(),
            canonical_dest.display()
        );
        assert!(installed.entrypoint_path.is_file());
        assert_eq!(
            fs::read(&installed.entrypoint_path)?,
            payload,
            "expected '{source}' to extract archive rather than writing compressed bytes raw"
        );
    }

    Ok(())
}
