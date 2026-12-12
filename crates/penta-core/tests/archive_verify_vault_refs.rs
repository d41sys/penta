//! Integration tests for non-destructive workspace archive verification (#124 / #35)
//! and Vault-sealed secret handles for alert webhooks (#124 / #42 / #58 / #59).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;
use penta_core::archive::{
    ArchiveError, ArchiveManifest, EXPECTED_ARCHIVE_SCHEMA, MAX_ARCHIVE_UNCOMPRESSED_BYTES,
    MAX_SINGLE_FILE_BYTES, export_workspace_archive, verify_workspace_archive,
};
use penta_core::notify::{
    AlertChannel, AlertChannelConfig, AlertChannelKind, AlertChannelSecretSpec, is_vault_secret_ref,
};
use penta_core::workspace::init_workspace;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("penta-it-124-{label}-{nanos}-{seq}"))
}

fn snapshot_dir_entries(dir: &Path) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let mut entries = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        entries.insert(entry.file_name().to_string_lossy().to_string());
    }
    Ok(entries)
}

fn write_tar_gz(
    tar_path: &Path,
    compression: Compression,
    build: impl FnOnce(&mut tar::Builder<GzEncoder<File>>) -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let out_file = File::create(tar_path)?;
    let enc = GzEncoder::new(out_file, compression);
    let mut builder = tar::Builder::new(enc);
    build(&mut builder)?;
    let gz = builder.into_inner()?;
    gz.finish()?;
    Ok(())
}

fn append_regular(
    builder: &mut tar::Builder<GzEncoder<File>>,
    rel_path: &str,
    data: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut header = tar::Header::new_gnu();
    header.set_size(u64::try_from(data.len())?);
    header.set_mode(0o600);
    header.set_cksum();
    builder.append_data(&mut header, rel_path, data)?;
    Ok(())
}

fn append_raw_path_entry(
    builder: &mut tar::Builder<GzEncoder<File>>,
    raw_name: &[u8],
    entry_type: tar::EntryType,
    data: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_size(u64::try_from(data.len())?);
    header.set_mode(0o600);
    let name_field = &mut header.as_gnu_mut().ok_or("expected gnu header")?.name;
    name_field.fill(0);
    name_field[..raw_name.len()].copy_from_slice(raw_name);
    header.set_cksum();
    builder.append(&header, data)?;
    Ok(())
}

#[test]
fn verifies_exported_workspace_archive_in_memory_without_disk_writes()
-> Result<(), Box<dyn std::error::Error>> {
    let sandbox = unique_tmp("verify-valid");
    let ws_dir = sandbox.join("workspace");
    let archive_dir = sandbox.join("archives");
    fs::create_dir_all(&archive_dir)?;

    init_workspace(&ws_dir, "engagement-alpha", &["127.0.0.1:3000".to_string()])?;
    let db_bytes = b"sqlite-placeholder-payload";
    let blob_bytes = b"HTTP/1.1 200 OK\r\n\r\n{\"status\":\"ok\"}";
    fs::write(ws_dir.join("workspace.db"), db_bytes)?;
    fs::create_dir_all(ws_dir.join("blobs/ab"))?;
    fs::write(ws_dir.join("blobs/ab/deadbeef"), blob_bytes)?;

    let notes_bytes = fs::read(ws_dir.join("notes.md"))?;
    let yaml_bytes = fs::read(ws_dir.join("penta.yaml"))?;
    let expected_total_bytes =
        u64::try_from(db_bytes.len() + blob_bytes.len() + notes_bytes.len() + yaml_bytes.len())?;

    let tar_path = archive_dir.join("alpha.tar.gz");
    let exported = export_workspace_archive(&ws_dir, &tar_path, 1_700_000_000_000)?;
    assert_eq!(exported.file_count, 4);

    let before_archive_dir = snapshot_dir_entries(&archive_dir)?;
    let before_sandbox = snapshot_dir_entries(&sandbox)?;

    let report = verify_workspace_archive(&tar_path)?;
    assert!(report.valid);
    assert_eq!(report.file_count, 4);
    assert_eq!(report.total_bytes, expected_total_bytes);
    assert_eq!(
        report.verified_files,
        vec![
            "blobs/ab/deadbeef".to_string(),
            "notes.md".to_string(),
            "penta.yaml".to_string(),
            "workspace.db".to_string(),
        ]
    );
    assert_eq!(report.workspace_name.as_deref(), Some("engagement-alpha"));
    assert_eq!(report.created_at_ms, Some(1_700_000_000_000));
    assert_eq!(
        report.archive_format_version.as_deref(),
        Some(EXPECTED_ARCHIVE_SCHEMA)
    );

    // Zero files or temp directories created on disk during verification
    assert_eq!(snapshot_dir_entries(&archive_dir)?, before_archive_dir);
    assert_eq!(snapshot_dir_entries(&sandbox)?, before_sandbox);

    let _ = fs::remove_dir_all(&sandbox);
    Ok(())
}

#[test]
fn fails_closed_on_single_byte_tamper_in_archived_file() -> Result<(), Box<dyn std::error::Error>> {
    let sandbox = unique_tmp("tamper");
    fs::create_dir_all(&sandbox)?;
    let tar_path = sandbox.join("tampered.tar.gz");

    let original = b"# Authentic engagement notes\n";
    let mut tampered = original.to_vec();
    tampered[2] ^= 0x01; // flip 1 bit in 1 byte

    let manifest = ArchiveManifest {
        schema: EXPECTED_ARCHIVE_SCHEMA.to_string(),
        created_at_ms: 1_700_000_000_100,
        file_digests: BTreeMap::from([(
            "notes.md".to_string(),
            blake3::hash(original).to_hex().to_string(),
        )]),
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;

    write_tar_gz(&tar_path, Compression::default(), |b| {
        append_regular(b, "manifest.json", &manifest_bytes)?;
        append_regular(b, "notes.md", &tampered)?;
        Ok(())
    })?;

    let before = snapshot_dir_entries(&sandbox)?;
    let err = verify_workspace_archive(&tar_path);
    assert!(
        matches!(err, Err(ArchiveError::ChecksumMismatch { ref path }) if path == "notes.md"),
        "expected ChecksumMismatch for notes.md, got {err:?}"
    );
    assert_eq!(snapshot_dir_entries(&sandbox)?, before);

    let _ = fs::remove_dir_all(&sandbox);
    Ok(())
}

#[test]
fn rejects_traversal_symlink_duplicate_unlisted_missing_and_bomb_archives()
-> Result<(), Box<dyn std::error::Error>> {
    let sandbox = unique_tmp("adversarial");
    fs::create_dir_all(&sandbox)?;

    // 1. Path traversal (`../escape`), absolute path, backslash
    for (label, bad_path) in [
        ("traversal", b"../escape.txt".as_slice()),
        ("abs", b"/etc/passwd".as_slice()),
        ("backslash", b"blobs\\ab\\evil".as_slice()),
    ] {
        let tar_path = sandbox.join(format!("{label}.tar.gz"));
        write_tar_gz(&tar_path, Compression::default(), |b| {
            append_raw_path_entry(b, bad_path, tar::EntryType::Regular, b"pwn")
        })?;
        let before = snapshot_dir_entries(&sandbox)?;
        let err = verify_workspace_archive(&tar_path);
        assert!(
            matches!(err, Err(ArchiveError::UnsafePath(_))),
            "expected UnsafePath for {label}, got {err:?}"
        );
        assert_eq!(snapshot_dir_entries(&sandbox)?, before);
    }

    // 2. Symlink, hardlink, and FIFO entries rejected
    let sym_tar = sandbox.join("symlink.tar.gz");
    write_tar_gz(&sym_tar, Compression::default(), |b| {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        b.append_link(&mut hdr, "evil-link", "/etc/passwd")?;
        Ok(())
    })?;
    assert!(matches!(
        verify_workspace_archive(&sym_tar),
        Err(ArchiveError::UnsupportedEntryType { .. })
    ));

    let fifo_tar = sandbox.join("fifo.tar.gz");
    write_tar_gz(&fifo_tar, Compression::default(), |b| {
        append_raw_path_entry(b, b"evil-fifo", tar::EntryType::Fifo, b"")
    })?;
    assert!(matches!(
        verify_workspace_archive(&fifo_tar),
        Err(ArchiveError::UnsupportedEntryType { .. })
    ));

    // 3. Duplicate entry path rejected
    let dup_tar = sandbox.join("duplicate.tar.gz");
    write_tar_gz(&dup_tar, Compression::default(), |b| {
        append_regular(b, "notes.md", b"v1")?;
        append_regular(b, "notes.md", b"v2")?;
        Ok(())
    })?;
    assert!(matches!(
        verify_workspace_archive(&dup_tar),
        Err(ArchiveError::DuplicateEntry(ref p)) if p == "notes.md"
    ));

    // 4. Unlisted extra file not declared in manifest.json rejected
    let unlisted_tar = sandbox.join("unlisted.tar.gz");
    let notes = b"legit";
    let manifest = ArchiveManifest {
        schema: EXPECTED_ARCHIVE_SCHEMA.to_string(),
        created_at_ms: 1,
        file_digests: BTreeMap::from([(
            "notes.md".to_string(),
            blake3::hash(notes).to_hex().to_string(),
        )]),
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    write_tar_gz(&unlisted_tar, Compression::default(), |b| {
        append_regular(b, "manifest.json", &manifest_bytes)?;
        append_regular(b, "notes.md", notes)?;
        append_regular(b, "rogue.sh", b"echo pwn")?;
        Ok(())
    })?;
    assert!(matches!(
        verify_workspace_archive(&unlisted_tar),
        Err(ArchiveError::UnlistedEntry(ref p)) if p == "rogue.sh"
    ));

    // 5. Missing file declared in manifest.json rejected
    let missing_tar = sandbox.join("missing.tar.gz");
    write_tar_gz(&missing_tar, Compression::default(), |b| {
        append_regular(b, "manifest.json", &manifest_bytes)?;
        Ok(())
    })?;
    assert!(matches!(
        verify_workspace_archive(&missing_tar),
        Err(ArchiveError::MissingEntry(ref p)) if p == "notes.md"
    ));

    // 6. Oversized decompressed bomb (> MAX_SINGLE_FILE_BYTES) compresses tiny on disk
    // and must fail closed immediately without creating any files.
    let single_bomb_tar = sandbox.join("single-bomb.tar.gz");
    let bomb_size = MAX_SINGLE_FILE_BYTES + 1024;
    {
        let out_file = File::create(&single_bomb_tar)?;
        let enc = GzEncoder::new(out_file, Compression::fast());
        let mut builder = tar::Builder::new(enc);
        let mut header = tar::Header::new_gnu();
        header.set_size(bomb_size);
        header.set_mode(0o600);
        let name_field = &mut header.as_gnu_mut().ok_or("expected gnu header")?.name;
        name_field.fill(0);
        name_field[..8].copy_from_slice(b"bomb.bin");
        header.set_cksum();

        let zeros = std::io::repeat(0_u8);
        let mut limited = std::io::Read::take(zeros, bomb_size);
        builder.append(&header, &mut limited)?;
        let mut gz = builder.into_inner()?;
        gz.flush()?;
        gz.finish()?;
    }
    let before = snapshot_dir_entries(&sandbox)?;
    assert!(matches!(
        verify_workspace_archive(&single_bomb_tar),
        Err(ArchiveError::SizeLimitExceeded { .. })
    ));
    assert_eq!(snapshot_dir_entries(&sandbox)?, before);

    // 7. Cumulative decompressed bomb (> MAX_ARCHIVE_UNCOMPRESSED_BYTES across 5 entries)
    let multi_bomb_tar = sandbox.join("multi-bomb.tar.gz");
    let chunk_size = 55 * 1024 * 1024_u64;
    assert!(chunk_size < MAX_SINGLE_FILE_BYTES);
    assert!(chunk_size * 5 > MAX_ARCHIVE_UNCOMPRESSED_BYTES);
    {
        let out_file = File::create(&multi_bomb_tar)?;
        let enc = GzEncoder::new(out_file, Compression::fast());
        let mut builder = tar::Builder::new(enc);
        for idx in 0..5 {
            let fname = format!("part-{idx}.bin");
            let mut header = tar::Header::new_gnu();
            header.set_size(chunk_size);
            header.set_mode(0o600);
            let name_field = &mut header.as_gnu_mut().ok_or("expected gnu header")?.name;
            name_field.fill(0);
            name_field[..fname.len()].copy_from_slice(fname.as_bytes());
            header.set_cksum();

            let mut limited = std::io::Read::take(std::io::repeat(0_u8), chunk_size);
            builder.append(&header, &mut limited)?;
        }
        let mut gz = builder.into_inner()?;
        gz.flush()?;
        gz.finish()?;
    }
    assert!(matches!(
        verify_workspace_archive(&multi_bomb_tar),
        Err(ArchiveError::SizeLimitExceeded { .. })
    ));

    let _ = fs::remove_dir_all(&sandbox);
    Ok(())
}

#[test]
fn alert_channel_vault_refs_masking_debug_serde_and_resolution()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Vault handle detection
    assert!(is_vault_secret_ref("{{vault:alerts/slack-prod}}"));
    assert!(is_vault_secret_ref("vault://alerts/discord-secops"));
    assert!(!is_vault_secret_ref(
        "https://hooks.slack.com/services/T0/B0/X"
    ));
    assert!(!is_vault_secret_ref("{{vault:}}"));
    assert!(!is_vault_secret_ref("vault://"));
    assert!(!is_vault_secret_ref("{{vault:../escape}}"));

    // 2. Backward-compatible deserialization of legacy JSON without webhook_vault_ref
    let legacy_json = r#"{
        "id": "ch-legacy",
        "name": "Legacy Slack",
        "kind": "slack",
        "endpoint_url": "https://hooks.slack.com/services/T111/B222/SUPER_SECRET_SLACK_TOKEN",
        "min_severity": "high",
        "enabled": true
    }"#;
    let legacy_channel: AlertChannel = serde_json::from_str(legacy_json)?;
    assert_eq!(
        legacy_channel.masked_target(),
        "https://hooks.slack.com/•••"
    );

    let legacy_spec: AlertChannelSecretSpec = serde_json::from_str(legacy_json)?;
    assert_eq!(legacy_spec.webhook_vault_ref, None);
    assert_eq!(legacy_spec.channel, legacy_channel);
    assert_eq!(legacy_spec.masked_target(), "https://hooks.slack.com/•••");

    // Re-serializing when webhook_vault_ref is None preserves flat legacy JSON shape
    let reserialized = serde_json::to_string(&legacy_spec)?;
    assert!(!reserialized.contains("webhook_vault_ref"));
    let roundtrip: AlertChannelConfig = serde_json::from_str(&reserialized)?;
    assert_eq!(roundtrip, legacy_channel);

    // Debug must NEVER leak raw webhook URL tokens on either AlertChannelConfig or AlertChannelSecretSpec
    for dbg in [format!("{legacy_channel:?}"), format!("{legacy_spec:?}")] {
        assert!(!dbg.contains("SUPER_SECRET_SLACK_TOKEN"));
        assert!(!dbg.contains("T111"));
        assert!(!dbg.contains("B222"));
        assert!(dbg.contains("https://hooks.slack.com/•••"));
    }

    // 3. Vault-backed channel via AlertChannelSecretSpec::webhook_vault_ref (flat JSON)
    let vault_spec = AlertChannelSecretSpec {
        channel: AlertChannelConfig {
            id: "ch-vault".to_string(),
            name: "Vault Telegram".to_string(),
            kind: AlertChannelKind::Telegram,
            endpoint_url: "https://api.telegram.org/•••".to_string(),
            min_severity: "high".to_string(),
            enabled: true,
            vulnclass_include: Vec::new(),
            vulnclass_exclude: Vec::new(),
        },
        webhook_vault_ref: Some("vault://alerts/telegram-bot".to_string()),
    };
    let vault_json = serde_json::to_string(&vault_spec)?;
    assert!(vault_json.contains(r#""webhook_vault_ref":"vault://alerts/telegram-bot""#));
    let parsed_vault_spec: AlertChannelSecretSpec = serde_json::from_str(&vault_json)?;
    assert_eq!(parsed_vault_spec, vault_spec);
    assert_eq!(vault_spec.masked_target(), "vault:alerts/telegram-bot");
    let resolved = vault_spec.resolve_webhook_url_with(|key| -> Result<String, String> {
        assert_eq!(key, "alerts/telegram-bot");
        Ok("https://api.telegram.org/bot123456:LIVE_BOT_TOKEN/sendMessage".to_string())
    })?;
    assert_eq!(
        resolved,
        "https://api.telegram.org/bot123456:LIVE_BOT_TOKEN/sendMessage"
    );

    // 4. Inline {{vault:...}} handle in AlertChannelConfig::endpoint_url (and spec fallback)
    let inline_ch = AlertChannelConfig {
        id: "ch-inline".to_string(),
        name: "Inline Discord".to_string(),
        kind: AlertChannelKind::Discord,
        endpoint_url: "{{vault:alerts/discord-hook}}".to_string(),
        min_severity: "medium".to_string(),
        enabled: true,
        vulnclass_include: Vec::new(),
        vulnclass_exclude: Vec::new(),
    };
    assert_eq!(inline_ch.masked_target(), "vault:alerts/discord-hook");
    let resolved_inline = inline_ch.resolve_webhook_url_with(|key| -> Result<String, String> {
        assert_eq!(key, "alerts/discord-hook");
        Ok("https://discord.com/api/webhooks/999/REAL_DISCORD_SECRET".to_string())
    })?;
    assert_eq!(
        resolved_inline,
        "https://discord.com/api/webhooks/999/REAL_DISCORD_SECRET"
    );

    let fallback_spec = AlertChannelSecretSpec {
        channel: inline_ch,
        webhook_vault_ref: None,
    };
    assert_eq!(fallback_spec.masked_target(), "vault:alerts/discord-hook");
    let resolved_fallback =
        fallback_spec.resolve_webhook_url_with(|key| -> Result<String, String> {
            assert_eq!(key, "alerts/discord-hook");
            Ok("https://discord.com/api/webhooks/999/REAL_DISCORD_SECRET".to_string())
        })?;
    assert_eq!(
        resolved_fallback,
        "https://discord.com/api/webhooks/999/REAL_DISCORD_SECRET"
    );

    // 5. Reject empty and masked (*** / •••) placeholder URLs when no vault_ref is configured
    for bad_url in [
        "",
        "   ",
        "https://hooks.slack.com/services/***",
        "https://hooks.slack.com/•••",
        "https://user:***@hooks.example.com/hook",
    ] {
        let masked_ch = AlertChannelConfig {
            id: "ch-bad".to_string(),
            name: "Broken".to_string(),
            kind: AlertChannelKind::Webhook,
            endpoint_url: bad_url.to_string(),
            min_severity: "high".to_string(),
            enabled: true,
            vulnclass_include: Vec::new(),
            vulnclass_exclude: Vec::new(),
        };
        assert!(
            masked_ch
                .resolve_webhook_url_with(|_| -> Result<String, String> {
                    Ok("https://should-not-run.example/hook".to_string())
                })
                .is_err(),
            "expected rejection for placeholder/empty URL {bad_url:?}"
        );
        let masked_spec = AlertChannelSecretSpec {
            channel: masked_ch,
            webhook_vault_ref: None,
        };
        assert!(
            masked_spec
                .resolve_webhook_url_with(|_| -> Result<String, String> {
                    Ok("https://should-not-run.example/hook".to_string())
                })
                .is_err(),
            "expected spec rejection for placeholder/empty URL {bad_url:?}"
        );
    }

    // 6. Reject resolver returning masked or empty URL
    assert!(
        vault_spec
            .resolve_webhook_url_with(|_| -> Result<String, String> {
                Ok("https://hooks.slack.com/***".to_string())
            })
            .is_err()
    );
    assert!(
        vault_spec
            .resolve_webhook_url_with(|_| -> Result<String, String> { Ok(String::new()) })
            .is_err()
    );

    Ok(())
}
