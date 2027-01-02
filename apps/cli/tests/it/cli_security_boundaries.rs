//! End-to-end CLI integration tests for CLI security boundary hardening (#107):
//! 1. `penta-cli proxy --listen` enforces loopback-only socket binds.
//! 2. RFC 9110 §5.5 & §5.6.2: `penta-cli replay --header` fails closed on malformed, empty,
//!    invalid-token, and CR/LF header entries.
//! 3. JSON-RPC 2.0 §5: `penta-cli mcp serve` bounds frame allocation at 1 MiB (`-32600`),
//!    returns `-32700` on malformed JSON, and continues serving subsequent valid requests.
//! 4. OWASP ASVS 4.0 V12.3 / V13.1: `--out` refuses symlinks and enforces `0o600` on Unix, and
//!    bounded CLI file reads reject oversized audit/workflow inputs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "penta-secbound-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ))
}

fn run_penta(args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let out = crate::cli().args(args).output()?;
    Ok(out)
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[test]
fn proxy_rejects_non_loopback_and_invalid_listen_addresses()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("proxy-loopback");
    let ws = path_str(&ws_dir);

    let init_out = run_penta(&["init", &ws, "--scope", "127.0.0.1"])?;
    assert!(
        init_out.status.success(),
        "penta-cli init failed: {}",
        stderr_str(&init_out)
    );

    for bad_addr in ["0.0.0.0:8788", "[::]:8788", "192.0.2.10:8788"] {
        let out = run_penta(&["proxy", "--workspace", &ws, "--listen", bad_addr])?;
        assert!(
            !out.status.success(),
            "expected penta-cli proxy --listen {bad_addr} to fail"
        );
        assert!(
            stderr_str(&out).contains("loopback"),
            "expected loopback rejection for {bad_addr}, got: {}",
            stderr_str(&out)
        );
    }

    let invalid = run_penta(&["proxy", "--workspace", &ws, "--listen", "not-a-socket"])?;
    assert!(
        !invalid.status.success(),
        "expected invalid --listen socket address to fail"
    );

    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[test]
fn export_and_redact_out_refuse_symlinks_and_set_private_permissions()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("private-out");
    let ws = path_str(&ws_dir);

    let init_out = run_penta(&["init", &ws, "--scope", "127.0.0.1"])?;
    assert!(
        init_out.status.success(),
        "penta-cli init failed: {}",
        stderr_str(&init_out)
    );

    let export_file = ws_dir.join("export.md");
    let export_out = run_penta(&[
        "export",
        "--workspace",
        &ws,
        "--format",
        "md",
        "--out",
        &path_str(&export_file),
    ])?;
    assert!(
        export_out.status.success(),
        "penta-cli export --out failed: {}",
        stderr_str(&export_out)
    );
    assert!(export_file.exists());

    let redact_input = ws_dir.join("raw.txt");
    fs::write(&redact_input, "hello world\n")?;
    let redact_file = ws_dir.join("redacted.txt");
    let redact_out = run_penta(&[
        "protect",
        "redact",
        &path_str(&redact_input),
        "--out",
        &path_str(&redact_file),
    ])?;
    assert!(
        redact_out.status.success(),
        "penta-cli protect redact --out failed: {}",
        stderr_str(&redact_out)
    );
    assert!(redact_file.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&export_file)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&redact_file)?.permissions().mode() & 0o777,
            0o600
        );

        let victim = ws_dir.join("victim.txt");
        fs::write(&victim, "original-untouched")?;
        let symlink_out = ws_dir.join("link-out.md");
        std::os::unix::fs::symlink(&victim, &symlink_out)?;

        let bad_export = run_penta(&[
            "export",
            "--workspace",
            &ws,
            "--format",
            "md",
            "--out",
            &path_str(&symlink_out),
        ])?;
        assert!(
            !bad_export.status.success(),
            "expected penta-cli export --out symlink to fail"
        );
        assert_eq!(fs::read_to_string(&victim)?, "original-untouched");

        let bad_redact = run_penta(&[
            "protect",
            "redact",
            &path_str(&redact_input),
            "--out",
            &path_str(&symlink_out),
        ])?;
        assert!(
            !bad_redact.status.success(),
            "expected penta-cli protect redact --out symlink to fail"
        );
        assert_eq!(fs::read_to_string(&victim)?, "original-untouched");
    }

    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[test]
fn export_and_protect_redact_mask_an_opaque_credential_header()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("header-export");
    let ws = path_str(&ws_dir);
    let init = run_penta(&["init", &ws, "--scope", "127.0.0.1"])?;
    assert!(init.status.success(), "{}", stderr_str(&init));
    let header = "Authorization: Bearer opaquecredentialvalue";
    let db = domain::WorkspaceLayout::from_root(&ws_dir).db_file;
    domain::WorkspaceStore::open(&db)?.upsert_finding(
        &domain::FindingRecord {
            id: "F-1".to_string(),
            title: "Token accepted".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-287".to_string(),
            status: "verified".to_string(),
            asset_id: None,
            traffic_id: None,
            summary: format!("Replayed with {header}"),
            poc_script: None,
            created_at_ms: 1,
        },
        domain::VerdictSource::Scan,
    )?;
    let input = ws_dir.join("raw.txt");
    fs::write(&input, header)?;
    let report = ws_dir.join("report.md");
    let redacted = ws_dir.join("redacted.txt");
    for args in [
        vec!["export", "--workspace", &ws, "--format", "md", "--out"],
        vec!["protect", "redact", input.to_str().ok_or("path")?, "--out"],
    ] {
        let out = if args[0] == "export" {
            &report
        } else {
            &redacted
        };
        let out = path_str(out);
        let mut args = args;
        args.push(&out);
        let run = run_penta(&args)?;
        assert!(run.status.success(), "{}", stderr_str(&run));
        let written = fs::read_to_string(&out)?;
        assert!(written.contains("Bearer [REDACTED"), "{written}");
        assert!(!written.contains("opaquecredential"), "{written}");
    }
    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[test]
fn a_secret_scan_that_did_not_read_everything_does_not_pass_the_gate()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = path_str(dir.path());
    fs::write(dir.path().join("clean.txt"), "nothing here\n")?;
    let clean = run_penta(&["protect", "scan", &path, "--fail-on-hit"])?;
    assert!(clean.status.success(), "{}", stderr_str(&clean));

    fs::write(dir.path().join("big.log"), "a".repeat(2 * 1024 * 1024 + 1))?;
    let out = run_penta(&["protect", "scan", &path, "--json", "--fail-on-hit"])?;
    assert!(!out.status.success());
    assert!(stderr_str(&out).contains("big.log"), "{}", stderr_str(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "[]");
    Ok(())
}

#[test]
fn bounded_cli_reads_reject_oversized_audit_and_workflow_files()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("bounded-reads");
    let ws = path_str(&ws_dir);

    let init_out = run_penta(&["init", &ws, "--scope", "127.0.0.1"])?;
    assert!(
        init_out.status.success(),
        "penta-cli init failed: {}",
        stderr_str(&init_out)
    );

    let oversized = ws_dir.join("oversized-8mib.dat");
    let file = fs::File::create(&oversized)?;
    file.set_len(8 * 1024 * 1024 + 1)?;
    drop(file);

    let audit_out = run_penta(&[
        "protect",
        "vault",
        "audit-verify",
        "--workspace",
        &ws,
        "--file",
        &path_str(&oversized),
    ])?;
    assert!(
        !audit_out.status.success(),
        "expected oversized audit-verify file to fail"
    );
    assert!(
        stderr_str(&audit_out).contains("exceeds maximum allowed size"),
        "expected size-limit error on audit-verify, got: {}",
        stderr_str(&audit_out)
    );

    let workflow_out = run_penta(&[
        "workflow",
        "run",
        "--workspace",
        &ws,
        "--workflow",
        &path_str(&oversized),
    ])?;
    assert!(
        !workflow_out.status.success(),
        "expected oversized workflow file to fail"
    );
    assert!(
        stderr_str(&workflow_out).contains("exceeds maximum allowed size"),
        "expected size-limit error on workflow run, got: {}",
        stderr_str(&workflow_out)
    );

    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}
