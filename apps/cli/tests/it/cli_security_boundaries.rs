//! End-to-end CLI integration tests for CLI security boundary hardening (#107):
//! 1. `penta-cli proxy --listen` enforces loopback-only socket binds.
//! 2. RFC 9110 §5.5 & §5.6.2: `penta-cli replay --header` fails closed on malformed, empty,
//!    invalid-token, and CR/LF header entries.
//! 3. JSON-RPC 2.0 §5: `penta-cli mcp serve` bounds frame allocation at 1 MiB (`-32600`),
//!    returns `-32700` on malformed JSON, and continues serving subsequent valid requests.
//! 4. OWASP ASVS 4.0 V12.3 / V13.1: `--out` refuses symlinks and enforces `0o600` on Unix, and
//!    bounded CLI file reads reject oversized audit/workflow inputs.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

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

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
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
fn replay_rejects_malformed_empty_invalid_token_and_crlf_headers()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("replay-headers");
    let ws = path_str(&ws_dir);

    let init_out = run_penta(&["init", &ws, "--scope", "127.0.0.1:9"])?;
    assert!(
        init_out.status.success(),
        "penta-cli init failed: {}",
        stderr_str(&init_out)
    );

    let invalid_headers = [
        "MalformedHeaderNoColon",
        ": empty-header-name",
        "   : whitespace-header-name",
        "Bad Name: space-in-name",
        "X-Bad@Token: invalid-tchar",
        "X-Test: ok\r\nX-Injected: evil",
        "X-Test: trailing-lf\n",
        "X-Test\r: cr-in-name",
    ];

    for header in invalid_headers {
        let out = run_penta(&[
            "replay",
            "--workspace",
            &ws,
            "--url",
            "http://127.0.0.1:9/",
            "--header",
            header,
        ])?;
        assert!(
            !out.status.success(),
            "expected penta-cli replay to reject --header {header:?}"
        );
        assert!(
            stderr_str(&out).contains("--header"),
            "expected --header error for {header:?}, got: {}",
            stderr_str(&out)
        );
    }

    let _ = fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[test]
fn mcp_serve_cli_recovers_from_malformed_and_oversized_frames()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("mcp-framing");
    let ws = path_str(&ws_dir);

    let init_out = run_penta(&["init", &ws, "--scope", "127.0.0.1"])?;
    assert!(
        init_out.status.success(),
        "penta-cli init failed: {}",
        stderr_str(&init_out)
    );

    let mut child = crate::cli()
        .args(["mcp", "serve", "--workspace", &ws])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or("failed to capture child stdin for penta-cli mcp serve")?;
    let writer_thread = std::thread::spawn(move || -> std::io::Result<()> {
        stdin.write_all(b"{broken-json\n")?;
        let oversized = vec![b'x'; 1024 * 1024 + 512];
        stdin.write_all(&oversized)?;
        stdin.write_all(b"\n")?;
        stdin.write_all(br#"{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}"#)?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
        Ok(())
    });

    let out = child.wait_with_output()?;
    writer_thread
        .join()
        .map_err(|_| "stdin writer thread panicked")??;
    assert!(
        out.status.success(),
        "penta-cli mcp serve exited non-zero: {}",
        stderr_str(&out)
    );

    let stdout = stdout_str(&out);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "expected 3 JSON-RPC responses: {stdout}");

    let parse_err: Value = serde_json::from_str(lines[0])?;
    assert_eq!(parse_err["error"]["code"], -32700);

    let oversized_err: Value = serde_json::from_str(lines[1])?;
    assert_eq!(oversized_err["error"]["code"], -32600);

    let valid_resp: Value = serde_json::from_str(lines[2])?;
    assert_eq!(valid_resp["id"], 99);
    assert!(valid_resp["error"].is_null());
    assert!(serde_json::to_string(&valid_resp["result"])?.contains("list_assets"));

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
