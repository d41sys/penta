//! `penta export --format pdf` and `--format attestation`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

/// Built in pieces so no scanner reads this file as holding a token.
fn token() -> String {
    format!("ghp_{}", "a9K2mP7xQ4vR8wN1zB6cT3yF5hJ0dL9sE2uV")
}

fn run_penta(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cli"))
        .args(args)
        .output()
        .expect("penta runs")
}

/// A workspace whose name and one finding hold a token.
fn workspace(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("penta-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let ws = dir.to_string_lossy().into_owned();
    let init = run_penta(&["init", &ws, "--scope", "127.0.0.1"]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let manifest = dir.join("penta.yaml");
    let yaml = fs::read_to_string(&manifest).expect("manifest");
    let named = yaml
        .lines()
        .map(|l| {
            if l.starts_with("name:") {
                format!("name: lab {}", token())
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&manifest, named).expect("manifest written");
    let db = domain::WorkspaceLayout::from_root(&dir).db_file;
    domain::WorkspaceStore::open(&db)
        .expect("store")
        .upsert_finding(&domain::FindingRecord {
            id: "F-1".into(),
            title: "Lỗ hổng lộ khoá".into(),
            severity: "high".into(),
            vuln_class: "CWE-798".into(),
            status: "verified".into(),
            asset_id: None,
            traffic_id: None,
            summary: format!("The page holds {}", token()),
            poc_script: None,
            created_at_ms: 1,
        })
        .expect("finding");
    dir
}

/// The report `format` written to a file, and what the command printed on stderr.
fn export(dir: &std::path::Path, format: &str, more: &[&str]) -> (Vec<u8>, String) {
    let ws = dir.to_string_lossy().into_owned();
    let out = dir.join(format!("report.{format}"));
    let out_arg = out.to_string_lossy().into_owned();
    let mut args = vec![
        "export",
        "--workspace",
        &ws,
        "--format",
        format,
        "--out",
        &out_arg,
    ];
    args.extend_from_slice(more);
    let run = run_penta(&args);
    let stderr = String::from_utf8_lossy(&run.stderr).into_owned();
    assert!(run.status.success(), "{stderr}");
    (fs::read(&out).expect("the report is written"), stderr)
}

fn pdf_text(pdf: &[u8]) -> String {
    pdf_extract::extract_text_from_mem(pdf)
        .expect("a PDF library reads the report")
        .split_whitespace()
        .collect()
}

#[test]
fn pdf_export_is_masked_unless_redaction_is_turned_off_and_that_is_logged() {
    let dir = workspace("pdf-export");
    let (pdf, stderr) = export(&dir, "pdf", &[]);
    assert!(pdf.starts_with(b"%PDF-"));
    let text = pdf_text(&pdf);
    assert!(text.contains("Lỗhổnglộkhoá"), "{text}");
    assert!(
        !text.contains(&token()) && text.contains("REDACTED"),
        "{text}"
    );
    assert!(!stderr.contains("--no-redact"), "{stderr}");

    let (pdf, stderr) = export(&dir, "pdf", &["--no-redact"]);
    assert!(pdf_text(&pdf).contains(&token()));
    assert!(stderr.contains("--no-redact"), "{stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn attestation_export_is_masked_unless_redaction_is_turned_off() {
    let dir = workspace("attestation-export");
    let (report, _) = export(&dir, "attestation", &[]);
    let report = String::from_utf8(report).expect("markdown");
    assert!(report.contains("Lỗ hổng lộ khoá"), "{report}");
    assert!(report.contains("127.0.0.1"), "{report}");
    assert!(
        !report.contains(&token()) && report.contains("REDACTED"),
        "{report}"
    );

    let (report, stderr) = export(&dir, "attestation", &["--no-redact"]);
    assert!(String::from_utf8_lossy(&report).contains(&token()));
    assert!(stderr.contains("--no-redact"), "{stderr}");
    let _ = fs::remove_dir_all(&dir);
}
