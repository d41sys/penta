//! A PoC end to end through the compiled binary, against the built-in practice lab: import a
//! curl command, reproduce it (three runs and a control), find its traffic in History, shrink it.

use std::path::PathBuf;
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn penta(args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_cli"))
        .args(args)
        .output()?)
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn workspace(label: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("penta-poc-{label}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    let out = penta(&["init", &dir.to_string_lossy(), "--scope", "127.0.0.1"])?;
    assert!(out.status.success(), "{}", text(&out));
    Ok(dir)
}

fn import(ws: &str, oracle: &str) -> Result<String, Box<dyn std::error::Error>> {
    let out = penta(&[
        "poc",
        "import",
        "--workspace",
        ws,
        "--curl",
        "curl 'http://127.0.0.1:9/api/products/search?q=%27'",
        "--oracle-body",
        oracle,
    ])?;
    assert!(out.status.success(), "{}", text(&out));
    text(&out)
        .split_whitespace()
        .nth(1)
        .map(str::to_string)
        .ok_or_else(|| "no PoC id in the import output".into())
}

#[test]
fn a_poc_is_reproduced_in_the_lab_and_its_traffic_is_in_history() -> TestResult {
    let dir = workspace("repro")?;
    let ws = dir.to_string_lossy().into_owned();
    let poc = import(&ws, "SQL syntax error")?;

    let out = penta(&[
        "poc",
        "run",
        "--workspace",
        &ws,
        "--poc",
        &poc,
        "--lab",
        "--minimize",
    ])?;
    let report = text(&out);
    assert!(out.status.success(), "{report}");
    assert!(
        report.contains("Reproduced: the oracle fired in 3 of 3 runs"),
        "{report}"
    );
    assert!(report.contains("minimal PoC"), "{report}");

    let found = penta(&[
        "search",
        "--workspace",
        &ws,
        "--query",
        "products",
        "--limit",
        "50",
    ])?;
    assert!(
        text(&found).contains("/api/products/search"),
        "{}",
        text(&found)
    );
    std::fs::remove_dir_all(dir).ok();
    Ok(())
}

#[test]
fn an_oracle_that_never_fires_is_not_called_reproduced() -> TestResult {
    let dir = workspace("never")?;
    let ws = dir.to_string_lossy().into_owned();
    let poc = import(&ws, "ORA-00933 this text is not in any response")?;
    let out = penta(&["poc", "run", "--workspace", &ws, "--poc", &poc, "--lab"])?;
    let report = text(&out);
    assert!(out.status.success(), "{report}");
    assert!(report.to_lowercase().contains("not reproduced"), "{report}");
    std::fs::remove_dir_all(dir).ok();
    Ok(())
}

#[test]
fn a_cwe_maps_to_capec_and_attack_from_the_offline_index() -> TestResult {
    let out = penta(&["poc", "taxonomy", "CWE-89"])?;
    let body = text(&out);
    assert!(out.status.success(), "{body}");
    assert!(body.contains("CAPEC-"), "{body}");
    Ok(())
}
