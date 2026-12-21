//! `penta agent --diff-base`: the built-in rules run on a change set only, the SARIF report holds
//! findings on added lines with their file and line, and `--fail-on` gates the exit code.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let dir = std::env::temp_dir().join(format!(
            "penta-diffmode-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) -> TestResult {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .status()?;
    assert!(status.success(), "git {args:?}");
    Ok(())
}

fn penta(args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_cli")).args(args).output()
}

/// A repository where `old.py` already holds a command-injection line and the one commit under
/// review adds another to `app.py`.
fn fixture(label: &str) -> Result<(Dir, Dir), Box<dyn std::error::Error>> {
    let ws = Dir::new(&format!("{label}-ws"))?;
    let out = penta(&["init", &ws.0.to_string_lossy(), "--scope", "127.0.0.1"])?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let repo = Dir::new(&format!("{label}-repo"))?;
    let p = &repo.0;
    git(p, &["init", "-q", "-b", "main"])?;
    std::fs::write(
        p.join("old.py"),
        "import os\n\ndef run():\n    cmd = input()\n    os.system(cmd)\n",
    )?;
    std::fs::write(p.join("app.py"), "def ok(x):\n    return x\n")?;
    git(p, &["add", "."])?;
    git(p, &["commit", "-q", "-m", "base"])?;
    std::fs::write(
        p.join("app.py"),
        "import os\n\ndef ok(x):\n    return x\n\ndef run():\n    cmd = input()\n    os.system(cmd)\n",
    )?;
    git(p, &["add", "."])?;
    git(p, &["commit", "-q", "-m", "change"])?;
    Ok((ws, repo))
}

fn run_diff(ws: &Dir, repo: &Dir, extra: &[&str]) -> Result<Output, std::io::Error> {
    let mut args = vec![
        "agent",
        "--workspace",
        ws.0.to_str().unwrap_or_default(),
        "--objective",
        "review the change",
        "--repo",
        repo.0.to_str().unwrap_or_default(),
        "--diff-base",
        "HEAD~1",
        "--no-model",
    ];
    args.extend_from_slice(extra);
    penta(&args)
}

#[test]
fn only_findings_on_added_lines_reach_the_report_and_the_gate() -> TestResult {
    let (ws, repo) = fixture("gate")?;
    let sarif = ws.0.join("out.sarif");
    let sarif_arg = sarif.to_string_lossy().into_owned();
    let out = run_diff(
        &ws,
        &repo,
        &["--sarif-out", &sarif_arg, "--fail-on", "high"],
    )?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "a high finding on an added line fails the gate: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&sarif)?)?;
    assert_eq!(doc["version"], "2.1.0");
    let results = doc["runs"][0]["results"].as_array().ok_or("results")?;
    assert!(!results.is_empty());
    for result in results {
        let loc = &result["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], "app.py", "{result}");
        assert!(
            loc["region"]["startLine"].as_u64().is_some_and(|l| l >= 6),
            "a line the change added: {result}"
        );
    }
    Ok(())
}

#[test]
fn a_change_that_adds_nothing_risky_passes_even_with_a_bad_line_elsewhere() -> TestResult {
    let (ws, repo) = fixture("clean")?;
    git(&repo.0, &["commit", "-q", "--allow-empty", "-m", "empty"])?;
    std::fs::write(
        repo.0.join("app.py"),
        "import os\n\ndef ok(x):\n    return x\n\ndef run():\n    cmd = input()\n    os.system(cmd)\n\n# note\n",
    )?;
    git(&repo.0, &["add", "."])?;
    git(&repo.0, &["commit", "-q", "-m", "comment only"])?;
    let out = penta(&[
        "agent",
        "--workspace",
        &ws.0.to_string_lossy(),
        "--objective",
        "review",
        "--repo",
        &repo.0.to_string_lossy(),
        "--diff-base",
        "HEAD~1",
        "--no-model",
        "--fail-on",
        "low",
    ])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "the dangerous line was not touched: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Gate passed"));
    Ok(())
}

#[test]
fn an_unknown_base_ref_is_an_error() -> TestResult {
    let (ws, repo) = fixture("badref")?;
    let out = penta(&[
        "agent",
        "--workspace",
        &ws.0.to_string_lossy(),
        "--objective",
        "review",
        "--repo",
        &repo.0.to_string_lossy(),
        "--diff-base",
        "no-such-ref",
        "--no-model",
    ])?;
    assert!(!out.status.success());
    Ok(())
}

#[test]
fn diff_flags_need_a_repository() -> TestResult {
    let ws = Dir::new("norepo")?;
    let out = penta(&[
        "agent",
        "--workspace",
        &ws.0.to_string_lossy(),
        "--objective",
        "x",
        "--diff-base",
        "HEAD~1",
    ])?;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--repo"));
    Ok(())
}
