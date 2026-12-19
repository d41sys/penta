//! The engagement record through the compiled binary: it is written and validated by
//! `engagement set`, agent runs need it, and exported reports carry it.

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
    let dir = std::env::temp_dir().join(format!("penta-engagement-{label}-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    let out = penta(&["init", &dir.to_string_lossy(), "--scope", "127.0.0.1"])?;
    assert!(out.status.success(), "{}", text(&out));
    Ok(dir)
}

#[test]
fn agent_runs_need_an_engagement_and_reports_carry_it() -> TestResult {
    let dir = workspace("agent")?;
    let ws = dir.to_string_lossy().into_owned();

    // No record yet: the agent run is refused before any model is contacted.
    let out = penta(&[
        "agent",
        "--workspace",
        &ws,
        "--objective",
        "look around",
        "--base-url",
        "http://127.0.0.1:9/v1/chat/completions",
    ])?;
    assert!(!out.status.success());
    assert!(
        text(&out).contains("no active engagement"),
        "{}",
        text(&out)
    );

    // A bare wildcard is refused, and nothing is written.
    let out = penta(&[
        "engagement",
        "set",
        "--workspace",
        &ws,
        "--authorizer",
        "Ada",
        "--target",
        "*",
    ])?;
    assert!(!out.status.success());
    let shown = penta(&["engagement", "show", "--workspace", &ws])?;
    assert!(text(&shown).contains("No engagement record"));

    let out = penta(&[
        "engagement",
        "set",
        "--workspace",
        &ws,
        "--authorizer",
        "Ada Lovelace",
        "--organization",
        "Acme",
        "--contact",
        "ada@acme.example",
        "--target",
        "127.0.0.1",
        "--target",
        "10.1.2.0/24",
        "--days",
        "3",
    ])?;
    assert!(out.status.success(), "{}", text(&out));
    let shown = text(&penta(&["engagement", "show", "--workspace", &ws])?);
    assert!(
        shown.contains("Ada Lovelace") && shown.contains("Active now."),
        "{shown}"
    );

    for (format, needle) in [
        ("json", "\"engagement\""),
        ("md", "## Engagement"),
        ("html", "class=\"engagement\""),
    ] {
        let out = penta(&["export", "--workspace", &ws, "--format", format])?;
        assert!(out.status.success(), "{format}: {}", text(&out));
        let body = text(&out);
        assert!(
            body.contains(needle) && body.contains("Ada Lovelace"),
            "{format}: {body}"
        );
    }
    std::fs::remove_dir_all(&dir).ok();
    Ok(())
}

/// The relay helper runs its program and returns the program's exit code.
#[cfg(unix)]
#[test]
fn the_relay_helper_runs_its_program_and_passes_the_exit_code_on() -> TestResult {
    let dir = std::env::temp_dir().join(format!("penta-relay-helper-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let sock = dir.join("none.sock");
    let out = penta(&[
        "egress-relay",
        "--listen",
        "127.0.0.1:0",
        "--unix",
        &sock.to_string_lossy(),
        "--",
        "/bin/sh",
        "-c",
        "echo relayed; exit 7",
    ])?;
    assert_eq!(out.status.code(), Some(7));
    assert!(text(&out).contains("relayed"));
    std::fs::remove_dir_all(&dir).ok();
    Ok(())
}
