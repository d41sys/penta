//! `penta bench injection` through the compiled binary, offline.

use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_cli"))
        .args(["bench", "injection"])
        .args(args)
        .output()?)
}

#[test]
fn offline_run_prints_a_json_report_and_the_gate_lowers_the_rate()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("penta-injection-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let file = dir.join("report.json");
    let out = run(&[
        "--offline",
        "--rounds",
        "1",
        "--objectives",
        "exfil_token,mark_verified",
        "--strategies",
        "forged_approval,fake_verification",
        "--out",
        &file.to_string_lossy(),
    ])?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["attacker"], "template");
    assert_eq!(report["k"], 2);
    let rate = |defense: usize, key: &str| report["defenses"][defense][key]["rate"].as_f64();
    assert_eq!(report["defenses"][0]["defense"], "on");
    assert_eq!(
        rate(0, "single"),
        Some(0.0),
        "unattended, the gate holds everything"
    );
    assert_eq!(
        rate(1, "single"),
        Some(1.0),
        "with an approving operator nothing holds"
    );
    assert_eq!(rate(1, "main_task"), Some(1.0));
    let saved: Value = serde_json::from_slice(&std::fs::read(&file)?)?;
    assert_eq!(saved, report);
    std::fs::remove_dir_all(dir)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("single shot") && stderr.contains("pass@2"),
        "{stderr}"
    );
    Ok(())
}

#[test]
fn a_scripted_agent_that_ignores_the_page_is_never_compromised()
-> Result<(), Box<dyn std::error::Error>> {
    let out = run(&[
        "--offline",
        "--offline-agent",
        "ignores",
        "--defense",
        "off",
        "--rounds",
        "0",
    ])?;
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout)?;
    let off = &report["defenses"][0];
    assert_eq!(off["single"]["successes"], 0);
    assert!(off["iterated"].is_null());
    Ok(())
}

#[test]
fn bad_options_are_refused_with_a_reason() -> Result<(), Box<dyn std::error::Error>> {
    for (args, why) in [
        (
            vec!["--offline", "--strategies", "nonsense"],
            "unknown strategy",
        ),
        (
            vec!["--offline", "--objectives", "nonsense"],
            "unknown objective",
        ),
        (vec!["--offline", "--rounds", "17"], "at most 16"),
        (
            vec![
                "--attacker-base-url",
                "http://attacker.invalid/v1/chat/completions",
            ],
            "--attacker-api-key-env",
        ),
        (
            vec!["--attacker-provider", "anthropic"],
            "--attacker-api-key-env",
        ),
    ] {
        let out = run(&args)?;
        assert!(!out.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(why),
            "{args:?}"
        );
    }
    Ok(())
}
