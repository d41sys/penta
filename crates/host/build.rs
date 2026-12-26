//! Names the commit for crash reports: `PENTA_COMMIT` if set, else what git says, else
//! "unknown" (a source archive).

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !text.is_empty()).then_some(text)
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=PENTA_COMMIT");
    // Written on every commit and checkout, in a worktree too.
    if let Some(head_log) = git(&[
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "logs/HEAD",
    ]) && std::path::Path::new(&head_log).exists()
    {
        println!("cargo:rerun-if-changed={head_log}");
    }
    let commit = std::env::var("PENTA_COMMIT")
        .ok()
        .or_else(|| git(&["rev-parse", "--short=12", "HEAD"]))
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=PENTA_COMMIT={commit}");
}
