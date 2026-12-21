//! The commands a new user runs first answer from the built binary, run from the repository
//! root as in a checkout (the bundled plugin registry is found from there).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

fn run(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_cli"))
        .args(args)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "`penta {}` failed:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn version_names_the_build() {
    assert_eq!(
        run(&["version"]).trim(),
        format!("penta {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn lab_list_shows_the_built_in_labs() {
    assert!(run(&["lab", "list"]).contains("lab-01-idor"));
}

#[test]
fn plugin_list_shows_the_bundled_plugins() {
    assert!(run(&["plugin", "list"]).contains("httpx"));
}
