//! Cross-OS workspace automation (`cargo xtask <cmd>`) for macOS, Linux, and Windows.

mod changed;

use std::collections::BTreeSet;
use std::env;
use std::path::Path;
use std::process::{Command, ExitCode};

use serde::Deserialize;

#[derive(Deserialize)]
struct CargoMetadata {
    packages: Vec<Package>,
    workspace_members: Vec<String>,
    workspace_root: String,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    manifest_path: String,
    dependencies: Vec<Dependency>,
}

#[derive(Deserialize)]
struct Dependency {
    name: String,
    kind: Option<String>,
    features: Vec<String>,
}

/// Layer-1 pure-data crates must never depend on runtime, domain, CLI, UI, async, or DB crates.
const PURE_DATA_CRATES: &[&str] = &["protocol", "settings"];
const FORBIDDEN_IN_PURE_DATA: &[&str] = &[
    "tokio", "rusqlite", "reqwest", "hyper", "weft", "domain", "policy", "protect", "proxy", "pty",
    "re", "remote", "plugins", "agent", "workflow", "lab", "host", "cli", "daemon", "penta",
];

/// Layer-1 `os` must stay free of higher workspace layers and async/DB/UI engines.
const FORBIDDEN_IN_OS: &[&str] = &[
    "tokio", "rusqlite", "reqwest", "weft", "domain", "policy", "protect", "proxy", "pty", "re",
    "remote", "plugins", "agent", "workflow", "lab", "host", "cli", "daemon", "penta",
];

/// The UI crates are drawn over any state: they know the UI engine and the pure-data crates,
/// never a feature, a store or the app.
const UI_CRATES: &[&str] = &["ui", "settings_ui", "workspace"];
const FORBIDDEN_IN_UI: &[&str] = &[
    "tokio", "rusqlite", "reqwest", "hyper", "domain", "policy", "protect", "proxy", "pty", "re",
    "remote", "plugins", "agent", "workflow", "lab", "host", "cli", "daemon", "penta",
];

/// The workspace crates each of these may link in production; dev-dependencies are free.
const ALLOWED_INTERNAL: &[(&str, &[&str])] = &[
    ("policy", &["os"]),
    ("domain", &["os"]),
    ("protect", &["domain", "policy"]),
    ("proxy", &["domain", "os", "policy", "protect"]),
    (
        "plugins",
        &["domain", "os", "policy", "proxy", "protocol", "settings"],
    ),
];

/// Whether the package is one of `apps/*`.
fn is_app(pkg: &Package) -> bool {
    Path::new(&pkg.manifest_path)
        .parent()
        .and_then(Path::parent)
        .is_some_and(|dir| dir.ends_with("apps"))
}

/// Crates that resolve Penta's own folder, or keep what a person allowed in it.
const REACH_PENTA_HOME: &[&str] = &["os", "domain", "policy"];

/// A crate that can reach Penta's folder builds its tests with `os/test-home`, so no test uses
/// the folder of the person running it, whatever their shell has set.
fn check_test_home(pkg: &Package, errors: &mut Vec<String>) {
    let dev = |dep: &Dependency| dep.kind.as_deref() == Some("dev");
    let reaches = pkg
        .dependencies
        .iter()
        .any(|dep| dep.kind.is_none() && REACH_PENTA_HOME.contains(&dep.name.as_str()));
    let guarded = pkg
        .dependencies
        .iter()
        .any(|dep| dev(dep) && dep.name == "os" && dep.features.iter().any(|f| f == "test-home"));
    if reaches && !guarded {
        errors.push(format!(
            "crate `{}` can reach Penta's folder: add `os = {{ path = \"…/os\", features = [\"test-home\"] }}` to its [dev-dependencies]",
            pkg.name
        ));
    }
}

/// Each `tests/*.rs` is a binary of its own, linked against the whole crate and its dependencies.
/// A crate keeps all its integration tests in one binary, `tests/it/main.rs`, with one module per
/// file. The desktop app's tests are exempt: they drive the app binary and link little.
fn check_test_binaries(pkg: &Package, errors: &mut Vec<String>) {
    if pkg.name == "penta" {
        return;
    }
    let Some(tests) = Path::new(&pkg.manifest_path)
        .parent()
        .map(|dir| dir.join("tests"))
    else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&tests) else {
        return;
    };
    let mut loose: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "rs"))
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    loose.sort();
    let has_it = tests.join("it").join("main.rs").is_file();
    if (has_it && !loose.is_empty()) || loose.len() > 1 {
        errors.push(format!(
            "crate `{}` builds {} test binaries: move {} into tests/it/ and add a `mod` line for each to tests/it/main.rs",
            pkg.name,
            loose.len() + usize::from(has_it),
            loose
                .iter()
                .map(|n| format!("tests/{n}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
}

fn metadata() -> Result<CargoMetadata, String> {
    let output = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .output()
        .map_err(|e| format!("failed to run `cargo metadata`: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`cargo metadata` failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("failed to parse `cargo metadata`: {e}"))
}

fn check_layers() -> Result<(), String> {
    let meta = metadata()?;
    let members: BTreeSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();
    let mut errors: Vec<String> = Vec::new();
    let packages: Vec<&Package> = meta
        .packages
        .iter()
        .filter(|p| members.contains(p.id.as_str()))
        .collect();
    let names: BTreeSet<&str> = packages.iter().map(|p| p.name.as_str()).collect();
    let apps: BTreeSet<&str> = packages
        .iter()
        .filter(|p| is_app(p))
        .map(|p| p.name.as_str())
        .collect();

    for &pkg in &packages {
        if pkg.name.starts_with("penta-") {
            errors.push(format!(
                "workspace package `{}` must not use a redundant `penta-` prefix",
                pkg.name
            ));
        }
        check_test_binaries(pkg, &mut errors);
        check_test_home(pkg, &mut errors);
        for dep in &pkg.dependencies {
            if dep.kind.as_deref() == Some("dev") {
                continue;
            }
            let internal = names.contains(dep.name.as_str());
            if apps.contains(dep.name.as_str()) && (!is_app(pkg) || dep.name == "penta") {
                errors.push(format!(
                    "workspace crate `{}` must not depend on the app `{}`",
                    pkg.name, dep.name
                ));
            }
            if internal
                && ALLOWED_INTERNAL.iter().any(|(name, allowed)| {
                    *name == pkg.name && !allowed.contains(&dep.name.as_str())
                })
            {
                errors.push(format!(
                    "crate `{}` must not depend on `{}` (see ALLOWED_INTERNAL in xtask)",
                    pkg.name, dep.name
                ));
            }
            if pkg.name == "agent" && dep.name == "workflow" {
                errors.push(format!(
                    "crate `{}` must not depend on `{}`: workflow drives the agent",
                    pkg.name, dep.name
                ));
            }
            if PURE_DATA_CRATES.contains(&pkg.name.as_str())
                && FORBIDDEN_IN_PURE_DATA.contains(&dep.name.as_str())
            {
                errors.push(format!(
                    "pure foundation crate `{}` must not depend on `{}`",
                    pkg.name, dep.name
                ));
            }
            if UI_CRATES.contains(&pkg.name.as_str())
                && FORBIDDEN_IN_UI.contains(&dep.name.as_str())
            {
                errors.push(format!(
                    "UI crate `{}` must not depend on `{}`",
                    pkg.name, dep.name
                ));
            }
            if pkg.name == "os" && FORBIDDEN_IN_OS.contains(&dep.name.as_str()) {
                errors.push(format!(
                    "OS boundary crate `os` must not depend on `{}`",
                    dep.name
                ));
            }
        }
    }

    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(2).collect();
    let cmd = env::args().nth(1).unwrap_or_else(|| "help".to_string());
    let res = match cmd.as_str() {
        "layers" => check_layers(),
        "changed" => changed::run(&args),
        _ => {
            println!("Usage: cargo xtask layers | changed [--only a,b] [-p package]");
            Ok(())
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask failed:\n{err}");
            ExitCode::FAILURE
        }
    }
}
