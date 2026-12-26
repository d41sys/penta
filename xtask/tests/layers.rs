//! `cargo xtask layers` run against small synthetic workspaces.

use std::path::PathBuf;
use std::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A workspace of `(directory, package, dependencies)`; a dependency is another member's name.
/// It also holds `os`, which every member's tests use with `os_features`.
fn workspace(
    tag: &str,
    members: &[(&str, &str, &[&str])],
    os_features: &str,
) -> std::io::Result<PathBuf> {
    let root = std::env::temp_dir().join(format!("penta-layers-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dirs: Vec<String> = members.iter().map(|m| format!("\"{}\"", m.0)).collect();
    std::fs::create_dir_all(&root)?;
    std::fs::write(
        root.join("Cargo.toml"),
        format!(
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/os\", {}]\n",
            dirs.join(", ")
        ),
    )?;
    let os = root.join("crates/os");
    std::fs::create_dir_all(os.join("src"))?;
    std::fs::write(
        os.join("Cargo.toml"),
        "[package]\nname = \"os\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[features]\ntest-home = []\n",
    )?;
    std::fs::write(os.join("src/lib.rs"), "")?;
    for (dir, name, deps) in members {
        let mut manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[dependencies]\n"
        );
        for dep in *deps {
            let path = members.iter().find(|m| m.1 == *dep).map_or("", |m| m.0);
            manifest.push_str(&format!(
                "{dep} = {{ path = \"{}\" }}\n",
                root.join(path).display()
            ));
        }
        manifest.push_str(&format!(
            "\n[dev-dependencies]\nos = {{ path = \"{}\", features = [{os_features}] }}\n",
            os.display()
        ));
        std::fs::create_dir_all(root.join(dir).join("src"))?;
        std::fs::write(root.join(dir).join("Cargo.toml"), manifest)?;
        std::fs::write(root.join(dir).join("src/lib.rs"), "")?;
    }
    Ok(root)
}

fn layers(root: &PathBuf) -> std::io::Result<(bool, String)> {
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("layers")
        .current_dir(root)
        .output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[test]
fn forbidden_production_edges_fail_the_check_and_are_named() -> TestResult {
    for (from_dir, from, to_dir, to) in [
        ("crates/domain", "domain", "crates/policy", "policy"),
        ("crates/policy", "policy", "crates/domain", "domain"),
        ("crates/agent", "agent", "crates/workflow", "workflow"),
        ("crates/protect", "protect", "crates/proxy", "proxy"),
        ("crates/proxy", "proxy", "crates/plugins", "plugins"),
        ("crates/plugins", "plugins", "crates/protect", "protect"),
        ("crates/host", "host", "apps/cli", "cli"),
    ] {
        let root = workspace(
            &format!("{from}-{to}"),
            &[(from_dir, from, &[to]), (to_dir, to, &[])],
            "\"test-home\"",
        )?;
        let (ok, err) = layers(&root)?;
        assert!(!ok, "{from} -> {to} passed");
        assert!(
            err.contains(from) && err.contains(to),
            "{from} -> {to}: {err}"
        );
        std::fs::remove_dir_all(root)?;
    }
    Ok(())
}

#[test]
fn allowed_edges_pass() -> TestResult {
    let root = workspace(
        "allowed",
        &[
            ("crates/domain", "domain", &[]),
            ("crates/policy", "policy", &[]),
            ("crates/protect", "protect", &["domain", "policy"]),
            ("crates/proxy", "proxy", &["domain", "policy", "protect"]),
            ("apps/cli", "cli", &["proxy"]),
        ],
        "\"test-home\"",
    )?;
    let (ok, err) = layers(&root)?;
    assert!(ok, "{err}");
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn a_crate_whose_tests_could_use_the_real_penta_folder_is_named() -> TestResult {
    let root = workspace(
        "real-home",
        &[
            ("crates/domain", "domain", &[]),
            ("crates/protect", "protect", &["domain"]),
        ],
        "",
    )?;
    let (ok, err) = layers(&root)?;
    assert!(!ok, "passed");
    assert!(
        err.contains("`protect` can reach Penta's folder") && !err.contains("`domain` can"),
        "{err}"
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}
