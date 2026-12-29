//! Secrets an older version left in the workspace folder are moved out by the commands that
//! open it, and what stays is said on stderr only.

use std::path::Path;
use std::process::{Output, Stdio};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const OLD: &str = ".penta-vault-jwt-keys.json";

fn run(home: &Path, workspace: &Path, args: &[&str]) -> std::io::Result<Output> {
    crate::cli()
        .env("PENTA_HOME", home)
        .args(args)
        .arg("--workspace")
        .arg(workspace)
        .stdin(Stdio::null())
        .output()
}

fn workspace(dir: &Path) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let workspace = dir.join("workspace");
    let init = crate::cli().arg("init").arg(&workspace).output()?;
    assert!(init.status.success(), "{init:?}");
    Ok(workspace)
}

#[test]
fn opening_a_workspace_moves_its_secrets_and_keeps_stdout_clean() -> TestResult {
    let dir = tempfile::tempdir()?;
    let home = tempfile::tempdir()?;
    let workspace = workspace(dir.path())?;
    let old = workspace.join(OLD);

    for command in [&["mcp", "serve"][..], &["tries", "--json"]] {
        std::fs::write(&old, "[]")?;
        let out = run(home.path(), &workspace, command)?;
        assert!(out.status.success(), "{command:?}: {out:?}");
        assert!(!old.exists(), "{command:?} left the file");
        assert!(out.stderr.is_empty(), "{command:?}: {out:?}");
    }

    std::fs::write(&old, "[ ]")?;
    let out = run(home.path(), &workspace, &["tries", "--json"])?;
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice::<serde_json::Value>(&out.stdout)?;
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("differs from the saved secrets"), "{said}");
    let again = run(home.path(), &workspace, &["tries", "--json"])?;
    assert!(again.stderr.is_empty(), "{again:?}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_command_that_reads_goes_on_where_the_old_file_cannot_be_removed() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir()?;
    let home = tempfile::tempdir()?;
    let workspace = workspace(dir.path())?;
    // Leaves the database's own side files in place.
    assert!(run(home.path(), &workspace, &["tries"])?.status.success());
    std::fs::write(workspace.join(OLD), "[]")?;
    let mode = |mode| std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(mode));

    mode(0o500)?;
    let out = run(home.path(), &workspace, &["tries"]);
    mode(0o700)?;

    let out = out?;
    assert!(out.status.success(), "{out:?}");
    assert!(workspace.join(OLD).exists());
    Ok(())
}

#[test]
fn a_certificate_waiting_for_its_settings_stays_and_moves_once_trust_allows_them() -> TestResult {
    let dir = tempfile::tempdir()?;
    let home = tempfile::tempdir()?;
    let workspace = workspace(dir.path())?;
    let old = workspace.join(".penta-vault-client-cert-lab.pem");
    std::fs::write(&old, "certificate and key")?;
    let settings = serde_json::json!({ "client_certs": [
        { "id": "lab", "enabled": true, "destination": "a.example", "subject": "client" }
    ] });
    // Written beside Penta, as a workspace from elsewhere arrives: not allowed here.
    let database = domain::WorkspaceLayout::from_root(&workspace).db_file;
    rusqlite::Connection::open(database)?.execute(
        "INSERT OR REPLACE INTO workspace_kv(key, value, updated_at_ms) VALUES (?1, ?2, 1)",
        (proxy::LISTENER_SETTINGS_KEY, settings.to_string()),
    )?;

    let out = run(home.path(), &workspace, &["tries"])?;
    assert!(out.status.success(), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("Allow this workspace's proxy settings"),
        "{said}"
    );
    assert!(!said.contains("then delete"), "{said}");
    assert!(old.exists());

    let listed = run(home.path(), &workspace, &["trust"])?;
    let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
    let code = listed
        .lines()
        .find_map(|line| line.split_once('\t'))
        .ok_or("nothing to allow")?
        .0;
    let out = run(home.path(), &workspace, &["trust", "--accept", code])?;
    assert!(out.status.success(), "{listed}\n{out:?}");
    assert!(!old.exists(), "{listed}\n{out:?}");
    Ok(())
}
