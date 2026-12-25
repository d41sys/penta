//! One process writes a workspace at a time; reading alongside it works.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_cli");

fn cli(args: &[&str], workspace: &Path) -> std::io::Result<Output> {
    Command::new(BIN)
        .args(args)
        .arg("--workspace")
        .arg(workspace)
        .output()
}

/// A `penta proxy` serving `workspace`, killed when dropped.
struct Holder(Child);

impl Holder {
    fn start(workspace: &Path) -> Result<Holder, Box<dyn std::error::Error>> {
        let child = Command::new(BIN)
            .args(["proxy", "--listen", "127.0.0.1:0", "--workspace"])
            .arg(workspace)
            .stdout(Stdio::piped())
            .spawn()?;
        let mut holder = Holder(child);
        // Left open: the proxy prints more, and would die on a closed pipe.
        let stdout = holder.0.stdout.as_mut().ok_or("no stdout")?;
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line)?;
        assert!(line.contains("listening"), "{line}");
        Ok(holder)
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn workspace(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("penta-lock-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = Command::new(BIN).arg("init").arg(&dir).output()?;
    assert!(out.status.success());
    std::fs::write(
        dir.join("in.har"),
        r#"{"log":{"entries":[{"startedDateTime":"2024-01-02T03:04:05Z","request":{"method":"GET","url":"http://a.test/"},
            "response":{"status":200,"content":{"text":"hello"}}}]}}"#,
    )?;
    Ok(dir)
}

fn import(dir: &Path) -> std::io::Result<Output> {
    cli(
        &[
            "import-har",
            "--file",
            &dir.join("in.har").to_string_lossy(),
        ],
        dir,
    )
}

#[test]
fn a_second_writer_is_refused_while_another_process_holds_the_workspace() -> TestResult {
    let dir = workspace("second-writer")?;
    let holder = Holder::start(&dir)?;
    let refused = import(&dir)?;
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "a second writer ran");
    assert!(
        err.contains("already open for writing")
            && err.contains(&format!("pid {}", holder.0.id()))
            && err.contains("Close it"),
        "{err}"
    );
    // Readers run beside the writer.
    for read in [
        &["search", "--query", "hello"][..],
        &["verify-integrity"],
        &["export", "--format", "json"],
    ] {
        let out = cli(read, &dir)?;
        assert!(
            out.status.success(),
            "{read:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    drop(holder);
    let after = import(&dir)?;
    assert!(
        after.status.success(),
        "{}",
        String::from_utf8_lossy(&after.stderr)
    );
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn the_mcp_server_writes_under_its_parents_lock_and_nobody_elses() -> TestResult {
    let dir = workspace("mcp-owner")?;
    let writer = policy::lock_workspace_writer(&dir, "the desktop app", None)?;
    let serve = |token: &str| -> std::io::Result<Output> {
        Command::new(BIN)
            .args(["mcp", "serve", "--workspace"])
            .arg(&dir)
            .env(policy::WRITER_OWNER_ENV, token)
            .stdin(Stdio::null())
            .output()
    };
    let helper = serve(writer.delegation_token())?;
    assert!(
        helper.status.success(),
        "{}",
        String::from_utf8_lossy(&helper.stderr)
    );
    let stranger = serve("someone-else")?;
    let err = String::from_utf8_lossy(&stranger.stderr);
    assert!(!stranger.status.success(), "a second writer served");
    assert!(err.contains("by the desktop app"), "{err}");
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn salvage_is_refused_while_the_workspace_is_being_written() -> TestResult {
    let dir = workspace("salvage")?;
    let holder = Holder::start(&dir)?;
    let into = dir.with_extension("salvaged");
    let out = cli(
        &["storage", "salvage", "--into", &into.to_string_lossy()],
        &dir,
    )?;
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("already open for writing"),
        "{err}"
    );
    drop(holder);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn a_backup_prunes_nothing_when_the_settings_cannot_be_read() -> TestResult {
    let dir = workspace("keep")?;
    for _ in 0..5 {
        assert!(cli(&["storage", "backup"], &dir)?.status.success());
    }
    // Damage the settings' place: the count the person chose is then unknown.
    rusqlite::Connection::open(dir.join("workspace.sqlite"))?.execute_batch(
        "DELETE FROM schema_migrations
         WHERE name = (SELECT max(name) FROM schema_migrations)",
    )?;
    assert!(cli(&["storage", "backup"], &dir)?.status.success());
    let kept = std::fs::read_dir(dir.join("backups"))?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains("-of-"))
        .count();
    assert_eq!(kept, 6);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn a_purge_that_fails_half_way_still_says_what_the_backups_hold() -> TestResult {
    let dir = workspace("purge")?;
    assert!(import(&dir)?.status.success());
    assert!(cli(&["storage", "backup"], &dir)?.status.success());
    std::fs::write(dir.join("backups/replaced-1-of-workspace.sqlite"), b"kept")?;
    rusqlite::Connection::open(dir.join("workspace.sqlite"))?.execute_batch(
        "CREATE TRIGGER fails BEFORE INSERT ON blob_removal_retries WHEN NEW.due_ms > 0
         BEGIN SELECT RAISE(ABORT, 'disk is full'); END;",
    )?;
    let out = cli(&["storage", "purge", "--all"], &dir)?;
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("replaced-1-of-workspace"), "{said}");
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
