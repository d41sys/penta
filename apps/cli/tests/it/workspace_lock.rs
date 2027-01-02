//! One process writes a workspace at a time; reading alongside it works.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Output, Stdio};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn cli(args: &[&str], workspace: &Path) -> std::io::Result<Output> {
    crate::cli()
        .args(args)
        .arg("--workspace")
        .arg(workspace)
        .output()
}

/// A `penta-cli proxy` serving `workspace`, killed when dropped.
struct Holder(Child);

impl Holder {
    fn start(workspace: &Path) -> Result<Holder, Box<dyn std::error::Error>> {
        let child = crate::cli()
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
    let out = crate::cli().arg("init").arg(&dir).output()?;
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
fn init_does_not_upgrade_a_workspace_a_guest_is_in() -> TestResult {
    let dir = workspace("init-old")?;
    let db = rusqlite::Connection::open(dir.join("workspace.sqlite"))?;
    db.execute_batch(
        "DROP TABLE login_attempts;
         DROP TABLE login_state;
         DELETE FROM schema_migrations WHERE name = '0039_session_logins';",
    )?;
    let upgraded = || {
        db.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'login_state')",
            [],
            |row| row.get::<_, bool>(0),
        )
    };
    let guest = policy::lock_workspace(&dir, "a guest", policy::Entry::Guest)?;
    let init = || crate::cli().arg("init").arg(&dir).output();
    let refused = init()?;
    let why = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{why}");
    assert!(why.contains("needs an upgrade"), "{why}");
    assert!(!upgraded()?);
    drop(guest);
    assert!(init()?.status.success());
    assert!(upgraded()?);
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[test]
fn a_command_in_a_folder_that_is_no_workspace_fails_and_makes_nothing_there() -> TestResult {
    let empty = tempfile::tempdir()?;
    // As the desktop app keeps the workspace of a project.
    let project = tempfile::tempdir()?;
    let inside = project.path().join(".penta").join("workspace");
    domain::init_workspace(&inside, "project", &[])?;
    // What comes before `--workspace` and after it.
    let commands: [(&[&str], &[&str]); 5] = [
        (&["local-only"], &["on"]),
        (&["local-only"], &["status"]),
        (&["verify-integrity"], &[]),
        (&["search", "--query", "x"], &[]),
        (&["storage", "gc"], &[]),
    ];
    for (before, after) in commands {
        for (dir, entries) in [(empty.path(), 0), (project.path(), 1)] {
            let out = crate::cli()
                .args(before)
                .arg("--workspace")
                .arg(dir)
                .args(after)
                .output()?;
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{before:?}");
            assert!(
                said.contains("is not a Penta workspace"),
                "{before:?}: {said}"
            );
            let names_it = said.contains(&*inside.to_string_lossy());
            assert_eq!(names_it, entries == 1, "{before:?}: {said}");
            assert_eq!(std::fs::read_dir(dir)?.count(), entries, "{before:?}");
        }
    }
    Ok(())
}

#[test]
fn a_guest_command_leaves_a_folder_that_is_no_workspace_as_it_was() -> TestResult {
    let dir = tempfile::tempdir()?;
    let commands: [&[&str]; 3] = [
        &["replay", "--url", "http://127.0.0.1:1/"],
        &["mcp", "serve"],
        &["retest", "--finding", "f"],
    ];
    for args in commands {
        let out = cli(args, dir.path())?;
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 0, "{args:?}");
    }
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
