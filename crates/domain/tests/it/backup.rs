//! Copies of the database: before an upgrade, while open, after damage.

use std::error::Error;
use std::fs;
use std::io::{Seek as _, SeekFrom, Write as _};
use std::path::Path;

use domain::{
    BackupKind, BackupOutcome, BackupSettings, WorkspaceLayout, WorkspaceStore, back_up,
    back_up_if_due, list_backups, restore_backup, salvage_workspace,
};

type Outcome = Result<(), Box<dyn Error>>;

fn sql(db: &Path, batch: &str) -> Outcome {
    rusqlite::Connection::open(db)?.execute_batch(batch)?;
    Ok(())
}

fn count(db: &Path) -> Result<i64, Box<dyn Error>> {
    Ok(rusqlite::Connection::open(db)?.query_row(
        "SELECT count(*) FROM traffic_exchanges",
        [],
        |row| row.get(0),
    )?)
}

fn add(db: &Path, count: u32) -> Outcome {
    sql(
        db,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count})
             INSERT INTO traffic_exchanges
                 (timestamp_ms, method, host, path, status_code, request_headers_json,
                  response_headers_json)
             SELECT i, 'GET', 'a.test', '/' || i, 200, printf('%.*c', 300, 'h'), '[]' FROM n"
        ),
    )
}

/// The last migration as if it were still to be applied.
fn forget_a_migration(db: &Path) -> Outcome {
    sql(
        db,
        "DELETE FROM schema_migrations
         WHERE name = (SELECT max(name) FROM schema_migrations WHERE name LIKE '0025%')",
    )
}

#[test]
fn an_upgrade_is_backed_up_first_and_not_made_without_the_backup() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    add(&db, 3)?;
    drop(WorkspaceStore::open(&db)?);
    assert!(list_backups(&db).is_empty(), "nothing to upgrade");

    forget_a_migration(&db)?;
    fs::write(dir.path().join("backups"), b"in the way")?;
    let before = fs::read(&db)?;
    let refused = WorkspaceStore::open(&db)
        .map(drop)
        .map_err(|e| e.to_string());
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.contains("Nothing was changed")),
        "{refused:?}"
    );
    assert_eq!(fs::read(&db)?, before);

    fs::remove_file(dir.path().join("backups"))?;
    drop(WorkspaceStore::open(&db)?);
    let kept = list_backups(&db);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].kind, BackupKind::Upgrade);
    assert_eq!(count(&kept[0].path)?, 3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&kept[0].path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    Ok(())
}

#[test]
fn an_open_workspace_is_backed_up_when_due_and_changed_and_few_are_kept() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    let now = BackupSettings {
        interval_minutes: 0,
        keep: 2,
        ..BackupSettings::default()
    };
    assert_eq!(store.backup_settings()?, BackupSettings::default());
    let off = BackupSettings {
        enabled: false,
        ..now
    };
    assert_eq!(back_up_if_due(&db, off)?, BackupOutcome::Disabled);
    assert!(matches!(
        back_up_if_due(&db, now)?,
        BackupOutcome::Written(_)
    ));
    std::thread::sleep(std::time::Duration::from_millis(30));
    assert_eq!(back_up_if_due(&db, now)?, BackupOutcome::Unchanged);
    assert_eq!(
        back_up_if_due(&db, BackupSettings::default())?,
        BackupOutcome::NotDue
    );
    for round in 1..=3 {
        std::thread::sleep(std::time::Duration::from_millis(30));
        add(&db, round)?;
        assert!(matches!(
            back_up_if_due(&db, now)?,
            BackupOutcome::Written(_)
        ));
    }
    let kept = list_backups(&db);
    assert_eq!(kept.len(), 2);
    assert_eq!(count(&kept[0].path)?, 6);
    drop(store);
    Ok(())
}

#[test]
fn a_restore_waits_for_the_workspace_to_close_and_keeps_what_it_replaces() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    add(&db, 2)?;
    let backup = back_up(&db, 5)?;
    add(&db, 5)?;
    let open = restore_backup(&db, &backup.path).map_err(|e| e.to_string());
    assert!(
        open.as_ref().is_err_and(|e| e.contains("is open")),
        "{open:?}"
    );
    drop(store);
    let replaced = restore_backup(&db, &backup.path)?;
    assert_eq!(count(&db)?, 2);
    assert_eq!(count(&replaced)?, 7);
    drop(WorkspaceStore::open(&db)?);
    Ok(())
}

#[test]
fn a_damaged_database_offers_its_backup_and_salvage_leaves_it_alone() -> Outcome {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("damaged");
    fs::create_dir_all(root.join("blobs"))?;
    fs::write(root.join("blobs/kept"), b"a body")?;
    let db = WorkspaceLayout::from_root(&root).db_file;
    drop(WorkspaceStore::open(&db)?);
    add(&db, 2000)?;
    back_up(&db, 5)?;
    sql(&db, "PRAGMA wal_checkpoint(TRUNCATE)")?;
    // A page of rows: an index is built again, so a damaged one loses nothing.
    let rows = rusqlite::Connection::open(&db)?.query_row(
        "SELECT max(pageno) FROM dbstat WHERE name = 'traffic_exchanges' AND pagetype = 'leaf'",
        [],
        |row| row.get(0),
    )?;
    overwrite_page(&db, rows)?;
    let damaged = fs::read(&db)?;

    let refused = WorkspaceStore::open(&db)
        .map(drop)
        .map_err(|e| e.to_string());
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.contains("storage restore")
                && e.contains("auto-")
                && e.contains("storage salvage")),
        "{refused:?}"
    );

    let new = dir.path().join("salvaged");
    let report = salvage_workspace(&root, &new)?;
    assert!(!report.damaged.is_empty(), "{report:?}");
    assert_eq!(fs::read(&db)?, damaged, "the damaged file is not touched");
    let new_db = WorkspaceLayout::from_root(&new).db_file;
    drop(WorkspaceStore::open(&new_db)?);
    let saved = count(&new_db)?;
    assert!(saved > 500 && saved < 2000, "{saved} rows, {report:?}");
    assert_eq!(fs::read(new.join("blobs/kept"))?, b"a body");
    Ok(())
}

#[test]
fn a_purge_replaces_the_older_backups_and_keeps_what_a_restore_replaced() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    let blobs = domain::BlobStore::open(dir.path().join("blobs"))?;
    add(&db, 3)?;
    let old = back_up(&db, 5)?;
    back_up(&db, 5)?;
    let replaced = dir.path().join("backups/replaced-1-of-workspace.sqlite");
    fs::write(&replaced, b"newer work, set aside by a restore")?;

    store.purge_traffic_by_host("elsewhere.test", &blobs)?;
    assert_eq!(store.take_purge_notice(), None, "nothing was deleted");
    assert!(old.path.exists());

    store.purge_all_traffic(&blobs)?;
    assert!(replaced.exists() && !old.path.exists());
    let kept = list_backups(&db);
    assert_eq!(kept.len(), 2, "{kept:?}");
    let fresh = kept
        .iter()
        .find(|b| b.kind == BackupKind::Auto)
        .ok_or("no fresh copy")?;
    assert_eq!(count(&fresh.path)?, 0);
    let told = store.take_purge_notice().ok_or("not told")?;
    assert_eq!((told.removed, told.kept), (2, 1));
    assert!(
        told.to_string().contains("replaced-1-of-workspace"),
        "{told}"
    );
    Ok(())
}

#[test]
fn a_purge_that_fails_after_its_rows_are_gone_still_replaces_the_backups() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    let blobs = domain::BlobStore::open(dir.path().join("blobs"))?;
    add(&db, 1)?;
    let hash = blobs.put(b"a body", &domain::blobs::pin())?;
    sql(
        &db,
        &format!("UPDATE traffic_exchanges SET request_blob_hash = '{hash}'"),
    )?;
    let old = back_up(&db, 5)?;
    // Keeping the just-written body for later is what fails, after the rows have gone.
    sql(
        &db,
        "CREATE TRIGGER fails BEFORE INSERT ON blob_removal_retries WHEN NEW.due_ms > 0
         BEGIN SELECT RAISE(ABORT, 'disk is full'); END;",
    )?;
    let refused = store.purge_all_traffic(&blobs).map_err(|e| e.to_string());
    assert!(
        refused.as_ref().is_err_and(|e| e.contains("disk is full")),
        "{refused:?}"
    );
    assert_eq!(count(&db)?, 0);
    assert!(!old.path.exists());
    assert_eq!(store.take_purge_notice().ok_or("not told")?.removed, 1);
    Ok(())
}

#[test]
fn a_purge_names_what_an_interrupted_restore_set_aside() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    let blobs = domain::BlobStore::open(dir.path().join("blobs"))?;
    add(&db, 1)?;
    let old = dir.path().join(".restore-1-2/old");
    fs::create_dir_all(&old)?;
    fs::copy(&db, old.join("workspace.sqlite"))?;
    store.purge_all_traffic(&blobs)?;
    let told = store.take_purge_notice().ok_or("not told")?;
    assert_eq!(told.kept, 1);
    assert!(
        told.to_string().contains(&old.display().to_string()),
        "{told}"
    );
    Ok(())
}

#[test]
fn after_two_stopped_restores_the_commands_given_bring_the_originals_back() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    add(&db, 1)?;
    let half = fs::read(&db)?;
    add(&db, 1)?;
    // The first restore stopped with the originals aside; the retry stopped with the
    // first one's half aside.
    for (work, aside) in [(".restore-7-100", None), (".restore-3-200", Some(&half))] {
        let work = dir.path().join(work);
        fs::create_dir_all(work.join("new"))?;
        fs::create_dir(work.join("old"))?;
        fs::write(work.join("new/workspace.sqlite"), b"unfinished")?;
        fs::write(work.join("moving"), b"")?;
        match aside {
            Some(bytes) => fs::write(work.join("old/workspace.sqlite"), bytes)?,
            None => fs::rename(&db, work.join("old/workspace.sqlite"))?,
        }
    }
    for _ in 0..2 {
        let refused = WorkspaceStore::open(&db)
            .map(drop)
            .map_err(|e| e.to_string())
            .err()
            .ok_or("opened")?;
        let command = refused.split("run: ").nth(1).ok_or("no command")?;
        let ran = std::process::Command::new("sh")
            .args(["-c", command])
            .status()?;
        assert!(ran.success(), "{command}");
    }
    drop(WorkspaceStore::open(&db)?);
    assert_eq!(count(&db)?, 2);
    Ok(())
}

#[test]
fn deleting_single_things_leaves_the_backups_alone() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    let blobs = domain::BlobStore::open(dir.path().join("blobs"))?;
    add(&db, 3)?;
    sql(
        &db,
        "INSERT INTO vault_secrets
             (canonical_key, env, folder, name, sealed_record_json, updated_at_ms)
         VALUES ('k', 'e', 'f', 'n', 'customer', 1)",
    )?;
    back_up(&db, 5)?;
    let before = names(&db);
    let first = store.list_traffic(1)?.pop().ok_or("no row")?.id;
    store.delete_traffic(&[first], &blobs)?;
    store.delete_vault_secret_row("k")?;
    assert_eq!(names(&db), before);
    assert_eq!(store.take_purge_notice(), None);
    Ok(())
}

#[test]
fn a_backup_waits_for_another_process_that_holds_the_backups() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    back_up(&db, 5)?;
    // As a purge in another process holds it.
    let held = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.path().join("backups/.lock"))?;
    held.lock()?;
    let path = db.clone();
    let waiting = std::thread::spawn(move || back_up(&path, 5).map_err(|e| e.to_string()));
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(list_backups(&db).len(), 1);
    drop(held);
    waiting.join().map_err(|_| "panicked")??;
    assert_eq!(list_backups(&db).len(), 2);
    Ok(())
}

#[test]
fn a_busy_database_is_not_called_damaged() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    let other = rusqlite::Connection::open(&db)?;
    other.execute_batch("PRAGMA journal_mode = DELETE; BEGIN EXCLUSIVE;")?;
    let refused = back_up(&db, 5).map_err(|e| e.to_string());
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.contains("locked") && !e.contains("integrity")),
        "{refused:?}"
    );
    Ok(())
}

#[test]
fn an_upgrade_after_more_work_takes_a_new_copy() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    add(&db, 1)?;
    sql(
        &db,
        "UPDATE traffic_exchanges SET request_headers_json = '{\"x-a\":\"1\"}';
         DELETE FROM schema_migrations WHERE name LIKE '0017%';
         CREATE TRIGGER fails BEFORE UPDATE ON traffic_exchanges
         BEGIN SELECT RAISE(ABORT, 'disk is full'); END;",
    )?;
    assert!(WorkspaceStore::open(&db).is_err());
    // Nothing was applied, so the older Penta still opens it and records more.
    add(&db, 2)?;
    sql(&db, "DROP TRIGGER fails;")?;
    drop(WorkspaceStore::open(&db)?);
    let kept = list_backups(&db);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(count(&kept[0].path)?, 3);
    Ok(())
}

#[cfg(unix)]
#[test]
fn an_upgrade_copy_that_cannot_be_renamed_is_said_and_renamed_later() -> Outcome {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    let copy = back_up(&db, 5)?.path;
    let unfinished = copy.with_file_name("upgrading-1-s1-of-workspace.sqlite");
    fs::rename(&copy, &unfinished)?;
    let backups = dir.path().join("backups");
    fs::set_permissions(&backups, fs::Permissions::from_mode(0o500))?;
    let refused = WorkspaceStore::open(&db)
        .map(drop)
        .map_err(|e| e.to_string());
    fs::set_permissions(&backups, fs::Permissions::from_mode(0o700))?;
    assert!(
        refused.as_ref().is_err_and(|e| e.contains("renamed")),
        "{refused:?}"
    );
    drop(WorkspaceStore::open(&db)?);
    assert_eq!(names(&db), ["upgrade-1-s1-of-workspace.sqlite"]);
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_salvaged_workspace_is_private_and_leaves_restore_folders_behind() -> Outcome {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir()?;
    let root = dir.path().join("old");
    fs::create_dir_all(root.join(".restore-1-2/new"))?;
    drop(WorkspaceStore::open(root.join("workspace.sqlite"))?);
    fs::write(root.join(".restore-1-2/moving"), b"")?;
    fs::write(root.join(".restore-1-2/new/workspace.sqlite"), b"")?;
    let into = dir.path().join("new");
    fs::create_dir(&into)?;
    fs::set_permissions(&into, fs::Permissions::from_mode(0o755))?;
    salvage_workspace(&root, &into)?;
    let mode = |path: &Path| fs::metadata(path).map(|m| m.permissions().mode() & 0o777);
    assert_eq!(mode(&into)?, 0o700);
    assert_eq!(mode(&into.join("workspace.sqlite"))?, 0o600);
    assert!(!into.join(".restore-1-2").exists());
    Ok(())
}

/// Overwrite a page that nothing but the integrity check reads, as a failing disk would.
fn damage(db: &Path) -> Outcome {
    let conn = rusqlite::Connection::open(db)?;
    conn.execute_batch(
        "CREATE TABLE spare (x BLOB);
         INSERT INTO spare VALUES (zeroblob(100000));
         PRAGMA wal_checkpoint(TRUNCATE);",
    )?;
    let page = conn.query_row(
        "SELECT rootpage FROM sqlite_master WHERE name = 'spare'",
        [],
        |row| row.get(0),
    )?;
    drop(conn);
    overwrite_page(db, page)
}

fn overwrite_page(db: &Path, page: u64) -> Outcome {
    let size: u64 =
        rusqlite::Connection::open(db)?.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let mut file = fs::OpenOptions::new().write(true).open(db)?;
    file.seek(SeekFrom::Start((page - 1) * size))?;
    file.write_all(&vec![0xAB; usize::try_from(size)?])?;
    file.sync_all()?;
    Ok(())
}

fn names(db: &Path) -> Vec<String> {
    let mut names: Vec<String> = list_backups(db).iter().map(|b| b.name()).collect();
    names.sort();
    names
}

#[test]
fn a_damaged_database_pushes_out_no_backup() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    add(&db, 3)?;
    back_up(&db, 5)?;
    back_up(&db, 5)?;
    let good = names(&db);
    damage(&db)?;

    let refused = back_up(&db, 1).map_err(|e| e.to_string());
    assert!(
        refused.as_ref().is_err_and(|e| e.contains("integrity")),
        "{refused:?}"
    );
    assert_eq!(names(&db), good);

    // A purge still happens, and says which backups still hold what it deleted.
    let blobs = domain::BlobStore::open(dir.path().join("blobs"))?;
    store.purge_all_traffic(&blobs)?;
    assert_eq!(count(&db)?, 0);
    assert_eq!(names(&db), good);
    let told = store.take_purge_notice().ok_or("not told")?;
    assert_eq!((told.removed, told.kept), (0, 2));
    let words = told.to_string();
    assert!(good.iter().all(|name| words.contains(name)), "{words}");
    Ok(())
}

#[test]
fn repeated_failed_upgrades_keep_the_copy_from_before_the_first() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    add(&db, 1)?;
    sql(
        &db,
        "UPDATE traffic_exchanges SET request_headers_json = '{\"x-a\":\"1\"}';
         DELETE FROM schema_migrations WHERE name LIKE '0010%' OR name LIKE '0017%';
         CREATE TRIGGER fails BEFORE UPDATE ON traffic_exchanges
         BEGIN SELECT RAISE(ABORT, 'disk is full'); END;",
    )?;
    assert!(WorkspaceStore::open(&db).is_err());
    let first = names(&db);
    assert_eq!(first.len(), 1);
    for _ in 0..4 {
        assert!(WorkspaceStore::open(&db).is_err());
    }
    assert_eq!(names(&db), first);

    sql(&db, "DROP TRIGGER fails;")?;
    drop(WorkspaceStore::open(&db)?);
    let kept = list_backups(&db);
    assert_eq!(kept.len(), 1);
    assert!(kept[0].name().starts_with("upgrade-"), "{kept:?}");
    Ok(())
}

#[test]
fn salvage_runs_the_data_migrations_over_an_older_workspace() -> Outcome {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("old");
    fs::create_dir(&root)?;
    let db = root.join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    add(&db, 1)?;
    sql(
        &db,
        "UPDATE traffic_exchanges SET request_headers_json = '{\"x-a\":\"1\"}';
         DELETE FROM schema_migrations WHERE name LIKE '0017%';",
    )?;
    let into = dir.path().join("new");
    salvage_workspace(&root, &into)?;
    let headers: String = rusqlite::Connection::open(into.join("workspace.sqlite"))?.query_row(
        "SELECT request_headers_json FROM traffic_exchanges",
        [],
        |row| row.get(0),
    )?;
    assert!(headers.starts_with('['), "{headers}");
    Ok(())
}

#[test]
fn a_newer_workspace_is_neither_salvaged_nor_exported_nor_read() -> Outcome {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("newer");
    fs::create_dir(&root)?;
    let db = root.join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    sql(
        &db,
        "INSERT INTO schema_migrations (name, checksum, applied_at_ms)
         VALUES ('0999_from_the_future', 'x', 1)",
    )?;
    let refused = |what: Result<(), String>| {
        assert!(
            what.as_ref().is_err_and(|e| e.contains("newer Penta")),
            "{what:?}"
        );
    };
    let into = dir.path().join("new");
    refused(
        salvage_workspace(&root, &into)
            .map(drop)
            .map_err(|e| e.to_string()),
    );
    assert!(!into.exists());
    refused(
        WorkspaceStore::peek_kv(&db, "k")
            .map(drop)
            .map_err(|e| e.to_string()),
    );
    refused(
        domain::export_workspace_archive(&root, &dir.path().join("a.tar.gz"), 1)
            .map(drop)
            .map_err(|e| e.to_string()),
    );
    Ok(())
}

#[test]
fn an_interrupted_restore_is_not_opened_over_and_the_way_back_works() -> Outcome {
    let dir = tempfile::tempdir()?;
    let work = dir.path().join(".restore-1-2");
    let db = dir.path().join("workspace.sqlite");
    // Killed while still unpacking: nothing was touched, so nothing is blocked.
    fs::create_dir_all(work.join("new"))?;
    fs::write(work.join("new/workspace.sqlite"), b"half")?;
    drop(WorkspaceStore::open(&db)?);
    add(&db, 2)?;

    // Killed after the database was moved aside and before the new one arrived.
    fs::write(work.join("moving"), b"")?;
    fs::create_dir(work.join("old"))?;
    fs::rename(&db, work.join("old/workspace.sqlite"))?;
    let refused = WorkspaceStore::open(&db)
        .map(drop)
        .map_err(|e| e.to_string())
        .err()
        .ok_or("opened")?;
    assert!(!db.exists());
    assert!(refused.contains("do not remove"), "{refused}");
    let command = refused.split("run: ").nth(1).ok_or("no command")?;
    let ran = std::process::Command::new("sh")
        .args(["-c", command])
        .status()?;
    assert!(ran.success(), "{command}");
    drop(WorkspaceStore::open(&db)?);
    assert_eq!(count(&db)?, 2);
    assert!(work.join("old/workspace.sqlite").is_file());
    Ok(())
}

#[test]
fn abandoned_copies_go_and_a_replaced_database_can_be_put_back() -> Outcome {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    drop(WorkspaceStore::open(&db)?);
    add(&db, 2)?;
    let two = back_up(&db, 5)?;
    let abandoned = two
        .path
        .with_file_name("auto-1-of-workspace.sqlite.partial");
    fs::File::create(&abandoned)?.set_modified(std::time::UNIX_EPOCH)?;
    add(&db, 1)?;
    back_up(&db, 5)?;
    assert!(!abandoned.exists());

    let aside = restore_backup(&db, &two.path)?;
    assert_eq!(count(&db)?, 2);
    let replaced = list_backups(&db)
        .into_iter()
        .find(|b| b.path == aside)
        .ok_or("the replaced database is not listed")?;
    assert_eq!(replaced.kind, BackupKind::Replaced);
    restore_backup(&db, &replaced.path)?;
    assert_eq!(count(&db)?, 3);

    // A backup of the older database file is not put over this one.
    let legacy = dir.path().join("workspace.db");
    drop(WorkspaceStore::open(&legacy)?);
    let other = back_up(&legacy, 5)?;
    let refused = restore_backup(&db, &other.path).map_err(|e| e.to_string());
    assert!(
        refused.as_ref().is_err_and(|e| e.contains("workspace.db")),
        "{refused:?}"
    );
    Ok(())
}

#[test]
fn a_restore_that_stopped_between_two_files_is_finished_by_running_it_again() -> Outcome {
    let dir = tempfile::tempdir()?;
    for name in domain::DATABASE_NAMES {
        let root = dir.path().join(format!("of-{name}"));
        fs::create_dir(&root)?;
        let db = root.join(name);
        drop(WorkspaceStore::open(&db)?);
        add(&db, 2)?;
        let two = back_up(&db, 5)?;
        add(&db, 1)?;
        // Stopped with the database moved aside and the new one not in its place.
        let aside = root.join("backups").join(format!("replaced-1-of-{name}"));
        fs::rename(&db, &aside)?;
        fs::write(root.join(format!("{name}.restoring")), b"half")?;

        let opened = domain::workspace_database(&root);
        assert_eq!(opened, db);
        let refused = WorkspaceStore::open(&opened)
            .map(drop)
            .map_err(|e| e.to_string())
            .err()
            .ok_or("opened")?;
        assert!(refused.contains("stopped half way"), "{refused}");
        assert!(!db.exists(), "an empty database took its place");

        restore_backup(&db, &two.path)?;
        drop(WorkspaceStore::open(&db)?);
        assert_eq!(count(&db)?, 2);
        assert_eq!(count(&aside)?, 3);
        assert!(!root.join(format!("{name}.restoring")).exists());
    }
    Ok(())
}

#[test]
fn salvage_of_a_folder_with_two_databases_copies_only_the_one_in_use() -> Outcome {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("old");
    fs::create_dir(&root)?;
    let [used, other] = domain::DATABASE_NAMES.map(|name| root.join(name));
    drop(WorkspaceStore::open(&used)?);
    add(&used, 2)?;
    drop(WorkspaceStore::open(&other)?);
    add(&other, 5)?;

    let into = dir.path().join("new");
    salvage_workspace(&root, &into)?;
    assert_eq!(count(&domain::workspace_database(&into))?, 2);
    assert_eq!(domain::other_database(&into.join("workspace.sqlite")), None);
    assert_eq!(count(&other)?, 5);
    Ok(())
}
