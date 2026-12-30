//! `penta-cli storage backup | backups | restore | salvage`, and the periodic backup of a
//! workspace the proxy holds open.

use std::path::{Path, PathBuf};
use std::time::Duration;

use domain::{
    BackupOutcome, WorkspaceStore, back_up, back_up_if_due, list_backups, restore_backup,
    salvage_workspace, workspace_database,
};

/// How often the settings are asked whether a backup is due.
const EVERY: Duration = Duration::from_secs(60);

/// The databases of the workspace: an older one has `workspace.db`, and the commands that
/// open `workspace.sqlite` may have made that one beside it.
fn databases(workspace: &Path) -> Vec<PathBuf> {
    [
        workspace.join("workspace.db"),
        domain::WorkspaceLayout::from_root(workspace).db_file,
    ]
    .into_iter()
    .filter(|db| db.is_file())
    .collect()
}

fn existing(workspace: &Path) -> Result<Vec<PathBuf>, String> {
    let found = databases(workspace);
    if found.is_empty() {
        Err(format!(
            "no workspace database at {}",
            workspace_database(workspace).display()
        ))
    } else {
        Ok(found)
    }
}

pub fn now(workspace: &Path) -> Result<(), String> {
    for db in existing(workspace)? {
        // Settings that cannot be read say nothing about how many to keep: prune none.
        let keep = WorkspaceStore::open_read_only(&db)
            .and_then(|store| store.backup_settings())
            .map_or(u32::MAX, |s| s.keep);
        let backup = back_up(&db, keep).map_err(|e| e.to_string())?;
        println!("Backed up to {}", backup.path.display());
    }
    Ok(())
}

pub fn list(workspace: &Path) -> Result<(), String> {
    let mut backups: Vec<_> = existing(workspace)?
        .iter()
        .flat_map(|db| list_backups(db))
        .collect();
    backups.sort_by_key(|b| std::cmp::Reverse(b.taken_ms));
    if backups.is_empty() {
        println!("No backups yet.");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0));
    for backup in backups {
        println!(
            "{}\t{} minute(s) ago\t{} bytes",
            backup.name(),
            (now - backup.taken_ms) / 60_000,
            backup.bytes
        );
    }
    Ok(())
}

pub fn restore(workspace: &Path, from: &str) -> Result<(), String> {
    // The database may be gone, which is a reason to restore it.
    let mut databases = databases(workspace);
    databases.push(workspace_database(workspace));
    let (db, backup) = databases
        .into_iter()
        .chain([workspace.join("workspace.db")])
        .find_map(|db| {
            let backup = list_backups(&db).into_iter().find(|b| b.name() == from)?;
            Some((db, backup))
        })
        .ok_or_else(|| {
            format!("there is no backup '{from}': `penta-cli storage backups` lists them")
        })?;
    let replaced = restore_backup(&db, &backup.path).map_err(|e| e.to_string())?;
    println!(
        "Restored {from}. The database it replaced is kept at {}",
        replaced.display()
    );
    println!("Bodies purged since the backup was taken stay deleted.");
    Ok(())
}

pub fn salvage(workspace: &Path, into: &Path) -> Result<(), String> {
    let report = salvage_workspace(workspace, into).map_err(|e| e.to_string())?;
    println!("Copied {} row(s) into {}", report.rows, into.display());
    if report.damaged.is_empty() {
        println!("Every row was read.");
    } else {
        println!("Some rows are lost from: {}", report.damaged.join(", "));
    }
    Ok(())
}

/// Back the workspace up as its settings ask, until the returned task is aborted.
pub fn watch(store: WorkspaceStore, db: PathBuf) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut said = String::new();
        let mut tick = tokio::time::interval(EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let (store, db) = (store.clone(), db.clone());
            let outcome =
                tokio::task::spawn_blocking(move || back_up_if_due(&db, store.backup_settings()?))
                    .await;
            let trouble = match outcome {
                Ok(Ok(BackupOutcome::NoSpace { free, need })) => format!(
                    "no backup: {} MiB are free and {} MiB are needed",
                    free >> 20,
                    need >> 20
                ),
                Ok(Err(e)) => format!("no backup: {e}"),
                _ => String::new(),
            };
            if !trouble.is_empty() && trouble != said {
                eprintln!("WARNING: {trouble}");
            }
            said = trouble;
        }
    })
}
