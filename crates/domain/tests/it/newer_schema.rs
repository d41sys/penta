//! A workspace written by a newer Penta is left as it is.

use domain::store::WorkspaceStore;
use rusqlite::Connection;

#[test]
fn a_newer_workspace_is_refused_with_both_versions_and_nothing_is_written()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.db");
    drop(WorkspaceStore::open(&db)?);
    {
        let newer = Connection::open(&db)?;
        newer.execute_batch(
            "INSERT INTO schema_migrations (name, checksum, applied_at_ms)
             VALUES ('9001_from_the_future', 'x', 0);
             PRAGMA journal_mode = DELETE;",
        )?;
    }
    let before = std::fs::read(&db)?;

    for opened in [
        WorkspaceStore::open(&db),
        WorkspaceStore::open_read_only(&db),
    ] {
        let message = opened.err().ok_or("opened a newer workspace")?.to_string();
        assert!(message.contains("schema 9001"), "{message}");
        assert!(message.contains(env!("CARGO_PKG_VERSION")), "{message}");
        assert!(message.contains("newer Penta"), "{message}");
    }
    assert_eq!(std::fs::read(&db)?, before);
    Ok(())
}
