//! "This workspace's data stays local": what turns it on, and what cannot turn it off.

use std::error::Error;

use domain::{LetThroughEntry, ModelSend, SendOutcome, SentRefs, WorkspaceStore};
use rusqlite::Connection;

type TestResult = Result<(), Box<dyn Error>>;

const STORED: &str = "INSERT INTO workspace_kv (key, value, updated_at_ms) VALUES \
    ('data_local_only', ?1, 1) ON CONFLICT(key) DO UPDATE SET value = excluded.value";

#[test]
fn only_a_person_turns_it_off_and_what_is_let_through_stays_with_them() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    assert!(!store.local_only().on);

    store.set_local_only(true)?;
    store.let_through(&LetThroughEntry::Host("gpu.lan:8000".into()), true)?;
    // As a restore or an import over the workspace would leave it.
    Connection::open(&db)?.execute(STORED, ["off"])?;
    let switch = store.local_only();
    assert!(switch.on);
    assert!(switch.allowed.hosts.contains("gpu.lan:8000"));

    // The same database somewhere else: on, with nobody's hosts.
    let copy = dir.path().join("copy.sqlite");
    Connection::open(&db)?.execute(STORED, ["on"])?;
    Connection::open(&db)?.execute("VACUUM INTO ?1", [copy.to_string_lossy()])?;
    let elsewhere = WorkspaceStore::open(&copy)?.local_only();
    assert!(elsewhere.on);
    assert!(elsewhere.allowed.hosts.is_empty() && !elsewhere.allowed.outside_agents);

    store.set_local_only(false)?;
    assert!(!store.local_only().on);
    Ok(())
}

#[test]
fn the_record_of_sends_takes_rows_and_gives_none_back() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    let send = ModelSend {
        id: 0,
        at_ms: 0,
        outcome: SendOutcome::Attempted,
        reason: String::new(),
        feature: "agent".into(),
        run: "r".into(),
        provider: "ollama".into(),
        host: "127.0.0.1:11434".into(),
        address: String::new(),
        model: "llama".into(),
        bytes: 2,
        sha256: "00".into(),
        refs: SentRefs {
            history_ids: [7].into(),
            ..SentRefs::default()
        },
        local_only: false,
    };
    store.record_model_send(&send)?;
    let other = Connection::open(&db)?;
    assert!(other.execute("DELETE FROM model_sends", []).is_err());
    assert!(
        other
            .execute("UPDATE model_sends SET host = 'x'", [])
            .is_err()
    );
    // Purging History names what left; it does not forget it.
    let blobs = domain::blobs::BlobStore::open(dir.path().join("blobs"))?;
    store.purge_all_traffic(&blobs)?;
    let rows = store.model_sends(10, false)?;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].refs.history_ids.contains(&7));
    Ok(())
}
