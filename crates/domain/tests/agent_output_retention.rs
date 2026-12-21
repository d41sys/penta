//! Handles to the agent's spilled output are kept for a while, not for ever.

use domain::{BlobStore, WorkspaceStore};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn hash(n: usize) -> String {
    format!("{n:064x}")
}

#[test]
fn old_and_surplus_handles_are_forgotten_and_the_rest_stay_referenced()
-> Result<(), Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    let now = 100 * DAY_MS;
    store.keep_agent_output(&hash(1), now - 8 * DAY_MS)?;
    store.keep_agent_output(&hash(2), now - 6 * DAY_MS)?;
    assert_eq!(store.prune_agent_outputs(now)?, 1);
    let kept = store.referenced_blob_hashes()?;
    assert!(!kept.contains(&hash(1)) && kept.contains(&hash(2)));

    // Past 2000 handles only the newest 2000 stay.
    for n in 10..2013 {
        store.keep_agent_output(&hash(n), now - 1000 + i64::try_from(n)?)?;
    }
    store.prune_agent_outputs(now)?;
    let kept = store.referenced_blob_hashes()?;
    assert_eq!(kept.len(), 2000);
    assert!(kept.contains(&hash(2012)) && !kept.contains(&hash(2)) && !kept.contains(&hash(10)));
    Ok(())
}

#[test]
fn a_deletion_prunes_and_removes_the_blob_of_a_forgotten_handle()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("penta-retention-{}", std::process::id()));
    let blobs = BlobStore::open(&dir)?;
    let store = WorkspaceStore::open_in_memory()?;
    let pin = domain::blobs::pin();
    let h = blobs.put(b"spilled output", &pin)?;
    drop(pin);
    store.keep_agent_output(&h, 1)?;
    assert!(store.referenced_blob_hashes()?.contains(&h));

    // Any deletion (here of nothing) runs the clean-up.
    store.delete_traffic(&[], &blobs)?;
    assert!(!store.referenced_blob_hashes()?.contains(&h));
    // The blob itself goes once it is past the write grace; here it is queued for that.
    assert!(store.queued_blob_removals()?.iter().any(|q| q == &h) || blobs.get(&h).is_err());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
