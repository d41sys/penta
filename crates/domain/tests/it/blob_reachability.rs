//! The observation blobs a proof manifest names stay as long as the manifest is referenced.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use domain::{
    BlobStore, FindingRecord, PocReplayRecord, TrafficRecord, WorkspaceStore,
    export_workspace_archive, init_workspace, restore_workspace_archive, verify_workspace_archive,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Proof {
    dir: PathBuf,
    store: WorkspaceStore,
    blobs: BlobStore,
    manifest: String,
    observations: [String; 3],
}

fn age(dir: &Path, hash: &str) -> std::io::Result<()> {
    fs::File::open(dir.join("blobs").join(&hash[..2]).join(hash))?
        .set_modified(SystemTime::now() - Duration::from_secs(3600))
}

/// A workspace holding one verified finding whose replay names a manifest of three
/// observations, all written long ago.
fn proof(tag: &str) -> Result<Proof, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("penta-proofblob-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let layout = init_workspace(&dir, tag, &[])?;
    let store = WorkspaceStore::open(&layout.db_file)?;
    let blobs = BlobStore::open(&layout.blobs_dir)?;
    let pin = domain::blobs::pin();
    let observations = [
        blobs.put(b"{\"status\":200,\"n\":1}", &pin)?,
        blobs.put(b"{\"status\":404,\"n\":2}", &pin)?,
        blobs.put(b"{\"status\":200,\"n\":3}", &pin)?,
    ];
    let [attack, control, replay] = &observations;
    let manifest = blobs.put(
        format!("{{\"attack\":\"{attack}\",\"control\":\"{control}\",\"replay\":\"{replay}\"}}")
            .as_bytes(),
        &pin,
    )?;
    store.upsert_finding(
        &FindingRecord {
            id: "F-1".to_string(),
            title: "XSS".to_string(),
            severity: "medium".to_string(),
            vuln_class: "CWE-79".to_string(),
            status: "verified".to_string(),
            asset_id: None,
            traffic_id: None,
            summary: String::new(),
            poc_script: None,
            created_at_ms: 1,
        },
        domain::VerdictSource::Scan,
    )?;
    store.record_poc_replay(&PocReplayRecord {
        id: 0,
        finding_id: "F-1".to_string(),
        timestamp_ms: 1,
        passed: true,
        exit_code: 0,
        evidence_blob_hash: Some(manifest.clone()),
    })?;
    drop(pin);
    for hash in observations.iter().chain([&manifest]) {
        age(&dir, hash)?;
    }
    Ok(Proof {
        dir,
        store,
        blobs,
        manifest,
        observations,
    })
}

#[test]
fn a_queued_removal_keeps_the_blobs_a_proof_manifest_names() -> TestResult {
    let p = proof("queued")?;
    p.store.discard_blobs(&p.observations, &p.blobs)?;
    for hash in &p.observations {
        p.blobs.get(hash)?;
    }
    assert!(p.store.queued_blob_removals()?.is_empty());
    fs::remove_dir_all(p.dir)?;
    Ok(())
}

#[test]
fn ordinary_gc_keeps_the_observations_and_reclaims_an_unreferenced_blob() -> TestResult {
    let p = proof("gc")?;
    let orphan = p.blobs.put(b"named by nothing", &domain::blobs::pin())?;
    age(&p.dir, &orphan)?;
    let gate = domain::blobs::removal_gate();
    let referenced = p.store.referenced_blob_hashes(&p.blobs)?;
    let report = p.blobs.gc_unreferenced(&referenced, gate.release())?;
    assert_eq!(report.files_removed, 1);
    assert!(p.blobs.get(&orphan).is_err(), "the orphan stayed");
    for hash in p.observations.iter().chain([&p.manifest]) {
        p.blobs.get(hash)?;
    }
    fs::remove_dir_all(p.dir)?;
    Ok(())
}

#[test]
fn archive_export_verify_restore_carries_the_observations() -> TestResult {
    let p = proof("archive")?;
    drop(p.store);
    let archive = p.dir.with_extension("tar.gz");
    export_workspace_archive(&p.dir, &archive, 1)?;
    let report = verify_workspace_archive(&archive)?;
    for hash in p.observations.iter().chain([&p.manifest]) {
        let rel = format!("blobs/{}/{hash}", &hash[..2]);
        assert!(report.verified_files.contains(&rel), "missing {rel}");
    }
    let dest = p.dir.with_extension("restored");
    let _ = fs::remove_dir_all(&dest);
    restore_workspace_archive(&archive, &dest)?;
    let restored = BlobStore::open(dest.join("blobs"))?;
    for hash in &p.observations {
        restored.get(hash)?;
    }
    fs::remove_dir_all(&dest)?;
    fs::remove_file(archive)?;
    fs::remove_dir_all(p.dir)?;
    Ok(())
}

/// Emptying the history of a workspace whose proof manifest is missing or damaged removes
/// nothing, and says what to do.
#[test]
fn an_unreadable_proof_manifest_stops_a_purge_before_anything_is_deleted() -> TestResult {
    for damaged in [false, true] {
        let p = proof(if damaged {
            "purge-damaged"
        } else {
            "purge-missing"
        })?;
        let body = p.blobs.put(b"a captured body", &domain::blobs::pin())?;
        let id = p.store.record_traffic(&TrafficRecord {
            method: "GET".to_string(),
            host: "a.test".to_string(),
            path: "/".to_string(),
            response_blob_hash: Some(body),
            ..TrafficRecord::default()
        })?;
        let manifest = p.dir.join("blobs").join(&p.manifest[..2]).join(&p.manifest);
        if damaged {
            fs::write(&manifest, b"{}")?;
        } else {
            fs::remove_file(&manifest)?;
        }
        let err = p
            .store
            .purge_all_traffic(&p.blobs)
            .err()
            .ok_or("the purge succeeded")?
            .to_string();
        assert!(
            err.contains(&p.manifest)
                && err.contains("F-1")
                && err.contains("nothing was removed")
                && err.contains("delete the finding"),
            "{err}"
        );
        assert!(p.store.get_traffic_by_id(id)?.is_some(), "the row went");
        // The way out the message names.
        p.store.delete_findings(&["F-1".to_string()])?;
        assert_eq!(p.store.purge_all_traffic(&p.blobs)?.deleted, 1);
        fs::remove_dir_all(p.dir)?;
    }
    Ok(())
}

#[test]
fn bodies_only_the_other_database_of_the_folder_names_stay() -> TestResult {
    let Proof {
        dir,
        store,
        blobs,
        manifest,
        observations,
    } = proof("two-databases")?;
    drop(store);
    let used = WorkspaceStore::open(dir.join("workspace.db"))?;
    let orphan = blobs.put(b"named by neither", &domain::blobs::pin())?;
    age(&dir, &orphan)?;

    used.discard_blobs(&observations, &blobs)?;
    let referenced = used.referenced_blob_hashes(&blobs)?;
    for hash in observations.iter().chain([&manifest]) {
        blobs.get(hash)?;
        assert!(referenced.contains(hash));
    }
    assert!(!referenced.contains(&orphan));

    // What the other one names cannot be known: nothing goes.
    fs::write(dir.join("workspace.sqlite"), [b'x'; 8192])?;
    let refused = used
        .referenced_blob_hashes(&blobs)
        .map(drop)
        .map_err(|e| e.to_string());
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.contains("workspace.sqlite") && e.contains("nothing was removed")),
        "{refused:?}"
    );
    assert!(used.discard_blobs(&observations, &blobs).is_err());
    for hash in &observations {
        blobs.get(hash)?;
    }
    drop(used);
    fs::remove_dir_all(dir)?;
    Ok(())
}
