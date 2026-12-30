//! Several processes writing one database at once. Each writer is this test binary started again,
//! running the same test with [`ROLE`] set.

use std::error::Error;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use domain::{
    FindingEvidenceRecord, FindingRecord, ProtectionAuditRow, TrafficRecord, VerdictSource,
    WorkspaceStore,
};

type TestResult = Result<(), Box<dyn Error>>;

const ROLE: &str = "PENTA_TEST_WRITER";
const DIR: &str = "PENTA_TEST_WRITER_DIR";
const WRITERS: usize = 3;
const DEADLINE: Duration = Duration::from_secs(60);

/// The writer this process is, and the folder the writers share; `None` in the test itself.
fn role() -> Option<(usize, std::path::PathBuf)> {
    let number = std::env::var(ROLE).ok()?.parse().ok()?;
    Some((number, std::env::var_os(DIR)?.into()))
}

/// Whether `path` appeared within `wait`.
fn appeared(path: &Path, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    while !path.exists() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// Say that this writer is ready and wait until all of them are.
fn meet(dir: &Path, number: usize) -> TestResult {
    std::fs::write(dir.join(format!("ready-{number}")), "")?;
    for other in 0..WRITERS {
        if !appeared(&dir.join(format!("ready-{other}")), DEADLINE) {
            return Err(format!("writer {other} never came").into());
        }
    }
    Ok(())
}

struct Writers(Vec<Child>);

impl Drop for Writers {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Run `test` of this module in [`WRITERS`] processes and wait for all to succeed.
fn run_writers(test: &str, dir: &Path) -> TestResult {
    let module = module_path!()
        .split_once("::")
        .map_or(module_path!(), |(_, rest)| rest);
    let mut writers = Writers(Vec::new());
    for number in 0..WRITERS {
        let log = std::fs::File::create(dir.join(format!("log-{number}")))?;
        writers.0.push(
            Command::new(std::env::current_exe()?)
                .args([&format!("{module}::{test}"), "--exact", "--nocapture"])
                .env(ROLE, number.to_string())
                .env(DIR, dir)
                .stdout(log.try_clone()?)
                .stderr(log)
                .stdin(Stdio::null())
                .spawn()?,
        );
    }
    let deadline = Instant::now() + DEADLINE;
    let mut failed = String::new();
    for (number, child) in writers.0.iter_mut().enumerate() {
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() > deadline {
                return Err(format!("writer {number} did not end").into());
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        if !status.success() {
            failed += &std::fs::read_to_string(dir.join(format!("log-{number}")))?;
        }
    }
    assert!(failed.is_empty(), "{failed}");
    Ok(())
}

fn row_after(last: Option<&ProtectionAuditRow>, writer: usize) -> ProtectionAuditRow {
    let (seq, prev_hash) = last.map_or((1, "start".to_string()), |last| {
        (last.seq + 1, last.entry_hash.clone())
    });
    ProtectionAuditRow {
        seq,
        timestamp_ms: seq,
        actor: format!("writer-{writer}"),
        action: "a".to_string(),
        resource: "r".to_string(),
        decision: "d".to_string(),
        detail: String::new(),
        entry_hash: format!("after-{prev_hash:.20}-{seq}-by-{writer}"),
        prev_hash,
    }
}

#[test]
fn the_protection_audit_chain_holds_when_three_processes_append_at_once() -> TestResult {
    const EACH: usize = 30;
    if let Some((number, dir)) = role() {
        let store = WorkspaceStore::open(dir.join("db.sqlite"))?;
        meet(&dir, number)?;
        let reading = dir.join("reading");
        if number == 0 {
            // Hold the place between reading the last row and writing the next, and give the
            // others time to get in between. A store that keeps them out makes this time out.
            store.append_protection_audit_row(|last| {
                let row = row_after(last, number);
                let _ = std::fs::write(&reading, "");
                let until = Instant::now() + Duration::from_secs(1);
                for other in 1..WRITERS {
                    appeared(
                        &dir.join(format!("appended-{other}")),
                        until.saturating_duration_since(Instant::now()),
                    );
                }
                row
            })?;
        } else {
            assert!(appeared(&reading, DEADLINE));
            store.append_protection_audit_row(|last| row_after(last, number))?;
            std::fs::write(dir.join(format!("appended-{number}")), "")?;
        }
        for _ in 0..EACH {
            store.append_protection_audit_row(|last| row_after(last, number))?;
        }
        return Ok(());
    }

    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("db.sqlite"))?;
    run_writers(
        "the_protection_audit_chain_holds_when_three_processes_append_at_once",
        dir.path(),
    )?;
    let rows = store.list_protection_audit_rows(1000)?;
    assert_eq!(rows.len(), WRITERS * (EACH + 1));
    let mut prev = "start".to_string();
    for (at, row) in rows.iter().enumerate() {
        assert_eq!(row.seq, i64::try_from(at)? + 1);
        assert_eq!(row.prev_hash, prev, "the chain forks at {}", row.seq);
        prev.clone_from(&row.entry_hash);
    }
    Ok(())
}

/// A write that reads first must wait its turn, not fail because another process committed in
/// between.
#[test]
fn writes_that_read_first_wait_for_other_processes_instead_of_failing() -> TestResult {
    const EACH: usize = 300;
    if let Some((number, dir)) = role() {
        let store = WorkspaceStore::open(dir.join("db.sqlite"))?;
        let traffic_id = store.traffic_ids()?[0];
        meet(&dir, number)?;
        for n in 0..EACH {
            store.patch_traffic_annotations(
                &[traffic_id],
                &serde_json::from_value(serde_json::json!({ "note": format!("{number}-{n}") }))?,
                1,
            )?;
            store.bind_finding_evidence(&FindingEvidenceRecord {
                id: 0,
                finding_id: "f".to_string(),
                traffic_id,
                poe_level: "L1".to_string(),
                note: format!("{number}-{n}"),
                created_at_ms: 1,
            })?;
        }
        return Ok(());
    }

    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("db.sqlite"))?;
    let traffic_id = store.record_traffic(&TrafficRecord {
        method: "GET".to_string(),
        host: "a.test".to_string(),
        path: "/".to_string(),
        status_code: 200,
        request_headers_json: "[]".to_string(),
        response_headers_json: "[]".to_string(),
        ..TrafficRecord::default()
    })?;
    store.upsert_finding_dedup_with_fingerprint(
        &FindingRecord {
            id: "f".to_string(),
            title: "t".to_string(),
            severity: "low".to_string(),
            vuln_class: "CWE-200".to_string(),
            status: "candidate".to_string(),
            asset_id: None,
            traffic_id: Some(traffic_id),
            summary: "s".to_string(),
            poc_script: None,
            created_at_ms: 1,
        },
        "fp",
        VerdictSource::Agent,
    )?;
    run_writers(
        "writes_that_read_first_wait_for_other_processes_instead_of_failing",
        dir.path(),
    )?;
    assert_eq!(
        store.list_finding_evidence(Some("f"))?.len(),
        WRITERS * EACH
    );
    Ok(())
}
