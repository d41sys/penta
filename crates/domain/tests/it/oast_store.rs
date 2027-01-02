//! Payloads handed out, the requests that carried them and the callbacks they caused.

use domain::{
    MAX_OAST_KEPT, OastCallbackRecord, OastCount, OastPayload, OastWritten, TrafficRecord,
    TrafficTool, WorkspaceStore,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FIRST: &str = "aaaaaaaaaaaaaaaaaaa1";
const SECOND: &str = "bbbbbbbbbbbbbbbbbbb2";

fn payload(id: &str, run: &str) -> OastPayload {
    OastPayload {
        id: id.to_string(),
        created_at_ms: 1,
        server: String::new(),
        run: run.to_string(),
        probe_json: String::new(),
        settled: false,
    }
}

/// Callbacks to any payload that were only counted since the list was cleared.
fn dropped(store: &WorkspaceStore) -> Result<u64, Box<dyn std::error::Error>> {
    Ok(store.oast_dropped_since_clear()?.values().sum())
}

fn callback(token: &str, path: &str) -> OastCallbackRecord {
    OastCallbackRecord {
        id: 0,
        token: token.to_string(),
        label: String::new(),
        method: "GET".to_string(),
        path: path.to_string(),
        headers_json: "[]".to_string(),
        body_preview: String::new(),
        remote_addr: "192.0.2.7:4000".to_string(),
        timestamp_ms: 9,
    }
}

fn send(
    store: &WorkspaceStore,
    tool: TrafficTool,
    path: &str,
    headers: &str,
    body: &str,
) -> Result<i64, Box<dyn std::error::Error>> {
    Ok(store.record_traffic_with_fts(
        &TrafficRecord {
            method: "POST".to_string(),
            host: "app.test".to_string(),
            path: path.to_string(),
            tool,
            request_headers_json: headers.to_string(),
            ..TrafficRecord::default()
        },
        body,
        "",
    )?)
}

#[test]
fn a_callback_is_tied_to_every_request_that_carried_its_payload() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    // Sent before it was handed out: nobody can have meant the payload.
    send(
        &store,
        TrafficTool::Repeater,
        &format!("/early?u={FIRST}"),
        "[]",
        "",
    )?;
    store.add_oast_payloads(&[payload(FIRST, ""), payload(SECOND, "")])?;

    // Encoded slashes run into the id, and case is not kept everywhere.
    let in_query = send(
        &store,
        TrafficTool::Repeater,
        &format!("/fetch?u=http%3A%2F%2F127.0.0.1%2Fcb%2F{FIRST}"),
        "[]",
        "",
    )?;
    let in_header = send(
        &store,
        TrafficTool::Agent,
        "/",
        &format!(
            r#"[["Referer","http://{}.cb.test/"]]"#,
            FIRST.to_uppercase()
        ),
        "",
    )?;
    let in_body = send(
        &store,
        TrafficTool::Scanner,
        "/",
        "[]",
        &format!("name=x&url=//{SECOND}.cb.test"),
    )?;
    send(&store, TrafficTool::Proxy, "/fetch?u=other", "[]", "")?;

    let carried = |id: &str| -> Result<Vec<(i64, TrafficTool)>, domain::StoreError> {
        Ok(store
            .oast_attempts(&[id])?
            .into_iter()
            .map(|sent| (sent.traffic_id, sent.tool))
            .collect())
    };
    assert_eq!(
        carried(FIRST)?,
        [
            (in_header, TrafficTool::Agent),
            (in_query, TrafficTool::Repeater)
        ]
    );
    assert_eq!(carried(SECOND)?, [(in_body, TrafficTool::Scanner)]);

    let id = store
        .record_oast_callback(&callback("x", &format!("/cb/{SECOND}/a")))?
        .id()
        .ok_or("not kept")?;
    assert_eq!(
        store
            .oast_hit(id)?
            .and_then(|hit| hit.payload_id)
            .as_deref(),
        Some(SECOND)
    );
    Ok(())
}

#[test]
fn a_callback_with_an_id_nobody_was_given_is_unknown() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    store.add_oast_payloads(&[payload(FIRST, "")])?;
    // One character off a payload's id.
    let near = format!("{}9", &FIRST[..19]);
    let id = store
        .record_oast_callback(&callback(&near, &format!("/cb/{near}")))?
        .id()
        .ok_or("not kept")?;
    assert_eq!(store.oast_hit(id)?.ok_or("gone")?.payload_id, None);

    store.forget_oast_payloads()?;
    let id = store
        .record_oast_callback(&callback(FIRST, "/"))?
        .id()
        .ok_or("not kept")?;
    assert_eq!(store.oast_hit(id)?.ok_or("gone")?.payload_id, None);
    Ok(())
}

/// A salvaged workspace may lack the row they are counted in.
#[test]
fn callbacks_to_no_payload_are_counted_when_their_row_is_gone() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("workspace.sqlite3");
    let store = WorkspaceStore::open(&path)?;
    rusqlite::Connection::open(&path)?.execute("DELETE FROM oast_payloads", [])?;
    for _ in 0..MAX_OAST_KEPT + 2 {
        store.record_oast_callback(&callback("x", "/"))?;
    }
    store.write_oast_drops()?;
    drop(store);
    let again = WorkspaceStore::open(&path)?;
    assert_eq!(dropped(&again)?, 2);
    assert_eq!(again.oast_payload("")?, None);
    Ok(())
}

/// Anyone can send ids that were never handed out.
#[test]
fn callbacks_with_ids_nobody_was_given_share_one_limit() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    store.add_oast_payloads(&[payload(FIRST, "")])?;
    let call = |n: usize| callback(&format!("{n:020}"), &format!("/cb/{n:020}"));
    for n in 0..MAX_OAST_KEPT + 30 {
        let written = store.record_oast_callback_once(&call(n), &format!("call {n}"))?;
        assert_eq!(written.id().is_some(), n < MAX_OAST_KEPT, "{n}");
    }
    assert_eq!(
        store.record_oast_callback_once(&call(0), "call 0")?,
        OastWritten::Repeat
    );
    assert_eq!(store.count_oast_callbacks(0)?, MAX_OAST_KEPT);
    assert_eq!(dropped(&store)?, 30);
    let listed = store.list_oast_payloads(10)?;
    assert_eq!(listed.len(), 1, "what counts them is no payload");

    let late = OastCallbackRecord {
        timestamp_ms: 9 + 60 * 60 * 1000,
        ..call(1)
    };
    let quiet = |written| {
        matches!(
            written,
            OastWritten::Dropped {
                after_quiet: true,
                ..
            }
        )
    };
    assert!(quiet(store.record_oast_callback(&late)?));
    assert!(!quiet(store.record_oast_callback(&late)?));

    // A payload has its own room, and so have they once its list is forgotten and cleared.
    assert!(
        store
            .record_oast_callback(&callback(FIRST, "/"))?
            .id()
            .is_some()
    );
    store.forget_oast_payloads()?;
    store.record_oast_callback(&call(2))?;
    assert_eq!(dropped(&store)?, 33);
    let newest = store.list_oast_hits(0, 1)?[0].callback.id;
    store.set_kv(
        domain::COLLABORATOR_SETTINGS_KEY,
        &format!(r#"{{"cleared_through_id":{newest}}}"#),
        1,
    )?;
    store.clear_oast_drops(&store.oast_dropped_since_clear()?)?;
    assert!(store.record_oast_callback(&call(3))?.id().is_some());
    assert_eq!(dropped(&store)?, 0);
    Ok(())
}

#[test]
fn a_callback_told_twice_is_kept_once() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let told = callback(FIRST, "/");
    assert!(
        store
            .record_oast_callback_once(&told, "one")?
            .id()
            .is_some()
    );
    assert_eq!(
        store.record_oast_callback_once(&told, "one")?,
        OastWritten::Repeat
    );
    assert!(
        store
            .record_oast_callback_once(&told, "two")?
            .id()
            .is_some()
    );
    // This computer's listeners saw each of theirs themselves.
    store.record_oast_callback(&told)?;
    store.record_oast_callback(&told)?;
    assert_eq!(store.count_oast_callbacks(0)?, 4);
    Ok(())
}

/// Whoever has a payload can call it without end.
#[test]
fn a_flood_costs_few_rows_and_writes_and_not_the_callback_that_proves() -> TestResult {
    const PAST: usize = 2_000;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("workspace.sqlite3");
    let store = WorkspaceStore::open(&path)?;
    store.add_oast_payloads(&[payload(FIRST, ""), payload(SECOND, "")])?;
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch(
        "CREATE TABLE writes (n INTEGER);
         CREATE TRIGGER counted AFTER UPDATE OF dropped ON oast_payloads
         BEGIN INSERT INTO writes VALUES (1); END;",
    )?;

    // It only repeats the id, as often as it likes.
    let mut mention = callback("x", "/other");
    mention.body_preview = format!("seen: {FIRST}");
    for _ in 0..MAX_OAST_KEPT + 50 {
        store.record_oast_callback(&mention)?;
    }
    assert_eq!(store.first_oast_hit(FIRST)?, None);
    let proof = store
        .record_oast_callback(&callback(FIRST, "/first"))?
        .id()
        .ok_or("the first is not kept")?;

    for at in 0..PAST + MAX_OAST_KEPT - 51 {
        let mut call = callback(FIRST, "/again");
        call.timestamp_ms = 10 + i64::try_from(at)?;
        store.record_oast_callback_once(&call, &format!("call {at}"))?;
    }
    let first = store.first_oast_hit(FIRST)?.ok_or("the first is gone")?;
    assert_eq!(first.callback.id, proof);
    assert_eq!(store.count_oast_callbacks(0)?, 2 * MAX_OAST_KEPT);
    let all = count(&store)?;
    assert_eq!((all.kept, all.dropped), (400, 2_000));
    assert_eq!(all.last_ms, Some(10 + 2_148), "one that is not kept counts");
    let writes: i64 = db.query_row("SELECT COUNT(*) FROM writes", [], |row| row.get(0))?;
    assert!(writes < 80, "{writes} writes");
    // One that is kept and told again is no other callback.
    assert_eq!(
        store.record_oast_callback_once(&callback(FIRST, "/again"), "call 0")?,
        OastWritten::Repeat
    );
    // The other payload has room of its own.
    assert!(
        store
            .record_oast_callback(&callback(SECOND, "/"))?
            .id()
            .is_some()
    );

    db.execute_batch("DROP TRIGGER counted; DROP TABLE writes;")?;
    let after_a_crash = count(&WorkspaceStore::open(&path)?)?.dropped;
    assert!((1_700..=2_000).contains(&after_a_crash), "{after_a_crash}");
    store.write_oast_drops()?;
    assert!(!store.write_oast_drops()?, "nothing is left to write");
    drop(store);
    assert_eq!(count(&WorkspaceStore::open(&path)?)?, all);
    Ok(())
}

/// Fill what is kept of FIRST with callbacks of time 9.
fn fill(store: &WorkspaceStore) -> TestResult {
    store.add_oast_payloads(&[payload(FIRST, "")])?;
    for _ in 0..MAX_OAST_KEPT {
        store.record_oast_callback(&callback(FIRST, "/"))?;
    }
    Ok(())
}

fn count(store: &WorkspaceStore) -> Result<OastCount, Box<dyn std::error::Error>> {
    Ok(*store.oast_counts(&[FIRST])?.get(FIRST).ok_or("gone")?)
}

/// Also of a payload that had none when the list was shown, and written down or not.
#[test]
fn what_was_counted_after_the_list_was_shown_is_not_cleared() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    fill(&store)?;
    store.record_oast_callback(&callback(FIRST, "/"))?;
    let shown = store.oast_dropped_since_clear()?;
    store.write_oast_drops()?;
    store.record_oast_callback(&callback(FIRST, "/"))?;
    for _ in 0..MAX_OAST_KEPT + 1 {
        store.record_oast_callback(&callback("x", "/"))?;
    }
    store.clear_oast_drops(&shown)?;
    let left = store.oast_dropped_since_clear()?;
    assert_eq!((left.len(), left[FIRST], left[""]), (2, 1, 1));
    Ok(())
}

#[test]
fn clearing_the_list_gives_a_payload_its_room_again() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    fill(&store)?;
    let first = store.first_oast_hit(FIRST)?;
    for _ in 0..3 {
        store.record_oast_callback(&callback(FIRST, "/"))?;
    }
    assert_eq!(dropped(&store)?, 3);
    let newest = store.list_oast_hits(0, 1)?[0].callback.id;
    store.set_kv(
        domain::COLLABORATOR_SETTINGS_KEY,
        &format!(r#"{{"cleared_through_id":{newest}}}"#),
        1,
    )?;
    store.clear_oast_drops(&store.oast_dropped_since_clear()?)?;
    for _ in 0..MAX_OAST_KEPT {
        let written = store.record_oast_callback(&callback(FIRST, "/"))?;
        assert!(written.id().is_some_and(|id| id > newest), "{written:?}");
    }
    assert_eq!(dropped(&store)?, 0);
    store.record_oast_callback(&callback(FIRST, "/"))?;
    assert_eq!(dropped(&store)?, 1);
    let all = count(&store)?;
    assert_eq!(
        (all.kept, all.dropped, all.dropped_since_clear),
        (400, 4, 1)
    );
    assert_eq!(store.first_oast_hit(FIRST)?, first, "what proves is kept");

    // Somebody else's workspace may say that what is still to come is cleared.
    store.set_kv(
        domain::COLLABORATOR_SETTINGS_KEY,
        r#"{"cleared_through_id":9000000000000000000}"#,
        1,
    )?;
    assert_eq!(
        store.record_oast_callback(&callback(FIRST, "/"))?.id(),
        None
    );
    store.forget_oast_payloads()?;
    assert_eq!(dropped(&store)?, 0);
    Ok(())
}

#[test]
fn a_full_payload_called_after_a_quiet_time_is_told_of_once() -> TestResult {
    const HOUR: i64 = 60 * 60 * 1000;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("workspace.sqlite3");
    let store = WorkspaceStore::open(&path)?;
    fill(&store)?;
    let told = |store: &WorkspaceStore, at| -> Result<bool, domain::StoreError> {
        let mut call = callback(FIRST, "/");
        call.timestamp_ms = 9 + at;
        Ok(matches!(
            store.record_oast_callback(&call)?,
            OastWritten::Dropped {
                after_quiet: true,
                ..
            }
        ))
    };
    // So many that one more is not written down for its number.
    for _ in 0..100 {
        assert!(!told(&store, 0)?);
    }
    store.write_oast_drops()?;
    assert!(!told(&store, HOUR - 1)?, "the last was within the hour");
    assert!(told(&store, 2 * HOUR)?);
    assert!(!told(&store, 2 * HOUR + 1)?);
    drop(store);
    // Nothing was written at the end, as after a crash.
    let again = WorkspaceStore::open(&path)?;
    assert!(!told(&again, 2 * HOUR + 2)?, "told before");
    assert!(told(&again, 3 * HOUR + 2)?);
    Ok(())
}

#[test]
fn a_count_that_cannot_be_written_is_kept_until_it_can() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("workspace.sqlite3");
    let store = WorkspaceStore::open(&path)?;
    fill(&store)?;
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch(
        "CREATE TRIGGER full BEFORE UPDATE OF dropped ON oast_payloads
         BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )?;
    let call = callback(FIRST, "/");
    for _ in 0..3 {
        assert!(matches!(
            store.record_oast_callback(&call)?,
            OastWritten::Dropped { noted: false, .. }
        ));
    }
    assert!(store.write_oast_drops().is_err());
    assert_eq!(count(&store)?.dropped, 3);
    db.execute_batch("DROP TRIGGER full")?;
    assert!(store.write_oast_drops()?);
    let stored: i64 = db.query_row("SELECT SUM(dropped) FROM oast_payloads", [], |row| {
        row.get(0)
    })?;
    assert_eq!(stored, 3);
    Ok(())
}

#[test]
fn two_that_count_in_one_workspace_add_up() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("workspace.sqlite3");
    let (one, other) = (WorkspaceStore::open(&path)?, WorkspaceStore::open(&path)?);
    fill(&one)?;
    let call = callback(FIRST, "/");
    for _ in 0..50 {
        one.record_oast_callback(&call)?;
        other.record_oast_callback(&call)?;
    }
    one.write_oast_drops()?;
    other.write_oast_drops()?;
    for store in [&one, &other] {
        let all = count(store)?;
        assert_eq!((all.kept, all.dropped), (200, 100));
    }
    Ok(())
}

#[test]
fn payloads_of_an_older_workspace_keep_their_callbacks() -> TestResult {
    let open = |name: &str, kept: &str| -> Result<WorkspaceStore, Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!(
            "penta-oast-migration-{name}-{}.sqlite3",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/pre-v0.1.0-workspace.sqlite3"
            ),
            &path,
        )?;
        let old = rusqlite::Connection::open(&path)?;
        old.execute(
            "INSERT INTO workspace_kv (key, value, updated_at_ms)
             VALUES ('collaborator_identifiers', ?1, 1)",
            [kept],
        )?;
        old.execute(
            "INSERT INTO oast_callbacks (token, method, path, timestamp_ms) VALUES (?1, 'GET', '/', 5)",
            [FIRST],
        )?;
        drop(old);
        Ok(WorkspaceStore::open(&path)?)
    };
    let store = open(
        "kept",
        &format!(
            r#"[{{"identifier":"{FIRST}","created_at_ms":7}},{{"identifier":"{SECOND}","created_at_ms":8}},"x",3]"#
        ),
    )?;
    let ids: Vec<(String, i64)> = store
        .list_oast_payloads(10)?
        .into_iter()
        .map(|p| (p.id, p.created_at_ms))
        .collect();
    assert_eq!(ids, [(SECOND.to_string(), 8), (FIRST.to_string(), 7)]);
    assert!(store.first_oast_hit(FIRST)?.is_some());
    // A damaged list is lost, not the workspace.
    assert!(open("damaged", "[{")?.list_oast_payloads(10)?.is_empty());
    Ok(())
}

#[test]
fn a_purge_forgets_scan_payloads_no_request_is_left_of() -> TestResult {
    let dir = tempfile::tempdir()?;
    let blobs = domain::BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let (orphan, running, person) = (
        "ccccccccccccccccccc3",
        "ddddddddddddddddddd4",
        "eeeeeeeeeeeeeeeeeee5",
    );
    store.add_oast_payloads(&[
        payload(FIRST, "over"),
        payload(SECOND, "over"),
        payload(orphan, "over"),
        payload(running, "going"),
        payload(person, ""),
    ])?;
    let erased = send(
        &store,
        TrafficTool::Scanner,
        &format!("/?a={FIRST}"),
        "[]",
        "",
    )?;
    send(
        &store,
        TrafficTool::Scanner,
        &format!("/?a={SECOND}"),
        "[]",
        "",
    )?;
    // Erased in History alone: the payload stays until a purge.
    store.delete_traffic(&[erased], &blobs)?;
    assert!(store.oast_payload(FIRST)?.is_some());

    let going = store.begin_oast_run("going".to_string());
    store.purge_all_traffic(&blobs)?;
    let left =
        |id: &str| -> Result<bool, domain::StoreError> { Ok(store.oast_payload(id)?.is_some()) };
    assert!(!left(FIRST)? && !left(SECOND)? && !left(orphan)?);
    assert!(left(running)?, "its scan may be about to send it");
    assert!(left(person)?);
    drop(going);
    store.purge_all_traffic(&blobs)?;
    assert!(!left(running)?);
    Ok(())
}
