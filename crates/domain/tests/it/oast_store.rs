//! Payloads handed out, the requests that carried them and the callbacks they caused.

use domain::{OastCallbackRecord, OastPayload, TrafficRecord, TrafficTool, WorkspaceStore};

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

    let id = store.record_oast_callback(&callback("x", &format!("/cb/{SECOND}/a")))?;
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
    let id = store.record_oast_callback(&callback(&near, &format!("/cb/{near}")))?;
    assert_eq!(store.oast_hit(id)?.ok_or("gone")?.payload_id, None);

    store.forget_oast_payloads()?;
    let id = store.record_oast_callback(&callback(FIRST, "/"))?;
    assert_eq!(store.oast_hit(id)?.ok_or("gone")?.payload_id, None);
    Ok(())
}

#[test]
fn a_callback_told_twice_is_kept_once() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let told = callback(FIRST, "/");
    assert!(store.record_oast_callback_once(&told, "one")?.is_some());
    assert_eq!(store.record_oast_callback_once(&told, "one")?, None);
    assert!(store.record_oast_callback_once(&told, "two")?.is_some());
    // This computer's listeners saw each of theirs themselves.
    store.record_oast_callback(&told)?;
    store.record_oast_callback(&told)?;
    assert_eq!(store.all_oast_hits()?.len(), 4);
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
    assert_eq!(store.oast_hits_of(FIRST)?.len(), 1);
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
