//! Pane data beyond the History seed: a PII exchange, a WebSocket connection with frames and two
//! Repeater tabs. The layout lint and the check-label walk both run every pane's pages over it.

use std::path::Path;

use domain::{BlobStore, TrafficTool, WebSocketFrameRecord, WorkspaceStore};

use crate::common::T0;

/// What the panes' pages need beyond [`seed_history`]: a PII exchange, a WebSocket connection with
/// frames, two Repeater tabs and a honeytoken. The layout lint and the check-label walk both run over it.
pub fn seed_panes(folder: &Path) {
    seed_ws(folder);
    seed_pii(folder);
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let tab = |id: &str, name: &str, raw: &str| {
        serde_json::json!({
            "id": id, "name": name, "target": "https://shop.example", "raw": raw,
            "redirectMode": "never", "autoContentLength": true, "http2": false,
            "history": { "cursor": -1, "entries": [] },
        })
    };
    let tabs = serde_json::json!({
        "version": 2,
        "activeTabId": "rep-1",
        "tabs": [
            tab("rep-1", "Request 1", "GET /api/products?q=apple HTTP/1.1\nHost: shop.example\nAccept: application/json\n\n"),
            tab("rep-2", "Request 2", "POST /rest/user/login HTTP/1.1\nHost: shop.example\nContent-Type: application/json\n\n{\"email\":\"alice@shop.example\"}\n"),
        ],
    });
    store
        .set_kv("repeater_tabs_v2", &tabs.to_string(), T0)
        .unwrap();
    store
        .upsert_honeytoken_row(&domain::HoneytokenRow {
            id: "ht-saved".into(),
            label: "Staging key".into(),
            kind: "oast_callback_url".into(),
            decoy_value: "http://127.0.0.1:49999/cb/canary-00c0ffee00".into(),
            placement: ".env.staging".into(),
            created_at_ms: T0,
            trigger_count: 3,
        })
        .unwrap();
    // A script moves the clock itself, but the pacer's random delay passes in real time: with it,
    // whether a page's scan has ended by the next step is luck.
    store.set_kv("noise_profile", "off", T0).unwrap();
}

/// One last exchange (the highest id, so the other rows keep their place) whose request body
/// holds an email the PII detector reports (it skips `*.example` addresses), for the Privacy
/// pages. Only the lint seeds it.
fn seed_pii(folder: &Path) {
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    let body = r#"{"contact":"ada.lovelace@corp.test"}"#;
    let mut headers = domain::HeaderList::new();
    // The same four request headers as the last of History's writes: it is the newest exchange,
    // so the one Organizer's "stash latest" holds, and its pages address the header rows by index.
    headers.push("Host", "corp.test");
    headers.push("User-Agent", "Mozilla/5.0 (Macintosh)");
    headers.push("Accept", "*/*");
    headers.push("Content-Type", "application/json");
    let record = domain::TrafficRecord {
        timestamp_ms: T0 + 60_000,
        method: "POST".to_string(),
        host: "corp.test:443".to_string(),
        path: "/api/profile".to_string(),
        status_code: 200,
        request_blob_hash: Some(blobs.put(body.as_bytes(), &domain::blobs::pin()).unwrap()),
        request_headers_json: headers.to_json(),
        scheme: domain::TrafficScheme::Https,
        http_version: "HTTP/1.1".to_string(),
        ..domain::TrafficRecord::default()
    };
    store
        .record_traffic_timed(&record, body, "", Some(5))
        .unwrap();
}

/// One `wss://` connection (#1) with three frames (#1-#3, #2 noted and highlighted) and one
/// frame (#4) that belongs to no connection, for the WebSockets pages. Only the lint seeds it,
/// so the script snapshots stay as they are.
fn seed_ws(folder: &Path) {
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    let conn = store
        .open_ws_connection(&domain::store::NewWsConnection {
            traffic_id: None,
            url: "wss://shop.example/socket".to_string(),
            tool: TrafficTool::Proxy,
            source_connection_id: None,
            opened_ms: T0,
            request_headers_json: r#"[["Host","shop.example"]]"#.to_string(),
        })
        .unwrap();
    let frames: [(Option<i64>, &str, &str); 4] = [
        (
            Some(conn),
            "client_to_server",
            r#"{"op":"hello","user":"alice"}"#,
        ),
        (
            Some(conn),
            "server_to_client",
            r#"{"op":"welcome","id":42}"#,
        ),
        (Some(conn), "client_to_server", r#"{"op":"cart","items":3}"#),
        (None, "server_to_client", "legacy frame"),
    ];
    for (i, (connection_id, direction, payload)) in frames.into_iter().enumerate() {
        let hash = blobs
            .put(payload.as_bytes(), &domain::blobs::pin())
            .unwrap();
        store
            .record_ws_frame(&WebSocketFrameRecord {
                id: 0,
                traffic_id: None,
                timestamp_ms: T0 + 1_000 * i as i64,
                direction: direction.to_string(),
                opcode: "text".to_string(),
                payload_preview: payload.to_string(),
                payload_blob_hash: Some(hash),
                connection_id,
                payload_len: Some(payload.len() as i64),
                compressed_len: None,
                edited: i == 2,
            })
            .unwrap();
    }
    store
        .patch_ws_frame_annotations(&[2], Some("welcome id"), Some("yellow"), T0)
        .unwrap();
}
