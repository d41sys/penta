//! Authorization against the practice lab: `tests/authz_live.weft` sets up two identities in the
//! app, runs the check and reads the matrix and the shared pair for the chosen cells. The
//! workspace holds two proxied requests the lab's owner (Alice) made; afterwards the store holds
//! one replay per request and identity, each carrying that identity's own token.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{T0, app, seed_history};
use domain::{
    BlobStore, HeaderList, TrafficRecord, TrafficScheme, TrafficState, TrafficTool, WorkspaceStore,
};

/// `{"alg":"none"}` over `{"sub":"alice","role":"admin"}`, unsigned: what the lab's admin route
/// accepts.
const ADMIN_JWT: &str =
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJhZG1pbiJ9.";

/// Records one request Alice made through the proxy, with the response the lab gave her.
fn record(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    port: u16,
    at: i64,
    path: &str,
    token: &str,
    response: &str,
) {
    let mut request_headers = HeaderList::new();
    request_headers.push("Host", format!("127.0.0.1:{port}"));
    request_headers.push("Authorization", token);
    let mut response_headers = HeaderList::new();
    response_headers.push("Content-Type", "application/json");
    let stored = blobs
        .put(response.as_bytes(), &domain::blobs::pin())
        .unwrap();
    let record = TrafficRecord {
        timestamp_ms: at,
        method: "GET".to_string(),
        host: format!("127.0.0.1:{port}"),
        path: path.to_string(),
        status_code: 200,
        response_blob_hash: Some(stored),
        request_headers_json: request_headers.to_json(),
        response_headers_json: response_headers.to_json(),
        scheme: TrafficScheme::Http,
        tool: TrafficTool::Proxy,
        http_version: "HTTP/1.1".to_string(),
        state: TrafficState::Complete,
        ..TrafficRecord::default()
    };
    store
        .record_traffic_timed(&record, "", response, Some(5))
        .unwrap();
}

/// The lab, and a workspace holding the two requests Alice made, in scope. The lab
/// serves while the second value is held.
fn prepare(name: &str) -> (tokio::runtime::Runtime, impl Sized, u16, std::path::PathBuf) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let lab = runtime
        .block_on(lab::start_practice_lab(0))
        .expect("the practice lab starts");
    let port = lab.addr.port();
    let folder = seed_history(name);
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    store
        .set_kv(
            "desktop_scope",
            r#"{"allow":["127.0.0.1"],"deny":[],"allow_loopback_lab":true,"rules":[]}"#,
            T0,
        )
        .unwrap();
    // Only the lab is in scope: the seeded history also holds requests to `.example` hosts, and
    // a run would replay those too, each one a DNS lookup that takes seconds on a CI runner.
    // The lab is on this machine: replays are not paced (Balanced allows 10 a second, and the
    // wide check sends 400).
    store.set_kv("noise_profile", "off", T0).unwrap();
    record(
        &store,
        &blobs,
        port,
        T0 + 100_000,
        "/api/invoices/101",
        "Bearer demo-token-alice",
        r#"{"amount":42,"id":101,"note":"Alice starter invoice","owner":"alice"}"#,
    );
    record(
        &store,
        &blobs,
        port,
        T0 + 101_000,
        "/api/admin/flag",
        &format!("Bearer {ADMIN_JWT}"),
        r#"{"flag":"PENTA{jwt_alg_none_verified}","role":"admin"}"#,
    );
    drop((store, blobs));
    (runtime, lab, port, folder)
}

/// The node keyed `key` in a tree dump.
fn find<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    if v.get("key").and_then(|k| k.as_str()) == Some(key) {
        return Some(v);
    }
    v.get("children")?
        .as_array()?
        .iter()
        .find_map(|c| find(c, key))
}

/// Whether `node` or anything under it shows exactly `words`.
fn says(node: &serde_json::Value, words: &str) -> bool {
    match node {
        serde_json::Value::String(s) => s == words,
        serde_json::Value::Array(items) => items.iter().any(|item| says(item, words)),
        serde_json::Value::Object(map) => map.values().any(|value| says(value, words)),
        _ => false,
    }
}

/// The box `(x, y, w, h)` of the element with `key` in a tree the script wrote (`tree <file>`).
fn bounds(folder: &std::path::Path, tree: &str, key: &str) -> (f64, f64, f64, f64) {
    let raw = std::fs::read_to_string(folder.join(tree)).unwrap();
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let node = find(&json, key).unwrap_or_else(|| panic!("{key} is in {tree}"));
    let n = |k: &str| node["bounds"][k].as_f64().unwrap();
    (n("x"), n("y"), n("w"), n("h"))
}

/// Within half a pixel.
fn same(a: f64, b: f64) -> bool {
    (a - b).abs() < 0.5
}

#[test]
fn two_identities_one_bypassed_and_one_enforced() {
    let (runtime, _lab, port, folder) = prepare("authz_live");
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let out = app(&folder)
        .args(["--script", "tests/authz_live.weft"])
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "tests/authz_live.weft failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Each replay went out with its own identity's token (the lab's answer shows which) and is
    // in History with the handle of that token, not the token.
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let replays: Vec<TrafficRecord> = store
        .list_traffic(500)
        .unwrap()
        .into_iter()
        .filter(|r| r.tool != TrafficTool::Proxy && r.host == format!("127.0.0.1:{port}"))
        .collect();
    let token_of = |r: &TrafficRecord| {
        HeaderList::from_json(&r.request_headers_json)
            .unwrap()
            .get_joined("authorization")
    };
    let answered = |path: &str, status: u16| {
        replays
            .iter()
            .find(|r| r.path == path && r.status_code == status)
            .and_then(token_of)
            .unwrap_or_else(|| panic!("a replay of {path} answered {status}"))
    };
    // The lab lets Bob at the invoice and refuses Mallory, so the answers name the handles.
    let bob = answered("/api/invoices/101", 200);
    let mallory = answered("/api/invoices/101", 401);
    assert_ne!(bob, mallory);
    for token in [bob, mallory] {
        assert!(token.starts_with("{{vault:identity/"), "{token}");
        assert!(
            replays.iter().any(|r| r.path == "/api/admin/flag"
                && r.status_code == 401
                && token_of(r).as_deref() == Some(&token)),
            "the admin flag refused {token}"
        );
    }
    drop(runtime);
}

/// An identity whose token has run out is not sent, and its cells say so.
#[test]
fn an_expired_identity_reads_as_expired_in_the_matrix() {
    let (runtime, _lab, _port, folder) = prepare("authz_expired");
    let file = folder.join("expired.weft");
    // `{"alg":"none"}` over `{"exp":1}`.
    std::fs::write(
        &file,
        "size 1280 800\na11y on\nsettle\nkey k cmd\ntick 100\nsettle\ntype Authorization\n\
         tick 100\nkey Enter\ntick 200\nsettle\npress authz-add-identity\n\
         focus authz-id-0-name:input\ntype Contractor\nfocus authz-id-0-token:input\n\
         type Bearer eyJhbGciOiJub25lIn0.eyJleHAiOjF9.\npress authz-save-settings\ntick 200\n\
         settle\npress authz-run-batch\ntick 1000\nsettle\npress authz-tab:0\ntick 200\n\
         settle\nexpect authz-cell-0-0-words text = Expired\n\
         press authz-cell-0-0\ntick 300\nsettle\n\
         expect authz-chosen w > 100\n",
    )
    .unwrap();
    let out = app(&folder)
        .args(["--script"])
        .arg(&file)
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "expired.weft failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    drop(runtime);
}

/// A workspace saved with live checks on says so in the status bar as soon as it opens, without
/// the pane, and Stop there switches them off for good.
#[test]
fn live_checks_show_in_the_status_bar_and_stop_there() {
    let (runtime, _lab, _port, folder) = prepare("authz_status");
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    store
        .set_kv("authz_settings", r#"{"live":true}"#, T0)
        .unwrap();
    drop(store);
    let file = folder.join("status.weft");
    std::fs::write(
        &file,
        "size 1280 800\na11y on\nsettle\nexpect-missing shell-island-authz\n\
         expect shell-footer-authz w > 40\npress shell-footer-authz-stop\ntick 200\nsettle\n\
         expect-missing shell-footer-authz\n",
    )
    .unwrap();
    let out = app(&folder)
        .args(["--script"])
        .arg(&file)
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "status.weft failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let saved: serde_json::Value =
        serde_json::from_str(&store.get_kv("authz_settings").unwrap().unwrap()).unwrap();
    assert_eq!(saved["live"], false);
    drop(runtime);
}

/// 40 requests and ten identities in a 900x600 window: the request columns stay, the header stays
/// at its place while the rows scroll up and down, the identity columns scroll sideways under
/// their names (a cell's words sit 8 px inside its column, as the header's do), and the tenth
/// one can be brought into view and its cell chosen.
#[test]
fn the_tenth_identity_column_can_be_scrolled_to_and_chosen() {
    let (runtime, _lab, port, folder) = prepare("authz_wide");
    let layout = domain::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    for i in 0..40 {
        record(
            &store,
            &blobs,
            port,
            T0 + 200_000 + i * 1000,
            &format!("/api/invoices/{}", 200 + i),
            "Bearer demo-token-alice",
            r#"{"amount":42,"owner":"alice"}"#,
        );
    }
    drop((store, blobs));
    let mut script = String::from(
        "size 900 600\na11y on\nsettle\nkey k cmd\ntick 100\nsettle\ntype Authorization\ntick 100\nkey Enter\ntick 200\nsettle\n",
    );
    for i in 0..10 {
        script.push_str(&format!(
            "press authz-add-identity\nfocus authz-id-{i}-name:input\ntype User {i}\nfocus authz-id-{i}-token:input\ntype Bearer t{i}\n"
        ));
    }
    let dir = folder.display();
    script.push_str(&format!(
        "tick 100\npress authz-save-settings\ntick 200\nsettle\npress authz-run-batch\ntick 2000\nsettle\npress authz-tab:0\ntick 200\nsettle\n\
         tree {dir}/rest.json\n\
         scroll authz-matrix-rows 100000\ntick 200\nsettle\n\
         tree {dir}/down.json\n\
         scroll authz-matrix-cols 0 4000\ntick 200\nsettle\n\
         tree {dir}/right.json\n\
         scroll authz-matrix-rows -100000\ntick 200\nsettle\n\
         press authz-cell-5-9\ntick 300\nsettle\n\
         expect authz-chosen w > 100\n\
         tree {dir}/chosen.json\n\
         expect authz-request-t2 text contains Authorization: {{{{vault:identity/\n"
    ));
    let file = folder.join("wide.weft");
    std::fs::write(&file, script).unwrap();
    let out = app(&folder)
        .args(["--script"])
        .arg(&file)
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "wide.weft failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The strip under the matrix names the identity of the chosen cell: the tenth.
    let raw = std::fs::read_to_string(folder.join("chosen.json")).unwrap();
    let chosen: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let strip = find(&chosen, "authz-chosen").expect("the chosen cell's strip");
    assert!(says(strip, "User 9"), "{strip:#}");

    // At rest the tenth identity is beyond the scroll area, the first inside it.
    let cols = bounds(&folder, "rest.json", "authz-matrix-cols");
    let first = bounds(&folder, "rest.json", "authz-cell-5-0");
    let tenth = bounds(&folder, "rest.json", "authz-cell-5-9");
    assert!(
        first.0 + first.2 <= cols.0 + cols.2 + 0.5,
        "the first cell is in view"
    );
    assert!(
        tenth.0 >= cols.0 + cols.2 - 0.5,
        "the tenth cell is out of view"
    );
    // Scrolling down moves the rows, not the header, and not the columns.
    let head = bounds(&folder, "rest.json", "authz-head-0");
    let down = bounds(&folder, "down.json", "authz-head-0");
    assert!(same(head.1, down.1), "the header stays: {head:?} {down:?}");
    assert!(same(
        tenth.0,
        bounds(&folder, "down.json", "authz-cell-5-9").0
    ));
    // Scrolling sideways: the request stays, header and body share a column's x, and the tenth
    // cell lies inside the scroll area.
    let right_cols = bounds(&folder, "right.json", "authz-matrix-cols");
    let request = bounds(&folder, "right.json", "authz-matrix-row-5");
    let rest_request = bounds(&folder, "rest.json", "authz-matrix-row-5");
    assert!(same(request.0, rest_request.0) && same(request.2, rest_request.2));
    let name = bounds(&folder, "right.json", "authz-head-9");
    let cell = bounds(&folder, "right.json", "authz-cell-5-9");
    let at_rest = (bounds(&folder, "rest.json", "authz-head-9").0, tenth.0);
    assert!(
        same(cell.0 - name.0, at_rest.1 - at_rest.0),
        "a cell sits where its header's column does: {name:?} {cell:?}"
    );
    assert!(
        cell.0 >= right_cols.0 - 0.5 && cell.0 + cell.2 <= right_cols.0 + right_cols.2 + 0.5,
        "the tenth cell is in view: {cell:?} in {right_cols:?}"
    );
    drop(runtime);
}

/// One identity in a 1280x800 window: the request's URL takes the width the identity column
/// leaves, so the matrix is full width and nothing is cut while there is room.
#[test]
fn with_one_identity_the_url_column_takes_the_free_width() {
    let (runtime, _lab, _port, folder) = prepare("authz_one");
    let dir = folder.display();
    let script = format!(
        "size 1280 800\na11y on\nsettle\nkey k cmd\ntick 100\nsettle\ntype Authorization\ntick 100\nkey Enter\ntick 200\nsettle\n\
        press authz-add-identity\nfocus authz-id-0-name:input\ntype Bob\nfocus authz-id-0-token:input\ntype Bearer demo-token-bob\n\
        tick 100\npress authz-save-settings\ntick 200\nsettle\npress authz-run-batch\ntick 1000\nsettle\npress authz-tab:0\ntick 200\nsettle\n\
        tree {dir}/one.json\n"
    );
    let file = folder.join("one.weft");
    std::fs::write(&file, script).unwrap();
    let out = app(&folder)
        .args(["--script"])
        .arg(&file)
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "one.weft failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The request takes all that the identity column leaves: its right edge meets that column,
    // and the column ends at the table's right edge.
    let request = bounds(&folder, "one.json", "authz-matrix-row-0");
    let head = bounds(&folder, "one.json", "authz-head-0");
    let table = bounds(&folder, "one.json", "authz-matrix-table");
    assert!(same(request.0 + request.2, head.0), "{request:?} {head:?}");
    assert!(
        same(head.0 + head.2, table.0 + table.2),
        "{head:?} {table:?}"
    );
    drop(runtime);
}

/// A column widened for a long identity name keeps its cells under that name, and the next
/// column's under theirs.
#[test]
fn cells_stay_under_a_long_identity_name() {
    let (runtime, _lab, _port, folder) = prepare("authz_long_name");
    let dir = folder.display();
    let script = format!(
        "size 1280 800\na11y on\nsettle\nkey k cmd\ntick 100\nsettle\ntype Authorization\ntick 100\nkey Enter\ntick 200\nsettle\n\
        press authz-add-identity\nfocus authz-id-0-name:input\ntype Support agent of the second tenant\nfocus authz-id-0-token:input\ntype Bearer demo-token-bob\n\
        press authz-add-identity\nfocus authz-id-1-name:input\ntype Eve\nfocus authz-id-1-token:input\ntype Bearer demo-token-eve\n\
        tick 100\npress authz-save-settings\ntick 200\nsettle\npress authz-run-batch\ntick 1000\nsettle\npress authz-tab:0\ntick 200\nsettle\n\
        tree {dir}/long.json\n"
    );
    let file = folder.join("long.weft");
    std::fs::write(&file, script).unwrap();
    let out = app(&folder)
        .args(["--script"])
        .arg(&file)
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "long.weft failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for column in 0..2 {
        let head = bounds(&folder, "long.json", &format!("authz-head-{column}"));
        let cell = bounds(&folder, "long.json", &format!("authz-cell-0-{column}"));
        assert!(
            cell.0 >= head.0 - 0.5 && cell.0 + cell.2 <= head.0 + head.2 + 0.5,
            "column {column}: {cell:?} under {head:?}"
        );
    }
    drop(runtime);
}
