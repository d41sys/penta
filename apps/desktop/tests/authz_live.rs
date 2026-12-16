//! Authorization against the practice lab: `tests/authz_live.weft` sets up two identities in the
//! app, runs the check and reads the matrix and the shared pair for the chosen cells. The
//! workspace holds two proxied requests the lab's owner (Alice) made; afterwards the store holds
//! one replay per request and identity, each carrying that identity's own token.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{T0, app, seed_history};
use penta_core::{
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
        .put(response.as_bytes(), &penta_core::blobs::pin())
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

/// The lab, and a workspace holding the two requests Alice made, in scope.
fn prepare(name: &str) -> (tokio::runtime::Runtime, impl Sized, u16, std::path::PathBuf) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let lab = runtime
        .block_on(penta_lab::start_practice_lab(0))
        .expect("the practice lab starts");
    let port = lab.addr.port();
    let folder = seed_history(name);
    let layout = penta_core::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    store
        .set_kv(
            "desktop_scope",
            r#"{"allow":[],"deny":[],"allow_loopback_lab":true,"rules":[]}"#,
            T0,
        )
        .unwrap();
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

#[test]
fn two_identities_one_bypassed_and_one_enforced() {
    let (runtime, _lab, port, folder) = prepare("authz_live");
    let layout = penta_core::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
    let out = app(&folder)
        .args(["--script", "tests/authz_live.weft"])
        .output()
        .expect("the app starts");
    assert!(
        out.status.success(),
        "tests/authz_live.weft failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Each replay went out with its own identity's token and is in History.
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let replays: Vec<TrafficRecord> = store
        .list_traffic(500)
        .unwrap()
        .into_iter()
        .filter(|r| r.tool != TrafficTool::Proxy && r.host == format!("127.0.0.1:{port}"))
        .collect();
    let sent = |path: &str, token: &str| {
        replays.iter().filter(|r| r.path == path).any(|r| {
            HeaderList::from_json(&r.request_headers_json)
                .unwrap()
                .get_joined("authorization")
                .as_deref()
                == Some(token)
        })
    };
    for (path, token, status) in [
        ("/api/invoices/101", "Bearer demo-token-bob", 200),
        ("/api/invoices/101", "Bearer revoked", 401),
        ("/api/admin/flag", "Bearer demo-token-bob", 401),
        ("/api/admin/flag", "Bearer revoked", 401),
    ] {
        assert!(sent(path, token), "{path} was replayed with {token}");
        let got = replays
            .iter()
            .find(|r| {
                r.path == path
                    && HeaderList::from_json(&r.request_headers_json)
                        .unwrap()
                        .get_joined("authorization")
                        .as_deref()
                        == Some(token)
            })
            .unwrap();
        assert_eq!(got.status_code, status, "{path} as {token}");
    }
    drop(runtime);
}

/// 40 requests and ten identities in a 900x600 window: the request columns stay, the header stays
/// at its place while the rows scroll up and down, the identity columns scroll sideways under
/// their names (a cell's words sit 8 px inside its column, as the header's do), and the tenth
/// one can be brought into view and its cell chosen.
#[test]
fn the_tenth_identity_column_can_be_scrolled_to_and_chosen() {
    let (runtime, _lab, port, folder) = prepare("authz_wide");
    let layout = penta_core::WorkspaceLayout::from_root(folder.join(".penta").join("workspace"));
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
    script.push_str(
        "tick 100\npress authz-save-settings\ntick 200\nsettle\npress authz-run-batch\ntick 2000\nsettle\npress authz-tab:0\ntick 200\nsettle\n\
         expect authz-head-0 y = 202\n\
         expect authz-matrix-row-5 x < 400\n\
         expect authz-cell-5-0 x < 900\n\
         expect authz-cell-5-9 x > 900\n\
         scroll authz-matrix-rows 100000\ntick 200\nsettle\n\
         expect authz-head-0 y = 202\n\
         expect authz-cell-5-9 x = 1629.8\n\
         expect authz-head-9 x = 1621.8\n\
         scroll authz-matrix-cols 0 4000\ntick 200\nsettle\n\
         expect authz-matrix-row-5 x < 400\n\
         expect authz-head-9 x = 751\n\
         expect authz-cell-5-9 x = 759\n\
         scroll authz-matrix-rows -100000\ntick 200\nsettle\n\
         press authz-cell-5-9\ntick 300\nsettle\n\
         expect authz-chosen w > 100\n\
         expect authz-request-t2 text = Authorization: Bearer t9\n",
    );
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
    drop(runtime);
}

/// One identity in a 1280x800 window: the request's URL takes the width the identity column
/// leaves, so the matrix is full width and nothing is cut while there is room.
#[test]
fn with_one_identity_the_url_column_takes_the_free_width() {
    let (runtime, _lab, _port, folder) = prepare("authz_one");
    let script = "size 1280 800\na11y on\nsettle\nkey k cmd\ntick 100\nsettle\ntype Authorization\ntick 100\nkey Enter\ntick 200\nsettle\n\
        press authz-add-identity\nfocus authz-id-0-name:input\ntype Bob\nfocus authz-id-0-token:input\ntype Bearer demo-token-bob\n\
        tick 100\npress authz-save-settings\ntick 200\nsettle\npress authz-run-batch\ntick 1000\nsettle\npress authz-tab:0\ntick 200\nsettle\n\
        expect authz-matrix-row-5 w = 1122\n\
        expect authz-head-0 x = 1131\n\
        expect authz-head-0 w = 140\n\
        expect authz-matrix-row-5 x = 9\n";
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
    drop(runtime);
}
