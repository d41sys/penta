//! What the script tests and the layout lint share: a seeded workspace and the app's command.

use std::path::{Path, PathBuf};
use std::process::Command;

use domain::store::TrafficAnnotationPatch;
use domain::{
    BlobStore, HeaderList, TrafficRecord, TrafficScheme, TrafficState, TrafficTool, WorkspaceStore,
    init_workspace,
};

/// A fixed moment; rows are a second apart so the Time column is stable.
pub const T0: i64 = 1_796_119_200_000;

struct Exchange {
    method: &'static str,
    host: &'static str,
    path: &'static str,
    status: u16,
    content_type: &'static str,
    request_body: &'static str,
    response_body: &'static str,
    color: &'static str,
}

const EXCHANGES: [Exchange; 6] = [
    Exchange {
        method: "GET",
        host: "shop.example:443",
        path: "/",
        status: 200,
        content_type: "text/html",
        request_body: "",
        response_body: "<html><title>Shop</title></html>",
        color: "",
    },
    Exchange {
        method: "GET",
        host: "shop.example:443",
        path: "/api/products?q=apple",
        status: 200,
        content_type: "application/json",
        request_body: "",
        response_body: r#"{"items":[{"id":1,"name":"apple"}]}"#,
        color: "",
    },
    Exchange {
        method: "POST",
        host: "shop.example:443",
        path: "/rest/user/login",
        status: 401,
        content_type: "application/json",
        request_body: r#"{"email":"alice@shop.example","password":"x"}"#,
        response_body: r#"{"error":"Invalid email or password."}"#,
        color: "red",
    },
    Exchange {
        method: "GET",
        host: "cdn.example:443",
        path: "/assets/app.js",
        status: 200,
        content_type: "application/javascript",
        request_body: "",
        response_body: "console.log('shop');",
        color: "",
    },
    Exchange {
        method: "GET",
        host: "shop.example:443",
        path: "/api/basket/7",
        status: 500,
        content_type: "application/json",
        request_body: "",
        response_body: r#"{"error":"SQLITE_ERROR"}"#,
        color: "yellow",
    },
    Exchange {
        method: "DELETE",
        host: "api.example:8080",
        path: "/v1/sessions/42",
        status: 204,
        content_type: "",
        request_body: "",
        response_body: "",
        color: "",
    },
];

/// A fresh folder named `acme-shop` (the workspace name the title bar shows) under the test's
/// temp dir, holding [`EXCHANGES`] the way the proxy records them.
pub fn seed(test: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("penta-weft-{test}"));
    if root.exists() {
        std::fs::remove_dir_all(&root).unwrap();
    }
    let folder = root.join("acme-shop");
    let data = folder.join(".penta").join("workspace");
    let layout = init_workspace(&data, "acme-shop", &[]).unwrap();
    // A small arm64 Mach-O for Reverse Engineering to open from the workspace folder.
    std::fs::create_dir_all(data.join("samples")).unwrap();
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reverse/hello"),
        data.join("samples/hello"),
    )
    .unwrap();
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    // The scripts and the lint walk every pane, so none is left out of the lists.
    store.set_kv("weft_profile", "all", T0).unwrap();
    for (i, ex) in EXCHANGES.iter().enumerate() {
        let mut request_headers = HeaderList::new();
        request_headers.push("Host", ex.host.trim_end_matches(":443"));
        request_headers.push("User-Agent", "Mozilla/5.0");
        let mut response_headers = HeaderList::new();
        if !ex.content_type.is_empty() {
            response_headers.push("Content-Type", ex.content_type);
        }
        let put = |body: &str| {
            (!body.is_empty()).then(|| blobs.put(body.as_bytes(), &domain::blobs::pin()).unwrap())
        };
        let record = TrafficRecord {
            timestamp_ms: T0 + i as i64 * 1000,
            method: ex.method.to_string(),
            host: ex.host.to_string(),
            path: ex.path.to_string(),
            status_code: ex.status,
            request_blob_hash: put(ex.request_body),
            response_blob_hash: put(ex.response_body),
            request_headers_json: request_headers.to_json(),
            response_headers_json: response_headers.to_json(),
            scheme: if ex.host.ends_with(":443") {
                TrafficScheme::Https
            } else {
                TrafficScheme::Http
            },
            tool: TrafficTool::Proxy,
            http_version: "HTTP/1.1".to_string(),
            state: TrafficState::Complete,
            ..TrafficRecord::default()
        };
        let id = store
            .record_traffic_timed(&record, ex.request_body, ex.response_body, Some(12))
            .unwrap();
        if !ex.color.is_empty() {
            let patch = TrafficAnnotationPatch {
                color: Some(ex.color.to_string()),
                ..TrafficAnnotationPatch::default()
            };
            store.patch_traffic_annotations(&[id], &patch, T0).unwrap();
        }
    }
    folder
}

pub fn app(folder: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_penta"));
    cmd.env("PENTA_WEFT_WORKSPACE", folder);
    // The app keeps settings, shell hooks, history and the proxy CA under `HOME` and `PENTA_HOME`:
    // give each test its own home beside its workspace, so none touches the developer's.
    let home = folder.parent().unwrap().join("home");
    std::fs::create_dir_all(&home).unwrap();
    share_trust(&home.join(".penta"));
    cmd.env("PENTA_HOME", home.join(".penta"));
    cmd.env("HOME", home);
    // Which tools the Tools pane lists as installed: a fixed table, not this machine's PATH.
    cmd.env("PENTA_TOOLS_ON_PATH", "httpx,nmap,lldb,sample,log");
    cmd
}

/// What the test saved in the workspace was recorded under the test process's own home: give
/// the app's home the same record, or it opens the fixture as one from another machine.
fn share_trust(home: &Path) {
    let own = os::penta_home();
    let Some(seeded) = own.and_then(|dir| read_json(&dir.join("trust.json"))) else {
        return;
    };
    let target = home.join("trust.json");
    let mut merged = read_json(&target).unwrap_or_else(|| serde_json::json!({}));
    if let Some(added) = seeded["workspaces"].as_object() {
        for (db, grants) in added {
            for (id, digest) in grants.as_object().into_iter().flatten() {
                merged["workspaces"][db][id] = digest.clone();
            }
        }
    }
    std::fs::create_dir_all(home).unwrap();
    std::fs::write(target, merged.to_string()).unwrap();
}

fn read_json(path: &Path) -> Option<serde_json::Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// [`seed`] plus 42 exchanges (#7-#48) with every look History has: each method, the status
/// classes, an interrupted (#47) and a failed (#40) row, highlights, notes and tags, JSON, HTML
/// and binary (PNG) bodies, Repeater and Intruder rows, HTTP/2, durations from 1 ms to 25.02 s.
pub fn seed_history(test: &str) -> PathBuf {
    let folder = seed(test);
    seed_history_extra(&folder);
    folder
}

fn seed_history_extra(folder: &Path) {
    const METHODS: [&str; 6] = ["GET", "POST", "GET", "PUT", "DELETE", "PATCH"];
    const STATUSES: [u16; 12] = [200, 201, 204, 301, 302, 304, 400, 401, 403, 404, 500, 502];
    const HOSTS: [&str; 4] = [
        "shop.example:443",
        "api.example:8080",
        "cdn.example:443",
        "127.0.0.1:3000",
    ];
    const COLORS: [&str; 8] = [
        "red", "orange", "yellow", "green", "cyan", "blue", "magenta", "gray",
    ];
    const DURATIONS: [u64; 7] = [2, 1, 11, 25_020, 5, 340, 1_200];
    let data = folder.join(".penta").join("workspace");
    let layout = domain::WorkspaceLayout::from_root(&data);
    let store = WorkspaceStore::open(&layout.db_file).unwrap();
    let blobs = BlobStore::open(&layout.blobs_dir).unwrap();
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    png.extend((0..1100u32).map(|n| (n * 7 % 256) as u8));
    for i in 0..42usize {
        let method = METHODS[i % 6];
        let status = STATUSES[i % 12];
        let host = HOSTS[i % 4];
        let path = match i % 5 {
            0 => format!("/api/items/{i}?page=2"),
            1 => format!("/rest/basket/{i}"),
            2 => format!("/assets/img/logo{i}.png"),
            3 => "/socket.io/?EIO=4&transport=polling".to_string(),
            _ => "/".to_string(),
        };
        let (content_type, body): (&str, Vec<u8>) = match i % 5 {
            0 | 1 => ("application/json", format!(r#"{{"id":{i},"name":"item {i}","tags":["new","sale"],"price":12.5,"active":true,"owner":null}}"#).into_bytes()),
            2 => ("image/png", png.clone()),
            3 => ("text/plain;charset=UTF-8", b"2:40".to_vec()),
            _ => ("text/html", format!("<html><head><title>Page {i}</title></head><body>hi</body></html>").into_bytes()),
        };
        let writes = matches!(method, "POST" | "PUT" | "PATCH");
        // One write carries a token, its time long past.
        let request_body = if i == 39 {
            r#"{"ticket":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTciLCJleHAiOjEwMDAwMDAwMDAsImlhdCI6OTk5OTkwMDAwfQ.c2ln"}"#.to_string()
        } else if writes {
            format!(r#"{{"qty":{i},"note":"seed"}}"#)
        } else {
            String::new()
        };
        let (state, reason) = match i {
            40 => (
                TrafficState::Interrupted,
                "the app closed before the response",
            ),
            33 => (TrafficState::Failed, "upstream connect error"),
            _ => (TrafficState::Complete, ""),
        };
        let answered = state == TrafficState::Complete;
        let mut request_headers = HeaderList::new();
        request_headers.push("Host", host.trim_end_matches(":443"));
        request_headers.push("User-Agent", "Mozilla/5.0 (Macintosh)");
        request_headers.push("Accept", "*/*");
        if writes {
            request_headers.push("Content-Type", "application/json");
        }
        let mut response_headers = HeaderList::new();
        if answered {
            response_headers.push("Content-Type", content_type);
            response_headers.push("Content-Length", body.len().to_string());
            response_headers.push("Server", "nginx");
        }
        let text = if content_type == "image/png" {
            String::new()
        } else {
            String::from_utf8(body.clone()).unwrap()
        };
        let record = TrafficRecord {
            timestamp_ms: T0 + (6 + i as i64) * 1000,
            method: method.to_string(),
            host: host.to_string(),
            path,
            status_code: if answered { status } else { 0 },
            request_blob_hash: (!request_body.is_empty()).then(|| {
                blobs
                    .put(request_body.as_bytes(), &domain::blobs::pin())
                    .unwrap()
            }),
            response_blob_hash: answered.then(|| blobs.put(&body, &domain::blobs::pin()).unwrap()),
            request_headers_json: request_headers.to_json(),
            response_headers_json: response_headers.to_json(),
            scheme: if host.ends_with(":443") {
                TrafficScheme::Https
            } else {
                TrafficScheme::Http
            },
            tool: match i % 7 {
                3 => TrafficTool::Repeater,
                5 => TrafficTool::Intruder,
                _ => TrafficTool::Proxy,
            },
            http_version: if i % 3 == 0 { "HTTP/2" } else { "HTTP/1.1" }.to_string(),
            state,
            state_reason: reason.to_string(),
            ..TrafficRecord::default()
        };
        let id = store
            .record_traffic_timed(
                &record,
                &request_body,
                if answered { &text } else { "" },
                answered.then_some(DURATIONS[i % 7]),
            )
            .unwrap();
        let mut patch = TrafficAnnotationPatch::default();
        if i % 9 == 4 {
            patch.color = Some(COLORS[i % 8].to_string());
        }
        if i % 10 == 2 {
            patch.note = Some("check auth".to_string());
            patch.tags = Some(vec!["authz".to_string(), "idor".to_string()]);
        }
        if patch != TrafficAnnotationPatch::default() {
            store.patch_traffic_annotations(&[id], &patch, T0).unwrap();
        }
    }
}
