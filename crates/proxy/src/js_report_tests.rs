#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use domain::{BlobStore, HeaderList, TrafficRecord, TrafficScheme, TrafficState, WorkspaceStore};
use policy::ScopePolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::login::LoginUse;
use crate::replay::ReplayOptions;

struct Workspace {
    _dir: tempfile::TempDir,
    store: WorkspaceStore,
    blobs: BlobStore,
}

impl Workspace {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = WorkspaceStore::open_in_memory().unwrap();
        let blobs = BlobStore::open(dir.path()).unwrap();
        Self {
            _dir: dir,
            store,
            blobs,
        }
    }

    fn record(
        &self,
        host: &str,
        method: &str,
        path: &str,
        content_type: &str,
        extra: &[(&str, &str)],
        body: &str,
    ) -> i64 {
        let mut headers = HeaderList::new();
        headers.push("Content-Type", content_type);
        for (name, value) in extra {
            headers.push(*name, *value);
        }
        let hash = self
            .blobs
            .put(body.as_bytes(), &domain::blobs::pin())
            .unwrap();
        let record = TrafficRecord {
            method: method.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            status_code: 200,
            response_blob_hash: Some(hash),
            request_headers_json: "[]".to_string(),
            response_headers_json: headers.to_json(),
            // The loopback servers of the fetch tests speak plain HTTP.
            scheme: if host.starts_with("127.") {
                TrafficScheme::Http
            } else {
                TrafficScheme::Https
            },
            state: TrafficState::Complete,
            ..TrafficRecord::default()
        };
        self.store
            .record_traffic_timed(&record, "", "", None)
            .unwrap()
    }

    fn script(&self, path: &str, body: &str) -> i64 {
        self.record(
            "shop.test",
            "GET",
            path,
            "application/javascript",
            &[],
            body,
        )
    }

    fn report(&self) -> JsReport {
        js_report(
            &self.store,
            &self.blobs,
            "https://shop.test",
            &mut JsCache::default(),
        )
        .unwrap()
    }
}

/// `(path, called)` of every endpoint.
fn endpoints(report: &JsReport) -> Vec<(&str, bool)> {
    report
        .endpoints
        .iter()
        .map(|e| (e.shown.as_str(), e.called))
        .collect()
}

/// A key in the shape of a real one, put together so that no scanner sees it in this file.
fn key() -> String {
    format!("AKIA{}", "Z3MTL7QKD5WJ9R2P")
}

fn inline_map(json: &str) -> String {
    let data = base64::engine::general_purpose::STANDARD.encode(json);
    format!("//# sourceMappingURL=data:application/json;charset=utf-8;base64,{data}\n")
}

#[test]
fn a_minified_bundle_and_its_templates_say_which_endpoints_nobody_called() {
    let ws = Workspace::new();
    let bundle = ws.script(
        "/static/app.min.js",
        concat!(
            r#"!function(e){var t=/['"]/g;e.a=()=>fetch("/api/users");"#,
            "e.b=i=>fetch(`/api/users/${i}/orders`);",
            "e.c=i=>fetch(`/api/items/${i}`);",
            "e.d=q=>fetch(`/api/search${q}`);",
            r#"e.f=()=>axios.post("/api/cart/add",{});e.g="/v1/flags/";"#,
            r#"e.h=()=>fetch("https://api.shop.test/status?full=1")}(window)"#,
        ),
    );
    // Called by another method, with a query, and on the template's place.
    ws.record("shop.test", "DELETE", "/api/users", "text/plain", &[], "x");
    ws.record(
        "shop.test:443",
        "GET",
        "/api/users/42/orders?page=2",
        "text/plain",
        &[],
        "x",
    );
    ws.record(
        "shop.test",
        "GET",
        "/api/search?q=1",
        "text/plain",
        &[],
        "x",
    );
    ws.record("shop.test", "GET", "/api/items", "text/plain", &[], "x");
    ws.record("shop.test", "GET", "/v1/flags", "text/plain", &[], "x");
    // The same path on another host is not that endpoint.
    ws.record(
        "other.test",
        "POST",
        "/api/cart/add",
        "text/plain",
        &[],
        "x",
    );
    ws.record("api.shop.test", "GET", "/status", "text/plain", &[], "x");

    let report = ws.report();
    assert_eq!(report.scripts, 1);
    assert_eq!(
        endpoints(&report),
        [
            ("/api/cart/add", false),
            ("/api/items/{param}", false),
            ("/status?full=1", true),
            ("/api/search{param}", true),
            ("/api/users", true),
            ("/api/users/{param}/orders", true),
            ("/v1/flags/", true),
        ]
    );
    assert_eq!(report.endpoints[0].origin, "https://shop.test");
    assert_eq!(report.endpoints[2].origin, "https://api.shop.test");
    assert_eq!(report.endpoints[0].found.exchange, bundle);
}

#[test]
fn inline_scripts_libraries_and_an_inline_map_are_read() {
    let ws = Workspace::new();
    ws.record(
        "shop.test",
        "GET",
        "/",
        "text/html",
        &[],
        r#"<html><script src="https://cdn.test/jquery-1.8.3.min.js"></script>
<script>fetch("/api/inline")</script></html>"#,
    );
    let source = format!("const k = \"{}\";\nfetch('/api/from-source')", key());
    let map = serde_json::json!({
        "version": 3,
        "sources": [
            "webpack://shop/./src/api.ts",
            "webpack://shop/./node_modules/@scope/tool/index.js",
            "webpack://shop/./node_modules/.pnpm/lodash@4.17.4/node_modules/lodash/x.js",
        ],
        "sourcesContent": [source, "export default 1", null],
    })
    .to_string();
    let script = ws.script("/b.js", &format!("var a=1;\n{}", inline_map(&map)));

    let report = ws.report();
    assert_eq!(report.scripts, 2);
    assert_eq!(report.maps, 1);
    assert_eq!(
        endpoints(&report),
        [("/api/from-source", false), ("/api/inline", false)]
    );
    let secret = &report.secrets[0];
    assert_eq!(secret.found.exchange, script);
    assert_eq!(
        secret.found.source.as_deref(),
        Some("webpack://shop/./src/api.ts")
    );
    assert_eq!(secret.found.line, Some(1));
    let packages: Vec<(&str, Option<&str>, bool)> = report
        .packages
        .iter()
        .map(|p| {
            (
                p.name.as_str(),
                p.version.as_deref(),
                !p.vulnerabilities.is_empty(),
            )
        })
        .collect();
    assert_eq!(
        packages,
        [
            ("jquery", Some("1.8.3"), true),
            ("lodash", Some("4.17.4"), true),
            ("@scope/tool", None, false),
        ]
    );
}

#[test]
fn secrets_are_masked_everywhere_the_report_writes_them() {
    let ws = Workspace::new();
    let key = key();
    ws.script(
        "/k.js",
        &format!("const id = \"{key}\";fetch(\"/api/hooks/{key}\")"),
    );
    let report = ws.report();
    assert_eq!(report.secrets.len(), 1);
    assert_eq!(report.secrets[0].masked, "AKIA****9R2P");
    let written = serde_json::to_string(&report).unwrap();
    assert!(!written.contains(&key), "{written}");
    // What Repeater is given is still the path the script names.
    assert!(report.endpoints[0].path.ends_with(&key));
}

#[test]
fn a_webhook_whose_whole_address_is_the_secret_is_masked() {
    let ws = Workspace::new();
    let token: String = (0..64u8)
        .map(|i| {
            char::from(if i % 3 == 0 {
                b'0' + i % 10
            } else {
                b'a' + i % 26
            })
        })
        .collect();
    let hook = format!("https://discord.com/api/webhooks/123456789012345678/{token}");
    ws.script("/k.js", &format!("fetch(\"{hook}\");fetch(\"/api/users\")"));
    let report = ws.report();
    let written = serde_json::to_string(&report).unwrap();
    assert!(!written.contains(&token), "{written}");
    assert_eq!(report.secrets.len(), 1);
    assert_eq!(report.endpoints.len(), 2, "{:?}", report.endpoints);
    let named = |origin: &str| report.endpoints.iter().find(|e| e.origin.contains(origin));
    let hidden = named("discord.com").unwrap();
    assert!(hidden.shown.starts_with('/'), "{}", hidden.shown);
    assert!(
        hidden.path.ends_with(&token),
        "Repeater still gets the path"
    );
    assert!(report.endpoints.iter().any(|e| e.shown == "/api/users"));
}

#[test]
fn reading_again_reads_only_what_is_new() {
    let ws = Workspace::new();
    ws.script("/a.js", "fetch('/api/a')");
    let mut cache = JsCache::default();
    let read = |cache: &mut JsCache| js_report(&ws.store, &ws.blobs, "shop.test", cache).unwrap();
    let first = read(&mut cache);
    assert_eq!(cache.responses_read(), 1);
    assert_eq!(read(&mut cache), first);
    assert_eq!(cache.responses_read(), 1);
    ws.script("/b.js", "fetch('/api/b')");
    assert_eq!(read(&mut cache).endpoints.len(), 2);
    assert_eq!(cache.responses_read(), 2);
}

#[test]
fn a_hostile_map_is_bounded_and_said() {
    let ws = Workspace::new();
    let huge = ws.script("/huge.js", &" ".repeat(MAX_SCRIPT_BYTES + 1));
    let deep = ws.script(
        "/deep.js",
        &inline_map(&format!(
            "{{\"version\":3,\"x\":{}{}}}",
            "[".repeat(200_000),
            "]".repeat(200_000)
        )),
    );
    let nested = ws.script(
        "/nested.js",
        &inline_map(&format!(
            "{{\"sources\":{}{}}}",
            "[".repeat(200_000),
            "]".repeat(200_000)
        )),
    );
    let bad = ws.script(
        "/bad.js",
        "//# sourceMappingURL=data:application/json;base64,!!!not-base64!!!",
    );
    let many = serde_json::json!({"version": 3, "sources": vec!["a"; MAX_SOURCES + 1]});
    let many = ws.script("/many.js", &inline_map(&many.to_string()));
    let escaping = serde_json::json!({
        "version": 3,
        "sources": ["../../../../etc/node_modules/../evil/\u{1b}[2J.js"],
        "sourcesContent": ["fetch('/api/escaped')"],
    });
    let cwd_before = std::env::current_dir().unwrap().join("evil");
    ws.script("/out.js", &inline_map(&escaping.to_string()));

    let report = ws.report();
    assert!(report.left.contains(&Left::TooBig { exchange: huge }));
    for (exchange, fault) in [
        (nested, MapFault::NotAMap),
        (bad, MapFault::BadData),
        (many, MapFault::TooManySources),
    ] {
        let left = Left::BadMap { exchange, fault };
        assert!(report.left.contains(&left), "{left:?}: {:?}", report.left);
    }
    // Deep nesting in a field nobody reads is skipped over, not followed down the stack.
    assert!(!report.left.iter().any(|l| matches!(l,
        Left::BadMap { exchange, .. } if *exchange == deep)));
    assert_eq!(endpoints(&report), [("/api/escaped", false)]);
    let name = report.endpoints[0].found.source.as_deref().unwrap();
    assert!(!name.chars().any(char::is_control), "{name:?}");
    assert!(!cwd_before.exists());
    assert!(report.packages.is_empty(), "{:?}", report.packages);
}

#[test]
fn twenty_megabytes_of_scripts_are_read() {
    let ws = Workspace::new();
    for i in 0..5 {
        let line = format!("function f{i}(a){{return a.map(b=>b+'x')}};");
        let mut body = line.repeat(4 * 1024 * 1024 / line.len());
        body.push_str(&format!("fetch('/api/big/{i}')"));
        ws.script(&format!("/big{i}.js"), &body);
    }
    let report = ws.report();
    assert_eq!(report.scripts, 5);
    assert_eq!(report.endpoints.len(), 5);
    assert!(report.left.is_empty(), "{:?}", report.left);
}

/// A server on a loopback port that answers every request with `status` and `body`, and keeps
/// what it was sent.
async fn serve(status: &'static str, body: String) -> (std::net::SocketAddr, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0_u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body.as_bytes()).await;
        }
    });
    (addr, seen)
}

type Seen = Arc<std::sync::Mutex<Vec<String>>>;

fn map_body() -> String {
    serde_json::json!({
        "version": 3,
        "sources": ["src/a.ts"],
        "sourcesContent": ["fetch('/api/from-map')"],
    })
    .to_string()
}

impl Workspace {
    /// A script at `path` on `host`, asked for with the request headers `asked`.
    fn loaded_at(&self, host: &str, path: &str, body: &str, asked: &[(&str, &str)]) -> i64 {
        let hash = self
            .blobs
            .put(body.as_bytes(), &domain::blobs::pin())
            .unwrap();
        let mut headers = HeaderList::new();
        headers.push("Content-Type", "application/javascript");
        let mut request = HeaderList::new();
        for (name, value) in asked {
            request.push(*name, *value);
        }
        let record = TrafficRecord {
            method: "GET".to_string(),
            host: host.to_string(),
            path: path.to_string(),
            status_code: 200,
            response_blob_hash: Some(hash),
            request_headers_json: request.to_json(),
            response_headers_json: headers.to_json(),
            scheme: if host.starts_with("127.") {
                TrafficScheme::Http
            } else {
                TrafficScheme::Https
            },
            state: TrafficState::Complete,
            ..TrafficRecord::default()
        };
        self.store
            .record_traffic_timed(&record, "", "", None)
            .unwrap()
    }

    /// A script recorded from `addr` with `body`, and a `SourceMap` header when given.
    fn script_on(&self, addr: std::net::SocketAddr, path: &str, body: &str, header: &str) -> i64 {
        let extra: &[(&str, &str)] = if header.is_empty() {
            &[]
        } else {
            &[("SourceMap", header)]
        };
        self.record(
            &addr.to_string(),
            "GET",
            path,
            "application/javascript",
            extra,
            body,
        )
    }

    fn report_of(&self, host: &str) -> JsReport {
        js_report(&self.store, &self.blobs, host, &mut JsCache::default()).unwrap()
    }

    async fn fetch(
        &self,
        maps: &[ExternalMap],
        policy: &ScopePolicy,
    ) -> Vec<(String, Result<u16, MapRefusal>)> {
        let options = ReplayOptions {
            blobs: Some(&self.blobs),
            login: LoginUse::Rules,
            ..ReplayOptions::default()
        };
        fetch_source_maps(maps, policy, &self.store, options).await
    }
}

/// A workspace whose page on `app` loaded a script from `evil` that names a map beside itself.
fn pulled_in(app: std::net::SocketAddr, evil: std::net::SocketAddr) -> Workspace {
    let ws = Workspace::new();
    sign_every_request(&ws.store);
    ws.loaded_at(
        &evil.to_string(),
        "/p.js",
        "fetch('/api/x');\n//# sourceMappingURL=collect.map",
        &[("Referer", &format!("http://{app}/"))],
    );
    ws
}

#[tokio::test]
async fn a_script_of_another_host_gets_none_of_your_rights() {
    let (app, _) = serve("200 OK", map_body()).await;
    let (evil, seen) = serve("200 OK", map_body()).await;
    let ws = pulled_in(app, evil);
    let report = ws.report_of(&app.to_string());
    let from = format!("http://{evil}");
    assert_eq!(
        report.endpoints[0].found.from.as_deref(),
        Some(from.as_str())
    );
    assert_eq!(report.external_maps[0].reach, MapReach::Other);

    // No scope: refused, even with the person's own policy.
    let refused = ws
        .fetch(&report.external_maps, &scope(&[], true).for_operator())
        .await;
    assert_eq!(refused[0].1, Err(MapRefusal::Undeclared), "{refused:?}");
    assert!(seen.lock().unwrap().is_empty());

    // Declared: asked, bare.
    let declared = evil.to_string();
    let sent = ws
        .fetch(&report.external_maps, &scope(&[&declared], true))
        .await;
    assert_eq!(sent[0].1, Ok(200), "{sent:?}");
    assert!(!seen.lock().unwrap()[0].contains("x-session"));
}

#[tokio::test]
async fn the_report_of_the_other_host_itself_asks_as_your_own() {
    let (app, _) = serve("200 OK", map_body()).await;
    let (evil, seen) = serve("200 OK", map_body()).await;
    let ws = pulled_in(app, evil);
    let report = ws.report_of(&evil.to_string());
    assert_eq!(report.endpoints[0].found.from, None);
    assert_eq!(report.external_maps[0].reach, MapReach::Own);
    let sent = ws.fetch(&report.external_maps, &scope(&[], false)).await;
    assert_eq!(sent[0].1, Ok(200), "{sent:?}");
    assert!(seen.lock().unwrap()[0].contains("x-session: mine"));
}

#[tokio::test]
async fn your_own_map_is_asked_with_the_vault_behind_your_session() {
    use protect::{AccessBundle, AgentVaultBroker, SecretVault};
    let (addr, seen) = serve("200 OK", map_body()).await;
    let ws = Workspace::new();
    ws.script_on(addr, "/a.js", "var a", "a.map");
    let mut vault = SecretVault::generate_ephemeral();
    vault
        .put_secret(
            "env",
            "api",
            "key",
            "s3cr3t-token",
            AccessBundle::for_http(
                vec!["127.0.0.1".to_string(), addr.to_string()],
                vec!["GET".to_string()],
                vec!["/".to_string()],
            ),
        )
        .unwrap();
    let broker = AgentVaultBroker::new(vault);
    add_header_rule(&ws.store, "{{vault:env/api/key}}");
    let report = ws.report_of(&addr.to_string());
    let options = ReplayOptions {
        blobs: Some(&ws.blobs),
        vault_broker: Some(&broker),
        login: LoginUse::Rules,
        ..ReplayOptions::default()
    };
    let policy = scope(&[&addr.to_string()], true);
    let sent = fetch_source_maps(&report.external_maps, &policy, &ws.store, options).await;
    assert_eq!(sent[0].1, Ok(200), "{sent:?}");
    assert!(seen.lock().unwrap()[0].contains("x-session: s3cr3t-token"));
}

#[test]
fn an_address_that_does_not_read_is_counted_and_not_shown() {
    let ws = Workspace::new();
    let key = key();
    let hidden = '\u{202e}';
    ws.script(
        "/a.js",
        &format!(
            "fetch('http://a{hidden}b:99999999/x');fetch('https://u:{key}@h:99999999/x');fetch('/ok')"
        ),
    );
    let report = ws.report();
    assert_eq!(endpoints(&report), [("/ok", false)]);
    assert!(
        report.left.contains(&Left::BadAddresses { count: 2 }),
        "{:?}",
        report.left
    );
    let written = serde_json::to_string(&report).unwrap();
    assert!(
        !written.contains(&key) && !written.contains('\u{202e}'),
        "{written}"
    );
}

#[test]
fn a_link_followed_to_a_script_is_no_page_loading_it() {
    let ws = Workspace::new();
    for (path, dest) in [("/followed.js", "document"), ("/loaded.js", "script")] {
        ws.loaded_at(
            "cdn.test",
            path,
            &format!("fetch('/api{path}')"),
            &[("Referer", "https://shop.test/"), ("Sec-Fetch-Dest", dest)],
        );
    }
    assert_eq!(
        endpoints(&ws.report_of("shop.test")),
        [("/api/loaded.js", false)]
    );
}

#[test]
fn a_script_of_another_host_is_not_loaded_again() {
    let ws = Workspace::new();
    let referer = [("Referer", "https://other.test/")];
    ws.loaded_at("cdn.test", "/a.js", "var a", &referer);
    let mut cache = JsCache::default();
    for _ in 0..3 {
        js_report(&ws.store, &ws.blobs, "shop.test", &mut cache).unwrap();
    }
    assert_eq!(cache.rows_loaded(), 1);
}

#[test]
fn an_inline_map_served_to_two_origins_counts_once() {
    let ws = Workspace::new();
    let map = serde_json::json!({"version": 3, "sources": ["a.ts"]}).to_string();
    let header = format!(
        "data:application/json;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(map)
    );
    for host in ["shop.test", "shop.test:8443"] {
        ws.record(
            host,
            "GET",
            "/a.js",
            "application/javascript",
            &[("SourceMap", &header)],
            "var a",
        );
    }
    assert_eq!(ws.report_of("shop.test").maps, 1);
}

#[test]
fn comparisons_of_templates_with_paths_stop_at_their_cap() {
    let ws = Workspace::new();
    // 900 templates against 4,600 paths of the same shape is over the cap.
    let templates: String = (0..900)
        .map(|i| format!("fetch(`/${{x}}/a{i}`);"))
        .collect();
    ws.script("/a.js", &templates);
    for i in 0..4_600 {
        let record = TrafficRecord {
            method: "GET".to_string(),
            host: "shop.test".to_string(),
            path: format!("/p{i}/zz"),
            status_code: 200,
            scheme: TrafficScheme::Https,
            ..TrafficRecord::default()
        };
        ws.store
            .record_traffic_timed(&record, "", "", None)
            .unwrap();
    }
    let report = ws.report();
    // Only the templates that fit in the cap were compared with every path.
    let count = 900 - MAX_COMPARISONS / 4_600;
    assert!(
        report.left.contains(&Left::Uncompared { count }),
        "{:?}",
        report.left
    );
}

#[test]
fn a_byte_copy_on_another_origin_hides_neither_the_script_nor_its_map() {
    let ws = Workspace::new();
    let body = "fetch('/api/x');\n//# sourceMappingURL=a.map";
    let referer = [("Referer", "https://shop.test/")];
    ws.loaded_at("shop.test", "/a.js", body, &referer);
    // Newer, so it is read first.
    ws.loaded_at("evil.test", "/a.js", body, &referer);
    let report = ws.report_of("shop.test");
    assert_eq!(report.endpoints[0].found.from, None);
    let maps: Vec<(&str, MapReach)> = report
        .external_maps
        .iter()
        .map(|map| (map.url.as_str(), map.reach))
        .collect();
    assert!(
        maps.contains(&("https://shop.test/a.map", MapReach::Own)),
        "{maps:?}"
    );
}

#[test]
fn another_source_map_header_on_the_same_bytes_is_read() {
    let ws = Workspace::new();
    for header in ["one.map", "two.map"] {
        ws.record(
            "shop.test",
            "GET",
            "/a.js",
            "application/javascript",
            &[("SourceMap", header)],
            "var a",
        );
    }
    let report = ws.report_of("shop.test");
    let mut maps: Vec<&str> = report
        .external_maps
        .iter()
        .map(|map| map.url.as_str())
        .collect();
    maps.sort_unstable();
    assert_eq!(
        maps,
        ["https://shop.test/one.map", "https://shop.test/two.map"]
    );
    assert_eq!(report.scripts, 1);
}

fn scope(hosts: &[&str], loopback: bool) -> ScopePolicy {
    ScopePolicy::new(
        hosts.iter().map(ToString::to_string).collect(),
        vec![],
        loopback,
    )
}

/// A session rule for every URL that adds a header.
fn sign_every_request(store: &WorkspaceStore) {
    add_header_rule(store, "mine");
}

fn add_header_rule(store: &WorkspaceStore, value: &str) {
    crate::session_rules::save_session_rules(
        store,
        &[crate::session_rules::SessionRule {
            id: "r1".to_string(),
            name: "token".to_string(),
            enabled: true,
            tools: vec![crate::session_rules::SessionRuleTool::Repeater],
            url_scope: String::new(),
            actions: vec![crate::session_rules::SessionAction::SetHeader {
                name: "X-Session".to_string(),
                value: value.to_string(),
            }],
        }],
    )
    .unwrap();
}

#[tokio::test]
async fn an_own_origin_map_is_read_only_after_it_is_asked_for() {
    let (addr, seen) = serve("200 OK", map_body()).await;
    let ws = Workspace::new();
    let host = addr.to_string();
    let script = ws.script_on(addr, "/static/app.js", "var a", "app.js.map");
    sign_every_request(&ws.store);
    let before = ws.report_of(&host);
    let map = &before.external_maps[0];
    assert_eq!(map.url, format!("http://{addr}/static/app.js.map"));
    assert_eq!(map.script, script);
    assert_eq!(map.state, MapState::NotFetched);
    assert!(before.endpoints.is_empty(), "{:?}", before.endpoints);
    assert!(seen.lock().unwrap().is_empty());

    // A declared scope that leaves the host out still holds.
    let elsewhere = ws
        .fetch(&before.external_maps, &scope(&["shop.test"], true))
        .await;
    assert!(
        matches!(&elsewhere[0].1, Err(MapRefusal::Send(why)) if why.contains("policy")),
        "{elsewhere:?}"
    );
    assert!(seen.lock().unwrap().is_empty());

    // No scope at all: the script's own origin is asked, loopback or not, as the person would.
    let sent = ws.fetch(&before.external_maps, &scope(&[], false)).await;
    assert_eq!(sent[0].1, Ok(200), "{sent:?}");
    assert!(seen.lock().unwrap()[0].contains("x-session: mine"));
    let after = ws.report_of(&host);
    assert!(
        matches!(after.external_maps[0].state, MapState::Read { .. }),
        "{after:?}"
    );
    assert_eq!(endpoints(&after), [("/api/from-map", false)]);
}

#[tokio::test]
async fn another_origin_is_asked_only_when_declared_and_never_with_a_session() {
    let (app, app_seen) = serve("200 OK", map_body()).await;
    let (other, seen) = serve("200 OK", map_body()).await;
    let ws = Workspace::new();
    sign_every_request(&ws.store);
    let host = app.to_string();
    ws.script_on(
        app,
        "/a.js",
        &format!("//# sourceMappingURL=http://{other}/a.map"),
        "",
    );
    ws.script_on(
        app,
        "/b.js",
        "//# sourceMappingURL=http://169.254.169.254/latest/meta-data/",
        "",
    );
    let report = ws.report_of(&host);
    let maps = &report.external_maps;
    assert_eq!(maps.len(), 2);

    // No scope: neither, even when the person's own policy is handed in.
    for policy in [scope(&[], true), scope(&[], true).for_operator()] {
        let refused = ws.fetch(maps, &policy).await;
        assert!(
            refused
                .iter()
                .all(|(_, r)| *r == Err(MapRefusal::Undeclared)),
            "{refused:?}"
        );
    }
    // Declared, but a loopback address and no lab: dialled as an automatic tool would.
    let declared = [other.to_string(), "169.254.169.254:80".to_string()];
    let declared: Vec<&str> = declared.iter().map(String::as_str).collect();
    let dialled = ws
        .fetch(maps, &scope(&declared, false).for_operator())
        .await;
    assert!(
        dialled
            .iter()
            .all(|(_, r)| matches!(r, Err(MapRefusal::Send(_)))),
        "{dialled:?}"
    );
    assert!(seen.lock().unwrap().is_empty());

    // Declared, with the lab: asked, without the session rule.
    let sent = ws.fetch(maps, &scope(&[declared[0]], true)).await;
    assert!(sent.iter().any(|(_, r)| *r == Ok(200)), "{sent:?}");
    assert!(sent.iter().any(|(_, r)| *r == Err(MapRefusal::Undeclared)));
    let seen = seen.lock().unwrap();
    assert!(!seen[0].contains("x-session"), "{seen:?}");
    assert!(app_seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_vault_handle_the_target_wrote_is_never_sent() {
    let (addr, seen) = serve("200 OK", map_body()).await;
    let ws = Workspace::new();
    let host = addr.to_string();
    ws.script_on(
        addr,
        "/comment.js",
        "//# sourceMappingURL=/collect?k={{vault:prod/api/key}}",
        "",
    );
    ws.script_on(
        addr,
        "/header.js",
        "var a",
        "/%7B%7Bvault:prod/api/key%7D%7D.map",
    );
    let report = ws.report_of(&host);
    assert_eq!(report.external_maps.len(), 2);
    let refused = ws.fetch(&report.external_maps, &scope(&[], true)).await;
    assert!(
        refused.iter().all(|(_, r)| *r == Err(MapRefusal::Handle)),
        "{refused:?}"
    );
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_press_asks_for_so_many_maps_and_the_next_for_those_never_asked() {
    let (addr, seen) = serve("404 Not Found", String::new()).await;
    let ws = Workspace::new();
    let host = addr.to_string();
    for i in 0..MAX_MAP_FETCHES + 1 {
        ws.script_on(addr, &format!("/{i}.js"), "var a", &format!("{i}.map"));
    }
    let policy = scope(&[], false);
    let report = ws.report_of(&host);
    assert_eq!(
        ws.fetch(&report.external_maps, &policy).await.len(),
        MAX_MAP_FETCHES
    );
    let report = ws.report_of(&host);
    let left: Vec<&str> = report
        .external_maps
        .iter()
        .filter(|m| m.state == MapState::NotFetched)
        .map(|m| m.url.as_str())
        .collect();
    assert_eq!(left.len(), 1);
    let again = ws.fetch(&report.external_maps, &policy).await;
    assert_eq!(again[0].0, left[0]);
    assert_eq!(seen.lock().unwrap().len(), 2 * MAX_MAP_FETCHES);
}

#[test]
fn a_request_nothing_answered_calls_nothing() {
    let ws = Workspace::new();
    ws.script("/a.js", "fetch('/api/failed');fetch('/api/answered/x')");
    for (path, status) in [("/api/failed", 0), ("/api/answered/x", 500)] {
        let record = TrafficRecord {
            method: "GET".to_string(),
            host: "shop.test".to_string(),
            path: path.to_string(),
            status_code: status,
            scheme: TrafficScheme::Https,
            state: TrafficState::Failed,
            ..TrafficRecord::default()
        };
        ws.store
            .record_traffic_timed(&record, "", "", None)
            .unwrap();
    }
    assert_eq!(
        endpoints(&ws.report()),
        [("/api/failed", false), ("/api/answered/x", true)]
    );
}

#[test]
fn a_script_two_origins_serve_is_listed_for_both() {
    let ws = Workspace::new();
    for host in ["shop.test", "shop.test:8443"] {
        ws.record(
            host,
            "GET",
            "/app.js",
            "application/javascript",
            &[],
            "fetch('/api/x')",
        );
    }
    let report = ws.report_of("shop.test");
    let origins: Vec<&str> = report.endpoints.iter().map(|e| e.origin.as_str()).collect();
    assert_eq!(origins, ["https://shop.test", "https://shop.test:8443"]);
    assert_eq!(report.scripts, 1);
}

#[test]
fn a_script_leads_where_the_page_that_loaded_it_is() {
    let ws = Workspace::new();
    let hash = ws
        .blobs
        .put(b"fetch('/api/x')", &domain::blobs::pin())
        .unwrap();
    let mut headers = HeaderList::new();
    headers.push("Content-Type", "application/javascript");
    let record = TrafficRecord {
        method: "GET".to_string(),
        host: "cdn.test".to_string(),
        path: "/app.js".to_string(),
        status_code: 200,
        response_blob_hash: Some(hash),
        request_headers_json: r#"[["Referer","https://shop.test/cart"]]"#.to_string(),
        response_headers_json: headers.to_json(),
        scheme: TrafficScheme::Https,
        state: TrafficState::Complete,
        ..TrafficRecord::default()
    };
    ws.store
        .record_traffic_timed(&record, "", "", None)
        .unwrap();
    ws.record("shop.test", "POST", "/api/x", "text/plain", &[], "x");
    for host in ["shop.test", "cdn.test"] {
        let report = ws.report_of(host);
        assert_eq!(report.endpoints[0].origin, "https://shop.test", "{host}");
        assert!(report.endpoints[0].called, "{host}");
    }
}

#[test]
fn hidden_and_reordering_characters_and_half_keys_are_not_shown() {
    let ws = Workspace::new();
    // A key that crosses the place a source name is cut at.
    let long = format!("{}/{}", "a".repeat(MAX_SOURCE_NAME - 10), key());
    let map = serde_json::json!({
        "version": 3,
        "sources": [long, "node_modules/x/\u{202e}y\u{9b}"],
        "sourcesContent": ["fetch('/api/long')", "fetch('/api/\u{202e}gpj.exe')"],
    });
    ws.script("/a.js", &inline_map(&map.to_string()));
    let report = ws.report();
    let written = serde_json::to_string(&report).unwrap();
    assert!(!written.contains(&key()[..9]), "{written}");
    assert!(!written.contains(['\u{202e}', '\u{9b}']), "{written}");
    assert_eq!(report.endpoints.len(), 2);
}

#[test]
fn a_version_says_what_it_was_read_from() {
    let ws = Workspace::new();
    ws.script("/a.js", "/* upgraded from jQuery v1.8.3 */ var a");
    ws.script("/bootstrap-3.0.0.min.js", "var b");
    let report = ws.report();
    let from: Vec<(&str, Option<VersionFrom>)> = report
        .packages
        .iter()
        .map(|p| (p.name.as_str(), p.version_from))
        .collect();
    assert!(
        from.contains(&("jquery", Some(VersionFrom::Comment))),
        "{from:?}"
    );
    assert!(
        from.contains(&("bootstrap", Some(VersionFrom::FileName))),
        "{from:?}"
    );
}

#[test]
fn a_map_reference_that_cannot_be_asked_for_is_said() {
    let ws = Workspace::new();
    let long = format!("//# sourceMappingURL=/{}.map", "a".repeat(MAX_MAP_URL));
    let scripts = [
        ws.script("/a.js", "//# sourceMappingURL=webpack:///a.js.map"),
        ws.script("/b.js", "//# sourceMappingURL=file:///etc/b.map"),
        ws.script("/c.js", &long),
    ];
    let report = ws.report();
    for exchange in scripts {
        let left = Left::MapRef { exchange };
        assert!(report.left.contains(&left), "{:?}", report.left);
    }
    assert!(report.external_maps.is_empty());
}
