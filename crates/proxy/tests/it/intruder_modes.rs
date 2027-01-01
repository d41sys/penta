use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use proxy::intruder::{
    IntruderConfig, IntruderMode, MAX_INTRUDER_REQUESTS, auto_mark_url_and_json_markers,
    expand_intruder_requests, run_intruder_batch, try_expand_intruder_requests,
};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedRequest {
    method: String,
    path_and_query: String,
    headers: BTreeMap<String, String>,
    body: String,
}

async fn start_recording_server() -> Result<
    (SocketAddr, Arc<Mutex<Vec<RecordedRequest>>>, JoinHandle<()>),
    Box<dyn std::error::Error>,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let recorded: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_bg = Arc::clone(&recorded);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let rec = Arc::clone(&recorded_bg);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let rec = Arc::clone(&rec);
                    async move {
                        let method = req.method().as_str().to_string();
                        let path_and_query = req
                            .uri()
                            .path_and_query()
                            .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                        let mut headers = BTreeMap::new();
                        for (k, v) in req.headers() {
                            if let Ok(val) = v.to_str() {
                                headers.insert(k.as_str().to_ascii_lowercase(), val.to_string());
                            }
                        }
                        let body_bytes = match req.into_body().collect().await {
                            Ok(collected) => collected.to_bytes(),
                            Err(_) => Bytes::new(),
                        };
                        let body = String::from_utf8_lossy(&body_bytes).into_owned();
                        if let Ok(mut guard) = rec.lock() {
                            guard.push(RecordedRequest {
                                method: method.clone(),
                                path_and_query: path_and_query.clone(),
                                headers,
                                body: body.clone(),
                            });
                        }
                        let payload = format!("{method}|{path_and_query}|{body}");
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(payload)))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    Ok((addr, recorded, handle))
}

fn fast_pacer() -> EgressPacer {
    EgressPacer::new(PaceConfig {
        requests_per_second: 1000.0,
        burst: 1000.0,
    })
}

fn snapshot_recorded(recorded: &Arc<Mutex<Vec<RecordedRequest>>>) -> Vec<RecordedRequest> {
    recorded
        .lock()
        .map_or_else(|e| e.into_inner().clone(), |g| g.clone())
}

#[tokio::test]
async fn intruder_four_modes_execute_accurately_against_loopback()
-> Result<(), Box<dyn std::error::Error>> {
    let (addr, recorded, server) = start_recording_server().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = fast_pacer();
    let store = WorkspaceStore::open_in_memory()?;

    // 1. Sniper: steps list 0 across each marker position in turn, keeping defaults elsewhere
    let sniper_cfg = IntruderConfig {
        method: "POST".to_string(),
        url_template: format!("http://{addr}/sniper/§defA§"),
        headers: HeaderList::new(),
        body_template: "b=§defB§".to_string(),
        mode: IntruderMode::Sniper,
        payload_lists: vec![vec!["x".to_string(), "y".to_string()]],
        max_requests: 20,
        tags: false,
    };
    let sniper_res = run_intruder_batch(&sniper_cfg, &policy, &pacer, &store, None, None).await;
    assert_eq!(sniper_res.total_sent, 4);
    assert!(sniper_res.rows.iter().all(|r| r.status_code == Some(200)));

    let sniper_seen: Vec<(String, String)> = snapshot_recorded(&recorded)
        .into_iter()
        .map(|r| (r.path_and_query, r.body))
        .collect();
    assert_eq!(
        sniper_seen,
        vec![
            ("/sniper/x".to_string(), "b=defB".to_string()),
            ("/sniper/y".to_string(), "b=defB".to_string()),
            ("/sniper/defA".to_string(), "b=x".to_string()),
            ("/sniper/defA".to_string(), "b=y".to_string()),
        ]
    );

    if let Ok(mut guard) = recorded.lock() {
        guard.clear();
    }

    // 2. BatteringRam: puts the same payload into every marker simultaneously
    let ram_cfg = IntruderConfig {
        method: "POST".to_string(),
        url_template: format!("http://{addr}/ram/§a§"),
        headers: HeaderList::from_iter([("x-token".to_string(), "tok-§b§".to_string())]),
        body_template: "{\"v\":\"§c§\"}".to_string(),
        mode: IntruderMode::BatteringRam,
        payload_lists: vec![vec!["one".to_string(), "two".to_string()]],
        max_requests: 20,
        tags: false,
    };
    let ram_res = run_intruder_batch(&ram_cfg, &policy, &pacer, &store, None, None).await;
    assert_eq!(ram_res.total_sent, 2);
    let ram_seen = snapshot_recorded(&recorded);
    assert_eq!(ram_seen.len(), 2);
    assert_eq!(ram_seen[0].path_and_query, "/ram/one");
    assert_eq!(
        ram_seen[0].headers.get("x-token").map(String::as_str),
        Some("tok-one")
    );
    assert_eq!(ram_seen[0].body, "{\"v\":\"one\"}");
    assert_eq!(ram_seen[1].path_and_query, "/ram/two");
    assert_eq!(
        ram_seen[1].headers.get("x-token").map(String::as_str),
        Some("tok-two")
    );
    assert_eq!(ram_seen[1].body, "{\"v\":\"two\"}");

    if let Ok(mut guard) = recorded.lock() {
        guard.clear();
    }

    // 3. Pitchfork: zips lists in parallel up to shortest list length
    let pitch_cfg = IntruderConfig {
        method: "POST".to_string(),
        url_template: format!("http://{addr}/pitch/§u§"),
        headers: HeaderList::new(),
        body_template: "p=§p§".to_string(),
        mode: IntruderMode::Pitchfork,
        payload_lists: vec![
            vec!["alice".to_string(), "bob".to_string(), "carol".to_string()],
            vec!["10".to_string(), "20".to_string()],
        ],
        max_requests: 20,
        tags: false,
    };
    let pitch_res = run_intruder_batch(&pitch_cfg, &policy, &pacer, &store, None, None).await;
    assert_eq!(pitch_res.total_sent, 2);
    let pitch_seen: Vec<(String, String)> = snapshot_recorded(&recorded)
        .into_iter()
        .map(|r| (r.path_and_query, r.body))
        .collect();
    assert_eq!(
        pitch_seen,
        vec![
            ("/pitch/alice".to_string(), "p=10".to_string()),
            ("/pitch/bob".to_string(), "p=20".to_string()),
        ]
    );

    if let Ok(mut guard) = recorded.lock() {
        guard.clear();
    }

    // 4. ClusterBomb: full cartesian product (2 x 3 = 6)
    let cb_cfg = IntruderConfig {
        method: "POST".to_string(),
        url_template: format!("http://{addr}/cb/§u§"),
        headers: HeaderList::new(),
        body_template: "id=§id§".to_string(),
        mode: IntruderMode::ClusterBomb,
        payload_lists: vec![
            vec!["u1".to_string(), "u2".to_string()],
            vec!["1".to_string(), "2".to_string(), "3".to_string()],
        ],
        max_requests: 20,
        tags: false,
    };
    let cb_res = run_intruder_batch(&cb_cfg, &policy, &pacer, &store, None, None).await;
    assert_eq!(cb_res.total_sent, 6);
    let cb_seen: Vec<(String, String)> = snapshot_recorded(&recorded)
        .into_iter()
        .map(|r| (r.path_and_query, r.body))
        .collect();
    assert_eq!(
        cb_seen,
        vec![
            ("/cb/u1".to_string(), "id=1".to_string()),
            ("/cb/u1".to_string(), "id=2".to_string()),
            ("/cb/u1".to_string(), "id=3".to_string()),
            ("/cb/u2".to_string(), "id=1".to_string()),
            ("/cb/u2".to_string(), "id=2".to_string()),
            ("/cb/u2".to_string(), "id=3".to_string()),
        ]
    );

    server.abort();
    Ok(())
}

#[tokio::test]
async fn cluster_bomb_exceeding_cap_fails_closed_without_oom_or_network_traffic()
-> Result<(), Box<dyn std::error::Error>> {
    let (addr, recorded, server) = start_recording_server().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = fast_pacer();
    let store = WorkspaceStore::open_in_memory()?;

    // Case 1: exceeds per-config max_requests (4 x 4 = 16 > 10)
    let small_cap_cfg = IntruderConfig {
        method: "GET".to_string(),
        url_template: format!("http://{addr}/cap/§a§/§b§"),
        headers: HeaderList::new(),
        body_template: String::new(),
        mode: IntruderMode::ClusterBomb,
        payload_lists: vec![
            vec!["1".into(), "2".into(), "3".into(), "4".into()],
            vec!["a".into(), "b".into(), "c".into(), "d".into()],
        ],
        max_requests: 10,
        tags: false,
    };
    assert!(try_expand_intruder_requests(&small_cap_cfg).is_err());
    assert!(expand_intruder_requests(&small_cap_cfg).is_empty());

    let res = run_intruder_batch(&small_cap_cfg, &policy, &pacer, &store, None, None).await;
    assert_eq!(res.total_sent, 0);
    assert_eq!(res.rows.len(), 1);
    assert!(res.rows[0].error.is_some());
    assert!(snapshot_recorded(&recorded).is_empty());

    // Case 2: astronomical combinatorial explosion (100^8) fails closed with zero OOM
    let huge_list: Vec<String> = (0..100).map(|i| i.to_string()).collect();
    let oom_cfg = IntruderConfig {
        method: "GET".to_string(),
        url_template: format!("http://{addr}/§a§/§b§/§c§/§d§/§e§/§f§/§g§/§h§"),
        headers: HeaderList::new(),
        body_template: String::new(),
        mode: IntruderMode::ClusterBomb,
        payload_lists: vec![huge_list; 8],
        max_requests: MAX_INTRUDER_REQUESTS * 10,
        tags: false,
    };
    let err = try_expand_intruder_requests(&oom_cfg);
    assert!(err.is_err());
    let oom_res = run_intruder_batch(&oom_cfg, &policy, &pacer, &store, None, None).await;
    assert_eq!(oom_res.total_sent, 0);
    assert!(snapshot_recorded(&recorded).is_empty());

    server.abort();
    Ok(())
}

#[tokio::test]
async fn intruder_expands_markers_in_method_url_headers_and_body_and_rejects_crlf()
-> Result<(), Box<dyn std::error::Error>> {
    let (addr, recorded, server) = start_recording_server().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = fast_pacer();
    let store = WorkspaceStore::open_in_memory()?;

    // Markers across method, URL, header value, and body via Pitchfork
    let cfg = IntruderConfig {
        method: "§GET§".to_string(),
        url_template: format!("http://{addr}/api/§v1§"),
        headers: HeaderList::from_iter([("X-Role".to_string(), "role-§guest§".to_string())]),
        body_template: "payload=§init§".to_string(),
        mode: IntruderMode::Pitchfork,
        payload_lists: vec![
            vec!["POST".to_string(), "PUT".to_string()],
            vec!["items".to_string(), "orders".to_string()],
            vec!["admin".to_string(), "auditor".to_string()],
            vec!["alpha".to_string(), "beta".to_string()],
        ],
        max_requests: 10,
        tags: false,
    };

    let res = run_intruder_batch(&cfg, &policy, &pacer, &store, None, None).await;
    assert_eq!(res.total_sent, 2);
    let seen = snapshot_recorded(&recorded);
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].path_and_query, "/api/items");
    assert_eq!(
        seen[0].headers.get("x-role").map(String::as_str),
        Some("role-admin")
    );
    assert_eq!(seen[0].body, "payload=alpha");

    assert_eq!(seen[1].method, "PUT");
    assert_eq!(seen[1].path_and_query, "/api/orders");
    assert_eq!(
        seen[1].headers.get("x-role").map(String::as_str),
        Some("role-auditor")
    );
    assert_eq!(seen[1].body, "payload=beta");

    if let Ok(mut guard) = recorded.lock() {
        guard.clear();
    }

    // CRLF, LF, NUL, and invalid HTTP header/method characters must fail closed with zero traffic
    for bad_header_payload in [
        "ok\r\nX-Injected: pwn",
        "ok\nX-Injected: pwn",
        "ok\0null",
        "ok\rCR",
    ] {
        let crlf_cfg = IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{addr}/api/test"),
            headers: HeaderList::from_iter([("X-Test".to_string(), "§safe§".to_string())]),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![vec![bad_header_payload.to_string()]],
            max_requests: 10,
            tags: false,
        };
        assert!(
            try_expand_intruder_requests(&crlf_cfg).is_err(),
            "expected CRLF/NUL header payload {bad_header_payload:?} to be rejected"
        );
        let run = run_intruder_batch(&crlf_cfg, &policy, &pacer, &store, None, None).await;
        assert_eq!(run.total_sent, 0);
        assert!(run.rows[0].error.is_some());
    }

    // Invalid expanded HTTP method must also fail closed
    let bad_method_cfg = IntruderConfig {
        method: "§GET§".to_string(),
        url_template: format!("http://{addr}/api/test"),
        headers: HeaderList::new(),
        body_template: String::new(),
        mode: IntruderMode::Sniper,
        payload_lists: vec![vec!["GET\r\nX-Evil: 1".to_string()]],
        max_requests: 10,
        tags: false,
    };
    assert!(try_expand_intruder_requests(&bad_method_cfg).is_err());
    let method_run = run_intruder_batch(&bad_method_cfg, &policy, &pacer, &store, None, None).await;
    assert_eq!(method_run.total_sent, 0);
    assert!(snapshot_recorded(&recorded).is_empty());

    server.abort();
    Ok(())
}

#[tokio::test]
async fn empty_payload_substitutes_empty_string_instead_of_default_marker_text()
-> Result<(), Box<dyn std::error::Error>> {
    let (addr, recorded, server) = start_recording_server().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = fast_pacer();
    let store = WorkspaceStore::open_in_memory()?;

    // Sniper with empty string payload "" across two markers with non-empty defaults
    let sniper_empty = IntruderConfig {
        method: "POST".to_string(),
        url_template: format!("http://{addr}/empty?a=§defaultA§"),
        headers: HeaderList::new(),
        body_template: "b=§defaultB§".to_string(),
        mode: IntruderMode::Sniper,
        payload_lists: vec![vec![String::new()]],
        max_requests: 10,
        tags: false,
    };
    let expanded = try_expand_intruder_requests(&sniper_empty).map_err(std::io::Error::other)?;
    assert_eq!(expanded.len(), 2);
    assert_eq!(expanded[0].url, format!("http://{addr}/empty?a="));
    assert_eq!(expanded[0].body, b"b=defaultB");
    assert_eq!(expanded[1].url, format!("http://{addr}/empty?a=defaultA"));
    assert_eq!(expanded[1].body, b"b=");

    let run = run_intruder_batch(&sniper_empty, &policy, &pacer, &store, None, None).await;
    assert_eq!(run.total_sent, 2);
    let seen: Vec<(String, String)> = snapshot_recorded(&recorded)
        .into_iter()
        .map(|r| (r.path_and_query, r.body))
        .collect();
    assert_eq!(
        seen,
        vec![
            ("/empty?a=".to_string(), "b=defaultB".to_string()),
            ("/empty?a=defaultA".to_string(), "b=".to_string()),
        ]
    );

    // BatteringRam with empty string clears all markers simultaneously
    let ram_empty = IntruderConfig {
        mode: IntruderMode::BatteringRam,
        ..sniper_empty
    };
    let ram_expanded = try_expand_intruder_requests(&ram_empty).map_err(std::io::Error::other)?;
    assert_eq!(ram_expanded.len(), 1);
    assert_eq!(ram_expanded[0].url, format!("http://{addr}/empty?a="));
    assert_eq!(ram_expanded[0].body, b"b=");

    server.abort();
    Ok(())
}

#[tokio::test]
async fn auto_mark_url_and_json_markers_handles_valid_and_malformed_inputs_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let (addr, recorded, server) = start_recording_server().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = fast_pacer();
    let store = WorkspaceStore::open_in_memory()?;

    let raw_url = format!("http://{addr}/search?q=hello&page=1#frag");
    let raw_body =
        r#"{"user":"alice","limit":10,"active":true,"nested":{"k":"v"},"tags":["a"],"nil":null}"#;
    let (marked_url, marked_body) = auto_mark_url_and_json_markers(&raw_url, raw_body);

    assert_eq!(
        marked_url,
        format!("http://{addr}/search?q=§hello§&page=§1§#frag")
    );
    assert!(marked_body.contains("\"user\":\"§alice§\""));
    assert!(marked_body.contains("\"limit\":§10§"));
    assert!(marked_body.contains("\"active\":§true§"));
    assert!(marked_body.contains("\"nested\":{\"k\":\"v\"}"));
    assert!(marked_body.contains("\"tags\":[\"a\"]"));
    assert!(marked_body.contains("\"nil\":null"));

    // Malformed JSON and non-query URL must never panic and return safely
    let (plain_url, bad_json) =
        auto_mark_url_and_json_markers("http://127.0.0.1:8080/no-query", "{malformed json");
    assert_eq!(plain_url, "http://127.0.0.1:8080/no-query");
    assert_eq!(bad_json, "{malformed json");

    // Feed auto-marked templates into live Sniper batch against loopback
    let cfg = IntruderConfig {
        method: "POST".to_string(),
        url_template: marked_url,
        headers: HeaderList::new(),
        body_template: marked_body,
        mode: IntruderMode::Sniper,
        payload_lists: vec![vec!["99".to_string()]],
        max_requests: 20,
        tags: false,
    };
    let res = run_intruder_batch(&cfg, &policy, &pacer, &store, None, None).await;
    // 2 query markers (q, page) + 3 top-level JSON markers (active, limit, user) = 5 requests
    assert_eq!(res.total_sent, 5);
    assert!(res.rows.iter().all(|r| r.status_code == Some(200)));

    let seen = snapshot_recorded(&recorded);
    assert_eq!(seen.len(), 5);
    assert!(
        seen.iter()
            .any(|r| r.path_and_query == "/search?q=99&page=1")
    );
    assert!(
        seen.iter()
            .any(|r| r.path_and_query == "/search?q=hello&page=99")
    );
    assert!(seen.iter().any(|r| r.body.contains("\"user\":\"99\"")));
    assert!(seen.iter().any(|r| r.body.contains("\"limit\":99")));

    server.abort();
    Ok(())
}

fn numbers_and_prefixed_words() -> Vec<proxy::payloads::PayloadSet> {
    use proxy::payloads::{NumberFormat, PayloadSet, PayloadSource, ProcessingRule};
    vec![
        PayloadSet {
            source: PayloadSource::Numbers {
                from: 1,
                to: 3,
                step: 1,
                format: NumberFormat::Decimal,
                min_digits: 0,
            },
            processing: Vec::new(),
            url_encode_chars: None,
        },
        PayloadSet {
            source: PayloadSource::List {
                items: vec!["a b".to_string(), "c".to_string()],
            },
            processing: vec![ProcessingRule::Prefix {
                value: "p-".to_string(),
            }],
            url_encode_chars: None,
        },
    ]
}

#[tokio::test]
async fn attack_generates_sets_sends_baseline_and_greps_responses_concurrently()
-> Result<(), Box<dyn std::error::Error>> {
    use proxy::intruder::{
        AttackContext, AttackControl, ExtractRule, GrepSettings, IntruderAttack, ResourcePool,
        preview_intruder_attack, run_intruder_attack,
    };
    let (addr, recorded, server) = start_recording_server().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = fast_pacer();
    let store = WorkspaceStore::open_in_memory()?;
    let attack = IntruderAttack {
        request: IntruderConfig {
            method: "POST".to_string(),
            url_template: format!("http://{addr}/item/§1§"),
            headers: HeaderList::new(),
            body_template: "q=§x§".to_string(),
            mode: IntruderMode::ClusterBomb,
            payload_lists: Vec::new(),
            max_requests: 50,
            tags: false,
        },
        payload_sets: numbers_and_prefixed_words(),
        grep: GrepSettings {
            match_terms: vec!["ITEM/2".to_string()],
            extract: vec![ExtractRule {
                name: "echo".to_string(),
                pattern: r"q=([^|]*)$".to_string(),
            }],
            flag_reflected: true,
            ..GrepSettings::default()
        },
        pool: ResourcePool {
            concurrency: 4,
            ..ResourcePool::default()
        },
        send_baseline: true,
    };

    let preview = preview_intruder_attack(&attack);
    assert_eq!(preview.positions, ["1", "x"]);
    assert_eq!(preview.payload_counts, [3, 2]);
    assert_eq!(preview.planned_requests, 6);
    assert_eq!(preview.error, None);

    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let mut streamed = 0usize;
    let result =
        run_intruder_attack(&attack, ctx, &AttackControl::default(), |_| streamed += 1).await;

    assert_eq!(streamed, 7);
    assert_eq!(result.total_sent, 7);
    assert!(!result.stopped);
    let indices: Vec<usize> = result.rows.iter().map(|r| r.index).collect();
    assert_eq!(indices, [0, 1, 2, 3, 4, 5, 6]);
    let baseline = &result.rows[0];
    assert!(baseline.payloads.is_empty());
    assert_eq!(baseline.extracts, ["x"]);
    assert!(!baseline.reflected);
    let sent = snapshot_recorded(&recorded);
    assert!(
        sent.iter()
            .any(|r| r.path_and_query == "/item/1" && r.body == "q=x")
    );
    assert!(
        sent.iter()
            .any(|r| r.path_and_query == "/item/3" && r.body == "q=p-a%20b")
    );
    for row in &result.rows[1..] {
        assert_eq!(row.status_code, Some(200));
        assert!(
            row.reflected,
            "payloads {:?} echoed by the server",
            row.payloads
        );
        assert_eq!(row.matches, [row.url.ends_with("/item/2")]);
        assert_eq!(row.extracts, [row.payloads[1].clone()]);
    }
    assert_eq!(
        result.rows.iter().filter(|r| r.matches == [true]).count(),
        2
    );
    server.abort();
    Ok(())
}

#[tokio::test]
async fn attack_pauses_on_grep_match_and_stops_without_sending_the_rest()
-> Result<(), Box<dyn std::error::Error>> {
    use proxy::intruder::{
        AttackContext, AttackControl, GrepSettings, IntruderAttack, ResourcePool,
        run_intruder_attack,
    };
    let (addr, recorded, server) = start_recording_server().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = fast_pacer();
    let store = WorkspaceStore::open_in_memory()?;
    let attack = IntruderAttack {
        request: IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{addr}/u/§name§"),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![
                ["miss", "hit", "later1", "later2"]
                    .map(String::from)
                    .to_vec(),
            ],
            max_requests: 50,
            tags: false,
        },
        payload_sets: Vec::new(),
        grep: GrepSettings {
            match_terms: vec!["/u/hit".to_string()],
            pause_on_match: true,
            ..GrepSettings::default()
        },
        pool: ResourcePool::default(),
        send_baseline: false,
    };
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let control = AttackControl::default();
    let watcher = async {
        while !control.is_paused() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // Paused rows stay unsent while the operator looks.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let sent_while_paused = snapshot_recorded(&recorded).len();
        control.stop();
        sent_while_paused
    };
    let (result, sent_while_paused) =
        tokio::join!(run_intruder_attack(&attack, ctx, &control, |_| {}), watcher);

    assert_eq!(sent_while_paused, 2);
    assert!(result.stopped);
    assert_eq!(result.total_sent, 2);
    let paths: Vec<String> = snapshot_recorded(&recorded)
        .into_iter()
        .map(|r| r.path_and_query)
        .collect();
    assert_eq!(paths, ["/u/miss", "/u/hit"]);

    let stopped_before = AttackControl::default();
    stopped_before.stop();
    let none = run_intruder_attack(&attack, ctx, &stopped_before, |_| {}).await;
    assert_eq!(none.total_sent, 0);
    assert!(none.rows.is_empty());
    server.abort();
    Ok(())
}

#[tokio::test]
async fn recursive_grep_sends_one_request_at_a_time_and_feeds_each_response_forward()
-> Result<(), Box<dyn std::error::Error>> {
    use proxy::payloads::{PayloadSet, PayloadSource, ProcessingRule, RecursiveGrep};
    use proxy::{
        AttackContext, AttackControl, GrepSettings, IntruderAttack, ResourcePool,
        preview_intruder_attack, run_intruder_attack,
    };

    let (addr, recorded, handle) = start_recording_server().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let pacer = fast_pacer();
    // The server echoes `GET|/c/<payload>|`; the payload grows by one "a" per request (the
    // set's suffix rule) and the chain ends when the echo no longer matches 1 to 3 "a"s.
    let chained = |max_requests: usize, stop_on_duplicate: bool| IntruderAttack {
        request: IntruderConfig {
            method: "GET".to_string(),
            url_template: format!("http://{addr}/c/§seed§"),
            headers: HeaderList::new(),
            body_template: String::new(),
            mode: IntruderMode::Sniper,
            payload_lists: Vec::new(),
            max_requests,
            tags: false,
        },
        payload_sets: vec![PayloadSet {
            source: PayloadSource::RecursiveGrep(RecursiveGrep {
                initial: "a".into(),
                start_after: String::new(),
                end_at: String::new(),
                regex: r"/c/(a{1,3})\|".into(),
                stop_on_duplicate,
                exclude_headers: true,
            }),
            processing: vec![ProcessingRule::Suffix { value: "a".into() }],
            url_encode_chars: Some(String::new()),
        }],
        grep: GrepSettings::default(),
        pool: ResourcePool {
            concurrency: 8,
            ..ResourcePool::default()
        },
        send_baseline: false,
    };
    let attack = |max_requests: usize| chained(max_requests, false);
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let ctx = || AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };

    assert_eq!(preview_intruder_attack(&attack(50)).planned_requests, 50);
    let res = run_intruder_attack(&attack(50), ctx(), &AttackControl::default(), |_| {}).await;
    let paths: Vec<String> = snapshot_recorded(&recorded)
        .into_iter()
        .map(|r| r.path_and_query)
        .collect();
    assert_eq!(paths, ["/c/aa", "/c/aaa", "/c/aaaa"]);
    assert_eq!(res.total_sent, 3);
    assert_eq!(res.rows.len(), 3);
    assert_eq!(res.rows[2].payloads, ["aaaa"]);

    // Stop on duplicate compares with the payload sent ("aa", after the suffix rule), which
    // the server echoes back, so the chain ends after the first request.
    let echoed =
        run_intruder_attack(&chained(50, true), ctx(), &AttackControl::default(), |_| {}).await;
    assert_eq!(echoed.total_sent, 1);

    // The request limit ends the chain too.
    let capped = run_intruder_attack(&attack(2), ctx(), &AttackControl::default(), |_| {}).await;
    assert_eq!(capped.total_sent, 2);

    // Every request is still scope-checked: out of scope, nothing is sent and the chain stops.
    let elsewhere = ScopePolicy::new(vec!["example.invalid".to_string()], vec![], true);
    let denied = run_intruder_attack(
        &attack(50),
        AttackContext {
            policy: &elsewhere,
            ..ctx()
        },
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert_eq!(denied.total_sent, 0);
    assert_eq!(denied.rows.len(), 1);
    assert!(denied.rows[0].error.is_some());

    // A cluster bomb chains when the recursive set is the last one, as here.
    let mut cluster = attack(50);
    cluster.request.mode = IntruderMode::ClusterBomb;
    assert_eq!(preview_intruder_attack(&cluster).error, None);
    handle.abort();
    Ok(())
}

/// A payload made from the value its position has in the request is made from what the tags
/// there make, not from how they are written.
#[tokio::test]
async fn a_payload_is_made_from_what_the_positions_tags_make()
-> Result<(), Box<dyn std::error::Error>> {
    use proxy::intruder::{
        AttackContext, AttackControl, GrepSettings, IntruderAttack, ResourcePool,
        preview_intruder_attack, run_intruder_attack,
    };
    use proxy::payloads::{PayloadSet, PayloadSource, ProcessingRule};
    let (addr, recorded, server) = start_recording_server().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = fast_pacer();
    let store = WorkspaceStore::open_in_memory()?;
    let mut attack = IntruderAttack {
        request: IntruderConfig {
            method: "POST".to_string(),
            url_template: format!("http://{addr}/"),
            headers: HeaderList::new(),
            body_template: "a=§<@base64_encode>bob</@base64_encode>§&b=§amy§".to_string(),
            mode: IntruderMode::Sniper,
            payload_lists: Vec::new(),
            max_requests: 10,
            tags: true,
        },
        payload_sets: vec![PayloadSet {
            source: PayloadSource::List {
                items: vec!["{base}!".to_string()],
            },
            processing: vec![ProcessingRule::ReplaceBase {
                placeholder: "{base}".to_string(),
            }],
            url_encode_chars: Some(String::new()),
        }],
        grep: GrepSettings::default(),
        pool: ResourcePool::default(),
        send_baseline: false,
    };
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    run_intruder_attack(&attack, ctx, &AttackControl::default(), |_| {}).await;
    let bodies: Vec<String> = snapshot_recorded(&recorded)
        .into_iter()
        .map(|r| r.body)
        .collect();
    assert_eq!(bodies, ["a=Ym9i!&b=amy", "a=Ym9i&b=amy!"]);

    // One that cannot be made refuses the attack, with the reason.
    recorded.lock().map_err(|e| e.to_string())?.clear();
    attack.request.body_template = "§<@hex_decode>zz</@hex_decode>§".to_string();
    let why = preview_intruder_attack(&attack).error.unwrap_or_default();
    assert!(why.contains("hex_decode"), "{why}");
    let res = run_intruder_attack(&attack, ctx, &AttackControl::default(), |_| {}).await;
    assert_eq!(res.total_sent, 0);
    assert!(snapshot_recorded(&recorded).is_empty());

    // Bytes that are not text only matter to a payload made from them.
    attack.request.body_template = "§<@gzip_compress>x</@gzip_compress>§".to_string();
    let why = preview_intruder_attack(&attack).error.unwrap_or_default();
    assert!(why.contains("no payload can be made from it"), "{why}");
    attack.payload_sets[0].processing.clear();
    let res = run_intruder_attack(&attack, ctx, &AttackControl::default(), |_| {}).await;
    assert_eq!(res.total_sent, 1);
    let sent = snapshot_recorded(&recorded);
    assert_eq!(sent[0].body, "{base}!");
    server.abort();
    Ok(())
}

/// Tags run on each request once its payload is in it: the payload is data, even when it reads
/// like a tag, and one a tag cannot convert costs its own row only.
#[tokio::test]
async fn tags_run_around_each_payload_as_it_is_sent() -> Result<(), Box<dyn std::error::Error>> {
    let (addr, recorded, server) = start_recording_server().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = fast_pacer();
    let store = WorkspaceStore::open_in_memory()?;
    let mut cfg = IntruderConfig {
        method: "POST".to_string(),
        url_template: format!("http://{addr}/<@url_encode>a b</@url_encode>"),
        headers: HeaderList::from_iter([("X-Sum".to_string(), "<@md5>§x§</@md5>".to_string())]),
        body_template: "v=<@base64_encode>u:§x§</@base64_encode>".to_string(),
        mode: IntruderMode::BatteringRam,
        payload_lists: vec![vec!["bob".to_string(), "<@uuid/>".to_string()]],
        max_requests: 10,
        tags: true,
    };
    let res = run_intruder_batch(&cfg, &policy, &pacer, &store, None, None).await;
    assert_eq!(res.total_sent, 2);
    let seen = snapshot_recorded(&recorded);
    let bodies: Vec<&str> = seen.iter().map(|r| r.body.as_str()).collect();
    // "u:bob" and "u:<@uuid/>".
    assert_eq!(bodies, ["v=dTpib2I=", "v=dTo8QHV1aWQvPg=="]);
    for request in &seen {
        assert_eq!(request.path_and_query, "/a%20b");
        let length = request.body.len().to_string();
        assert_eq!(request.headers.get("content-length"), Some(&length));
    }
    let sum = seen[0].headers.get("x-sum").map(String::as_str);
    assert_eq!(sum, Some("9f9d51bc70ef21ca5c14f307980a29d8"));
    // History has what was sent.
    let recorded_urls: Vec<i64> = res.rows.iter().filter_map(|r| r.traffic_id).collect();
    assert_eq!(recorded_urls.len(), 2);
    for id in recorded_urls {
        let record = store.get_traffic_by_id(id)?.ok_or("no record")?;
        assert_eq!(record.path, "/a%20b");
    }

    // One payload that is not hex: its row says so and the others go.
    recorded.lock().map_err(|e| e.to_string())?.clear();
    cfg.headers = HeaderList::new();
    cfg.body_template = "<@hex_decode>§61§</@hex_decode>".to_string();
    cfg.payload_lists = vec![vec!["62".into(), "zz".into(), "63".into()]];
    let res = run_intruder_batch(&cfg, &policy, &pacer, &store, None, None).await;
    let errors: Vec<bool> = res.rows.iter().map(|r| r.error.is_some()).collect();
    assert_eq!(errors, [false, true, false]);
    let why = res.rows[1].error.as_deref().unwrap_or_default();
    assert!(why.contains("hex_decode"), "{why}");
    let bodies: Vec<String> = snapshot_recorded(&recorded)
        .into_iter()
        .map(|r| r.body)
        .collect();
    assert_eq!(bodies, ["b", "c"]);

    // A payload cannot put a line break in a header, nor move the request out of scope.
    recorded.lock().map_err(|e| e.to_string())?.clear();
    cfg.headers = HeaderList::from_iter([(
        "X-A".to_string(),
        "<@url_decode>§a§</@url_decode>".to_string(),
    )]);
    cfg.body_template = String::new();
    cfg.payload_lists = vec![vec!["a%0d%0aX-B: c".into()]];
    let res = run_intruder_batch(&cfg, &policy, &pacer, &store, None, None).await;
    assert!(res.rows[0].error.is_some());
    cfg.headers = HeaderList::new();
    cfg.url_template = "http://<@url_decode>§a§</@url_decode>/".to_string();
    cfg.payload_lists = vec![vec!["out%2eexample".into()]];
    let res = run_intruder_batch(&cfg, &policy, &pacer, &store, None, None).await;
    let why = res.rows[0].error.as_deref().unwrap_or_default();
    assert!(why.contains("scope"), "{why}");

    // A tag that is not written right, or has no key, stops the attack; off, it is text like any
    // other.
    cfg.url_template = format!("http://{addr}/§a§");
    for wrong in ["<@md5>x", "<@hmac_sha1('')>x</@hmac_sha1>"] {
        cfg.body_template = wrong.to_string();
        let res = run_intruder_batch(&cfg, &policy, &pacer, &store, None, None).await;
        assert_eq!(res.total_sent, 0, "{wrong}");
    }
    assert!(snapshot_recorded(&recorded).is_empty());
    cfg.tags = false;
    cfg.body_template = "<@md5>x</@md5>".to_string();
    cfg.payload_lists = vec![vec!["a".into()]];
    run_intruder_batch(&cfg, &policy, &pacer, &store, None, None).await;
    assert_eq!(snapshot_recorded(&recorded)[0].body, "<@md5>x</@md5>");
    server.abort();
    Ok(())
}
