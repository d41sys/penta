use std::collections::BTreeMap;

use penta_core::{FindingRecord, PassiveAlertRecord, TrafficRecord};
use penta_policy::ScopePolicy;
use penta_proxy::{
    HttpExchange, InsertionPointConfig, InsertionPointKind, MAX_PARAMS_PER_NODE, MAX_SINK_QUEUE,
    MAX_SITEMAP_DEPTH, MAX_SITEMAP_NODES, MessageSinkRegistry, ResourceKind, Severity,
    SinkDescriptor, SinkDispatchError, SinkMessage, SiteMapFindingSummary, SiteMapTree,
    SuiteLogFilter, SuiteLogger, ToolSource, extract_insertion_points,
};

fn sample_policy() -> ScopePolicy {
    ScopePolicy::new(
        vec!["*.target.local".to_string(), "127.0.0.1:8080".to_string()],
        vec!["blocked.target.local".to_string()],
        true,
    )
}

fn make_exchange(
    id: &str,
    scheme: &str,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    status_code: Option<u16>,
) -> HttpExchange {
    HttpExchange {
        id: Some(id.to_string()),
        timestamp_ms: 1_700_000_000_000,
        scheme: scheme.to_string(),
        host: host.to_string(),
        port,
        method: method.to_string(),
        path: path.to_string(),
        request_headers: BTreeMap::new(),
        request_body: Vec::new(),
        status_code,
        response_headers: BTreeMap::new(),
        response_body: Vec::new(),
        duration_ms: 12,
    }
}

#[test]
fn sitemap_tree_tracks_tls_scope_hierarchy_params_resources_and_finding_rollups()
-> Result<(), Box<dyn std::error::Error>> {
    let policy = sample_policy();

    let mut api_get = make_exchange(
        "ex-1",
        "HTTPS",
        "API.Target.Local",
        443,
        "get",
        "/api/v1/users?role=admin&page=2",
        Some(200),
    );
    api_get.response_headers.insert(
        "Content-Type".to_string(),
        "application/json; charset=utf-8".to_string(),
    );

    let mut api_post = make_exchange(
        "ex-2",
        "https",
        "api.target.local",
        443,
        "POST",
        "/api/v1/users/",
        Some(201),
    );
    api_post
        .request_headers
        .insert("Content-Type".to_string(), "application/json".to_string());
    api_post.request_body = br#"{"email":"alice@target.local","team_id":7}"#.to_vec();
    api_post
        .response_headers
        .insert("Content-Type".to_string(), "application/json".to_string());

    let mut js_asset = make_exchange(
        "ex-3",
        "https",
        "api.target.local",
        443,
        "GET",
        "/static/bundle.js",
        Some(200),
    );
    js_asset.response_headers.insert(
        "Content-Type".to_string(),
        "application/javascript".to_string(),
    );

    let mut ws_upgrade = make_exchange(
        "ex-4",
        "https",
        "api.target.local",
        443,
        "GET",
        "/ws/live",
        Some(101),
    );
    ws_upgrade
        .request_headers
        .insert("Upgrade".to_string(), "websocket".to_string());

    let mut http_root = make_exchange(
        "ex-5",
        "http",
        "127.0.0.1",
        8080,
        "GET",
        "/?debug=1",
        Some(200),
    );
    http_root
        .response_headers
        .insert("Content-Type".to_string(), "text/html".to_string());

    let out_of_scope = make_exchange(
        "ex-6",
        "https",
        "analytics.thirdparty.example",
        443,
        "POST",
        "/collect",
        Some(204),
    );

    let denied_sub = make_exchange(
        "ex-7",
        "https",
        "blocked.target.local",
        443,
        "GET",
        "/assets/logo.png",
        Some(200),
    );

    // Verify adapters from penta_core TrafficRecord, FindingRecord, PassiveAlertRecord
    let traffic_rec = TrafficRecord {
        id: 99,
        timestamp_ms: 1_700_000_000_999,
        method: "DELETE".to_string(),
        host: "api.target.local:443".to_string(),
        path: "/api/v1/users".to_string(),
        status_code: 403,
        request_blob_hash: None,
        response_blob_hash: None,
        request_headers_json: r#"{"X-Role":"viewer"}"#.to_string(),
        response_headers_json: r#"{"Content-Type":"application/problem+json"}"#.to_string(),
        ..TrafficRecord::default()
    };
    let from_traffic =
        HttpExchange::from_traffic_record(&traffic_rec, true, Vec::new(), Vec::new());

    let finding_rec = FindingRecord {
        id: "F-101".to_string(),
        title: "Missing role check on user creation".to_string(),
        severity: "high".to_string(),
        vuln_class: "CWE-862".to_string(),
        status: "verified".to_string(),
        asset_id: None,
        traffic_id: Some(99),
        summary: "Standard user created an admin account.".to_string(),
        poc_script: None,
        created_at_ms: 1_700_000_001_000,
    };
    let f_high = SiteMapFindingSummary::from_finding_record(&finding_rec, &from_traffic);

    let passive_alert = PassiveAlertRecord {
        id: 12,
        traffic_id: Some(1),
        rule_id: "CORS-001".to_string(),
        severity: "medium".to_string(),
        title: "Permissive CORS header".to_string(),
        host: "api.target.local:443".to_string(),
        path: "/api/v1/health".to_string(),
        evidence: "Access-Control-Allow-Origin: *".to_string(),
        promoted_finding_id: None,
        created_at_ms: 1_700_000_001_100,
    };
    let f_med = SiteMapFindingSummary::from_passive_alert(&passive_alert, true);

    let tree = SiteMapTree::build(
        &[
            out_of_scope,
            api_get,
            api_post,
            js_asset,
            ws_upgrade,
            http_root,
            denied_sub,
            from_traffic,
        ],
        &[f_high, f_med],
        &policy,
    );

    assert_eq!(tree.truncated_count(), 0);

    // Deterministic (scheme, host, port) ordering across all_origins and in_scope_origins
    let all_keys: Vec<(&str, &str, u16)> = tree
        .all_origins()
        .iter()
        .map(|o| (o.scheme.as_str(), o.host.as_str(), o.port))
        .collect();
    assert_eq!(
        all_keys,
        vec![
            ("http", "127.0.0.1", 8080),
            ("https", "analytics.thirdparty.example", 443),
            ("https", "api.target.local", 443),
            ("https", "blocked.target.local", 443),
        ]
    );

    let in_scope_keys: Vec<(&str, &str, u16)> = tree
        .in_scope_origins()
        .iter()
        .map(|o| (o.scheme.as_str(), o.host.as_str(), o.port))
        .collect();
    assert_eq!(
        in_scope_keys,
        vec![
            ("http", "127.0.0.1", 8080),
            ("https", "api.target.local", 443),
        ]
    );

    // TLS padlock check: http => false, https => true
    let http_origin = tree
        .origins()
        .get(&("http".to_string(), "127.0.0.1".to_string(), 8080))
        .ok_or("missing http origin")?;
    assert!(!http_origin.tls_padlock);
    assert!(http_origin.in_scope);
    assert_eq!(http_origin.resource_kind, ResourceKind::Html);
    assert!(http_origin.params.contains("debug"));
    assert_eq!(http_origin.total_requests, 1);

    let api_origin = tree
        .origins()
        .get(&("https".to_string(), "api.target.local".to_string(), 443))
        .ok_or("missing api origin")?;
    assert!(api_origin.tls_padlock);
    assert!(api_origin.in_scope);
    assert_eq!(api_origin.total_requests, 5);
    assert_eq!(api_origin.finding_count, 2);
    assert_eq!(api_origin.max_severity, Some(Severity::High));

    // Path hierarchy, method/status/param aggregation, and finding severity rollup
    let api_node = api_origin.find_node("/api").ok_or("missing /api node")?;
    assert_eq!(api_node.segment, "api");
    assert_eq!(api_node.full_path, "/api");
    assert_eq!(api_node.finding_count, 2);
    assert_eq!(api_node.max_severity, Some(Severity::High));

    let users_node = api_origin
        .find_node("/api/v1/users")
        .ok_or("missing /api/v1/users node")?;
    assert_eq!(users_node.segment, "users");
    assert_eq!(users_node.full_path, "/api/v1/users");
    assert_eq!(users_node.request_count, 3);
    assert_eq!(users_node.resource_kind, ResourceKind::ApiJson);
    assert_eq!(users_node.finding_count, 1);
    assert_eq!(users_node.max_severity, Some(Severity::High));
    assert!(users_node.methods.contains("GET"));
    assert!(users_node.methods.contains("POST"));
    assert!(users_node.methods.contains("DELETE"));
    assert!(users_node.status_codes.contains(&200));
    assert!(users_node.status_codes.contains(&201));
    assert!(users_node.status_codes.contains(&403));
    assert!(users_node.params.contains("role"));
    assert!(users_node.params.contains("page"));
    assert!(users_node.params.contains("email"));
    assert!(users_node.params.contains("team_id"));

    let health_node = api_origin
        .find_node("/api/v1/health")
        .ok_or("missing /api/v1/health node")?;
    assert_eq!(health_node.finding_count, 1);
    assert_eq!(health_node.max_severity, Some(Severity::Medium));

    let js_node = api_origin
        .find_node("/static/bundle.js")
        .ok_or("missing /static/bundle.js node")?;
    assert_eq!(js_node.resource_kind, ResourceKind::JavaScript);

    let ws_node = api_origin
        .find_node("/ws/live")
        .ok_or("missing /ws/live node")?;
    assert_eq!(ws_node.resource_kind, ResourceKind::WebSocket);

    let blocked_origin = tree
        .origins()
        .get(&("https".to_string(), "blocked.target.local".to_string(), 443))
        .ok_or("missing blocked origin")?;
    assert!(!blocked_origin.in_scope);
    let png_node = blocked_origin
        .find_node("/assets/logo.png")
        .ok_or("missing /assets/logo.png")?;
    assert_eq!(png_node.resource_kind, ResourceKind::StaticAsset);

    Ok(())
}

#[test]
fn sitemap_tree_enforces_depth_node_and_param_dos_caps() -> Result<(), Box<dyn std::error::Error>> {
    let policy = sample_policy();

    // 1. Depth cap: 60-segment path must saturate at MAX_SITEMAP_DEPTH (32)
    let mut deep_tree = SiteMapTree::new();
    let deep_path = format!(
        "/{}",
        (0..60)
            .map(|i| format!("seg{i}"))
            .collect::<Vec<_>>()
            .join("/")
    );
    let deep_ex = make_exchange(
        "deep-1",
        "https",
        "api.target.local",
        443,
        "GET",
        &deep_path,
        Some(200),
    );
    deep_tree.ingest_exchange(&deep_ex, &policy);
    assert_eq!(deep_tree.total_nodes(), MAX_SITEMAP_DEPTH);
    assert_eq!(deep_tree.truncated_count(), 1);

    let origin = deep_tree
        .origins()
        .get(&("https".to_string(), "api.target.local".to_string(), 443))
        .ok_or("missing origin in deep_tree")?;
    let max_valid_path = format!(
        "/{}",
        (0..MAX_SITEMAP_DEPTH)
            .map(|i| format!("seg{i}"))
            .collect::<Vec<_>>()
            .join("/")
    );
    let capped_leaf = origin
        .find_node(&max_valid_path)
        .ok_or("expected leaf at MAX_SITEMAP_DEPTH")?;
    assert_eq!(capped_leaf.request_count, 1);
    assert!(
        origin
            .find_node(&format!("{max_valid_path}/seg32"))
            .is_none()
    );

    // 2. Parameter cap: 200 distinct query params saturate at MAX_PARAMS_PER_NODE (128)
    let query = (0..200)
        .map(|i| format!("p{i}=v"))
        .collect::<Vec<_>>()
        .join("&");
    let many_params_ex = make_exchange(
        "params-1",
        "https",
        "api.target.local",
        443,
        "GET",
        &format!("/search?{query}"),
        Some(200),
    );
    let mut param_tree = SiteMapTree::new();
    param_tree.ingest_exchange(&many_params_ex, &policy);
    let search_node = param_tree
        .origins()
        .get(&("https".to_string(), "api.target.local".to_string(), 443))
        .and_then(|o| o.find_node("/search"))
        .ok_or("missing /search node")?;
    assert_eq!(search_node.params.len(), MAX_PARAMS_PER_NODE);
    assert!(param_tree.truncated_count() > 0);

    // 3. Node cap: 10,200 unique paths saturate at MAX_SITEMAP_NODES (10,000)
    let mut wide_tree = SiteMapTree::new();
    for i in 0..(MAX_SITEMAP_NODES + 200) {
        let ex = make_exchange(
            "wide",
            "https",
            "api.target.local",
            443,
            "GET",
            &format!("/item-{i}"),
            Some(200),
        );
        wide_tree.ingest_exchange(&ex, &policy);
    }
    assert_eq!(wide_tree.total_nodes(), MAX_SITEMAP_NODES);
    assert_eq!(wide_tree.truncated_count(), 200);

    Ok(())
}

#[test]
fn suite_logger_tags_tools_filters_newest_first_and_evicts_fifo() {
    let policy = sample_policy();
    let mut logger = SuiteLogger::new(4);
    assert_eq!(logger.max_entries(), 4);

    // Clamping max_entries == 0 to 1
    assert_eq!(SuiteLogger::new(0).max_entries(), 1);

    let ex1 = make_exchange(
        "e1",
        "https",
        "api.target.local",
        443,
        "GET",
        "/v1/items",
        Some(200),
    );
    let ex2 = make_exchange(
        "e2",
        "https",
        "external.example",
        443,
        "POST",
        "/telemetry",
        Some(202),
    );
    let ex3 = make_exchange(
        "e3",
        "https",
        "api.target.local",
        443,
        "POST",
        "/v1/orders",
        Some(500),
    );
    let ex4 = make_exchange(
        "e4",
        "http",
        "127.0.0.1",
        8080,
        "PUT",
        "/admin/config",
        Some(403),
    );
    let ex5 = make_exchange(
        "e5",
        "https",
        "api.target.local",
        443,
        "POST",
        "/v1/orders",
        Some(201),
    );

    let id1 = logger.record_exchange(
        ToolSource::Proxy,
        &ex1,
        &policy,
        Some("initial".to_string()),
    );
    let id2 = logger.record_exchange(ToolSource::Crawler, &ex2, &policy, None);
    let id3 = logger.record_exchange(
        ToolSource::Repeater,
        &ex3,
        &policy,
        Some("Checkout error repro".to_string()),
    );
    let id4 = logger.record_exchange(
        ToolSource::Plugin("graphql-auditor".to_string()),
        &ex4,
        &policy,
        Some("RBAC probe".to_string()),
    );
    let id5 = logger.record_exchange(
        ToolSource::Repeater,
        &ex5,
        &policy,
        Some("Checkout fixed".to_string()),
    );

    assert_eq!((id1, id2, id3, id4, id5), (1, 2, 3, 4, 5));
    // Oldest entry (id 1) evicted by FIFO ring of size 4
    assert_eq!(logger.len(), 4);
    assert_eq!(logger.evicted_count(), 1);

    let newest_ids: Vec<u64> = logger.entries_newest_first().iter().map(|e| e.id).collect();
    assert_eq!(newest_ids, vec![5, 4, 3, 2]);

    // Filter by tool + in_scope_only (newest-first)
    let repeater_in_scope = logger.filter(&SuiteLogFilter {
        tool: Some(ToolSource::Repeater),
        in_scope_only: true,
        ..SuiteLogFilter::default()
    });
    assert_eq!(
        repeater_in_scope.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![5, 3]
    );

    // Filter by host + method + status range
    let server_errors = logger.filter(&SuiteLogFilter {
        host: Some("API.TARGET.LOCAL".to_string()),
        method: Some("post".to_string()),
        status_min: Some(400),
        status_max: Some(599),
        ..SuiteLogFilter::default()
    });
    assert_eq!(server_errors.len(), 1);
    assert_eq!(server_errors[0].id, 3);

    // Case-insensitive search across note / tool label / path
    let search_hits = logger.filter(&SuiteLogFilter {
        search: Some("CHECKOUT".to_string()),
        ..SuiteLogFilter::default()
    });
    assert_eq!(
        search_hits.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![5, 3]
    );

    let plugin_hits = logger.filter(&SuiteLogFilter {
        search: Some("graphql-auditor".to_string()),
        ..SuiteLogFilter::default()
    });
    assert_eq!(plugin_hits.len(), 1);
    assert_eq!(plugin_hits[0].id, 4);
}

#[test]
fn message_sink_registry_routes_builtins_custom_sinks_and_reports_queue_full()
-> Result<(), Box<dyn std::error::Error>> {
    let mut registry = MessageSinkRegistry::with_builtin_sinks();

    let builtin_names: Vec<&str> = registry
        .list_sinks()
        .iter()
        .map(|d| d.name.as_str())
        .collect();
    assert_eq!(
        builtin_names,
        vec!["comparer", "decoder", "intruder", "repeater", "sequencer"]
    );

    let comparer = registry
        .descriptor("comparer")
        .ok_or("missing comparer sink")?;
    assert!(comparer.single_item);

    let repeater = registry
        .descriptor("repeater")
        .ok_or("missing repeater sink")?;
    assert!(!repeater.single_item);

    // Register custom plugin sink; reject empty names
    assert_eq!(
        registry.register_sink(SinkDescriptor {
            name: "   ".to_string(),
            single_item: false,
        }),
        Err(SinkDispatchError::InvalidSinkName)
    );
    registry.register_sink(SinkDescriptor {
        name: "GraphQL-Inspector".to_string(),
        single_item: false,
    })?;
    assert!(registry.descriptor("graphql-inspector").is_some());

    let msg = |idx: u64| SinkMessage {
        source_tool: ToolSource::Proxy,
        exchange: make_exchange(
            &format!("msg-{idx}"),
            "https",
            "api.target.local",
            443,
            "GET",
            "/items",
            Some(200),
        ),
        note: Some(format!("item {idx}")),
        dispatched_at_ms: 1_700_000_000_000 + idx as i64,
    };

    // Unknown sink returns typed error
    assert_eq!(
        registry.send_to("nonexistent", msg(0)),
        Err(SinkDispatchError::UnknownSink("nonexistent".to_string()))
    );

    // single_item sink rejects multi-item batch
    assert_eq!(
        registry.send_batch_to("comparer", vec![msg(1), msg(2)]),
        Err(SinkDispatchError::SingleItemOnly {
            sink: "comparer".to_string(),
            attempted: 2,
        })
    );
    assert_eq!(registry.send_batch_to("comparer", vec![msg(1)])?, 1);
    assert_eq!(registry.drain("comparer")?.len(), 1);

    // Fill custom sink up to MAX_SINK_QUEUE (256), then verify overflow returns QueueFull + accounting
    for i in 0..MAX_SINK_QUEUE {
        registry.send_to("graphql-inspector", msg(i as u64))?;
    }
    assert_eq!(
        registry.pending_count("graphql-inspector"),
        Some(MAX_SINK_QUEUE)
    );
    assert_eq!(registry.dropped_count(), 0);

    for overflow_idx in 0..3_u64 {
        let err = registry.send_to("graphql-inspector", msg(1000 + overflow_idx));
        assert_eq!(
            err,
            Err(SinkDispatchError::QueueFull {
                sink: "graphql-inspector".to_string(),
                capacity: MAX_SINK_QUEUE,
            })
        );
    }
    assert_eq!(registry.dropped_count(), 3);
    assert_eq!(registry.sink_dropped_count("graphql-inspector"), Some(3));

    // Draining returns original FIFO items and reopens capacity
    let drained = registry.drain("graphql-inspector")?;
    assert_eq!(drained.len(), MAX_SINK_QUEUE);
    assert_eq!(drained[0].exchange.id.as_deref(), Some("msg-0"));
    assert_eq!(
        drained[MAX_SINK_QUEUE - 1].exchange.id.as_deref(),
        Some("msg-255")
    );
    assert_eq!(registry.pending_count("graphql-inspector"), Some(0));

    registry.send_to("graphql-inspector", msg(9999))?;
    assert_eq!(registry.pending_count("graphql-inspector"), Some(1));

    Ok(())
}

#[test]
fn extract_insertion_points_covers_path_query_headers_cookies_and_form() {
    let mut ex = make_exchange(
        "ip-1",
        "https",
        "api.target.local",
        443,
        "POST",
        "/api/users/42?filter=active&sort=desc",
        Some(200),
    );
    // Hop-by-hop / framing headers that MUST be skipped
    ex.request_headers
        .insert("Host".to_string(), "api.target.local".to_string());
    ex.request_headers
        .insert("Content-Length".to_string(), "31".to_string());
    ex.request_headers
        .insert("Transfer-Encoding".to_string(), "chunked".to_string());
    ex.request_headers
        .insert("Connection".to_string(), "keep-alive".to_string());
    ex.request_headers
        .insert("Upgrade".to_string(), "h2c".to_string());
    ex.request_headers
        .insert("Keep-Alive".to_string(), "timeout=5".to_string());
    ex.request_headers
        .insert("Proxy-Connection".to_string(), "keep-alive".to_string());
    ex.request_headers
        .insert("TE".to_string(), "trailers".to_string());
    ex.request_headers
        .insert("Trailer".to_string(), "X-Checksum".to_string());
    // Cookies handled separately
    ex.request_headers.insert(
        "Cookie".to_string(),
        "session=abc123; theme=dark".to_string(),
    );
    // Application headers that MUST be extracted
    ex.request_headers
        .insert("X-Api-Key".to_string(), "key-live-1".to_string());
    ex.request_headers.insert(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded; charset=utf-8".to_string(),
    );
    ex.request_body = b"username=alice%40example.com&role=editor".to_vec();

    let report = extract_insertion_points(&ex, &InsertionPointConfig::default());
    assert!(!report.truncated);

    let has = |kind: InsertionPointKind, loc: &str, val: &str| {
        report
            .points
            .iter()
            .any(|p| p.kind == kind && p.location == loc && p.original_value == val)
    };

    assert!(has(InsertionPointKind::PathSegment, "path[0]", "api"));
    assert!(has(InsertionPointKind::PathSegment, "path[1]", "users"));
    assert!(has(InsertionPointKind::PathSegment, "path[2]", "42"));

    assert!(has(
        InsertionPointKind::QueryParamName,
        "query.filter",
        "filter"
    ));
    assert!(has(
        InsertionPointKind::QueryParamValue,
        "query.filter",
        "active"
    ));
    assert!(has(
        InsertionPointKind::QueryParamName,
        "query.sort",
        "sort"
    ));
    assert!(has(
        InsertionPointKind::QueryParamValue,
        "query.sort",
        "desc"
    ));

    assert!(has(
        InsertionPointKind::HeaderValue,
        "header.X-Api-Key",
        "key-live-1"
    ));
    // Verify none of the skipped headers leaked into HeaderValue
    for forbidden in [
        "header.Host",
        "header.Content-Length",
        "header.Transfer-Encoding",
        "header.Connection",
        "header.Upgrade",
        "header.Keep-Alive",
        "header.Proxy-Connection",
        "header.TE",
        "header.Trailer",
        "header.Cookie",
    ] {
        assert!(
            !report.points.iter().any(|p| p.location == forbidden),
            "forbidden header was extracted: {forbidden}"
        );
    }

    assert!(has(
        InsertionPointKind::CookieValue,
        "cookie.session",
        "abc123"
    ));
    assert!(has(InsertionPointKind::CookieValue, "cookie.theme", "dark"));

    assert!(has(
        InsertionPointKind::FormParamName,
        "form.username",
        "username"
    ));
    assert!(has(
        InsertionPointKind::FormParamValue,
        "form.username",
        "alice@example.com"
    ));
    assert!(has(InsertionPointKind::FormParamName, "form.role", "role"));
    assert!(has(
        InsertionPointKind::FormParamValue,
        "form.role",
        "editor"
    ));

    // Verify surface toggles disable param names, headers, and cookies
    let stripped = extract_insertion_points(
        &ex,
        &InsertionPointConfig {
            include_param_names: false,
            include_headers: false,
            include_cookies: false,
            ..InsertionPointConfig::default()
        },
    );
    assert!(stripped.points.iter().all(|p| !matches!(
        p.kind,
        InsertionPointKind::QueryParamName
            | InsertionPointKind::FormParamName
            | InsertionPointKind::JsonKey
            | InsertionPointKind::HeaderValue
            | InsertionPointKind::CookieValue
    )));
}

#[test]
fn extract_insertion_points_handles_nested_json_arrays_and_malformed_or_binary_bodies() {
    let mut ex = make_exchange(
        "ip-json",
        "https",
        "api.target.local",
        443,
        "POST",
        "/v1/batch",
        Some(200),
    );
    ex.request_headers.insert(
        "Content-Type".to_string(),
        "application/vnd.api+json".to_string(),
    );
    ex.request_body = br#"{
        "users": [
            {
                "role": "admin",
                "roles": ["read", "write"],
                "active": true,
                "score": 42
            }
        ],
        "meta.tag": "v1\u0020ok"
    }"#
    .to_vec();

    let report = extract_insertion_points(&ex, &InsertionPointConfig::default());
    assert!(!report.truncated);

    let has = |kind: InsertionPointKind, loc: &str, val: &str| {
        report
            .points
            .iter()
            .any(|p| p.kind == kind && p.location == loc && p.original_value == val)
    };

    assert!(has(InsertionPointKind::JsonKey, "json:$.users", "users"));
    assert!(has(
        InsertionPointKind::JsonKey,
        "json:$.users[0].role",
        "role"
    ));
    assert!(has(
        InsertionPointKind::JsonStringValue,
        "json:$.users[0].role",
        "admin"
    ));
    assert!(has(
        InsertionPointKind::JsonPrimitiveValue,
        "json:$.users[0].active",
        "true"
    ));
    assert!(has(
        InsertionPointKind::JsonPrimitiveValue,
        "json:$.users[0].score",
        "42"
    ));
    assert!(has(
        InsertionPointKind::JsonArrayElement,
        "json:$.users[0].roles[0]",
        "read"
    ));
    assert!(has(
        InsertionPointKind::JsonArrayElement,
        "json:$.users[0].roles[1]",
        "write"
    ));
    assert!(has(
        InsertionPointKind::JsonStringValue,
        r#"json:$["meta.tag"]"#,
        "v1 ok"
    ));

    // Malformed JSON should NOT panic and should emit no bogus JSON points
    let mut malformed = ex.clone();
    malformed.request_body = br#"{"users": [{"role": "admin""#.to_vec();
    let malformed_report = extract_insertion_points(&malformed, &InsertionPointConfig::default());
    assert!(!malformed_report.points.iter().any(|p| matches!(
        p.kind,
        InsertionPointKind::JsonKey
            | InsertionPointKind::JsonStringValue
            | InsertionPointKind::JsonPrimitiveValue
            | InsertionPointKind::JsonArrayElement
    )));
    // Path segments still preserved
    assert!(
        malformed_report
            .points
            .iter()
            .any(|p| p.location == "path[0]" && p.original_value == "v1")
    );

    // Invalid UTF-8 binary body must not panic
    let mut binary = ex;
    binary.request_body = vec![0xff, 0xfe, 0x00, 0x80, 0xc3, 0x28];
    let binary_report = extract_insertion_points(&binary, &InsertionPointConfig::default());
    assert!(!binary_report.points.iter().any(|p| matches!(
        p.kind,
        InsertionPointKind::JsonKey
            | InsertionPointKind::JsonStringValue
            | InsertionPointKind::JsonPrimitiveValue
            | InsertionPointKind::JsonArrayElement
    )));
}

#[test]
fn extract_insertion_points_survives_10000_level_nested_json_and_enforces_limits() {
    // 10,000-level nested JSON objects: zero stack overflow, clean depth truncation
    let depth = 10_000;
    let mut deep_obj = String::with_capacity(depth * 7 + 4);
    for _ in 0..depth {
        deep_obj.push_str(r#"{"a":"#);
    }
    deep_obj.push('1');
    for _ in 0..depth {
        deep_obj.push('}');
    }

    let mut ex_obj = make_exchange(
        "dos-obj",
        "https",
        "api.target.local",
        443,
        "POST",
        "/deep",
        Some(200),
    );
    ex_obj
        .request_headers
        .insert("Content-Type".to_string(), "application/json".to_string());
    ex_obj.request_body = deep_obj.into_bytes();

    let cfg = InsertionPointConfig {
        max_depth: 16,
        max_points: 256,
        ..InsertionPointConfig::default()
    };
    let obj_report = extract_insertion_points(&ex_obj, &cfg);
    assert!(obj_report.truncated);
    assert!(obj_report.points.len() <= cfg.max_points);
    assert!(
        obj_report
            .points
            .iter()
            .any(|p| p.kind == InsertionPointKind::JsonKey && p.location == "json:$.a")
    );

    // 10,000-level nested JSON arrays: zero stack overflow, clean depth truncation
    let mut deep_arr = String::with_capacity(depth * 2 + 2);
    for _ in 0..depth {
        deep_arr.push('[');
    }
    deep_arr.push_str("42");
    for _ in 0..depth {
        deep_arr.push(']');
    }
    let mut ex_arr = ex_obj.clone();
    ex_arr.request_body = deep_arr.into_bytes();
    let arr_report = extract_insertion_points(&ex_arr, &cfg);
    assert!(arr_report.truncated);

    // max_points cap enforcement
    let tight_cfg = InsertionPointConfig {
        max_points: 3,
        ..InsertionPointConfig::default()
    };
    let tight_report = extract_insertion_points(&ex_obj, &tight_cfg);
    assert_eq!(tight_report.points.len(), 3);
    assert!(tight_report.truncated);

    // max_body_bytes cap enforcement
    let tiny_body_cfg = InsertionPointConfig {
        max_body_bytes: 16,
        ..InsertionPointConfig::default()
    };
    let body_cap_report = extract_insertion_points(&ex_obj, &tiny_body_cfg);
    assert!(body_cap_report.truncated);
    assert!(
        !body_cap_report
            .points
            .iter()
            .any(|p| p.kind == InsertionPointKind::JsonKey)
    );
}
