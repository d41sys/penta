//! The saved traffic settings on the running proxy: hooks, host rules, the Assessment
//! User-Agent and the pacer, over loopback.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use domain::{
    AssetInterceptRuleRecord, BlobStore, EventBus, HeaderList, LuauHookRecord, WorkspaceStore,
};
use policy::{AssessmentIdentity, EgressPacer, PaceConfig, ScopePolicy, StatefulLeaseRegistry};
use proxy::group_send::{GroupRequest, GroupSendMode, send_group};
use proxy::replay::{RedirectMode, ReplayInput, replay_following_redirects};
use proxy::{
    ProxyConfig, ReplayOptions, ReplayRequest, RunningProxy, replay_with_options,
    start_proxy_with_pipeline,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;

/// An origin that keeps every request it got and answers `hello`.
struct Origin {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Origin {
    async fn new() -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or_default();
                    if let Ok(mut log) = log.lock() {
                        log.push(String::from_utf8_lossy(&buf[..n]).to_lowercase());
                    }
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello",
                        )
                        .await;
                });
            }
        });
        Ok(Self { addr, seen })
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

struct Live {
    origin: Origin,
    proxy: RunningProxy,
    bus: EventBus,
    _dir: tempfile::TempDir,
}

/// The proxy in front of one origin, with what `save` leaves in the store switched on.
async fn live(
    pacer: Option<EgressPacer>,
    save: impl FnOnce(&WorkspaceStore, SocketAddr) -> Result<(), String>,
) -> Result<Live, Box<dyn Error>> {
    let origin = Origin::new().await?;
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    save(&store, origin.addr)?;
    let pipeline = plugins::saved_pipeline(
        &store,
        &bus,
        pacer.map(Arc::new),
        Arc::new(StatefulLeaseRegistry::new()),
    )?;
    let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true)
        .with_deny_paths(vec!["/admin".to_string()]);
    let proxy = start_proxy_with_pipeline(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy,
        store,
        BlobStore::open(dir.path().join("blobs"))?,
        bus.clone(),
        "live-traffic",
        pipeline,
    )
    .await?;
    Ok(Live {
        origin,
        proxy,
        bus,
        _dir: dir,
    })
}

async fn get(proxy: SocketAddr, origin: SocketAddr, path: &str) -> std::io::Result<String> {
    let mut sock = TcpStream::connect(proxy).await?;
    let request = format!(
        "GET http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    sock.read_to_end(&mut answer).await?;
    Ok(String::from_utf8_lossy(&answer).into_owned())
}

fn hook(store: &WorkspaceStore, phase: &str, script: &str) -> Result<(), String> {
    plugins::save_hook(
        store,
        &LuauHookRecord {
            id: phase.to_string(),
            name: phase.to_string(),
            phase: phase.to_string(),
            enabled: true,
            version: 1,
            script: script.to_string(),
            updated_at_ms: 1,
        },
    )
}

#[tokio::test]
async fn saved_hooks_change_the_live_request_and_response() -> TestResult {
    let live = live(None, |store, _| {
        hook(
            store,
            "request",
            "function on_request(req) req.headers[\"X-Tag\"] = \"mine\" return req end",
        )?;
        hook(
            store,
            "response",
            "function on_response(resp) resp.body = resp.body .. \" world\" return resp end",
        )
    })
    .await?;
    let answer = get(live.proxy.addr, live.origin.addr, "/").await?;
    assert!(answer.ends_with("hello world"), "{answer}");
    let seen = live.origin.seen();
    assert!(seen[0].contains("x-tag: mine"), "{seen:?}");
    Ok(())
}

/// A view hook only reads what the window shows: the proxy does not run it, even when its
/// script also defines the functions of a traffic hook.
#[tokio::test]
async fn the_proxy_never_runs_a_view_hook() -> TestResult {
    let live = live(None, |store, _| {
        hook(
            store,
            "view",
            r#"function on_view() return "v" end
               function on_request() error("ran") end
               function on_response() error("ran") end"#,
        )
    })
    .await?;
    let answer = get(live.proxy.addr, live.origin.addr, "/a").await?;
    assert!(
        answer.starts_with("HTTP/1.1 200") && answer.ends_with("hello"),
        "{answer}"
    );
    assert_eq!(live.origin.seen().len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_hook_cannot_move_a_request_out_of_scope() -> TestResult {
    let live = live(None, |store, _| {
        hook(
            store,
            "request",
            "function on_request(req) req.path = \"/admin\" return req end",
        )
    })
    .await?;
    let answer = get(live.proxy.addr, live.origin.addr, "/ok").await?;
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert_eq!(live.origin.seen(), Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn a_failing_hook_sends_nothing_and_is_told() -> TestResult {
    let live = live(None, |store, _| {
        hook(
            store,
            "request",
            "function on_request(req) error(\"broken\") end",
        )
    })
    .await?;
    let mut events = live.bus.subscribe();
    let answer = get(live.proxy.addr, live.origin.addr, "/").await?;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert_eq!(live.origin.seen(), Vec::<String>::new());
    let told = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = events.recv().await?;
            if event.summary.contains("Luau request hook `request`") {
                return Ok::<_, Box<dyn Error>>(event.summary);
            }
        }
    })
    .await??;
    assert!(told.contains("broken"), "{told}");
    Ok(())
}

#[tokio::test]
async fn a_slow_hook_does_not_hold_up_other_requests() -> TestResult {
    let live = live(None, |store, _| {
        hook(
            store,
            "request",
            "function on_request(req) while req.path == \"/slow\" do string.rep(\"a\", 100000) end return req end",
        )
    })
    .await?;
    let (proxy, origin) = (live.proxy.addr, live.origin.addr);
    // One thread runs this test and the proxy: a hook run on it would hold up both.
    let slow = tokio::spawn(async move { (get(proxy, origin, "/slow").await, Instant::now()) });
    tokio::task::yield_now().await;
    let answer = get(proxy, origin, "/fast").await?;
    let fast_done = Instant::now();
    assert!(answer.ends_with("hello"), "{answer}");
    let (answer, slow_done) = slow.await?;
    let answer = answer?;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(fast_done < slow_done, "the slow hook held up /fast");
    assert_eq!(live.origin.seen().len(), 1);
    Ok(())
}

#[tokio::test]
async fn the_proxy_runs_with_every_saved_setting_on() -> TestResult {
    let live = live(
        Some(EgressPacer::from_profile(Default::default())),
        |store, origin| {
            hook(store, "request", "function on_request(req) return req end")?;
            hook(
                store,
                "response",
                "function on_response(resp) return resp end",
            )?;
            let identity = AssessmentIdentity {
                enabled: true,
                engagement_ref: "job-7".to_string(),
                allowed_origins: vec![format!("http://{origin}")],
            };
            store
                .set_kv(
                    proxy::ASSESSMENT_IDENTITY_KEY,
                    &serde_json::to_string(&identity).map_err(|e| e.to_string())?,
                    1,
                )
                .map_err(|e| e.to_string())?;
            plugins::save_asset_rule(
                store,
                &AssetInterceptRuleRecord {
                    id: "r".to_string(),
                    name: "no loopback two".to_string(),
                    enabled: true,
                    match_kind: "host".to_string(),
                    pattern: "127.0.0.2".to_string(),
                    action: "block".to_string(),
                    created_at_ms: 1,
                },
            )
        },
    )
    .await?;
    let answer = get(live.proxy.addr, live.origin.addr, "/").await?;
    assert!(answer.ends_with("hello"), "{answer}");
    let seen = live.origin.seen();
    assert!(seen[0].contains("job-7"), "{seen:?}");
    Ok(())
}

#[tokio::test]
async fn a_saved_host_rule_blocks_a_host_in_scope() -> TestResult {
    let live = live(None, |store, _| {
        plugins::save_asset_rule(
            store,
            &AssetInterceptRuleRecord {
                id: "r".to_string(),
                name: "loopback".to_string(),
                enabled: true,
                match_kind: "cidr".to_string(),
                pattern: "127.0.0.0/8".to_string(),
                action: "block".to_string(),
                created_at_ms: 1,
            },
        )
    })
    .await?;
    let answer = get(live.proxy.addr, live.origin.addr, "/").await?;
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert_eq!(live.origin.seen(), Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn stop_all_ends_a_request_the_pacer_holds() -> TestResult {
    if !crate::alone::alone()? {
        return Ok(());
    }
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 0.01,
        burst: 1.0,
    });
    let live = live(Some(pacer), |_, _| Ok(())).await?;
    let (proxy, origin) = (live.proxy.addr, live.origin.addr);
    get(proxy, origin, "/first").await?;
    let held = tokio::spawn(async move { get(proxy, origin, "/held").await.ok() });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!held.is_finished(), "the pacer let the second one go");

    let report = policy::stop::stop_all(Duration::from_secs(3)).await;

    assert!(report.running.is_empty(), "{report:?}");
    tokio::time::timeout(Duration::from_secs(1), held).await??;
    assert_eq!(live.origin.seen().len(), 1);
    Ok(())
}

/// A store with `save` done, and the policy that has loopback in scope.
fn engine(
    save: impl FnOnce(&WorkspaceStore) -> Result<(), String>,
) -> Result<(WorkspaceStore, ScopePolicy), Box<dyn Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    save(&store)?;
    let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
    Ok((store, policy))
}

fn request(origin: SocketAddr, method: &str, body: &str) -> ReplayRequest {
    let mut headers = HeaderList::new();
    if !body.is_empty() {
        headers.set("Content-Length", body.len().to_string());
    }
    ReplayRequest {
        method: method.to_string(),
        url: format!("http://{origin}/"),
        headers,
        body: body.as_bytes().to_vec(),
    }
}

#[tokio::test]
async fn an_engine_send_obeys_the_saved_host_rules_and_names_the_job() -> TestResult {
    let origin = Origin::new().await?;
    let identity = AssessmentIdentity {
        enabled: true,
        engagement_ref: "job-7".to_string(),
        allowed_origins: vec![format!("http://{}", origin.addr)],
    };
    let (store, policy) = engine(|store| {
        let json = serde_json::to_string(&identity).map_err(|e| e.to_string())?;
        store
            .set_kv(proxy::ASSESSMENT_IDENTITY_KEY, &json, 1)
            .map_err(|e| e.to_string())
    })?;
    let req = request(origin.addr, "GET", "");
    replay_with_options(&req, &policy, &store, ReplayOptions::default()).await?;
    assert!(origin.seen()[0].contains("job-7"), "{:?}", origin.seen());

    plugins::save_asset_rule(
        &store,
        &AssetInterceptRuleRecord {
            id: "r".to_string(),
            name: "loopback".to_string(),
            enabled: true,
            match_kind: "ip".to_string(),
            pattern: "127.0.0.1".to_string(),
            action: "block".to_string(),
            created_at_ms: 1,
        },
    )?;
    let refused = replay_with_options(&req, &policy, &store, ReplayOptions::default()).await;
    assert!(refused.is_err(), "a blocked host was reached");
    assert_eq!(origin.seen().len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_body_a_hook_changed_goes_out_whole() -> TestResult {
    let origin = Origin::new().await?;
    let (store, policy) = engine(|store| {
        hook(
            store,
            "request",
            "function on_request(req) req.body = req.body .. \"-and-more\" return req end",
        )
    })?;
    let pipeline = plugins::saved_pipeline(
        &store,
        &EventBus::new(),
        None,
        Arc::new(StatefulLeaseRegistry::new()),
    )?;
    let options = ReplayOptions {
        pipeline: Some(&pipeline),
        ..ReplayOptions::default()
    };
    let req = request(origin.addr, "POST", "a=1");
    replay_with_options(&req, &policy, &store, options).await?;
    let seen = origin.seen();
    assert!(seen[0].contains("content-length: 12\r\n"), "{seen:?}");
    assert!(seen[0].ends_with("a=1-and-more"), "{seen:?}");
    Ok(())
}

#[tokio::test]
async fn response_hooks_run_in_every_group_mode() -> TestResult {
    let origin = Origin::new().await?;
    let (store, policy) = engine(|store| {
        hook(
            store,
            "response",
            "function on_response(resp) resp.status = 299 return resp end",
        )
    })?;
    let pipeline = plugins::saved_pipeline(
        &store,
        &EventBus::new(),
        None,
        Arc::new(StatefulLeaseRegistry::new()),
    )?;
    let group = [GroupRequest {
        request: request(origin.addr, "GET", ""),
        redirect: RedirectMode::Never,
        redirect_cookies: false,
    }];
    let two = [group[0].clone(), group[0].clone()];
    for (mode, requests) in [
        (GroupSendMode::SingleConnection, &group[..]),
        (GroupSendMode::SeparateConnections, &group[..]),
        (GroupSendMode::Parallel, &two[..]),
    ] {
        let options = ReplayOptions {
            pipeline: Some(&pipeline),
            ..ReplayOptions::default()
        };
        for outcome in send_group(requests, mode, &policy, &store, options).await {
            let status = outcome.hops.first().map(|h| h.status_code);
            assert_eq!(status, Some(299), "{mode:?}: {:?}", outcome.error);
        }
    }
    Ok(())
}

#[tokio::test]
async fn exact_bytes_wait_for_the_pacer_and_the_host() -> TestResult {
    let origin = Origin::new().await?;
    let (store, policy) = engine(|_| Ok(()))?;
    let leases = Arc::new(StatefulLeaseRegistry::new());
    let pacer = Arc::new(EgressPacer::new(PaceConfig {
        requests_per_second: 5.0,
        burst: 1.0,
    }));
    let pipeline =
        plugins::saved_pipeline(&store, &EventBus::new(), Some(pacer), Arc::clone(&leases))?;
    let url = format!("http://{}/", origin.addr);
    let raw = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\n\r\n",
        origin.addr
    );
    let send = || async {
        let options = ReplayOptions {
            pipeline: Some(&pipeline),
            ..ReplayOptions::default()
        };
        let input = ReplayInput::Verbatim {
            url: &url,
            raw: raw.as_bytes(),
        };
        replay_following_redirects(input, &policy, &store, options, RedirectMode::Never, 0).await
    };
    let started = Instant::now();
    send().await?;
    send().await?;
    assert_eq!(origin.seen().len(), 2);
    assert!(started.elapsed() >= Duration::from_millis(150), "not paced");

    let host = origin.addr.to_string();
    assert!(leases.acquire(&host, "someone else", Duration::from_secs(60)));
    assert!(send().await.is_err());
    assert_eq!(origin.seen().len(), 2, "sent while another held the host");
    Ok(())
}

#[test]
fn a_host_rule_matches_a_name_in_another_script() -> TestResult {
    for (kind, pattern) in [
        ("host", "bücher.example"),
        ("domain_suffix", "Bücher.example"),
    ] {
        let rule = policy::AssetInterceptRule::parse("r", "r", true, kind, pattern, "block")?;
        let hit =
            policy::evaluate_asset_intercept_rules(&[rule], "xn--bcher-kva.example:443", None);
        assert!(hit.is_some(), "{kind}");
    }
    Ok(())
}

#[tokio::test]
async fn a_request_that_asks_for_another_host_is_judged_by_that_name() -> TestResult {
    let origin = Origin::new().await?;
    let identity = AssessmentIdentity {
        enabled: true,
        engagement_ref: "job-7".to_string(),
        allowed_origins: vec![format!("http://{}", origin.addr)],
    };
    let (store, _) = engine(|store| {
        let json = serde_json::to_string(&identity).map_err(|e| e.to_string())?;
        store
            .set_kv(proxy::ASSESSMENT_IDENTITY_KEY, &json, 1)
            .map_err(|e| e.to_string())?;
        plugins::save_asset_rule(
            store,
            &AssetInterceptRuleRecord {
                id: "r".to_string(),
                name: "blocked".to_string(),
                enabled: true,
                match_kind: "host".to_string(),
                pattern: "blocked.example".to_string(),
                action: "block".to_string(),
                created_at_ms: 1,
            },
        )
    })?;
    // The blocked name is in scope: only the host rule stands in the way.
    let scope = ["127.0.0.1", "blocked.example"]
        .map(str::to_string)
        .to_vec();
    let policy = ScopePolicy::new(scope, vec![], true);
    let typed = |host: &str| {
        let mut req = request(origin.addr, "GET", "");
        req.headers.set("Host", host.to_string());
        req
    };
    let send = |req: ReplayRequest| {
        let options = ReplayOptions {
            typed_target: true,
            ..ReplayOptions::default()
        };
        let (policy, store) = (&policy, &store);
        async move { replay_with_options(&req, policy, store, options).await }
    };
    assert!(send(typed("blocked.example")).await.is_err());
    let url = format!("http://{}/", origin.addr);
    for raw in [
        "GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n",
        "GET / HTTP/1.1\nHost: blocked.example\n\n",
        "\n\nGET / HTTP/1.1\nHost: blocked.example\n\n",
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\nHost : BLOCKED.example.\r\n\r\n",
        "GET http://blocked.example/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    ] {
        let input = ReplayInput::Verbatim {
            url: &url,
            raw: raw.as_bytes(),
        };
        let options = ReplayOptions::default();
        let sent =
            replay_following_redirects(input, &policy, &store, options, RedirectMode::Never, 0)
                .await;
        assert!(sent.is_err(), "{raw:?}");
    }
    assert_eq!(origin.seen(), Vec::<String>::new());

    send(typed("other.example")).await?;
    hook(
        &store,
        "request",
        "function on_request(req) req.headers[\"Host\"] = \"other.example\" return req end",
    )?;
    let pipeline = plugins::saved_pipeline(
        &store,
        &EventBus::new(),
        None,
        Arc::new(StatefulLeaseRegistry::new()),
    )?;
    let options = ReplayOptions {
        pipeline: Some(&pipeline),
        typed_target: true,
        ..ReplayOptions::default()
    };
    replay_with_options(&request(origin.addr, "GET", ""), &policy, &store, options).await?;
    let seen = origin.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|s| !s.contains("job-7")), "{seen:?}");
    Ok(())
}

#[test]
fn a_host_rule_that_would_match_nothing_is_refused() {
    let parse = |kind: &str, pattern: &str| {
        policy::AssetInterceptRule::parse("r", "r", true, kind, pattern, "block").is_ok()
    };
    for (kind, pattern) in [
        ("host", "https://admin.example.com"),
        ("host", "*.example.com"),
        ("host", "admin.example.com/login"),
        ("domain_suffix", "*.example.com"),
        ("domain_suffix", "example.com:443"),
        ("host", "a:b"),
    ] {
        assert!(!parse(kind, pattern), "{kind} {pattern}");
    }
    assert!(parse("host", "admin.example.com"));
    assert!(parse("host", "admin.example.com:8443"));
    assert!(parse("host", "[::1]:8443"));
    assert!(parse("host", "::1"));
    assert!(parse("domain_suffix", ".example.com"));
}
