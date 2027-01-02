//! Active audit engine against an in-process app with deliberately flawed endpoints.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::{BodyExt as _, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, PaceConfig, ScopePolicy};
use proxy::active::{
    ActiveAuditConfig, AuditEvent, AuditRequest, CheckId, InsertionKind, run_active_audit,
};
use proxy::audit_config::AuditStrategy;
use proxy::discovery::{DiscoveryConfig, run_content_discovery};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::param_miner::{ParamMinerConfig, run_param_miner};
use proxy::scan_report::{ScanEnding, UntestedReason};
use proxy::wordlists::WordSource;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn query_value(query: &str, key: &str) -> String {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// What a shell prints for the `echo <word>$((7*191))` in `text`, if there is one.
pub(super) fn shell_echo(text: &str) -> Option<String> {
    let (word, _) = text.split_once("echo ")?.1.split_once("$((7*191))")?;
    Some(format!("{word}1337"))
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Route table of the test app. Each handler simulates one class of flaw (or none).
fn respond(path: &str, query: &str) -> (u16, Vec<(&'static str, String)>, String) {
    let html = ("Content-Type", "text/html".to_string());
    match path {
        "/item" => {
            let id = query_value(query, "id");
            if id.matches('\'').count() % 2 == 1 || id.ends_with('"') || id.ends_with('\\') {
                return (
                    500,
                    vec![html],
                    "You have an error in your SQL syntax near ''".into(),
                );
            }
            if id.ends_with(" AND 7=8") {
                return (200, vec![html], "<p>no rows</p>".into());
            }
            (
                200,
                vec![html],
                format!(
                    "<p>item row: widget, price 10, stock 42 ({})</p>",
                    html_escape(&id)
                ),
            )
        }
        "/search" => {
            let q = query_value(query, "q");
            (
                200,
                vec![html],
                format!("<html><p>Results for {q}</p></html>"),
            )
        }
        "/view" => {
            let file = query_value(query, "file");
            let body = if file.contains("etc/passwd") {
                "root:x:0:0:root:/root:/bin/bash\n".to_string()
            } else {
                "document body".to_string()
            };
            (200, vec![("Content-Type", "text/plain".into())], body)
        }
        "/go" => (
            302,
            vec![("Location", query_value(query, "next"))],
            String::new(),
        ),
        "/greet" => {
            let name = query_value(query, "name").replace("{{7*191}}", "1337");
            (
                200,
                vec![html],
                format!("<p>Hello {}</p>", html_escape(&name)),
            )
        }
        "/ping" => {
            let host = query_value(query, "host");
            let out = shell_echo(&host).unwrap_or_else(|| "1 packet".into());
            (200, vec![("Content-Type", "text/plain".into())], out)
        }
        _ => {
            let name = query_value(query, "name");
            (200, vec![html], format!("<p>Hi {}</p>", html_escape(&name)))
        }
    }
}

async fn start_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    // Simulated time-based flaw: a MySQL-style sleep in `id` delays the reply.
                    if req.uri().path() == "/slow"
                        && query_value(req.uri().query().unwrap_or(""), "id").contains("SLEEP(2)")
                    {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    let (status, headers, body) =
                        respond(req.uri().path(), req.uri().query().unwrap_or(""));
                    let mut builder = Response::builder().status(status);
                    for (k, v) in headers {
                        builder = builder.header(k, v);
                    }
                    Ok::<_, hyper::Error>(
                        builder
                            .body(Full::new(Bytes::from(body)))
                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

fn get(url: String) -> AuditRequest {
    AuditRequest {
        method: "GET".into(),
        url,
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

#[tokio::test]
async fn one_flaw_on_two_ports_is_two_findings() -> Result<(), Box<dyn std::error::Error>> {
    let apps = [start_app().await?, start_app().await?];
    let policy = ScopePolicy::new(apps.iter().map(ToString::to_string).collect(), vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::XssReflected],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    };
    let requests = apps.map(|addr| get(format!("http://{addr}/search?q=shoes")));
    // Scanned again, each is found again.
    for _ in 0..2 {
        let control = AttackControl::default();
        let report = run_active_audit(&requests, &cfg, ctx, &control, |_| {}).await;
        assert_eq!(report.issues.len(), 2);
        assert_ne!(report.issues[0].finding_id, report.issues[1].finding_id);
        assert_eq!(store.list_findings()?.len(), 2);
    }
    Ok(())
}

#[tokio::test]
async fn active_audit_finds_each_flaw_and_stays_quiet_on_the_safe_endpoint()
-> Result<(), Box<dyn std::error::Error>> {
    let addr = start_app().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 10_000.0,
        burst: 10_000.0,
    });
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let requests: Vec<AuditRequest> = [
        "/item?id=7",
        "/search?q=shoes",
        "/view?file=report.pdf",
        "/go?next=/home",
        "/greet?name=ann",
        "/ping?host=localhost",
        "/safe?name=ann",
    ]
    .iter()
    .map(|p| get(format!("http://{addr}{p}")))
    .collect();
    let cfg = ActiveAuditConfig {
        strategy: AuditStrategy::Fast,
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    };
    let mut streamed = 0usize;
    let report = run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |event| {
        if matches!(event, AuditEvent::Issue { .. }) {
            streamed += 1;
        }
    })
    .await;

    assert_eq!(report.ending, ScanEnding::Completed);
    assert_eq!(report.items_done, requests.len());
    let mut found: Vec<(String, CheckId, String)> = report
        .issues
        .iter()
        .filter(|i| i.insertion_point.kind == InsertionKind::Query)
        .map(|i| {
            let path = url::Url::parse(&i.url)
                .map(|u| u.path().to_string())
                .unwrap_or_default();
            (path, i.check, i.insertion_point.name.clone())
        })
        .collect();
    found.sort();
    let mut expected = vec![
        ("/item".to_string(), CheckId::SqlError, "id".to_string()),
        ("/item".into(), CheckId::SqlBoolean, "id".into()),
        ("/search".into(), CheckId::XssReflected, "q".into()),
        ("/view".into(), CheckId::PathTraversal, "file".into()),
        ("/go".into(), CheckId::OpenRedirect, "next".into()),
        ("/greet".into(), CheckId::TemplateInjection, "name".into()),
        ("/ping".into(), CheckId::CommandInjection, "host".into()),
    ];
    expected.sort();
    assert_eq!(found, expected);
    assert!(report.issues.iter().all(|i| !i.url.contains("/safe")));
    assert_eq!(streamed, report.issues.len());

    // Every issue is stored as a finding that points at scanner proof traffic. SQL injection
    // found by two techniques on one parameter is one finding (same weakness, same place).
    let findings = store.list_findings()?;
    let mut ids = std::collections::BTreeSet::new();
    for issue in &report.issues {
        let id = issue.finding_id.as_deref().ok_or("issue not persisted")?;
        let finding = findings
            .iter()
            .find(|f| f.id == id)
            .ok_or("finding missing")?;
        let proof = store
            .get_traffic_by_id(finding.traffic_id.ok_or("no proof traffic")?)?
            .ok_or("proof traffic not recorded")?;
        assert_eq!(proof.tool, domain::TrafficTool::Scanner);
        ids.insert(id.to_string());
    }
    assert_eq!(ids.len(), expected.len() - 1);
    Ok(())
}

#[tokio::test]
async fn out_of_scope_requests_are_never_sent() -> Result<(), Box<dyn std::error::Error>> {
    let addr = start_app().await?;
    let policy = ScopePolicy::new(vec!["example.invalid".into()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let report = run_active_audit(
        &[get(format!("http://{addr}/item?id=7"))],
        &ActiveAuditConfig::default(),
        ctx,
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert_eq!(report.requests_sent, 0);
    assert!(report.issues.is_empty());
    assert_eq!(report.items_done, 0);
    assert_eq!(
        report.untested.count(UntestedReason::NotSent),
        report.untested.total()
    );
    assert!(report.untested.is_incomplete());
    Ok(())
}

#[tokio::test]
async fn time_delay_is_confirmed_against_a_zero_delay_control()
-> Result<(), Box<dyn std::error::Error>> {
    let addr = start_app().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::SqlTime],
        test_headers: Vec::new(),
        time_delay_secs: 2,
        ..ActiveAuditConfig::default()
    };
    let requests = [
        get(format!("http://{addr}/slow?id=7")),
        get(format!("http://{addr}/safe?name=ann")),
    ];
    let report = run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;
    let hits: Vec<(&str, &str)> = report
        .issues
        .iter()
        .map(|i| (i.url.as_str(), i.insertion_point.name.as_str()))
        .collect();
    let slow_url = format!("http://{addr}/slow?id=7");
    assert_eq!(hits, [(slow_url.as_str(), "id")]);
    assert_eq!(report.issues[0].exchanges.len(), 4);
    Ok(())
}

/// An app that keeps every request it gets, body included, as text.
async fn start_recorder() -> Result<(SocketAddr, Arc<Mutex<Vec<String>>>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let log = Arc::clone(&log);
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await?.to_bytes();
                        let text = format!(
                            "{} {:?} {}",
                            parts.uri,
                            parts.headers,
                            String::from_utf8_lossy(&body)
                        );
                        if let Ok(mut log) = log.lock() {
                            log.push(text);
                        }
                        Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from("<p>hi</p>"))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok((addr, seen))
}

#[tokio::test]
async fn no_probe_names_penta() -> Result<(), Box<dyn std::error::Error>> {
    let (addr, seen) = start_recorder().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let control = AttackControl::default();
    let mut xml = get(format!("http://{addr}/xml"));
    xml.method = "POST".into();
    xml.headers.set("Content-Type", "application/xml");
    xml.body = "<a><b>hi</b></a>".into();
    let requests = [get(format!("http://{addr}/item?id=7&next=/home")), xml];
    let audit = ActiveAuditConfig {
        strategy: AuditStrategy::Thorough,
        oast_callback_base: Some(format!("http://{addr}/cb")),
        time_delay_secs: 1,
        ..ActiveAuditConfig::default()
    };
    run_active_audit(&requests, &audit, ctx, &control, |_| {}).await;
    let audited = seen.lock().map_err(|_| "poisoned")?.len();
    run_param_miner(
        &requests,
        &ParamMinerConfig {
            confirmed: true,
            ..ParamMinerConfig::default()
        },
        ctx,
        &control,
        |_| {},
    )
    .await;
    let mined = seen.lock().map_err(|_| "poisoned")?.len();
    let discovery = DiscoveryConfig {
        base_url: format!("http://{addr}"),
        wordlist: WordSource::Words(vec!["admin".into()]),
        max_depth: 0,
        max_requests: 50,
        concurrency: 1,
        ..DiscoveryConfig::default()
    };
    run_content_discovery(&discovery, ctx, &control, |_| {}).await;

    let seen = seen.lock().map_err(|_| "poisoned")?;
    assert!(0 < audited && audited < mined && mined < seen.len());
    for probe in [
        "$((7*191))",
        "<!ENTITY",
        "/cb/",
        ".example",
        ".invalid",
        "%0D%0A",
    ] {
        assert!(seen.iter().any(|r| r.contains(probe)), "not sent: {probe}");
    }
    let marked: Vec<&String> = seen
        .iter()
        .filter(|r| r.contains("pnt") || r.to_ascii_lowercase().contains("penta"))
        .collect();
    assert!(
        marked.is_empty(),
        "{} of {}: {:#?}",
        marked.len(),
        seen.len(),
        marked.first()
    );
    Ok(())
}

/// Writes `lang` into a response header as it came, line breaks included.
#[tokio::test]
async fn a_line_break_that_makes_a_response_header_is_found()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = stream.read_u8().await else {
                        return;
                    };
                    head.push(byte);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let target = head.split(' ').nth(1).unwrap_or_default();
                let query = target.split_once('?').map_or("", |(_, q)| q);
                let lang = query_value(query, "lang");
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Language: {lang}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            });
        }
    });
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::HeaderInjection],
        ..ActiveAuditConfig::default()
    };
    let request = [get(format!("http://{addr}/?lang=en&other=1"))];
    let report = run_active_audit(&request, &cfg, ctx, &AttackControl::default(), |_| {}).await;
    let hits: Vec<&str> = report
        .issues
        .iter()
        .map(|i| i.insertion_point.name.as_str())
        .collect();
    assert_eq!(hits, ["lang"]);
    Ok(())
}
