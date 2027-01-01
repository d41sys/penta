//! What an active audit leaves in the ledger of tries.

use std::net::SocketAddr;

use domain::{HeaderList, WorkspaceStore};
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{ActiveAuditConfig, AuditRequest, CheckId, run_active_audit};
use proxy::intruder::{AttackContext, AttackControl};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// `/open` returns `q` raw, `/safe` returns nothing of it, everything else redirects to the
/// sign-in page, as a session that ran out does.
async fn app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 4096];
                let Ok(read) = stream.read(&mut head).await else {
                    return;
                };
                let text = String::from_utf8_lossy(&head[..read]);
                let target = text.split(' ').nth(1).unwrap_or_default();
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                let (status, extra, body) = match path {
                    "/open" => {
                        let value: String = url::form_urlencoded::parse(query.as_bytes())
                            .map(|(_, v)| v.into_owned())
                            .collect();
                        ("200 OK", "", format!("<p>{value}</p>"))
                    }
                    "/safe" => ("200 OK", "", "<p>ok</p>".to_string()),
                    // The request itself is served; what differs from it is turned away.
                    "/busy" if query == "q=1" => ("200 OK", "", "<p>ok</p>".to_string()),
                    "/busy" => ("429 Too Many Requests", "", String::new()),
                    "/g401" | "/g502" | "/g503" | "/g504" if query == "q=1" => {
                        ("200 OK", "", "<p>ok</p>".to_string())
                    }
                    "/g401" => ("401 Unauthorized", "", String::new()),
                    "/g502" => ("502 Bad Gateway", "", String::new()),
                    "/g503" => ("503 Service Unavailable", "", String::new()),
                    "/g504" => ("504 Gateway Timeout", "", String::new()),
                    _ => ("302 Found", "Location: /login\r\n", String::new()),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

/// Accepts every connection and drops it.
async fn dead() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn a_dead_host_a_lost_session_and_a_live_flaw_are_told_apart() -> TestResult {
    let (app, dead) = (app().await?, dead().await?);
    let requests: Vec<AuditRequest> = [
        format!("http://{app}/open?q=1"),
        format!("http://{app}/safe?q=1"),
        format!("http://{app}/account?q=1"),
        format!("http://{app}/busy?q=1"),
        format!("http://{dead}/gone?q=1"),
    ]
    .into_iter()
    .map(|url| {
        let cookie = url.contains("/safe").then_some(("Cookie", "sid=b0b"));
        AuditRequest {
            method: "GET".into(),
            url,
            headers: HeaderList::from_iter(cookie),
            body: Vec::new(),
        }
    })
    .collect();
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::XssReflected],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    };
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    // A request with a saved identity's credential is that identity's, one with none anonymous.
    store.set_kv(
        domain::AUTHZ_SETTINGS_KEY,
        r#"{"config":{"identities":[{"name":"bob","headers":{"Cookie":"sid=b0b"}}]}}"#,
        1,
    )?;
    let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let report = run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;
    assert_eq!(report.warning, None);

    let mut stands = Vec::new();
    for entry in store.ledger(None)? {
        let endpoint = entry.subject.endpoint.ok_or("endpoint")?;
        for cell in entry.cells {
            let verdict = cell.standing.verdict;
            let why = verdict
                .reason()
                .map_or(String::new(), |r| r.as_str().to_string());
            stands.push(format!(
                "{} {} {} {why}",
                endpoint.template(),
                cell.role,
                verdict.outcome()
            ));
        }
    }
    stands.sort();
    stands.dedup();
    assert_eq!(
        stands,
        [
            "/account anonymous unclear session_expired",
            "/busy anonymous unclear rate_limited",
            "/busy anonymous unclear session_expired",
            "/gone anonymous not_run no_answer",
            "/open anonymous issue ",
            // The path segment of the same request is an input of its own.
            "/open anonymous unclear session_expired",
            "/safe bob no_issue ",
            "/safe bob unclear session_expired",
        ]
    );

    // A person's word on the finding the scan saved settles the try it was made of.
    let finding = report
        .issues
        .iter()
        .find_map(|issue| issue.finding_id.clone())
        .ok_or("no finding")?;
    let standing_issues = || -> Result<usize, domain::StoreError> {
        Ok(store
            .ledger(None)?
            .iter()
            .flat_map(|entry| &entry.cells)
            .filter(|cell| cell.standing.verdict == domain::Verdict::Issue)
            .count())
    };
    assert_eq!(standing_issues()?, 1);
    store.set_findings_triage_state(&[finding], "false_positive")?;
    assert_eq!(standing_issues()?, 0);

    // A ledger that takes no more tries costs the audit none of its issues.
    rusqlite::Connection::open(&db)?.execute_batch(
        "CREATE TRIGGER no_tries BEFORE INSERT ON tries
         BEGIN SELECT RAISE(ABORT, 'refused'); END;",
    )?;
    let again = run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;
    assert_eq!(again.issues.len(), report.issues.len());
    let warning = again.warning.unwrap_or_default();
    assert!(warning.contains("could not be recorded"), "{warning}");
    Ok(())
}

/// Probes turned away for the session, or answered by a gateway in the server's place, say
/// nothing about the server.
#[tokio::test]
async fn a_gateway_that_answers_the_probes_leaves_nothing_clean() -> TestResult {
    let app = app().await?;
    let requests: Vec<AuditRequest> = ["g401", "g502", "g503", "g504"]
        .iter()
        .map(|path| AuditRequest {
            method: "GET".into(),
            url: format!("http://{app}/{path}?q=1"),
            headers: HeaderList::default(),
            body: Vec::new(),
        })
        .collect();
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::XssReflected],
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    };
    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;
    let mut query = Vec::new();
    for entry in store.ledger(None)? {
        let endpoint = entry.subject.endpoint.ok_or("endpoint")?;
        for cell in entry.cells {
            if cell.param.to_string() == "query q" {
                query.push((endpoint.template().to_string(), cell.standing.verdict));
            }
        }
    }
    let gateway = domain::Verdict::Unclear(domain::TryReason::GatewayError);
    let expired = domain::Verdict::Unclear(domain::TryReason::SessionExpired);
    assert_eq!(
        query,
        [
            ("/g401", expired),
            ("/g502", gateway.clone()),
            ("/g503", gateway.clone()),
            ("/g504", gateway),
        ]
        .map(|(path, verdict)| (path.to_string(), verdict))
    );
    Ok(())
}

/// The token of each callback address the payload in `text` names, under the zone `oob.test`.
fn called_names(text: &str) -> Vec<String> {
    text.match_indices(".oob.test")
        .filter_map(|(end, _)| {
            let name = text[..end]
                .rsplit(|c: char| !c.is_ascii_alphanumeric())
                .next()?;
            Some(name.to_string())
        })
        .collect()
}

/// A server that runs what it is sent: it calls back for every address a request names, the
/// commands' first. Unless it `replies`, it then drops the connection.
async fn calling(
    db: std::path::PathBuf,
    replies: bool,
) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let store = std::sync::Arc::new(WorkspaceStore::open(db)?);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let store = std::sync::Arc::clone(&store);
            tokio::spawn(async move {
                let mut head = [0u8; 4096];
                let Ok(read) = stream.read(&mut head).await else {
                    return;
                };
                let text = String::from_utf8_lossy(&head[..read]);
                let target = text.split(' ').nth(1).unwrap_or_default();
                let query = target.split_once('?').map_or("", |(_, query)| query);
                let mut called = false;
                for (_, value) in url::form_urlencoded::parse(query.as_bytes()) {
                    for token in called_names(&value) {
                        let callback = domain::OastCallbackRecord {
                            id: 0,
                            token: token.clone(),
                            label: "dns".into(),
                            method: "A".into(),
                            path: format!("{token}.oob.test"),
                            headers_json: "[]".into(),
                            body_preview: String::new(),
                            remote_addr: "192.0.2.1".into(),
                            timestamp_ms: 1,
                        };
                        if store.record_oast_callback(&callback).is_err() {
                            return;
                        }
                        called = true;
                    }
                }
                if called && !replies {
                    return;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    Ok(addr)
}

/// The out-of-band check of `url`, with what was tried: each `check outcome reason` and whether
/// it cites the request as it was.
async fn out_of_band(
    store: &WorkspaceStore,
    url: String,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let requests = [AuditRequest {
        method: "GET".into(),
        url,
        headers: HeaderList::default(),
        body: Vec::new(),
    }];
    let cfg = ActiveAuditConfig {
        checks: vec![CheckId::OutOfBand],
        test_headers: Vec::new(),
        oast_dns_zone: Some("oob.test".into()),
        ..ActiveAuditConfig::default()
    };
    let policy = ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await;
    let mut tried: Vec<String> = store
        .tries()?
        .into_iter()
        .filter(|t| t.param.to_string() == "query q")
        .map(|t| {
            let base = t
                .exchanges
                .iter()
                .any(|e| e.role == domain::EvidenceRole::Base);
            format!(
                "{} {} {} {base}",
                t.check.map_or_else(String::new, |c| c.name),
                t.verdict.outcome(),
                t.verdict
                    .reason()
                    .map_or(String::new(), |r| r.as_str().into()),
            )
        })
        .collect();
    tried.sort();
    Ok(tried)
}

#[tokio::test]
async fn every_callback_of_one_input_is_recorded_on_the_request_it_came_from() -> TestResult {
    for replies in [true, false] {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("workspace.sqlite");
        let store = WorkspaceStore::open(&db)?;
        let app = calling(db, replies).await?;
        assert_eq!(
            out_of_band(&store, format!("http://{app}/fetch?q=1")).await?,
            [
                "os_command_injection issue  true",
                "out_of_band_interaction issue  true"
            ],
            "replies: {replies}"
        );
        // Each opens the request that caused the call, answered or not.
        let findings = store.list_findings()?;
        assert_eq!(findings.len(), 2);
        for finding in findings {
            let row = store
                .get_traffic_by_id(finding.traffic_id.ok_or("no exchange")?)?
                .ok_or("exchange not in History")?;
            assert!(row.path.contains("oob.test"), "{}", row.path);
            assert_eq!(row.state == domain::TrafficState::Failed, !replies);
        }
    }
    Ok(())
}

#[tokio::test]
async fn callbacks_that_cannot_be_read_leave_nothing_clean() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    let app = app().await?;
    rusqlite::Connection::open(&db)?.execute_batch("DROP TABLE oast_callbacks;")?;
    assert_eq!(
        out_of_band(&store, format!("http://{app}/safe?q=1")).await?,
        ["out_of_band_interaction unclear callbacks_unknown true"]
    );
    Ok(())
}
