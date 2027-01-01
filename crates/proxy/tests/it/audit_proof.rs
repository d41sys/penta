//! What an active audit takes for proof, and the exchanges it keeps with a finding.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::active_audit::shell_echo;
use bytes::Bytes;
use domain::{BlobStore, EventBus, FindingRecord, HeaderList, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{
    ActiveAuditConfig, AuditEvent, AuditReport, AuditRequest, CheckId, Confidence, run_active_audit,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::oast_dns::start_dns_catcher;
use proxy::scan_report::UntestedReason;
use tokio::net::{TcpListener, UdpSocket};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ZONE: &str = "oob.example";

/// A database that is asked `... WHERE x = <id>` in one of a few ways, by path.
fn query(path: &str, id: &str, quoted: &AtomicUsize) -> String {
    let rows = "<p>item row: widget, price 10, stock 42</p>".to_string();
    let odd = id.matches('\'').count() % 2 == 1 || id.ends_with('\\');
    let number = id.parse::<i64>().is_ok();
    match path {
        "/bound/postgres" if !number => format!(
            "PDOException: SQLSTATE[22P02]: Invalid text representation: 7 ERROR: invalid input syntax for type integer: \"{id}\""
        ),
        // The type accepts a doubled quote, so only the odd one is an error.
        "/bound/lenient" if odd => "ORA-01722: invalid number".into(),
        "/bound/oracle" if !number => {
            "java.sql.SQLSyntaxErrorException: ORA-01722: invalid number".into()
        }
        "/string" if odd => "ERROR: unterminated quoted string at or near \"'\"".into(),
        // Only the wrapper's name shows, whatever broke.
        "/generic" if odd => "org.postgresql.util.PSQLException".into(),
        "/generic/any" if !number => "org.postgresql.util.PSQLException".into(),
        // Two checks prove it: the quote, and the condition.
        "/both" if odd => "ERROR: unterminated quoted string at or near \"'\"".into(),
        "/both" if id.contains("7=8") || id.contains("'7'='8") => "<p>no rows</p>".into(),
        // A script that keeps its quotes; tags come through only beside the 8.
        "/echo" if id.starts_with('8') => format!("<html><script>var id = '{id}'</script>"),
        "/echo" => format!("<html><script>var id = '{}'</script>", id.replace('<', "")),
        "/changing" => "x".repeat(1_000 * (1 + quoted.fetch_add(1, Ordering::SeqCst))),
        "/numeric" if id.contains(['\'', '"', '\\']) => {
            "SQLSTATE[42601]: Syntax error: 7 ERROR: syntax error at or near \"'\"".into()
        }
        "/numeric" if id.ends_with(" AND 7=8") => "<p>no rows</p>".into(),
        // An outage that happens to meet the first quote.
        "/flaky" if id.contains('\'') && quoted.fetch_add(1, Ordering::SeqCst) == 0 => {
            "SQLSTATE[42601]: Syntax error".into()
        }
        // The closed quote breaks it too, but only the second time.
        "/flaky/control" if id == "7'" => "SQLSTATE[42601]: Syntax error".into(),
        "/flaky/control" if id == "7''" && quoted.fetch_add(1, Ordering::SeqCst) == 1 => {
            "SQLSTATE[42601]: Syntax error".into()
        }
        _ => rows,
    }
}

async fn lookup(dns: SocketAddr, name: &str) {
    let mut msg = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        msg.push(u8::try_from(label.len()).unwrap_or(0));
        msg.extend_from_slice(label.as_bytes());
    }
    msg.extend_from_slice(&[0, 0, 1, 0, 1]);
    if let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await {
        let _ = sock.send_to(&msg, dns).await;
        let mut buf = [0_u8; 512];
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), sock.recv(&mut buf)).await;
    }
}

/// The app; `/fetch` looks up the host of the URL it is given at `dns`, `/shell` every host
/// after an `nslookup`.
async fn start_app(dns: Option<SocketAddr>) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let quoted = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let quoted = Arc::clone(&quoted);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let quoted = Arc::clone(&quoted);
                    async move {
                        let id = url::form_urlencoded::parse(
                            req.uri().query().unwrap_or_default().as_bytes(),
                        )
                        .find(|(k, _)| k == "id")
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_default();
                        if let Some(dns) = dns {
                            let host = match req.uri().path() {
                                "/fetch" => url::Url::parse(&id)
                                    .ok()
                                    .and_then(|u| u.host_str().map(str::to_string)),
                                "/shell" => id.split("nslookup ").nth(1).and_then(|rest| {
                                    rest.split(['|', ')', '&']).next().map(str::to_string)
                                }),
                                _ => None,
                            };
                            if let Some(host) = host.filter(|h| h.ends_with(ZONE)) {
                                lookup(dns, &host).await;
                            }
                        }
                        // A shell that is given the header inside double quotes.
                        let agent = req.headers().get("user-agent");
                        let ran = agent
                            .and_then(|v| v.to_str().ok())
                            .filter(|v| v.contains("$(echo ") && req.uri().path() == "/log")
                            .and_then(shell_echo);
                        let body = ran.unwrap_or_else(|| query(req.uri().path(), &id, &quoted));
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                            body,
                        ))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

async fn audit(
    store: &WorkspaceStore,
    addr: SocketAddr,
    targets: &[&str],
    cfg: ActiveAuditConfig,
) -> AuditReport {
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
    let requests: Vec<AuditRequest> = targets
        .iter()
        .map(|target| AuditRequest {
            method: "GET".into(),
            url: format!("http://{addr}{target}"),
            headers: HeaderList::new(),
            body: Vec::new(),
        })
        .collect();
    run_active_audit(&requests, &cfg, ctx, &AttackControl::default(), |_| {}).await
}

fn only(checks: &[CheckId]) -> ActiveAuditConfig {
    ActiveAuditConfig {
        checks: checks.to_vec(),
        test_headers: Vec::new(),
        ..ActiveAuditConfig::default()
    }
}

/// The one finding stored.
fn finding(store: &WorkspaceStore) -> Result<FindingRecord, Box<dyn std::error::Error>> {
    let mut findings = store.list_findings()?;
    assert_eq!(findings.len(), 1, "{findings:#?}");
    Ok(findings.remove(0))
}

/// The value of `id` in the exchange `traffic_id`, once decoded.
fn sent_id(store: &WorkspaceStore, traffic_id: i64) -> Result<String, Box<dyn std::error::Error>> {
    let exchange = store
        .get_traffic_by_id(traffic_id)?
        .ok_or("exchange not in History")?;
    let path = exchange.path.clone();
    let query = path.split_once('?').map_or("", |(_, q)| q).to_string();
    Ok(url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == "id")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default())
}

/// The finding's evidence as (role, `id` sent), in the order it was stored.
fn evidence(
    store: &WorkspaceStore,
    id: &str,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let mut rows = store.list_finding_evidence(Some(id))?;
    rows.sort_by_key(|row| row.id);
    rows.into_iter()
        .map(|row| {
            assert_eq!(row.poe_level, "L1");
            let role = row.note.rsplit(": ").next().unwrap_or_default().to_string();
            Ok((role, sent_id(store, row.traffic_id)?))
        })
        .collect()
}

fn rows(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(role, id)| ((*role).to_string(), (*id).to_string()))
        .collect()
}

#[tokio::test]
async fn a_type_error_from_a_bound_parameter_is_not_injection() -> TestResult {
    let addr = start_app(None).await?;
    for target in [
        "/bound/postgres?id=7",
        "/bound/oracle?id=7",
        "/bound/lenient?id=7",
    ] {
        let store = WorkspaceStore::open_in_memory()?;
        let report = audit(&store, addr, &[target], only(&[CheckId::SqlError])).await;
        assert!(report.issues.is_empty(), "{target}: {:#?}", report.issues);
        assert!(store.list_findings()?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn a_quote_that_breaks_a_string_and_its_pair_that_does_not_is_injection() -> TestResult {
    let addr = start_app(None).await?;
    for target in ["/string?id=7", "/generic?id=7"] {
        let store = WorkspaceStore::open_in_memory()?;
        let report = audit(&store, addr, &[target], only(&[CheckId::SqlError])).await;
        assert_eq!(report.issues.len(), 1, "{target}");
        assert_eq!(report.issues[0].confidence, Confidence::Firm);
        let finding = finding(&store)?;
        assert_eq!(finding.severity, "critical");
        assert_eq!(
            evidence(&store, &finding.id)?,
            rows(&[
                ("attack", "7'"),
                ("control", "7''"),
                ("repeat", "7'"),
                ("repeat", "7''"),
                ("baseline", "7"),
            ])
        );
        assert_eq!(
            sent_id(&store, finding.traffic_id.ok_or("no exchange")?)?,
            "7'"
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_error_the_control_also_causes_waits_for_the_other_sql_checks() -> TestResult {
    let addr = start_app(None).await?;
    let target = ["/numeric?id=7"];

    // The boolean check proves it: one finding, and no lead beside it.
    let store = WorkspaceStore::open_in_memory()?;
    let cfg = only(&[CheckId::SqlError, CheckId::SqlBoolean]);
    let report = audit(&store, addr, &target, cfg.clone()).await;
    let checks: Vec<CheckId> = report.issues.iter().map(|i| i.check).collect();
    assert_eq!(checks, [CheckId::SqlBoolean]);
    let proven = finding(&store)?;
    assert_eq!(proven.title, "SQL injection (boolean condition) in `id`");
    assert_eq!(proven.severity, "critical");

    // On its own the error is a lead.
    let store = WorkspaceStore::open_in_memory()?;
    let report = audit(&store, addr, &target, only(&[CheckId::SqlError])).await;
    assert_eq!(report.issues.len(), 1);
    assert_eq!(report.issues[0].confidence, Confidence::Tentative);
    let lead = finding(&store)?;
    assert_eq!(
        lead.title,
        "Database error caused by a quote, injection not confirmed in `id`"
    );
    assert_eq!(lead.severity, "medium");
    assert_eq!(
        evidence(&store, &lead.id)?,
        rows(&[
            ("attack", "7'"),
            ("control", "7''"),
            ("repeat", "7'"),
            ("baseline", "7"),
        ])
    );

    // A later scan that proves it turns the lead into the finding,
    audit(&store, addr, &target, cfg).await;
    let proven = finding(&store)?;
    assert_eq!(proven.id, lead.id);
    assert_eq!(proven.title, "SQL injection (boolean condition) in `id`");
    assert_eq!(proven.severity, "critical");
    assert_eq!(evidence(&store, &proven.id)?.len(), 4 + 5);

    // and one that sees only the error again takes nothing back.
    audit(&store, addr, &target, only(&[CheckId::SqlError])).await;
    let kept = finding(&store)?;
    assert_eq!(kept.title, proven.title);
    assert_eq!(kept.summary, proven.summary);
    assert_eq!(kept.traffic_id, proven.traffic_id);
    Ok(())
}

#[tokio::test]
async fn a_rescan_leaves_the_text_an_agent_gave_a_scans_finding() -> TestResult {
    let addr = start_app(None).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let cfg = only(&[CheckId::SqlError]);
    audit(&store, addr, &["/string?id=7"], cfg.clone()).await;
    let scanned = finding(&store)?;
    for status in ["candidate", "fixed"] {
        let told = FindingRecord {
            title: "Login bypass".into(),
            severity: "low".into(),
            summary: "What the agent saw.".into(),
            status: status.into(),
            ..scanned.clone()
        };
        store.upsert_finding(&told, domain::VerdictSource::Scan)?;
        audit(&store, addr, &["/string?id=7"], cfg.clone()).await;
        let kept = finding(&store)?;
        assert_eq!(kept.title, told.title);
        assert_eq!(kept.severity, told.severity);
        assert_eq!(kept.summary, told.summary);
        assert_eq!(kept.status, status);
    }
    Ok(())
}

#[tokio::test]
async fn a_header_is_tried_with_every_shell_payload_it_can_carry() -> TestResult {
    let addr = start_app(None).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let cfg = ActiveAuditConfig {
        test_headers: vec!["User-Agent".into()],
        ..only(&[CheckId::CommandInjection])
    };
    let report = audit(&store, addr, &["/log"], cfg).await;
    assert_eq!(report.issues.len(), 1, "{:#?}", report.issues);
    Ok(())
}

#[tokio::test]
async fn an_error_seen_once_or_with_no_meaning_is_not_a_finding() -> TestResult {
    for target in ["/flaky?id=7", "/flaky/control?id=7", "/generic/any?id=7"] {
        let addr = start_app(None).await?;
        let store = WorkspaceStore::open_in_memory()?;
        let report = audit(&store, addr, &[target], only(&[CheckId::SqlError])).await;
        assert!(report.issues.is_empty(), "{target}: {:#?}", report.issues);
    }
    Ok(())
}

#[tokio::test]
async fn a_boolean_finding_keeps_its_exchanges_and_the_text_that_names_them() -> TestResult {
    let addr = start_app(None).await?;
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let expected = rows(&[
        ("attack", "7 AND 7=8"),
        ("control", "7 AND 7=7"),
        ("repeat", "7 AND 7=8"),
        ("repeat", "7 AND 7=7"),
        ("baseline", "7"),
    ]);
    let cfg = only(&[CheckId::SqlBoolean]);
    audit(&store, addr, &["/numeric?id=7"], cfg.clone()).await;
    let first = finding(&store)?;
    let id = first.id.clone();
    assert_eq!(evidence(&store, &id)?, expected);

    // A rescan changes nothing.
    audit(&store, addr, &["/numeric?id=7"], cfg.clone()).await;
    assert_eq!(evidence(&store, &id)?, expected);
    let again = finding(&store)?;
    assert_eq!(again.summary, first.summary);
    assert_eq!(again.traffic_id, first.traffic_id);
    // A text an older version took from another scan than its evidence gets its own.
    let elsewhere = store
        .list_traffic(50)?
        .iter()
        .map(|row| row.id)
        .find(|id| !first.summary.contains(&format!("#{id} ")))
        .ok_or("no other exchange")?;
    let apart = FindingRecord {
        traffic_id: Some(elsewhere),
        ..first
    };
    store.upsert_finding(&apart, domain::VerdictSource::Scan)?;
    audit(&store, addr, &["/numeric?id=7"], cfg).await;
    let repaired = finding(&store)?;
    assert_eq!(evidence(&store, &id)?.len(), 2 * expected.len());
    for row in &store.list_finding_evidence(Some(&id))?[..expected.len()] {
        let named = format!("#{} (", row.traffic_id);
        assert!(repaired.summary.contains(&named), "{}", repaired.summary);
    }

    // Clearing History takes none of it.
    let kept = evidence(&store, &id)?;
    store.purge_all_traffic(&blobs)?;
    assert_eq!(evidence(&store, &id)?, kept);
    Ok(())
}

#[tokio::test]
async fn a_finding_two_checks_prove_or_a_person_judged_gets_its_evidence_once() -> TestResult {
    let addr = start_app(None).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let cfg = only(&[CheckId::SqlError, CheckId::SqlBoolean]);
    let targets = ["/both?id=7", "/both?id=8"];
    let report = audit(&store, addr, &targets, cfg.clone()).await;
    let proven: Vec<CheckId> = report.issues.iter().map(|issue| issue.check).collect();
    assert_eq!(proven, [CheckId::SqlError, CheckId::SqlBoolean].repeat(2));
    let first = finding(&store)?;
    let kept = evidence(&store, &first.id)?;
    assert_eq!(kept.len(), 5 + 5);
    audit(&store, addr, &targets, cfg.clone()).await;
    assert_eq!(evidence(&store, &first.id)?, kept);
    assert_eq!(finding(&store)?.summary, first.summary);

    // Text and evidence of an older version came apart, and a person judged it since.
    let elsewhere = store.list_traffic(500)?.iter().map(|row| row.id).max();
    let apart = FindingRecord {
        traffic_id: Some(elsewhere.ok_or("no exchange")?),
        ..first.clone()
    };
    store.upsert_finding(&apart, domain::VerdictSource::Scan)?;
    store.set_findings_triage_state(std::slice::from_ref(&first.id), "false_positive")?;
    audit(&store, addr, &targets, cfg).await;
    assert_eq!(evidence(&store, &first.id)?, kept);
    Ok(())
}

#[tokio::test]
async fn a_surer_proof_replaces_the_text_of_a_finding_and_adds_its_evidence() -> TestResult {
    let addr = start_app(None).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let cfg = only(&[CheckId::XssReflected]);
    audit(&store, addr, &["/echo?id=7"], cfg.clone()).await;
    let guess = finding(&store)?;
    assert!(guess.summary.contains("Confidence: Tentative"), "{guess:?}");

    audit(&store, addr, &["/echo?id=8"], cfg.clone()).await;
    let proven = finding(&store)?;
    assert_eq!(proven.id, guess.id);
    assert!(proven.summary.contains("Confidence: Firm"), "{proven:?}");
    assert_ne!(proven.traffic_id, guess.traffic_id);
    let kept = evidence(&store, &proven.id)?;
    assert_eq!(kept.len(), 2 + 2);

    // Neither the weaker proof nor the same one again changes it.
    audit(&store, addr, &["/echo?id=7", "/echo?id=8"], cfg).await;
    assert_eq!(finding(&store)?.summary, proven.summary);
    assert_eq!(evidence(&store, &proven.id)?, kept);
    Ok(())
}

#[tokio::test]
async fn an_input_whose_answers_change_by_themselves_is_counted_as_not_tested() -> TestResult {
    let addr = start_app(None).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let report = audit(
        &store,
        addr,
        &["/changing?id=7"],
        only(&[CheckId::SqlBoolean]),
    )
    .await;
    assert!(report.issues.is_empty(), "{:#?}", report.issues);
    assert_eq!(
        report.untested.total(),
        report.untested.count(UntestedReason::Unstable)
    );
    assert!(
        report
            .untested
            .listed()
            .iter()
            .any(|left| left.input.as_ref().is_some_and(|(_, name)| name == "id"))
    );
    Ok(())
}

#[tokio::test]
async fn a_callback_names_the_request_that_caused_it() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let dns = start_dns_catcher(
        "127.0.0.1:0",
        false,
        ZONE,
        std::net::Ipv4Addr::LOCALHOST,
        store.clone(),
        EventBus::new(),
    )
    .await?;
    let addr = start_app(Some(dns.listen_addr)).await?;
    let cfg = ActiveAuditConfig {
        oast_dns_zone: Some(ZONE.into()),
        ..only(&[CheckId::OutOfBand])
    };
    audit(&store, addr, &["/quiet?id=7", "/fetch?id=7"], cfg.clone()).await;
    let blind = finding(&store)?;
    // The callback of that scan confirms nothing in the next one.
    let quiet = start_app(None).await?;
    let later = audit(&store, quiet, &["/fetch?id=7"], cfg.clone()).await;
    assert!(later.issues.is_empty(), "{:#?}", later.issues);
    assert!(blind.summary.contains("/fetch?id=7"), "{}", blind.summary);
    let kept = evidence(&store, &blind.id)?;
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[0].0, "attack");
    assert_eq!(kept[1], ("baseline".to_string(), "7".to_string()));
    assert!(kept[0].1.ends_with(&format!("{ZONE}/")), "{kept:?}");
    let exchange = store
        .get_traffic_by_id(blind.traffic_id.ok_or("no exchange")?)?
        .ok_or("exchange not in History")?;
    assert!(exchange.path.starts_with("/fetch?"), "{}", exchange.path);

    // Every command that ran called back; that is one issue, with the first one's exchange.
    let report = audit(&store, addr, &["/shell?id=7"], cfg).await;
    assert_eq!(report.issues.len(), 1, "{:#?}", report.issues);
    let id = report.issues[0].finding_id.as_deref().ok_or("not stored")?;
    let kept = evidence(&store, id)?;
    assert_eq!(kept.len(), 2);
    assert!(kept[0].1.starts_with("7|nslookup "), "{kept:?}");
    Ok(())
}

#[tokio::test]
async fn evidence_that_cannot_be_stored_is_told_and_the_finding_stays() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    rusqlite::Connection::open(&db)?.execute_batch(
        "CREATE TRIGGER refuse BEFORE INSERT ON finding_evidence
         BEGIN SELECT RAISE(ABORT, 'no room'); END;",
    )?;
    let addr = start_app(None).await?;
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
    let request = AuditRequest {
        method: "GET".into(),
        url: format!("http://{addr}/string?id=7"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let mut told = Vec::new();
    run_active_audit(
        &[request],
        &only(&[CheckId::SqlError]),
        ctx,
        &AttackControl::default(),
        |event| {
            if let AuditEvent::EvidenceNotStored { finding_id, reason } = event {
                told.push((finding_id, reason));
            }
        },
    )
    .await;
    let kept = finding(&store)?;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].0, kept.id);
    assert!(told[0].1.contains("no room"), "{told:?}");
    drop(store);
    Ok(())
}
