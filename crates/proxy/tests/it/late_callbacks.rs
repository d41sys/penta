//! A callback to a scan's payload hours later, or after a restart.

use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use domain::{EventBus, EventKind, HeaderList, OastCallbackRecord, WorkspaceStore};
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use proxy::active::{
    ActiveAuditConfig, AuditRequest, CheckId, callback_test, run_active_audit, settle_callbacks,
};
use proxy::oast_dns::start_dns_catcher;
use proxy::{AttackContext, AttackControl};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::oast_dns_audit::{ZONE, lookup};

type TestResult = Result<(), Box<dyn Error>>;

/// An app that calls nothing while it is scanned.
async fn silent_app() -> std::io::Result<SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0; 4096];
                let _ = stream.read(&mut buf).await;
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

/// Scan one input of a silent app in the workspace `dir`, and close it: the payload of the
/// out-of-band check, and the exchange that carried it.
async fn scanned(dir: &Path) -> Result<(String, i64), Box<dyn Error>> {
    let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
    let app = silent_app().await?;
    let policy = ScopePolicy::new(vec![app.to_string()], vec![], true);
    let pacer = Arc::new(EgressPacer::new(PaceConfig {
        requests_per_second: 10_000.0,
        burst: 10_000.0,
    }));
    let report = run_active_audit(
        &[AuditRequest {
            method: "GET".into(),
            url: format!("http://{app}/fetch?url=https%3A%2F%2Fexample.com%2F"),
            headers: HeaderList::new(),
            body: Vec::new(),
        }],
        &ActiveAuditConfig {
            checks: vec![CheckId::OutOfBand],
            test_headers: Vec::new(),
            oast_dns_zone: Some(ZONE.into()),
            ..ActiveAuditConfig::default()
        },
        AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &store,
            blobs: None,
            bus: None,
            sessions: None,
        },
        &AttackControl::default(),
        |_| {},
    )
    .await;
    assert!(report.issues.is_empty());
    for sent in store.list_traffic(100)? {
        let Some(end) = sent.path.find(&format!(".{ZONE}")) else {
            continue;
        };
        let id = &sent.path[end - 20..end];
        let payload = store.oast_payload(id)?.ok_or("not written down")?;
        let test = callback_test(&payload).ok_or("what it tests is not known")?;
        // The path is an input too.
        if test.check == CheckId::OutOfBand && test.param.to_string() == "query url" {
            return Ok((id.to_string(), sent.id));
        }
    }
    Err("no payload was sent".into())
}

/// The findings of `store`, each with the exchanges that prove it: not the request as it was.
fn proven(store: &WorkspaceStore) -> Result<Vec<Vec<i64>>, Box<dyn Error>> {
    store
        .list_findings()?
        .iter()
        .map(|finding| {
            Ok(store
                .list_finding_evidence(Some(&finding.id))?
                .iter()
                .filter(|evidence| !evidence.note.ends_with("baseline"))
                .map(|evidence| evidence.traffic_id)
                .collect())
        })
        .collect()
}

#[tokio::test]
async fn a_callback_after_the_scan_and_a_restart_makes_its_issue() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (id, carrier) = scanned(dir.path()).await?;

    let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
    let bus = EventBus::new();
    settle_callbacks(&store, Some(&bus));
    assert!(proven(&store)?.is_empty(), "nothing called yet");
    let dns = start_dns_catcher(
        "127.0.0.1:0",
        false,
        ZONE,
        Ipv4Addr::LOCALHOST,
        store.clone(),
        bus.clone(),
    )
    .await?;
    // An id that was never handed out proves nothing.
    let stranger = format!("{}z", &id[..19]);
    lookup(dns.listen_addr, &format!("{stranger}.{ZONE}")).await;
    assert_eq!(store.all_oast_hits()?[0].payload_id, None);
    assert!(proven(&store)?.is_empty());

    lookup(dns.listen_addr, &format!("{id}.{ZONE}")).await;
    assert_eq!(proven(&store)?, [vec![carrier]]);
    let finding = &store.list_findings()?[0];
    assert!(finding.summary.contains("looked up"), "{}", finding.summary);
    let tries = store.tries()?;
    assert!(
        tries.iter().any(|t| t.verdict.outcome() == "issue"
            && t.param.to_string() == "query url"
            && t.exchanges.iter().any(|e| e.traffic_id == carrier)),
        "{tries:?}"
    );

    // Called again: the same issue, and the person is told once.
    lookup(dns.listen_addr, &format!("{id}.{ZONE}")).await;
    assert_eq!(proven(&store)?, [vec![carrier]]);
    let events = bus.snapshot();
    let late: Vec<bool> = events
        .iter()
        .filter(|event| event.payload["oast"] == true)
        .map(|event| event.payload["late"] == true)
        .collect();
    assert_eq!(late, [false, true, false]);
    let told = events
        .iter()
        .filter(|event| event.kind == EventKind::FindingCandidate)
        .count();
    assert_eq!(told, 1);
    Ok(())
}

#[tokio::test]
async fn a_callback_written_before_the_workspace_closed_makes_its_issue_when_it_opens() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let (id, carrier) = scanned(dir.path()).await?;
    let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
    store.record_oast_callback(&OastCallbackRecord {
        id: 0,
        token: id.clone(),
        label: "dns".to_string(),
        method: "DNS A".to_string(),
        path: format!("{id}.{ZONE}"),
        headers_json: "{}".to_string(),
        body_preview: String::new(),
        remote_addr: "192.0.2.1:53\u{202e}".to_string(),
        timestamp_ms: 1,
    })?;
    let bus = EventBus::new();
    settle_callbacks(&store, Some(&bus));
    settle_callbacks(&store, Some(&bus));
    assert_eq!(proven(&store)?, [vec![carrier]]);
    assert_eq!(bus.snapshot().len(), 1, "made once, and told of once");
    assert!(!store.list_findings()?[0].summary.contains('\u{202e}'));
    Ok(())
}

/// History lost the request that carried it: the callback still says what it says.
#[tokio::test]
async fn a_callback_makes_its_issue_without_a_request_to_cite() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (id, _) = scanned(dir.path()).await?;
    rusqlite::Connection::open(dir.path().join("workspace.sqlite"))?
        .execute("DELETE FROM oast_attempts", [])?;
    let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
    store.record_oast_callback(&OastCallbackRecord {
        id: 0,
        token: id.clone(),
        label: "dns".to_string(),
        method: "DNS A".to_string(),
        path: format!("{id}.{ZONE}"),
        headers_json: "{}".to_string(),
        body_preview: String::new(),
        remote_addr: String::new(),
        timestamp_ms: 1,
    })?;
    settle_callbacks(&store, None);
    assert_eq!(proven(&store)?, [Vec::<i64>::new()]);
    Ok(())
}
