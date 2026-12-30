//! The proof gate and the imports against a finding a person has judged.
//!
//! The specification of S14, written before the code. Each group names the line of the contract
//! it holds.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use agent::{
    GateContext, GateOutcome, ScanFormat, ingest_scan_output, parse_submission, submit_finding,
};
use domain::{
    BlobStore, FindingLane, FindingRecord, FindingTriageRecord, FindingVerdict, MachineResult,
    TrafficRecord, TrafficScheme, TrafficTool, VerdictEffect, VerdictSource, WorkspaceStore,
};
use policy::ScopePolicy;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Res<T> = Result<T, Box<dyn std::error::Error>>;

const ATTACK: &str = "/download?file=../../../../etc/passwd";
const CONTROL: &str = "/download?file=manual.txt";
const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n";

/// A download that lets the file name climb out, until `gone` is set.
async fn serve(gone: Arc<AtomicBool>) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut data = Vec::new();
            let mut buf = [0_u8; 1024];
            while !data.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => data.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let head = String::from_utf8_lossy(&data);
            let (status, body) = if head.contains("etc/passwd") && !gone.load(Ordering::SeqCst) {
                (200, PASSWD)
            } else if head.contains("manual.txt") {
                (200, "Press the button.")
            } else {
                (404, "no such file")
            };
            let answer = format!(
                "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            // A client that left has nothing to be told.
            let _ = sock.write_all(answer.as_bytes()).await;
        }
    });
    Ok(addr)
}

struct Lab {
    _dir: tempfile::TempDir,
    blobs: BlobStore,
    store: WorkspaceStore,
    addr: SocketAddr,
    gone: Arc<AtomicBool>,
}

impl Lab {
    async fn new() -> Res<Self> {
        let gone = Arc::new(AtomicBool::new(false));
        let addr = serve(Arc::clone(&gone)).await?;
        let dir = tempfile::tempdir()?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        Ok(Self {
            _dir: dir,
            blobs,
            store: WorkspaceStore::open_in_memory()?,
            addr,
            gone,
        })
    }

    fn record(&self, method: &str, path: &str, status: u16, answer: &str) -> Res<i64> {
        let pin = domain::blobs::pin();
        Ok(self.store.record_traffic(&TrafficRecord {
            timestamp_ms: 1,
            method: method.into(),
            host: self.addr.to_string(),
            path: path.into(),
            status_code: status,
            response_blob_hash: Some(self.blobs.put(answer.as_bytes(), &pin)?),
            request_headers_json: "[]".into(),
            response_headers_json: "[]".into(),
            scheme: TrafficScheme::Http,
            tool: TrafficTool::Proxy,
            ..TrafficRecord::default()
        })?)
    }

    /// Submit the traversal as `id`.
    async fn submit(&self, id: &str, method: &str) -> Res<GateOutcome> {
        self.submit_with(id, method, json!({})).await
    }

    async fn submit_with(&self, id: &str, method: &str, headers: Value) -> Res<GateOutcome> {
        let evidence = self.record(method, ATTACK, 200, PASSWD)?;
        let control = self.record(method, CONTROL, 200, "Press the button.")?;
        let url = |path: &str| format!("http://{}{path}", self.addr);
        let call = json!({
            "finding_id": id,
            "title": "Path traversal in download",
            "cwe": "CWE-22",
            "summary": "The file name may climb out.",
            "cvss_metrics": {
                "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
            },
            "attack": { "method": method, "url": url(ATTACK), "headers": headers },
            "control": { "method": method, "url": url(CONTROL) },
            "oracle": { "type": "body_regex", "pattern": "root:x:0:0:" },
            "evidence": { "traffic_ids": [evidence] },
            "counterevidence": { "control_traffic_id": control, "note": "did not show it" }
        });
        let parsed = parse_submission(&call)?;
        let policy = ScopePolicy::new(vec![self.addr.to_string()], vec![], true);
        let ctx = GateContext {
            logins: &agent::RunLogins::default(),
            policy: &policy,
            store: &self.store,
            blobs: Some(&self.blobs),
            repo_root: None,
            proxy: None,
            vault: None,
            now_ms: 2_000,
        };
        Ok(submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?)
    }

    /// A finding the gate verified as `F-1`, then judged by a person.
    async fn judged(said: Said) -> Res<Self> {
        let lab = Self::new().await?;
        let first = lab.submit("F-1", "GET").await?;
        assert!(matches!(first, GateOutcome::Verified { .. }), "{first:?}");
        assert!(!first.to_json().to_string().contains("A person marked"));
        judge(&lab.store, "F-1", said)?;
        Ok(lab)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    Exploited,
    NotExploitable,
    FalsePositive,
    Fixed,
}

impl Said {
    const ALL: [Self; 4] = [
        Self::Exploited,
        Self::NotExploitable,
        Self::FalsePositive,
        Self::Fixed,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Exploited => "Exploited",
            Self::NotExploitable => "Not exploitable",
            Self::FalsePositive => "False positive",
            Self::Fixed => "Fixed",
        }
    }
}

fn judge(store: &WorkspaceStore, id: &str, said: Said) -> TestResult {
    let ids = [id.to_string()];
    match said {
        Said::Exploited => store.set_findings_lane(&ids, FindingLane::Exploited)?,
        Said::NotExploitable => store.set_findings_lane(&ids, FindingLane::Refuted)?,
        Said::FalsePositive => store.set_findings_triage_state(&ids, "false_positive")?,
        Said::Fixed => store.set_findings_triage_state(&ids, "fixed")?,
    };
    Ok(())
}

type State = (
    FindingRecord,
    FindingLane,
    Option<FindingTriageRecord>,
    Option<String>,
);

fn state(store: &WorkspaceStore, id: &str) -> Res<State> {
    Ok((
        store.get_finding(id)?.ok_or("no finding")?,
        store
            .list_finding_lifecycles()?
            .into_iter()
            .find(|l| l.finding_id == id)
            .ok_or("no finding")?
            .lane,
        store
            .list_finding_triages()?
            .into_iter()
            .find(|t| t.finding_id == id),
        store
            .list_finding_cvss4_vectors()?
            .into_iter()
            .find(|v| v.finding_id == id)
            .map(|v| v.vector),
    ))
}

fn mark(store: &WorkspaceStore, id: &str) -> Res<Option<FindingVerdict>> {
    Ok(store
        .verdict_standings()?
        .remove(id)
        .and_then(|s| s.disagrees))
}

/// "Agent and MCP replies about a judged finding: "A person marked this <label> on <date>.
/// That stays. Your result was recorded.""
fn assert_told(outcome: &GateOutcome, said: Said) {
    let reply = outcome.to_json().to_string();
    for words in [
        format!("A person marked this {} on ", said.label()),
        "That stays.".to_string(),
        "Your result was recorded.".to_string(),
    ] {
        assert!(reply.contains(&words), "{said:?}: no {words:?} in {reply}");
    }
}

// ---- "`record_proven_finding`: guarded; the gate's outcome and the tool reply say it." ----

#[tokio::test]
async fn the_same_proof_again_changes_nothing_a_person_said() -> TestResult {
    for said in Said::ALL {
        let lab = Lab::judged(said).await?;
        let before = state(&lab.store, "F-1")?;
        let replays = lab.store.list_poc_replays("F-1")?.len();
        let outcome = lab.submit("F-1", "GET").await?;
        assert_eq!(state(&lab.store, "F-1")?, before, "{said:?}");
        assert_eq!(lab.store.list_findings()?.len(), 1, "{said:?}");
        assert_eq!(lab.store.list_poc_replays("F-1")?.len(), replays + 1);
        assert_told(&outcome, said);
        let shown = mark(&lab.store, "F-1")?;
        if said == Said::Exploited {
            assert!(shown.is_none(), "{shown:?}");
        } else {
            let row = shown.ok_or_else(|| format!("{said:?}: no mark"))?;
            assert_eq!(row.result, Some(MachineResult::Shown), "{said:?}");
            assert_eq!(row.given_by, VerdictSource::Proof, "{said:?}");
            assert_eq!(row.effect, VerdictEffect::Disagrees, "{said:?}");
        }
    }
    Ok(())
}

/// Settled 11: "A verified proof under a new id whose fingerprint is that of a judged finding
/// makes no second finding: evidence, replay and the result go to the judged one, and the reply
/// names it. When the judged one is Real as well, the same."
#[tokio::test]
async fn a_proof_under_a_new_id_goes_to_the_judged_finding() -> TestResult {
    for said in Said::ALL {
        let lab = Lab::judged(said).await?;
        let before = state(&lab.store, "F-1")?;
        let replays = lab.store.list_poc_replays("F-1")?.len();
        let evidence = lab.store.list_finding_evidence(Some("F-1"))?.len();
        let outcome = lab.submit("F-2", "GET").await?;
        assert_eq!(lab.store.list_findings()?.len(), 1, "{said:?}");
        assert_eq!(state(&lab.store, "F-1")?, before, "{said:?}");
        assert_eq!(lab.store.list_poc_replays("F-1")?.len(), replays + 1);
        assert!(lab.store.list_finding_evidence(Some("F-1"))?.len() > evidence);
        assert!(lab.store.list_finding_evidence(Some("F-2"))?.is_empty());
        let reply = outcome.to_json().to_string();
        assert!(reply.contains("F-1"), "{said:?}: {reply}");
        assert_told(&outcome, said);
        assert_eq!(
            mark(&lab.store, "F-1")?.is_some(),
            said != Said::Exploited,
            "{said:?}"
        );
    }
    Ok(())
}

/// Settled 5: "A proof that stays open on a judged finding ... note[s] Found."
#[tokio::test]
async fn a_proof_that_stays_open_is_seen_again_and_marks_only_a_fixed_finding() -> TestResult {
    for said in Said::ALL {
        let lab = Lab::judged(said).await?;
        let before = state(&lab.store, "F-1")?;
        // The override asks for a deletion, so nothing is sent and the proof stays open.
        let headers = json!({ "X-HTTP-Method-Override": "DELETE" });
        let outcome = lab.submit_with("F-1", "GET", headers).await?;
        assert!(matches!(outcome, GateOutcome::Open { .. }), "{outcome:?}");
        assert_eq!(state(&lab.store, "F-1")?, before, "{said:?}");
        let shown = mark(&lab.store, "F-1")?;
        if said == Said::Fixed {
            let row = shown.ok_or("no mark on a finding found again after its fix")?;
            assert_eq!(row.result, Some(MachineResult::Found));
        } else {
            assert!(shown.is_none(), "{said:?}: {shown:?}");
        }
    }
    Ok(())
}

/// "(none) ... a proof that did not hold. No history row."
#[tokio::test]
async fn a_proof_that_does_not_hold_says_nothing() -> TestResult {
    for said in Said::ALL {
        let lab = Lab::judged(said).await?;
        let before = state(&lab.store, "F-1")?;
        let history = lab.store.finding_verdicts("F-1")?;
        lab.gone.store(true, Ordering::SeqCst);
        let outcome = lab.submit("F-1", "GET").await?;
        assert!(
            matches!(outcome, GateOutcome::Dismissed { .. }),
            "{outcome:?}"
        );
        assert_eq!(state(&lab.store, "F-1")?, before, "{said:?}");
        assert_eq!(lab.store.finding_verdicts("F-1")?, history, "{said:?}");
    }
    Ok(())
}

// ---- "The scan, nuclei and the other imports ...: also where they return early on a known
// finding, they note the result." ---------------------------------------------------------

fn imports() -> [(ScanFormat, Value); 3] {
    [
        (
            ScanFormat::NucleiJsonl,
            json!({
                "template-id": "exposed-env",
                "info": { "name": "Exposed .env", "severity": "high" },
                "host": "https://shop.test",
                "matched-at": "https://shop.test/.env"
            }),
        ),
        (
            ScanFormat::Sarif,
            json!({ "version": "2.1.0", "runs": [{
                "tool": { "driver": { "name": "semgrep" } },
                "results": [{
                    "ruleId": "rust/sql-injection",
                    "message": { "text": "Unsanitized query" },
                    "locations": [{ "physicalLocation": {
                        "artifactLocation": { "uri": "src/db.rs" },
                        "region": { "startLine": 42 }
                    } }]
                }]
            }] }),
        ),
        (
            ScanFormat::TrivyJson,
            json!({ "Results": [{
                "Target": "app:latest",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2024-3094",
                    "PkgName": "xz-utils",
                    "InstalledVersion": "5.6.0",
                    "Severity": "CRITICAL",
                    "Title": "backdoor"
                }]
            }] }),
        ),
    ]
}

#[test]
fn a_second_import_changes_nothing_a_person_said_and_marks_only_a_fixed_finding() -> TestResult {
    for (format, file) in imports() {
        for said in Said::ALL {
            let case = format!("{format:?} {said:?}");
            let store = WorkspaceStore::open_in_memory()?;
            ingest_scan_output(format, &file.to_string(), &store)?;
            let id = store.list_findings()?.pop().ok_or("nothing imported")?.id;
            judge(&store, &id, said)?;
            let before = state(&store, &id)?;
            let history = store.finding_verdicts(&id)?.len();
            for _ in 0..3 {
                ingest_scan_output(format, &file.to_string(), &store)?;
            }
            assert_eq!(state(&store, &id)?, before, "{case}");
            assert_eq!(store.list_findings()?.len(), 1, "{case}");
            let shown = mark(&store, &id)?;
            if said == Said::Fixed {
                let row = shown.ok_or_else(|| format!("{case}: no mark"))?;
                assert_eq!(row.result, Some(MachineResult::Found), "{case}");
                assert_eq!(row.given_by, VerdictSource::Import, "{case}");
                // Three imports, one row.
                assert_eq!(store.finding_verdicts(&id)?.len(), history + 1, "{case}");
            } else {
                assert!(shown.is_none(), "{case}: {shown:?}");
                assert_eq!(store.finding_verdicts(&id)?.len(), history, "{case}");
            }
        }
    }
    Ok(())
}
