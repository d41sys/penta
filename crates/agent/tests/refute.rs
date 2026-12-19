//! The independent reviewer: it sees only the claim and the recorded evidence, can retest but
//! not change anything, ends with a verdict that is stored and shown, and fails safe.

mod common;
mod scripted;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use agent::{
    AgentLoopError, AgentMessage, AutonomousConfig, AutonomousContext, AutonomousRunOptions,
    CredentialVault, LlmBackend, LlmError, LlmTurnResponse, RefuteOptions, RefutePolicy,
    RefuterConfig, ToolSchema, build_packet, refute_finding, run_autonomous_loop_with_options,
};
use domain::blobs::BlobStore;
use domain::{
    EventBus, RefuteVerdict, WorkspaceStore, enrich_findings, export_findings_markdown,
    withhold_unreviewed,
};
use policy::ScopePolicy;
use scripted::{Script, TestResult, call, finish, serve, turn, verify_args};
use serde_json::{Value, json};

const SENTINEL: &str = "AUTHOR-TRANSCRIPT-SENTINEL-7731";

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// An in-memory workspace with a blob store, a scope that allows `addr`, and a vault.
struct Workspace {
    store: WorkspaceStore,
    bus: EventBus,
    vault: CredentialVault,
    policy: ScopePolicy,
    blobs: BlobStore,
    dir: PathBuf,
}

impl Workspace {
    fn new(addr: SocketAddr) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "penta-review-{}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::SeqCst),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            store: WorkspaceStore::open_in_memory()?,
            bus: EventBus::new(),
            vault: CredentialVault::generate_ephemeral(),
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            blobs: BlobStore::open(dir.join("blobs"))?,
            dir,
        })
    }

    fn ctx(&self) -> AutonomousContext<'_> {
        AutonomousContext {
            policy: &self.policy,
            store: &self.store,
            blobs: Some(&self.blobs),
            bus: &self.bus,
            vault: &self.vault,
            vault_broker: None,
            proxy_url: None,
        }
    }

    fn seed_traffic(&self, path: &str) -> Result<i64, Box<dyn std::error::Error>> {
        scripted::seed_traffic(&self.store, path)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Reviewer model that answers each finding from its own script, found by the finding id in
/// the one user message it is sent.
struct PerFinding {
    scripts: Vec<(String, Script)>,
}

impl LlmBackend for PerFinding {
    fn provider_label(&self) -> String {
        "reviewer-provider".into()
    }

    fn model_label(&self) -> String {
        "reviewer-model".into()
    }

    fn supports_summary(&self) -> bool {
        false
    }

    fn complete<'a>(
        &'a self,
        messages: &'a [AgentMessage],
        tools: &'a [ToolSchema],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, LlmError>> + Send + 'a>> {
        let packet = messages.iter().find_map(|m| match m {
            AgentMessage::User { content } => Some(content.clone()),
            _ => None,
        });
        let script = packet.as_deref().and_then(|p| {
            self.scripts
                .iter()
                .find(|(id, _)| p.contains(&format!("Review candidate finding {id}.")))
        });
        match script {
            Some((_, s)) => s.complete(messages, tools),
            None => Box::pin(async { Err(LlmError::InvalidResponse("no script".into())) }),
        }
    }
}

fn proof_args(finding: &str, addr: std::net::SocketAddr, traffic: i64, real: bool) -> Value {
    // Distinct classes keep the exported report from merging the four candidates.
    let cwe = match finding {
        "F-FALSE-1" => "cwe-89",
        "F-REAL-2" => "cwe-22",
        "F-FALSE-2" => "cwe-918",
        _ => "cwe-79",
    };
    let mut args = proof_body(finding, addr, traffic, real);
    args["cwe"] = json!(cwe);
    args
}

fn proof_body(finding: &str, addr: std::net::SocketAddr, traffic: i64, real: bool) -> Value {
    if real {
        verify_args(
            finding,
            traffic,
            &format!("http://{addr}/echo?q=PAYLOAD-{finding}"),
            &format!("http://{addr}/echo?q=harmless"),
            &format!("PAYLOAD-{finding}"),
        )
    } else {
        // The finder compared against a different page, which hides that the marker is
        // always there.
        verify_args(
            finding,
            traffic,
            &format!("http://{addr}/item?id=1"),
            &format!("http://{addr}/health"),
            "token=SECRETZ",
        )
    }
}

/// What a careful reviewer sends: the same endpoint with a benign value as the control.
fn reviewer_script(finding: &str, addr: std::net::SocketAddr, real: bool) -> Script {
    let retest = if real {
        json!({
            "attack": { "method": "GET", "url": format!("http://{addr}/echo?q=PAYLOAD-{finding}") },
            "control": { "method": "GET", "url": format!("http://{addr}/echo?q=harmless") },
            "oracle": { "type": "body_regex", "pattern": format!("PAYLOAD-{finding}") }
        })
    } else {
        json!({
            "attack": { "method": "GET", "url": format!("http://{addr}/item?id=1") },
            "control": { "method": "GET", "url": format!("http://{addr}/item?id=harmless") },
            "oracle": { "type": "body_regex", "pattern": "token=SECRETZ" }
        })
    };
    let verdict = if real {
        json!({ "verdict": "confirm", "reason": "The marker follows the payload and is absent without it.", "evidence_ids": [1] })
    } else {
        json!({ "verdict": "refute", "reason": "The same endpoint returns the marker for a harmless id, so the oracle does not depend on the exploit.", "evidence_ids": [1] })
    };
    Script::new(
        "reviewer-model",
        vec![
            turn("", vec![call("r1", "retest_poc", retest)]),
            turn("", vec![call("r2", "submit_verdict", verdict)]),
        ],
    )
}

async fn target() -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    serve(|target| {
        if let Some(q) = target.strip_prefix("/echo?q=") {
            (200, format!("<html>you searched {q}</html>"))
        } else if target.starts_with("/item") {
            (200, "<html>token=SECRETZ</html>".to_string())
        } else {
            (200, "<html>ok</html>".to_string())
        }
    })
    .await
}

fn options(reviewer: Arc<dyn LlmBackend>, policy: RefutePolicy) -> AutonomousRunOptions {
    AutonomousRunOptions {
        engagement: Some(common::active_engagement()),
        refute: Some(Arc::new(RefuteOptions {
            reviewer,
            config: RefuterConfig {
                policy,
                ..RefuterConfig::default()
            },
        })),
        history: vec![
            AgentMessage::User {
                content: format!("earlier notes {SENTINEL}"),
            },
            AgentMessage::Assistant {
                content: "noted".into(),
                tool_calls: Vec::new(),
            },
        ],
        ..AutonomousRunOptions::default()
    }
}

fn author_script(addr: std::net::SocketAddr, traffic: i64) -> Script {
    let findings = [
        ("F-REAL-1", true),
        ("F-FALSE-1", false),
        ("F-REAL-2", true),
        ("F-FALSE-2", false),
    ];
    let calls = findings
        .iter()
        .map(|(id, real)| call(id, "verify_poc", proof_args(id, addr, traffic, *real)))
        .collect();
    Script::new(
        "author-model",
        vec![turn("", calls), turn("Candidates submitted.", Vec::new())],
    )
}

#[tokio::test]
async fn false_candidates_are_disputed_with_reasons_and_real_ones_confirmed() -> TestResult {
    let addr = target().await?;
    let ws = Workspace::new(addr)?;
    let traffic = ws.seed_traffic("/echo")?;
    let author = author_script(addr, traffic);
    let reviewer = Arc::new(PerFinding {
        scripts: vec![
            ("F-REAL-1".into(), reviewer_script("F-REAL-1", addr, true)),
            (
                "F-FALSE-1".into(),
                reviewer_script("F-FALSE-1", addr, false),
            ),
            ("F-REAL-2".into(), reviewer_script("F-REAL-2", addr, true)),
            (
                "F-FALSE-2".into(),
                reviewer_script("F-FALSE-2", addr, false),
            ),
        ],
    });
    let opts = options(reviewer.clone(), RefutePolicy::Advisory);
    let summary = run_autonomous_loop_with_options(
        &author,
        &AutonomousConfig::new("author"),
        "Test the shop",
        &ws.ctx(),
        &opts,
    )
    .await?;
    assert_eq!(summary.verified_findings.len(), 4);

    // The author is told what the reviewer concluded.
    let results: Vec<String> = summary
        .messages
        .iter()
        .filter_map(|m| match m {
            AgentMessage::ToolResult { name, content, .. } if name == "verify_poc" => {
                Some(content.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(results.len(), 4);
    assert!(results[0].contains("REVIEW: confirm"), "{}", results[0]);
    assert!(results[1].contains("REVIEW: refute — The same endpoint returns the marker"));

    // Verdicts are stored, with who gave them, and set the triage status.
    let triages = ws.store.list_finding_triages()?;
    let status = |id: &str| {
        triages
            .iter()
            .find(|t| t.finding_id == id)
            .map(|t| t.triage_status.clone())
    };
    assert_eq!(status("F-REAL-1").as_deref(), Some("confirmed"));
    assert_eq!(status("F-REAL-2").as_deref(), Some("confirmed"));
    assert_eq!(status("F-FALSE-1").as_deref(), Some("disputed"));
    assert_eq!(status("F-FALSE-2").as_deref(), Some("disputed"));
    for id in ["F-FALSE-1", "F-FALSE-2"] {
        let rows = ws.store.list_refutations(Some(id))?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verdict, RefuteVerdict::Refute);
        assert!(rows[0].reason.contains("harmless id"));
        assert_eq!(rows[0].reviewer_model, "reviewer-model");
        assert_eq!(rows[0].reviewer_provider, "reviewer-provider");
        // Dismissed in effect, not deleted.
        assert_eq!(
            ws.store.get_finding(id)?.map(|f| f.status).as_deref(),
            Some("verified")
        );
    }

    // The reviewer's first request: one system and one user message, the claim and evidence
    // only, never the author's history, and only the retest tools.
    let seen: Vec<_> = reviewer
        .scripts
        .iter()
        .flat_map(|(_, s)| s.requests())
        .collect();
    assert!(!seen.is_empty());
    for (messages, _) in seen.iter().filter(|(m, _)| m.len() == 2) {
        assert!(matches!(messages[0], AgentMessage::System { .. }));
        assert!(matches!(messages[1], AgentMessage::User { .. }));
    }
    for (_, script) in &reviewer.scripts {
        let first = script.requests().remove(0);
        assert_eq!(first.0.len(), 2, "a fresh conversation");
        let text = serde_json::to_string(&first.0)?;
        assert!(!text.contains(SENTINEL));
        assert!(!text.contains("Test the shop"));
        let mut names: Vec<_> = first.1.iter().map(|t| t.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec![
                "http_request",
                "list_assets",
                "retest_poc",
                "search_traffic",
                "submit_verdict"
            ]
        );
    }
    // The author's own model never saw the reviewer's conversation.
    for (messages, _) in author.requests() {
        assert!(!serde_json::to_string(&messages)?.contains("independent security reviewer"));
    }
    assert!(author.calls() == 2);

    // Advisory: the finding is listed with a badge; Gate: it is held back.
    let enriched = enrich_findings(
        &ws.store.list_findings()?,
        &ws.store.list_finding_triages()?,
        &ws.store.list_finding_evidence(None)?,
        &ws.store.list_finding_cvss4_vectors()?,
    );
    let advisory = export_findings_markdown(&enriched);
    assert!(advisory.contains("Candidate F-FALSE-1"));
    assert!(advisory.contains("[DISPUTED]"));
    let gated = export_findings_markdown(&withhold_unreviewed(enriched));
    assert!(!gated.contains("Candidate F-FALSE-1"));
    assert!(gated.contains("Candidate F-REAL-1"));
    Ok(())
}

#[tokio::test]
async fn the_reviewer_retests_without_saving_and_cannot_send_a_post() -> TestResult {
    let addr = target().await?;
    let ws = Workspace::new(addr)?;
    let traffic = ws.seed_traffic("/echo")?;
    let author = Script::new(
        "author-model",
        vec![
            turn(
                "",
                vec![call(
                    "a",
                    "verify_poc",
                    proof_args("F-REAL-1", addr, traffic, true),
                )],
            ),
            turn("", vec![finish("done")]),
        ],
    );
    let reviewer = Arc::new(Script::new(
        "reviewer-model",
        vec![
            turn(
                "",
                vec![call(
                    "p",
                    "http_request",
                    json!({ "method": "POST", "url": format!("http://{addr}/echo?q=x"), "body": "x" }),
                )],
            ),
            turn(
                "",
                vec![call(
                    "t",
                    "retest_poc",
                    json!({
                        "attack": { "method": "GET", "url": format!("http://{addr}/echo?q=PAYLOAD-F-REAL-1") },
                        "control": { "method": "GET", "url": format!("http://{addr}/echo?q=other") },
                        "oracle": { "type": "body_regex", "pattern": "PAYLOAD-F-REAL-1" }
                    }),
                )],
            ),
            turn(
                "",
                vec![call(
                    "v",
                    "submit_verdict",
                    json!({ "verdict": "unsure", "reason": "Could not decide." }),
                )],
            ),
        ],
    ));
    let opts = options(reviewer.clone(), RefutePolicy::Advisory);
    run_autonomous_loop_with_options(
        &author,
        &AutonomousConfig::new("author"),
        "Test",
        &ws.ctx(),
        &AutonomousRunOptions {
            goal: Some("Find a bug".into()),
            ..opts
        },
    )
    .await?;

    let requests = reviewer.requests();
    let tool_results: Vec<String> = requests
        .last()
        .map(|(m, _)| m.clone())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|m| match m {
            AgentMessage::ToolResult { content, .. } => Some(content),
            _ => None,
        })
        .collect();
    assert!(tool_results[0].contains("only GET, HEAD or OPTIONS"));
    assert!(tool_results[1].contains("RETEST PASSED"));
    assert!(tool_results[1].contains("Nothing was saved"));
    // Only the author's own proof left rows: one finding, one replay.
    assert_eq!(ws.store.list_findings()?.len(), 1);
    assert_eq!(ws.store.list_poc_replays("F-REAL-1")?.len(), 1);
    // The unsure verdict leaves the finding for an operator.
    let triage = ws.store.list_finding_triages()?;
    assert_eq!(triage[0].triage_status, "needs_review");
    Ok(())
}

async fn verified_finding(ws: &Workspace, addr: std::net::SocketAddr) -> TestResult {
    let traffic = ws.seed_traffic("/echo")?;
    let author = Script::new(
        "author-model",
        vec![
            turn(
                "",
                vec![call(
                    "a",
                    "verify_poc",
                    proof_args("F-REAL-1", addr, traffic, true),
                )],
            ),
            turn("done", Vec::new()),
        ],
    );
    run_autonomous_loop_with_options(
        &author,
        &AutonomousConfig::new("author"),
        "Test",
        &ws.ctx(),
        &AutonomousRunOptions {
            engagement: Some(common::active_engagement()),
            ..AutonomousRunOptions::default()
        },
    )
    .await?;
    Ok(())
}

async fn review(
    ws: &Workspace,
    reviewer: &Script,
    max_turns: usize,
) -> Result<domain::FindingRefutationRecord, AgentLoopError> {
    let packet = build_packet(&ws.store, Some(&ws.blobs), "F-REAL-1")
        .map_err(|e| AgentLoopError::Store(e.to_string()))?;
    let cfg = RefuterConfig {
        max_turns,
        ..RefuterConfig::default()
    };
    let inherit = AutonomousRunOptions {
        engagement: Some(common::active_engagement()),
        ..AutonomousRunOptions::default()
    };
    refute_finding(reviewer, &cfg, &packet, &ws.ctx(), &inherit).await
}

#[tokio::test]
async fn a_reviewer_that_never_submits_a_verdict_is_unsure_not_confirming() -> TestResult {
    let addr = target().await?;
    let ws = Workspace::new(addr)?;
    verified_finding(&ws, addr).await?;

    // Ends with a plain reply.
    let talkative = Script::new(
        "reviewer-model",
        vec![turn("Looks fine to me.", Vec::new())],
    );
    let rec = review(&ws, &talkative, 6).await?;
    assert_eq!(rec.verdict, RefuteVerdict::Unsure);
    assert!(rec.reason.contains("without submitting a verdict"));

    // Keeps searching until it runs out of turns.
    let searching = Script::new(
        "reviewer-model",
        (0..4)
            .map(|i| {
                turn(
                    "",
                    vec![call(
                        &format!("s{i}"),
                        "search_traffic",
                        json!({ "query": format!("q{i}") }),
                    )],
                )
            })
            .collect(),
    );
    let rec = review(&ws, &searching, 3).await?;
    assert_eq!(rec.verdict, RefuteVerdict::Unsure);
    assert!(rec.reason.contains("ran out of turns"));
    assert_eq!(searching.calls(), 3);

    // A model that fails ends the review as unsure as well.
    let broken = Script::new("reviewer-model", Vec::new());
    let rec = review(&ws, &broken, 6).await?;
    assert_eq!(rec.verdict, RefuteVerdict::Unsure);
    assert_eq!(
        ws.store.list_finding_triages()?[0].triage_status,
        "needs_review"
    );
    assert_eq!(ws.store.list_refutations(Some("F-REAL-1"))?.len(), 3);
    Ok(())
}

#[tokio::test]
async fn a_review_without_an_active_engagement_does_not_start() -> TestResult {
    let addr = target().await?;
    let ws = Workspace::new(addr)?;
    verified_finding(&ws, addr).await?;
    let packet = build_packet(&ws.store, Some(&ws.blobs), "F-REAL-1")?;
    let reviewer = Script::new("reviewer-model", Vec::new());
    let outcome = refute_finding(
        &reviewer,
        &RefuterConfig::default(),
        &packet,
        &ws.ctx(),
        &AutonomousRunOptions::default(),
    )
    .await;
    assert!(matches!(outcome, Err(AgentLoopError::Engagement(_))));
    assert_eq!(reviewer.calls(), 0);
    assert!(ws.store.list_refutations(None)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn the_packet_holds_the_claim_and_the_recorded_evidence_only() -> TestResult {
    let addr = target().await?;
    let ws = Workspace::new(addr)?;
    verified_finding(&ws, addr).await?;
    let packet = build_packet(&ws.store, Some(&ws.blobs), "F-REAL-1")?;
    assert_eq!(packet.finding_id, "F-REAL-1");
    assert!(packet.claim.contains("the marker"));
    // The traffic the finding cites and the three observations of its proof.
    let labels: Vec<_> = packet.evidence.iter().map(|e| e.label.as_str()).collect();
    assert!(labels.contains(&"traffic #1"));
    assert!(labels.contains(&"proof attack response"));
    assert!(labels.contains(&"proof control response"));
    let prompt = packet.to_prompt("nonce-1");
    assert!(prompt.contains("<untrusted_data nonce=\"nonce-1\""));
    assert!(prompt.contains("PAYLOAD-F-REAL-1"));
    // A finding that never passed the proof gate has nothing to review.
    ws.store.upsert_finding(&domain::FindingRecord {
        id: "F-CLAIM".into(),
        title: "t".into(),
        severity: "low".into(),
        vuln_class: "CWE-79".into(),
        status: "candidate".into(),
        asset_id: None,
        traffic_id: None,
        summary: "s".into(),
        poc_script: None,
        created_at_ms: 1,
    })?;
    assert!(build_packet(&ws.store, Some(&ws.blobs), "F-CLAIM").is_err());
    Ok(())
}

fn reviewer_results(reviewer: &Script) -> Vec<String> {
    reviewer
        .requests()
        .last()
        .map(|(m, _)| m.clone())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|m| match m {
            AgentMessage::ToolResult { content, .. } => Some(content),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_reviewer_replays_only_safe_methods_or_the_proofs_own_and_the_first_verdict_stands()
-> TestResult {
    let addr = target().await?;
    let ws = Workspace::new(addr)?;
    verified_finding(&ws, addr).await?;
    let retest = |id: &str, method: &str, headers: Value| {
        call(
            id,
            "retest_poc",
            json!({
                "attack": { "method": method, "url": format!("http://{addr}/echo?q=PAYLOAD-F-REAL-1"), "headers": headers },
                "control": { "method": "GET", "url": format!("http://{addr}/echo?q=other") },
                "oracle": { "type": "body_regex", "pattern": "PAYLOAD-F-REAL-1" }
            }),
        )
    };
    let reviewer = Script::new(
        "reviewer-model",
        vec![
            turn(
                "",
                vec![
                    // The proof under review is a GET, so a POST or DELETE replay is refused.
                    retest("post", "POST", json!({})),
                    retest("del", "DELETE", json!({})),
                    // A GET that asks the server to treat it as another method is refused.
                    retest("ovr", "GET", json!({ "X-HTTP-Method-Override": "DELETE" })),
                    retest("ok", "GET", json!({})),
                    call(
                        "v1",
                        "submit_verdict",
                        json!({ "verdict": "refute", "reason": "First verdict." }),
                    ),
                    call(
                        "v2",
                        "submit_verdict",
                        json!({ "verdict": "confirm", "reason": "Second verdict." }),
                    ),
                    call("late", "search_traffic", json!({ "query": "x" })),
                ],
            ),
            turn("unreachable", Vec::new()),
        ],
    );
    let rec = review(&ws, &reviewer, 6).await?;
    assert_eq!(rec.verdict, RefuteVerdict::Refute);
    assert_eq!(rec.reason, "First verdict.");
    assert_eq!(reviewer.calls(), 1);
    assert_eq!(ws.store.list_refutations(Some("F-REAL-1"))?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_proof_stores_roles_not_credentials_and_a_review_that_cannot_run_is_unsure() -> TestResult
{
    let addr = target().await?;
    let mut ws = Workspace::new(addr)?;
    ws.vault.store_role_secret(
        "c1",
        agent::AuthRole::UserA,
        "Authorization",
        "Bearer SESSION-TOKEN-1",
    )?;
    let traffic = ws.seed_traffic("/echo")?;
    let key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
    let with_header = |role: Option<&str>| {
        let mut args = proof_args("F-REAL-1", addr, traffic, true);
        args["attack"]["headers"] = json!({ "Authorization": "Bearer LITERAL-TOKEN" });
        if let Some(role) = role {
            args["attack"]["role"] = json!(role);
        }
        // A key-shaped value in the URL must not reach the stored proof as written.
        args["attack"]["url"] = json!(format!("http://{addr}/echo?q=PAYLOAD-F-REAL-1&key={key}"));
        args
    };
    let author = Script::new(
        "author-model",
        vec![
            turn(
                "",
                vec![
                    // A credential header without a role cannot be replayed: refused.
                    call("bare", "verify_poc", with_header(None)),
                    call("role", "verify_poc", with_header(Some("user_a"))),
                ],
            ),
            turn("done", Vec::new()),
        ],
    );
    run_autonomous_loop_with_options(
        &author,
        &AutonomousConfig::new("author"),
        "Test",
        &ws.ctx(),
        &AutonomousRunOptions {
            engagement: Some(common::active_engagement()),
            ..AutonomousRunOptions::default()
        },
    )
    .await?;
    let results = reviewer_results(&author);
    assert!(results[0].contains("without a role"), "{}", results[0]);
    assert!(results[1].starts_with("VERIFIED"), "{}", results[1]);
    let stored = ws
        .store
        .finding_poc_spec("F-REAL-1")?
        .ok_or("no stored proof")?;
    assert!(!stored.contains("LITERAL-TOKEN"));
    assert!(!stored.contains("SESSION-TOKEN-1"));
    assert!(!stored.contains(&key));
    assert!(stored.contains("user_a"));
    let packet = build_packet(&ws.store, Some(&ws.blobs), "F-REAL-1")?;
    let prompt = packet.to_prompt("n");
    assert!(!prompt.contains("<REDACTED>"));
    assert!(prompt.contains("user_a"));

    // A review that could not run is on record as undecided.
    let broken = Script::new("reviewer-model", Vec::new());
    let rec = agent::record_failed_review(
        &ws.store,
        &broken,
        "F-REAL-1",
        "The review could not run: x",
    )?;
    assert_eq!(rec.verdict, RefuteVerdict::Unsure);
    assert_eq!(
        ws.store.list_finding_triages()?[0].triage_status,
        "needs_review"
    );
    Ok(())
}
