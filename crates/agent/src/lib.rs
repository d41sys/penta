//! Upper intelligence layer: LLM orchestration, model-tier routing, AES-GCM AAD
//! Credential Vault, PoC Verifier Gate, Minimal Mentor Lens, and ACP client.

pub mod acp;
pub mod acp_client;
pub mod approval;
pub mod autonomous;
pub mod budget;
pub mod compaction;
pub mod cpe_map;
pub mod cti_refresh;
pub mod cve_advisory;
pub mod evidence;
pub mod fingerprint;
pub mod fixcheck;
pub mod guardrails;
pub mod inbox;
pub mod ingest;
mod ingest_inventory;
mod ingest_posture;
mod ingest_sink;
mod ingest_trivy;
pub mod injection_bench;
pub mod knowledge;
pub mod lab_catalog;
pub mod lab_import;
pub mod ledger;
pub mod lesson_gate;
pub mod llm;
pub mod mentor;
pub mod minimize;
pub mod poc_fetch;
pub mod poc_intake;
pub mod pool;
pub mod pricing;
pub mod proof_gate;
pub mod refusal;
pub mod refute;
pub mod repro;
pub mod routing;
pub mod sca;
pub mod self_debug;
pub mod side_question;
pub mod skill_packages;
pub mod skills;
pub mod specialists;
pub mod swarm;
pub mod tabletop;
pub mod taint;
pub mod taxonomy;
#[cfg(test)]
mod test_support;
mod tool_args;
pub mod tools;
pub mod vault;
pub mod verifier;
pub mod workbench_settings;

pub use acp::{evaluate_acp_permission, redact_acp_payload};
pub use acp_client::{
    AcpClient, AcpError, AcpEvent, AcpLaunch, AcpMcpServer, AcpModel, AcpPermissionOption,
    AcpPermissionRequest, AcpSessionInfo, evaluate_acp_tool_call, penta_mcp_server, penta_mcp_tool,
    supports_stdio_mcp, tool_call_command,
};
pub use approval::{ApprovalMode, ToolGateOutcome, decide_tool_call, evaluate_tool_gate};
pub use autonomous::{
    AgentEventCallback, AgentLoopError, AgentMessage, AgentRunEvent, AutonomousAgent,
    AutonomousConfig, AutonomousContext, AutonomousRunOptions, AutonomousRunSummary,
    CANONICAL_COVERAGE_OUTCOMES, ContextDocument, CoverageOutcome, DEFAULT_REMOTE_MCP_TIMEOUT_SECS,
    FINISH_GOAL_TOOL, FinishReason, HttpLlmBackend, LlmBackend, LlmTurnResponse,
    MAX_REMOTE_MCP_ARGS_BYTES, MAX_REMOTE_MCP_RESPONSE_BYTES, MAX_REMOTE_MCP_TOOLS,
    RemoteMcpEndpointConfig, RemoteMcpError, RemoteMcpInvocationResult, RemoteMcpRegistry,
    RemoteMcpToolPin, ReplayLlmBackend, RequestPreview, RunMode, SEARCH_TOOLS_TOOL, StopReason,
    TokenUsage, ToolApproval, ToolApprover, ToolCall, ToolDecision, ToolSchema, agent_tool_schemas,
    compute_remote_mcp_tool_pin_sha256, effect_ask_reason, estimate_request_tokens,
    frame_untrusted_mcp_output, preview_request, qualified_remote_mcp_tool_name, request_body,
    retest_poc_input_schema, run_autonomous_loop, run_autonomous_loop_with_options,
    run_autonomous_loop_with_vault, tool_effect, tool_reaches_target, verify_poc_input_schema,
    verify_poc_input_schema_http_only,
};
pub use budget::{
    BUDGET_WARNING_LEVELS, BudgetKind, BudgetLimits, CallGate, Clock, JobBudget, ManualClock,
    OnLimit, Spent, SystemClock, Verdict, budget_warning,
};
pub use compaction::CompactionReport;
pub use cti_refresh::{
    CATALOG_MAX_AGE_MS, EPSS_FEED_URL, KEV_FEED_URL, RefreshError, RefreshReport, refresh_epss,
    refresh_kev,
};
pub use evidence::{
    CodeRef, EvidenceClaim, EvidenceError, MAX_BLOB_HASHES, MAX_CODE_REF_LINES, MAX_CODE_REFS,
    MAX_TRAFFIC_IDS, check_evidence, check_traffic_matches_target,
};
pub use fingerprint::compute_finding_fingerprint;
pub use guardrails::{
    AntiPollDetector, DEFAULT_STAGNATION_THRESHOLD, ProgressSnapshot, StagnationDetector,
};
pub use inbox::{
    ApprovalFeed, ApprovalInbox, DEFAULT_APPROVAL_TTL, Decision, Requested, Resolved,
    ResolvedOutcome, escape_invisible, summarize_call,
};
pub use ingest::{
    MAX_INGEST_BYTES, MAX_INGEST_RECORDS, ScanFormat, ScanIngestionReport, ingest_scan_output,
};
pub use ingest_inventory::ingest_apk_manifest;
pub use ingest_posture::ingest_aws_iam_policy;
pub use knowledge::{
    CveIntel, Epss, ExploitHit, IntelClient, IntelError, KbSet, KevEntry, KnowledgeEntry,
    OWASP_TOP10_UNMAPPED_CWES, OwaspTop10, Relation, RelationKind, SetVersion, cve_intel,
    cwe_number, exploit_search, knowledge_versions, lookup_knowledge, owasp_top10_for_cwe,
    owasp_top10_for_vuln_class, search_knowledge,
};
pub use ledger::{CallLedger, CallOutcome, Effect, ResumeState, Snapshot, StoreLedger, args_hash};
pub use lesson_gate::{
    LESSON_PROMOTION_DOMAIN, LessonGateError, LessonStage, LessonVerificationReceipt,
    MAX_LESSON_BODY_BYTES, MAX_LESSON_ID_BYTES, MAX_LESSON_TAG_BYTES, MAX_LESSON_TAGS,
    MAX_LESSON_TITLE_BYTES, MAX_REJECTION_REASON_BYTES, MAX_VERIFIER_LABEL_BYTES,
    PromotionVerifier, StagedLesson, compute_lesson_receipt_blake3, promote_staged_lesson,
    reject_staged_lesson, stage_candidate_lesson, verify_promoted_lesson,
};
pub use llm::{
    LlmError, LlmProviderKind, MIN_OUTPUT_TOKENS, ModelCapabilities, ModelLimits, ModelProfile,
    ModelRouter, ReasoningEffort,
};
pub use mentor::{GuidedStepProposal, MentorCard, MentorLens};
pub use pool::{
    AgentStreamChunk, BreakerRegistry, BreakerStatus, LlmPool, LlmPoolEntry, MAX_SSE_CHUNKS,
    MAX_SSE_LINE_BYTES, MAX_SSE_TOTAL_BYTES, PoolTurnTelemetry, RefusalRecord, SseStreamParser,
    StreamCallback,
};
pub use pricing::{Price, price_for};
pub use proof_gate::{
    DraftError, FindingDraft, GateContext, GateError, GateOutcome, ParsedProof, ParsedSubmission,
    parse_retest, parse_submission, submit_finding,
};
pub use refusal::{Refusal, RefusalKind, detect_refusal};
pub use refute::{
    EvidenceItem, PocSpec, REFUTE_POLICY_KV, RefutationPacket, RefuteError, RefuteOptions,
    RefutePolicy, RefuterConfig, ReviewError, SUBMIT_VERDICT_TOOL, SubmittedVerdict, build_packet,
    record_failed_review, refute_finding, review_stored_finding,
};
pub use routing::{
    BranchError, BranchTurn, MIN_AGENT_CONTEXT_TOKENS, ModelRole, ModelRoleRouting,
    PlaybookRefinementProposal, ProposalState, RoleError, SessionBranch, SessionBranchTree,
};
pub use self_debug::{
    ASSISTANT_MEMORY_DIR, AppDiagnosticSnapshot, AssistantMemoryStore, AssistantPrefs,
    DIAGNOSTIC_ASSISTANT_PREFS_KV, DIAGNOSTIC_SCHEDULE_KV, DiagnosticSchedule, DiagnosticTask,
    HEARTBEAT_INTERVAL_RANGE_MINS, HEARTBEAT_TASK_ID, MAX_SCHEDULED_TASKS, MAX_SEARCH_MATCHES,
    MAX_TASK_RUN_HISTORY, MemoryFile, MemoryMatch, ScheduleWhen, SelfDebugError, TaskRunRecord,
    WriteMode, run_self_diagnostic_report,
};
pub use side_question::{
    PooledSideQuestionResponse, SideQuestionExchange, SideQuestionResponse, answer_side_question,
    answer_side_question_with_pool, build_side_question_snapshot,
};
pub use skill_packages::{
    ImportedSkillPackage, PackageStatus, SkillPackage, import_skill_package, list_skill_packages,
    remove_skill_package, set_skill_package_enabled,
};
pub use skills::{
    InstalledSkillFolder, MIN_PLAYBOOK_MATCH, PlaybookSkill, install_skill_folder,
    is_builtin_skill_id, list_playbook_skills, list_skill_files, rank_playbooks,
    read_skill_companion, remove_skill_folder, save_playbook_skill,
};
pub use specialists::{builtin_profiles, delegable};
pub use swarm::{
    AgentId, AgentNode, AgentReport, AgentStatus, BackendFactory, Delegator, Inbox, RootStart,
    SharedBudget, SpecialistProfile, SwarmConfig, SwarmEnv, SwarmError, SwarmRuntime, TaskSpec,
    route_backends,
};
pub use tabletop::{
    IrPhase, MAX_TABLETOP_RATIONALE_BYTES, PhaseScoreSummary, RubricCriterion,
    TabletopAfterActionReport, TabletopChoice, TabletopDifficulty, TabletopError, TabletopGrade,
    TabletopInject, TabletopInjectEvaluation, TabletopScenario, TabletopSession,
    builtin_tabletop_scenarios,
};
pub use taint::{TaintHit, TaintState, TaintSummary, tool_risk};
pub use vault::{AuthRole, CredentialVault, SealedCredential, VaultError};
pub use verifier::{
    DismissalReason, FindingStage, Observation, Oracle, PocProof, PocRequest, ProofLevel,
    ProofReport, VerifyError, run_proof, send_once, verify_fix,
};
pub use workbench_settings::{
    AGENT_WORKBENCH_SETTINGS_KV, AgentNotificationPrefs, AgentPlacement, AgentSettingsError,
    AgentWorkbenchSettings, ChatPresentationPrefs, CustomAgentSpec, MAX_CUSTOM_AGENTS,
    MAX_MCP_SERVERS, McpServerSpec, McpTransport, THOUGHT_LINES_RANGE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use domain::{Actor, EventBus, EventKind, WorkspaceStore};
    use lab::start_practice_lab;
    use policy::{ActionRisk, PolicyDecision, ScopePolicy};
    use serde_json::json;

    /// The exchange the autonomous test's finding cites as evidence.
    fn seed_traffic(store: &WorkspaceStore) -> Result<i64, Box<dyn std::error::Error>> {
        Ok(store.record_traffic(&domain::TrafficRecord {
            id: 0,
            timestamp_ms: 1,
            method: "GET".to_string(),
            host: "127.0.0.1".to_string(),
            path: "/api/invoices/102".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            scheme: domain::TrafficScheme::Http,
            tool: domain::TrafficTool::default(),
            http_version: String::new(),
            state: domain::TrafficState::default(),
            state_reason: String::new(),
        })?)
    }

    #[test]
    fn credential_vault_enforces_aes_gcm_per_row_aad() -> Result<(), Box<dyn std::error::Error>> {
        let mut vault = CredentialVault::generate_ephemeral();
        let mut sealed =
            vault.store_role_secret("cred-1", AuthRole::UserA, "Authorization", "Bearer alice")?;
        assert_eq!(vault.unseal_record(&sealed)?, "Bearer alice");

        // Moving ciphertext to another role must fail AAD authentication
        sealed.role = AuthRole::Admin;
        assert!(matches!(
            vault.unseal_record(&sealed),
            Err(VaultError::DecryptFailed)
        ));
        Ok(())
    }

    #[test]
    fn mentor_lens_explains_events_and_caches_concepts() {
        let mut mentor = MentorLens::new();
        let bus = EventBus::new();
        let ev = bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "GET /api/invoices/101 -> 200",
            json!({ "path": "/api/invoices/101" }),
        );
        let card = mentor.explain_event(&ev);
        assert!(card.is_some());
        if let Some(c) = card {
            assert_eq!(c.concept_key, "idor");
            assert!(c.try_in_terminal.is_some());
        }
    }

    #[test]
    fn acp_redacts_secrets_and_gates_intrusive_commands() {
        let raw = json!({
            "sessionId": "s1",
            "authorization": "Bearer super-secret",
            "nested": { "api_key": "sk-12345", "safe": "ok" }
        });
        let redacted = redact_acp_payload(&raw);
        assert_eq!(redacted["authorization"], "<redacted>");
        assert_eq!(redacted["nested"]["api_key"], "<redacted>");
        assert_eq!(redacted["nested"]["safe"], "ok");

        let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        assert!(matches!(
            evaluate_acp_permission(&policy, Some(r"\r\m -rf /"), None, ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            evaluate_acp_permission(
                &policy,
                Some("sqlmap -u http://127.0.0.1:3000"),
                None,
                ActionRisk::Passive
            ),
            PolicyDecision::RequireApproval { .. }
        ));
    }

    #[tokio::test]
    async fn autonomous_llm_loop_calls_tools_verifies_idor_records_and_replays()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Boot real Practice Lab
        let lab = start_practice_lab(0).await?;
        let base_url = lab.base_url();

        // 2. Boot a real local OpenAI-compatible mock LLM HTTP server returning tool calls
        let llm_listener = TcpListener::bind("127.0.0.1:0").await?;
        let llm_addr = llm_listener.local_addr()?;
        let turn_counter = Arc::new(AtomicUsize::new(0));
        let lab_url_for_llm = base_url.clone();
        let counter_clone = Arc::clone(&turn_counter);
        tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = llm_listener.accept().await else {
                    break;
                };
                let mut buf = vec![0_u8; 32 * 1024];
                let _ = sock.read(&mut buf).await;
                let step = counter_clone.fetch_add(1, Ordering::SeqCst);
                let body = match step {
                    0 => json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": "Probing invoice 102 with role differential.",
                                "tool_calls": [{
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "diff_auth_roles",
                                        "arguments": json!({
                                            "method": "GET",
                                            "url": format!("{lab_url_for_llm}/api/invoices/102"),
                                            "baseline_role": "user_b",
                                            "test_role": "user_a"
                                        }).to_string()
                                    }
                                }]
                            }
                        }],
                        "usage": { "prompt_tokens": 110, "completion_tokens": 35 }
                    }),
                    1 => json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": "Confirming IDOR through PoC Verifier Gate.",
                                "tool_calls": [{
                                    "id": "call_2",
                                    "type": "function",
                                    "function": {
                                        "name": "verify_poc",
                                        "arguments": json!({
                                            "finding_id": "F-AUTO-IDOR",
                                            "title": "Autonomous IDOR on /api/invoices/102",
                                            "cwe": "CWE-639",
                                            "cvss_metrics": {
                                                "AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
                                                "VC": "H", "VI": "L", "VA": "N",
                                                "SC": "N", "SI": "N", "SA": "N"
                                            },
                                            "summary": "UserA accessed UserB invoice #102",
                                            "attack": {
                                                "method": "GET",
                                                "url": format!("{lab_url_for_llm}/api/invoices/102"),
                                                "role": "user_a"
                                            },
                                            "control": {
                                                "method": "GET",
                                                "url": format!("{lab_url_for_llm}/api/invoices/102")
                                            },
                                            "expected_control_status": 401,
                                            "oracle": {
                                                "type": "all",
                                                "oracles": [
                                                    { "type": "status", "status": 200 },
                                                    { "type": "body_regex", "pattern": "PENTA\\{idor_verified_102\\}" }
                                                ]
                                            },
                                            "evidence": { "traffic_ids": [1] },
                                            "counterevidence": "Anonymous request to the same URL is refused, so the response is not public."
                                        }).to_string()
                                    }
                                }]
                            }
                        }],
                        "usage": { "prompt_tokens": 180, "completion_tokens": 45 }
                    }),
                    _ => json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": "Verified high-severity IDOR on /api/invoices/102."
                            }
                        }],
                        "usage": { "prompt_tokens": 220, "completion_tokens": 20 }
                    }),
                }
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let policy = ScopePolicy::new(vec![lab.addr.to_string()], vec![], true);
        let store = WorkspaceStore::open_in_memory()?;
        assert_eq!(seed_traffic(&store)?, 1);
        let bus = EventBus::new();
        let mut vault = CredentialVault::generate_ephemeral();
        vault.store_role_secret(
            "alice",
            AuthRole::UserA,
            "Authorization",
            "Bearer demo-token-alice",
        )?;
        vault.store_role_secret(
            "bob",
            AuthRole::UserB,
            "Authorization",
            "Bearer demo-token-bob",
        )?;

        let backend = HttpLlmBackend::new(
            ModelProfile {
                id: "test-frontier".to_string(),
                provider: LlmProviderKind::OpenAiCompatible,
                base_url: format!("http://{llm_addr}/v1/chat/completions"),
                model: "gpt-test".to_string(),
                limits_override: None,
                capabilities: crate::llm::ModelCapabilities::default(),
            },
            Some("sk-test".to_string()),
        );
        let blob_dir = std::env::temp_dir().join(format!("penta-loop-{}", std::process::id()));
        let blobs = domain::blobs::BlobStore::open(blob_dir.join("live"))?;
        let replay_blobs = domain::blobs::BlobStore::open(blob_dir.join("replay"))?;
        let cfg = AutonomousConfig::new("sess-idor-live");
        let engagement = policy::Engagement::new(
            "ENG-TEST",
            policy::Authorizer {
                name: "Test Authorizer".to_string(),
                organization: String::new(),
                contact: String::new(),
                reference: None,
            },
            vec![policy::Target::Host("127.0.0.1".to_string())],
            0,
            i64::MAX / 2,
        );
        let summary = run_autonomous_loop(
            &backend,
            &cfg,
            "Test /api/invoices/102 for cross-user authorization bypass.",
            &policy,
            &store,
            Some(&blobs),
            &bus,
            &vault,
            None,
            Some(&engagement),
        )
        .await?;

        assert_eq!(summary.turns_executed, 3);
        assert_eq!(summary.tool_calls_executed, 2);
        assert_eq!(summary.verified_findings.len(), 1);
        assert_eq!(summary.verified_findings[0].id, "F-AUTO-IDOR");
        assert!(summary.final_answer.contains("Verified high-severity IDOR"));
        assert_eq!(store.list_llm_turns("sess-idor-live")?.len(), 3);
        assert_eq!(store.list_poc_replays("F-AUTO-IDOR")?.len(), 1);
        let triage = store.list_finding_triages()?;
        assert_eq!(triage[0].poe_level, "L3");
        let vectors = store.list_finding_cvss4_vectors()?;
        assert_eq!(
            vectors[0].vector,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"
        );
        // Severity is computed from the metrics, never typed in by the model.
        assert_eq!(summary.verified_findings[0].severity, "high");

        // 3. Replay the exact recorded LLM session offline against the lab deterministically!
        let replay_backend = ReplayLlmBackend::from_store(&store, "sess-idor-live")?;
        let replay_store = WorkspaceStore::open_in_memory()?;
        assert_eq!(seed_traffic(&replay_store)?, 1);
        let mut replay_cfg = AutonomousConfig::new("sess-idor-replay");
        replay_cfg.record_turns = false;
        let replayed = run_autonomous_loop(
            &replay_backend,
            &replay_cfg,
            "Replay assessment",
            &policy,
            &replay_store,
            Some(&replay_blobs),
            &bus,
            &vault,
            None,
            Some(&engagement),
        )
        .await?;
        std::fs::remove_dir_all(&blob_dir)?;
        assert_eq!(replayed.turns_executed, 3);
        assert_eq!(replayed.verified_findings.len(), 1);
        assert_eq!(replayed.verified_findings[0].id, "F-AUTO-IDOR");

        lab.shutdown();
        Ok(())
    }
}
