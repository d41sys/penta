//! End-to-end Sprint 2 & Sprint 3 integration tests:
//! 1. White-Box + Black-Box hybrid workflow (`web-full-audit`): correlates local repo routes + detects
//!    hardcoded secrets + counts the verified findings in the ledger + exports redacted report.
//! 2. OT/ICS `hardware-ot-purple` workflow enforces hard NIST SP 800-82 `passive_only_lock`.
//! 3. 6-Suite consolidated `registry/registry.json` + Layer-0 Data Packs + Living Findings dedup.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent::evaluate_acp_permission;
use domain::{
    AssetKind, BlobStore, EventBus, EventKind, FindingRecord, HeaderList, WorkspaceLayout,
    WorkspaceStore, init_workspace, lookup_living_remediation,
};
use lab::start_practice_lab;
use plugins::mcp::evaluate_mcp_tool_policy;
use plugins::mcp_http::{McpHttpError, RemoteMcpServerConfig, call_remote_mcp_tool};
use plugins::{
    CustomToolTemplate, PluginManifest, PluginRegistry, RunnerError, dry_run_custom_tool,
    render_and_gate_action_args,
};
use policy::{
    ActionRisk, EgressPacer, NoiseProfile, PolicyDecision, ScopePolicy,
    evaluate_shell_command_with_policy,
};
use protect::{AgentVaultBroker, AuthRole};
use proxy::{IntruderConfig, IntruderMode, run_intruder_batch};
use serde_json::json;
use workflow::{
    HostObservation, NodeExecutionStatus, ReconSnapshot, SuiteId, WorkflowCleanupHook,
    WorkflowEngineError, WorkflowMode, WorkflowNodeKind, WorkflowNodeSpec, WorkflowRunContext,
    WorkflowRunStatus, WorkflowRuntime, WorkflowSafety, WorkflowSpec, distill_tool_output,
    find_builtin_workflow, hash_js_bundle, load_workflow_checkpoint, run_workflow,
    run_workflow_with_hooks,
};

#[tokio::test]
async fn whitebox_plus_blackbox_workflow_runs_end_to_end_against_live_lab()
-> Result<(), Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let ws_dir = std::env::temp_dir().join(format!("penta-wf-ws-{nanos}"));
    let repo_dir = std::env::temp_dir().join(format!("penta-wf-repo-{nanos}"));
    std::fs::create_dir_all(&repo_dir)?;

    // Seed a mock white-box source repo containing both API routes and an accidental secret
    let leaked_gh = format!("ghp_{}", "x8M2nQ7vK4pR9wL1zB6cT3yF5hJ0dE2sA9uV");
    std::fs::write(
        repo_dir.join("routes.ts"),
        format!(
            "app.get('/api/invoices/:id', handler);\napp.get('/api/admin/flag', admin);\nconst GH = '{leaked_gh}';\n"
        ),
    )?;

    // Start bundled zero-Docker practice lab on ephemeral loopback port
    let lab = start_practice_lab(0).await?;
    let target_url = format!("http://{}", lab.addr);

    init_workspace(&ws_dir, "wf-e2e", &["127.0.0.1".to_string()])?;
    let layout = WorkspaceLayout::from_root(&ws_dir);
    let store = WorkspaceStore::open(&layout.db_file)?;
    let blobs = BlobStore::open(&layout.blobs_dir)?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
    // The PoC node reports the verified findings of the ledger; it sends no probes of its own.
    for (id, status) in [
        ("F-1", "verified"),
        ("F-2", "verified"),
        ("F-3", "candidate"),
    ] {
        store.upsert_finding(
            &FindingRecord {
                id: id.to_string(),
                title: format!("Finding {id}"),
                severity: "high".to_string(),
                vuln_class: "CWE-639".to_string(),
                status: status.to_string(),
                asset_id: None,
                traffic_id: None,
                summary: "Replayed with Authorization: Bearer opaquecredentialvalue".to_string(),
                poc_script: None,
                created_at_ms: 0,
            },
            domain::VerdictSource::Scan,
        )?;
    }

    let vault = AgentVaultBroker::ephemeral();
    vault.set_role_credential(AuthRole::UserA, "Authorization", "Bearer demo-token-alice")?;

    let spec = find_builtin_workflow("web-full-audit").ok_or("web-full-audit missing")?;
    let ctx = WorkflowRunContext {
        target_url: Some(target_url),
        source_repo_dir: Some(repo_dir.clone()),
        workspace_dir: Some(ws_dir.clone()),
        ..WorkflowRunContext::default()
    };

    let state = run_workflow(
        &spec,
        &ctx,
        &policy,
        &store,
        Some(&blobs),
        &bus,
        &vault,
        None,
        None,
    )
    .await?;

    assert_eq!(state.status, WorkflowRunStatus::Completed);
    assert!(state.cleanup_executed);
    assert!(
        state.discovered_routes >= 2,
        "white-box correlation must extract /api/ routes"
    );
    assert!(
        state.secret_hits_count >= 1,
        "3-stage secret scanner must flag leaked GitHub PAT"
    );
    assert_eq!(
        state.verified_findings_count, 2,
        "the PoC node counts the verified findings of the ledger, not candidates"
    );

    // Confirm cross-plane AssetGraph recorded Repository, ExposedSecret, Origin, and Endpoints
    let assets = store.load_asset_graph()?;
    let snap = assets.export_snapshot();
    assert!(snap.nodes.iter().any(|n| n.kind == AssetKind::Repository));
    assert!(
        snap.nodes
            .iter()
            .any(|n| n.kind == AssetKind::ExposedSecret)
    );
    assert!(snap.nodes.iter().any(|n| n.kind == AssetKind::Origin));
    assert!(snap.nodes.iter().any(|n| n.kind == AssetKind::Endpoint));

    // Confirm exported report is present and contains ZERO raw secret bytes
    let md = state
        .redacted_report_markdown
        .as_deref()
        .ok_or("missing report")?;
    assert!(!md.contains(&leaked_gh));
    assert!(md.contains("Bearer [REDACTED]"), "{md}");
    assert!(!md.contains("opaquecredential"), "{md}");
    assert!(md.contains("OWASP WSTG v4.2"));

    // Confirm Living Findings library provides standards-grounded remediation
    let rem = lookup_living_remediation("CWE-639");
    assert!(rem.standard_refs.iter().any(|r| r.contains("OWASP")));

    let _ = std::fs::remove_dir_all(&ws_dir);
    let _ = std::fs::remove_dir_all(&repo_dir);
    Ok(())
}

#[test]
fn six_suite_registry_and_data_packs_load_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let reg = PluginRegistry::load(repo_root.join("registry/registry.json"))?;
    assert_eq!(reg.registry_version, "2.0.0");
    assert_eq!(reg.suites.len(), 6);
    assert_eq!(reg.data_packs.len(), 4);
    assert!(
        reg.data_packs
            .iter()
            .all(|d| d.layer == 0 && d.air_gap_safe)
    );
    assert_eq!(reg.plugins_in_suite("app-web").len(), 8);
    assert_eq!(reg.plugins_in_suite("appsec-supply-chain").len(), 2);
    assert_eq!(reg.plugins_in_suite("infra-ad-cloud").len(), 5);
    assert_eq!(reg.plugins_in_suite("client-binary").len(), 10);
    assert_eq!(reg.plugins_in_suite("frontier-specialists").len(), 3);
    assert_eq!(reg.plugins_in_suite("dfir-purple").len(), 7);
    let dfir = reg
        .suites
        .iter()
        .find(|s| s.id == "dfir-purple")
        .ok_or("dfir-purple suite missing")?;
    assert!(dfir.default_passive_only);
    Ok(())
}

#[tokio::test]
async fn nist_sp_800_82_ot_ics_passive_only_lock_fails_closed_across_all_surfaces()
-> Result<(), Box<dyn std::error::Error>> {
    let ot = find_builtin_workflow("hardware-ot-purple").ok_or("hardware-ot-purple missing")?;
    assert!(ot.safety.passive_only_lock);
    assert_eq!(ot.mode, WorkflowMode::PassiveOnly);
    assert_eq!(ot.safety.max_risk, ActionRisk::Passive);

    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let vault = AgentVaultBroker::ephemeral();
    let locked_policy =
        ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true).with_passive_only_lock(true);

    // 1. Canonical passive-only hardware-ot-purple workflow completes cleanly with passive_only_enforced
    let completed = run_workflow(
        &ot,
        &WorkflowRunContext::default(),
        &locked_policy,
        &store,
        None,
        &bus,
        &vault,
        None,
        None,
    )
    .await?;
    assert_eq!(completed.status, WorkflowRunStatus::Completed);
    assert!(completed.passive_only_enforced);
    assert!(completed.cleanup_executed);

    // 2. Injecting an Active node into hardware-ot-purple is BLOCKED, marks downstream Skipped, and runs cleanup
    let mut mutated_ot = ot.clone();
    let mutated_node = mutated_ot
        .nodes
        .iter_mut()
        .find(|n| n.id == "stage2_purple_coverage_diff")
        .ok_or("expected stage2_purple_coverage_diff node in hardware-ot-purple")?;
    mutated_node.risk = ActionRisk::Active;
    let blocked = run_workflow(
        &mutated_ot,
        &WorkflowRunContext::default(),
        &locked_policy,
        &store,
        None,
        &bus,
        &vault,
        None,
        None,
    )
    .await?;
    assert_eq!(blocked.status, WorkflowRunStatus::Blocked);
    assert!(blocked.cleanup_executed);
    assert_eq!(
        blocked
            .node_records
            .get("stage7_export_purple_matrix")
            .map(|r| r.status),
        Some(NodeExecutionStatus::Skipped)
    );

    // 3. Shell AST denies active/intrusive tools AND mutating HTTP flags (never RequireApproval!)
    for cmd in [
        "sqlmap -u http://127.0.0.1/plc?id=1",
        "nmap -sV 127.0.0.1",
        "ffuf -u http://127.0.0.1/FUZZ -w words.txt",
        "nuclei -u http://127.0.0.1",
        "hydra -l admin -P list.txt 127.0.0.1 ssh",
        "gobuster dir -u http://127.0.0.1 -w list.txt",
        "feroxbuster -u http://127.0.0.1",
        "curl -X POST http://127.0.0.1/modbus/write",
        "curl --data 'coil=1' http://127.0.0.1/modbus/write",
        "wget --post-data='coil=1' http://127.0.0.1/modbus/write",
    ] {
        assert!(
            matches!(
                evaluate_shell_command_with_policy(cmd, &locked_policy),
                PolicyDecision::Deny { .. }
            ),
            "expected fail-closed Deny for `{cmd}`"
        );
    }

    // 4. Mutating HTTP methods (POST/PUT/PATCH/DELETE) denied via ScopePolicy and Custom Tools
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        assert!(matches!(
            locked_policy.evaluate_http_method("127.0.0.1", method),
            PolicyDecision::Deny { .. }
        ));
        let tpl = CustomToolTemplate {
            method: method.to_string(),
            target: "http://127.0.0.1/api/coil".to_string(),
            body: "{}".to_string(),
        };
        assert_eq!(
            dry_run_custom_tool("http", &tpl, &BTreeMap::new(), &locked_policy).policy_decision,
            "deny"
        );
    }
    assert_eq!(
        locked_policy.evaluate_http_method("127.0.0.1", "GET"),
        PolicyDecision::Allow
    );

    // 5. Intruder GET fuzzing batch denied up front with 0 wire connections
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let wire_hits = Arc::new(AtomicUsize::new(0));
    let wire_hits_bg = Arc::clone(&wire_hits);
    let bg = tokio::spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {
            wire_hits_bg.fetch_add(1, Ordering::SeqCst);
        }
    });
    let intruder_cfg = IntruderConfig {
        method: "GET".to_string(),
        url_template: format!("http://{addr}/plc/§1§"),
        headers: HeaderList::new(),
        body_template: String::new(),
        mode: IntruderMode::Sniper,
        payload_lists: vec![vec!["1".into(), "2".into(), "3".into(), "4".into()]],
        max_requests: 20,
        tags: false,
    };
    let pacer = EgressPacer::from_profile(NoiseProfile::Quiet);
    let intruder_res =
        run_intruder_batch(&intruder_cfg, &locked_policy, &pacer, &store, None, None).await;
    bg.abort();
    assert_eq!(intruder_res.total_sent, 0);
    assert_eq!(wire_hits.load(Ordering::SeqCst), 0);

    // 6. Plugins: intrusive sqlmap plugin denied even with approved=true
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (sqlmap, _) = PluginManifest::load_from_dir(repo_root.join("examples/plugins/sqlmap"))?;
    let mut plugin_params = BTreeMap::new();
    plugin_params.insert(
        "target_url".to_string(),
        "http://127.0.0.1/api/search?q=1".to_string(),
    );
    plugin_params.insert("param".to_string(), "q".to_string());
    assert!(matches!(
        render_and_gate_action_args(&sqlmap, "detect_sqli", &plugin_params, &locked_policy, true),
        Err(RunnerError::PolicyDenied(_))
    ));

    // 7. MCP (stdio policy gate & HTTP remote MCP) deny Active calls even without target_host
    assert!(
        evaluate_mcp_tool_policy(&locked_policy, "active_scan", None, ActionRisk::Active).is_err()
    );
    let remote_cfg = RemoteMcpServerConfig {
        id: "ot-remote".to_string(),
        name: "OT Remote".to_string(),
        endpoint_url: format!("http://{addr}/mcp"),
        auth_header: None,
        allow_local: true,
        enabled: true,
    };
    assert!(matches!(
        call_remote_mcp_tool(
            &remote_cfg,
            &locked_policy,
            &plugins::Admissions::default(),
            plugins::RemoteMcpCall {
                tool_name: "run_active_probe",
                risk: ActionRisk::Active,
                arguments: &json!({}),
                nonce: None,
                secret_broker: None,
                held: None,
            },
        )
        .await,
        Err(McpHttpError::BlockedByPolicy(_))
    ));

    // 8. ACP denies Active without target_url and denies mutating/offensive shell commands
    assert!(matches!(
        evaluate_acp_permission(&locked_policy, Some("echo step"), None, ActionRisk::Active),
        PolicyDecision::Deny { .. }
    ));
    assert!(matches!(
        evaluate_acp_permission(
            &locked_policy,
            Some("curl -X DELETE http://127.0.0.1/coil/1"),
            None,
            ActionRisk::Passive
        ),
        PolicyDecision::Deny { .. }
    ));

    Ok(())
}

#[tokio::test]
async fn sqlite_checkpoint_resume_skips_completed_nodes_and_rejects_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let ws_dir = std::env::temp_dir().join(format!("penta-resume-ws-{nanos}"));
    init_workspace(&ws_dir, "resume-e2e", &["127.0.0.1".to_string()])?;
    let layout = WorkspaceLayout::from_root(&ws_dir);
    let store = WorkspaceStore::open(&layout.db_file)?;
    let bus = EventBus::new();
    let vault = AgentVaultBroker::ephemeral();
    let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

    let spec = WorkflowSpec {
        api_version: "penta/workflow/v1".to_string(),
        id: "sqlite-resume-e2e".to_string(),
        name: "SQLite Resume E2E".to_string(),
        suite: SuiteId::AppWeb,
        mode: WorkflowMode::Hybrid,
        standards: vec!["OWASP WSTG v4.2".to_string()],
        summary: "Tests persisted SQLite checkpoint resume".to_string(),
        safety: WorkflowSafety::default(),
        cleanup_hook: "revoke_resume_leases".to_string(),
        nodes: vec![
            WorkflowNodeSpec {
                id: "lock".to_string(),
                kind: WorkflowNodeKind::PolicyLock,
                title: "Policy Lock".to_string(),
                risk: ActionRisk::Passive,
                skills: Vec::new(),
                next: vec!["gate".to_string()],
                params: BTreeMap::new(),
            },
            WorkflowNodeSpec {
                id: "gate".to_string(),
                kind: WorkflowNodeKind::ApprovalGate,
                title: "Operator Approval".to_string(),
                risk: ActionRisk::Passive,
                skills: Vec::new(),
                next: vec!["export".to_string()],
                params: BTreeMap::new(),
            },
            WorkflowNodeSpec {
                id: "export".to_string(),
                kind: WorkflowNodeKind::ExportReport,
                title: "Export Report".to_string(),
                risk: ActionRisk::Passive,
                skills: Vec::new(),
                next: Vec::new(),
                params: BTreeMap::new(),
            },
        ],
    };

    let paused = run_workflow(
        &spec,
        &WorkflowRunContext::default(),
        &policy,
        &store,
        None,
        &bus,
        &vault,
        None,
        None,
    )
    .await?;
    assert_eq!(paused.status, WorkflowRunStatus::WaitingApproval);
    assert!(!paused.cleanup_executed);

    // Reload persisted checkpoint directly from on-disk SQLite WAL
    let reloaded = load_workflow_checkpoint(&store, &paused.run_id)?
        .ok_or("expected SQLite checkpoint row")?;
    let original_lock_ts = reloaded
        .node_records
        .get("lock")
        .ok_or("missing lock record")?
        .finished_at_ms;

    // Resuming against a mismatched workflow spec must fail with WorkflowIdMismatch
    let mut wrong_spec = spec.clone();
    wrong_spec.id = "wrong-workflow-id".to_string();
    assert!(matches!(
        run_workflow(
            &wrong_spec,
            &WorkflowRunContext::default(),
            &policy,
            &store,
            None,
            &bus,
            &vault,
            None,
            Some(reloaded.clone()),
        )
        .await,
        Err(WorkflowEngineError::WorkflowIdMismatch { .. })
    ));

    // Resume after brief delay and prove `lock` was NOT re-executed
    tokio::time::sleep(Duration::from_millis(12)).await;
    let mut resume_ctx = WorkflowRunContext::default();
    resume_ctx.approved_nodes.insert("gate".to_string());
    let done = run_workflow(
        &spec,
        &resume_ctx,
        &policy,
        &store,
        None,
        &bus,
        &vault,
        None,
        Some(reloaded),
    )
    .await?;
    assert_eq!(done.status, WorkflowRunStatus::Completed);
    assert!(done.cleanup_executed);
    assert_eq!(
        done.node_records
            .get("lock")
            .ok_or("missing lock record after resume")?
            .finished_at_ms,
        original_lock_ts
    );

    let final_row = load_workflow_checkpoint(&store, &done.run_id)?
        .ok_or("expected final SQLite checkpoint")?;
    assert_eq!(final_row.status, WorkflowRunStatus::Completed);
    assert!(final_row.cleanup_executed);

    let _ = std::fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[tokio::test]
async fn mandatory_cleanup_hook_runs_on_node_failure_and_future_cancellation()
-> Result<(), Box<dyn std::error::Error>> {
    let store = WorkspaceStore::open_in_memory()?;
    let vault = AgentVaultBroker::ephemeral();
    let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);

    // Case A: Node failure (Tier0Probe against closed loopback port)
    let unused_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let closed_addr = unused_listener.local_addr()?;
    drop(unused_listener);

    let fail_spec = WorkflowSpec {
        api_version: "penta/workflow/v1".to_string(),
        id: "cleanup-on-failure".to_string(),
        name: "Cleanup On Failure".to_string(),
        suite: SuiteId::AppWeb,
        mode: WorkflowMode::Deterministic,
        standards: Vec::new(),
        summary: String::new(),
        safety: WorkflowSafety::default(),
        cleanup_hook: "rollback_failed_run".to_string(),
        nodes: vec![
            WorkflowNodeSpec {
                id: "probe".to_string(),
                kind: WorkflowNodeKind::Tier0Probe,
                title: "Failing Probe".to_string(),
                risk: ActionRisk::Passive,
                skills: Vec::new(),
                next: vec!["export".to_string()],
                params: BTreeMap::new(),
            },
            WorkflowNodeSpec {
                id: "export".to_string(),
                kind: WorkflowNodeKind::ExportReport,
                title: "Export".to_string(),
                risk: ActionRisk::Passive,
                skills: Vec::new(),
                next: Vec::new(),
                params: BTreeMap::new(),
            },
        ],
    };

    let bus_fail = EventBus::new();
    let fail_cleanup_count = Arc::new(AtomicUsize::new(0));
    let fail_counter = Arc::clone(&fail_cleanup_count);
    let fail_runtime = WorkflowRuntime {
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus_fail,
        vault: &vault,
        llm_backend: None,
        registry: None,
        cleanup_hook: Some(WorkflowCleanupHook::new(move |_| {
            fail_counter.fetch_add(1, Ordering::SeqCst);
        })),
    };
    let fail_ctx = WorkflowRunContext {
        target_url: Some(format!("http://{closed_addr}/down")),
        ..WorkflowRunContext::default()
    };
    let failed_state = run_workflow_with_hooks(&fail_spec, &fail_ctx, &fail_runtime, None).await?;
    assert_eq!(failed_state.status, WorkflowRunStatus::Failed);
    assert!(failed_state.cleanup_executed);
    assert_eq!(fail_cleanup_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        failed_state.node_records.get("export").map(|r| r.status),
        Some(NodeExecutionStatus::Skipped)
    );
    assert!(
        bus_fail
            .snapshot()
            .iter()
            .any(|e| e.kind == EventKind::WorkflowCleanupFinished)
    );

    // Case B: Future cancellation / drop mid-flight triggers RAII Drop cleanup
    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let slow_addr = slow_listener.local_addr()?;
    let stall_task = tokio::spawn(async move {
        if let Ok((_sock, _)) = slow_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });

    let bus_cancel = EventBus::new();
    let cancel_cleanup_count = Arc::new(AtomicUsize::new(0));
    let cancel_counter = Arc::clone(&cancel_cleanup_count);
    let cancel_runtime = WorkflowRuntime {
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus_cancel,
        vault: &vault,
        llm_backend: None,
        registry: None,
        cleanup_hook: Some(WorkflowCleanupHook::new(move |_| {
            cancel_counter.fetch_add(1, Ordering::SeqCst);
        })),
    };
    let cancel_ctx = WorkflowRunContext {
        target_url: Some(format!("http://{slow_addr}/hang")),
        ..WorkflowRunContext::default()
    };
    let cancelled = tokio::time::timeout(
        Duration::from_millis(80),
        run_workflow_with_hooks(&fail_spec, &cancel_ctx, &cancel_runtime, None),
    )
    .await;
    stall_task.abort();

    assert!(cancelled.is_err());
    assert_eq!(cancel_cleanup_count.load(Ordering::SeqCst), 1);
    assert!(
        bus_cancel
            .snapshot()
            .iter()
            .any(|e| e.kind == EventKind::WorkflowCleanupFinished)
    );
    Ok(())
}

#[tokio::test]
async fn baseline_diff_and_tool_output_distiller_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let blobs_dir = std::env::temp_dir().join(format!("penta-diff-distill-{nanos}"));
    let blobs = BlobStore::open(&blobs_dir)?;
    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let vault = AgentVaultBroker::ephemeral();
    let policy = ScopePolicy::new(vec!["*.example.com".to_string()], vec![], false);

    let js_v1 = hash_js_bundle(b"window.API='/api/v1';");
    let js_v2 = hash_js_bundle(b"window.API='/api/v2/admin';");

    let base = ReconSnapshot {
        label: "baseline-day1".to_string(),
        captured_at_ms: 1000,
        hosts: BTreeMap::from([
            (
                "API.Example.COM".to_string(),
                HostObservation {
                    host: "API.Example.COM".to_string(),
                    status_code: 403,
                    open_ports: vec![80, 443, 443],
                    tech: vec!["nginx".to_string(), "express".to_string()],
                    js_bundle_hashes: BTreeMap::from([
                        ("app.js".to_string(), js_v1),
                        ("old.js".to_string(), hash_js_bundle(b"legacy")),
                    ]),
                    endpoints: vec!["/api/v1/status".to_string(), "/api/v1/legacy".to_string()],
                },
            ),
            (
                "gone.example.com".to_string(),
                HostObservation {
                    host: "gone.example.com".to_string(),
                    status_code: 200,
                    open_ports: vec![443],
                    tech: Vec::new(),
                    js_bundle_hashes: BTreeMap::new(),
                    endpoints: Vec::new(),
                },
            ),
        ]),
    };

    let current = ReconSnapshot {
        label: "current-day2".to_string(),
        captured_at_ms: 2000,
        hosts: BTreeMap::from([
            (
                "api.example.com".to_string(),
                HostObservation {
                    host: "api.example.com".to_string(),
                    status_code: 200,
                    open_ports: vec![443, 8443, 8443],
                    tech: vec!["nginx".to_string(), "graphql".to_string()],
                    js_bundle_hashes: BTreeMap::from([("app.js".to_string(), js_v2)]),
                    endpoints: vec!["/api/v1/status".to_string(), "/api/v2/admin".to_string()],
                },
            ),
            (
                "new-edge.example.com".to_string(),
                HostObservation {
                    host: "new-edge.example.com".to_string(),
                    status_code: 200,
                    open_ports: vec![443, 9443],
                    tech: vec!["envoy".to_string()],
                    js_bundle_hashes: BTreeMap::new(),
                    endpoints: vec!["/metrics".to_string()],
                },
            ),
        ]),
    };

    let spec = find_builtin_workflow("external-recon-easm").ok_or("external-recon-easm missing")?;
    let ctx = WorkflowRunContext {
        baseline_snapshot: Some(base),
        current_snapshot: Some(current),
        ..WorkflowRunContext::default()
    };
    let state = run_workflow(
        &spec,
        &ctx,
        &policy,
        &store,
        Some(&blobs),
        &bus,
        &vault,
        None,
        None,
    )
    .await?;
    assert_eq!(state.status, WorkflowRunStatus::Completed);
    let delta = state.delta_report.ok_or("missing delta_report")?;
    assert_eq!(delta.new_hosts, vec!["new-edge.example.com"]);
    assert_eq!(delta.removed_hosts, vec!["gone.example.com"]);
    assert_eq!(
        delta.closed_ports,
        vec![("api.example.com".to_string(), 80)]
    );
    assert!(
        delta
            .new_open_ports
            .contains(&("api.example.com".to_string(), 8443))
    );
    assert!(
        delta
            .new_open_ports
            .contains(&("new-edge.example.com".to_string(), 9443))
    );
    assert_eq!(
        delta.removed_js_bundles,
        vec![("api.example.com".to_string(), "old.js".to_string())]
    );
    assert_eq!(
        delta.removed_endpoints,
        vec![("api.example.com".to_string(), "/api/v1/legacy".to_string())]
    );
    assert_eq!(delta.tech_changes.len(), 1);
    assert!(
        bus.snapshot()
            .iter()
            .any(|e| e.kind == EventKind::BaselineDeltaDetected && e.payload["removed_hosts"] == 1)
    );

    // Distill noisy output with leaked secret + false-positive words + trailing fatal error
    let leaked = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    let mut tool_out = String::from("SCAN_BANNER_HEAD\nplease highlight and reopen\n");
    for i in 0..800 {
        tool_out.push_str(&format!("noise line {i} harmless filler\n"));
    }
    tool_out.push_str(&format!(
        "500 Internal Server Error on /api/v2/admin token={leaked}\nEND_SUMMARY_EXCEPTION\n"
    ));

    let distilled = distill_tool_output("nuclei", &tool_out, "nonce-e2e", Some(&blobs), 700);
    assert!(distilled.truncated);
    assert!(distilled.nonce_framed_summary.chars().count() <= 700);
    assert!(distilled.nonce_framed_summary.contains("...[truncated]..."));
    assert!(
        distilled
            .nonce_framed_summary
            .contains("END_SUMMARY_EXCEPTION")
    );
    assert!(!distilled.nonce_framed_summary.contains(&leaked));
    assert!(distilled.redacted_secrets_count >= 1);
    assert!(distilled.blob_store_error.is_none());
    let blob_hash = distilled.raw_blob_hash.ok_or("missing blob hash")?;
    let archived = blobs.get(&blob_hash)?;
    assert!(!String::from_utf8_lossy(&archived).contains(&leaked));
    assert!(
        !distilled
            .highlights
            .iter()
            .any(|h| h.contains("highlight") || h.contains("reopen"))
    );

    let _ = std::fs::remove_dir_all(&blobs_dir);
    Ok(())
}
