//! End-to-end Sprint 2 & Sprint 3 integration tests:
//! 1. White-Box + Black-Box hybrid workflow (`web-full-audit`): correlates local repo routes + detects
//!    hardcoded secrets + counts the verified findings in the ledger + exports redacted report.
//! 2. OT/ICS `hardware-ot-purple` workflow enforces hard NIST SP 800-82 `passive_only_lock`.
//! 3. 6-Suite consolidated `registry/registry.json` + Layer-0 Data Packs + Living Findings dedup.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use agent::evaluate_acp_permission;
use domain::{
    AssetKind, BlobStore, EventBus, FindingRecord, HeaderList, WorkspaceLayout, WorkspaceStore,
    init_workspace, lookup_living_remediation,
};
use lab::start_practice_lab;
use plugins::mcp::evaluate_mcp_tool_policy;
use plugins::mcp_http::{McpHttpError, RemoteMcpServerConfig, call_remote_mcp_tool};
use plugins::{
    CustomToolTemplate, PluginManifest, RunnerError, dry_run_custom_tool,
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
    NodeExecutionStatus, WorkflowMode, WorkflowRunContext, WorkflowRunStatus,
    find_builtin_workflow, run_workflow,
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
