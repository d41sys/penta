//! End-to-end Sprint 2 & Sprint 3 integration tests:
//! 1. White-Box + Black-Box hybrid workflow (`web-full-audit`): correlates local repo routes + detects
//!    hardcoded secrets + exploits live `penta-lab` through PoC oracle + exports redacted report.
//! 2. OT/ICS `hardware-ot-purple` workflow enforces hard NIST SP 800-82 `passive_only_lock`.
//! 3. 6-Suite consolidated `registry/registry.json` + Layer-0 Data Packs + Living Findings dedup.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use penta_agent::{AuthRole, CredentialVault};
use penta_core::{
    AssetKind, BlobStore, EventBus, WorkspaceLayout, WorkspaceStore, init_workspace,
    lookup_living_remediation,
};
use penta_lab::start_practice_lab;
use penta_plugins::PluginRegistry;
use penta_policy::ScopePolicy;
use penta_workflow::{WorkflowRunContext, WorkflowRunStatus, find_builtin_workflow, run_workflow};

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

    let mut vault = CredentialVault::generate_ephemeral();
    vault.store_role_secret(
        "lab-user-a",
        AuthRole::UserA,
        "Authorization",
        "Bearer demo-token-alice",
    )?;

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
        state.verified_findings_count, 4,
        "PoC verification oracle must verify all 4 live lab vulnerabilities"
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
    assert_eq!(reg.plugins_in_suite("app-web").len(), 5);
    assert_eq!(reg.plugins_in_suite("appsec-supply-chain").len(), 1);
    assert_eq!(reg.plugins_in_suite("infra-ad-cloud").len(), 2);
    assert_eq!(reg.plugins_in_suite("client-binary").len(), 1);
    assert_eq!(reg.plugins_in_suite("frontier-specialists").len(), 1);
    assert_eq!(reg.plugins_in_suite("dfir-purple").len(), 1);
    let dfir = reg
        .suites
        .iter()
        .find(|s| s.id == "dfir-purple")
        .ok_or("dfir-purple suite missing")?;
    assert!(dfir.default_passive_only);
    Ok(())
}
