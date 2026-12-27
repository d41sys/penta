//! A Global Stop ends a running workflow.

use std::collections::BTreeMap;
use std::time::Duration;

use domain::{EventBus, WorkspaceStore};
use policy::stop::{WorkKind, stop_all};
use policy::{ActionRisk, ScopePolicy};
use protect::AgentVaultBroker;
use workflow::{
    SuiteId, WorkflowMode, WorkflowNodeKind, WorkflowNodeSpec, WorkflowRunContext, WorkflowSafety,
    WorkflowSpec, run_workflow,
};

#[tokio::test]
async fn a_workflow_waiting_on_its_target_is_stopped_and_reported()
-> Result<(), Box<dyn std::error::Error>> {
    if !crate::alone::alone()? {
        return Ok(());
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let node = |id: &str, kind, next: &[&str]| WorkflowNodeSpec {
        id: id.to_string(),
        kind,
        title: id.to_string(),
        risk: ActionRisk::Passive,
        skills: Vec::new(),
        next: next.iter().map(ToString::to_string).collect(),
        params: BTreeMap::new(),
    };
    let spec = WorkflowSpec {
        api_version: "penta/workflow/v1".to_string(),
        id: "stop-test".to_string(),
        name: "Stop test".to_string(),
        suite: SuiteId::AppWeb,
        mode: WorkflowMode::Deterministic,
        standards: Vec::new(),
        summary: String::new(),
        safety: WorkflowSafety::default(),
        cleanup_hook: String::new(),
        nodes: vec![
            node("lock", WorkflowNodeKind::PolicyLock, &["probe"]),
            node("probe", WorkflowNodeKind::Tier0Probe, &[]),
        ],
    };
    let ctx = WorkflowRunContext {
        target_url: Some(format!("http://{addr}/slow")),
        ..WorkflowRunContext::default()
    };
    let run = tokio::spawn(async move {
        let store = WorkspaceStore::open_in_memory().ok()?;
        let policy = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let vault = AgentVaultBroker::ephemeral();
        run_workflow(
            &spec,
            &ctx,
            &policy,
            &store,
            None,
            &EventBus::new(),
            &vault,
            None,
            None,
        )
        .await
        .err()
        .map(|error| error.to_string())
    });
    // Accepted and never answered.
    let _held = listener.accept().await?;

    let report = stop_all(Duration::from_secs(5)).await;

    assert!(
        report.stopped.contains_key(&WorkKind::Workflow),
        "{report:?}"
    );
    let said = tokio::time::timeout(Duration::from_secs(1), run).await??;
    assert!(said.is_some_and(|said| said.contains("Stopped by Stop all.")));
    Ok(())
}
