//! `penta review`, `penta agents` and the reviewer and specialist options of `penta agent`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent::{
    AgentNode, AutonomousContext, AutonomousRunOptions, CredentialVault, HttpLlmBackend,
    LlmBackend, LlmProviderKind, ModelProfile, ModelRoleRouting, RefuteOptions, RefutePolicy,
    RefuterConfig, SharedBudget, SwarmConfig, SwarmEnv, SwarmRuntime, builtin_profiles,
    review_stored_finding, route_backends,
};
use clap::{Args, ValueEnum};
use domain::{BlobStore, EventBus, WorkspaceLayout, WorkspaceStore};
use policy::{Engagement, ScopePolicy};

/// Which model to talk to and how.
#[derive(Debug, Clone, Args)]
pub struct ModelOptions {
    #[arg(long, default_value = "openai")]
    pub provider: String,
    #[arg(long, default_value = "http://127.0.0.1:11434/v1/chat/completions")]
    pub base_url: String,
    #[arg(long, default_value = "llama3.1")]
    pub model: String,
    #[arg(long)]
    pub api_key_env: Option<String>,
}

/// A model of the reviewer that differs from the finder's.
#[derive(Debug, Clone, Args)]
pub struct ReviewerOptions {
    /// Review with this model instead of the finder's.
    #[arg(long)]
    pub reviewer_model: Option<String>,
    /// Provider of the reviewer model (default: the finder's).
    #[arg(long)]
    pub reviewer_provider: Option<String>,
    /// Endpoint of the reviewer model (default: the finder's).
    #[arg(long)]
    pub reviewer_base_url: Option<String>,
    /// Environment variable holding the reviewer's API key (default: the finder's).
    #[arg(long)]
    pub reviewer_api_key_env: Option<String>,
    /// What a verdict does: `off`, `advisory` (shown) or `gate` (disputed findings stay out of
    /// exports). Saved in the workspace; the saved one applies when this is not given.
    #[arg(long, value_enum)]
    pub review_policy: Option<PolicyArg>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PolicyArg {
    Off,
    Advisory,
    Gate,
}

impl From<PolicyArg> for RefutePolicy {
    fn from(arg: PolicyArg) -> Self {
        match arg {
            PolicyArg::Off => Self::Off,
            PolicyArg::Advisory => Self::Advisory,
            PolicyArg::Gate => Self::Gate,
        }
    }
}

#[must_use]
pub fn http_backend(
    provider: &str,
    base_url: &str,
    model: &str,
    api_key_env: Option<&str>,
) -> HttpLlmBackend {
    let kind = match provider.to_ascii_lowercase().as_str() {
        "anthropic" => LlmProviderKind::Anthropic,
        "ollama" => LlmProviderKind::Ollama,
        _ => LlmProviderKind::OpenAiCompatible,
    };
    HttpLlmBackend::new(
        ModelProfile {
            id: "cli".to_string(),
            provider: kind,
            base_url: base_url.to_string(),
            model: model.to_string(),
            limits_override: None,
            capabilities: agent::ModelCapabilities::default(),
        },
        api_key_env.and_then(|name| std::env::var(name).ok()),
    )
}

impl ReviewerOptions {
    /// The policy to apply, saving a new one given on the command line.
    pub fn policy(&self, store: &WorkspaceStore, now_ms: i64) -> Result<RefutePolicy, String> {
        match self.review_policy {
            Some(arg) => {
                let policy = RefutePolicy::from(arg);
                policy.save(store, now_ms).map_err(|e| e.to_string())?;
                Ok(policy)
            }
            None => RefutePolicy::load(store).map_err(|e| e.to_string()),
        }
    }

    /// The reviewer: its own model when one is named, otherwise the finder's.
    #[must_use]
    pub fn backend(&self, finder: &ModelOptions) -> Arc<dyn LlmBackend> {
        let model = self.reviewer_model.as_deref().unwrap_or(&finder.model);
        Arc::new(http_backend(
            self.reviewer_provider
                .as_deref()
                .unwrap_or(&finder.provider),
            self.reviewer_base_url
                .as_deref()
                .unwrap_or(&finder.base_url),
            model,
            self.reviewer_api_key_env
                .as_deref()
                .or(finder.api_key_env.as_deref()),
        ))
    }

    /// Options for a run that reviews each finding it verifies; `None` when the policy is off.
    pub fn refute(
        &self,
        finder: &ModelOptions,
        store: &WorkspaceStore,
        now_ms: i64,
    ) -> Result<Option<Arc<RefuteOptions>>, String> {
        let policy = self.policy(store, now_ms)?;
        if policy == RefutePolicy::Off {
            return Ok(None);
        }
        Ok(Some(Arc::new(RefuteOptions {
            reviewer: self.backend(finder),
            config: RefuterConfig {
                policy,
                ..RefuterConfig::default()
            },
        })))
    }
}

/// `penta review`: have the reviewer try to refute a stored finding.
pub async fn run_review(
    workspace: &Path,
    finding: &str,
    model: &ModelOptions,
    reviewer: &ReviewerOptions,
    engagement: Option<Engagement>,
    policy: &ScopePolicy,
    now_ms: i64,
) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
    let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
    let options = RefuteOptions {
        reviewer: reviewer.backend(model),
        config: RefuterConfig {
            policy: reviewer.policy(&store, now_ms)?,
            ..RefuterConfig::default()
        },
    };
    let bus = EventBus::new();
    let vault = CredentialVault::generate_ephemeral();
    let ctx = AutonomousContext {
        policy,
        store: &store,
        blobs: Some(&blobs),
        bus: &bus,
        vault: &vault,
        vault_broker: None,
        proxy_url: None,
    };
    let inherit = AutonomousRunOptions {
        engagement: engagement.map(Arc::new),
        ..AutonomousRunOptions::default()
    };
    let record = review_stored_finding(&options, &ctx, &inherit, finding)
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "{finding}: {} (reviewer {}) — {}",
        record.verdict.as_str(),
        record.reviewer_model,
        record.reason
    );
    Ok(())
}

/// What `penta agent --swarm` needs besides the finder's model.
pub struct SwarmRun<'a> {
    pub root_id: String,
    pub objective: &'a str,
    pub model: &'a ModelOptions,
    pub reasoning_model: Option<String>,
    pub budget_tokens: u64,
    pub repo: Option<PathBuf>,
    pub repo_scope: Option<Arc<std::collections::BTreeSet<String>>>,
    pub refute: Option<Arc<RefuteOptions>>,
    pub engagement: Engagement,
    pub policy: ScopePolicy,
    pub store: WorkspaceStore,
    pub blobs: BlobStore,
    /// The native engines and plugin actions the specialists may use.
    pub tools: Arc<dyn plugins::ToolHost>,
}

impl std::fmt::Debug for SwarmRun<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwarmRun")
            .field("root_id", &self.root_id)
            .field("objective", &self.objective)
            .finish_non_exhaustive()
    }
}

/// Run a coordinator with specialists; returns its final answer and the agent tree.
pub async fn run_swarm(run: SwarmRun<'_>) -> Result<(String, Vec<AgentNode>), String> {
    let SwarmRun {
        root_id,
        objective,
        model,
        reasoning_model,
        budget_tokens,
        repo,
        repo_scope,
        refute,
        engagement,
        policy,
        store,
        blobs,
        tools,
    } = run;
    let routing = ModelRoleRouting {
        default_model: model.model.clone(),
        smol_model: None,
        reasoning_model,
    };
    let (provider, base_url, key_env) = (
        model.provider.clone(),
        model.base_url.clone(),
        model.api_key_env.clone(),
    );
    let backends = route_backends(routing, move |name| {
        Ok(
            Arc::new(http_backend(&provider, &base_url, name, key_env.as_deref()))
                as Arc<dyn LlmBackend>,
        )
    });
    let mut cfg = SwarmConfig::new(
        root_id,
        Arc::new(engagement),
        Arc::new(SharedBudget::new(budget_tokens)),
        backends,
    );
    cfg.repo_root = repo;
    cfg.repo_scope = repo_scope;
    cfg.refute = refute;
    cfg.tools = Some(tools);
    let env = SwarmEnv {
        policy: Arc::new(policy),
        store: Arc::new(store),
        blobs: Some(Arc::new(blobs)),
        bus: EventBus::new(),
        vault: Arc::new(CredentialVault::generate_ephemeral()),
        vault_broker: None,
        proxy_url: None,
    };
    let runtime = SwarmRuntime::new(env, cfg, builtin_profiles());
    let summary = runtime
        .run_root(agent::specialists::COORDINATOR, objective)
        .await
        .map_err(|e| e.to_string())?;
    Ok((summary.final_answer, runtime.nodes()))
}

/// Print an agent tree, one line per agent, children indented under their parent.
pub fn print_agent_tree(nodes: &[AgentNode]) {
    fn walk(nodes: &[AgentNode], parent: Option<agent::AgentId>, depth: usize) {
        for node in nodes.iter().filter(|n| n.parent == parent) {
            println!(
                "{}{} {} [{}] {} tokens, model {} — {}",
                "  ".repeat(depth),
                node.id,
                node.specialist,
                node.status.as_str(),
                node.tokens,
                node.model,
                node.task.objective
            );
            walk(nodes, Some(node.id), depth + 1);
        }
    }
    walk(nodes, None, 0);
}

/// `penta agents`: the agent trees saved in a workspace.
pub fn list_agents(workspace: &Path, root: Option<&str>) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
    let rows = store.list_agent_nodes(root).map_err(|e| e.to_string())?;
    if rows.is_empty() {
        println!("No agent runs recorded.");
    }
    for row in rows {
        println!(
            "{} {}{} {} [{}] {} tokens, model {} — {}",
            row.root_id,
            row.agent_id,
            row.parent_id
                .as_deref()
                .map_or(String::new(), |p| format!(" (under {p})")),
            row.specialist,
            row.status,
            row.tokens,
            row.model,
            row.objective
        );
    }
    Ok(())
}
