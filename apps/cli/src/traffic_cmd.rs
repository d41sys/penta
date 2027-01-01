//! `penta-cli hook` and `penta-cli host-rule`: the saved settings that change live traffic, and the
//! controls `penta-cli proxy`, `penta-cli replay` and `penta-cli agent` send through.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand};
use domain::{
    AssetInterceptRuleRecord, BlobStore, EventBus, LuauHookRecord, WorkspaceLayout, WorkspaceStore,
};
use plugins::HookTrial;
use policy::{EgressPacer, StatefulLeaseRegistry};
use proxy::ProxyPipelineControls;

use crate::printable;

#[derive(Debug, Args)]
pub struct In {
    #[arg(long)]
    pub workspace: PathBuf,
}

#[derive(Debug, Args)]
pub struct Named {
    #[arg(long)]
    pub workspace: PathBuf,
    /// Its id or name, as `list` shows them.
    pub name: String,
}

#[derive(Debug, Subcommand)]
pub enum HookAction {
    /// The saved hooks.
    List(In),
    /// Save a script as a hook, off until `on`. The same name replaces the script and turns
    /// the hook off again.
    Save {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        name: String,
        /// `request` runs `on_request(msg)`, `response` runs `on_response(msg)`; `view` runs
        /// `on_view(msg)`, which only adds a view to messages in the window. Its `msg.encoded`
        /// is true when `msg.body` could not be unpacked and is as sent.
        #[arg(long, value_parser = ["request", "response", "view"])]
        phase: String,
        /// The Luau script.
        #[arg(long)]
        file: PathBuf,
    },
    /// Run a hook over a recorded exchange and show the message before and after, or a view
    /// hook's views. Sends nothing.
    Test {
        #[command(flatten)]
        hook: Named,
        /// The exchange, by its number in History.
        #[arg(long)]
        exchange: i64,
    },
    /// Run it on what the proxy, `replay` and the agent send; a view hook, on the messages
    /// the window shows.
    On(Named),
    Off(Named),
    Delete(Named),
}

#[derive(Debug, Subcommand)]
pub enum HostRuleAction {
    /// The saved host rules.
    List(In),
    /// Send nothing more to the hosts a pattern names.
    Add {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long, value_parser = ["host", "domain_suffix", "ip", "cidr"])]
        kind: String,
        #[arg(long)]
        pattern: String,
    },
    On(Named),
    Off(Named),
    Delete(Named),
}

impl HookAction {
    /// The workspace, when the action writes it.
    pub fn writes(&self) -> Option<&Path> {
        match self {
            HookAction::List(_) | HookAction::Test { .. } => None,
            HookAction::Save { workspace, .. } => Some(workspace),
            HookAction::On(n) | HookAction::Off(n) | HookAction::Delete(n) => Some(&n.workspace),
        }
    }
}

impl HostRuleAction {
    /// The workspace, when the action writes it.
    pub fn writes(&self) -> Option<&Path> {
        match self {
            HostRuleAction::List(_) => None,
            HostRuleAction::Add { workspace, .. } => Some(workspace),
            HostRuleAction::On(n) | HostRuleAction::Off(n) | HostRuleAction::Delete(n) => {
                Some(&n.workspace)
            }
        }
    }
}

fn open(workspace: &Path) -> Result<WorkspaceStore, String> {
    let layout = WorkspaceLayout::from_root(workspace);
    domain::load_manifest(&layout).map_err(|e| e.to_string())?;
    WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())
}

/// For a command that only reads: it may run beside the one that holds the workspace.
fn read(workspace: &Path) -> Result<WorkspaceStore, String> {
    let layout = WorkspaceLayout::from_root(workspace);
    domain::load_manifest(&layout).map_err(|e| e.to_string())?;
    WorkspaceStore::open_read_only(&layout.db_file).map_err(|e| e.to_string())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or_default()
}

/// The one record `name` names, by id first and then by name.
fn pick<T>(
    all: Vec<T>,
    name: &str,
    what: &str,
    of: impl Fn(&T) -> (&str, &str),
) -> Result<T, String> {
    let mut all = all;
    if let Some(at) = all.iter().position(|r| of(r).0 == name) {
        return Ok(all.swap_remove(at));
    }
    all.retain(|r| of(r).1 == name);
    match all.len() {
        1 => Ok(all.swap_remove(0)),
        0 => Err(format!("no {what} is called '{name}'")),
        n => Err(format!("{n} {what}s are called '{name}': give its id")),
    }
}

fn hook_named(store: &WorkspaceStore, name: &str) -> Result<LuauHookRecord, String> {
    let all = store.list_luau_hooks().map_err(|e| e.to_string())?;
    pick(all, name, "hook", |h| (&h.id, &h.name))
}

fn rule_named(store: &WorkspaceStore, name: &str) -> Result<AssetInterceptRuleRecord, String> {
    let all = store
        .list_asset_intercept_rules()
        .map_err(|e| e.to_string())?;
    pick(all, name, "host rule", |r| (&r.id, &r.name))
}

const fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

pub fn hook(action: HookAction) -> Result<(), String> {
    match action {
        HookAction::List(In { workspace }) => {
            let hooks = read(&workspace)?
                .list_luau_hooks()
                .map_err(|e| e.to_string())?;
            if hooks.is_empty() {
                println!("No hooks saved.");
            }
            for h in hooks {
                println!(
                    "{:<4} {:<9} {} ({}, version {})",
                    on_off(h.enabled),
                    h.phase,
                    printable(&h.name),
                    printable(&h.id),
                    h.version
                );
            }
        }
        HookAction::Save {
            workspace,
            name,
            phase,
            file,
        } => {
            let script = std::fs::read_to_string(&file)
                .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            let store = open(&workspace)?;
            let now = now_ms();
            let same: Vec<_> = store
                .list_luau_hooks()
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|h| h.name == name)
                .collect();
            if same.len() > 1 {
                return Err(format!("{} hooks are called '{name}'", same.len()));
            }
            let id = same
                .into_iter()
                .next()
                .map_or_else(|| format!("hook-{now}"), |h| h.id);
            let hook = LuauHookRecord {
                id,
                name,
                phase,
                enabled: false,
                version: 1,
                script,
                updated_at_ms: now,
            };
            plugins::save_hook(&store, &hook)?;
            println!(
                "Saved '{}', off. Turn it on with `penta-cli hook on`.",
                hook.name
            );
        }
        HookAction::Test { hook, exchange } => {
            let store = read(&hook.workspace)?;
            let h = hook_named(&store, &hook.name)?;
            let blobs = BlobStore::for_workspace(&WorkspaceLayout::from_root(&hook.workspace))
                .map_err(|e| e.to_string())?;
            let record = store
                .get_traffic_by_id(exchange)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("exchange {exchange} is not in the workspace"))?;
            let trial = plugins::try_hook(&h.phase, &h.script, &record, &blobs)?;
            let shown = match trial {
                HookTrial::Rewrite { before, after } => [("before", before), ("after", after)],
                HookTrial::View { request, response } => {
                    let words = |view: Result<Option<String>, String>| match view {
                        Ok(text) => text.unwrap_or_else(|| "(no view)".to_string()),
                        Err(why) => format!("The script failed: {why}"),
                    };
                    [("request", words(request)), ("response", words(response))]
                }
            };
            for (title, text) in shown {
                println!("--- {title}");
                for line in text.lines() {
                    println!("{}", printable(line));
                }
            }
        }
        HookAction::On(n) => switch_hook(&n, true)?,
        HookAction::Off(n) => switch_hook(&n, false)?,
        HookAction::Delete(n) => {
            let store = open(&n.workspace)?;
            let h = hook_named(&store, &n.name)?;
            store.delete_luau_hook(&h.id).map_err(|e| e.to_string())?;
            println!("Deleted '{}'.", printable(&h.name));
        }
    }
    Ok(())
}

fn switch_hook(n: &Named, on: bool) -> Result<(), String> {
    let store = open(&n.workspace)?;
    let h = hook_named(&store, &n.name)?;
    plugins::switch_hook(&store, &h.id, on)?;
    println!("'{}' is {}.", printable(&h.name), on_off(on));
    if on {
        for line in h.script.lines() {
            println!("    | {}", printable(line));
        }
    }
    Ok(())
}

pub fn host_rule(action: HostRuleAction) -> Result<(), String> {
    match action {
        HostRuleAction::List(In { workspace }) => {
            let rules = read(&workspace)?
                .list_asset_intercept_rules()
                .map_err(|e| e.to_string())?;
            if rules.is_empty() {
                println!("No host rules saved.");
            }
            for r in rules {
                println!(
                    "{:<4} {} {}  {} ({})",
                    on_off(r.enabled),
                    r.match_kind,
                    printable(&r.pattern),
                    printable(&r.name),
                    printable(&r.id)
                );
            }
        }
        HostRuleAction::Add {
            workspace,
            name,
            kind,
            pattern,
        } => {
            let store = open(&workspace)?;
            let now = now_ms();
            let rule = AssetInterceptRuleRecord {
                id: format!("host-rule-{now}"),
                name,
                enabled: true,
                match_kind: kind,
                pattern: pattern.trim().to_string(),
                action: "block".to_string(),
                created_at_ms: now,
            };
            plugins::save_asset_rule(&store, &rule)?;
            println!("Added '{}'.", rule.name);
        }
        HostRuleAction::On(n) => switch_rule(&n, true)?,
        HostRuleAction::Off(n) => switch_rule(&n, false)?,
        HostRuleAction::Delete(n) => {
            let store = open(&n.workspace)?;
            let r = rule_named(&store, &n.name)?;
            store
                .delete_asset_intercept_rule(&r.id)
                .map_err(|e| e.to_string())?;
            println!("Deleted '{}'.", printable(&r.name));
        }
    }
    Ok(())
}

fn switch_rule(n: &Named, on: bool) -> Result<(), String> {
    let store = open(&n.workspace)?;
    let r = rule_named(&store, &n.name)?;
    plugins::switch_asset_rule(&store, &r.id, on)?;
    println!("'{}' is {}.", printable(&r.name), on_off(on));
    Ok(())
}

/// The saved traffic settings of the workspace at `workspace` for one command, and its pacer.
pub fn controls(
    store: &WorkspaceStore,
    bus: &EventBus,
    workspace: &Path,
) -> Result<(ProxyPipelineControls, Arc<EgressPacer>), String> {
    let pacer = Arc::new(plugins::workspace_pacer(store, workspace)?);
    let controls = plugins::saved_pipeline(
        store,
        bus,
        Some(Arc::clone(&pacer)),
        Arc::new(StatefulLeaseRegistry::shared(workspace)),
    )?;
    Ok((controls, pacer))
}

/// Reads the settings anew for every request of the agent, which takes its own room on a host.
pub fn unpaced(store: &WorkspaceStore, bus: &EventBus, workspace: &Path) -> agent::ControlsSource {
    let (store, bus) = (store.clone(), bus.clone());
    let leases = Arc::new(StatefulLeaseRegistry::shared(workspace));
    Arc::new(move || plugins::saved_pipeline(&store, &bus, None, Arc::clone(&leases)))
}

/// What was sent to each host, one line each, when anything was.
pub fn print_host_figures(pacer: &EgressPacer) {
    for host in pacer.host_stats() {
        println!(
            "{}: {} sent, {} told to slow down",
            host.host, host.requests_total, host.throttle_events
        );
    }
}
