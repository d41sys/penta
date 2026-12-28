//! `penta local-only`, the switch that keeps a workspace's data from a model elsewhere, and
//! `penta model-log`, the record of what went to one.

use std::fmt::Write as _;
use std::io::{self, IsTerminal};
use std::path::Path;

use clap::{Args, Subcommand};
use domain::{LetThroughEntry, ModelSend, WorkspaceLayout, WorkspaceStore};
use policy::named_host;

#[derive(Debug, Subcommand)]
pub enum LocalOnlyAction {
    /// Show whether it is on and what is let through.
    Status,
    /// Keep this workspace's data local.
    On,
    /// Let this workspace's data go to any model again. Asks on the terminal.
    Off,
    /// Let one thing through while it is on. Asks on the terminal.
    Allow(Entry),
    /// Stop letting it through.
    Disallow(Entry),
    /// Whether workspaces made from now on start with it on.
    NewWorkspaces {
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct Entry {
    /// A model server you run, as `host:port`.
    #[arg(long, value_name = "HOST:PORT")]
    model_host: Option<String>,
    /// Agents outside Penta (`penta mcp serve`, and agents the desktop app starts).
    #[arg(long)]
    outside_agents: bool,
    /// An MCP server the agent may hand data to, by name.
    #[arg(long, value_name = "NAME")]
    mcp_server: Option<String>,
}

impl Entry {
    fn read(&self) -> Result<(LetThroughEntry, String), String> {
        if let Some(raw) = &self.model_host {
            let host = named_host(raw)?;
            let what = format!("the model server {host}");
            return Ok((LetThroughEntry::Host(host), what));
        }
        if let Some(name) = &self.mcp_server {
            let what = format!("the MCP server '{}'", name.escape_debug());
            return Ok((LetThroughEntry::McpServer(name.clone()), what));
        }
        let what = "agents outside Penta, whose model it cannot see".to_string();
        Ok((LetThroughEntry::OutsideAgents, what))
    }
}

/// Ask on the terminal, so that no script or agent without one loosens the switch.
fn ask(question: &str) -> Result<(), String> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Err(
            "this lets more leave the machine, so it is asked on a terminal and there is none"
                .to_string(),
        );
    }
    eprint!("{question} Type yes: ");
    let mut answer = String::new();
    stdin
        .read_line(&mut answer)
        .map_err(|e| format!("could not read the answer: {e}"))?;
    if answer.trim() == "yes" {
        Ok(())
    } else {
        Err("nothing was changed".to_string())
    }
}

fn status(store: &WorkspaceStore) -> String {
    let switch = store.local_only();
    let mut text = format!(
        "Keep this workspace's data local: {}",
        if switch.on { "on" } else { "off" }
    );
    if let Some(problem) = &switch.problem {
        let _ = write!(text, "\n  counted as on: {problem}");
    }
    let list = |names: &std::collections::BTreeSet<String>| {
        if names.is_empty() {
            "none".to_string()
        } else {
            names.iter().cloned().collect::<Vec<_>>().join(", ")
        }
    };
    let allowed = &switch.allowed;
    let _ = write!(
        text,
        "\nLet through while it is on:\n  model hosts: {}\n  outside agents: {}\n  MCP servers: {}",
        list(&allowed.hosts),
        if allowed.outside_agents { "yes" } else { "no" },
        list(&allowed.mcp_servers),
    );
    text
}

fn print_new_workspaces() {
    println!(
        "New workspaces start with it {}.",
        if domain::new_workspaces_local_only() {
            "on"
        } else {
            "off"
        }
    );
}

pub fn run(workspace: &Path, action: Option<LocalOnlyAction>) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let action = action.unwrap_or(LocalOnlyAction::Status);
    // The person's own setting: there need be no workspace yet.
    if let LocalOnlyAction::NewWorkspaces { state } = &action {
        let on = state == "on";
        if !on {
            ask("Start new workspaces with their data free to go to any model?")?;
        }
        domain::set_new_workspaces_local_only(on).map_err(|e| e.to_string())?;
        print_new_workspaces();
        return Ok(());
    }
    let store = match action {
        LocalOnlyAction::On | LocalOnlyAction::Off => {
            WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?
        }
        _ => crate::open_reader(&layout)?,
    };
    let failed = |e: domain::StoreError| e.to_string();
    match action {
        LocalOnlyAction::Status | LocalOnlyAction::NewWorkspaces { .. } => {}
        LocalOnlyAction::On => store.set_local_only(true).map_err(failed)?,
        LocalOnlyAction::Off => {
            ask("Let this workspace's data go to any model?")?;
            store.set_local_only(false).map_err(failed)?;
        }
        LocalOnlyAction::Allow(entry) => {
            let (entry, what) = entry.read()?;
            ask(&format!("Let this workspace's data go to {what}?"))?;
            store.let_through(&entry, true).map_err(failed)?;
        }
        LocalOnlyAction::Disallow(entry) => {
            store.let_through(&entry.read()?.0, false).map_err(failed)?;
        }
    }
    println!("{}", status(&store));
    print_new_workspaces();
    Ok(())
}

/// Names come from captured traffic and settings: none may move the cursor.
fn plain(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

fn line(row: &ModelSend) -> String {
    let when = domain::format_epoch_ms_iso8601(row.at_ms);
    let mut text = format!(
        "{when}  {}  {}  {}  {}  {} bytes",
        row.outcome, row.feature, row.host, row.model, row.bytes
    );
    let refs = &row.refs;
    let ids = |label: &str, items: Vec<String>, text: &mut String| {
        if !items.is_empty() {
            let _ = write!(text, "  {label} {}", items.join(","));
        }
    };
    ids(
        "history",
        refs.history_ids.iter().map(ToString::to_string).collect(),
        &mut text,
    );
    ids(
        "findings",
        refs.finding_ids.iter().cloned().collect(),
        &mut text,
    );
    ids("files", refs.files.iter().cloned().collect(), &mut text);
    if !refs.complete && !row.sha256.is_empty() {
        text.push_str("  (may hold more than the ids listed)");
    }
    let mut text = plain(&text);
    if !row.reason.is_empty() {
        let _ = write!(text, "\n    {}", plain(&row.reason));
    }
    text
}

pub fn log(
    workspace: &Path,
    limit: Option<usize>,
    refused: bool,
    json: bool,
) -> Result<(), String> {
    let store = crate::open_reader(&WorkspaceLayout::from_root(workspace))?;
    let limit = limit.unwrap_or(if json { usize::MAX } else { 200 });
    // One more than asked for tells whether there are more.
    let mut rows = store
        .model_sends(limit.saturating_add(1), refused)
        .map_err(|e| e.to_string())?;
    let cut = rows.len() > limit;
    rows.truncate(limit);
    // On stderr, so that the JSON stays one document.
    if cut {
        eprintln!("Only the newest {limit} rows: older ones are left out. See --limit.");
    }
    if json {
        let text = serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?;
        println!("{text}");
    } else if rows.is_empty() {
        println!("No send to a model has been attempted or refused in this workspace.");
    } else {
        for row in rows.iter().rev() {
            println!("{}", line(row));
        }
    }
    Ok(())
}
