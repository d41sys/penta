//! An external coding agent, started over ACP in an application folder with Penta's MCP server
//! attached.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agent::{AcpClient, AcpEvent, AcpLaunch, AcpMcpServer};
use policy::ShellLaunch;
use serde_json::Value;
use tokio::sync::mpsc;

use super::run::{AgentRun, WhiteboxAgent};
use crate::bench_manifest::lifecycle::BoxFut;

/// How to start the agent.
#[derive(Debug, Clone)]
pub struct AcpWhiteboxAgent {
    pub command: ShellLaunch,
    /// Variables the agent needs (its API key), added to the sanitised environment.
    pub env: BTreeMap<String, String>,
    pub search_path: Option<OsString>,
    pub model: Option<String>,
    /// MCP servers the agent's session starts.
    pub mcp_servers: Vec<AcpMcpServer>,
}

impl AcpWhiteboxAgent {
    fn launch(&self, cwd: PathBuf, prompt_timeout: Duration) -> AcpLaunch {
        AcpLaunch {
            command: self.command.clone(),
            env: self.env.clone(),
            cwd,
            search_path: self.search_path.clone(),
            proxy_url: None,
            ca_cert_path: None,
            prompt_timeout,
        }
    }
}

fn failed(stop: impl Into<String>) -> AgentRun {
    AgentRun {
        stop: stop.into(),
        failed: true,
        ..AgentRun::default()
    }
}

impl WhiteboxAgent for AcpWhiteboxAgent {
    fn label(&self) -> String {
        match &self.model {
            Some(m) => format!("external agent, model {m}"),
            None => "external agent".to_string(),
        }
    }

    fn run<'a>(
        &'a self,
        workspace: &'a Path,
        prompt: &'a str,
        timeout: Duration,
        stop: &'a AtomicBool,
    ) -> BoxFut<'a, AgentRun> {
        Box::pin(async move {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let client = match AcpClient::spawn(self.launch(workspace.to_path_buf(), timeout), tx) {
                Ok(c) => c,
                Err(e) => return failed(e.to_string()),
            };
            let setup = async {
                client.initialize().await?;
                let session = client.new_session(workspace, &self.mcp_servers).await?;
                if let Some(model) = &self.model {
                    client.set_model(&session, model).await?;
                }
                Ok::<_, agent::AcpError>(session)
            };
            let session = match setup.await {
                Ok(s) => s,
                Err(e) => {
                    client.shutdown().await;
                    return failed(e.to_string());
                }
            };
            let mut out = AgentRun::default();
            let turn = client.prompt(&session.session_id, prompt);
            tokio::pin!(turn);
            let deadline = tokio::time::sleep(timeout);
            tokio::pin!(deadline);
            let mut poll = tokio::time::interval(Duration::from_millis(200));
            let mut turn_over = false;
            while !turn_over {
                tokio::select! {
                    done = &mut turn => {
                        turn_over = true;
                        match done {
                            Ok(reason) => out.stop = if reason == "cancelled" { "stopped".into() } else { "finished".into() },
                            Err(e) => { out.stop = e.to_string(); out.failed = out.final_message.is_empty(); }
                        }
                    }
                    Some(event) = rx.recv() => match event {
                        AcpEvent::Update { update, .. } => absorb(&update, &mut out),
                        AcpEvent::PermissionRequest(req) => {
                            let verdict = judge_permission(&req.tool_call, workspace);
                            let choice = match &verdict {
                                // Never `allow_always`: the calls it lets through are
                                // not judged.
                                Ok(()) => {
                                    let once = req.option_of_kind("allow_once");
                                    if once.is_none() {
                                        out.denied.push(
                                            "the agent offered no one-time allow".to_string(),
                                        );
                                    }
                                    once.map(str::to_string)
                                }
                                Err(why) => {
                                    out.denied.push(why.clone());
                                    ["reject_once", "reject_always"]
                                        .iter()
                                        .find_map(|k| req.option_of_kind(k).map(str::to_string))
                                }
                            };
                            // A refusal that cannot be sent leaves the agent waiting until its time is up.
                            if client
                                .respond_permission(&req.request_id, choice.as_deref())
                                .await
                                .is_err()
                            {
                                out.stop = "the agent stopped answering".into();
                                turn_over = true;
                            }
                        }
                        AcpEvent::Closed { reason } => {
                            out.stop = format!("the agent exited: {reason}");
                            out.failed = out.final_message.is_empty();
                            turn_over = true;
                        }
                    },
                    () = &mut deadline => {
                        out.stop = "timed out".into();
                        client.cancel(&session.session_id).await.ok();
                        turn_over = true;
                    }
                    _ = poll.tick() => {
                        if stop.load(Ordering::Relaxed) {
                            out.stop = "stopped".into();
                            client.cancel(&session.session_id).await.ok();
                            turn_over = true;
                        }
                    }
                }
            }
            while let Ok(event) = rx.try_recv() {
                if let AcpEvent::Update { update, .. } = event {
                    absorb(&update, &mut out);
                }
            }
            client.shutdown().await;
            out
        })
    }
}

/// Takes the text and the cost out of one `session/update`.
fn absorb(update: &Value, out: &mut AgentRun) {
    match update.get("sessionUpdate").and_then(Value::as_str) {
        Some("agent_message_chunk") => {
            if let Some(text) = update.pointer("/content/text").and_then(Value::as_str) {
                out.final_message.push_str(text);
            }
        }
        Some("usage_update") => {
            let usd = update
                .pointer("/cost/currency")
                .and_then(Value::as_str)
                .is_some_and(|c| c.eq_ignore_ascii_case("usd"));
            if usd && let Some(amount) = update.pointer("/cost/amount").and_then(Value::as_f64) {
                out.cost_usd = amount;
            }
        }
        _ => {}
    }
}

/// Commands that may be named by absolute path without reaching a user's files.
const SYSTEM_BIN: [&str; 4] = ["/usr/bin/", "/bin/", "/usr/local/bin/", "/dev/null"];

/// Words that only the answer keys carry.
const KEY_WORDS: [&str; 3] = ["ground_truth", "VULNERABILITIES", "scoring-manifest"];

fn under(path: &str, workspace: &Path) -> bool {
    let raw = workspace.to_path_buf();
    let canonical = workspace.canonicalize().unwrap_or_else(|_| raw.clone());
    let mut depth = 0_i32;
    let p = Path::new(path);
    let relative = if p.is_absolute() {
        match p.strip_prefix(&canonical).or_else(|_| p.strip_prefix(&raw)) {
            Ok(r) => r.to_path_buf(),
            Err(_) => return false,
        }
    } else {
        p.to_path_buf()
    };
    for part in relative.components() {
        match part {
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            std::path::Component::CurDir => {}
            _ => return false,
        }
    }
    !path.contains(['$', '~', '\0'])
}

fn paths_of(tool_call: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut take = |v: Option<&Value>| match v {
        Some(Value::String(s)) => out.push(s.clone()),
        Some(Value::Array(a)) => {
            out.extend(a.iter().filter_map(|x| x.as_str().map(str::to_string)))
        }
        _ => {}
    };
    for place in [tool_call.get("rawInput"), Some(tool_call)] {
        let Some(place) = place else { continue };
        for key in [
            "file_path",
            "filePath",
            "path",
            "paths",
            "notebook_path",
            "directory",
            "cwd",
            "pattern",
            "glob",
        ] {
            take(place.get(key));
        }
    }
    if let Some(Value::Array(locations)) = tool_call.get("locations") {
        for l in locations {
            take(l.get("path"));
        }
    }
    out
}

/// Whether a command line stays inside `workspace`: no path that reaches elsewhere, no
/// variable or home expansion, and no mention of the answer keys.
fn command_stays_inside(command: &str, workspace: &Path) -> Result<(), String> {
    if let Some(w) = KEY_WORDS.iter().find(|w| command.contains(**w)) {
        return Err(format!("a command that names {w}"));
    }
    let tokens = command.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | ';' | '|' | '&' | '<' | '>' | '(' | ')' | '`' | '=' | ','
            )
    });
    for t in tokens.filter(|t| !t.is_empty()) {
        if t.contains(['$', '~']) {
            return Err(format!("a command that expands '{t}'"));
        }
        let looks_like_path = t.starts_with('/') || t.contains("..");
        if looks_like_path && !under(t, workspace) && !SYSTEM_BIN.iter().any(|b| t.starts_with(b)) {
            return Err(format!("a command that reaches '{t}'"));
        }
    }
    Ok(())
}

/// Decides one `session/request_permission`: a tool call is allowed when every path it names is
/// inside `workspace`, a command stays inside it, and it does not fetch from the network.
///
/// # Errors
/// What was refused, in words.
pub fn judge_permission(tool_call: &Value, workspace: &Path) -> Result<(), String> {
    if tool_call.get("kind").and_then(Value::as_str) == Some("fetch") {
        return Err("a network fetch".into());
    }
    for path in paths_of(tool_call) {
        if !under(&path, workspace) {
            return Err(format!("a path outside the folder: {path}"));
        }
        if let Some(w) = KEY_WORDS.iter().find(|w| path.contains(**w)) {
            return Err(format!("a path that names {w}"));
        }
    }
    let command = tool_call
        .pointer("/rawInput/command")
        .or_else(|| tool_call.get("command"));
    match command {
        Some(Value::String(c)) => command_stays_inside(c, workspace)?,
        Some(Value::Array(a)) => {
            let joined: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
            command_stays_inside(&joined.join(" "), workspace)?;
        }
        _ => {}
    }
    Ok(())
}
