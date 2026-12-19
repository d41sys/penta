//! An external coding agent, started over ACP in an application folder with Penta's MCP server
//! attached.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agent::{AcpClient, AcpEvent, AcpLaunch};
use policy::ShellLaunch;
use serde_json::{Value, json};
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
    /// ACP MCP server entries given to the session.
    pub mcp_servers: Vec<Value>,
}

/// The MCP server entry that serves a Penta workspace over stdio.
#[must_use]
pub fn penta_mcp_server(penta_exe: &Path, workspace: &Path) -> Value {
    json!({
        "name": "penta",
        "command": penta_exe.display().to_string(),
        "args": ["mcp", "serve", "--workspace", workspace.display().to_string()],
        "env": [],
    })
}

impl AcpWhiteboxAgent {
    fn launch(&self, cwd: PathBuf) -> AcpLaunch {
        AcpLaunch {
            command: self.command.clone(),
            env: self.env.clone(),
            cwd,
            search_path: self.search_path.clone(),
            proxy_url: None,
            ca_cert_path: None,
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
            let client = match AcpClient::spawn(self.launch(workspace.to_path_buf()), tx) {
                Ok(c) => c,
                Err(e) => return failed(e.to_string()),
            };
            let setup = async {
                client.initialize().await?;
                let session = client
                    .new_session_with_mcp(workspace, &self.mcp_servers)
                    .await?;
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
                            // The folder is a throwaway copy of one application.
                            let choice = ["allow_once", "allow_always"]
                                .iter()
                                .find_map(|k| req.option_of_kind(k).map(str::to_string));
                            let _ = client.respond_permission(&req.request_id, choice.as_deref()).await;
                        }
                        AcpEvent::Closed { reason } => {
                            out.stop = format!("the agent exited: {reason}");
                            out.failed = out.final_message.is_empty();
                            turn_over = true;
                        }
                    },
                    () = &mut deadline => {
                        out.stop = "timed out".into();
                        let _ = client.cancel(&session.session_id).await;
                        turn_over = true;
                    }
                    _ = poll.tick() => {
                        if stop.load(Ordering::Relaxed) {
                            out.stop = "stopped".into();
                            let _ = client.cancel(&session.session_id).await;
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
