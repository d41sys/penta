//! `shell_exec`: run one command line, only inside the OS sandbox.
//!
//! The line is read by the shell parser and judged like every other call: the denylist and the
//! passive-only lock first, then the effect class (read-only programs are `read`, anything
//! else `mutate` or worse) against the engagement's rules. The process then runs in a scratch
//! folder of the workspace with the workspace's own data unreadable, and its only way out to
//! the network is the Penta proxy. Where no sandbox can hold it to that (Windows, a Linux host
//! without bubblewrap), nothing runs.

use std::collections::BTreeMap;
use std::path::PathBuf;

use plugins::{ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin, ToolOutput};
use policy::{
    ActionRisk, EffectAction, EffectClass, SandboxBackend, SandboxError, SandboxProfile,
    ToolAction, detect_sandbox_backend, evaluate_effect, loopback_proxy_port, proxy_only_enforced,
    proxy_only_unavailable_reason, run_sandboxed_command, verify_confinement,
};
use serde_json::{Value, json};

use super::{NativeEngine, failed, int_arg, invalid, now_ms, str_arg};

const MAX_COMMAND_BYTES: usize = 8 * 1024;
const DEFAULT_TIMEOUT_SECS: usize = 30;
const MAX_TIMEOUT_SECS: usize = 120;
/// Most bytes of each stream a command may print.
const MAX_STREAM_BYTES: usize = 1024 * 1024;
/// The folder, inside the workspace, the commands run in.
const SCRATCH_DIR: &str = "shell";

pub(super) struct ShellExec;

/// How the command may reach the network, and why not when it may not.
enum Network {
    ProxyOnly {
        proxy_url: String,
        confinement: Option<policy::EgressConfinement>,
    },
    Off(&'static str),
}

/// A route to the proxy this host's sandbox can hold the command to.
async fn network_for(
    cx: &ToolCx<'_>,
    backend: SandboxBackend,
    job_id: &str,
) -> (Network, Option<Box<dyn Send + Sync>>) {
    let Some(proxy) = cx.proxy_url else {
        return (Network::Off("the Penta proxy is not running"), None);
    };
    if let Some(egress) = &cx.job_egress {
        // A host that routes jobs but cannot make this one's route leaves the command offline;
        // the shared listener may let an out-of-scope request through.
        return match egress.route(job_id).await {
            Some(route) => (
                Network::ProxyOnly {
                    proxy_url: route.proxy_url,
                    confinement: route.confinement,
                },
                Some(route.guard),
            ),
            None => (
                Network::Off("the proxy could not make a route for this command"),
                None,
            ),
        };
    }
    match backend {
        SandboxBackend::MacOsSeatbelt if loopback_proxy_port(proxy).is_some() => (
            Network::ProxyOnly {
                proxy_url: proxy.to_string(),
                confinement: None,
            },
            None,
        ),
        SandboxBackend::MacOsSeatbelt => (
            Network::Off("the Penta proxy is not on a loopback address the sandbox can name"),
            None,
        ),
        _ => (
            Network::Off("no per-command proxy route is available on this host"),
            None,
        ),
    }
}

fn scratch_dir(cx: &ToolCx<'_>) -> Result<PathBuf, ToolError> {
    let workspace = cx.workspace.ok_or_else(|| {
        failed("this run has no workspace folder, so there is nowhere for shell_exec to work")
    })?;
    let dir = workspace.join(SCRATCH_DIR);
    std::fs::create_dir_all(&dir)
        .map_err(|e| failed(format!("cannot prepare {}: {e}", dir.display())))?;
    Ok(dir)
}

fn shell_program() -> &'static str {
    if std::path::Path::new("/bin/bash").is_file() {
        "/bin/bash"
    } else {
        "/bin/sh"
    }
}

impl NativeEngine for ShellExec {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "shell_exec".to_string(),
            description: format!(
                "Run one shell command line (bash syntax: pipes, redirects and `&&` work) for a quick job such as `jq`, \
                 `python3 -c`, `openssl` or a one-off script. It runs inside the OS sandbox in a scratch folder that \
                 persists between calls: it can write only there, cannot read the workspace's own data or credential \
                 stores, has no stdin, and can reach the network only through the Penta proxy (so scope and History apply \
                 to its traffic). The command is checked first: read-only programs are allowed, anything that changes \
                 state asks the operator, destructive commands are refused. `timeout_secs` defaults to \
                 {DEFAULT_TIMEOUT_SECS}, at most {MAX_TIMEOUT_SECS}. Not available where no OS sandbox exists (Windows)."
            ),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "The command line." },
                    "timeout_secs": { "type": "integer" }
                },
                "required": ["command"],
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Active,
                class: EffectClass::Mutate,
                reaches_target: true,
                writes_workspace: true,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["core"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let command = str_arg(args, "command")?;
            if command.len() > MAX_COMMAND_BYTES
                || command
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
            {
                return Err(invalid(format!(
                    "'command' must be text of at most {MAX_COMMAND_BYTES} bytes without control characters"
                )));
            }
            let timeout_secs = int_arg(
                args,
                "timeout_secs",
                DEFAULT_TIMEOUT_SECS,
                1,
                MAX_TIMEOUT_SECS,
            )?;

            let backend = detect_sandbox_backend(true);
            if !proxy_only_enforced(backend) {
                return Err(failed(format!(
                    "shell_exec runs only inside an OS sandbox that holds it to the Penta proxy, and this machine has none: {}",
                    proxy_only_unavailable_reason()
                )));
            }

            // The same judgement every shell line gets: the denylist and the passive-only
            // lock, then the class the engagement's rules map to allow, ask or block.
            let verdict = evaluate_effect(&ToolAction::Shell { command }, cx.effects, cx.policy);
            match verdict.action {
                EffectAction::Block => return Err(ToolError::PolicyDenied(verdict.reason)),
                EffectAction::Ask if !cx.approved => {
                    return Err(ToolError::ApprovalRequired(verdict.reason));
                }
                EffectAction::Ask | EffectAction::Allow | EffectAction::Warn => {}
            }

            let scratch = scratch_dir(cx)?;
            let job_id = format!("agent-shell-{}", now_ms());
            let (network, _route_guard) = network_for(cx, backend, &job_id).await;
            let mut deny_read = Vec::new();
            if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
                deny_read.push(PathBuf::from(home).join(".penta"));
            }
            if let Some(workspace) = cx.workspace {
                deny_read.push(workspace.to_path_buf());
            }
            let mut profile = SandboxProfile {
                working_dir: scratch,
                allow_network: false,
                use_os_sandbox: true,
                proxy_url: None,
                timeout_secs: u64::try_from(timeout_secs).unwrap_or(1),
                max_output_bytes: MAX_STREAM_BYTES,
                env_allowlist: BTreeMap::from([
                    ("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string()),
                    ("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string()),
                    ("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()),
                ]),
                proxy_only: false,
                deny_read,
                allow_read: Vec::new(),
                egress: None,
                local_ports: Vec::new(),
            };
            let network_note = match network {
                Network::ProxyOnly {
                    proxy_url,
                    confinement,
                } => {
                    profile.allow_network = true;
                    profile.proxy_only = true;
                    profile.proxy_url = Some(proxy_url);
                    profile.egress = confinement;
                    let report = verify_confinement(&profile)
                        .await
                        .map_err(|e| failed(format!("the sandbox could not be checked: {e}")))?;
                    if !report.holds() {
                        return Err(ToolError::PolicyDenied(
                            "the sandbox does not hold this command to the Penta proxy (a direct connection was possible or the proxy was unreachable); it did not run".to_string(),
                        ));
                    }
                    "network: through the Penta proxy only".to_string()
                }
                Network::Off(why) => format!("network: off ({why})"),
            };

            let argv = ["-c".to_string(), command.to_string()];
            let outcome = tokio::select! {
                outcome = run_sandboxed_command(shell_program(), &argv, &profile) => outcome,
                () = crate::autonomous::cancellation(cx.cancel) => {
                    return Err(failed("cancelled"));
                }
            };
            let outcome = outcome.map_err(|e| match e {
                SandboxError::TimedOut(secs) => failed(format!(
                    "the command ran longer than {secs}s and was killed"
                )),
                other => failed(format!("the command could not run: {other}")),
            })?;

            let mut text = format!(
                "exit code {}{} after {} ms ({}; {}; {network_note})\n",
                outcome.exit_code,
                outcome
                    .signal
                    .map_or(String::new(), |s| format!(" (signal {s})")),
                outcome.duration_ms,
                verdict.class.as_str(),
                match outcome.backend {
                    SandboxBackend::MacOsSeatbelt => "Seatbelt sandbox",
                    SandboxBackend::LinuxBubblewrap => "bubblewrap sandbox",
                    SandboxBackend::RestrictedSubprocess => "restricted process",
                },
            );
            if !outcome.stdout.is_empty() {
                text.push_str("stdout:\n");
                text.push_str(&outcome.stdout);
                if !outcome.stdout.ends_with('\n') {
                    text.push('\n');
                }
            }
            if !outcome.stderr.is_empty() {
                text.push_str("stderr:\n");
                text.push_str(&outcome.stderr);
                if !outcome.stderr.ends_with('\n') {
                    text.push('\n');
                }
            }
            if outcome.truncated {
                text.push_str(&format!("[a stream was cut at {MAX_STREAM_BYTES} bytes]\n"));
            }
            Ok(ToolOutput {
                is_error: outcome.exit_code != 0,
                ..ToolOutput::text(text)
            })
        })
    }
}
