//! Cross-OS PTY terminal session bridge powered by `portable-pty` (Unix PTY + Windows ConPTY).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use penta_core::{Actor, EventBus, EventKind};
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde_json::json;
use thiserror::Error;
use tokio::sync::mpsc;

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("failed to open PTY: {0}")]
    Open(String),
    #[error("failed to spawn shell: {0}")]
    Spawn(String),
    #[error("PTY I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Configuration for spawning a workspace-scoped terminal session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyConfig {
    pub working_dir: PathBuf,
    pub proxy_url: Option<String>,
    pub ca_cert_path: Option<PathBuf>,
    pub cols: u16,
    pub rows: u16,
}

impl PtyConfig {
    #[must_use]
    pub fn for_workspace(working_dir: PathBuf, proxy_url: Option<String>) -> Self {
        Self {
            working_dir,
            proxy_url,
            ca_cert_path: None,
            cols: 120,
            rows: 36,
        }
    }

    /// Environment variables injected into every workspace shell so manual runs inherit
    /// Penta's recording proxy automatically.
    #[must_use]
    pub fn injected_env(&self) -> Vec<(String, String)> {
        let mut env = vec![("TERM".to_string(), "xterm-256color".to_string())];
        if let Some(proxy) = &self.proxy_url {
            env.push(("HTTP_PROXY".to_string(), proxy.clone()));
            env.push(("HTTPS_PROXY".to_string(), proxy.clone()));
            env.push(("http_proxy".to_string(), proxy.clone()));
            env.push(("https_proxy".to_string(), proxy.clone()));
        }
        if let Some(ca) = &self.ca_cert_path {
            let ca_str = ca.display().to_string();
            env.push(("SSL_CERT_FILE".to_string(), ca_str.clone()));
            env.push(("NODE_EXTRA_CA_CERTS".to_string(), ca_str));
        }
        env
    }
}

/// Live cross-OS PTY terminal handle connected to `EventBus`.
pub struct PtySession {
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    bus: EventBus,
}

impl std::fmt::Debug for PtySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtySession").finish_non_exhaustive()
    }
}

impl PtySession {
    /// Spawn a real interactive shell inside `config.working_dir` and return the session + output stream.
    pub fn spawn(
        config: &PtyConfig,
        bus: EventBus,
    ) -> Result<(Self, mpsc::Receiver<Vec<u8>>), PtyError> {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: config.rows,
                cols: config.cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Open(e.to_string()))?;

        let shell = default_shell();
        let mut cmd = CommandBuilder::new(&shell);
        cmd.cwd(&config.working_dir);
        for (k, v) in config.injected_env() {
            cmd.env(k, v);
        }

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtyError::Spawn(e.to_string()))?;
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| PtyError::Open(e.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| PtyError::Open(e.to_string()))?;

        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        let bus_for_exit = bus.clone();
        bus.publish_with_payload(
            Actor::Operator,
            EventKind::TerminalCommandStarted,
            format!("Started workspace shell ({shell})"),
            json!({ "shell": shell, "cwd": config.working_dir.display().to_string() }),
        );

        std::thread::spawn(move || {
            let mut buf = [0_u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
            let exit_code = child.wait().map(|s| s.exit_code()).unwrap_or(0);
            bus_for_exit.publish_with_payload(
                Actor::Operator,
                EventKind::TerminalCommandFinished,
                format!("Workspace shell exited with code {exit_code}"),
                json!({ "exit_code": exit_code }),
            );
        });

        Ok((
            Self {
                master: Arc::new(Mutex::new(pair.master)),
                writer: Arc::new(Mutex::new(writer)),
                bus,
            },
            rx,
        ))
    }

    /// Write raw bytes (e.g., keystrokes from `xterm.js`) to the terminal.
    pub fn write_input(&self, data: &[u8]) -> Result<(), PtyError> {
        let mut w = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        w.write_all(data)?;
        w.flush()?;
        Ok(())
    }

    /// Paste a Mentor Lens suggested command into the terminal **without** pressing Enter,
    /// so beginners can inspect every flag and execute it manually.
    pub fn paste_command_for_review(&self, command: &str) -> Result<(), PtyError> {
        let trimmed = command.trim_end_matches(['\r', '\n']);
        self.write_input(trimmed.as_bytes())?;
        self.bus.publish_with_payload(
            Actor::Agent,
            EventKind::MentorExplanationReady,
            format!("Pasted command for review: {trimmed}"),
            json!({ "command": trimmed, "auto_executed": false }),
        );
        Ok(())
    }

    /// Resize the PTY grid when the user drags a split pane.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
        let master = self
            .master
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Open(e.to_string()))
    }
}

fn default_shell() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string())
    }
    #[cfg(not(windows))]
    {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_injects_proxy_and_ca_env_when_configured() {
        let mut cfg = PtyConfig::for_workspace(
            PathBuf::from("/tmp/lab"),
            Some("http://127.0.0.1:8788".to_string()),
        );
        cfg.ca_cert_path = Some(PathBuf::from("/tmp/lab/ca.pem"));
        let env = cfg.injected_env();
        assert!(
            env.iter()
                .any(|(k, v)| k == "HTTP_PROXY" && v == "http://127.0.0.1:8788")
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "SSL_CERT_FILE" && v == "/tmp/lab/ca.pem")
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "TERM" && v == "xterm-256color")
        );
    }

    fn strip_ansi(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut chars = input.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                match chars.peek() {
                    Some('[') => {
                        chars.next();
                        for next in chars.by_ref() {
                            if ('@'..='~').contains(&next) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        chars.next();
                        while let Some(next) = chars.next() {
                            if next == '\x07' || (next == '\x1b' && chars.peek() == Some(&'\\')) {
                                if next == '\x1b' {
                                    chars.next();
                                }
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[tokio::test]
    async fn pty_spawns_shell_and_echoes_output() -> Result<(), Box<dyn std::error::Error>> {
        let bus = EventBus::new();
        let cfg = PtyConfig::for_workspace(std::env::temp_dir(), None);
        let (session, mut rx) = PtySession::spawn(&cfg, bus)?;

        #[cfg(not(windows))]
        let mut command_sent = {
            session.write_input(b"echo PENTA_PTY_OK\nexit\n")?;
            true
        };
        #[cfg(windows)]
        let mut command_sent = false;

        let mut captured = String::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await {
                Ok(Some(chunk)) => {
                    let text = String::from_utf8_lossy(&chunk);
                    // Windows ConPTY queries cursor position (DSR `\x1b[6n`) on startup and
                    // waits for a CPR reply (`\x1b[1;1R`) before forwarding shell I/O.
                    if text.contains("\x1b[6n") {
                        session.write_input(b"\x1b[1;1R")?;
                        if !command_sent {
                            session.write_input(b"echo PENTA_PTY_OK\r\nexit\r\n")?;
                            command_sent = true;
                        }
                    }
                    captured.push_str(&text);
                    if strip_ansi(&captured).contains("PENTA_PTY_OK") {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    if !command_sent {
                        session.write_input(b"echo PENTA_PTY_OK\r\nexit\r\n")?;
                        command_sent = true;
                    }
                }
            }
        }
        let plain = strip_ansi(&captured);
        assert!(
            plain.contains("PENTA_PTY_OK"),
            "expected PENTA_PTY_OK in PTY output, got raw={captured:?} plain={plain:?}"
        );
        Ok(())
    }
}
