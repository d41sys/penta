//! Cross-OS PTY terminal contract for Penta.

use std::path::PathBuf;

/// Configuration for spawning a workspace-scoped terminal session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyConfig {
    pub working_dir: PathBuf,
    pub proxy_url: Option<String>,
    pub cols: u16,
    pub rows: u16,
}

impl PtyConfig {
    #[must_use]
    pub fn for_workspace(working_dir: PathBuf, proxy_url: Option<String>) -> Self {
        Self {
            working_dir,
            proxy_url,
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
        }
        env
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_injects_proxy_env_when_configured() {
        let cfg = PtyConfig::for_workspace(
            PathBuf::from("/tmp/lab"),
            Some("http://127.0.0.1:8788".to_string()),
        );
        let env = cfg.injected_env();
        assert!(
            env.iter()
                .any(|(k, v)| k == "HTTP_PROXY" && v == "http://127.0.0.1:8788")
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "TERM" && v == "xterm-256color")
        );
    }
}
