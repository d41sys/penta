//! Policy-gated remote host registry, read-only `~/.ssh/config` discovery parser,
//! TOFU host-key pinning with mismatch blocking, and keychain-only secret references.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::store::WorkspaceStore;

/// Workspace KV key for persisted remote host profiles.
pub const REMOTE_HOSTS_KV: &str = "remote_hosts_v1";
/// Workspace KV key for persisted TOFU pinned host keys.
pub const PINNED_HOST_KEYS_KV: &str = "pinned_host_keys_v1";
/// Workspace KV key for remote host routing & notice preferences.
pub const HOST_ROUTING_PREFS_KV: &str = "host_routing_prefs_v1";
pub const MAX_REMOTE_HOSTS: usize = 128;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HostError {
    #[error("host display name cannot be empty")]
    BlankName,
    #[error("hostname `{0}` is invalid")]
    InvalidHostname(String),
    #[error("port must be between 1 and 65535")]
    InvalidPort,
    #[error("keychain reference cannot contain raw private key material or secrets")]
    InlineSecretForbidden,
    #[error("host `{0}` was not found")]
    NotFound(String),
    #[error("at most {MAX_REMOTE_HOSTS} remote hosts may be saved")]
    LimitReached,
    #[error("storage error: {0}")]
    Storage(String),
}

/// How a host entry was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSource {
    #[default]
    Manual,
    SshConfig,
}

/// Which machine answers `localhost` when a remote host is active.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalhostRouting {
    #[default]
    Local,
    Remote,
    Prompt,
}

impl LocalhostRouting {
    pub const ALL: [LocalhostRouting; 3] = [
        LocalhostRouting::Local,
        LocalhostRouting::Remote,
        LocalhostRouting::Prompt,
    ];

    pub fn label(self) -> &'static str {
        match self {
            LocalhostRouting::Local => "Local",
            LocalhostRouting::Remote => "Remote",
            LocalhostRouting::Prompt => "Ask",
        }
    }
}

/// Live connection state of a remote host profile.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected {
        since_ms: i64,
        remote_version: String,
    },
    Reconnecting {
        attempt: u32,
    },
    Failed {
        error: String,
    },
}

impl HostConnectionState {
    pub fn label(&self) -> &'static str {
        match self {
            HostConnectionState::Disconnected => "Disconnected",
            HostConnectionState::Connecting => "Connecting",
            HostConnectionState::Connected { .. } => "Connected",
            HostConnectionState::Reconnecting { .. } => "Reconnecting",
            HostConnectionState::Failed { .. } => "Failed",
        }
    }
}

/// A saved remote host profile (stores only keychain references, never raw credentials).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHostProfile {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub jump_host: Option<String>,
    pub identity_keychain_ref: Option<String>,
    pub source: HostSource,
    pub quiet_notices: bool,
    pub share_sessions: bool,
    pub forward_git_identity: bool,
    #[serde(skip)]
    pub state: HostConnectionState,
}

impl RemoteHostProfile {
    pub fn authority(&self) -> String {
        if self.hostname.contains(':') && !self.hostname.starts_with('[') {
            format!("[{}]:{}", self.hostname, self.port)
        } else {
            format!("{}:{}", self.hostname, self.port)
        }
    }
}

/// One TOFU-pinned SSH host key fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedHostKey {
    pub authority: String,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub pinned_at_ms: i64,
}

/// Result of checking a host's presented key against the pinned key store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyVerification {
    Matched,
    NewKey { fingerprint_sha256: String },
    ChangedKey { expected: String, observed: String },
}

/// Global remote host preferences stored under [`HOST_ROUTING_PREFS_KV`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostRoutingPrefs {
    pub localhost_routing: LocalhostRouting,
    pub connection_notices: bool,
    pub allow_private_lab_hosts: bool,
    pub share_local_sessions: bool,
}

impl Default for HostRoutingPrefs {
    fn default() -> HostRoutingPrefs {
        HostRoutingPrefs {
            localhost_routing: LocalhostRouting::Local,
            connection_notices: true,
            allow_private_lab_hosts: false,
            share_local_sessions: false,
        }
    }
}

/// Discovered entry from a read-only `~/.ssh/config` scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredSshHost {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub jump_host: Option<String>,
}

/// Pure-Rust read-only parser for standard OpenSSH client config files (`~/.ssh/config`).
/// Skips wildcard patterns (`*`, `?`, `!`) and comments.
pub fn parse_ssh_config(content: &str) -> Vec<DiscoveredSshHost> {
    let mut results: Vec<DiscoveredSshHost> = Vec::new();
    let mut current_aliases: Vec<String> = Vec::new();
    let mut hostname: Option<String> = None;
    let mut port: u16 = 22;
    let mut user = String::new();
    let mut proxy_jump: Option<String> = None;

    let flush = |aliases: &mut Vec<String>,
                 hn: &mut Option<String>,
                 p: &mut u16,
                 u: &mut String,
                 pj: &mut Option<String>,
                 out: &mut Vec<DiscoveredSshHost>| {
        for alias in aliases.drain(..) {
            if alias.contains('*') || alias.contains('?') || alias.starts_with('!') {
                continue;
            }
            let resolved = hn.clone().unwrap_or_else(|| alias.clone());
            out.push(DiscoveredSshHost {
                alias,
                hostname: resolved,
                port: *p,
                username: u.clone(),
                jump_host: pj.clone(),
            });
        }
        *hn = None;
        *p = 22;
        u.clear();
        *pj = None;
    };

    let mut in_match_block = false;
    let mut port_set = false;
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = parts
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches('=')
            .trim();
        let val = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(val);
        if val.is_empty() {
            continue;
        }
        if key == "match" {
            flush(
                &mut current_aliases,
                &mut hostname,
                &mut port,
                &mut user,
                &mut proxy_jump,
                &mut results,
            );
            port_set = false;
            in_match_block = true;
            continue;
        }
        if key == "host" {
            flush(
                &mut current_aliases,
                &mut hostname,
                &mut port,
                &mut user,
                &mut proxy_jump,
                &mut results,
            );
            port_set = false;
            in_match_block = false;
            current_aliases = val.split_whitespace().map(str::to_string).collect();
            continue;
        }
        if in_match_block {
            continue;
        }
        match key.as_str() {
            "hostname" if hostname.is_none() => hostname = Some(val.to_string()),
            "port" if !port_set => {
                if val.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(parsed) = val.parse::<u16>()
                    && parsed > 0
                {
                    port = parsed;
                    port_set = true;
                }
            }
            "user" if user.is_empty() => user = val.to_string(),
            "proxyjump" if proxy_jump.is_none() => proxy_jump = Some(val.to_string()),
            _ => {}
        }
    }
    flush(
        &mut current_aliases,
        &mut hostname,
        &mut port,
        &mut user,
        &mut proxy_jump,
        &mut results,
    );
    results
}

/// Enforce strict `keychain:<id>` allowlist so raw passwords, tokens, or file paths are never saved.
fn validate_keychain_ref(raw: Option<&str>) -> Result<Option<String>, HostError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Some(ident) = val.strip_prefix("keychain:") else {
        return Err(HostError::InlineSecretForbidden);
    };
    if ident.is_empty()
        || ident.len() > 120
        || !ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
    {
        return Err(HostError::InlineSecretForbidden);
    }
    Ok(Some(val.to_string()))
}

fn host_profile_structurally_safe(h: &RemoteHostProfile) -> bool {
    !h.name.trim().is_empty()
        && !h.hostname.trim().is_empty()
        && !h.hostname.starts_with('-')
        && !h
            .hostname
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        && h.port > 0
        && !h.username.starts_with('-')
        && !h
            .username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        && h.jump_host.as_deref().is_none_or(|j| {
            !j.starts_with('-') && !j.chars().any(|c| c.is_whitespace() || c.is_control())
        })
        && validate_keychain_ref(h.identity_keychain_ref.as_deref()).is_ok()
}

/// Persisted registry of remote hosts and TOFU-pinned host keys.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostRegistry {
    pub hosts: Vec<RemoteHostProfile>,
    pub pinned_keys: BTreeMap<String, PinnedHostKey>,
    next_seq: u64,
}

impl HostRegistry {
    pub fn load(store: &WorkspaceStore) -> Result<HostRegistry, HostError> {
        let mut hosts: Vec<RemoteHostProfile> = match store
            .get_kv(REMOTE_HOSTS_KV)
            .map_err(|e| HostError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| HostError::Storage(format!("corrupt remote hosts JSON: {e}")))?,
            None => Vec::new(),
        };
        hosts.retain(host_profile_structurally_safe);
        let pinned_keys: BTreeMap<String, PinnedHostKey> = match store
            .get_kv(PINNED_HOST_KEYS_KV)
            .map_err(|e| {
            HostError::Storage(e.to_string())
        })? {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| HostError::Storage(format!("corrupt pinned keys JSON: {e}")))?,
            None => BTreeMap::new(),
        };
        let max_id = hosts
            .iter()
            .filter_map(|h| h.id.strip_prefix("host-")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0);
        let next_seq = max_id.saturating_add(1).max(1);
        Ok(HostRegistry {
            hosts,
            pinned_keys,
            next_seq,
        })
    }

    pub fn save(&self, store: &WorkspaceStore, now_ms: i64) -> Result<(), HostError> {
        let h_raw =
            serde_json::to_string(&self.hosts).map_err(|e| HostError::Storage(e.to_string()))?;
        let k_raw = serde_json::to_string(&self.pinned_keys)
            .map_err(|e| HostError::Storage(e.to_string()))?;
        store
            .set_kv(REMOTE_HOSTS_KV, &h_raw, now_ms)
            .map_err(|e| HostError::Storage(e.to_string()))?;
        store
            .set_kv(PINNED_HOST_KEYS_KV, &k_raw, now_ms)
            .map_err(|e| HostError::Storage(e.to_string()))
    }

    pub fn load_prefs(store: &WorkspaceStore) -> Result<HostRoutingPrefs, HostError> {
        match store
            .get_kv(HOST_ROUTING_PREFS_KV)
            .map_err(|e| HostError::Storage(e.to_string()))?
        {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| HostError::Storage(format!("corrupt host prefs JSON: {e}"))),
            None => Ok(HostRoutingPrefs::default()),
        }
    }

    pub fn save_prefs(
        store: &WorkspaceStore,
        prefs: &HostRoutingPrefs,
        now_ms: i64,
    ) -> Result<(), HostError> {
        let raw = serde_json::to_string(prefs).map_err(|e| HostError::Storage(e.to_string()))?;
        store
            .set_kv(HOST_ROUTING_PREFS_KV, &raw, now_ms)
            .map_err(|e| HostError::Storage(e.to_string()))
    }

    /// Add a policy-validated remote host entry (callers MUST evaluate via `penta_policy::evaluate_remote_host` first).
    #[allow(clippy::too_many_arguments)]
    pub fn add_host(
        &mut self,
        name: &str,
        hostname: &str,
        port: u16,
        username: &str,
        jump_host: Option<&str>,
        keychain_ref: Option<&str>,
        source: HostSource,
    ) -> Result<&RemoteHostProfile, HostError> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(HostError::BlankName);
        }
        let clean_host = hostname.trim().to_ascii_lowercase();
        if clean_host.is_empty()
            || clean_host.starts_with('-')
            || clean_host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(HostError::InvalidHostname(hostname.to_string()));
        }
        let clean_user = username.trim();
        if clean_user.starts_with('-')
            || clean_user
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(HostError::InvalidHostname(username.to_string()));
        }
        let clean_jump = jump_host
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref j) = clean_jump
            && (j.starts_with('-') || j.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(HostError::InvalidHostname(j.clone()));
        }
        if port == 0 {
            return Err(HostError::InvalidPort);
        }
        if self.hosts.len() >= MAX_REMOTE_HOSTS {
            return Err(HostError::LimitReached);
        }
        let clean_ref = validate_keychain_ref(keychain_ref)?;
        let id = format!("host-{}", self.next_seq.max(1));
        self.next_seq = self.next_seq.max(1).saturating_add(1);
        let profile = RemoteHostProfile {
            id,
            name: clean_name.to_string(),
            hostname: clean_host,
            port,
            username: clean_user.to_string(),
            jump_host: clean_jump,
            identity_keychain_ref: clean_ref,
            source,
            quiet_notices: false,
            share_sessions: false,
            forward_git_identity: false,
            state: HostConnectionState::Disconnected,
        };
        self.hosts.push(profile);
        self.hosts
            .last()
            .ok_or_else(|| HostError::NotFound("new host".to_string()))
    }

    pub fn move_host(&mut self, index: usize, delta: isize) -> bool {
        let len = self.hosts.len();
        if index >= len {
            return false;
        }
        let target = index as isize + delta;
        if target < 0 || target as usize >= len {
            return false;
        }
        self.hosts.swap(index, target as usize);
        true
    }

    /// Remove host `id` and forget its pinned host key.
    pub fn forget_host(&mut self, id: &str) -> Result<String, HostError> {
        let pos = self
            .hosts
            .iter()
            .position(|h| h.id == id)
            .ok_or_else(|| HostError::NotFound(id.to_string()))?;
        let removed = self.hosts.remove(pos);
        self.pinned_keys.remove(&removed.authority());
        Ok(removed.name)
    }

    /// Verify a presented host key against the TOFU pinned store.
    pub fn verify_host_key(&self, authority: &str, observed_sha256: &str) -> HostKeyVerification {
        match self.pinned_keys.get(authority) {
            None => HostKeyVerification::NewKey {
                fingerprint_sha256: observed_sha256.to_string(),
            },
            Some(existing) if existing.fingerprint_sha256 == observed_sha256 => {
                HostKeyVerification::Matched
            }
            Some(existing) => HostKeyVerification::ChangedKey {
                expected: existing.fingerprint_sha256.clone(),
                observed: observed_sha256.to_string(),
            },
        }
    }

    pub fn pin_host_key(
        &mut self,
        authority: &str,
        key_type: &str,
        fingerprint_sha256: &str,
        now_ms: i64,
    ) {
        self.pinned_keys.insert(
            authority.to_string(),
            PinnedHostKey {
                authority: authority.to_string(),
                key_type: key_type.to_string(),
                fingerprint_sha256: fingerprint_sha256.to_string(),
                pinned_at_ms: now_ms,
            },
        );
    }

    pub fn forget_host_key(&mut self, authority: &str) -> bool {
        self.pinned_keys.remove(authority).is_some()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_config_and_skips_wildcards() {
        let cfg = r#"
# Lab hosts
Host *
    ServerAliveInterval 30

Host staging-box
    HostName 10.10.0.42
    User analyst
    Port 2222
    ProxyJump bastion.lab.local

Host prod-?
    HostName 192.168.1.9
"#;
        let parsed = parse_ssh_config(cfg);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].alias, "staging-box");
        assert_eq!(parsed[0].hostname, "10.10.0.42");
        assert_eq!(parsed[0].port, 2222);
        assert_eq!(parsed[0].username, "analyst");
        assert_eq!(parsed[0].jump_host.as_deref(), Some("bastion.lab.local"));
    }

    #[test]
    fn tofu_pinning_blocks_changed_key_and_rejects_inline_secrets() {
        let mut reg = HostRegistry::default();

        // Inline private key material must be rejected.
        assert!(matches!(
            reg.add_host(
                "Bad",
                "box.lab.local",
                22,
                "ops",
                None,
                Some("-----BEGIN OPENSSH PRIVATE KEY-----"),
                HostSource::Manual,
            ),
            Err(HostError::InlineSecretForbidden)
        ));

        let host = reg
            .add_host(
                "Lab Box",
                "box.lab.local",
                22,
                "ops",
                None,
                Some("keychain:lab-ed25519"),
                HostSource::Manual,
            )
            .unwrap()
            .clone();

        let auth = host.authority();
        assert_eq!(
            reg.verify_host_key(&auth, "SHA256:aaa"),
            HostKeyVerification::NewKey {
                fingerprint_sha256: "SHA256:aaa".to_string()
            }
        );
        reg.pin_host_key(&auth, "ssh-ed25519", "SHA256:aaa", 100);
        assert_eq!(
            reg.verify_host_key(&auth, "SHA256:aaa"),
            HostKeyVerification::Matched
        );
        assert_eq!(
            reg.verify_host_key(&auth, "SHA256:bbb"),
            HostKeyVerification::ChangedKey {
                expected: "SHA256:aaa".to_string(),
                observed: "SHA256:bbb".to_string()
            }
        );

        let store = WorkspaceStore::open_in_memory().unwrap();
        reg.save(&store, 200).unwrap();
        let reloaded = HostRegistry::load(&store).unwrap();
        assert_eq!(reloaded.hosts.len(), 1);
        assert_eq!(reloaded.pinned_keys.len(), 1);
    }
}
