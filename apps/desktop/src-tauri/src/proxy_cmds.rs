//! Proxy listener settings (bind address, TLS pass-through, upstream rules) and CA management.
//!
//! Settings live in the workspace key/value store. Upstream proxy passwords are kept apart in an
//! owner-only file that workspace archives and the file browser never include.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use penta_core::{Actor, EventKind};
use penta_proxy::{
    CA_CERT_FILE, CA_DOWNLOAD_URL, CaCertFormat, DEFAULT_INVISIBLE_TLS_PORT, HostPattern,
    ListenerRouting, UpstreamHop, UpstreamProxy, UpstreamProxyKind, UpstreamRule, WorkspaceCa,
};
use serde::{Deserialize, Serialize};

use crate::{DesktopState, ProxyLaunchResult, desktop_config_path, launch_proxy, now_ms};

const SETTINGS_KEY: &str = "proxy_listener_json";
/// The `.penta-vault` prefix keeps the file out of workspace file listings.
const PASSWORDS_FILE: &str = ".penta-vault-proxy-auth.json";
const DEFAULT_PORT: u16 = 8788;
const CA_NAME: &str = "penta-desktop";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UpstreamRuleKind {
    #[default]
    Direct,
    Http,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct UpstreamRuleSetting {
    id: String,
    enabled: bool,
    /// `*`, `host`, or `*.domain`, optionally with `:port`.
    destination: String,
    kind: UpstreamRuleKind,
    proxy_host: String,
    proxy_port: u16,
    username: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct ListenerSettings {
    bind_address: String,
    port: u16,
    tls_passthrough: Vec<String>,
    upstream_rules: Vec<UpstreamRuleSetting>,
    /// Refuse upstream certificates that fail verification. Off by default: such targets are
    /// reached anyway and the History item records why the certificate was not trusted.
    verify_upstream_tls: bool,
    /// Port a TLS client that connects straight to the listener (invisible proxying, no
    /// CONNECT) is forwarded to; the host comes from the TLS SNI.
    invisible_tls_port: u16,
}

impl Default for ListenerSettings {
    fn default() -> Self {
        Self {
            bind_address: Ipv4Addr::LOCALHOST.to_string(),
            port: DEFAULT_PORT,
            tls_passthrough: Vec::new(),
            upstream_rules: Vec::new(),
            verify_upstream_tls: false,
            invisible_tls_port: DEFAULT_INVISIBLE_TLS_PORT,
        }
    }
}

impl ListenerSettings {
    pub(crate) fn listen_addr(&self) -> Result<SocketAddr, String> {
        let ip: IpAddr =
            self.bind_address.trim().parse().map_err(|_| {
                format!("bind address '{}' is not an IP address", self.bind_address)
            })?;
        if self.port == 0 {
            return Err("proxy port must be between 1 and 65535".to_string());
        }
        if self.invisible_tls_port == 0 {
            return Err("invisible TLS target port must be between 1 and 65535".to_string());
        }
        Ok(SocketAddr::new(ip, self.port))
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ListenerSettingsView {
    settings: ListenerSettings,
    /// Rule ids that have a saved password.
    passwords_set: Vec<String>,
    /// Address of the running proxy, if any.
    running_addr: Option<String>,
    /// The running proxy listens elsewhere; stop and start it to use the saved address.
    restart_required: bool,
}

fn passwords_path(workspace_dir: &Path) -> PathBuf {
    workspace_dir.join(PASSWORDS_FILE)
}

fn load_passwords(workspace_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    match std::fs::read(passwords_path(workspace_dir)) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("saved upstream proxy passwords are unreadable: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e.to_string()),
    }
}

fn save_passwords(
    workspace_dir: &Path,
    passwords: &BTreeMap<String, String>,
) -> Result<(), String> {
    let path = passwords_path(workspace_dir);
    if passwords.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        };
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec(passwords).map_err(|e| e.to_string())?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|e| e.to_string())?;
    file.write_all(&json).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

/// Saved listener settings. Before the first save, the active entry of the legacy upstream
/// pool becomes a catch-all rule so a configured pool keeps routing.
pub(crate) fn load_listener_settings(state: &DesktopState) -> Result<ListenerSettings, String> {
    if let Some(raw) = state
        .store
        .get_kv(SETTINGS_KEY)
        .map_err(|e| e.to_string())?
    {
        return serde_json::from_str(&raw)
            .map_err(|e| format!("saved proxy listener settings are unreadable: {e}"));
    }
    let pool = state.store.list_proxy_pool().map_err(|e| e.to_string())?;
    let upstream_rules = pool
        .into_iter()
        .filter(|entry| entry.enabled)
        .filter_map(|entry| {
            let kind = match entry.scheme.as_str() {
                "http" => UpstreamRuleKind::Http,
                "socks5" | "socks5h" => UpstreamRuleKind::Socks5,
                _ => return None,
            };
            let rest = entry.address.split_once("://")?.1;
            // The pool stored credentials masked; such entries stay off until re-entered.
            let (had_credentials, host_port) = match rest.rsplit_once('@') {
                Some((_, host_port)) => (true, host_port),
                None => (false, rest),
            };
            let (host, port) = host_port.rsplit_once(':')?;
            Some(UpstreamRuleSetting {
                id: entry.id,
                enabled: entry.active && !had_credentials,
                destination: "*".to_string(),
                kind,
                proxy_host: host.trim_matches(['[', ']']).to_string(),
                proxy_port: port.parse().ok()?,
                username: String::new(),
            })
        })
        .collect();
    Ok(ListenerSettings {
        upstream_rules,
        ..ListenerSettings::default()
    })
}

fn build_routing(
    settings: &ListenerSettings,
    passwords: &BTreeMap<String, String>,
) -> Result<ListenerRouting, String> {
    let tls_passthrough = settings
        .tls_passthrough
        .iter()
        .map(|p| HostPattern::parse(p))
        .collect::<Result<Vec<_>, _>>()?;
    let mut upstream_rules = Vec::new();
    for rule in settings.upstream_rules.iter().filter(|r| r.enabled) {
        let destination = HostPattern::parse(&rule.destination)?;
        let kind = match rule.kind {
            UpstreamRuleKind::Direct => {
                upstream_rules.push(UpstreamRule {
                    destination,
                    hop: UpstreamHop::Direct,
                });
                continue;
            }
            UpstreamRuleKind::Http => UpstreamProxyKind::Http,
            UpstreamRuleKind::Socks5 => UpstreamProxyKind::Socks5,
        };
        let mut proxy = UpstreamProxy::new(kind, &rule.proxy_host, rule.proxy_port)
            .map_err(|e| format!("rule for '{}': {e}", rule.destination))?;
        if !rule.username.is_empty() {
            let password = passwords.get(&rule.id).map_or("", String::as_str);
            proxy = proxy.with_credentials(&rule.username, password)?;
        }
        upstream_rules.push(UpstreamRule {
            destination,
            hop: UpstreamHop::Proxy(proxy),
        });
    }
    Ok(ListenerRouting {
        tls_passthrough,
        upstream_rules,
        invisible_tls_port: settings.invisible_tls_port,
    })
}

/// Routing for the proxy launch, from saved settings and passwords.
pub(crate) fn listener_routing(
    workspace_dir: &Path,
    settings: &ListenerSettings,
) -> Result<ListenerRouting, String> {
    build_routing(settings, &load_passwords(workspace_dir)?)
}

/// The routing the listener uses (or would use) now: saved rules and passwords. Repeater sends
/// go through it whether or not the proxy is running.
pub(crate) fn current_routing(state: &DesktopState) -> Result<ListenerRouting, String> {
    listener_routing(&state.workspace_dir, &load_listener_settings(state)?)
}

/// Make every tool use the saved upstream certificate policy; called once at startup.
pub(crate) fn apply_upstream_tls_setting(state: &DesktopState) {
    let strict = load_listener_settings(state).is_ok_and(|s| s.verify_upstream_tls);
    penta_proxy::set_verify_upstream_tls(strict);
}

/// Trim, drop blank entries and check the bind address. Binding beyond loopback lets other
/// machines use the proxy, so it needs `confirm_all_interfaces`.
fn normalize_settings(
    mut settings: ListenerSettings,
    confirm_all_interfaces: bool,
) -> Result<ListenerSettings, String> {
    settings.bind_address = settings.bind_address.trim().to_string();
    let addr = settings.listen_addr()?;
    if !addr.ip().is_loopback() && !confirm_all_interfaces {
        return Err(format!(
            "Binding to {} lets other machines on the network use this proxy. Confirm it to save.",
            addr.ip()
        ));
    }
    settings.tls_passthrough = settings
        .tls_passthrough
        .iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    for rule in &mut settings.upstream_rules {
        rule.destination = rule.destination.trim().to_string();
        rule.proxy_host = rule.proxy_host.trim().to_string();
        rule.username = rule.username.trim().to_string();
        if rule.id.trim().is_empty() {
            return Err("every upstream rule needs an id".to_string());
        }
    }
    Ok(settings)
}

/// Address a local client should use: a wildcard bind is reached through loopback.
pub(crate) fn client_proxy_addr(addr: SocketAddr) -> String {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port()).to_string()
}

async fn settings_view(
    state: &DesktopState,
    settings: ListenerSettings,
) -> Result<ListenerSettingsView, String> {
    let passwords = load_passwords(&state.workspace_dir)?;
    let passwords_set = settings
        .upstream_rules
        .iter()
        .filter(|r| passwords.contains_key(&r.id))
        .map(|r| r.id.clone())
        .collect();
    let running = state.active_proxy.lock().await.as_ref().map(|p| p.addr);
    let restart_required = match running {
        Some(addr) => settings.listen_addr().is_ok_and(|want| want != addr),
        None => false,
    };
    Ok(ListenerSettingsView {
        settings,
        passwords_set,
        running_addr: running.map(|a| a.to_string()),
        restart_required,
    })
}

#[tauri::command]
pub(crate) async fn get_proxy_listener_settings(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<ListenerSettingsView, String> {
    let settings = load_listener_settings(&state)?;
    settings_view(&state, settings).await
}

/// Save listener settings. `password_updates` maps a rule id to its new password; an empty
/// string clears it, and rules not listed keep theirs. Pass-through and upstream rules apply
/// to the running proxy at once; a new bind address or port applies on the next start.
#[tauri::command]
pub(crate) async fn save_proxy_listener_settings(
    state: tauri::State<'_, Arc<DesktopState>>,
    settings: ListenerSettings,
    password_updates: Option<BTreeMap<String, String>>,
    confirm_all_interfaces: Option<bool>,
) -> Result<ListenerSettingsView, String> {
    let settings = normalize_settings(settings, confirm_all_interfaces.unwrap_or(false))?;
    let mut passwords = load_passwords(&state.workspace_dir)?;
    for (id, password) in password_updates.unwrap_or_default() {
        if password.is_empty() {
            passwords.remove(&id);
        } else {
            passwords.insert(id, password);
        }
    }
    passwords.retain(|id, _| settings.upstream_rules.iter().any(|r| &r.id == id));
    let routing = build_routing(&settings, &passwords)?;

    let json = serde_json::to_string(&settings).map_err(|e| e.to_string())?;
    save_passwords(&state.workspace_dir, &passwords)?;
    state
        .store
        .set_kv(SETTINGS_KEY, &json, now_ms())
        .map_err(|e| e.to_string())?;
    if let Some(proxy) = state.active_proxy.lock().await.as_ref() {
        proxy.update_routing(routing);
    }
    penta_proxy::set_verify_upstream_tls(settings.verify_upstream_tls);
    state.bus.publish(
        Actor::Operator,
        EventKind::AssetUpdated,
        format!(
            "Saved proxy listener settings: {} pass-through host(s), {} upstream rule(s)",
            settings.tls_passthrough.len(),
            settings.upstream_rules.len()
        ),
    );
    settings_view(&state, settings).await
}

/// The proxy CA is shared by every workspace so a manually trusted certificate survives
/// workspace switches.
pub(crate) fn proxy_ca_dir(workspace_dir: &Path) -> PathBuf {
    desktop_config_path().map_or_else(
        || workspace_dir.join("proxy-ca"),
        |config| config.with_file_name("proxy-ca"),
    )
}

#[derive(Debug, Serialize)]
pub(crate) struct ProxyCaPayload {
    pem: String,
    path: String,
    /// SHA-256 of the DER certificate, colon-separated hex.
    fingerprint_sha256: String,
    /// Page served by the proxy itself that downloads the certificate.
    download_url: &'static str,
}

fn ca_payload(dir: &Path, ca: &WorkspaceCa) -> ProxyCaPayload {
    ProxyCaPayload {
        pem: ca.ca_cert_pem().to_string(),
        path: dir.join(CA_CERT_FILE).display().to_string(),
        fingerprint_sha256: ca.fingerprint_sha256(),
        download_url: CA_DOWNLOAD_URL,
    }
}

#[tauri::command]
pub(crate) fn get_proxy_ca(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<ProxyCaPayload, String> {
    let dir = proxy_ca_dir(&state.workspace_dir);
    let ca = WorkspaceCa::load_or_generate(&dir, CA_NAME).map_err(|e| e.to_string())?;
    Ok(ca_payload(&dir, &ca))
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum CaExportFormat {
    Pem,
    Der,
}

/// Write the public CA certificate to `path` (absolute; the folder must exist).
#[tauri::command]
pub(crate) fn export_proxy_ca(
    state: tauri::State<'_, Arc<DesktopState>>,
    path: String,
    format: CaExportFormat,
) -> Result<String, String> {
    let target = PathBuf::from(path.trim());
    if !target.is_absolute() {
        return Err("choose an absolute file path for the certificate".to_string());
    }
    if target.is_dir() {
        return Err(format!("{} is a folder; add a file name", target.display()));
    }
    if !target.parent().is_some_and(Path::is_dir) {
        return Err(format!("folder for {} does not exist", target.display()));
    }
    let dir = proxy_ca_dir(&state.workspace_dir);
    let ca = WorkspaceCa::load_or_generate(&dir, CA_NAME).map_err(|e| e.to_string())?;
    let format = match format {
        CaExportFormat::Pem => CaCertFormat::Pem,
        CaExportFormat::Der => CaCertFormat::Der,
    };
    ca.export_certificate(&target, format)
        .map_err(|e| e.to_string())?;
    Ok(target.display().to_string())
}

/// Show the CA certificate file in Finder (Explorer, or the file manager on Linux).
#[tauri::command]
pub(crate) fn reveal_proxy_ca(state: tauri::State<'_, Arc<DesktopState>>) -> Result<(), String> {
    let dir = proxy_ca_dir(&state.workspace_dir);
    WorkspaceCa::load_or_generate(&dir, CA_NAME).map_err(|e| e.to_string())?;
    let file = dir.join(CA_CERT_FILE);
    let mut command = if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open");
        c.arg("-R").arg(&file);
        c
    } else if cfg!(target_os = "windows") {
        let mut c = std::process::Command::new("explorer");
        c.arg(format!("/select,{}", file.display()));
        c
    } else {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(&dir);
        c
    };
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(drop)
        .map_err(|e| format!("could not show {}: {e}", file.display()))
}

#[derive(Debug, Serialize)]
pub(crate) struct RegeneratedCa {
    ca: ProxyCaPayload,
    /// Set when the running proxy was restarted to sign with the new CA.
    proxy: Option<ProxyLaunchResult>,
}

/// Replace the CA. Browsers, OS trust stores and an open testing browser keep trusting the old
/// certificate until the new one is imported or the browser is reopened.
#[tauri::command]
pub(crate) async fn regenerate_proxy_ca(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<RegeneratedCa, String> {
    let dir = proxy_ca_dir(&state.workspace_dir);
    let ca = WorkspaceCa::regenerate(&dir, CA_NAME).map_err(|e| e.to_string())?;
    let was_running = state.active_proxy.lock().await.is_some();
    let proxy = if was_running {
        Some(launch_proxy(&state, None).await?)
    } else {
        None
    };
    let payload = ca_payload(&dir, &ca);
    state.bus.publish(
        Actor::Operator,
        EventKind::AssetUpdated,
        format!(
            "Regenerated proxy CA (SHA-256 {}); clients must trust the new certificate",
            payload.fingerprint_sha256
        ),
    );
    Ok(RegeneratedCa { ca: payload, proxy })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, kind: UpstreamRuleKind, username: &str) -> UpstreamRuleSetting {
        UpstreamRuleSetting {
            id: id.to_string(),
            enabled: true,
            destination: "*.corp.test".to_string(),
            kind,
            proxy_host: "10.0.0.5".to_string(),
            proxy_port: 3128,
            username: username.to_string(),
        }
    }

    #[test]
    fn binding_beyond_loopback_needs_confirmation() {
        let wide = ListenerSettings {
            bind_address: "0.0.0.0".to_string(),
            ..ListenerSettings::default()
        };
        assert!(normalize_settings(wide.clone(), false).is_err());
        assert!(normalize_settings(wide, true).is_ok());
        assert!(normalize_settings(ListenerSettings::default(), false).is_ok());
        let bad_port = ListenerSettings {
            port: 0,
            ..ListenerSettings::default()
        };
        assert!(normalize_settings(bad_port, true).is_err());
    }

    #[test]
    fn saved_settings_json_never_holds_passwords() -> Result<(), String> {
        let settings = ListenerSettings {
            upstream_rules: vec![rule("r1", UpstreamRuleKind::Http, "alice")],
            ..ListenerSettings::default()
        };
        let passwords = BTreeMap::from([("r1".to_string(), "hunter2".to_string())]);
        let routing = build_routing(&settings, &passwords)?;
        assert!(routing.upstream_for("git.corp.test", 443).is_some());
        let json = serde_json::to_string(&settings).map_err(|e| e.to_string())?;
        assert!(!json.contains("hunter2"));
        Ok(())
    }

    #[test]
    fn invalid_patterns_are_rejected_and_disabled_rules_ignored() {
        let mut settings = ListenerSettings {
            tls_passthrough: vec!["bad host".to_string()],
            ..ListenerSettings::default()
        };
        assert!(build_routing(&settings, &BTreeMap::new()).is_err());
        settings.tls_passthrough = vec!["*.bank.test".to_string()];
        let mut off = rule("r2", UpstreamRuleKind::Socks5, "");
        off.enabled = false;
        settings.upstream_rules = vec![off];
        let routing = build_routing(&settings, &BTreeMap::new());
        assert!(
            routing.is_ok_and(|r| r.upstream_for("x.corp.test", 443).is_none()
                && r.is_tls_passthrough("www.bank.test", 443))
        );
    }

    #[test]
    fn invisible_tls_port_defaults_to_443_and_reaches_the_routing() -> Result<(), String> {
        let saved_before: ListenerSettings =
            serde_json::from_str(r#"{"bind_address":"127.0.0.1","port":8788}"#)
                .map_err(|e| e.to_string())?;
        assert_eq!(saved_before.invisible_tls_port, 443);
        let settings = ListenerSettings {
            invisible_tls_port: 8443,
            ..ListenerSettings::default()
        };
        assert_eq!(
            build_routing(&settings, &BTreeMap::new())?.invisible_tls_port,
            8443
        );
        let zero = ListenerSettings {
            invisible_tls_port: 0,
            ..ListenerSettings::default()
        };
        assert!(normalize_settings(zero, false).is_err());
        Ok(())
    }

    #[test]
    fn wildcard_bind_is_reached_through_loopback() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8788);
        assert_eq!(client_proxy_addr(addr), "127.0.0.1:8788");
    }
}
