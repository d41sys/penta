//! The host calls the shell and Settings make beside the shared ones in `crate::host`: the
//! saved appearance, the testing browser, and the CA and listener details of Settings › Proxy.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use penta_core::{Actor, EventKind};
use penta_proxy::{CaCertFormat, WorkspaceCa};
use serde::Deserialize;

use crate::host::{Host, ProxySettings};
use crate::shell::browser::{self, BrowserPrefs, BrowserView, ProfileMode};

const APPEARANCE_KV: &str = "weft_appearance";
pub(crate) const TABS_KV: &str = "weft_tabs";
const FILES_PANEL_KV: &str = "weft_files_panel";
const LISTENER_KV: &str = "proxy_listener_json";
const CA_NAME: &str = "penta-desktop";
/// A browser that is already running takes a launch over and the new process exits at once.
const HANDOFF_WINDOW: Duration = Duration::from_secs(3);

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// What a testing browser launch did (`TestingBrowserLaunch`).
#[derive(Debug, Clone)]
pub struct Launch {
    pub browser: String,
    pub proxy_addr: String,
}

/// The listener fields this front end shows read-only under Advanced: it cannot apply them, and
/// [`Host::start_proxy`] refuses to start while any differs from the default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Advanced {
    pub tls_passthrough: Vec<String>,
    pub invisible_tls_port: u16,
    pub verify_upstream_tls: bool,
    /// One line per upstream rule: `on  *.corp → http://proxy:3128`.
    pub upstream_rules: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SavedRule {
    enabled: bool,
    destination: String,
    kind: String,
    proxy_host: String,
    proxy_port: u16,
}

#[derive(Deserialize)]
#[serde(default)]
struct SavedListener {
    tls_passthrough: Vec<String>,
    upstream_rules: Vec<SavedRule>,
    verify_upstream_tls: bool,
    invisible_tls_port: u16,
}

impl Default for SavedListener {
    fn default() -> Self {
        SavedListener {
            tls_passthrough: Vec::new(),
            upstream_rules: Vec::new(),
            verify_upstream_tls: false,
            invisible_tls_port: 443,
        }
    }
}

/// Settings › Proxy: the saved listener and CA, the CA's fingerprint and the advanced fields.
#[derive(Debug, Clone)]
pub struct ProxyPage {
    pub settings: ProxySettings,
    /// SHA-256 of the CA certificate, colon-separated hex.
    pub fingerprint: String,
    pub advanced: Advanced,
}

impl Host {
    /// The saved Appearance JSON, read once while the window is set up.
    pub fn saved_appearance(&self) -> Option<String> {
        self.store.get_kv(APPEARANCE_KV).ok().flatten()
    }

    pub fn save_appearance(
        &self,
        raw: String,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .set_kv(APPEARANCE_KV, &raw, now_ms())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// The saved tab strip, read once while the window is set up.
    pub fn saved_tabs(&self) -> Option<String> {
        self.store.get_kv(TABS_KV).ok().flatten()
    }

    /// The files panel as saved: whether it is open and how wide, `open,width`.
    pub fn saved_files_panel(&self) -> Option<(bool, f32)> {
        let raw = self.store.get_kv(FILES_PANEL_KV).ok().flatten()?;
        let (open, w) = raw.split_once(',')?;
        Some((open.parse().ok()?, w.parse().ok()?))
    }

    pub fn save_files_panel(&self, open: bool, w: f32) -> Result<(), String> {
        self.store
            .set_kv(FILES_PANEL_KV, &format!("{open},{w}"), now_ms())
            .map_err(|e| e.to_string())
    }

    pub fn save_tabs(
        &self,
        raw: String,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .set_kv(TABS_KV, &raw, now_ms())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// The installed browsers and the saved choice (`list_testing_browsers`).
    pub fn testing_browsers(
        &self,
    ) -> impl Future<Output = Result<BrowserView, String>> + Send + 'static {
        let dir = self.workspace_dir.clone();
        async move {
            tokio::task::spawn_blocking(move || BrowserView {
                prefs: browser::load_prefs(&dir),
                browsers: browser::installed_browsers(browser::home().as_deref()),
            })
            .await
            .map_err(|e| e.to_string())
        }
    }

    pub fn save_testing_browser_prefs(
        &self,
        prefs: BrowserPrefs,
    ) -> impl Future<Output = Result<BrowserView, String>> + Send + 'static {
        let dir = self.workspace_dir.clone();
        async move {
            tokio::task::spawn_blocking(move || browser::save_prefs(&dir, &prefs))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    /// Start the chosen browser through the proxy with the CA pinned, starting the proxy first
    /// (through [`Host::start_proxy`]'s checks) when it is stopped (`open_testing_browser`).
    pub fn open_testing_browser(
        &self,
    ) -> impl Future<Output = Result<Launch, String>> + Send + 'static {
        self.open_testing_browser_url("about:blank".to_string())
    }

    /// Start the chosen testing browser directly on `url` (used by PoC & Scans).
    pub fn open_testing_browser_url(
        &self,
        url: String,
    ) -> impl Future<Output = Result<Launch, String>> + Send + 'static {
        let dir = self.workspace_dir.clone();
        let proxy = Arc::clone(&self.proxy);
        let bus = self.bus.clone();
        let start = self.start_proxy();
        async move {
            let prefs = browser::load_prefs(&dir);
            let browsers = browser::installed_browsers(browser::home().as_deref());
            let chosen = browser::pick(&browsers, &prefs.browser)?.clone();
            let (user_data_dir, profile_directory) = match prefs.profile_mode {
                ProfileMode::Isolated => (dir.join("browser-profile"), None),
                ProfileMode::Personal => {
                    let data = chosen.user_data_dir.clone().ok_or_else(|| {
                        format!(
                            "{} has no browser profile of its own; pick another browser or the isolated profile in Settings › Proxy.",
                            chosen.name
                        )
                    })?;
                    if chosen.running {
                        return Err(browser::already_running(&chosen.name));
                    }
                    let profile = if prefs.profile_directory.is_empty() {
                        "Default".to_string()
                    } else {
                        prefs.profile_directory.clone()
                    };
                    (PathBuf::from(data), Some(profile))
                }
            };
            let running = proxy
                .lock()
                .await
                .as_ref()
                .map(|p| (p.addr, p.ca_spki_sha256.clone()));
            let (addr, spki) = match running {
                Some(found) => found,
                None => {
                    start.await?;
                    proxy
                        .lock()
                        .await
                        .as_ref()
                        .map(|p| (p.addr, p.ca_spki_sha256.clone()))
                        .ok_or("the proxy stopped before the browser opened")?
                }
            };
            // A proxy on every interface is reached through loopback from this machine.
            let client = if addr.ip().is_unspecified() {
                std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), addr.port())
            } else {
                addr
            };
            let proxy_addr = client.to_string();
            std::fs::create_dir_all(&user_data_dir).map_err(|e| e.to_string())?;
            let mut child = std::process::Command::new(&chosen.path)
                .args(browser::launch_args(
                    &proxy_addr,
                    &spki,
                    &user_data_dir,
                    profile_directory.as_deref(),
                    &url,
                ))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map_err(|e| format!("failed to start {}: {e}", chosen.name))?;
            if profile_directory.is_some() {
                let started = Instant::now();
                while started.elapsed() < HANDOFF_WINDOW {
                    if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                        return Err(browser::already_running(&chosen.name));
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            // Reap the browser whenever it exits.
            std::thread::spawn(move || child.wait());
            bus.publish(
                Actor::Operator,
                EventKind::AssetUpdated,
                format!("Opened {} through proxy {proxy_addr}", chosen.name),
            );
            Ok(Launch {
                browser: chosen.name,
                proxy_addr,
            })
        }
    }

    /// Settings › Proxy: [`Host::proxy_settings`], the CA fingerprint and the advanced fields.
    pub fn proxy_page(&self) -> impl Future<Output = Result<ProxyPage, String>> + Send + 'static {
        let settings = self.proxy_settings();
        let store = self.store.clone();
        async move {
            let settings = settings.await?;
            let ca_dir = settings.ca_dir.clone();
            tokio::task::spawn_blocking(move || {
                let ca =
                    WorkspaceCa::load_or_generate(&ca_dir, CA_NAME).map_err(|e| e.to_string())?;
                let saved: SavedListener =
                    match store.get_kv(LISTENER_KV).map_err(|e| e.to_string())? {
                        Some(raw) => serde_json::from_str(&raw).unwrap_or_default(),
                        None => SavedListener::default(),
                    };
                let advanced = Advanced {
                    tls_passthrough: saved.tls_passthrough,
                    invisible_tls_port: saved.invisible_tls_port,
                    verify_upstream_tls: saved.verify_upstream_tls,
                    upstream_rules: saved
                        .upstream_rules
                        .iter()
                        .map(|r| {
                            let state = if r.enabled { "on " } else { "off" };
                            let hop = if r.kind.is_empty() || r.kind == "direct" {
                                "direct".to_string()
                            } else {
                                format!("{}://{}:{}", r.kind, r.proxy_host, r.proxy_port)
                            };
                            format!("{state}  {} → {hop}", r.destination)
                        })
                        .collect(),
                };
                Ok(ProxyPage {
                    fingerprint: ca.fingerprint_sha256(),
                    settings,
                    advanced,
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Write the CA's public certificate to `path` (Advanced › Export CA).
    pub fn export_ca(
        &self,
        path: PathBuf,
        der: bool,
    ) -> impl Future<Output = Result<PathBuf, String>> + Send + 'static {
        let settings = self.proxy_settings();
        async move {
            let ca_dir = settings.await?.ca_dir;
            tokio::task::spawn_blocking(move || {
                let ca =
                    WorkspaceCa::load_or_generate(&ca_dir, CA_NAME).map_err(|e| e.to_string())?;
                let format = if der {
                    CaCertFormat::Der
                } else {
                    CaCertFormat::Pem
                };
                ca.export_certificate(&path, format)
                    .map_err(|e| e.to_string())?;
                Ok(path)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}
