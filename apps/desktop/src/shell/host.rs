//! The host calls the shell and Settings make beside the shared ones in `crate::host`: the
//! saved appearance, the testing browser, and the CA and listener details of Settings › Proxy.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use domain::{Actor, EventKind};
use plugins::{
    ExportedCaBundle, MobileInterceptWizard, MobileWizardConfig, ProxyEndpoint, WorkspaceCaSummary,
    export_mobile_ca_bundle, generate_mobile_intercept_wizard,
};
use proxy::{CaCertFormat, WorkspaceCa};
use serde::Deserialize;
use settings::profile::WorkspaceProfile;

use crate::host::{Host, ProxySettings};
use crate::shell::browser::{self, BrowserPrefs, BrowserView, ProfileMode};

pub(crate) const TABS_KV: &str = "weft_tabs";
/// The last saved tab strip that named a pane this version does not have, as it was.
pub(crate) const UNREAD_TABS_KV: &str = "weft_tabs_unread";
const PROFILE_KV: &str = "weft_profile";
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
    /// The Android and iOS trust steps, or why they cannot be written.
    pub mobile: Result<Box<MobileInterceptWizard>, String>,
}

/// The mobile wizard for the CA in `settings` and the listener saved there.
fn mobile_wizard(
    settings: &ProxySettings,
    workspace_dir: &std::path::Path,
) -> Result<(MobileInterceptWizard, WorkspaceCaSummary), String> {
    let ca = WorkspaceCaSummary::from_pem(&settings.ca_pem).map_err(|e| e.to_string())?;
    let wizard = generate_mobile_intercept_wizard(&MobileWizardConfig {
        // It names the iOS profile, which the steps call by this name.
        workspace_name: "Penta".to_string(),
        // A workspace may hold an address the proxy no longer accepts, such as `0.0.0.0`.
        proxy: ProxyEndpoint::new(
            if settings
                .bind_address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
            {
                &settings.bind_address
            } else {
                "127.0.0.1"
            },
            settings.port,
        )
        .map_err(|e| e.to_string())?,
        ca: ca.clone(),
        playwright_user_data_dir: workspace_dir.join("browser-profile"),
        playwright_target_url: None,
        playwright_headless: false,
    })
    .map_err(|e| e.to_string())?;
    Ok((wizard, ca))
}

impl Host {
    /// The saved tab strip, read once while the window is set up.
    pub fn saved_tabs(&self) -> Option<String> {
        self.store.get_kv(TABS_KV).ok().flatten()
    }

    /// The workspace's profile. The first time it is asked, a workspace with saved tabs (from
    /// before profiles) is given All and keeps everything listed; any other is new and is given
    /// WebApi. A saved name this version does not know reads as All and is left as it is.
    pub fn profile(&self) -> Result<WorkspaceProfile, String> {
        let get = |key| self.store.get_kv(key).map_err(|e| e.to_string());
        if let Some(saved) = get(PROFILE_KV)? {
            return Ok(WorkspaceProfile::from_id(&saved).unwrap_or(WorkspaceProfile::All));
        }
        let profile = match get(TABS_KV)? {
            Some(_) => WorkspaceProfile::All,
            None => WorkspaceProfile::WebApi,
        };
        self.save_profile(profile)?;
        Ok(profile)
    }

    pub fn save_profile(&self, profile: WorkspaceProfile) -> Result<(), String> {
        self.store
            .set_kv(PROFILE_KV, profile.id(), now_ms())
            .map_err(|e| e.to_string())
    }

    /// Keep `raw` beside the tab strip, which is about to be written without what did not read.
    pub fn keep_unread_tabs(&self, raw: &str) -> Result<(), String> {
        self.store
            .set_kv(UNREAD_TABS_KV, raw, now_ms())
            .map_err(|e| e.to_string())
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
        let workspace_dir = self.workspace_dir.clone();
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
                let mobile =
                    mobile_wizard(&settings, &workspace_dir).map(|(wizard, _)| Box::new(wizard));
                Ok(ProxyPage {
                    fingerprint: ca.fingerprint_sha256(),
                    settings,
                    advanced,
                    mobile,
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Write what a phone needs into the folder `dir`: the certificate (DER and PEM), an iOS
    /// profile and an Android network security config.
    pub fn export_mobile_ca(
        &self,
        dir: PathBuf,
    ) -> impl Future<Output = Result<ExportedCaBundle, String>> + Send + 'static {
        let settings = self.proxy_settings();
        let workspace_dir = self.workspace_dir.clone();
        async move {
            let settings = settings.await?;
            tokio::task::spawn_blocking(move || {
                let (wizard, ca) = mobile_wizard(&settings, &workspace_dir)?;
                export_mobile_ca_bundle(&dir, &wizard, &ca).map_err(|e| e.to_string())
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use crate::host::Host;

    /// What the guide shows and exports is this workspace's CA and listener.
    #[tokio::test]
    async fn the_phone_guide_and_files_are_for_this_workspace_ca_and_listener() {
        let dir = std::env::temp_dir().join(format!("penta-ca-guide-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out = dir.join("phone");
        std::fs::create_dir_all(&out).unwrap();
        let folder = dir.clone();
        let host = tokio::task::spawn_blocking(move || Host::open(&folder))
            .await
            .unwrap()
            .unwrap();
        host.save_listener("127.0.0.1".to_string(), 9911)
            .await
            .unwrap();
        let page = host.proxy_page().await.unwrap();
        let wizard = page.mobile.unwrap();
        assert!(wizard.android.adb_reverse_command.contains("tcp:9911"));
        assert_eq!(wizard.ca_sha256_colon, page.fingerprint);

        // The open panel hands over a real path; the temporary folder here is behind a link.
        let exported = host
            .export_mobile_ca(out.canonicalize().unwrap())
            .await
            .unwrap();
        let ca =
            proxy::WorkspaceCa::load_or_generate(&page.settings.ca_dir, "penta-desktop").unwrap();
        assert_eq!(
            std::fs::read(&exported.der_path).unwrap(),
            ca.download("/cert").body
        );
        for path in [
            &exported.pem_path,
            &exported.mobileconfig_path,
            &exported.android_network_security_config_path,
        ] {
            let text = std::fs::read_to_string(path).unwrap();
            assert!(!text.contains("PRIVATE KEY"), "{}", path.display());
        }
        // An address saved when other interfaces could be chosen is not one to give a phone.
        host.store
            .set_kv(
                super::LISTENER_KV,
                r#"{"bind_address":"0.0.0.0","port":9912}"#,
                1,
            )
            .unwrap();
        let wizard = host.proxy_page().await.unwrap().mobile.unwrap();
        assert_eq!(wizard.android.wifi_proxy_host, "127.0.0.1");
        assert_eq!(wizard.ios.wifi_proxy_host, "127.0.0.1");
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
