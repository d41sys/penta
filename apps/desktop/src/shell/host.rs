//! The host calls the shell and Settings make beside the shared ones in `crate::host`: the
//! saved appearance, the testing browser, and the CA and listener details of Settings › Proxy.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use domain::{Actor, EventKind};
use plugins::{
    ExportedCaBundle, MobileInterceptWizard, MobileWizardConfig, ProxyEndpoint, WorkspaceCaSummary,
    export_mobile_ca_bundle, generate_mobile_intercept_wizard,
};
use proxy::{CaCertFormat, ListenerSettings, RunningProxy, WorkspaceCa};
use settings::profile::WorkspaceProfile;
use tokio::sync::Mutex;
use weft::Strings;

use crate::host::{Host, ProxySettings};
use crate::shell::browser::{
    self, BrowserPrefs, BrowserView, InstalledBrowser, ProfileMode, Start,
};

pub(crate) const TABS_KV: &str = "weft_tabs";
/// The last saved tab strip that named a pane this version does not have, as it was.
pub(crate) const UNREAD_TABS_KV: &str = "weft_tabs_unread";
const PROFILE_KV: &str = "weft_profile";
const FILES_PANEL_KV: &str = "weft_files_panel";
const CA_NAME: &str = "penta-desktop";
/// A browser that is already running takes a launch over and the new process exits at once.
const HANDOFF_WINDOW: Duration = Duration::from_secs(3);

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The running proxy's address and CA pin, starting it with `start` when it is stopped.
pub(super) async fn running_proxy(
    proxy: &Mutex<Option<RunningProxy>>,
    start: impl Future<Output = Result<String, String>>,
    words: &Strings,
) -> Result<(SocketAddr, String), String> {
    let running = async {
        proxy
            .lock()
            .await
            .as_ref()
            .map(|p| (p.addr, p.ca_spki_sha256.clone()))
    };
    if let Some(found) = running.await {
        return Ok(found);
    }
    start.await?;
    proxy
        .lock()
        .await
        .as_ref()
        .map(|p| (p.addr, p.ca_spki_sha256.clone()))
        .ok_or_else(|| words.get("shell.browser.proxy_stopped").to_string())
}

/// Start `chosen` with `args`. A browser of Penta's `own` profile is of no use without Penta's
/// proxy, so it gets a process group of its own, to be guarded so that it ends with Penta.
pub(super) fn spawn_browser(
    chosen: &InstalledBrowser,
    args: Vec<String>,
    own: bool,
    words: &Strings,
) -> Result<std::process::Child, String> {
    let mut command = std::process::Command::new(&chosen.path);
    #[cfg(unix)]
    if own {
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
    }
    #[cfg(not(unix))]
    let _ = own;
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| {
            words.format(
                "shell.browser.failed_to_start",
                &[("name", &chosen.name), ("e", &e)],
            )
        })
}

/// Whether `child` left at once: a browser already running with the same profile took the
/// launch over.
pub(super) async fn handed_off(child: &mut std::process::Child) -> Result<bool, String> {
    let started = Instant::now();
    while started.elapsed() < HANDOFF_WINDOW {
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(false)
}

/// Reap `child` whenever it exits, then run `gone`. The process group of the guard that
/// returns is ended then; a helper of its can be left running after it, and one that starts
/// the browser again, as after an update, is given the time to.
pub(super) fn reap(
    mut child: std::process::Child,
    gone: impl FnOnce() -> Option<policy::stop::Guard> + Send + 'static,
) {
    std::thread::spawn(move || {
        let _ = child.wait();
        if let Some(guard) = gone() {
            std::thread::sleep(Duration::from_secs(3));
            guard.end_group();
        }
    });
}

/// What a testing browser launch did (`TestingBrowserLaunch`).
#[derive(Debug, Clone)]
pub struct Launch {
    pub browser: String,
    pub proxy_addr: String,
}

/// Settings › Proxy: the saved listener and CA, the CA's fingerprint and how targets are reached.
#[derive(Debug, Clone)]
pub struct ProxyPage {
    pub settings: ProxySettings,
    /// SHA-256 of the CA certificate, colon-separated hex.
    pub fingerprint: String,
    /// The saved upstream proxies, client certificates, passthrough hosts and invisible port.
    pub saved: ListenerSettings,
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
        let words = crate::i18n::words();
        async move {
            tokio::task::spawn_blocking(move || browser::save_prefs(&dir, &prefs, &words))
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
        let words = crate::i18n::words();
        async move {
            let prefs = browser::load_prefs(&dir);
            let browsers = browser::installed_browsers(browser::home().as_deref());
            let chosen = browser::pick(&browsers, &prefs.browser, &words)?.clone();
            let (user_data_dir, profile_directory) = match prefs.profile_mode {
                ProfileMode::Isolated => (dir.join("browser-profile"), None),
                ProfileMode::Personal => {
                    let data = chosen.user_data_dir.clone().ok_or_else(|| {
                        words.format(
                            "shell.browser.no_own_profile_pick",
                            &[("name", &chosen.name)],
                        )
                    })?;
                    if chosen.running {
                        return Err(browser::already_running(&chosen.name, &words));
                    }
                    let profile = if prefs.profile_directory.is_empty() {
                        "Default".to_string()
                    } else {
                        prefs.profile_directory.clone()
                    };
                    (PathBuf::from(data), Some(profile))
                }
            };
            let (addr, spki) = running_proxy(&proxy, start, &words).await?;
            // A proxy on every interface is reached through loopback from this machine.
            let client = if addr.ip().is_unspecified() {
                std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), addr.port())
            } else {
                addr
            };
            let proxy_addr = client.to_string();
            std::fs::create_dir_all(&user_data_dir).map_err(|e| e.to_string())?;
            // The operator's own browser is left to them when Penta stops.
            let own = profile_directory.is_none();
            let args = browser::launch_args(
                &proxy_addr,
                &spki,
                &user_data_dir,
                profile_directory.as_deref(),
                Start::Page(&url),
            );
            let mut child = spawn_browser(&chosen, args, own, &words)?;
            if !own && handed_off(&mut child).await? {
                return Err(browser::already_running(&chosen.name, &words));
            }
            // One of Penta's own ends when Penta stops.
            let guard = own.then(|| policy::stop::guard_group(Some(child.id()), None));
            reap(child, move || guard);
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

    /// Settings › Proxy: [`Host::proxy_settings`], the CA fingerprint and the saved routing.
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
                let saved = ListenerSettings::load(&store)?;
                let mobile =
                    mobile_wizard(&settings, &workspace_dir).map(|(wizard, _)| Box::new(wizard));
                Ok(ProxyPage {
                    fingerprint: ca.fingerprint_sha256(),
                    settings,
                    saved,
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
                proxy::LISTENER_SETTINGS_KEY,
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
