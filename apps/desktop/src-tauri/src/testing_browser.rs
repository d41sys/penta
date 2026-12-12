//! The testing browser: a Chromium-family browser started with the recording proxy and the
//! Penta CA pinned. The operator picks which installed browser, and whether it runs in Penta's
//! isolated profile or in their own browser profile (cookies, logins, extensions).
//!
//! Flags reach Chromium only when it starts: a browser already running with the same profile
//! takes the launch over and opens a plain window that bypasses the proxy, so the real-profile
//! mode refuses to launch while that browser runs.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use penta_core::{Actor, EventKind};
use serde::{Deserialize, Serialize};

use crate::proxy_cmds::write_owner_only;
use crate::{DesktopState, desktop_config_path, proxy_browser_flags, running_proxy};

const PREFS_FILE: &str = "testing-browser.json";
/// A browser that hands its launch to an instance already running exits within this time.
const HANDOFF_WINDOW: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProfileMode {
    /// A profile Penta keeps under the workspace: nothing of the operator's browsing leaks in.
    #[default]
    Isolated,
    /// The browser's own profile: the operator's logins and extensions.
    Personal,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct BrowserPrefs {
    /// Browser id from [`installed_browsers`]; empty picks the first installed.
    browser: String,
    profile_mode: ProfileMode,
    /// Profile folder inside the browser's user data (`Default`, `Profile 1`); empty = `Default`.
    profile_directory: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BrowserProfile {
    directory: String,
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct InstalledBrowser {
    id: String,
    name: String,
    path: String,
    /// Chrome for Testing and Chromium builds: no auto-update, no sign-in or sync prompts.
    for_testing: bool,
    /// Where the browser keeps its own profiles; `None` for testing builds, which have none.
    user_data_dir: Option<String>,
    profiles: Vec<BrowserProfile>,
    /// The browser holds its own profile open right now.
    running: bool,
}

struct Candidate {
    id: String,
    name: String,
    path: PathBuf,
    for_testing: bool,
    user_data_dir: Option<PathBuf>,
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn candidate(
    id: &str,
    name: &str,
    path: PathBuf,
    for_testing: bool,
    user_data_dir: Option<PathBuf>,
) -> Candidate {
    Candidate {
        id: id.to_string(),
        name: name.to_string(),
        path,
        for_testing,
        user_data_dir,
    }
}

/// Chrome for Testing builds Playwright and Puppeteer download, newest first.
fn chrome_for_testing_builds(home: &Path) -> Vec<PathBuf> {
    let app = if cfg!(target_os = "macos") {
        "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"
    } else if cfg!(windows) {
        "chrome.exe"
    } else {
        "chrome"
    };
    let roots = [
        home.join("Library/Caches/ms-playwright"),
        home.join(".cache/ms-playwright"),
        home.join("AppData/Local/ms-playwright"),
        home.join(".cache/puppeteer/chrome"),
    ];
    let mut found = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        let mut builds: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    // Playwright: `chromium-<rev>`; Puppeteer: `<platform>-<version>`.
                    n.starts_with("chromium-")
                        || ["mac", "linux", "win"].iter().any(|os| n.starts_with(os))
                })
            })
            .collect();
        builds.sort_by_cached_key(|p| build_version(p));
        for build in builds.into_iter().rev() {
            let Ok(platforms) = std::fs::read_dir(&build) else {
                continue;
            };
            found.extend(
                platforms
                    .filter_map(Result::ok)
                    .map(|e| e.path().join(app))
                    .filter(|p| p.is_file()),
            );
        }
    }
    found
}

/// Numeric version of a build directory (`chromium-1248` → [1248], `mac_arm-131.0.6778.85` →
/// [131, 0, 6778, 85]), so `chromium-999` sorts before `chromium-1100`.
fn build_version(build: &Path) -> Vec<u64> {
    build
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.rsplit_once('-'))
        .map(|(_, version)| {
            version
                .split('.')
                .map(|part| part.parse().unwrap_or(0))
                .collect()
        })
        .unwrap_or_default()
}

/// Every Chromium-family browser this machine may have, testing builds first.
fn candidates(home: Option<&Path>) -> Vec<Candidate> {
    let mut out = Vec::new();
    if let Some(home) = home {
        out.extend(
            chrome_for_testing_builds(home)
                .into_iter()
                .take(1)
                .map(|p| candidate("chrome_for_testing", "Chrome for Testing", p, true, None)),
        );
    }
    if cfg!(target_os = "macos") {
        let support = home.map(|h| h.join("Library/Application Support"));
        let apps: [(&str, &str, &str, bool, Option<&str>); 6] = [
            (
                "chrome_for_testing_app",
                "Chrome for Testing",
                "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
                true,
                None,
            ),
            (
                "chromium",
                "Chromium",
                "Chromium.app/Contents/MacOS/Chromium",
                true,
                Some("Chromium"),
            ),
            (
                "chrome",
                "Google Chrome",
                "Google Chrome.app/Contents/MacOS/Google Chrome",
                false,
                Some("Google/Chrome"),
            ),
            (
                "chrome_canary",
                "Chrome Canary",
                "Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
                false,
                Some("Google/Chrome Canary"),
            ),
            (
                "edge",
                "Microsoft Edge",
                "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                false,
                Some("Microsoft Edge"),
            ),
            (
                "brave",
                "Brave",
                "Brave Browser.app/Contents/MacOS/Brave Browser",
                false,
                Some("BraveSoftware/Brave-Browser"),
            ),
        ];
        let mut roots = vec![PathBuf::from("/Applications")];
        if let Some(home) = home {
            roots.push(home.join("Applications"));
            // Open Suite's pinned Chromium snapshot.
            out.push(candidate(
                "opensuite_chromium",
                "Chromium (Open Suite)",
                home.join(
                    ".opensuite/bundled/browser/chrome-mac/Chromium.app/Contents/MacOS/Chromium",
                ),
                true,
                None,
            ));
        }
        for (id, name, rel, for_testing, data) in apps {
            for root in &roots {
                out.push(candidate(
                    id,
                    name,
                    root.join(rel),
                    for_testing,
                    data.and_then(|d| support.as_ref().map(|s| s.join(d))),
                ));
            }
        }
    } else if cfg!(windows) {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let apps = [
            (
                "chromium",
                "Chromium",
                r"Chromium\Application\chrome.exe",
                true,
                r"Chromium\User Data",
            ),
            (
                "chrome",
                "Google Chrome",
                r"Google\Chrome\Application\chrome.exe",
                false,
                r"Google\Chrome\User Data",
            ),
            (
                "edge",
                "Microsoft Edge",
                r"Microsoft\Edge\Application\msedge.exe",
                false,
                r"Microsoft\Edge\User Data",
            ),
            (
                "brave",
                "Brave",
                r"BraveSoftware\Brave-Browser\Application\brave.exe",
                false,
                r"BraveSoftware\Brave-Browser\User Data",
            ),
        ];
        for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            let Some(root) = std::env::var_os(var).map(PathBuf::from) else {
                continue;
            };
            for (id, name, rel, for_testing, data) in apps {
                out.push(candidate(
                    id,
                    name,
                    root.join(rel),
                    for_testing,
                    local.as_ref().map(|l| l.join(data)),
                ));
            }
        }
    } else {
        let config = home.map(|h| h.join(".config"));
        let apps = [
            ("chromium", "Chromium", "chromium", true, "chromium"),
            ("chromium", "Chromium", "chromium-browser", true, "chromium"),
            (
                "chrome",
                "Google Chrome",
                "google-chrome",
                false,
                "google-chrome",
            ),
            (
                "chrome",
                "Google Chrome",
                "google-chrome-stable",
                false,
                "google-chrome",
            ),
            (
                "edge",
                "Microsoft Edge",
                "microsoft-edge",
                false,
                "microsoft-edge",
            ),
            (
                "brave",
                "Brave",
                "brave-browser",
                false,
                "BraveSoftware/Brave-Browser",
            ),
        ];
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                for (id, name, bin, for_testing, data) in apps {
                    out.push(candidate(
                        id,
                        name,
                        dir.join(bin),
                        for_testing,
                        config.as_ref().map(|c| c.join(data)),
                    ));
                }
            }
        }
    }
    out
}

/// Profiles listed in a user-data folder's `Local State`, `Default` when it has none yet.
fn read_profiles(user_data_dir: &Path) -> Vec<BrowserProfile> {
    let profiles: Vec<BrowserProfile> = std::fs::read(user_data_dir.join("Local State"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|state| state.pointer("/profile/info_cache").cloned())
        .and_then(|cache| cache.as_object().cloned())
        .map(|cache| {
            let mut list: Vec<BrowserProfile> = cache
                .into_iter()
                .map(|(directory, info)| BrowserProfile {
                    name: info
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(&directory)
                        .to_string(),
                    directory,
                })
                .collect();
            list.sort_by(|a, b| a.directory.cmp(&b.directory));
            list
        })
        .unwrap_or_default();
    if profiles.is_empty() {
        vec![BrowserProfile {
            directory: "Default".to_string(),
            name: "Default".to_string(),
        }]
    } else {
        profiles
    }
}

/// Chromium holds `SingletonLock` (Windows: `lockfile`) in its user data while it runs.
fn profile_in_use(user_data_dir: &Path) -> bool {
    std::fs::symlink_metadata(user_data_dir.join("SingletonLock")).is_ok()
        || (cfg!(windows) && user_data_dir.join("lockfile").exists())
}

fn installed_browsers(home: Option<&Path>) -> Vec<InstalledBrowser> {
    let mut seen = std::collections::BTreeSet::new();
    candidates(home)
        .into_iter()
        .filter(|c| c.path.is_file() && seen.insert(c.name.clone()))
        .map(|c| {
            let data = c.user_data_dir;
            InstalledBrowser {
                profiles: data.as_deref().map(read_profiles).unwrap_or_default(),
                running: data.as_deref().is_some_and(profile_in_use),
                user_data_dir: data.map(|d| d.display().to_string()),
                id: c.id,
                name: c.name,
                path: c.path.display().to_string(),
                for_testing: c.for_testing,
            }
        })
        .collect()
}

fn prefs_path(state: &DesktopState) -> PathBuf {
    desktop_config_path().map_or_else(
        || state.workspace_dir.join(PREFS_FILE),
        |config| config.with_file_name(PREFS_FILE),
    )
}

fn load_prefs(state: &DesktopState) -> BrowserPrefs {
    std::fs::read(prefs_path(state))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

#[derive(Debug, Serialize)]
pub(crate) struct TestingBrowserView {
    prefs: BrowserPrefs,
    browsers: Vec<InstalledBrowser>,
}

#[tauri::command]
pub(crate) fn list_testing_browsers(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> TestingBrowserView {
    TestingBrowserView {
        prefs: load_prefs(&state),
        browsers: installed_browsers(home().as_deref()),
    }
}

#[tauri::command]
pub(crate) fn save_testing_browser_prefs(
    state: tauri::State<'_, Arc<DesktopState>>,
    prefs: BrowserPrefs,
) -> Result<TestingBrowserView, String> {
    let browsers = installed_browsers(home().as_deref());
    if prefs.profile_mode == ProfileMode::Personal {
        let chosen = pick(&browsers, &prefs.browser)?;
        if chosen.user_data_dir.is_none() {
            return Err(format!(
                "{} has no browser profile of its own; use the isolated testing profile.",
                chosen.name
            ));
        }
    }
    let path = prefs_path(&state);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    write_owner_only(
        &path,
        &serde_json::to_vec_pretty(&prefs).map_err(|e| e.to_string())?,
    )?;
    Ok(TestingBrowserView { prefs, browsers })
}

fn pick<'a>(browsers: &'a [InstalledBrowser], id: &str) -> Result<&'a InstalledBrowser, String> {
    if id.is_empty() {
        return browsers.first().ok_or_else(|| {
            "No Chrome, Chromium, Edge or Brave installation found. Install one, or point another browser at the proxy and import the CA certificate.".to_string()
        });
    }
    browsers
        .iter()
        .find(|b| b.id == id)
        .ok_or_else(|| format!("The browser chosen in Settings ({id}) is no longer installed."))
}

/// Chromium arguments for a launch through the proxy at `proxy_addr`.
///
/// The isolated profile also quiets the browser's own background traffic so it stays out of
/// History; the operator's own profile is left as they use it.
fn testing_browser_args(
    proxy_addr: &str,
    ca_spki_sha256: &str,
    user_data_dir: &Path,
    profile_directory: Option<&str>,
    start_url: &str,
) -> Vec<String> {
    // The CA pin is honoured only with an explicit `--user-data-dir`, even for the real one.
    let mut args = vec![format!("--user-data-dir={}", user_data_dir.display())];
    if let Some(dir) = profile_directory {
        args.push(format!("--profile-directory={dir}"));
    }
    args.extend(proxy_browser_flags(proxy_addr, ca_spki_sha256));
    // Without it Chrome shows "unsupported command-line flag ... stability and security will
    // suffer" for the CA pin; `--test-type` skips its startup warning bars.
    args.extend(
        [
            "--no-first-run",
            "--no-default-browser-check",
            "--test-type",
        ]
        .map(str::to_string),
    );
    if profile_directory.is_none() {
        args.extend(
            [
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
            ]
            .map(str::to_string),
        );
    }
    args.push(start_url.to_string());
    args
}

#[derive(Debug, Serialize)]
pub struct TestingBrowserLaunch {
    pub browser: String,
    pub proxy_addr: String,
    pub profile_dir: String,
}

#[tauri::command]
pub(crate) async fn open_testing_browser(
    state: tauri::State<'_, Arc<DesktopState>>,
    start_url: Option<String>,
) -> Result<TestingBrowserLaunch, String> {
    let prefs = load_prefs(&state);
    let browsers = installed_browsers(home().as_deref());
    let browser = pick(&browsers, &prefs.browser)?.clone();
    let (user_data_dir, profile_directory) = match prefs.profile_mode {
        ProfileMode::Isolated => (state.workspace_dir.join("browser-profile"), None),
        ProfileMode::Personal => {
            let dir = browser.user_data_dir.clone().ok_or_else(|| {
                format!(
                    "{} has no browser profile of its own; pick another browser or the isolated profile in Settings › Proxy.",
                    browser.name
                )
            })?;
            if browser.running {
                return Err(already_running(&browser.name));
            }
            let profile = if prefs.profile_directory.is_empty() {
                "Default".to_string()
            } else {
                prefs.profile_directory.clone()
            };
            (PathBuf::from(dir), Some(profile))
        }
    };
    let (proxy_addr, spki) = running_proxy(&state).await?;
    let start_url = start_url
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .unwrap_or_else(|| "about:blank".to_string());
    std::fs::create_dir_all(&user_data_dir).map_err(|e| e.to_string())?;
    let mut child = std::process::Command::new(&browser.path)
        .args(testing_browser_args(
            &proxy_addr,
            &spki,
            &user_data_dir,
            profile_directory.as_deref(),
            &start_url,
        ))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to start {}: {e}", browser.name))?;

    if profile_directory.is_some() {
        // A running instance takes the launch over and this process exits at once, leaving a
        // window without the proxy.
        let started = Instant::now();
        while started.elapsed() < HANDOFF_WINDOW {
            if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                return Err(already_running(&browser.name));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    // Reap the browser whenever it exits.
    std::thread::spawn(move || child.wait());

    state.bus.publish(
        Actor::Operator,
        EventKind::AssetUpdated,
        format!("Opened {} through proxy {proxy_addr}", browser.name),
    );
    Ok(TestingBrowserLaunch {
        browser: browser.name,
        proxy_addr,
        profile_dir: user_data_dir.display().to_string(),
    })
}

fn already_running(name: &str) -> String {
    format!(
        "{name} is already running. Quit it completely (⌘Q) and open the testing browser again: a running {name} ignores the proxy settings."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_profile_keeps_the_browser_as_used_and_isolated_quiets_it() {
        let isolated = testing_browser_args(
            "127.0.0.1:8788",
            "spki",
            Path::new("/ws/browser-profile"),
            None,
            "http://127.0.0.1:3000",
        );
        assert!(isolated.contains(&"--user-data-dir=/ws/browser-profile".to_string()));
        assert!(isolated.contains(&"--disable-sync".to_string()));
        assert!(isolated.contains(&"--proxy-server=http://127.0.0.1:8788".to_string()));
        assert_eq!(
            isolated.last().map(String::as_str),
            Some("http://127.0.0.1:3000")
        );

        let personal = testing_browser_args(
            "127.0.0.1:8788",
            "spki",
            Path::new("/home/me/chrome"),
            Some("Profile 1"),
            "about:blank",
        );
        assert!(personal.contains(&"--user-data-dir=/home/me/chrome".to_string()));
        assert!(personal.contains(&"--profile-directory=Profile 1".to_string()));
        assert!(personal.contains(&"--ignore-certificate-errors-spki-list=spki".to_string()));
        assert!(!personal.contains(&"--disable-sync".to_string()));
    }

    #[test]
    fn profiles_come_from_local_state_and_the_lock_marks_a_running_browser()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        assert_eq!(read_profiles(dir.path())[0].directory, "Default");
        std::fs::write(
            dir.path().join("Local State"),
            r#"{"profile":{"info_cache":{"Profile 1":{"name":"Work"},"Default":{"name":"Me"}}}}"#,
        )?;
        let profiles = read_profiles(dir.path());
        assert_eq!(
            profiles,
            [
                BrowserProfile {
                    directory: "Default".into(),
                    name: "Me".into()
                },
                BrowserProfile {
                    directory: "Profile 1".into(),
                    name: "Work".into()
                },
            ]
        );
        assert!(!profile_in_use(dir.path()));
        #[cfg(unix)]
        std::os::unix::fs::symlink("host-123", dir.path().join("SingletonLock"))?;
        #[cfg(unix)]
        assert!(profile_in_use(dir.path()));
        Ok(())
    }

    #[test]
    fn chrome_for_testing_from_playwright_is_found_newest_first()
    -> Result<(), Box<dyn std::error::Error>> {
        let home = tempfile::tempdir()?;
        let app = if cfg!(target_os = "macos") {
            "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"
        } else if cfg!(windows) {
            "chrome.exe"
        } else {
            "chrome"
        };
        let cache = if cfg!(target_os = "macos") {
            "Library/Caches/ms-playwright"
        } else {
            ".cache/ms-playwright"
        };
        for build in [
            "chromium-999",
            "chromium-1100",
            "chromium-1248",
            "chromium-980",
            "chromium_headless_shell-1248",
        ] {
            let bin = home
                .path()
                .join(cache)
                .join(build)
                .join("chrome-plat")
                .join(app);
            std::fs::create_dir_all(bin.parent().ok_or("no parent")?)?;
            std::fs::write(&bin, "")?;
        }
        let builds = chrome_for_testing_builds(home.path());
        assert_eq!(builds.len(), 4);
        assert!(builds[0].to_string_lossy().contains("chromium-1248"));
        assert!(builds[1].to_string_lossy().contains("chromium-1100"));
        assert!(builds[2].to_string_lossy().contains("chromium-999"));
        Ok(())
    }
}
