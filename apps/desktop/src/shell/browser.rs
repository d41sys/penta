//! The testing browser, ported from the Tauri host's `testing_browser.rs`: a Chromium-family
//! browser started with the recording proxy and the Penta CA pinned. The operator picks which
//! installed browser, and whether it runs in Penta's isolated profile or in their own browser
//! profile. Prefs live in `~/.penta/testing-browser.json`, the file the Penta app reads.
//!
//! Flags reach Chromium only when it starts: a browser already running with the same profile
//! takes the launch over and opens a plain window that bypasses the proxy, so the real-profile
//! mode refuses to launch while that browser runs.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use weft::Strings;

const PREFS_FILE: &str = "testing-browser.json";
/// PoC pages are served by Penta itself, never through the proxy (`poc_cmds::POC_HOST`).
const POC_HOST: &str = "penta-poc.localhost";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileMode {
    /// A profile Penta keeps under the workspace: nothing of the operator's browsing leaks in.
    #[default]
    Isolated,
    /// The browser's own profile: the operator's logins and extensions.
    Personal,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserPrefs {
    /// Browser id from [`installed_browsers`]; empty picks the first installed.
    pub browser: String,
    pub profile_mode: ProfileMode,
    /// Profile folder inside the browser's user data (`Default`, `Profile 1`); empty = `Default`.
    pub profile_directory: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserProfile {
    pub directory: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledBrowser {
    pub id: String,
    pub name: String,
    pub path: String,
    /// Chrome for Testing and Chromium builds: no auto-update, no sign-in or sync prompts.
    pub for_testing: bool,
    /// Where the browser keeps its own profiles; `None` for testing builds, which have none.
    pub user_data_dir: Option<String>,
    pub profiles: Vec<BrowserProfile>,
    /// The browser holds its own profile open right now.
    pub running: bool,
}

/// What the Testing browser row shows (`list_testing_browsers`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BrowserView {
    pub prefs: BrowserPrefs,
    pub browsers: Vec<InstalledBrowser>,
}

impl BrowserView {
    /// The browser a launch uses: the chosen one, else the first installed.
    pub fn chosen(&self) -> Option<&InstalledBrowser> {
        self.browsers
            .iter()
            .find(|b| b.id == self.prefs.browser)
            .or_else(|| self.browsers.first())
    }
}

struct Candidate {
    id: &'static str,
    name: &'static str,
    path: PathBuf,
    for_testing: bool,
    user_data_dir: Option<PathBuf>,
}

pub fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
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
                .map(|path| Candidate {
                    id: "chrome_for_testing",
                    name: "Chrome for Testing",
                    path,
                    for_testing: true,
                    user_data_dir: None,
                }),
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
            out.push(Candidate {
                id: "opensuite_chromium",
                name: "Chromium (Open Suite)",
                path: home.join(
                    ".opensuite/bundled/browser/chrome-mac/Chromium.app/Contents/MacOS/Chromium",
                ),
                for_testing: true,
                user_data_dir: None,
            });
        }
        for (id, name, rel, for_testing, data) in apps {
            for root in &roots {
                out.push(Candidate {
                    id,
                    name,
                    path: root.join(rel),
                    for_testing,
                    user_data_dir: data.and_then(|d| support.as_ref().map(|s| s.join(d))),
                });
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
                out.push(Candidate {
                    id,
                    name,
                    path: root.join(rel),
                    for_testing,
                    user_data_dir: local.as_ref().map(|l| l.join(data)),
                });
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
                    out.push(Candidate {
                        id,
                        name,
                        path: dir.join(bin),
                        for_testing,
                        user_data_dir: config.as_ref().map(|c| c.join(data)),
                    });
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
pub(crate) fn profile_in_use(user_data_dir: &Path) -> bool {
    std::fs::symlink_metadata(user_data_dir.join("SingletonLock")).is_ok()
        || (cfg!(windows) && user_data_dir.join("lockfile").exists())
}

pub fn installed_browsers(home: Option<&Path>) -> Vec<InstalledBrowser> {
    let mut seen = std::collections::BTreeSet::new();
    candidates(home)
        .into_iter()
        .filter(|c| c.path.is_file() && seen.insert(c.name))
        .map(|c| {
            let data = c.user_data_dir;
            InstalledBrowser {
                profiles: data.as_deref().map(read_profiles).unwrap_or_default(),
                running: data.as_deref().is_some_and(profile_in_use),
                user_data_dir: data.map(|d| d.display().to_string()),
                id: c.id.to_string(),
                name: c.name.to_string(),
                path: c.path.display().to_string(),
                for_testing: c.for_testing,
            }
        })
        .collect()
}

/// `~/.penta/testing-browser.json` (next to the desktop catalog), else in the workspace.
fn prefs_path(workspace_dir: &Path) -> PathBuf {
    home().filter(|h| h.is_absolute()).map_or_else(
        || workspace_dir.join(PREFS_FILE),
        |h| h.join(".penta").join(PREFS_FILE),
    )
}

pub fn load_prefs(workspace_dir: &Path) -> BrowserPrefs {
    std::fs::read(prefs_path(workspace_dir))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Save `prefs` (`save_testing_browser_prefs`): the personal profile needs a browser that has
/// one. The file is the operator's alone, as the Tauri host writes it.
pub fn save_prefs(
    workspace_dir: &Path,
    prefs: &BrowserPrefs,
    words: &Strings,
) -> Result<BrowserView, String> {
    let browsers = installed_browsers(home().as_deref());
    if prefs.profile_mode == ProfileMode::Personal {
        let chosen = pick(&browsers, &prefs.browser, words)?;
        if chosen.user_data_dir.is_none() {
            return Err(words.format("shell.browser.no_own_profile", &[("name", &chosen.name)]));
        }
    }
    let path = prefs_path(workspace_dir);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(prefs).map_err(|e| e.to_string())?;
    write_owner_only(&path, &bytes)?;
    Ok(BrowserView {
        prefs: prefs.clone(),
        browsers,
    })
}

#[cfg(unix)]
pub(crate) fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(bytes).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
pub(crate) fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| e.to_string())
}

pub fn pick<'a>(
    browsers: &'a [InstalledBrowser],
    id: &str,
    words: &Strings,
) -> Result<&'a InstalledBrowser, String> {
    if id.is_empty() {
        return browsers
            .first()
            .ok_or_else(|| words.get("shell.browser.none_found").to_string());
    }
    browsers
        .iter()
        .find(|b| b.id == id)
        .ok_or_else(|| words.format("shell.browser.not_installed", &[("id", &id)]))
}

pub fn already_running(name: &str, words: &Strings) -> String {
    words.format("shell.browser.already_running", &[("name", &name)])
}

/// What a launch opens.
#[derive(Debug, Clone, Copy)]
pub enum Start<'a> {
    Page(&'a str),
    /// An account's own profile: the tabs and cookies of its last run come back, which is what
    /// keeps a session cookie, and with it the sign-in, between runs. The page is opened too.
    Account(Option<&'a str>),
}

/// Chromium arguments for a launch through the proxy at `proxy_addr`
/// (`testing_browser_args` + `proxy_browser_flags`).
///
/// The isolated profile also quiets the browser's own background traffic so it stays out of
/// History; the operator's own profile is left as they use it.
pub fn launch_args(
    proxy_addr: &str,
    ca_spki_sha256: &str,
    user_data_dir: &Path,
    profile_directory: Option<&str>,
    start: Start<'_>,
) -> Vec<String> {
    // The CA pin is honoured only with an explicit `--user-data-dir`, even for the real one.
    let mut args = vec![format!("--user-data-dir={}", user_data_dir.display())];
    if let Some(dir) = profile_directory {
        args.push(format!("--profile-directory={dir}"));
    }
    // Chromium bypasses proxies for localhost unless told otherwise; local targets must be
    // captured.
    args.push(format!("--proxy-server=http://{proxy_addr}"));
    args.push(format!("--proxy-bypass-list=<-loopback>;{POC_HOST}"));
    args.push(format!(
        "--ignore-certificate-errors-spki-list={ca_spki_sha256}"
    ));
    // `--test-type` skips Chrome's warning bar about the CA pin flag.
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
    let page = match start {
        Start::Page(url) => Some(url),
        Start::Account(url) => {
            args.push("--restore-last-session".to_string());
            url
        }
    };
    // Everything after `--` is a page to open, never a switch, whatever the URL starts with.
    args.push("--".to_string());
    args.extend(page.map(str::to_string));
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_profile_keeps_the_browser_as_used_and_isolated_quiets_it() {
        let isolated = launch_args(
            "127.0.0.1:8788",
            "spki",
            Path::new("/ws/browser-profile"),
            None,
            Start::Page("about:blank"),
        );
        assert!(!isolated.contains(&"--restore-last-session".to_string()));
        assert!(isolated.contains(&"--user-data-dir=/ws/browser-profile".to_string()));
        assert!(isolated.contains(&"--disable-sync".to_string()));
        assert!(isolated.contains(&"--proxy-server=http://127.0.0.1:8788".to_string()));
        assert_eq!(isolated.last().map(String::as_str), Some("about:blank"));

        let hostile = launch_args(
            "127.0.0.1:8788",
            "spki",
            Path::new("/ws/browser-profile"),
            None,
            Start::Page("--remote-debugging-port=9222"),
        );
        let end = hostile.iter().position(|a| a == "--");
        assert_eq!(
            end,
            Some(hostile.len() - 2),
            "the URL follows the terminator"
        );

        let personal = launch_args(
            "127.0.0.1:8788",
            "spki",
            Path::new("/home/me/chrome"),
            Some("Profile 1"),
            Start::Page("about:blank"),
        );
        assert!(personal.contains(&"--profile-directory=Profile 1".to_string()));
        assert!(personal.contains(&"--ignore-certificate-errors-spki-list=spki".to_string()));
        assert!(!personal.contains(&"--disable-sync".to_string()));
    }

    #[test]
    fn an_account_browser_comes_back_to_its_tabs() {
        let account = |page| {
            launch_args(
                "127.0.0.1:8788",
                "spki",
                Path::new("/penta/account-browsers/ws/alice"),
                None,
                Start::Account(page),
            )
        };
        // Before the `--`, or it would be a page to open.
        let returning = account(None);
        assert_eq!(
            &returning[returning.len() - 2..],
            ["--restore-last-session", "--"]
        );
        let new = account(Some("data:,a"));
        assert_eq!(
            &new[new.len() - 3..],
            ["--restore-last-session", "--", "data:,a"]
        );
    }

    #[test]
    fn newer_builds_sort_after_older_ones() {
        assert!(
            build_version(Path::new("chromium-999")) < build_version(Path::new("chromium-1100"))
        );
    }
}
