//! A testing browser for one account of the workspace (the names Authz and Sessions know): a
//! profile folder of its own that keeps its sign-in between runs, and a loopback listener of
//! the proxy of its own ([`proxy::RunningProxy::account_listener`]), so that what it sends is
//! recorded as that account's. The port tells the browsers apart; no request carries a mark.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use domain::{Actor, EventKind};
use proxy::authz::roles;
use proxy::{LoopbackListener, RunningProxy};

use crate::host::Host;
use crate::panes::authz::{AuthzSettings, identity_color_name, load_settings};
use crate::shell::browser::{self, Start};
use crate::shell::host::{Launch, handed_off, reap, running_proxy, spawn_browser};

/// Where the profiles are, in the workspace. Like `browser-profile`, it is not in the files a
/// workspace archive takes.
pub const PROFILES_DIR: &str = "account-browsers";
/// A profile's `Preferences` larger than this is left as it is.
const MAX_PREFERENCES_BYTES: u64 = 8 * 1024 * 1024;
/// How much of a name the browser's window shows.
const MAX_SHOWN_NAME: usize = 80;

/// An account a browser can be opened for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserAccount {
    pub name: String,
    /// The highlight name of its colour.
    pub color: String,
}

struct Slot {
    /// The browser's process; 0 while it is being started.
    pid: u32,
    port: u16,
    /// `None` until it is opened, and when it could not be opened again.
    listener: Option<LoopbackListener>,
}

/// The account browsers that are open, by account name.
#[derive(Clone, Default)]
pub(crate) struct OpenBrowsers(Arc<Mutex<HashMap<String, Slot>>>);

enum Claim {
    /// No browser is open for the name; its place is taken until [`Opening`] is dropped.
    New,
    Open {
        port: u16,
        listening: bool,
    },
    Opening,
}

/// The place of a browser being started, given up unless it got as far as a process.
struct Opening<'a> {
    browsers: &'a OpenBrowsers,
    name: &'a str,
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        self.browsers.forget(self.name, 0);
    }
}

impl OpenBrowsers {
    fn slots(&self) -> MutexGuard<'_, HashMap<String, Slot>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn claim(&self, name: &str) -> Claim {
        let mut slots = self.slots();
        match slots.get(name) {
            None => {
                let slot = Slot {
                    pid: 0,
                    port: 0,
                    listener: None,
                };
                slots.insert(name.to_string(), slot);
                Claim::New
            }
            Some(slot) if slot.pid == 0 => Claim::Opening,
            Some(slot) => Claim::Open {
                port: slot.port,
                listening: slot.listener.as_ref().is_some_and(|l| !l.is_closed()),
            },
        }
    }

    /// Give up the place of `name` when the process `pid` holds it: its listener closes.
    fn forget(&self, name: &str, pid: u32) {
        let mut slots = self.slots();
        if slots.get(name).is_some_and(|slot| slot.pid == pid) {
            slots.remove(name);
        }
    }

    pub(crate) fn is_open(&self, name: &str) -> bool {
        self.slots().contains_key(name)
    }

    /// Listen again, on the port each open browser was started with, on the proxy now running:
    /// a browser keeps its proxy address for as long as it runs.
    pub(crate) async fn listen_again(&self, running: &RunningProxy) {
        let open: Vec<(String, u16, Option<LoopbackListener>)> = self
            .slots()
            .iter_mut()
            .filter(|(_, slot)| slot.pid != 0)
            .map(|(name, slot)| (name.clone(), slot.port, slot.listener.take()))
            .collect();
        for (name, port, old) in open {
            if let Some(old) = old {
                old.close().await;
            }
            // A port taken meanwhile leaves that browser without a proxy, which the next Open
            // browser for the account says.
            let listener = running.account_listener(&name, port).await.ok();
            if let Some(slot) = self.slots().get_mut(&name) {
                slot.listener = listener;
            }
        }
    }
}

/// The profile folder of the account `name`: what of the name is plain, then a digest of all of
/// it, so that no name leaves the folder, none is too long, and names that differ only in case
/// or in form get folders of their own on a file system that ignores it.
pub(crate) fn profile_dir(workspace_dir: &Path, name: &str) -> PathBuf {
    let plain: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    let digest = blake3::hash(name.as_bytes()).to_hex();
    let plain = if plain.is_empty() { "account" } else { &plain };
    workspace_dir
        .join(PROFILES_DIR)
        .join(format!("{plain}-{}", &digest.as_str()[..16]))
}

fn shown_name(name: &str) -> String {
    match name.char_indices().nth(MAX_SHOWN_NAME) {
        Some((at, _)) => format!("{}…", &name[..at]),
        None => name.to_string(),
    }
}

/// A link where a profile file or folder belongs would send cookies and writes elsewhere.
fn refuse_link(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => Err(format!("{} is a link", path.display())),
        _ => Ok(()),
    }
}

fn create_private(dir: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).map_err(|e| e.to_string())
}

/// Make the profile in `dir` say whose it is: its name, and on a new one the account's colour
/// on the window. Both are settings Chromium takes from the file without an extension. Says
/// whether the profile is new. Only for a profile no browser is running.
fn prepare_profile(dir: &Path, name: &str, rgb: [u8; 3]) -> Result<bool, String> {
    let default = dir.join("Default");
    let file = default.join("Preferences");
    for path in [dir.parent().unwrap_or(dir), dir, &default, &file] {
        refuse_link(path)?;
    }
    create_private(&default)?;
    let fresh = !file.exists();
    let mut prefs = if fresh {
        serde_json::json!({})
    } else {
        let small = std::fs::metadata(&file).is_ok_and(|m| m.len() <= MAX_PREFERENCES_BYTES);
        let read = small
            .then(|| std::fs::read(&file).ok())
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        match read {
            Some(prefs) => prefs,
            None => return Ok(false),
        }
    };
    let shown = shown_name(name);
    if !fresh && prefs.pointer("/profile/name").and_then(|v| v.as_str()) == Some(shown.as_str()) {
        return Ok(false);
    }
    let Some(root) = prefs.as_object_mut() else {
        return Ok(fresh);
    };
    if let Some(profile) = root
        .entry("profile")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
    {
        profile.insert("name".to_string(), shown.into());
    }
    if fresh {
        let [r, g, b] = rgb;
        let argb = i32::from_be_bytes([0xff, r, g, b]);
        root.insert(
            "browser".to_string(),
            serde_json::json!({"theme": {"user_color2": argb, "color_variant2": 1}}),
        );
        root.insert(
            "extensions".to_string(),
            serde_json::json!({"theme": {"id": "user_color_theme_id"}}),
        );
    }
    let bytes = serde_json::to_vec(&prefs).map_err(|e| e.to_string())?;
    browser::write_owner_only(&file, &bytes)?;
    Ok(fresh)
}

/// The page a new window of an account opens on, whose tab is titled `title`. It is in the
/// address itself, so nothing is sent for it.
fn start_page(title: &str) -> String {
    let mut text = String::new();
    for c in title.chars() {
        match c {
            '&' => text.push_str("&amp;"),
            '<' => text.push_str("&lt;"),
            _ => text.push(c),
        }
    }
    let html = format!(
        "<!doctype html><meta charset=utf-8><title>{text}</title>\
         <meta name=color-scheme content=\"light dark\"><h1 style=\"font-family:system-ui\">{text}</h1>"
    );
    let mut url = String::from("data:text/html;charset=utf-8,");
    for byte in html.bytes() {
        if byte.is_ascii_alphanumeric() {
            url.push(char::from(byte));
        } else {
            let _ = write!(url, "%{byte:02X}");
        }
    }
    url
}

/// Give the profiles what became of their accounts: a renamed one's moves to its new name's
/// folder, a removed one's goes with its cookies. A name that is still an account some other
/// way, as a Vault role or a login rule's, keeps its profile.
fn settle_profiles(
    workspace_dir: &Path,
    removed: &[String],
    renames: &[(String, String)],
    accounts: &BTreeSet<String>,
) -> Result<(), String> {
    let mut moving = Vec::new();
    for (old, new) in renames {
        // Unless another identity took the name, when what it holds is this one's to take.
        if accounts.contains(old) && !renames.iter().any(|(_, taken)| taken == old) {
            continue;
        }
        let from = profile_dir(workspace_dir, old);
        refuse_link(&from)?;
        if from.exists() {
            // Aside first, so that two names can change places.
            let aside = from.with_extension("moving");
            std::fs::rename(&from, &aside).map_err(|e| e.to_string())?;
            moving.push((aside, profile_dir(workspace_dir, new)));
        }
    }
    for name in removed.iter().filter(|name| !accounts.contains(*name)) {
        let dir = profile_dir(workspace_dir, name);
        refuse_link(&dir)?;
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
        }
    }
    for (aside, to) in moving {
        // What a profile of that name held before goes: the name is this account's now.
        if to.exists() {
            std::fs::remove_dir_all(&to).map_err(|e| e.to_string())?;
        }
        std::fs::rename(&aside, &to).map_err(|e| e.to_string())?;
    }
    Ok(())
}

impl Host {
    /// The accounts a browser can be opened for: the roles of the workspace, as Authz and
    /// Sessions list them.
    pub fn browser_accounts(
        &self,
    ) -> impl Future<Output = Result<Vec<BrowserAccount>, String>> + Send + 'static {
        let store = self.store.clone();
        let vault = self.vault.clone();
        let sessions = Arc::clone(&self.sessions);
        async move {
            tokio::task::spawn_blocking(move || {
                let settings = load_settings(&store);
                Ok(roles::list(&store, &vault, &sessions)?
                    .into_iter()
                    .filter(|role| !role.name.eq_ignore_ascii_case(roles::ANONYMOUS))
                    .enumerate()
                    .map(|(at, role)| BrowserAccount {
                        color: identity_color_name(&settings, &role.name, at).to_string(),
                        name: role.name,
                    })
                    .collect())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Open a testing browser for the account `name`, coloured `rgb`, or another window of the
    /// one that is open.
    pub fn open_account_browser(
        &self,
        name: String,
        rgb: [u8; 3],
    ) -> impl Future<Output = Result<Launch, String>> + Send + 'static {
        let dir = self.workspace_dir.clone();
        let proxy = Arc::clone(&self.proxy);
        let browsers = self.account_browsers.clone();
        let bus = self.bus.clone();
        let start = self.start_proxy();
        let words = crate::i18n::words();
        async move {
            let prefs = browser::load_prefs(&dir);
            let installed = browser::installed_browsers(browser::home().as_deref());
            let chosen = browser::pick(&installed, &prefs.browser, &words)?.clone();
            let (_, spki) = running_proxy(&proxy, start, &words).await?;
            let said = |key: &str| words.format(key, &[("account", &name)]);
            // `opening` is dropped on every way out; it takes nothing once the process is noted.
            let (open_on, opening) = match browsers.claim(&name) {
                Claim::Opening => {
                    return Err(said("shell.browser.account_opening"));
                }
                Claim::Open {
                    listening: false, ..
                } => return Err(said("shell.browser.account_running")),
                Claim::Open { port, .. } => (port, None),
                Claim::New => (
                    0,
                    Some(Opening {
                        browsers: &browsers,
                        name: &name,
                    }),
                ),
            };
            let listener = if opening.is_some() {
                let guard = proxy.lock().await;
                let running = guard
                    .as_ref()
                    .ok_or_else(|| words.get("shell.browser.proxy_stopped").to_string())?;
                Some(
                    running
                        .account_listener(&name, 0)
                        .await
                        .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };
            let port = listener.as_ref().map_or(open_on, |l| l.addr.port());
            let proxy_addr = format!("127.0.0.1:{port}");

            let profile = profile_dir(&dir, &name);
            let fresh = if listener.is_some() {
                prepare_profile(&profile, &name, rgb)?
            } else {
                false
            };
            let page = start_page(&words.format(
                "shell.browser.account_title",
                &[("account", &shown_name(&name))],
            ));
            // The page that names the account: for a new profile and for another window. A
            // returning one comes back to its own tabs, without one more each time.
            let page = (fresh || listener.is_none()).then_some(page.as_str());
            let args =
                browser::launch_args(&proxy_addr, &spki, &profile, None, Start::Account(page));
            let mut child = spawn_browser(&chosen, args, true, &words)?;
            let launch = Launch {
                browser: chosen.name.clone(),
                proxy_addr: proxy_addr.clone(),
            };
            let Some(listener) = listener else {
                // It hands the window to the browser that is open and leaves.
                reap(child, false, || {});
                return Ok(launch);
            };
            let pid = child.id();
            if let Some(slot) = browsers.slots().get_mut(&name) {
                *slot = Slot {
                    pid,
                    port,
                    listener: Some(listener),
                };
            }
            match handed_off(&mut child).await {
                Ok(false) => {}
                Ok(true) => {
                    browsers.forget(&name, pid);
                    return Err(said("shell.browser.account_running"));
                }
                Err(e) => {
                    browsers.forget(&name, pid);
                    return Err(e);
                }
            }
            let gone = (browsers.clone(), name.clone());
            reap(child, true, move || gone.0.forget(&gone.1, pid));
            bus.publish(
                Actor::Operator,
                EventKind::AssetUpdated,
                format!(
                    "Opened {} for account {name} through proxy {proxy_addr}",
                    chosen.name
                ),
            );
            Ok(launch)
        }
    }

    /// Save the identities of Authz, where `renames` are those whose name changed, and take
    /// their browser profiles along.
    ///
    /// # Errors
    /// An account that would be renamed or removed has its browser open, or the save fails.
    pub(crate) fn save_identities(
        &self,
        settings: AuthzSettings,
        renames: Vec<(String, String)>,
    ) -> impl Future<Output = Result<AuthzSettings, String>> + Send + 'static {
        let kept: BTreeSet<&str> = settings
            .config
            .identities
            .iter()
            .map(|identity| identity.name.as_str())
            .collect();
        let removed: Vec<String> = load_settings(&self.store)
            .config
            .identities
            .into_iter()
            .map(|identity| identity.name)
            .filter(|name| !kept.contains(name.as_str()))
            .filter(|name| !renames.iter().any(|(old, _)| old == name))
            .collect();
        let words = crate::i18n::words();
        let open = removed
            .iter()
            .chain(renames.iter().flat_map(|(old, new)| [old, new]))
            .find(|name| self.account_browsers.is_open(name))
            .map(|name| words.format("shell.browser.account_close_first", &[("account", name)]));
        let save = open.is_none().then(|| self.save_authz_settings(settings));
        let accounts = self.browser_accounts();
        let dir = self.workspace_dir.clone();
        let bus = self.bus.clone();
        async move {
            let Some(save) = save else {
                return Err(open.unwrap_or_default());
            };
            let stored = save.await?;
            if !removed.is_empty() || !renames.is_empty() {
                let accounts: BTreeSet<String> = accounts
                    .await?
                    .into_iter()
                    .map(|account| account.name)
                    .collect();
                let moved = tokio::task::spawn_blocking(move || {
                    settle_profiles(&dir, &removed, &renames, &accounts)
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(|moved| moved);
                // The identities are saved; only the old sign-in stayed where it was.
                if let Err(e) = moved {
                    bus.publish(
                        Actor::System,
                        EventKind::AssetUpdated,
                        format!("A browser profile of a changed account was left as it was: {e}"),
                    );
                }
            }
            Ok(stored)
        }
    }
}

#[cfg(test)]
mod tests;
