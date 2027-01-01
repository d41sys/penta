//! A testing browser for one account of the workspace (the names Authz and Sessions know): a
//! profile folder of its own that keeps its sign-in between runs, and a loopback listener of
//! the proxy of its own ([`proxy::RunningProxy::account_listener`]), so that what it sends is
//! recorded as that account's. The port tells the browsers apart; no request carries a mark.
//!
//! The profiles are in Penta's own folder on this computer, not in the workspace: a workspace
//! from someone else brings none. Nothing here deletes one but [`Host::delete_account_profile`].

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use domain::{Actor, EventKind, WorkspaceStore};
use policy::stop::Guard;
use proxy::authz::roles;
use proxy::{LoopbackListener, RunningProxy};

use crate::host::Host;
use crate::panes::authz::{AuthzSettings, identity_color_name, load_settings};
use crate::shell::browser::{self, InstalledBrowser, Start};
use crate::shell::host::{Launch, handed_off, reap, running_proxy, spawn_browser};

/// Where the profiles are, in Penta's folder: one folder per workspace in it.
const PROFILES_DIR: &str = "account-browsers";
/// The file in a profile's folder that says whose it is, so that one whose account is gone can
/// still be named.
const NAME_FILE: &str = "penta-account";
const MAX_NAME_BYTES: u64 = 64 * 1024;
/// How long the browsers of a workspace that is left are given to be gone; the guard kills
/// what is still there after five seconds.
const END_WAIT: Duration = Duration::from_secs(7);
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

/// The profile of an account of this workspace, as Settings lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountProfile {
    pub folder: String,
    /// The account it was made or last renamed for.
    pub account: String,
}

#[derive(Default)]
struct Slot {
    /// The browser's process; 0 while it is being started.
    pid: u32,
    port: u16,
    /// `None` until it is opened, and when it could not be opened again.
    listener: Option<LoopbackListener>,
    /// Ends the browser's process group when Penta stops, however it stops.
    guard: Option<Guard>,
}

#[derive(Default)]
struct Slots {
    open: HashMap<String, Slot>,
    /// The workspace was left: nothing more is started.
    ended: bool,
}

/// The account browsers of a workspace that are open, by account name.
#[derive(Clone, Default)]
pub(crate) struct OpenBrowsers(Arc<Mutex<Slots>>);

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
    fn slots(&self) -> MutexGuard<'_, Slots> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn claim(&self, name: &str) -> Claim {
        let mut slots = self.slots();
        match slots.open.get(name) {
            None => {
                slots.open.insert(name.to_string(), Slot::default());
                Claim::New
            }
            Some(slot) if slot.pid == 0 => Claim::Opening,
            Some(slot) => Claim::Open {
                port: slot.port,
                listening: slot.listener.as_ref().is_some_and(|l| !l.is_closed()),
            },
        }
    }

    /// Start the browser of the place taken for `name` and guard it at once, so that it ends
    /// with Penta from its first moment. `None`, and nothing started, once the workspace was
    /// left. Call inside a Tokio runtime.
    fn start(
        &self,
        name: &str,
        listener: LoopbackListener,
        spawn: impl FnOnce() -> Result<std::process::Child, String>,
    ) -> Result<Option<std::process::Child>, String> {
        let mut slots = self.slots();
        if slots.ended {
            return Ok(None);
        }
        let child = spawn()?;
        let slot = Slot {
            pid: child.id(),
            port: listener.addr.port(),
            listener: Some(listener),
            guard: Some(policy::stop::guard_group(Some(child.id()), None)),
        };
        slots.open.insert(name.to_string(), slot);
        Ok(Some(child))
    }

    /// Give up the place of `name` when the process `pid` holds it: its listener closes. What
    /// guards its process group is the caller's now.
    fn exited(&self, name: &str, pid: u32) -> Option<Guard> {
        let mut slots = self.slots();
        if slots.open.get(name).is_some_and(|slot| slot.pid == pid) {
            return slots.open.remove(name).and_then(|slot| slot.guard);
        }
        None
    }

    /// [`Self::exited`] for a browser that did not come up: what is left of it is ended.
    fn forget(&self, name: &str, pid: u32) {
        if let Some(guard) = self.exited(name, pid) {
            guard.end_group();
        }
    }

    pub(crate) fn is_open(&self, name: &str) -> bool {
        self.slots().open.contains_key(name)
    }

    /// End every account browser, for a workspace that is closed or left, or at quitting:
    /// without their ports they are of no use, and a port must never serve another account.
    /// Waits, for a while, for the processes to be gone.
    pub(crate) async fn end(&self) {
        let guards: Vec<Guard> = {
            let mut slots = self.slots();
            slots.ended = true;
            slots
                .open
                .values_mut()
                .filter_map(|slot| slot.guard.take())
                .collect()
        };
        for guard in guards {
            guard.end_group();
        }
        // Without a guard there is nothing that ends one to wait for.
        if cfg!(unix) {
            let gone = async {
                while self.slots().open.values().any(|slot| slot.pid != 0) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            let _ = tokio::time::timeout(END_WAIT, gone).await;
        }
        self.slots().open.clear();
    }

    /// Listen again, on the port each open browser was started with, on the proxy now running:
    /// a browser keeps its proxy address for as long as it runs.
    pub(crate) async fn listen_again(&self, running: &RunningProxy) {
        let open: Vec<(String, u16, Option<LoopbackListener>)> = self
            .slots()
            .open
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
            if let Some(slot) = self.slots().open.get_mut(&name) {
                slot.listener = listener;
            }
        }
    }
}

/// Where the profiles of the workspace of `store` are on this computer: filed under where its
/// database is and the id written in it, so that another workspace put in its place finds none.
fn profiles_root(store: &WorkspaceStore) -> Result<PathBuf, String> {
    let key = store
        .local_key()
        .ok_or("the workspace has no database file")?;
    let home = os::penta_home().ok_or("no home folder to keep the profile in")?;
    let id = store.workspace_id().map_err(|e| e.to_string())?;
    let key = blake3::hash(format!("{key}\0{id}").as_bytes()).to_hex();
    Ok(home.join(PROFILES_DIR).join(&key.as_str()[..32]))
}

/// The profile folder of the account `name` in `root`: what of the name is plain, then a digest
/// of all of it, so that no name leaves the folder, none is too long, and names that differ only
/// in case or in form get folders of their own on a file system that ignores it.
pub(crate) fn profile_dir(root: &Path, name: &str) -> PathBuf {
    let plain: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    let digest = blake3::hash(name.as_bytes()).to_hex();
    let plain = if plain.is_empty() { "account" } else { &plain };
    root.join(format!("{plain}-{}", &digest.as_str()[..16]))
}

fn write_name(dir: &Path, name: &str) -> Result<(), String> {
    browser::write_owner_only(&dir.join(NAME_FILE), name.as_bytes())
}

fn read_name(dir: &Path) -> Option<String> {
    let mut name = String::new();
    std::fs::File::open(dir.join(NAME_FILE))
        .ok()?
        .take(MAX_NAME_BYTES)
        .read_to_string(&mut name)
        .ok()?;
    (!name.is_empty()).then_some(name)
}

/// The profiles there are in `root`, those of accounts that are gone too, by account.
fn list_profiles(root: &Path) -> Result<Vec<AccountProfile>, String> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut profiles: Vec<AccountProfile> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| {
            let folder = entry.file_name().into_string().ok()?;
            let account = read_name(&entry.path()).unwrap_or_else(|| folder.clone());
            Some(AccountProfile { folder, account })
        })
        .collect();
    profiles.sort_by(|a, b| (&a.account, &a.folder).cmp(&(&b.account, &b.folder)));
    Ok(profiles)
}

fn shown_name(name: &str) -> String {
    match name.char_indices().nth(MAX_SHOWN_NAME) {
        Some((at, _)) => format!("{}…", &name[..at]),
        None => name.to_string(),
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
    create_private(&default)?;
    write_name(dir, name)?;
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

/// What renaming did to profiles that the person has to be told.
#[derive(Debug, Default, PartialEq, Eq)]
struct Moved {
    /// New names that already had a profile: their browser opens with what that one holds.
    kept: Vec<String>,
    /// The first profile that could not be moved, by its old name, and why.
    failed: Option<(String, String)>,
}

/// Take each renamed account's profile to its new name's folder. Nothing is ever deleted: one
/// stays where it is when the new name already has a profile, or when the old name is still an
/// account some other way, as a Vault role or a login rule's.
fn move_renamed(root: &Path, renames: &[(String, String)], accounts: &BTreeSet<String>) -> Moved {
    // Fixed before anything moves, so that what one rename brings is not taken on by another.
    let mut waiting: Vec<(&str, &str, PathBuf)> = renames
        .iter()
        .filter(|(old, _)| {
            // A listed name that one of the renames gave is not the old owner's.
            !accounts.iter().any(|account| {
                account.eq_ignore_ascii_case(old)
                    && !renames.iter().any(|(_, taken)| taken == account)
            })
        })
        .map(|(old, new)| (old.as_str(), new.as_str(), profile_dir(root, old)))
        .filter(|(_, _, from)| from.is_dir())
        .collect();
    let mut failed = None;
    let mut arrived = BTreeSet::new();
    // In a chain of renames, one can free the folder another waits for.
    loop {
        let before = waiting.len();
        waiting.retain(|(old, new, from)| {
            let to = profile_dir(root, new);
            if to.exists() {
                return true;
            }
            let done = std::fs::rename(from, &to)
                .map_err(|e| e.to_string())
                .and_then(|()| {
                    arrived.insert(*new);
                    write_name(&to, new)
                });
            if let Err(e) = done {
                failed.get_or_insert(((*old).to_string(), e));
            }
            false
        });
        if waiting.len() == before {
            break;
        }
    }
    let kept = renames
        .iter()
        .map(|(_, new)| new)
        .filter(|new| !arrived.contains(new.as_str()) && profile_dir(root, new).is_dir())
        .cloned()
        .collect();
    Moved { kept, failed }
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
        let words = crate::i18n::words();
        self.account_browser_of(name, rgb, async move {
            let prefs = browser::load_prefs(&dir);
            let installed = browser::installed_browsers(browser::home().as_deref());
            browser::pick(&installed, &prefs.browser, &words).cloned()
        })
    }

    /// [`Self::open_account_browser`] with the browser `browser` finds.
    fn account_browser_of(
        &self,
        name: String,
        rgb: [u8; 3],
        browser: impl Future<Output = Result<InstalledBrowser, String>> + Send + 'static,
    ) -> impl Future<Output = Result<Launch, String>> + Send + 'static {
        let store = self.store.clone();
        let proxy = Arc::clone(&self.proxy);
        let browsers = self.account_browsers.clone();
        let bus = self.bus.clone();
        let start = self.start_proxy();
        let words = crate::i18n::words();
        async move {
            let chosen = browser.await?;
            let root = profiles_root(&store)?;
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

            let profile = profile_dir(&root, &name);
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
            let spawn = || spawn_browser(&chosen, args, true, &words);
            let launch = Launch {
                browser: chosen.name.clone(),
                proxy_addr: proxy_addr.clone(),
            };
            let Some(listener) = listener else {
                // It hands the window to the browser that is open and leaves.
                reap(spawn()?, || None);
                return Ok(launch);
            };
            let Some(mut child) = browsers.start(&name, listener, spawn)? else {
                return Err(words.get("shell.browser.proxy_stopped").to_string());
            };
            let pid = child.id();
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
            reap(child, move || gone.0.exited(&gone.1, pid));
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

    /// The account profiles of this workspace there are on this computer, for Settings.
    pub(crate) fn account_profiles(
        &self,
    ) -> impl Future<Output = Result<Vec<AccountProfile>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || list_profiles(&profiles_root(&store)?))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    /// Delete the profile in `folder`, one of [`Self::account_profiles`], with its cookies.
    ///
    /// # Errors
    /// Its browser is open, or it cannot be removed.
    pub(crate) fn delete_account_profile(
        &self,
        folder: String,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let browsers = self.account_browsers.clone();
        let words = crate::i18n::words();
        async move {
            let root = profiles_root(&store)?;
            let mut parts = Path::new(&folder).components();
            if !matches!(
                (parts.next(), parts.next()),
                (Some(Component::Normal(_)), None)
            ) {
                return Err(format!("{folder} is not a profile"));
            }
            let dir = root.join(&folder);
            // Where no guard ends a browser with its workspace, the profile's own lock tells.
            if cfg!(not(unix)) && browser::profile_in_use(&dir) {
                let account = read_name(&dir).unwrap_or(folder);
                return Err(words.format(
                    "shell.browser.account_close_first",
                    &[("account", &account)],
                ));
            }
            // Taken while it is deleted, so that no browser is opened in it meanwhile.
            let account = read_name(&dir).filter(|name| profile_dir(&root, name) == dir);
            let _held = match &account {
                Some(name) if matches!(browsers.claim(name), Claim::New) => Some(Opening {
                    browsers: &browsers,
                    name,
                }),
                Some(name) => {
                    return Err(
                        words.format("shell.browser.account_close_first", &[("account", name)])
                    );
                }
                None => None,
            };
            tokio::task::spawn_blocking(move || std::fs::remove_dir_all(dir))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        }
    }

    /// Save the identities of Authz, where `renames` are those whose name changed, and take
    /// their browser profiles along. The second value is what to warn of once the identities
    /// are saved.
    ///
    /// # Errors
    /// An account that would be renamed or removed has its browser open, or the save fails.
    pub(crate) fn save_identities(
        &self,
        settings: AuthzSettings,
        renames: Vec<(String, String)>,
    ) -> impl Future<Output = Result<(AuthzSettings, Vec<String>), String>> + Send + 'static {
        let kept: BTreeSet<&str> = settings
            .config
            .identities
            .iter()
            .map(|identity| identity.name.as_str())
            .collect();
        let before = load_settings(&self.store).config.identities;
        let removed = before
            .iter()
            .map(|identity| identity.name.as_str())
            .filter(|name| !kept.contains(name))
            .filter(|name| !renames.iter().any(|(old, _)| old == name));
        let words = crate::i18n::words();
        let open = removed
            .chain(
                renames
                    .iter()
                    .flat_map(|(old, new)| [old, new].map(String::as_str)),
            )
            .find(|name| self.account_browsers.is_open(name))
            .map(|name| words.format("shell.browser.account_close_first", &[("account", &name)]));
        let save = open.is_none().then(|| self.save_authz_settings(settings));
        let accounts = self.browser_accounts();
        let store = self.store.clone();
        async move {
            let Some(save) = save else {
                return Err(open.unwrap_or_default());
            };
            let stored = save.await?;
            if renames.is_empty() {
                return Ok((stored, Vec::new()));
            }
            let first = renames[0].0.clone();
            let moved = match accounts.await {
                Ok(accounts) => {
                    let accounts: BTreeSet<String> =
                        accounts.into_iter().map(|account| account.name).collect();
                    tokio::task::spawn_blocking(move || {
                        Ok::<_, String>(move_renamed(&profiles_root(&store)?, &renames, &accounts))
                    })
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|moved| moved)
                }
                Err(e) => Err(e),
            };
            let moved = moved.unwrap_or_else(|e| Moved {
                kept: Vec::new(),
                failed: Some((first, e)),
            });
            let mut warnings: Vec<String> = moved
                .kept
                .iter()
                .map(|account| words.format("shell.browser.account_kept", &[("account", account)]))
                .collect();
            if let Some((account, e)) = moved.failed {
                warnings.push(words.format(
                    "shell.browser.account_not_moved",
                    &[("account", &account), ("e", &e)],
                ));
            }
            Ok((stored, warnings))
        }
    }
}

#[cfg(test)]
mod tests;
