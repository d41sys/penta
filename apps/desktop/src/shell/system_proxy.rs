//! The Mac's own proxy settings, pointed at Penta so that every app that follows them shows up
//! in History, and put back afterwards.
//!
//! What was set before is written to a file only its owner can read before anything changes, and
//! the file goes once it is back. A lock held meanwhile tells a crash from another Penta: the
//! file without the lock was left behind, and the next start puts it back.

use std::io::Read as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use policy::stop::{HookGuard, on_stop};
use policy::{FsConfinementError, WorkspaceLock, WorkspaceRoot};
use serde::{Deserialize, Serialize};
use weft::kit::Tone;

use crate::App;

const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const SAVED: &str = "mac-proxy.json";
const LOCK: &str = "mac-proxy.lock";
const MAX_SAVED: u64 = 1024 * 1024;
/// macOS may ask for a password before it lets a setting change.
const WAIT: Duration = Duration::from_secs(30);

/// What a Global Stop says of it.
pub(super) const NOTE_BACK: &str = "This Mac no longer uses Penta as its proxy.";
/// Followed by why.
pub(super) const NOTE_NOT_BACK: &str = "This Mac's proxy settings could not be put back: ";

/// Why this Mac does not use Penta, or still does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Penta's own proxy did not start.
    NoProxy(String),
    /// No network service has an address.
    NoNetwork,
    /// Another running Penta is the Mac's proxy.
    InUse,
    /// The proxy of this network service needs a sign-in, which macOS does not give back.
    SignIn(String),
    /// macOS, or the file of the old settings, said no. Nothing is changed.
    Refused(String),
    /// What was changed could not all be put back. The file stays for the next try.
    NotBack(String),
    /// A stop came first.
    Stopped,
}

impl Fault {
    fn words(&self, app: &App) -> String {
        match self {
            Fault::NoProxy(e) => app.format("shell.main.proxy_failed", &[("e", e)]),
            Fault::NoNetwork => app.text("shell.mac_proxy.no_network"),
            Fault::InUse => app.text("shell.mac_proxy.in_use"),
            Fault::SignIn(name) => app.format("shell.mac_proxy.sign_in", &[("name", name)]),
            Fault::Refused(e) => app.format("shell.mac_proxy.refused", &[("e", e)]),
            Fault::NotBack(e) => app.format("shell.mac_proxy.not_back", &[("e", e)]),
            Fault::Stopped => app.text("shell.mac_proxy.stopped_first"),
        }
    }
}

/// One proxy of one network service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Setting {
    on: bool,
    server: String,
    port: u16,
}

impl Setting {
    fn same_address(&self, other: &Setting) -> bool {
        self.server == other.server && self.port == other.port
    }

    /// Whether apps are sent to the same place; the address of one that is off reaches nobody.
    fn same_effect(&self, other: &Setting) -> bool {
        self.on == other.on && (!self.on || self.same_address(other))
    }
}

/// The proxy settings of one network service that come before, or stand in the way of, Penta's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Service {
    name: String,
    web: Setting,
    secure: Setting,
    /// A proxy configuration file is used.
    auto_config: bool,
    /// A proxy is looked for on the network.
    auto_discovery: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct Saved {
    penta: Setting,
    /// Putting back has begun: a setting that has its old address again may still have to be
    /// turned off.
    restoring: bool,
    services: Vec<Service>,
}

/// The two proxies of a service, as `networksetup` names them.
const WEB: &str = "webproxy";
const SECURE: &str = "securewebproxy";

/// `job` over `items`, side by side: each is a wait for a program.
fn each<T: Sync, R: Send>(items: &[T], job: impl Fn(&T) -> R + Sync) -> Vec<R> {
    std::thread::scope(|scope| {
        let jobs: Vec<_> = items.iter().map(|item| scope.spawn(|| job(item))).collect();
        jobs.into_iter()
            .map(|job| {
                job.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    })
}

/// `networksetup`, or what stands in for it in a test.
struct Tool(PathBuf);

impl Tool {
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let mut child = Command::new(&self.0)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("networksetup: {e}"))?;
        let started = Instant::now();
        // Its answers are a few lines, far under what a pipe holds.
        let status = loop {
            match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) => break status,
                None if started.elapsed() > WAIT => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("networksetup did not answer".to_string());
                }
                None => std::thread::sleep(Duration::from_millis(5)),
            }
        };
        let mut said = String::new();
        if let Some(mut out) = child.stdout.take() {
            out.read_to_string(&mut said).map_err(|e| e.to_string())?;
        }
        // Some refusals come with exit code 0.
        if status.success() && !said.contains("** Error") {
            return Ok(said);
        }
        if let Some(mut err) = child.stderr.take() {
            let _ = err.read_to_string(&mut said);
        }
        let why = said.lines().map(str::trim).find(|line| !line.is_empty());
        Err(why.map_or_else(
            || format!("networksetup: {status}"),
            |line| line.trim_start_matches("** Error: ").to_string(),
        ))
    }

    /// The network services by name, with whether each is enabled.
    fn services(&self) -> Result<Vec<(String, bool)>, String> {
        let said = self.run(&["-listallnetworkservices"])?;
        // The first line explains the asterisk.
        let names = said.lines().skip(1).filter(|line| !line.is_empty());
        Ok(names
            .map(|line| match line.strip_prefix('*') {
                Some(name) => (name.to_string(), false),
                None => (line.to_string(), true),
            })
            .collect())
    }

    /// Whether the service has an address, so that apps may be using it.
    fn in_use(&self, name: &str) -> bool {
        self.run(&["-getinfo", name]).is_ok_and(|said| {
            said.lines().any(|line| {
                line.strip_prefix("IP address: ")
                    .or_else(|| line.strip_prefix("IPv6 IP address: "))
                    .is_some_and(|at| at.trim().parse::<IpAddr>().is_ok())
            })
        })
    }

    /// One proxy of a service, and whether it signs in.
    fn setting(&self, which: &str, name: &str) -> Result<(Setting, bool), String> {
        let said = self.run(&[&format!("-get{which}"), name])?;
        let value = |key: &str| {
            said.lines()
                .find_map(|line| line.strip_prefix(key))
                .map(str::trim)
                .ok_or_else(|| format!("networksetup did not tell the proxy of {name}"))
        };
        let setting = Setting {
            on: value("Enabled:")? == "Yes",
            server: value("Server:")?.to_string(),
            port: value("Port:")?.parse().unwrap_or(0),
        };
        Ok((setting, value("Authenticated Proxy Enabled:")? != "0"))
    }

    fn read(&self, name: &str) -> Result<(Service, bool), String> {
        let (web, web_signs_in) = self.setting(WEB, name)?;
        let (secure, secure_signs_in) = self.setting(SECURE, name)?;
        let config = self.run(&["-getautoproxyurl", name])?;
        let discovery = self.run(&["-getproxyautodiscovery", name])?;
        let service = Service {
            name: name.to_string(),
            web,
            secure,
            auto_config: config.lines().any(|line| line.trim() == "Enabled: Yes"),
            auto_discovery: discovery.trim().ends_with(": On"),
        };
        Ok((service, web_signs_in || secure_signs_in))
    }

    fn set(&self, which: &str, name: &str, to: &Setting) -> Result<(), String> {
        let port = to.port.to_string();
        let address = self.run(&[&format!("-set{which}"), name, &to.server, &port]);
        if to.on {
            return address.map(drop);
        }
        // Giving an address turns the proxy on. One that stays off needs no address, so a
        // refusal to take an empty one does not matter.
        self.run(&[&format!("-set{which}state"), name, "off"])
            .map(drop)
    }

    fn set_auto_config(&self, name: &str, on: bool) -> Result<(), String> {
        let to = if on { "on" } else { "off" };
        self.run(&["-setautoproxystate", name, to]).map(drop)
    }

    fn set_auto_discovery(&self, name: &str, on: bool) -> Result<(), String> {
        let to = if on { "on" } else { "off" };
        self.run(&["-setproxyautodiscovery", name, to]).map(drop)
    }

    fn point(&self, service: &Service, penta: &Setting) -> Result<(), String> {
        let name = &service.name;
        self.set(WEB, name, penta)?;
        self.set(SECURE, name, penta)?;
        // Either would be asked before the two above.
        if service.auto_config {
            self.set_auto_config(name, false)?;
        }
        if service.auto_discovery {
            self.set_auto_discovery(name, false)?;
        }
        let (now, _) = self.read(name)?;
        if now.web == *penta && now.secure == *penta && !now.auto_config && !now.auto_discovery {
            Ok(())
        } else {
            Err(format!("macOS did not keep the setting of {name}"))
        }
    }

    /// Put `old` back where the service still has what Penta set. What a person has changed
    /// since is theirs.
    fn put_back(&self, old: &Service, saved: &Saved) -> Result<(), String> {
        let name = &old.name;
        let (now, _) = self.read(name)?;
        let ours = |now: &Setting, old: &Setting| {
            now.same_address(&saved.penta) || (saved.restoring && now.same_address(old))
        };
        for (which, now, old) in [
            (WEB, &now.web, &old.web),
            (SECURE, &now.secure, &old.secure),
        ] {
            if now == old || !ours(now, old) {
                continue;
            }
            self.set(which, name, old)?;
            if !self.setting(which, name)?.0.same_effect(old) {
                return Err(format!("macOS did not keep the setting of {name}"));
            }
        }
        if old.auto_config && !now.auto_config {
            self.set_auto_config(name, true)?;
        }
        if old.auto_discovery && !now.auto_discovery {
            self.set_auto_discovery(name, true)?;
        }
        Ok(())
    }

    /// Put every service back. One that fails does not hold back the others.
    fn put_all_back(&self, root: &WorkspaceRoot) -> Result<(), String> {
        let text = root
            .read_bytes(SAVED, MAX_SAVED)
            .map_err(|e| e.to_string())?;
        let mut saved: Saved =
            serde_json::from_slice(&text).map_err(|e| format!("{SAVED}: {e}"))?;
        if !saved.restoring {
            saved.restoring = true;
            // A full disk must not keep the Mac on a proxy that is going away.
            let _ = save(root, &saved);
        }
        let known = self.services()?;
        let mut failed = None;
        for service in &saved.services {
            // A service removed since has nothing to put back.
            if known.iter().any(|(name, _)| *name == service.name)
                && let Err(e) = self.put_back(service, &saved)
            {
                failed.get_or_insert(e);
            }
        }
        match failed {
            Some(e) => Err(e),
            None => root.remove_file(SAVED).map_err(|e| e.to_string()),
        }
    }
}

fn save(root: &WorkspaceRoot, saved: &Saved) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(saved).map_err(|e| e.to_string())?;
    root.write_private_atomic(SAVED, &text)
        .map_err(|e| e.to_string())
}

/// The Mac's proxy settings as Penta changes them.
pub(crate) struct SystemProxy {
    /// `None` in a headless run, which leaves the Mac alone.
    tool: Option<Tool>,
    dir: PathBuf,
    on: AtomicBool,
    /// Counts the times it was turned off.
    offs: AtomicU64,
    /// Held while the Mac uses this Penta.
    held: Mutex<Option<WorkspaceLock>>,
    _stop: Option<HookGuard>,
}

impl SystemProxy {
    /// For a run that leaves the Mac alone.
    pub(crate) fn detached() -> Arc<SystemProxy> {
        Arc::new(SystemProxy {
            tool: None,
            dir: PathBuf::new(),
            on: AtomicBool::new(false),
            offs: AtomicU64::new(0),
            held: Mutex::new(None),
            _stop: None,
        })
    }

    /// This Mac's; a Global Stop puts the old settings back.
    pub(crate) fn of_this_mac() -> Arc<SystemProxy> {
        match ::host::stop::runtime_dir() {
            Some(dir) if offered() => SystemProxy::over(Path::new(NETWORKSETUP), dir),
            _ => SystemProxy::detached(),
        }
    }

    fn over(tool: &Path, dir: PathBuf) -> Arc<SystemProxy> {
        Arc::new_cyclic(|this: &Weak<SystemProxy>| {
            let this = this.clone();
            let stop = on_stop(move || match this.upgrade().map(|this| this.turn_off()) {
                Some(Ok(true)) => vec![NOTE_BACK.to_string()],
                Some(Err(Fault::NotBack(e))) => vec![format!("{NOTE_NOT_BACK}{e}")],
                _ => Vec::new(),
            });
            SystemProxy {
                tool: Some(Tool(tool.to_path_buf())),
                dir,
                on: AtomicBool::new(false),
                offs: AtomicU64::new(0),
                held: Mutex::new(None),
                _stop: Some(stop),
            }
        })
    }

    pub(crate) fn is_on(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }

    fn held(&self) -> MutexGuard<'_, Option<WorkspaceLock>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock(&self) -> Result<(WorkspaceRoot, WorkspaceLock), Fault> {
        let refused = |e: FsConfinementError| Fault::Refused(e.to_string());
        let root = WorkspaceRoot::open(&self.dir).map_err(refused)?;
        match root.lock_exclusive(LOCK, Duration::ZERO) {
            Ok(lock) => Ok((root, lock)),
            Err(FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                Err(Fault::InUse)
            }
            Err(e) => Err(refused(e)),
        }
    }

    /// Put back what a Penta that did not end well left behind. `false` when there is nothing.
    pub(crate) fn recover(&self) -> Result<bool, Fault> {
        let held = self.held();
        let Some(tool) = &self.tool else {
            return Ok(false);
        };
        if held.is_some() || !self.dir.join(SAVED).exists() {
            return Ok(false);
        }
        let (root, _lock) = match self.lock() {
            Ok(locked) => locked,
            // The one that set it is still there.
            Err(Fault::InUse) => return Ok(false),
            Err(e) => return Err(e),
        };
        tool.put_all_back(&root).map_err(Fault::NotBack)?;
        Ok(true)
    }

    /// Marks when a turn-on was asked for, so that a turn-off after it wins.
    fn asked(&self) -> u64 {
        self.offs.load(Ordering::SeqCst)
    }

    /// Send the Mac's apps to `penta`. Unless it is `Ok`, the settings are as they were, but for
    /// [`Fault::NotBack`]. Blocks.
    fn turn_on(&self, penta: SocketAddr, asked: u64) -> Result<(), Fault> {
        let mut held = self.held();
        if self.asked() != asked {
            return Err(Fault::Stopped);
        }
        if held.is_some() {
            return Ok(());
        }
        let Some(tool) = &self.tool else {
            return Err(Fault::Refused(
                "a headless run leaves this Mac alone".to_string(),
            ));
        };
        policy::fs_root::create_private_dir(&self.dir)
            .map_err(|e| Fault::Refused(e.to_string()))?;
        let (root, lock) = self.lock()?;
        if self.dir.join(SAVED).exists() {
            tool.put_all_back(&root).map_err(Fault::NotBack)?;
        }
        let mut names = tool.services().map_err(Fault::Refused)?;
        names.retain(|(_, enabled)| *enabled);
        let read = each(&names, |(name, _)| {
            tool.in_use(name).then(|| tool.read(name))
        });
        let mut services = Vec::new();
        for one in read.into_iter().flatten() {
            let (service, signs_in) = one.map_err(Fault::Refused)?;
            if signs_in {
                return Err(Fault::SignIn(service.name));
            }
            services.push(service);
        }
        if services.is_empty() {
            return Err(Fault::NoNetwork);
        }
        let saved = Saved {
            penta: Setting {
                on: true,
                server: penta.ip().to_string(),
                port: penta.port(),
            },
            restoring: false,
            services,
        };
        save(&root, &saved).map_err(Fault::Refused)?;
        // One after another: they all write one file of macOS.
        for service in &saved.services {
            if let Err(e) = tool.point(service, &saved.penta) {
                return Err(match tool.put_all_back(&root) {
                    Ok(()) => Fault::Refused(e),
                    Err(back) => Fault::NotBack(back),
                });
            }
        }
        *held = Some(lock);
        self.on.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Put the old settings back. `false` when the Mac does not use this Penta. Blocks.
    pub(crate) fn turn_off(&self) -> Result<bool, Fault> {
        self.offs.fetch_add(1, Ordering::SeqCst);
        let mut held = self.held();
        let (Some(tool), true) = (&self.tool, held.is_some()) else {
            return Ok(false);
        };
        WorkspaceRoot::open(&self.dir)
            .map_err(|e| e.to_string())
            .and_then(|root| tool.put_all_back(&root))
            .map_err(Fault::NotBack)?;
        *held = None;
        self.on.store(false, Ordering::SeqCst);
        Ok(true)
    }
}

/// Whether the switch is shown: only a Mac has these settings.
pub(crate) const fn offered() -> bool {
    cfg!(target_os = "macos")
}

/// [`SystemProxy::turn_off`] for a task that must not block.
pub(crate) async fn turn_off(mac: Arc<SystemProxy>) -> Result<bool, Fault> {
    off_thread(move || mac.turn_off()).await
}

async fn off_thread<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, Fault> + Send + 'static,
) -> Result<T, Fault> {
    tokio::task::spawn_blocking(job)
        .await
        .unwrap_or_else(|e| Err(Fault::NotBack(e.to_string())))
}

impl App {
    /// "Use for this Mac": start the proxy if need be and send the Mac's apps to it, or put the
    /// Mac's old settings back.
    pub fn toggle_mac_proxy(&mut self) {
        let Some(host) = self.tool_host() else {
            return;
        };
        if self.proxy_busy {
            return;
        }
        self.proxy_busy = true;
        let mac = Arc::clone(&self.mac_proxy);
        if mac.is_on() {
            self.spawn(turn_off(mac), |app, _, result| {
                app.proxy_busy = false;
                match result {
                    Ok(_) => app.toast(Tone::Neutral, app.text("shell.mac_proxy.off")),
                    Err(e) => app.mac_proxy_failed(&e),
                }
            });
            return;
        }
        let asked = mac.asked();
        let running = host.proxy_addr();
        let start = host.start_proxy();
        let turn_on = async move {
            let addr = match running.await {
                Some(addr) => addr,
                None => start.await.map_err(Fault::NoProxy)?,
            };
            let addr = addr
                .parse()
                .map_err(|e| Fault::NoProxy(format!("{addr}: {e}")))?;
            off_thread(move || mac.turn_on(addr, asked)).await
        };
        self.launch_browser(turn_on, |app, result| {
            app.proxy_busy = false;
            match result {
                Ok(()) => app.toast(Tone::Success, app.text("shell.mac_proxy.on")),
                Err(e) => app.mac_proxy_failed(&e),
            }
        });
    }

    /// The proxy is about to go with its workspace or the app: the Mac must not stay on it.
    pub(crate) fn leave_mac_proxy(&mut self) {
        if let Err(e) = self.mac_proxy.turn_off() {
            self.mac_proxy_failed(&e);
        }
    }

    pub(crate) fn mac_proxy_failed(&mut self, e: &Fault) {
        self.toast(Tone::Danger, e.words(self));
    }

    /// Say what the start did about settings left behind by a crash.
    pub(crate) fn mac_proxy_recovered(&mut self, result: Result<bool, Fault>) {
        match result {
            Ok(false) => {}
            Ok(true) => self.toast(Tone::Neutral, self.text("shell.mac_proxy.recovered")),
            Err(e) => self.mac_proxy_failed(&e),
        }
    }
}

#[cfg(test)]
#[path = "system_proxy/tests.rs"]
mod tests;
