//! The Mac's own proxy settings, pointed at Penta so that every app that follows them shows up
//! in History, and put back afterwards.
//!
//! What was set before is written to a file only its owner can read before anything changes, and
//! the file goes once it is back. A lock held meanwhile tells a crash from another Penta: the
//! file without the lock was left behind, and the next start puts it back. What belongs to a
//! network location that is not the current one waits in the file until that location is back.

use std::collections::HashSet;
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime};

use policy::stop::{HookGuard, on_stop};
use policy::{FsConfinementError, WorkspaceLock, WorkspaceRoot};
use serde::{Deserialize, Serialize};
use weft::Proxy;
use weft::kit::Tone;

use crate::App;

const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const SAVED: &str = "mac-proxy.json";
const LOCK: &str = "mac-proxy.lock";
const MAX_SAVED: u64 = 1024 * 1024;
const PLUTIL: &str = "/usr/bin/plutil";
const PREFERENCES: &str = "/Library/Preferences/SystemConfiguration/preferences.plist";
/// How long one change of the switch may take: macOS may ask for a password.
const WAIT: Duration = Duration::from_secs(60);
/// The same while Penta quits, with its window waiting.
const LEAVING: Duration = Duration::from_secs(15);
/// How often the watch looks whether the Mac's network settings have changed.
const LOOK_EVERY: Duration = Duration::from_secs(10);

/// What a Global Stop says of it.
pub(super) const NOTE_BACK: &str = "This Mac no longer uses Penta as its proxy.";
/// Followed by why.
pub(super) const NOTE_NOT_BACK: &str = "This Mac's proxy settings could not be put back: ";
/// Followed by the services.
pub(super) const NOTE_ELSEWHERE: &str = "Another network location of this Mac still uses Penta: ";

/// How far the old settings are back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Back {
    /// Nothing was Penta's.
    NotOn,
    All,
    /// But for these services, which are in a network location that is not the current one.
    /// macOS changes the current one only; the file stays until theirs is.
    ButFor(String),
}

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
    /// What to keep of a setting that already sends apps to `penta`, which a Penta before this
    /// one left or a person typed in: nothing, since that address answers only while Penta
    /// runs.
    fn unless(self, penta: &Setting) -> Setting {
        if self.on && self.same_address(penta) {
            return Setting {
                on: false,
                server: String::new(),
                port: 0,
            };
        }
        self
    }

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

/// What is to be put back in one service.
#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    /// Its id, which a new name does not change.
    id: String,
    penta: Setting,
    /// Putting back has begun: a setting that has its old address again may still have to be
    /// turned off.
    restoring: bool,
    old: Service,
}

#[derive(Debug, Serialize, Deserialize)]
struct Saved {
    services: Vec<Entry>,
}

/// The network services as macOS keeps them.
struct Network {
    /// Those of the current network location that `networksetup` can change.
    here: Vec<Listed>,
    /// The names of more of those, which no id was found for: with a new name they could not
    /// be found again.
    without_id: Vec<String>,
    /// The ids of the current location's, those macOS hides among them.
    location: HashSet<String>,
    /// The ids of every location's.
    exist: HashSet<String>,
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

struct Listed {
    id: String,
    /// What `networksetup` calls it, which is not always what the preferences do.
    name: String,
    enabled: bool,
}

/// The programs that read and change the settings, or what stands in for them in a test.
struct Programs {
    networksetup: PathBuf,
    plutil: PathBuf,
    /// Where macOS keeps the network services.
    preferences: PathBuf,
}

impl Programs {
    /// Use them for at most `limit` in all.
    fn within(&self, limit: Duration) -> Tool<'_> {
        Tool {
            programs: self,
            until: Instant::now() + limit,
        }
    }
}

struct Tool<'a> {
    programs: &'a Programs,
    until: Instant,
}

impl Tool<'_> {
    fn run(&self, args: &[&str]) -> Result<String, String> {
        self.ask(&self.programs.networksetup, args)
    }

    /// The text at `key` of the network preferences, or the keys there, one on each line.
    /// `None` when there is no such key.
    fn preference(&self, key: &str) -> Result<Option<String>, String> {
        let file = self.programs.preferences.display().to_string();
        let said = self.ask(
            &self.programs.plutil,
            &["-extract", key, "raw", "-o", "-", &file],
        );
        match said {
            Ok(said) => Ok(Some(said.trim_end_matches('\n').to_string())),
            Err(e) if e.contains("No value at that key path") => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn network(&self) -> Result<Network, String> {
        let needed = |key: &str| {
            self.preference(key)?
                .ok_or_else(|| format!("the network preferences have no {key}"))
        };
        let set = needed("CurrentSet")?;
        let set = set.trim_start_matches("/Sets/");
        let ids = needed(&format!("Sets.{set}.Network.Service"))?;
        let ids: Vec<&str> = ids.lines().collect();
        let kept = each(&ids, |id| {
            let name = self.preference(&format!("NetworkServices.{id}.UserDefinedName"))?;
            let device = self.preference(&format!("NetworkServices.{id}.Interface.DeviceName"))?;
            Ok::<_, String>((name, device))
        });
        let kept: Vec<_> = kept.into_iter().collect::<Result<_, _>>()?;
        // The preferences say "iPhone" where `networksetup` says "iPhone USB": what no name
        // matches is found by its device, unless two services share that.
        let id_of = |name: &str, device: &str| {
            let named = |(kept, _): &(Option<String>, _)| kept.as_deref() == Some(name);
            let at = kept.iter().position(named).or_else(|| {
                let on_device = |at: &usize| kept[*at].1.as_deref() == Some(device);
                let mut same = (0..kept.len()).filter(on_device);
                same.next().filter(|_| same.next().is_none())
            })?;
            Some(ids[at].to_string())
        };
        let mut here = Vec::new();
        let mut without_id = Vec::new();
        for (name, device, enabled) in self.listed()? {
            match id_of(&name, &device) {
                Some(id) => here.push(Listed { id, name, enabled }),
                None if enabled => without_id.push(name),
                None => {}
            }
        }
        let exist = needed("NetworkServices")?;
        Ok(Network {
            here,
            without_id,
            location: ids.iter().map(ToString::to_string).collect(),
            exist: exist.lines().map(str::to_string).collect(),
        })
    }

    fn ask(&self, program: &Path, args: &[&str]) -> Result<String, String> {
        let program_name = program.file_name().unwrap_or_default().display();
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{program_name}: {e}"))?;
        // Its answers are a few lines, far under what a pipe holds.
        let status = loop {
            match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) => break status,
                None if Instant::now() > self.until => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{program_name} did not answer"));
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
            || format!("{program_name}: {status}"),
            |line| line.trim_start_matches("** Error: ").to_string(),
        ))
    }

    /// The network services `networksetup` can change: name, device, whether it is enabled.
    fn listed(&self) -> Result<Vec<(String, String, bool)>, String> {
        let said = self.run(&["-listnetworkserviceorder"])?;
        let mut lines = said.lines();
        let mut listed = Vec::new();
        // "(1) Wi-Fi", or "(*) Wi-Fi" when disabled, then "(Hardware Port: Wi-Fi, Device: en0)".
        while let Some(line) = lines.next() {
            let Some((order, name)) = line
                .strip_prefix('(')
                .and_then(|line| line.split_once(") "))
            else {
                continue;
            };
            let device = lines
                .next()
                .and_then(|line| line.rsplit_once("Device: "))
                .map_or("", |(_, device)| device.trim_end_matches(')'));
            listed.push((name.to_string(), device.to_string(), order != "*"));
        }
        Ok(listed)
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
    fn put_back(&self, name: &str, entry: &Entry) -> Result<(), String> {
        let old = &entry.old;
        let (now, _) = self.read(name)?;
        let ours = |now: &Setting, old: &Setting| {
            now.same_address(&entry.penta) || (entry.restoring && now.same_address(old))
        };
        let untouched = ours(&now.web, &old.web) && ours(&now.secure, &old.secure);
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
        // Either would be asked before a proxy the person has chosen.
        if untouched && old.auto_config && !now.auto_config {
            self.set_auto_config(name, true)?;
        }
        if untouched && old.auto_discovery && !now.auto_discovery {
            self.set_auto_discovery(name, true)?;
        }
        Ok(())
    }

    /// Put every service back. One that fails does not hold back the others. What is left is
    /// of other network locations and stays in the file, as does what failed.
    fn put_all_back(&self, root: &WorkspaceRoot) -> Result<Vec<Entry>, String> {
        let text = root
            .read_bytes(SAVED, MAX_SAVED)
            .map_err(|e| e.to_string())?;
        let mut saved: Saved =
            serde_json::from_slice(&text).map_err(|e| format!("{SAVED}: {e}"))?;
        for entry in &mut saved.services {
            entry.restoring = true;
        }
        // A full disk must not keep the Mac on a proxy that is going away.
        let _ = save(root, &saved);
        let network = self.network()?;
        let mut failed = None;
        saved.services.retain(|entry| {
            let back = match network.here.iter().find(|here| here.id == entry.id) {
                Some(here) => self.put_back(&here.name, entry),
                None if network.location.contains(&entry.id) => Err(format!(
                    "macOS does not tell the name of {}",
                    entry.old.name
                )),
                // Of another location, or removed since: then nothing is to be put back.
                None => return network.exist.contains(&entry.id),
            };
            back.map_err(|e| failed.get_or_insert(e)).is_err()
        });
        if !saved.services.is_empty() {
            let _ = save(root, &saved);
        } else {
            root.remove_file(SAVED).map_err(|e| e.to_string())?;
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(saved.services),
        }
    }
}

/// What to tell of what [`Tool::put_all_back`] left.
fn told(left: &[Entry]) -> Back {
    if left.is_empty() {
        return Back::All;
    }
    let names: Vec<&str> = left.iter().map(|entry| entry.old.name.as_str()).collect();
    Back::ButFor(names.join(", "))
}

fn save(root: &WorkspaceRoot, saved: &Saved) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(saved).map_err(|e| e.to_string())?;
    root.write_private_atomic(SAVED, &text)
        .map_err(|e| e.to_string())
}

/// The Mac's proxy settings as Penta changes them.
pub(crate) struct SystemProxy {
    /// `None` in a headless run, which leaves the Mac alone.
    programs: Option<Programs>,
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
            programs: None,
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
            Some(dir) if offered() => {
                let programs = Programs {
                    networksetup: NETWORKSETUP.into(),
                    plutil: PLUTIL.into(),
                    preferences: PREFERENCES.into(),
                };
                SystemProxy::over(programs, dir)
            }
            _ => SystemProxy::detached(),
        }
    }

    fn over(programs: Programs, dir: PathBuf) -> Arc<SystemProxy> {
        Arc::new_cyclic(|this: &Weak<SystemProxy>| {
            let this = this.clone();
            let stop = on_stop(move || match this.upgrade().map(|this| this.turn_off()) {
                Some(Ok(Back::All)) => vec![NOTE_BACK.to_string()],
                Some(Ok(Back::ButFor(names))) => {
                    vec![NOTE_BACK.to_string(), format!("{NOTE_ELSEWHERE}{names}")]
                }
                Some(Err(Fault::NotBack(e))) => vec![format!("{NOTE_NOT_BACK}{e}")],
                _ => Vec::new(),
            });
            SystemProxy {
                programs: Some(programs),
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

    /// Put back what a Penta that did not end well, or another network location, left behind.
    fn recover(&self) -> Result<Back, Fault> {
        let held = self.held();
        let Some(programs) = &self.programs else {
            return Ok(Back::NotOn);
        };
        if held.is_some() || !self.dir.join(SAVED).exists() {
            return Ok(Back::NotOn);
        }
        let (root, _lock) = match self.lock() {
            Ok(locked) => locked,
            // The one that set it is still there.
            Err(Fault::InUse) => return Ok(Back::NotOn),
            Err(e) => return Err(e),
        };
        let left = programs.within(WAIT).put_all_back(&root);
        left.map(|left| told(&left)).map_err(Fault::NotBack)
    }

    /// Marks when a turn-on was asked for, so that a turn-off after it wins.
    fn asked(&self) -> u64 {
        self.offs.load(Ordering::SeqCst)
    }

    /// Send the Mac's apps to `penta`; says whether they had a proxy before. Unless it is `Ok`,
    /// the settings are as they were, but for [`Fault::NotBack`]. Blocks.
    fn turn_on(&self, penta: SocketAddr, asked: u64) -> Result<bool, Fault> {
        let mut held = self.held();
        if self.asked() != asked {
            return Err(Fault::Stopped);
        }
        if held.is_some() {
            return Ok(false);
        }
        let Some(programs) = &self.programs else {
            return Err(Fault::Refused(
                "a headless run leaves this Mac alone".to_string(),
            ));
        };
        policy::fs_root::create_private_dir(&self.dir)
            .map_err(|e| Fault::Refused(e.to_string()))?;
        let (root, lock) = self.lock()?;
        let tool = programs.within(WAIT);
        let mut services = Vec::new();
        if self.dir.join(SAVED).exists() {
            services = tool.put_all_back(&root).map_err(Fault::NotBack)?;
        }
        let elsewhere = services.len();
        let penta = Setting {
            on: true,
            server: penta.ip().to_string(),
            port: penta.port(),
        };
        let network = tool.network().map_err(Fault::Refused)?;
        if let Some(name) = network.without_id.iter().find(|name| tool.in_use(name)) {
            return Err(Fault::Refused(format!(
                "macOS does not tell the id of {name}"
            )));
        }
        let read = each(&network.here, |service| {
            (service.enabled && tool.in_use(&service.name)).then(|| tool.read(&service.name))
        });
        for (service, one) in network.here.iter().zip(read) {
            let Some(one) = one else { continue };
            let (mut old, signs_in) = one.map_err(Fault::Refused)?;
            if signs_in {
                return Err(Fault::SignIn(old.name));
            }
            old.web = old.web.unless(&penta);
            old.secure = old.secure.unless(&penta);
            services.push(Entry {
                id: service.id.clone(),
                penta: penta.clone(),
                restoring: false,
                old,
            });
        }
        if services.len() == elsewhere {
            return Err(Fault::NoNetwork);
        }
        let saved = Saved { services };
        save(&root, &saved).map_err(Fault::Refused)?;
        // One after another: they all write one file of macOS.
        for entry in &saved.services[elsewhere..] {
            if let Err(e) = tool.point(&entry.old, &penta) {
                return Err(match programs.within(WAIT).put_all_back(&root) {
                    Ok(_) => Fault::Refused(e),
                    Err(back) => Fault::NotBack(back),
                });
            }
        }
        *held = Some(lock);
        self.on.store(true, Ordering::SeqCst);
        Ok(saved.services[elsewhere..]
            .iter()
            .any(|Entry { old, .. }| old.web.on || old.secure.on || old.auto_config))
    }

    /// Put the old settings back. Blocks.
    pub(crate) fn turn_off(&self) -> Result<Back, Fault> {
        self.turn_off_within(WAIT)
    }

    /// [`SystemProxy::turn_off`] for a Penta that is about to end.
    pub(crate) fn leave(&self) -> Result<Back, Fault> {
        self.turn_off_within(LEAVING)
    }

    fn turn_off_within(&self, limit: Duration) -> Result<Back, Fault> {
        self.offs.fetch_add(1, Ordering::SeqCst);
        let mut held = self.held();
        let (Some(programs), true) = (&self.programs, held.is_some()) else {
            return Ok(Back::NotOn);
        };
        let left = WorkspaceRoot::open(&self.dir)
            .map_err(|e| e.to_string())
            .and_then(|root| programs.within(limit).put_all_back(&root))
            .map_err(Fault::NotBack)?;
        *held = None;
        self.on.store(false, Ordering::SeqCst);
        Ok(told(&left))
    }

    /// When the Mac's network settings last changed, which a change of location does too.
    fn settings_changed(&self) -> Option<SystemTime> {
        let programs = self.programs.as_ref()?;
        let meta = std::fs::metadata(&programs.preferences).ok()?;
        meta.modified().ok()
    }
}

/// Whether the switch is shown: only a Mac has these settings.
pub(crate) const fn offered() -> bool {
    cfg!(target_os = "macos")
}

/// Puts back what an earlier Penta left, now and, for another network location, when that
/// location is back. On a thread of its own, since each setting is a program to run.
pub(crate) fn watch(mac: &Arc<SystemProxy>, ui: Proxy<App>) {
    if mac.programs.is_none() {
        return;
    }
    let mac = Arc::downgrade(mac);
    std::thread::spawn(move || {
        let mut first = true;
        let mut seen = None;
        let mut last = Ok(Back::NotOn);
        while let Some(mac) = mac.upgrade() {
            let changed = mac.settings_changed();
            if first || last.is_err() || changed != seen {
                seen = changed;
                let result = mac.recover();
                let news = match &result {
                    Ok(Back::NotOn) => false,
                    Ok(Back::ButFor(_)) => first,
                    _ => result != last,
                };
                if news {
                    let result = result.clone();
                    ui.send(move |app: &mut App, _| app.mac_proxy_recovered(&result, first));
                }
                last = result;
                first = false;
            }
            drop(mac);
            std::thread::sleep(LOOK_EVERY);
        }
    });
}

/// [`SystemProxy::turn_off`] for a task that must not block.
pub(crate) async fn turn_off(mac: Arc<SystemProxy>) -> Result<Back, Fault> {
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
                    Ok(back) => {
                        app.toast(Tone::Neutral, app.text("shell.mac_proxy.off"));
                        app.mac_proxy_left(&back);
                    }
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
                Ok(had_proxy) => {
                    app.mac_proxy_warned = false;
                    app.toast(Tone::Success, app.text("shell.mac_proxy.on"));
                    if had_proxy {
                        app.toast(Tone::Warning, app.text("shell.mac_proxy.old_proxy"));
                    }
                }
                Err(e) => app.mac_proxy_failed(&e),
            }
        });
    }

    /// Whether Penta may quit: the Mac's old settings are back, or the person was told that
    /// they are not and quits again.
    pub(crate) fn mac_proxy_lets_go(&mut self) -> bool {
        let words = match self.mac_proxy.leave() {
            // The next time nothing is Penta's to put back.
            Ok(back @ Back::ButFor(_)) => {
                self.mac_proxy_left(&back);
                "shell.mac_proxy.quit_elsewhere"
            }
            Ok(_) => return true,
            Err(_) if self.mac_proxy_warned => return true,
            Err(e) => {
                self.mac_proxy_warned = true;
                self.mac_proxy_failed(&e);
                "shell.mac_proxy.quit_again"
            }
        };
        self.toast(Tone::Warning, self.text(words));
        false
    }

    /// The switch is off: say what still points to Penta.
    pub(crate) fn mac_proxy_left(&mut self, back: &Back) {
        self.mac_proxy_warned = false;
        if let Back::ButFor(names) = back {
            let words = self.format("shell.mac_proxy.elsewhere", &[("names", names)]);
            self.toast(Tone::Warning, words);
        }
    }

    pub(crate) fn mac_proxy_failed(&mut self, e: &Fault) {
        self.toast(Tone::Danger, e.words(self));
    }

    /// Say what was done about settings left behind, by a crash if it is `at_start`.
    fn mac_proxy_recovered(&mut self, result: &Result<Back, Fault>, at_start: bool) {
        match result {
            Ok(Back::All) if at_start => {
                self.toast(Tone::Neutral, self.text("shell.mac_proxy.recovered"));
            }
            Ok(Back::All) => self.toast(Tone::Neutral, self.text("shell.mac_proxy.off")),
            Ok(back) => self.mac_proxy_left(back),
            Err(e) => self.mac_proxy_failed(e),
        }
    }
}

#[cfg(test)]
#[path = "system_proxy/tests.rs"]
mod tests;
