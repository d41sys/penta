//! The person's phone on the same network: a port on one private address, opened only by the
//! person here. The listener, who may use it and when it closes are the proxy's; this holds
//! what the window shows of it.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use proxy::{
    LanAddress, PairedPhone, PhoneCapture, PhoneEnded, PhoneError, PhoneOptions, PhonePage,
    PhoneStatus, WaitingPhone,
};
use weft::kit::Tone;
use weft::{Act, Icon};

use super::host::running_proxy;
use crate::App;
use crate::host::Host;

/// The open port, if there is one. Dropping it closes the port.
pub(crate) type Slot = Arc<Mutex<Option<PhoneCapture>>>;

/// What is remembered of the phone port between runs, in the person's own settings.
const GROUP: &str = "phone";

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct Prefs {
    /// The port number used last, `0` before the first: one the system picked, which no web
    /// page can guess and the phone need not be told anew.
    port: u16,
}

fn lock(slot: &Slot) -> MutexGuard<'_, Option<PhoneCapture>> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Host {
    /// Open the phone port on `ip`, starting the proxy first. Only a press in this window
    /// calls it: nothing saved, and nothing an agent or a plugin can reach, opens a port.
    /// On `port` when it is free there, any other when not or when it is `0`. Resolves to the
    /// proxy's own address and the port's state.
    pub fn open_phone(
        &self,
        ip: IpAddr,
        port: u16,
        page: PhonePage,
    ) -> impl Future<Output = Result<(String, PhoneStatus), String>> + Send + 'static {
        let proxy = Arc::clone(&self.proxy);
        let slot = Arc::clone(&self.phone);
        let start = self.start_proxy();
        let words = crate::i18n::words();
        async move {
            let (local, _) = running_proxy(&proxy, start, &words).await?;
            let guard = proxy.lock().await;
            let running = guard
                .as_ref()
                .ok_or_else(|| words.get("shell.browser.proxy_stopped").to_string())?;
            let mut options = PhoneOptions::new(ip, port);
            options.page = page;
            let capture = match running.phone_listener(options.clone()).await {
                Err(PhoneError::Io(_)) => {
                    options.port = 0;
                    running.phone_listener(options).await
                }
                other => other,
            }
            .map_err(|e| e.to_string())?;
            let status = capture.status();
            *lock(&slot) = Some(capture);
            Ok((local.to_string(), status))
        }
    }

    /// Act on the open port; `None` when it is not open.
    pub fn with_phone<T>(&self, act: impl FnOnce(&PhoneCapture) -> T) -> Option<T> {
        lock(&self.phone).as_ref().map(act)
    }

    pub fn close_phone(&self) {
        lock(&self.phone).take();
    }
}

/// What the window shows of the phone port.
#[derive(Default)]
pub struct State {
    /// `None` while no port is open. Times are rounded up to whole minutes, so that the
    /// window is drawn again only when what it says changes.
    pub status: Option<PhoneStatus>,
    /// The private addresses of this computer, as last read.
    pub addresses: Vec<LanAddress>,
    /// The one to open on; none when each is of a tunnel or a virtual network and the person
    /// has not chosen.
    pub address: Option<usize>,
    pub address_open: bool,
    /// The name being typed for each device that waits.
    pub names: HashMap<u32, String>,
    pub opening: bool,
    pub menu: weft::kit::DropdownModel,
    /// The pairing address as a QR code.
    pub qr: Option<Icon>,
}

/// `PENTA_PHONE_SAMPLE` in a debug build: the page is shown with a made-up network, device and
/// code, and no port is opened. The layout lint and the scripts use it, so that the page reads
/// the same on every machine; a release build never looks at it.
fn sample() -> bool {
    cfg!(debug_assertions) && std::env::var_os("PENTA_PHONE_SAMPLE").is_some()
}

fn sample_address() -> IpAddr {
    IpAddr::from([192, 168, 1, 20])
}

fn sample_status() -> PhoneStatus {
    let phone = |last: u8| IpAddr::from([192, 168, 1, last]);
    PhoneStatus {
        addr: SocketAddr::new(sample_address(), 8788),
        pairing: Some(("http://192.168.1.20:8788/pair/k7m2pq9d".to_string(), 299)),
        waiting: vec![WaitingPhone {
            id: 2,
            ip: phone(31),
            agent: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36".to_string(),
        }],
        devices: vec![PairedPhone {
            id: 1,
            name: "iPhone".to_string(),
            password: "h4tq8nzw3k".to_string(),
            ip: phone(27),
            address_only: None,
            reaches_this_computer: false,
            sessions: false,
            seen: true,
        }],
        withdrawn: false,
        full: false,
        idle_left: 1800,
        ended: None,
    }
}

/// Read the addresses this computer has now.
pub fn read_addresses(app: &mut App) {
    let chosen = chosen(app).map(|a| a.ip);
    app.phone.addresses = if sample() {
        vec![LanAddress {
            interface: "en0".to_string(),
            ip: sample_address(),
            usual: true,
        }]
    } else {
        proxy::lan_addresses()
    };
    let addresses = &app.phone.addresses;
    app.phone.address = addresses
        .iter()
        .position(|a| Some(a.ip) == chosen)
        .or_else(|| addresses.iter().position(|a| a.usual));
}

fn chosen(app: &App) -> Option<&LanAddress> {
    app.phone.address.and_then(|i| app.phone.addresses.get(i))
}

/// Open the port on the chosen address.
pub fn open(app: &mut App) {
    if sample() {
        show(app, sample_status());
        return;
    }
    let Some(ip) = chosen(app).map(|a| a.ip) else {
        return;
    };
    let Some(host) = app.tool_host() else {
        return;
    };
    if app.phone.opening {
        return;
    }
    app.phone.opening = true;
    let port = app.settings.group::<Prefs>(GROUP).0.port;
    app.spawn(
        host.open_phone(ip, port, page(app)),
        move |app, _, result| {
            app.phone.opening = false;
            match result {
                Ok((local, status)) => {
                    app.proxy_addr = Some(local);
                    if status.addr.port() != port {
                        let port = status.addr.port();
                        app.save_setting(GROUP, &Prefs { port });
                    }
                    let words = app.format("phone.opened", &[("addr", &status.addr.to_string())]);
                    show(app, status);
                    app.toast(Tone::Success, words);
                }
                Err(e) => {
                    // The network may have changed since the addresses were read.
                    read_addresses(app);
                    app.toast(Tone::Danger, app.format("phone.open_failed", &[("e", &e)]));
                }
            }
        },
    );
}

/// The words of the pages the phone is shown, in the window's language.
fn page(app: &App) -> PhonePage {
    let say = |key: &str| app.text(key).to_string();
    let all = |keys: &[&str]| keys.iter().map(|k| say(k)).collect();
    PhonePage {
        title: say("phone.page.title"),
        waiting: say("phone.page.waiting"),
        refused: say("phone.page.refused"),
        bad_code: say("phone.page.bad_code"),
        server: say("phone.page.server"),
        port: say("phone.page.port"),
        user_name: say("phone.page.user_name"),
        password: say("phone.page.password"),
        download: say("phone.page.download"),
        fingerprint: say("phone.page.fingerprint"),
        compare: say("phone.page.compare"),
        ios_heading: say("phone.page.ios_heading"),
        ios_steps: all(&[
            "phone.page.ios_install",
            "phone.page.ios_trust",
            "phone.page.ios_proxy",
        ]),
        android_heading: say("phone.page.android_heading"),
        android_steps: all(&[
            "phone.page.android_install",
            "phone.page.android_compare",
            "phone.page.android_proxy",
            "phone.page.android_password",
            "phone.page.android_apps",
        ]),
        cleartext: say("phone.page.cleartext"),
    }
}

/// `status` as the window says it.
fn rounded(mut status: PhoneStatus) -> PhoneStatus {
    status.idle_left = status.idle_left.div_ceil(60);
    if let Some((_, left)) = &mut status.pairing {
        *left = left.div_ceil(60);
    }
    status
}

/// Take the port's state into the window. Whether anything it shows changed.
pub fn show(app: &mut App, status: PhoneStatus) -> bool {
    if let Some(why) = status.ended {
        forget(app);
        let key = match why {
            PhoneEnded::Closed => "phone.closed",
            PhoneEnded::ProxyStopped => "phone.closed_proxy",
            PhoneEnded::Idle => "phone.closed_idle",
            PhoneEnded::AddressGone => "phone.closed_address",
            PhoneEnded::Slept => "phone.closed_slept",
        };
        app.toast(Tone::Neutral, app.text(key));
        return true;
    }
    let status = rounded(status);
    let shown = app.phone.status.as_ref();
    if shown == Some(&status) {
        return false;
    }
    let url = status.pairing.as_ref().map(|(url, _)| url);
    if url != shown.and_then(|s| s.pairing.as_ref()).map(|(url, _)| url) {
        app.phone.qr = url.and_then(|url| qr(url));
    }
    let mut arrived = false;
    for waiting in &status.waiting {
        if !app.phone.names.contains_key(&waiting.id) {
            let name = suggested(&waiting.agent, &status, &app.phone.names);
            app.phone.names.insert(waiting.id, name);
            arrived = true;
        }
    }
    let withdrawn = status.withdrawn && !shown.is_some_and(|s| s.withdrawn);
    let full = status.full && !shown.is_some_and(|s| s.full);
    app.phone.status = Some(status);
    if withdrawn {
        app.toast(Tone::Warning, app.text("phone.code_withdrawn"));
    }
    if full {
        app.toast(Tone::Warning, app.text("phone.full"));
    }
    if arrived {
        app.toast(Tone::Warning, app.text("phone.a_device_waits"));
    }
    true
}

/// A name to offer for a device, from what it says it is, that no other has.
fn suggested(agent: &str, status: &PhoneStatus, typed: &HashMap<u32, String>) -> String {
    let kind = ["iPhone", "iPad", "Android"]
        .into_iter()
        .find(|kind| agent.contains(kind))
        .unwrap_or("Phone");
    let taken = |name: &str| {
        status.devices.iter().any(|d| d.name == name) || typed.values().any(|n| n == name)
    };
    let mut name = kind.to_string();
    let mut n = 1_u32;
    while taken(&name) {
        n += 1;
        name = format!("{kind} {n}");
    }
    name
}

fn forget(app: &mut App) {
    if let Some(host) = &app.host {
        host.close_phone();
    }
    let addresses = std::mem::take(&mut app.phone.addresses);
    let address = app.phone.address;
    app.phone = State {
        addresses,
        address,
        ..State::default()
    };
}

/// Ask the port how it is now.
pub fn refresh(app: &mut App) -> bool {
    match app
        .host
        .as_ref()
        .and_then(|h| h.with_phone(PhoneCapture::status))
    {
        Some(status) => show(app, status),
        None => false,
    }
}

/// [`refresh`] on a timer, while a port is open.
pub fn tick(app: &mut App, act: &mut Act) {
    if !refresh(app) {
        act.view_unchanged();
    }
}

/// Close the port and every connection through it.
pub fn close(app: &mut App) {
    if sample() {
        forget(app);
        return;
    }
    if let Some(status) = app.host.as_ref().and_then(|h| {
        h.with_phone(|p| {
            p.close();
            p.status()
        })
    }) {
        show(app, status);
    }
}

pub fn new_code(app: &mut App) {
    if let Some(Err(e)) = app
        .host
        .as_ref()
        .and_then(|h| h.with_phone(PhoneCapture::new_code))
    {
        app.toast(Tone::Danger, e.to_string());
    }
    refresh(app);
}

pub fn allow(app: &mut App, id: u32) {
    let name = app.phone.names.get(&id).cloned().unwrap_or_default();
    match app
        .host
        .as_ref()
        .and_then(|h| h.with_phone(|p| p.allow(id, &name)))
    {
        Some(Err(PhoneError::Name)) => {
            app.toast(Tone::Danger, app.text("phone.name_needed"));
        }
        Some(Err(e)) => app.toast(Tone::Danger, e.to_string()),
        Some(Ok(())) => app.toast(
            Tone::Success,
            app.format("phone.allowed", &[("name", &name.trim())]),
        ),
        None => {}
    }
    refresh(app);
}

pub fn change(app: &mut App, act: impl FnOnce(&PhoneCapture)) {
    if let Some(host) = &app.host {
        host.with_phone(act);
    }
    refresh(app);
}

/// `url` as a QR code, dark squares on nothing: the caller puts it on white.
fn qr(url: &str) -> Option<Icon> {
    use std::fmt::Write as _;
    let code = qrcode::QrCode::new(url.as_bytes()).ok()?;
    let width = code.width();
    let mut path = String::new();
    for (at, color) in code.to_colors().into_iter().enumerate() {
        if color == qrcode::Color::Dark {
            let _ = write!(path, "M{} {}h1v1h-1z", at % width, at / width);
        }
    }
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {width}\"><path fill=\"#000\" d=\"{path}\"/></svg>"
    );
    Icon::from_svg("phone-pairing", &svg).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpStream};
    use std::time::{Duration, Instant};

    use weft::Runtime;

    use super::*;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::panes::settings::{Section, open_section};

    fn settle(rt: &mut Runtime<App>) {
        for _ in 0..20 {
            rt.run_proxied();
            rt.advance(0.1);
        }
    }

    /// Wait for what the host's threads send back.
    fn until(rt: &mut Runtime<App>, done: impl Fn(&App) -> bool) {
        let started = Instant::now();
        while !done(rt.state()) {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "never happened"
            );
            rt.run_proxied();
            std::thread::yield_now();
        }
        settle(rt);
    }

    fn get(at: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(at).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {at}\r\nUser-Agent: Mozilla/5.0 (iPhone)\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    }

    /// The listener goes with its next turn after a close; until then it drops what it takes.
    fn gone(at: SocketAddr) {
        let started = Instant::now();
        while TcpStream::connect(at).is_ok() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the port stayed open"
            );
            std::thread::yield_now();
        }
    }

    /// Loopback stands for the network: no test opens a port to one.
    fn on_loopback(app: &mut App) {
        app.phone.addresses = vec![LanAddress {
            interface: "en0".to_string(),
            ip: IpAddr::from(Ipv4Addr::LOCALHOST),
            usual: true,
        }];
        app.phone.address = Some(0);
    }

    /// Pictures of the page as it is, when `PENTA_PHONE_SHOTS` names a folder: both widths,
    /// themes and languages.
    fn pictures(rt: &mut Runtime<App>, state: &str) {
        let Some(dir) = std::env::var_os("PENTA_PHONE_SHOTS").map(std::path::PathBuf::from) else {
            return;
        };
        std::fs::create_dir_all(&dir).unwrap();
        let mut opts = weft::script::Options::new("phone-shots", &dir);
        opts.pictures = true;
        for (locale, query) in [("en", "your phone"), ("vi", "điện thoại của bạn")] {
            rt.update(|app, _| app.scope.query = query.to_string());
            for (w, h) in [(1280, 900), (480, 1500)] {
                for scheme in ["light", "dark"] {
                    let file = |part: &str| {
                        dir.join(format!("{state}-{locale}-{w}-{scheme}{part}.png"))
                            .display()
                            .to_string()
                    };
                    let script = format!(
                        "size {w} {h}\nlocale {locale}\nscheme {scheme}\nscroll settings-scroll -5000\ntick 2000\nsettle\nshot {}\nscroll-to-end settings-scroll\ntick 500\nsettle\nshot {}\n",
                        file(""),
                        file("-end"),
                    );
                    weft::script::run(rt, &script, &opts).unwrap();
                }
            }
        }
        rt.update(|app, _| app.scope.query.clear());
        weft::script::run(rt, "size 1280 800\nlocale en\nsettle\n", &opts).unwrap();
    }

    #[test]
    fn a_port_opens_at_the_persons_press_and_closes_with_the_workspace() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        // A free port for the proxy, so that no Penta that is running is in the way.
        let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let host = rt.state().host.clone().unwrap();
        host.runtime()
            .block_on(host.save_listener("127.0.0.1".to_string(), free))
            .unwrap();
        rt.update(|app, act| open_section(app, act, Section::Proxy));
        settle(&mut rt);
        // Nothing opens by opening the workspace or the page.
        assert!(host.with_phone(|_| ()).is_none());
        assert!(rt.state().phone.status.is_none());

        rt.update(|app, _| on_loopback(app));
        settle(&mut rt);
        pictures(&mut rt, "closed");
        assert!(rt.press_key("settings-phone-open"));
        until(&mut rt, |app| app.phone.status.is_some());
        assert_eq!(rt.state().proxy_addr, Some(format!("127.0.0.1:{free}")));
        assert!(rt.state().phone.qr.is_some());

        pictures(&mut rt, "open");
        let status = rt.state().phone.status.clone().unwrap();
        let url = status.pairing.unwrap().0;
        let path = &url[url.find("/pair/").unwrap()..];
        assert!(get(status.addr, path).starts_with("HTTP/1.1 303"));
        rt.update(|app, _| {
            refresh(app);
        });
        settle(&mut rt);
        let id = rt.state().phone.status.as_ref().unwrap().waiting[0].id;
        assert_eq!(rt.state().phone.names[&id], "iPhone");
        pictures(&mut rt, "waiting");

        assert!(rt.press_key(&format!("settings-phone-allow-{id}")));
        settle(&mut rt);
        let shown = rt.state().phone.status.clone().unwrap();
        assert_eq!(shown.devices[0].name, "iPhone");
        assert!(!shown.devices[0].reaches_this_computer);
        pictures(&mut rt, "paired");

        // Closing it, as the mark in the top bar does.
        rt.update(|app, _| close(app));
        settle(&mut rt);
        assert!(rt.state().phone.status.is_none());
        gone(status.addr);
        // The number the system picked is kept for the next time.
        let port = rt.state().settings.group::<Prefs>(GROUP).0.port;
        assert_eq!(port, status.addr.port());
        assert_ne!(port, free);

        // The phone is shown the words the port has of its own.
        assert_eq!(page(rt.state()), PhonePage::default());

        // Open again, and leave the workspace.
        rt.update(|app, _| {
            on_loopback(app);
            open(app);
        });
        until(&mut rt, |app| app.phone.status.is_some());
        let again = rt.state().phone.status.as_ref().unwrap().addr;
        assert_eq!(again.port(), port);
        let other = create_workspace_dir(&temp.path().join("other"), "Other").unwrap();
        rt.update(|app, act| app.switch_workspace(act, other));
        settle(&mut rt);
        assert!(rt.state().phone.status.is_none());
        gone(again);
    }
}
