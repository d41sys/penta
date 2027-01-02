//! The person's own phone on the same network, through a running proxy without a cable.
//!
//! This is the only port Penta opens beyond loopback, so it is a listener of its own: on one
//! private address, opened by a call only the person's own action makes (nothing saved in a
//! workspace leads here), and closed when its proxy stops, when its handle is dropped, after
//! [`IDLE_LIMIT`] without use and when the address is gone.
//!
//! It also closes when this computer has slept, and idle time counts by the wall clock too.
//!
//! A connection is served only for a device the person allowed. It is recognised by a password
//! of its own, sent as Basic proxy authentication. That keeps out a device that only shares the
//! network or takes the phone's address, and nothing more: the password crosses the network
//! unencrypted, so whoever can read that network's traffic can read it. A device the person lets
//! in by address alone is recognised by less: any device that takes the address passes.
//!
//! A stranger gets the pairing pages and nothing else. Nothing of its request is forwarded or
//! recorded.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use ring::rand::{SecureRandom as _, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::client_key::Sender;
use crate::relay::{ProxyBody, full};
use crate::upstream::is_interface_address;
use crate::{ProxyState, client_key, dial, pool};

/// The port closes after this long without anything a paired device sent or was sent.
pub const IDLE_LIMIT: Duration = Duration::from_secs(30 * 60);
/// How long a pairing code opens the pairing page.
pub const CODE_TTL: Duration = Duration::from_secs(5 * 60);
/// How long a phone may wait to be allowed, and then read its setup page.
const TICKET_TTL: Duration = Duration::from_secs(15 * 60);
/// Wrong codes given by a page load after which the code in force is withdrawn.
const MAX_WRONG_CODES: u32 = 10;
/// Wrong codes of any kind, whatever asked for them, after which it is withdrawn.
const MAX_CODE_TRIES: u32 = 1000;
const MAX_WAITING: usize = 4;
const MAX_DEVICES: usize = 8;
const MAX_NAME_CHARS: usize = 40;
const MAX_AGENT_CHARS: usize = 120;
/// Open connections in all at most, and from one other address and from all other addresses
/// together. The last [`MAX_STRANGERS`] places are not for paired devices, so that a new phone
/// still gets its page.
const MAX_CONNECTIONS: u64 = 256;
const MAX_STRANGER_PER_ADDRESS: usize = 4;
const MAX_STRANGERS: usize = 8;
/// A connection that carried nothing either way for this long is ended.
pub const CONNECTION_IDLE: Duration = Duration::from_secs(5 * 60);
/// Open descriptors the program asks the system for: a phone holds many connections.
const WANTED_OPEN_FILES: u64 = 4096;
/// How long the window says that connections were turned away.
const FULL_SAID_FOR: Duration = Duration::from_secs(60);
/// Different wrong passwords from one address within [`FAILURE_WINDOW`] after which its
/// passwords are not looked at until the window ends.
const MAX_FAILURES: u32 = 30;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);
const MAX_ADDRESSES_REMEMBERED: usize = 256;
/// The wall clock running this much ahead of the clock that stops during sleep, between two
/// looks, says this computer slept.
const SLEEP_JUMP: Duration = Duration::from_secs(30);
/// How long a connection may take to send a request head, also between two requests.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEAD_BYTES: usize = 64 * 1024;
const CHECK_EVERY: Duration = Duration::from_secs(2);
/// No digits or letters that read alike: a person types these.
const ALPHABET: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";
const CODE_CHARS: usize = 8;
const PASSWORD_CHARS: usize = 10;
/// The user name a phone gives with its password. Any is taken.
pub const USER_NAME: &str = "penta";

/// How many connections a port carries when the program may open `open_files` descriptors, and
/// how many of them from one paired device: some are left for the program itself, and each
/// connection takes about four with its way to the target.
fn capacity(open_files: u64) -> (usize, usize) {
    let all = (open_files.saturating_sub(64) / 4).clamp(16, MAX_CONNECTIONS);
    let all = usize::try_from(all).unwrap_or(16);
    (all, all * 5 / 8)
}

/// Raise the soft limit of open descriptors, which is 256 for a program started from the
/// Finder, as far as the system lets this process. Where it cannot be, a phone port carries
/// fewer connections.
pub fn raise_open_file_limit() {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        let limit = getrlimit(Resource::Nofile);
        let wanted = limit
            .maximum
            .map_or(WANTED_OPEN_FILES, |most| most.min(WANTED_OPEN_FILES));
        if limit.current.is_some_and(|now| now < wanted) {
            // Refused, the old limit stays and the caps follow it.
            let _ = setrlimit(
                Resource::Nofile,
                Rlimit {
                    current: Some(wanted),
                    maximum: limit.maximum,
                },
            );
        }
    }
}

fn open_file_limit() -> u64 {
    #[cfg(unix)]
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
    #[cfg(not(unix))]
    let limit: Option<u64> = None;
    limit.unwrap_or(WANTED_OPEN_FILES)
}

/// Why no port for a phone could be opened, or a change to it was refused.
#[derive(Debug, thiserror::Error)]
pub enum PhoneError {
    #[error(
        "{0} is not an address of a private network: a phone port never opens to the internet or on every interface"
    )]
    NotPrivate(IpAddr),
    #[error("the port could not be opened: {0}")]
    Io(#[from] io::Error),
    #[error("a device name is 1 to {MAX_NAME_CHARS} characters, and no other paired device's")]
    Name,
    #[error("no more than {MAX_DEVICES} devices can be paired")]
    TooMany,
    #[error("that device is not waiting or paired any more")]
    Gone,
}

/// Why the port is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Closed,
    ProxyStopped,
    Idle,
    AddressGone,
    /// This computer slept, and may have woken somewhere else.
    Slept,
}

/// An address of this computer a phone could connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanAddress {
    pub interface: String,
    pub ip: IpAddr,
    /// Not of a tunnel, a bridge or a virtual machine: one to open on without being asked.
    pub usual: bool,
}

/// Whether `ip` is of a private network (RFC 1918, link-local, unique local) or of this
/// computer's loopback: the only addresses a phone port binds to or takes connections from.
#[must_use]
pub fn is_private_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

/// Interfaces of tunnels, bridges and virtual machines, by the start of their names.
const VIRTUAL: [&str; 10] = [
    "utun", "tun", "tap", "ipsec", "ppp", "bridge", "vmnet", "vmenet", "awdl", "llw",
];

/// The private addresses of this computer's network interfaces, the likeliest first: the one the
/// default route leaves by, then wired and Wi-Fi (`en…`), with tunnels and virtual networks
/// last. Link-local IPv6 addresses are left out: a phone cannot be given their zone.
#[must_use]
pub fn lan_addresses() -> Vec<LanAddress> {
    let found = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .map(|i| (i.ip(), i.name));
    likeliest_first(found, default_route_source())
}

/// The address this computer would send to the internet from. Connecting a datagram socket asks
/// the routing table and sends nothing.
fn default_route_source() -> Option<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

fn likeliest_first(
    found: impl Iterator<Item = (IpAddr, String)>,
    default_route: Option<IpAddr>,
) -> Vec<LanAddress> {
    let mut found: Vec<LanAddress> = found
        .filter(|(ip, _)| !ip.is_loopback() && is_private_address(*ip))
        .map(|(ip, interface)| LanAddress {
            usual: !VIRTUAL.iter().any(|start| interface.starts_with(start)),
            ip,
            interface,
        })
        .collect();
    let rank = |a: &LanAddress| {
        let kind = match a.ip {
            IpAddr::V4(v4) if v4.is_link_local() => 2,
            IpAddr::V4(_) => 0,
            IpAddr::V6(_) => 1,
        };
        (
            !a.usual,
            default_route != Some(a.ip),
            kind,
            !a.interface.starts_with("en"),
        )
    };
    found.sort_by(|a, b| (rank(a), &a.interface, a.ip).cmp(&(rank(b), &b.interface, b.ip)));
    found
}

/// The words of the pages a phone is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhonePage {
    pub title: String,
    pub waiting: String,
    pub refused: String,
    pub bad_code: String,
    pub server: String,
    pub port: String,
    pub user_name: String,
    pub password: String,
    pub download: String,
    pub fingerprint: String,
    pub compare: String,
    pub ios_heading: String,
    pub ios_steps: Vec<String>,
    pub android_heading: String,
    pub android_steps: Vec<String>,
    pub cleartext: String,
}

impl Default for PhonePage {
    fn default() -> Self {
        let own = |text: &str| text.to_string();
        Self {
            title: own("Connect this phone"),
            waiting: own("Waiting for you. In Penta, allow this phone."),
            refused: own("This phone was refused."),
            bad_code: own("That code was used or has run out. Make a new one in Penta."),
            server: own("Server"),
            port: own("Port"),
            user_name: own("User name"),
            password: own("Password"),
            download: own("Download the certificate"),
            fingerprint: own("CA fingerprint (SHA-256) shown in Penta"),
            compare: own(
                "This page and the certificate travel over Wi-Fi unencrypted, so someone on the network could swap them. Compare the fingerprint your phone shows for the certificate itself with the one on the computer's screen. If they differ, do not install it, or remove it at once.",
            ),
            ios_heading: own("iPhone or iPad"),
            ios_steps: vec![
                own(
                    "Download the certificate, open Settings and tap Profile Downloaded. Before you tap Install, open More Details, tap the certificate and compare its SHA-256 fingerprint with Penta's. If they differ, remove the profile.",
                ),
                own(
                    "Install it, then open Settings › General › About › Certificate Trust Settings and turn full trust on for it.",
                ),
                own(
                    "Open Settings › Wi-Fi, tap the (i) beside your network, then Configure Proxy › Manual. Enter the server and port, turn on Authentication and enter the user name and password.",
                ),
            ],
            android_heading: own("Android"),
            android_steps: vec![
                own(
                    "Download the certificate, then install it in Settings › Security › Encryption and credentials › Install a certificate › CA certificate.",
                ),
                own(
                    "Open Settings › Security › Encryption and credentials › Trusted credentials › User, tap the certificate and compare its SHA-256 fingerprint with Penta's. If they differ, remove it and stop here.",
                ),
                own("Edit the Wi-Fi network, set Proxy to Manual and enter the server and port."),
                own(
                    "The browser asks for the user name and password. Apps that cannot sign in need “No password” turned on for this phone in Penta.",
                ),
                own(
                    "Most apps do not trust a certificate you add yourself, so their HTTPS requests fail.",
                ),
            ],
            cleartext: own(
                "The password crosses Wi-Fi unencrypted. Use a network you trust. When you are done, turn the proxy off on this phone and remove the certificate.",
            ),
        }
    }
}

/// A colon-separated fingerprint in lines of eight pairs, to be compared group by group.
#[must_use]
pub fn grouped_fingerprint(print: &str) -> String {
    let pairs: Vec<&str> = print.split(':').collect();
    let lines: Vec<String> = pairs.chunks(8).map(|line| line.join(":")).collect();
    lines.join(":\n")
}

/// What one port for phones is opened with.
#[derive(Debug, Clone)]
pub struct PhoneOptions {
    pub ip: IpAddr,
    /// 0 takes any free port.
    pub port: u16,
    pub idle: Duration,
    pub code_ttl: Duration,
    /// A connection silent for this long is ended.
    pub connection_idle: Duration,
    /// Descriptors the program may open, which the number of connections follows.
    pub open_files: u64,
    pub page: PhonePage,
}

impl PhoneOptions {
    #[must_use]
    pub fn new(ip: IpAddr, port: u16) -> Self {
        Self {
            ip,
            port,
            idle: IDLE_LIMIT,
            code_ttl: CODE_TTL,
            connection_idle: CONNECTION_IDLE,
            open_files: open_file_limit(),
            page: PhonePage::default(),
        }
    }
}

/// A phone that gave the pairing code and waits for the person's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingPhone {
    pub id: u32,
    pub ip: IpAddr,
    /// What its browser says it is. The device writes this itself.
    pub agent: String,
}

/// A device the person allowed.
#[derive(Clone, PartialEq, Eq)]
pub struct PairedPhone {
    pub id: u32,
    pub name: String,
    pub password: String,
    /// Where it was last recognised.
    pub ip: IpAddr,
    /// Let in without its password from this address.
    pub address_only: Option<IpAddr>,
    pub reaches_this_computer: bool,
    /// Its requests get the person's saved session cookies, vault values and client
    /// certificates. Never together with [`Self::address_only`].
    pub sessions: bool,
    /// It has sent something through the proxy.
    pub seen: bool,
}

impl std::fmt::Debug for PairedPhone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairedPhone")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("ip", &self.ip)
            .field("address_only", &self.address_only)
            .finish_non_exhaustive()
    }
}

/// The port as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneStatus {
    pub addr: SocketAddr,
    /// The address of the pairing page and the seconds its code still works.
    pub pairing: Option<(String, u64)>,
    /// The last code was withdrawn after too many wrong ones.
    pub withdrawn: bool,
    /// A connection was turned away a moment ago: the port had as many as it carries.
    pub full: bool,
    pub waiting: Vec<WaitingPhone>,
    pub devices: Vec<PairedPhone>,
    /// Seconds until the port closes unless something is sent.
    pub idle_left: u64,
    pub ended: Option<Ended>,
}

struct Waiting {
    id: u32,
    ip: IpAddr,
    agent: String,
    ticket: blake3::Hash,
    refused: bool,
    since: Instant,
}

struct Device {
    shown: PairedPhone,
    key: blake3::Hash,
    /// The ticket of the setup page, and when it stops working.
    ticket: Option<(blake3::Hash, IpAddr, Instant)>,
    state: Arc<ProxyState>,
}

struct Connection {
    ip: IpAddr,
    device: Option<u32>,
    /// A second handle of the socket, to cut it.
    cut: std::net::TcpStream,
    /// Milliseconds after the port opened when it last carried something.
    active: Arc<AtomicU64>,
}

/// The wrong passwords from one address since `since`.
struct Failures {
    since: Instant,
    count: u32,
    /// The last one: a phone that retries its old password is not guessing.
    last: Option<blake3::Hash>,
}

#[derive(Default)]
struct Inner {
    code: Option<(String, Instant)>,
    wrong_codes: u32,
    code_tries: u32,
    withdrawn: bool,
    turned_away: Option<Instant>,
    waiting: Vec<Waiting>,
    devices: Vec<Device>,
    connections: HashMap<u64, Connection>,
    failures: HashMap<IpAddr, Failures>,
    next_connection: u64,
    next_id: u32,
    ended: Option<Ended>,
}

impl Inner {
    fn known(&self, ip: IpAddr) -> bool {
        self.devices.iter().any(|d| d.shown.ip == ip)
            || self.waiting.iter().any(|w| !w.refused && w.ip == ip)
    }

    /// Count a failure from `ip`; `given` is the one password tried, when there was one.
    fn failed(&mut self, ip: IpAddr, given: Option<blake3::Hash>) {
        let now = Instant::now();
        if self.failures.len() >= MAX_ADDRESSES_REMEMBERED {
            self.failures
                .retain(|_, f| now.duration_since(f.since) < FAILURE_WINDOW);
        }
        if self.failures.len() >= MAX_ADDRESSES_REMEMBERED && !self.failures.contains_key(&ip) {
            return;
        }
        let fresh = Failures {
            since: now,
            count: 1,
            last: given,
        };
        match self.failures.entry(ip) {
            Entry::Vacant(slot) => {
                slot.insert(fresh);
            }
            Entry::Occupied(mut slot) => {
                let seen = slot.get_mut();
                if now.duration_since(seen.since) >= FAILURE_WINDOW {
                    *seen = fresh;
                } else if given.is_none() || seen.last != given {
                    seen.count = seen.count.saturating_add(1);
                    seen.last = given;
                }
            }
        }
    }

    fn shut_out(&self, ip: IpAddr) -> bool {
        self.failures
            .get(&ip)
            .is_some_and(|f| f.count >= MAX_FAILURES && f.since.elapsed() < FAILURE_WINDOW)
    }

    /// End the connections of the device `id`.
    fn cut(&self, id: u32) {
        for connection in self.connections.values() {
            if connection.device == Some(id) {
                let _ = connection.cut.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

struct Shared {
    addr: SocketAddr,
    base: Arc<ProxyState>,
    idle: Duration,
    code_ttl: Duration,
    connection_idle: Duration,
    /// Connections carried in all, and from one paired device.
    capacity: (usize, usize),
    page: PhonePage,
    inner: Mutex<Inner>,
    opened: Instant,
    opened_wall: SystemTime,
    /// Milliseconds after `opened` of the last use.
    used: AtomicU64,
    /// The same by the wall clock, after `opened_wall`.
    used_wall: AtomicU64,
    /// Milliseconds the wall clock was ahead of the other at the last look.
    ahead: AtomicU64,
    closed: watch::Sender<bool>,
}

/// A port for the person's phones on a running proxy. Dropping it closes the port and every
/// connection made through it.
pub struct PhoneCapture {
    shared: Arc<Shared>,
    accepting: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for PhoneCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhoneCapture")
            .field("addr", &self.shared.addr)
            .finish_non_exhaustive()
    }
}

impl Drop for PhoneCapture {
    fn drop(&mut self) {
        self.shared.end(Ended::Closed);
        self.accepting.abort();
    }
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// A random word of `len` characters a person can type.
fn word(len: usize) -> io::Result<String> {
    let mut bytes = vec![0_u8; len];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("no random bytes"))?;
    Ok(bytes
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()]))
        .collect())
}

/// A secret for a page only its phone is sent to.
fn ticket() -> io::Result<String> {
    word(32)
}

/// Compared by hash, in constant time.
fn hash(secret: impl AsRef<[u8]>) -> blake3::Hash {
    blake3::hash(secret.as_ref())
}

pub(crate) async fn open(
    base: Arc<ProxyState>,
    options: PhoneOptions,
    mut stopped: watch::Receiver<()>,
) -> Result<PhoneCapture, PhoneError> {
    if !is_private_address(options.ip) {
        return Err(PhoneError::NotPrivate(options.ip));
    }
    let listener = TcpListener::bind((options.ip, options.port)).await?;
    let addr = listener.local_addr()?;
    let (closed, mut closing) = watch::channel(false);
    let shared = Arc::new(Shared {
        addr,
        base,
        idle: options.idle,
        code_ttl: options.code_ttl,
        connection_idle: options.connection_idle,
        capacity: capacity(options.open_files),
        page: options.page,
        inner: Mutex::new(Inner::default()),
        opened: Instant::now(),
        opened_wall: SystemTime::now(),
        used: AtomicU64::new(0),
        used_wall: AtomicU64::new(0),
        ahead: AtomicU64::new(0),
        closed,
    });
    shared.new_code()?;
    let port = dial::OwnPort::proxy(addr);
    let serving = Arc::clone(&shared);
    let accepting = tokio::spawn(async move {
        // Held until the listener has closed.
        let _port = port;
        let mut check = tokio::time::interval(CHECK_EVERY);
        let reason = loop {
            tokio::select! {
                _ = stopped.changed() => break Ended::ProxyStopped,
                _ = closing.changed() => break Ended::Closed,
                _ = check.tick() => {
                    if let Some(reason) = serving.over(is_interface_address, SystemTime::now()) {
                        break reason;
                    }
                    serving.cut_idle();
                }
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        if let Some(counted) = serving.admit(stream, peer) {
                            tokio::spawn(serve(counted, Arc::clone(&serving), peer));
                        }
                    }
                    // Out of descriptors, say: not a loop that spins.
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        };
        drop(listener);
        serving.end(reason);
    });
    Ok(PhoneCapture { shared, accepting })
}

impl Shared {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn walled(&self, now: SystemTime) -> Duration {
        now.duration_since(self.opened_wall).unwrap_or_default()
    }

    fn touch(&self) {
        self.used
            .store(millis(self.opened.elapsed()), Ordering::Relaxed);
        self.used_wall
            .store(millis(self.walled(SystemTime::now())), Ordering::Relaxed);
    }

    /// How long nothing used the port, by whichever clock says longer.
    fn unused_for(&self, now: SystemTime) -> Duration {
        let since = |at: &AtomicU64| Duration::from_millis(at.load(Ordering::Relaxed));
        let running = self.opened.elapsed().saturating_sub(since(&self.used));
        running.max(self.walled(now).saturating_sub(since(&self.used_wall)))
    }

    /// Whether this computer slept since the last look, when the wall clock says `now`.
    fn slept(&self, now: SystemTime) -> bool {
        let ahead = millis(self.walled(now).saturating_sub(self.opened.elapsed()));
        let before = self.ahead.swap(ahead, Ordering::Relaxed);
        Duration::from_millis(ahead.saturating_sub(before)) > SLEEP_JUMP
    }

    /// Why the port has to close now, when it does.
    fn over(&self, here: impl Fn(IpAddr) -> bool, now: SystemTime) -> Option<Ended> {
        if self.slept(now) {
            Some(Ended::Slept)
        } else if !here(self.addr.ip()) {
            Some(Ended::AddressGone)
        } else if self.unused_for(now) >= self.idle {
            Some(Ended::Idle)
        } else {
            None
        }
    }

    /// Close at once, and say so, when this computer has slept: a connection may arrive before
    /// the next look.
    fn woke(&self) -> bool {
        let slept = self.slept(SystemTime::now());
        if slept {
            self.end(Ended::Slept);
        }
        slept
    }

    fn end(&self, reason: Ended) {
        let mut inner = self.inner();
        if inner.ended.is_some() {
            return;
        }
        inner.ended = Some(reason);
        inner.code = None;
        inner.waiting.clear();
        inner.devices.clear();
        for connection in inner.connections.values() {
            let _ = connection.cut.shutdown(std::net::Shutdown::Both);
        }
        drop(inner);
        let _ = self.closed.send(true);
    }

    /// Count the connection `stream`, or drop it.
    fn admit(self: &Arc<Self>, stream: TcpStream, peer: SocketAddr) -> Option<Counted> {
        let ip = peer.ip().to_canonical();
        if !is_private_address(ip) || self.woke() {
            return None;
        }
        let mut inner = self.inner();
        if inner.ended.is_some() {
            return None;
        }
        if !self.has_room(&inner, ip) {
            inner.turned_away = Some(Instant::now());
            return None;
        }
        let std = stream.into_std().ok()?;
        let cut = std.try_clone().ok()?;
        let stream = TcpStream::from_std(std).ok()?;
        inner.next_connection += 1;
        let id = inner.next_connection;
        let active = Arc::new(AtomicU64::new(millis(self.opened.elapsed())));
        inner.connections.insert(
            id,
            Connection {
                ip,
                device: None,
                cut,
                active: Arc::clone(&active),
            },
        );
        drop(inner);
        Some(Counted {
            stream,
            id,
            proven: Arc::new(AtomicBool::new(false)),
            active,
            shared: Arc::clone(self),
        })
    }

    /// Whether one more connection from `ip` is taken.
    fn has_room(&self, inner: &Inner, ip: IpAddr) -> bool {
        let (all, per_known) = self.capacity;
        let open = inner.connections.len();
        let from_here = inner.connections.values().filter(|c| c.ip == ip).count();
        if inner.devices.iter().any(|d| d.shown.ip == ip) {
            return from_here < per_known && open < all - MAX_STRANGERS;
        }
        if open >= all {
            return false;
        }
        // A phone that waits loads its page over and over; it is not a stranger.
        if inner.known(ip) {
            return from_here < per_known;
        }
        let strangers = inner
            .connections
            .values()
            .filter(|c| c.device.is_none() && !inner.known(c.ip))
            .count();
        from_here < MAX_STRANGER_PER_ADDRESS && strangers < MAX_STRANGERS
    }

    /// End the connections that have carried nothing for [`Shared::connection_idle`].
    fn cut_idle(&self) {
        let now = millis(self.opened.elapsed());
        for connection in self.inner().connections.values() {
            let silent = now.saturating_sub(connection.active.load(Ordering::Relaxed));
            if Duration::from_millis(silent) >= self.connection_idle {
                let _ = connection.cut.shutdown(std::net::Shutdown::Both);
            }
        }
    }

    /// Something went over a connection.
    fn carried(&self, active: &AtomicU64, proven: bool) {
        active.store(millis(self.opened.elapsed()), Ordering::Relaxed);
        if proven {
            self.touch();
        }
    }

    /// The device that sent `request` on the connection `conn`, and what it is served with.
    fn recognise(
        &self,
        request: &Request<Incoming>,
        ip: IpAddr,
        conn: u64,
    ) -> Result<Arc<ProxyState>, StatusCode> {
        if self.woke() {
            return Err(StatusCode::FORBIDDEN);
        }
        let mut credentials = request
            .headers()
            .get_all(header::PROXY_AUTHORIZATION)
            .iter();
        let given = credentials.next().and_then(client_key::password).map(hash);
        // One request is one guess: a list of passwords is none of a client's ways.
        let several = credentials.next().is_some();
        let mut inner = self.inner();
        // With nothing paired no password could be right, and none is counted as a guess.
        if inner.devices.is_empty() {
            return Err(StatusCode::FORBIDDEN);
        }
        if several {
            if inner.shut_out(ip) {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            inner.failed(ip, None);
            return Err(StatusCode::BAD_REQUEST);
        }
        let found = match given {
            None => inner
                .devices
                .iter_mut()
                .find(|d| d.shown.address_only == Some(ip)),
            Some(_) if inner.shut_out(ip) => return Err(StatusCode::TOO_MANY_REQUESTS),
            Some(given) => inner.devices.iter_mut().find(|d| d.key == given),
        };
        if let Some(device) = found {
            device.shown.ip = ip;
            device.shown.seen = true;
            let id = device.shown.id;
            let state = Arc::clone(&device.state);
            if let Some(connection) = inner.connections.get_mut(&conn) {
                connection.device = Some(id);
            }
            self.touch();
            return Ok(state);
        }
        // Asking without a password is how every client begins.
        if let Some(wrong) = given {
            inner.failed(ip, Some(wrong));
        }
        Err(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
    }

    fn new_code(&self) -> io::Result<()> {
        let code = word(CODE_CHARS)?;
        let mut inner = self.inner();
        if inner.ended.is_none() {
            inner.code = Some((code, Instant::now() + self.code_ttl));
            inner.wrong_codes = 0;
            inner.code_tries = 0;
            inner.withdrawn = false;
            drop(inner);
            self.touch();
        }
        Ok(())
    }

    /// Spend the code `given`: the phone at `ip` starts waiting and gets the ticket of its page.
    /// A wrong code counts towards withdrawing the one in force sooner when it looks like a
    /// page load (`page_load`). This does not stop a web page on the network from spoiling
    /// pairing, with frames or with enough pictures, if it finds the port; it gets nothing else.
    fn claim(&self, given: &str, ip: IpAddr, agent: &str, page_load: bool) -> Option<String> {
        let now = Instant::now();
        let mut inner = self.inner();
        let right = match &inner.code {
            Some((code, until)) if now < *until => hash(code) == hash(given),
            _ => {
                inner.code = None;
                return None;
            }
        };
        if !right {
            inner.code_tries += 1;
            inner.wrong_codes += u32::from(page_load);
            if inner.wrong_codes >= MAX_WRONG_CODES || inner.code_tries >= MAX_CODE_TRIES {
                inner.code = None;
                inner.withdrawn = true;
            }
            return None;
        }
        let ticket = ticket().ok()?;
        inner
            .waiting
            .retain(|w| !w.refused && now.duration_since(w.since) < TICKET_TTL);
        if inner.waiting.len() >= MAX_WAITING {
            return None;
        }
        inner.code = None;
        inner.next_id += 1;
        let id = inner.next_id;
        inner.waiting.push(Waiting {
            id,
            ip,
            agent: agent
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_AGENT_CHARS)
                .collect(),
            ticket: hash(&ticket),
            refused: false,
            since: now,
        });
        drop(inner);
        self.touch();
        Some(ticket)
    }

    fn pairing_page(&self, path: &str, ip: IpAddr, headers: &HeaderMap) -> Response<ProxyBody> {
        let words = &self.page;
        let agent = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if let Some(code) = path.strip_prefix("/pair/") {
            return match self.claim(code, ip, agent, is_page_load(headers)) {
                Some(ticket) => {
                    let mut answer = closing(StatusCode::SEE_OTHER, "text/plain", Bytes::new());
                    if let Ok(to) = HeaderValue::from_str(&format!("/phone/{ticket}")) {
                        answer.headers_mut().insert(header::LOCATION, to);
                    }
                    answer
                }
                None => self.message(StatusCode::NOT_FOUND, &words.bad_code, false),
            };
        }
        let Some(rest) = path.strip_prefix("/phone/") else {
            return closing(StatusCode::NOT_FOUND, "text/plain", Bytes::new());
        };
        let (ticket, certificate) = match rest.strip_suffix("/ca") {
            Some(ticket) => (ticket, true),
            None => (rest, false),
        };
        let ticket = hash(ticket);
        let inner = self.inner();
        let allowed = inner.devices.iter().find(|d| {
            d.ticket.is_some_and(|(held, at, until)| {
                held == ticket && at == ip && Instant::now() < until
            })
        });
        if let Some(device) = allowed {
            if certificate {
                let download = self.base.ca.download("/cert");
                let mut answer = closing(
                    StatusCode::OK,
                    download.content_type,
                    Bytes::from(download.body),
                );
                if let Some(disposition) = download
                    .disposition
                    .and_then(|d| HeaderValue::from_str(&d).ok())
                {
                    answer
                        .headers_mut()
                        .insert(header::CONTENT_DISPOSITION, disposition);
                }
                return answer;
            }
            let password = device.shown.password.clone();
            drop(inner);
            return self.setup(rest, &password);
        }
        let waiting = inner
            .waiting
            .iter()
            .find(|w| w.ticket == ticket && w.ip == ip)
            .map(|w| w.refused);
        match waiting {
            Some(false) if !certificate => {
                drop(inner);
                self.message(StatusCode::OK, &words.waiting, true)
            }
            Some(true) => {
                drop(inner);
                self.message(StatusCode::FORBIDDEN, &words.refused, false)
            }
            Some(false) => closing(StatusCode::FORBIDDEN, "text/plain", Bytes::new()),
            None => {
                drop(inner);
                self.message(StatusCode::NOT_FOUND, &words.bad_code, false)
            }
        }
    }

    fn html(&self, status: StatusCode, again: bool, body: &str) -> Response<ProxyBody> {
        let refresh = if again {
            "<meta http-equiv=\"refresh\" content=\"2\">"
        } else {
            ""
        };
        let page = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">{refresh}<title>Penta</title><style>body{{font:16px/1.5 system-ui,sans-serif;margin:24px;color-scheme:light dark}}code{{font-size:15px;word-break:break-all;white-space:pre-line}}dt{{margin-top:12px;opacity:.7}}dd{{margin:0}}a{{display:inline-block;margin:16px 0}}</style></head><body><h1>{title}</h1>{body}</body></html>",
            title = escape(&self.page.title),
        );
        let mut answer = closing(status, "text/html; charset=utf-8", Bytes::from(page));
        answer.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"),
        );
        answer
    }

    fn message(&self, status: StatusCode, text: &str, again: bool) -> Response<ProxyBody> {
        self.html(status, again, &format!("<p>{}</p>", escape(text)))
    }

    fn setup(&self, path: &str, password: &str) -> Response<ProxyBody> {
        let words = &self.page;
        let row = |name: &str, value: &str| {
            format!(
                "<dt>{}</dt><dd><code>{}</code></dd>",
                escape(name),
                escape(value)
            )
        };
        let steps = |heading: &str, lines: &[String]| {
            let items: String = lines
                .iter()
                .map(|line| format!("<li>{}</li>", escape(line)))
                .collect();
            format!("<h2>{}</h2><ol>{items}</ol>", escape(heading))
        };
        let body = format!(
            "<dl>{}{}{}{}</dl><p>{}</p><a href=\"/phone/{}/ca\">{}</a><dl>{}</dl><p>{}</p>{}{}",
            row(&words.server, &self.addr.ip().to_string()),
            row(&words.port, &self.addr.port().to_string()),
            row(&words.user_name, USER_NAME),
            row(&words.password, password),
            escape(&words.cleartext),
            escape(path),
            escape(&words.download),
            row(
                &words.fingerprint,
                &grouped_fingerprint(&self.base.ca.fingerprint_sha256())
            ),
            escape(&words.compare),
            steps(&words.ios_heading, &words.ios_steps),
            steps(&words.android_heading, &words.android_steps),
        );
        self.html(StatusCode::OK, false, &body)
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// An answer of the port itself, after which the connection ends.
fn closing(status: StatusCode, content_type: &str, body: Bytes) -> Response<ProxyBody> {
    let mut answer = Response::new(full(body));
    *answer.status_mut() = status;
    let headers = answer.headers_mut();
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Ok(value) = HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    answer
}

/// Whether `headers` look like a browser loading a page. Over plain HTTP a browser sends no
/// `Sec-Fetch-*`, so this tells pictures and scripts apart by what they accept, and not a frame
/// or a new window that hides where it came from.
fn is_page_load(headers: &HeaderMap) -> bool {
    let value = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    value("sec-fetch-dest").is_none_or(|v| v == "document")
        && value("sec-fetch-site").is_none_or(|v| v == "none")
        && !headers.contains_key(header::REFERER)
        && value("accept").is_some_and(|v| v.contains("text/html"))
}

/// Whether `request` is for the port itself, not for a target behind it.
fn for_the_port(request: &Request<Incoming>, addr: SocketAddr) -> bool {
    let uri = request.uri();
    match uri.authority() {
        None => true,
        Some(authority) => {
            request.method() != Method::CONNECT
                && authority
                    .host()
                    .trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip == addr.ip())
                && authority.port_u16().unwrap_or(80) == addr.port()
        }
    }
}

/// HTTP/1 proxy requests only: no TLS without `CONNECT`, which no stranger could be told from.
async fn serve(stream: Counted, shared: Arc<Shared>, peer: SocketAddr) {
    let conn = stream.id;
    let proven = Arc::clone(&stream.proven);
    let ip = peer.ip().to_canonical();
    let pool = Arc::new(pool::Pool::default());
    let service = service_fn(move |mut request: Request<Incoming>| {
        let shared = Arc::clone(&shared);
        let proven = Arc::clone(&proven);
        let pool = Arc::clone(&pool);
        async move {
            if for_the_port(&request, shared.addr) {
                return Ok::<_, hyper::Error>(if request.method() == Method::GET {
                    shared.pairing_page(request.uri().path(), ip, request.headers())
                } else {
                    closing(StatusCode::NOT_FOUND, "text/plain", Bytes::new())
                });
            }
            let state = match shared.recognise(&request, ip, conn) {
                Ok(state) => state,
                Err(status) => {
                    let mut answer = closing(status, "text/plain", Bytes::new());
                    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                        answer.headers_mut().insert(
                            header::PROXY_AUTHENTICATE,
                            HeaderValue::from_static("Basic realm=\"Penta\""),
                        );
                    }
                    return Ok(answer);
                }
            };
            proven.store(true, Ordering::Relaxed);
            // The device's password is for this port alone.
            request.headers_mut().remove(header::PROXY_AUTHORIZATION);
            if request.method() == Method::CONNECT {
                Ok(crate::handle_connect(request, state, peer).await)
            } else {
                let sender = Sender::Unknown;
                Ok(crate::forward_http_request(request, state, &pool, None, false, sender).await)
            }
        }
    });
    let _ = http1::Builder::new()
        .preserve_header_case(true)
        .timer(TokioTimer::new())
        .header_read_timeout(HEAD_TIMEOUT)
        .max_buf_size(MAX_HEAD_BYTES)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

/// A connection of the port, counted for as long as anything holds it, tunnels included.
struct Counted {
    stream: TcpStream,
    id: u64,
    /// A paired device has spoken on it, so what it carries is use.
    proven: Arc<AtomicBool>,
    /// [`Connection::active`] of this one.
    active: Arc<AtomicU64>,
    shared: Arc<Shared>,
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.shared.inner().connections.remove(&self.id);
    }
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.shared
                .carried(&self.active, self.proven.load(Ordering::Relaxed));
        }
        read
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, buf);
        if matches!(written, Poll::Ready(Ok(n)) if n > 0) {
            self.shared
                .carried(&self.active, self.proven.load(Ordering::Relaxed));
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl PhoneCapture {
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.shared.addr
    }

    #[must_use]
    pub fn status(&self) -> PhoneStatus {
        let shared = &self.shared;
        let now = Instant::now();
        let unused = shared.unused_for(SystemTime::now());
        let inner = shared.inner();
        let pairing = inner
            .code
            .as_ref()
            .filter(|(_, until)| now < *until)
            .map(|(code, until)| {
                (
                    format!("http://{}/pair/{code}", shared.addr),
                    until.duration_since(now).as_secs(),
                )
            });
        PhoneStatus {
            addr: shared.addr,
            pairing,
            withdrawn: inner.withdrawn,
            full: inner
                .turned_away
                .is_some_and(|at| now.duration_since(at) < FULL_SAID_FOR),
            waiting: inner
                .waiting
                .iter()
                .filter(|w| !w.refused && now.duration_since(w.since) < TICKET_TTL)
                .map(|w| WaitingPhone {
                    id: w.id,
                    ip: w.ip,
                    agent: w.agent.clone(),
                })
                .collect(),
            devices: inner.devices.iter().map(|d| d.shown.clone()).collect(),
            idle_left: shared.idle.saturating_sub(unused).as_secs(),
            ended: inner.ended,
        }
    }

    /// A new pairing code; the one before stops working.
    ///
    /// # Errors
    /// The system gave no random bytes.
    pub fn new_code(&self) -> Result<(), PhoneError> {
        Ok(self.shared.new_code()?)
    }

    /// Allow the waiting phone `id`, recorded as `name` from now on.
    ///
    /// # Errors
    /// The name is not usable, too many are paired, or it is not waiting any more.
    pub fn allow(&self, id: u32, name: &str) -> Result<(), PhoneError> {
        let name = name.trim();
        if name.is_empty()
            || name.chars().count() > MAX_NAME_CHARS
            || name.chars().any(char::is_control)
        {
            return Err(PhoneError::Name);
        }
        let password = word(PASSWORD_CHARS)?;
        let mut inner = self.shared.inner();
        if inner
            .devices
            .iter()
            .any(|d| d.shown.name.to_lowercase() == name.to_lowercase())
        {
            return Err(PhoneError::Name);
        }
        if inner.devices.len() >= MAX_DEVICES {
            return Err(PhoneError::TooMany);
        }
        let at = inner
            .waiting
            .iter()
            .position(|w| w.id == id && !w.refused)
            .ok_or(PhoneError::Gone)?;
        let waiting = inner.waiting.remove(at);
        let base = &self.shared.base;
        let state = Arc::new(ProxyState {
            store: base.store.recording_from_device(name),
            listen_port: self.shared.addr.port(),
            device: Some(dial::Grant::default()),
            ..(**base).clone()
        });
        // Wrong passwords it sent before it had this one are forgotten.
        inner.failures.remove(&waiting.ip);
        inner.devices.push(Device {
            key: hash(&password),
            ticket: Some((waiting.ticket, waiting.ip, Instant::now() + TICKET_TTL)),
            shown: PairedPhone {
                id,
                name: name.to_string(),
                password,
                ip: waiting.ip,
                address_only: None,
                reaches_this_computer: false,
                sessions: false,
                seen: false,
            },
            state,
        });
        drop(inner);
        self.shared.touch();
        Ok(())
    }

    /// Turn the waiting phone `id` away.
    pub fn refuse(&self, id: u32) {
        let mut inner = self.shared.inner();
        if let Some(waiting) = inner.waiting.iter_mut().find(|w| w.id == id) {
            waiting.refused = true;
        }
    }

    /// Forget the device `id` and end its connections.
    pub fn remove(&self, id: u32) {
        let mut inner = self.shared.inner();
        inner.devices.retain(|d| d.shown.id != id);
        inner.cut(id);
    }

    /// Let the device `id` in without its password, from the address it has now. Any device
    /// that takes that address passes then, so it may not use the person's sessions.
    pub fn set_address_only(&self, id: u32, on: bool) {
        self.change(id, |device| {
            device.address_only = on.then_some(device.ip);
            device.sessions &= !on;
        });
    }

    /// Whether the device `id` may reach services on this computer through the proxy.
    pub fn set_reaches_this_computer(&self, id: u32, on: bool) {
        self.change(id, |device| device.reaches_this_computer = on);
    }

    /// Whether the requests of the device `id` get the person's saved session cookies, vault
    /// values and client certificates. It signs in with its password then.
    pub fn set_sessions(&self, id: u32, on: bool) {
        self.change(id, |device| {
            device.sessions = on;
            if on {
                device.address_only = None;
            }
        });
    }

    /// Change what the device `id` may do. Its connections end: they were made the old way.
    fn change(&self, id: u32, change: impl FnOnce(&mut PairedPhone)) {
        let mut inner = self.shared.inner();
        let Some(device) = inner.devices.iter_mut().find(|d| d.shown.id == id) else {
            return;
        };
        change(&mut device.shown);
        device.state = Arc::new(ProxyState {
            device: Some(dial::Grant {
                this_computer: device.shown.reaches_this_computer,
                sessions: device.shown.sessions,
            }),
            ..(*device.state).clone()
        });
        inner.cut(id);
    }

    /// Close the port and every connection made through it.
    pub fn close(&self) {
        self.shared.end(Ended::Closed);
    }
}

#[cfg(test)]
mod tests;
