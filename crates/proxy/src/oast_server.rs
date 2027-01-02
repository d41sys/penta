//! Callbacks from the Internet through a callback server a person chose: a session with it is
//! registered under an RSA key made here, names under the server's domain that start with the
//! session's id are its payloads, and what came to them is fetched encrypted to that key.
//!
//! The session (address, token, keys) is kept with the secrets of the workspace, outside it: a
//! workspace from elsewhere has none, and nothing in it makes one. Whoever runs the server can
//! read every callback that reaches it.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit, KeyIvInit, StreamCipher};
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rsa::{
    KeySize, OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey, PrivateDecryptingKey,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use domain::{
    Actor, EventBus, EventKind, HeaderList, OAST_ID_LEN, OAST_SERVER_ID_LEN, OastCallbackRecord,
    WorkspaceStore,
};
use policy::stop::{Ticket, WorkKind};
use policy::{ActionRisk, DnsPinError, PinnedResolver, ScopePolicy};
use protect::StoredHoneytokens;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::dial::{self, RouteError};
use crate::egress::ProxyPipelineControls;
use crate::oast_hit::{Arrived, keep, record_of, shown_received};
use crate::oast_smtp::{SMTP_LABEL, SmtpConversation, SmtpOutcome};
use crate::secret_file::{CALLBACK_SERVER, Secrets};
use crate::upstream::Upstream;

mod items;

use items::{Handed, Item, Reader, mend};

/// What a stop says when it paused the callback server.
pub const NOTE_CALLBACKS_PAUSED: &str = "fetching callbacks from the callback server is paused";
/// The label of a callback that is neither HTTP, DNS nor SMTP; its method says what it is.
pub const OTHER_LABEL: &str = "other";

/// How often the server is asked while callbacks come or are waited for.
const ASK_EVERY: Duration = Duration::from_secs(5);
/// How often once nothing has come for a while.
const ASK_IDLE: Duration = Duration::from_secs(60);
const RETRY_FIRST: Duration = Duration::from_secs(10);
const RETRY_MAX: Duration = Duration::from_secs(600);
/// To be connected, the way through an upstream proxy included.
const CONNECTED_WITHIN: Duration = Duration::from_secs(15);
/// For an answer, and between two parts of a long one.
const ANSWER_WITHIN: Duration = Duration::from_secs(30);
/// For all that a poll hands over.
const HANDED_WITHIN: Duration = Duration::from_secs(300);
/// How long a scan waits to hear of its callbacks.
const CAUGHT_UP_WITHIN: Duration = Duration::from_secs(60);
/// How long a closing workspace waits for an answer under way: the server forgets what it hands
/// over.
const LAST_ANSWER_WITHIN: Duration = Duration::from_secs(3);
/// What is kept of an answer that hands nothing over.
const MAX_ANSWER_BYTES: usize = 64 * 1024;
/// A poll's answer is not read past this.
const MAX_HANDED_BYTES: usize = 256 * 1024 * 1024;
/// What is kept of one request a server tells of.
const MAX_RAW_BYTES: usize = 64 * 1024;

const SESSION_ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
const NONCE_ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

/// The names a session's payloads have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerZone {
    pub host: String,
    /// The id of the session, which each of its payloads starts with.
    pub session: String,
}

impl ServerZone {
    /// An id nobody can guess, for a payload of this session.
    #[must_use]
    pub fn payload_id(&self) -> String {
        let nonce = random_text(NONCE_ALPHABET, OAST_SERVER_ID_LEN - OAST_ID_LEN);
        format!("{}{nonce}", self.session)
    }

    #[must_use]
    pub fn payload_host(&self, id: &str) -> String {
        format!("{id}.{}", self.host)
    }
}

fn random_text(alphabet: &[u8; 32], len: usize) -> String {
    let mut text = String::with_capacity(len);
    while text.len() < len {
        let random = hex::decode(policy::generate_run_nonce()).unwrap_or_default();
        text.extend(
            random
                .iter()
                .take(len - text.len())
                .map(|byte| char::from(alphabet[usize::from(byte & 31)])),
        );
    }
    text
}

/// Why the server could not be asked, or its answer not be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServerTrouble {
    #[error("the address must be https://, with a name")]
    Address,
    #[error("a callback server is already set")]
    AlreadySet,
    #[error("no callback server is set")]
    NotSet,
    #[error("the server could not be reached: {0}")]
    Unreachable(String),
    #[error("the server did not take the token")]
    Token,
    #[error(
        "the server's name leads to a reserved address, or not to the kind of address it was set \
         with"
    )]
    Private,
    #[error("sending to it is not allowed here: {0}")]
    Refused(String),
    #[error("the server answered with status {status}: {said}")]
    Status { status: u16, said: String },
    #[error("the answer is not that of a callback server")]
    Malformed,
    #[error("its answer did not arrive whole, and callbacks may be lost with it")]
    BrokenOff,
    #[error("{0} callbacks could not be written to the workspace yet")]
    Unwritten(usize),
    #[error("everything was stopped")]
    Stopped,
    #[error("the session could not be read or saved: {0}")]
    Session(String),
}

/// Why a scan cannot tell whether its payloads were called.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unheard {
    #[error("fetching callbacks is paused")]
    Paused,
    #[error("the callback server was removed or set anew")]
    Changed,
    #[error("{0}")]
    Trouble(ServerTrouble),
    #[error("{0}")]
    Lost(Loss),
    #[error("the callback server did not answer in time")]
    Late,
    #[error(
        "a callback to this computer could not be written to the workspace, or came while too \
         many connections were open"
    )]
    Unwritten,
}

/// How callbacks were lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Loss {
    #[error("the callback server had lost the session, with what came to it until it was renewed")]
    Renewed,
    #[error("some callbacks could not be read")]
    Unreadable,
    #[error(
        "an answer of the callback server did not arrive whole, and callbacks may be lost with it"
    )]
    BrokenOff,
}

/// How the session stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerStanding {
    /// Not asked yet since it was opened.
    Starting,
    Listening,
    Paused,
    /// Asked again at `retry_at_ms`; not before the person acts when there is none.
    Trouble {
        what: ServerTrouble,
        retry_at_ms: Option<i64>,
    },
}

/// The session as it can be shown: no token, no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerStatus {
    pub url: String,
    pub zone: ServerZone,
    pub has_token: bool,
    /// New payloads name this server in place of this computer's listeners.
    pub new_payloads: bool,
    pub standing: ServerStanding,
}

/// Where a server is. A name that leads elsewhere later is not followed there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Place {
    Public,
    /// A private network, as a server of one's own may be on.
    Private,
    ThisComputer,
}

impl Place {
    /// `None` for a place no callback server is at: link-local and metadata addresses and the
    /// like.
    fn of(ip: IpAddr) -> Option<Self> {
        let ip = ip.to_canonical();
        if policy::is_denied_metadata_ip(ip) {
            return None;
        }
        let private = match ip {
            _ if ip.is_loopback() => return Some(Self::ThisComputer),
            // 100.64.0.0/10 too: the addresses of many private networks over the Internet.
            IpAddr::V4(v4) => {
                v4.is_private() || v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64
            }
            IpAddr::V6(v6) => v6.is_unique_local(),
        };
        private.then_some(Self::Private)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Session {
    url: String,
    token: String,
    zone: ServerZone,
    secret: String,
    /// PKCS #8, in base64.
    key: String,
    /// Where the server was when the person set it.
    place: Place,
    new_payloads: bool,
    paused: bool,
}

/// What a send needs of the workspace: its scope and controls as they are at that time.
pub type Egress = Arc<
    dyn Fn() -> Pin<
            Box<dyn Future<Output = Result<(ScopePolicy, ProxyPipelineControls), String>> + Send>,
        > + Send
        + Sync,
>;

struct Running {
    task: JoinHandle<()>,
    ask: Arc<Notify>,
    quit: Arc<Notify>,
}

struct Live {
    session: Option<Session>,
    standing: ServerStanding,
    running: Option<Running>,
    /// Which [`Running`] is the latest: an older one that still takes in its last answer does
    /// not say how the session stands.
    run: u64,
    /// Polls begun, the last of them that told all there was, and the last that failed.
    polls: u64,
    heard: u64,
    failed: Option<(u64, ServerTrouble)>,
    /// Times callbacks were lost since the workspace was opened, and how last.
    lost: u64,
    loss: Option<Loss>,
}

struct Inner {
    store: WorkspaceStore,
    bus: EventBus,
    egress: Egress,
    canaries: StoredHoneytokens,
    runtime: Handle,
    live: Mutex<Live>,
    /// Held by the one poll under way.
    asking: tokio::sync::Mutex<()>,
    /// What is still to be written down of an answer. While there is any no more is fetched, so
    /// there is never more than one answer holds.
    left: Mutex<Left>,
    /// Changes when a poll ends or the session stands otherwise.
    turned: watch::Sender<()>,
}

#[derive(Default)]
struct Left {
    /// Callbacks the workspace did not take, with what makes each known again.
    records: Vec<(OastCallbackRecord, String)>,
    /// What a stop left unopened.
    sealed: Option<Sealed>,
}

/// Callbacks as a session's server handed them over, with the key that opens them.
struct Sealed {
    zone: ServerZone,
    key: Zeroizing<[u8; 32]>,
    items: std::vec::IntoIter<Item>,
}

/// The callback server of one workspace. Cloning shares it.
#[derive(Clone)]
pub struct CallbackServer {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for CallbackServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallbackServer").finish_non_exhaustive()
    }
}

impl PartialEq for CallbackServer {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl Eq for CallbackServer {}

/// The address of a server as it is kept: `https://name[:port][/path]`. Plain `http` only to
/// this computer, for the secret and the token travel with every request.
fn server_url(text: &str) -> Result<(Url, String), ServerTrouble> {
    let text = text.trim();
    let text = if text.contains("://") {
        text.to_string()
    } else {
        format!("https://{text}")
    };
    let mut url = Url::parse(&text).map_err(|_| ServerTrouble::Address)?;
    // Payloads are names under the server's, which an IP address has none of.
    let Some(Host::Domain(name)) = url.host() else {
        return Err(ServerTrouble::Address);
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let here = name == "localhost";
    if name.is_empty()
        || name.len() > 200
        || !(url.scheme() == "https" || url.scheme() == "http" && here)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ServerTrouble::Address);
    }
    url.set_query(None);
    url.set_fragment(None);
    let path = url.path().trim_end_matches('/').to_string();
    url.set_path(&path);
    Ok((url, name))
}

impl Session {
    fn create(url: &Url, host: String, token: String) -> Result<Self, ServerTrouble> {
        let failed = |_| ServerTrouble::Session("no key could be made".to_string());
        let key = PrivateDecryptingKey::generate(KeySize::Rsa2048).map_err(failed)?;
        let key = AsDer::<Pkcs8V1Der<'_>>::as_der(&key).map_err(failed)?;
        // Starts with a letter, as the ids of other clients do.
        let first = random_text(SESSION_ALPHABET, 1).replace(|c: char| c.is_ascii_digit(), "c");
        Ok(Self {
            url: url.as_str().trim_end_matches('/').to_string(),
            token,
            zone: ServerZone {
                host,
                session: first + &random_text(SESSION_ALPHABET, OAST_ID_LEN - 1),
            },
            secret: policy::generate_run_nonce(),
            key: STANDARD.encode(key.as_ref()),
            place: Place::Public,
            new_payloads: true,
            paused: false,
        })
    }

    fn private_key(&self) -> Result<PrivateDecryptingKey, ServerTrouble> {
        let broken = || ServerTrouble::Session("its key cannot be read".to_string());
        let der = Zeroizing::new(STANDARD.decode(&self.key).map_err(|_| broken())?);
        PrivateDecryptingKey::from_pkcs8(&der).map_err(|_| broken())
    }

    fn registration(&self) -> Result<String, ServerTrouble> {
        let broken = |_| ServerTrouble::Session("its key cannot be read".to_string());
        let public = self.private_key()?.public_key();
        let public = AsDer::<PublicKeyX509Der<'_>>::as_der(&public).map_err(broken)?;
        let encoded = STANDARD.encode(public.as_ref());
        let mut pem = String::from("-----BEGIN RSA PUBLIC KEY-----\n");
        for line in encoded.as_bytes().chunks(64) {
            pem.push_str(&String::from_utf8_lossy(line));
            pem.push('\n');
        }
        pem.push_str("-----END RSA PUBLIC KEY-----\n");
        Ok(json!({
            "public-key": STANDARD.encode(pem),
            "secret-key": self.secret,
            "correlation-id": self.zone.session,
        })
        .to_string())
    }
}

fn load(store: &WorkspaceStore) -> Result<Option<Session>, String> {
    let Some(secrets) = Secrets::of(store)? else {
        return Ok(None);
    };
    let Some(saved) = secrets.read(CALLBACK_SERVER)? else {
        return Ok(None);
    };
    // Not the parser's words: they quote what they read.
    serde_json::from_slice(&saved)
        .map(Some)
        .map_err(|_| "the saved session is damaged".to_string())
}

fn save(store: &WorkspaceStore, session: Option<&Session>) -> Result<(), ServerTrouble> {
    let failed = ServerTrouble::Session;
    let secrets = Secrets::of(store)
        .map_err(failed)?
        .ok_or_else(|| failed("this workspace has no folder".to_string()))?;
    let Some(session) = session else {
        return secrets.remove(CALLBACK_SERVER).map_err(failed);
    };
    if !secrets.are_ours() {
        return Err(failed("the workspace belongs to another user".to_string()));
    }
    let saved = Zeroizing::new(serde_json::to_vec(session).map_err(|e| failed(e.to_string()))?);
    secrets.write(CALLBACK_SERVER, &saved).map_err(failed)
}

enum Ask<'a> {
    Post(&'a str, String),
    Poll,
}

struct Answered {
    status: u16,
    retry_after: Option<Duration>,
    body: Vec<u8>,
    /// What a poll was given.
    handed: Option<Handed>,
}

impl Answered {
    /// The server has no such session any more: it was idle too long, or the server restarted.
    fn forgot_session(&self) -> bool {
        self.status != 200
            && String::from_utf8_lossy(&self.body)
                .to_ascii_lowercase()
                .contains("correlation")
    }

    fn trouble(&self) -> ServerTrouble {
        if self.status == 401 {
            return ServerTrouble::Token;
        }
        let said = serde_json::from_slice::<serde_json::Value>(&self.body)
            .ok()
            .and_then(|said| Some(said.get("error")?.as_str()?.to_string()))
            .unwrap_or_default();
        ServerTrouble::Status {
            status: self.status,
            said: shown_received(&said, 200),
        }
    }
}

/// The outermost reasons of `error`, without the address it was for: that holds the secret.
fn network_words(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut words = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        words.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    shown_received(&words, 300)
}

/// Whether a gateway says with `status` that it asked the server and got no whole answer.
const fn lost_behind_gateway(status: u16) -> bool {
    matches!(status, 502 | 504 | 520 | 524)
}

/// The scope a callback server is judged by: it is the one destination [`ask`] has, and what the
/// workspace excludes stays excluded.
fn scope_for(session: &Session, scope: &ScopePolicy) -> ScopePolicy {
    let excludes = scope
        .rules()
        .iter()
        .filter(|rule| rule.spec().kind == policy::ScopeRuleKind::Exclude)
        .cloned()
        .collect();
    let own = |allowed| {
        ScopePolicy::new(allowed, scope.deny_hosts().to_vec(), false).with_rules(excludes)
    };
    if session.place == Place::Public {
        own(vec![session.zone.host.clone()])
    } else {
        // Opens every private address, by itself too: a host override names one. `ask` holds the
        // server to the place it was at.
        own(Vec::new()).for_operator()
    }
}

async fn ask(inner: &Inner, session: &Session, what: Ask<'_>) -> Result<Answered, ServerTrouble> {
    let mut url = Url::parse(&session.url).map_err(|_| ServerTrouble::Address)?;
    let host = session.zone.host.as_str();
    let port = url.port_or_known_default().ok_or(ServerTrouble::Address)?;
    let unencrypted = url.scheme() == "http";
    if unencrypted && session.place != Place::ThisComputer {
        return Err(ServerTrouble::Private);
    }
    let (scope, controls) = (inner.egress)().await.map_err(ServerTrouble::Refused)?;
    let store = inner.store.clone();
    let upstream = tokio::task::spawn_blocking(move || Upstream::load(&store))
        .await
        .map_err(|e| ServerTrouble::Refused(e.to_string()))?
        .map_err(ServerTrouble::Refused)?;
    let overridden = upstream
        .host_override(host, port)
        .map_err(|why| ServerTrouble::Refused(why.to_string()))?;
    if session.place == Place::Public && overridden.and_then(Place::of).is_some() {
        return Err(ServerTrouble::Private);
    }
    let resolver =
        PinnedResolver::from_system().map_err(|e| ServerTrouble::Unreachable(e.to_string()))?;
    let route = dial::route(
        &scope_for(session, &scope),
        &resolver,
        Some(&controls),
        &upstream,
        host,
        port,
        ActionRisk::Passive,
    )
    .await
    .map_err(|e| match e {
        RouteError::Target(DnsPinError::ForbiddenIp { .. }) => ServerTrouble::Private,
        e if e.is_unresolved() => ServerTrouble::Unreachable(e.to_string()),
        e => ServerTrouble::Refused(e.to_string()),
    })?;
    if session.place != Place::Public {
        // It looks the name up again on its side, where nothing here sees what it leads to.
        if route.proxy().is_some() && !route.proxy_is_here() {
            return Err(ServerTrouble::Refused(
                "a server on a private network is not asked through an upstream proxy on another \
                 computer"
                    .to_string(),
            ));
        }
        if route.addrs().is_empty() {
            return Err(ServerTrouble::Unreachable(
                "its name leads to no address here".to_string(),
            ));
        }
        if !route
            .addrs()
            .iter()
            .all(|addr| Place::of(addr.ip()) == Some(session.place))
        {
            return Err(if unencrypted {
                ServerTrouble::Refused(format!(
                    "http:// is only for a server on this computer, and {host} leads elsewhere"
                ))
            } else {
                ServerTrouble::Private
            });
        }
    }
    let polls = matches!(what, Ask::Poll);
    // Its own limits, not those the person set for targets: a poll given up early loses what the
    // server hands over with it.
    let client = route
        .http_client()
        .map_err(ServerTrouble::Refused)?
        .connect_timeout(CONNECTED_WITHIN)
        .read_timeout(ANSWER_WITHIN)
        .timeout(if polls { HANDED_WITHIN } else { ANSWER_WITHIN })
        .build()
        .map_err(|e| ServerTrouble::Refused(network_words(e)))?;
    let base = url.path().trim_end_matches('/').to_string();
    let request = match what {
        Ask::Post(to, body) => {
            url.set_path(&format!("{base}/{to}"));
            client
                .post(url)
                .header("Content-Type", "application/json")
                .body(body)
        }
        Ask::Poll => {
            url.set_path(&format!("{base}/poll"));
            url.query_pairs_mut()
                .append_pair("id", &session.zone.session)
                .append_pair("secret", &session.secret);
            client.get(url)
        }
    };
    let request = if session.token.is_empty() {
        request
    } else {
        let mut token = reqwest::header::HeaderValue::from_str(&session.token)
            .map_err(|_| ServerTrouble::Token)?;
        token.set_sensitive(true);
        request.header("Authorization", token)
    };
    let host_key = format!("{host}:{port}");
    let slot = controls.pace_egress(&host_key).await;
    // A server forgets what it hands over when it begins to answer: a poll that reached it and
    // brought nothing back may have taken callbacks with it.
    let mut response = request.send().await.map_err(|e| {
        if polls && !e.is_connect() && !e.is_builder() {
            ServerTrouble::BrokenOff
        } else {
            ServerTrouble::Unreachable(network_words(e))
        }
    })?;
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    controls.record_egress_status(&host_key, status, retry_after.as_deref());
    if polls && lost_behind_gateway(status) {
        return Err(ServerTrouble::BrokenOff);
    }
    let mut body = Vec::new();
    let mut reader = (polls && status == 200).then(Reader::default);
    let mut read = 0_usize;
    loop {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            // The server has forgotten what it began to hand over.
            Err(_) if reader.is_some() => return Err(ServerTrouble::BrokenOff),
            Err(e) => return Err(ServerTrouble::Unreachable(network_words(e))),
        };
        read += chunk.len();
        if let Some(reader) = &mut reader {
            if read > MAX_HANDED_BYTES {
                return Err(ServerTrouble::BrokenOff);
            }
            reader.read(&chunk);
        } else {
            let room = MAX_ANSWER_BYTES - body.len();
            body.extend_from_slice(chunk.get(..room).unwrap_or(&chunk));
            if read > MAX_ANSWER_BYTES {
                break;
            }
        }
    }
    drop(slot);
    Ok(Answered {
        status,
        retry_after: retry_after
            .and_then(|seconds| seconds.trim().parse().ok())
            .map(Duration::from_secs),
        body,
        handed: reader.map(Reader::end).transpose()?,
    })
}

/// [`ask`], ended by a stop.
async fn ask_unless_stopped(
    inner: &Inner,
    session: &Session,
    what: Ask<'_>,
) -> Result<Answered, ServerTrouble> {
    policy::stop::run(WorkKind::Request, ask(inner, session, what))
        .await
        .unwrap_or(Err(ServerTrouble::Stopped))
}

async fn register(inner: &Inner, session: &Session) -> Result<(), ServerTrouble> {
    let body = session.registration()?;
    let answer = ask_unless_stopped(inner, session, Ask::Post("register", body)).await?;
    if answer.status != 200 {
        return Err(answer.trouble());
    }
    // A page that answers everything with 200 is no callback server.
    serde_json::from_slice::<serde_json::Value>(&answer.body)
        .ok()
        .and_then(|said| said.get("message").map(drop))
        .ok_or(ServerTrouble::Malformed)
}

/// A callback as the server tells of it.
#[derive(Deserialize)]
struct Told {
    protocol: String,
    #[serde(rename = "unique-id", default)]
    unique_id: String,
    #[serde(rename = "full-id", default)]
    full_id: String,
    #[serde(rename = "q-type", default)]
    qtype: String,
    #[serde(rename = "raw-request", default)]
    raw_request: String,
    #[serde(rename = "smtp-from", default)]
    smtp_from: String,
    #[serde(rename = "remote-address", default)]
    remote_address: String,
    #[serde(default)]
    timestamp: String,
}

/// `item` opened with the key of its answer. Servers changed the mode they encrypt in: the one
/// whose plain text reads as a callback is the one it was.
fn open_item(key: &[u8; 32], item: &Item) -> Option<Told> {
    let read = |plain: &[u8]| {
        if item.cut {
            serde_json::from_slice(&mend(plain))
        } else {
            serde_json::from_slice(plain)
        }
    };
    let sealed = STANDARD.decode(item.sealed.trim_ascii()).ok()?;
    let (iv, sealed) = sealed.split_first_chunk::<16>()?;
    let mut plain = sealed.to_vec();
    ctr::Ctr128BE::<Aes256>::new(key.into(), iv.into()).apply_keystream(&mut plain);
    if let Ok(told) = read(&plain) {
        return Some(told);
    }
    // Cipher feedback: each block is covered with the block before it, encrypted.
    let cipher = Aes256::new(key.into());
    let mut before = *iv;
    for (block, sealed) in plain.chunks_mut(16).zip(sealed.chunks(16)) {
        let mut cover = before.into();
        cipher.encrypt_block(&mut cover);
        for ((plain, sealed), cover) in block.iter_mut().zip(sealed).zip(cover) {
            *plain = sealed ^ cover;
        }
        if let Some(full) = sealed.first_chunk::<16>() {
            before = *full;
        }
    }
    read(&plain).ok()
}

fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let end = (0..=max).rev().find(|at| text.is_char_boundary(*at));
        text.truncate(end.unwrap_or_default());
    }
    text
}

/// The request line, headers and body of a raw HTTP request.
fn split_http(raw: &str) -> (String, String, HeaderList, String) {
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw, ""));
    let mut lines = head.lines();
    let mut line = lines.next().unwrap_or_default().split(' ');
    let (method, path) = (
        line.next().unwrap_or_default(),
        line.next().unwrap_or_default(),
    );
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim(), value.trim()))
        .collect();
    (
        method.to_string(),
        path.to_string(),
        headers,
        body.to_string(),
    )
}

/// The callback `told` is, and what makes it known when the server tells of it again. One
/// `cut_short` is always taken for new: what would tell it from another may be gone.
fn arrived(zone: &ServerZone, told: Told, cut_short: bool) -> (Arrived, String) {
    let mut seen = Sha256::new();
    if cut_short {
        seen.update(policy::generate_run_nonce());
    }
    for part in [
        &told.protocol,
        &told.full_id,
        &told.remote_address,
        &told.timestamp,
        &told.raw_request,
    ] {
        seen.update((part.len() as u64).to_le_bytes());
        seen.update(part);
    }
    let now = crate::now_ms();
    let at_ms = time::OffsetDateTime::parse(
        &told.timestamp,
        &time::format_description::well_known::Rfc3339,
    )
    .ok()
    .and_then(|at| i64::try_from(at.unix_timestamp_nanos() / 1_000_000).ok())
    .filter(|at| *at > 0)
    // The server's clock may be ahead of this one.
    .map_or(now, |at| at.min(now));
    // The payload's id wherever in the name it is; else the name, which nobody was given.
    let named = [&told.full_id, &told.unique_id]
        .map(|name| name.to_ascii_lowercase())
        .into_iter()
        .find_map(|name| {
            let at = name.find(&zone.session)?;
            Some(name.get(at..at + OAST_SERVER_ID_LEN)?.to_string())
        });
    let full_id = cut(told.full_id, 1024);
    let token = named.unwrap_or_else(|| full_id.clone());
    let longer = told.raw_request.len() > MAX_RAW_BYTES;
    let raw = cut(told.raw_request, MAX_RAW_BYTES);
    let (label, method, path, headers_json, body) =
        match told.protocol.to_ascii_lowercase().as_str() {
            "http" | "https" => {
                let (method, path, headers, body) = split_http(&raw);
                ("", method, path, headers.to_json(), body)
            }
            "dns" => {
                let qtype = cut(told.qtype, 20);
                let name = if full_id.contains(&zone.host) {
                    full_id
                } else {
                    format!("{full_id}.{}", zone.host)
                };
                (
                    "dns",
                    format!("DNS {qtype}"),
                    name,
                    json!({ "qtype": qtype }).to_string(),
                    String::new(),
                )
            }
            "smtp" | "smtps" => {
                let conversation = SmtpConversation {
                    mail_from: cut(told.smtp_from, 1024),
                    rcpt_to: vec![format!("{full_id}.{}", zone.host)],
                    outcome: if raw.is_empty() {
                        SmtpOutcome::NoMessage
                    } else {
                        SmtpOutcome::Delivered
                    },
                    message_bytes: raw.len(),
                    ..SmtpConversation::default()
                };
                (
                    SMTP_LABEL,
                    "SMTP".to_string(),
                    conversation.rcpt_to.join(", "),
                    serde_json::to_string(&conversation).unwrap_or_default(),
                    raw,
                )
            }
            other => (
                OTHER_LABEL,
                other.to_ascii_uppercase(),
                full_id,
                "[]".to_string(),
                raw,
            ),
        };
    (
        Arrived {
            token,
            label,
            method: cut(method, 32),
            path,
            headers_json,
            body,
            cut: cut_short || longer,
            remote_addr: cut(told.remote_address, 256),
            at_ms,
        },
        hex::encode(seen.finalize()),
    )
}

/// How a poll ended that failed, with how long to wait at least, when the server said.
type Failed = (ServerTrouble, Option<Duration>);

/// What a poll that was answered told.
enum Round {
    /// How many callbacks are new.
    Told(usize),
    /// The server has no such session any more.
    Forgotten,
}

impl Inner {
    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tell the panes of a change the person may be looking at, or must hear of.
    fn tell(&self, what: serde_json::Value) {
        let mut payload = json!({ "oast": true, "server": true });
        if let (Some(all), Some(more)) = (payload.as_object_mut(), what.as_object()) {
            all.extend(more.clone());
        }
        self.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "Callback server".to_string(),
            payload,
        );
    }

    /// How the session stands, as the listener `run` found it.
    fn stand(&self, run: u64, standing: ServerStanding) {
        {
            let mut live = self.live();
            if live.run != run || live.standing == standing {
                return;
            }
            live.standing = standing;
        }
        self.turned.send_replace(());
        self.tell(json!({}));
    }

    /// Callbacks are gone: no scan under way takes silence for an answer.
    fn count_lost(&self, loss: Loss) {
        let mut live = self.live();
        live.lost += 1;
        live.loss = Some(loss);
    }

    /// [`Self::count_lost`], and the person is told.
    fn lose(&self, loss: Loss, how_many: usize) {
        self.count_lost(loss);
        self.tell(match loss {
            Loss::Renewed => json!({ "renewed": true }),
            Loss::Unreadable => json!({ "unreadable": how_many }),
            Loss::BrokenOff => json!({ "lost": true }),
        });
    }

    fn left(&self) -> MutexGuard<'_, Left> {
        self.left.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Write down what is left of an earlier answer, until a stop after `since`.
    ///
    /// # Errors
    /// Some is still left.
    fn write_left(&self, since: Ticket) -> Result<(), ServerTrouble> {
        let sealed = {
            let mut left = self.left();
            left.records.retain(|(record, seen)| {
                since.is_stopped() || keep(&self.store, &self.bus, record, seen).is_err()
            });
            if since.is_stopped() {
                return Err(ServerTrouble::Stopped);
            }
            if !left.records.is_empty() {
                return Err(ServerTrouble::Unwritten(left.records.len()));
            }
            left.sealed.take()
        };
        sealed.map_or(Ok(()), |sealed| self.write_down(sealed, since).map(drop))
    }

    /// Ask once for what came. The server forgets what it hands over, so one poll ends before
    /// the next begins, and none is given up half way.
    async fn poll(&self, session: &Session) -> Result<Round, Failed> {
        let _asking = self.asking.lock().await;
        let number = {
            let mut live = self.live();
            live.polls += 1;
            live.polls
        };
        let round = self.ask_for_callbacks(session).await;
        let broke_off_before = {
            let mut live = self.live();
            match &round {
                Ok(Round::Told(_)) => live.heard = number,
                Ok(Round::Forgotten) => {}
                Err((what, _)) => live.failed = Some((number, what.clone())),
            }
            matches!(
                live.standing,
                ServerStanding::Trouble {
                    what: ServerTrouble::BrokenOff,
                    ..
                }
            )
        };
        match &round {
            Ok(Round::Forgotten) => self.lose(Loss::Renewed, 0),
            // Told once, not at every try: the pane says it for as long as it lasts.
            Err((ServerTrouble::BrokenOff, _)) if broke_off_before => {
                self.count_lost(Loss::BrokenOff);
            }
            Err((ServerTrouble::BrokenOff, _)) => self.lose(Loss::BrokenOff, 0),
            _ => {}
        }
        self.turned.send_replace(());
        round
    }

    async fn ask_for_callbacks(&self, session: &Session) -> Result<Round, Failed> {
        let plain = |trouble| (trouble, None);
        // Writing down sends nothing: only a stop of everything ends it.
        let since = Ticket::for_switch();
        self.write_left(since).map_err(plain)?;
        // Before the server hands over what only this opens.
        let private = session
            .private_key()
            .and_then(|key| {
                OaepPrivateDecryptingKey::new(key)
                    .map_err(|_| ServerTrouble::Session("its key cannot be read".to_string()))
            })
            .map_err(plain)?;
        let answer = ask_unless_stopped(self, session, Ask::Poll)
            .await
            .map_err(plain)?;
        if answer.forgot_session() {
            return Ok(Round::Forgotten);
        }
        let Some(handed) = answer.handed else {
            return Err((answer.trouble(), answer.retry_after));
        };
        self.take_in(session, &private, handed, since)
            .map(Round::Told)
            .map_err(plain)
    }

    /// Open what was handed over and [`Self::write_down`] every callback in it.
    fn take_in(
        &self,
        session: &Session,
        private: &OaepPrivateDecryptingKey,
        handed: Handed,
        since: Ticket,
    ) -> Result<usize, ServerTrouble> {
        if handed.dropped > 0 {
            self.lose(Loss::BrokenOff, handed.dropped);
        }
        if handed.items.is_empty() {
            return Ok(0);
        }
        let key: Option<Zeroizing<[u8; 32]>> = STANDARD
            .decode(handed.key.trim_ascii())
            .ok()
            .and_then(|sealed| {
                let mut out = Zeroizing::new(vec![0; private.min_output_size()]);
                let key = private
                    .decrypt(&OAEP_SHA256_MGF1SHA256, &sealed, &mut out, None)
                    .ok()?;
                <[u8; 32]>::try_from(&*key).ok().map(Zeroizing::new)
            });
        let Some(key) = key else {
            self.lose(Loss::Unreadable, handed.items.len());
            return Ok(0);
        };
        let sealed = Sealed {
            zone: session.zone.clone(),
            key,
            items: handed.items.into_iter(),
        };
        self.write_down(sealed, since)
    }

    /// Write down every callback of `sealed`; how many are new. One that cannot be written is
    /// kept until it can, and so is what a stop after `since` leaves: the server has forgotten
    /// them.
    fn write_down(&self, mut sealed: Sealed, since: Ticket) -> Result<usize, ServerTrouble> {
        let (mut new, mut unreadable) = (0, 0);
        let mut left = Vec::new();
        while !since.is_stopped()
            && let Some(item) = sealed.items.next()
        {
            let Some(told) = open_item(&sealed.key, &item) else {
                unreadable += 1;
                continue;
            };
            let (arrived, seen) = arrived(&sealed.zone, told, item.cut);
            let record = record_of(&self.store, &self.canaries, arrived);
            match keep(&self.store, &self.bus, &record, &seen) {
                Ok(is_new) => new += usize::from(is_new),
                Err(_) => left.push((record, seen)),
            }
        }
        if unreadable > 0 {
            self.lose(Loss::Unreadable, unreadable);
        }
        // What cannot be written now is counted in memory, and written with the next.
        if self.store.write_oast_drops().unwrap_or_default() {
            self.tell(json!({}));
        }
        let (unwritten, stopped) = (left.len(), sealed.items.len() > 0);
        {
            let mut kept = self.left();
            kept.records.extend(left);
            if stopped {
                kept.sealed = Some(sealed);
            }
        }
        if stopped {
            Err(ServerTrouble::Stopped)
        } else if unwritten > 0 {
            Err(ServerTrouble::Unwritten(unwritten))
        } else {
            Ok(new)
        }
    }

    /// Ask for as long as the session lasts, less often when nothing comes.
    async fn listen(&self, run: u64, session: Session, now: &Notify, quit: &Notify) {
        let mut idle = ASK_EVERY;
        let mut retry = RETRY_FIRST;
        let mut wait = Duration::ZERO;
        loop {
            tokio::select! {
                biased;
                () = quit.notified() => return,
                () = now.notified() => idle = ASK_EVERY,
                () = tokio::time::sleep(wait) => {}
            }
            let round = match self.poll(&session).await {
                // The same session again: payloads that are out already lead to it. Not by one
                // that was told to end.
                Ok(Round::Forgotten) if self.live().run == run => register(self, &session)
                    .await
                    // Again: what came up to now is lost to a scan that began meanwhile, too.
                    .map(|()| {
                        self.count_lost(Loss::Renewed);
                        0
                    })
                    .map_err(|e| (e, None)),
                Ok(Round::Forgotten) => return,
                Ok(Round::Told(new)) => Ok(new),
                Err(failed) => Err(failed),
            };
            wait = match round {
                Ok(new) => {
                    retry = RETRY_FIRST;
                    self.stand(run, ServerStanding::Listening);
                    idle = if new > 0 || self.store.any_oast_run_under_way() {
                        ASK_EVERY
                    } else {
                        idle.mul_f32(1.5).min(ASK_IDLE)
                    };
                    idle
                }
                Err((what @ ServerTrouble::Token, _)) => {
                    return self.stand(
                        run,
                        ServerStanding::Trouble {
                            what,
                            retry_at_ms: None,
                        },
                    );
                }
                // A stop that is to end this has done so: the loop begins with that. After one
                // of what sends, callbacks are fetched on.
                Err((what, asked)) => {
                    let wait =
                        if matches!(what, ServerTrouble::Unwritten(_) | ServerTrouble::Stopped) {
                            ASK_EVERY
                        } else {
                            let wait = retry.max(asked.unwrap_or_default().min(RETRY_MAX));
                            retry = (retry * 2).min(RETRY_MAX);
                            wait
                        };
                    self.stand(
                        run,
                        ServerStanding::Trouble {
                            what,
                            retry_at_ms: i64::try_from(wait.as_millis())
                                .ok()
                                .map(|wait| crate::now_ms() + wait),
                        },
                    );
                    wait
                }
            };
        }
    }
}

impl CallbackServer {
    /// The session saved for this workspace; nothing is asked before [`Self::listen`].
    #[must_use]
    pub fn open(store: WorkspaceStore, bus: EventBus, egress: Egress, runtime: &Handle) -> Self {
        let (session, standing) = match load(&store) {
            Ok(session) => {
                let paused = session.as_ref().is_some_and(|session| session.paused);
                let standing = if paused {
                    ServerStanding::Paused
                } else {
                    ServerStanding::Starting
                };
                (session, standing)
            }
            Err(e) => (
                None,
                ServerStanding::Trouble {
                    what: ServerTrouble::Session(e),
                    retry_at_ms: None,
                },
            ),
        };
        Self {
            inner: Arc::new(Inner {
                canaries: StoredHoneytokens::new(store.clone(), bus.clone()),
                store,
                bus,
                egress,
                runtime: runtime.clone(),
                live: Mutex::new(Live {
                    session,
                    standing,
                    running: None,
                    run: 0,
                    polls: 0,
                    heard: 0,
                    failed: None,
                    lost: 0,
                    loss: None,
                }),
                asking: tokio::sync::Mutex::new(()),
                left: Mutex::default(),
                turned: watch::Sender::new(()),
            }),
        }
    }

    /// Fetch what comes to the session, unless it is paused: once whoever is to be told of a
    /// late callback listens to the bus.
    pub fn listen(&self) {
        self.start(&mut self.inner.live());
    }

    fn start(&self, live: &mut Live) {
        Self::end(live);
        let Some(session) = live.session.clone() else {
            return;
        };
        if session.paused {
            live.standing = ServerStanding::Paused;
            return;
        }
        let (ask, quit) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let inner = Arc::clone(&self.inner);
        let (now, end) = (Arc::clone(&ask), Arc::clone(&quit));
        let run = live.run;
        live.standing = ServerStanding::Starting;
        live.running = Some(Running {
            task: self
                .inner
                .runtime
                .spawn(async move { inner.listen(run, session, &now, &end).await }),
            ask,
            quit,
        });
    }

    /// Ask no more. An answer under way is still taken in: the server has forgotten it.
    fn end(live: &mut Live) {
        live.run += 1;
        if let Some(running) = live.running.take() {
            running.quit.notify_one();
        }
    }

    /// How the session stands; `None` when no server is set. `Err` is one that cannot be read.
    pub fn status(&self) -> Result<Option<ServerStatus>, ServerTrouble> {
        let live = self.inner.live();
        match (&live.session, &live.standing) {
            (Some(session), standing) => Ok(Some(ServerStatus {
                url: session.url.clone(),
                zone: session.zone.clone(),
                has_token: !session.token.is_empty(),
                new_payloads: session.new_payloads,
                standing: standing.clone(),
            })),
            (None, ServerStanding::Trouble { what, .. }) => Err(what.clone()),
            (None, _) => Ok(None),
        }
    }

    /// Why callbacks are not being fetched now; `None` while they are.
    #[must_use]
    pub fn silent(&self) -> Option<Unheard> {
        let live = self.inner.live();
        match &live.standing {
            _ if live.session.is_none() => Some(Unheard::Changed),
            ServerStanding::Paused => Some(Unheard::Paused),
            ServerStanding::Trouble { what, .. } => Some(Unheard::Trouble(what.clone())),
            ServerStanding::Starting | ServerStanding::Listening => None,
        }
    }

    /// A scan is to send payloads of this session: it is asked as often as callbacks may come.
    /// What to give [`Self::caught_up`].
    pub(crate) fn scan_begins(&self) -> u64 {
        let lost = self.inner.live().lost;
        self.wake();
        lost
    }

    /// Ask now, unless the session is paused or waits for the person.
    fn wake(&self) {
        if let Some(running) = &self.inner.live().running {
            running.ask.notify_one();
        }
    }

    /// Wait until the server was asked after this call and told all that came to `zone`, and
    /// nothing was lost since [`Self::scan_begins`] said `lost`.
    ///
    /// # Errors
    /// Why a payload nobody is known to have called may have been.
    pub(crate) async fn caught_up(&self, zone: &ServerZone, lost: u64) -> Result<(), Unheard> {
        let mut turned = self.inner.turned.subscribe();
        let before = self.inner.live().polls;
        self.wake();
        let heard = async {
            loop {
                turned.mark_unchanged();
                if let Some(heard) = self.heard_since(before, zone, lost) {
                    return heard;
                }
                if turned.changed().await.is_err() {
                    return Err(Unheard::Changed);
                }
            }
        };
        tokio::time::timeout(CAUGHT_UP_WITHIN, heard)
            .await
            .unwrap_or(Err(Unheard::Late))
    }

    fn heard_since(
        &self,
        before: u64,
        zone: &ServerZone,
        lost: u64,
    ) -> Option<Result<(), Unheard>> {
        let live = self.inner.live();
        if live.session.as_ref().map(|session| &session.zone) != Some(zone) {
            return Some(Err(Unheard::Changed));
        }
        if live.lost != lost
            && let Some(loss) = live.loss
        {
            return Some(Err(Unheard::Lost(loss)));
        }
        if live.heard > before {
            return Some(Ok(()));
        }
        if let ServerStanding::Paused = live.standing {
            return Some(Err(Unheard::Paused));
        }
        if let ServerStanding::Trouble {
            what,
            retry_at_ms: None,
        } = &live.standing
        {
            return Some(Err(Unheard::Trouble(what.clone())));
        }
        match &live.failed {
            Some((number, what)) if *number > before => Some(Err(Unheard::Trouble(what.clone()))),
            _ => None,
        }
    }

    /// The names of the session's payloads.
    pub(crate) fn zone(&self) -> Option<ServerZone> {
        let live = self.inner.live();
        live.session.as_ref().map(|session| session.zone.clone())
    }

    /// Where new payloads are to be caught, when that is this server.
    #[must_use]
    pub fn zone_for_new(&self) -> Option<ServerZone> {
        let live = self.inner.live();
        let session = live.session.as_ref()?;
        session.new_payloads.then(|| session.zone.clone())
    }

    /// Start a session with the server at `url`. The person chose the server and was told that
    /// whoever runs it reads the callbacks.
    ///
    /// # Errors
    /// The address is none, the server did not take the session, or it could not be saved.
    pub async fn connect(&self, url: &str, token: &str) -> Result<(), ServerTrouble> {
        let (url, host) = server_url(url)?;
        if !matches!(self.status(), Ok(None)) {
            return Err(ServerTrouble::AlreadySet);
        }
        let token = token.trim().to_string();
        let mut session = tokio::task::spawn_blocking(move || Session::create(&url, host, token))
            .await
            .map_err(|e| ServerTrouble::Session(e.to_string()))??;
        let mut registered = register(&self.inner, &session).await;
        // A server of one's own may well be at a private address: the person named it.
        for place in [Place::Private, Place::ThisComputer] {
            if registered == Err(ServerTrouble::Private) {
                session.place = place;
                registered = register(&self.inner, &session).await;
            }
        }
        registered?;
        let saved = {
            let mut live = self.inner.live();
            if live.session.is_some() {
                Err(ServerTrouble::AlreadySet)
            } else {
                save(&self.inner.store, Some(&session)).map(|()| {
                    live.session = Some(session.clone());
                    self.start(&mut live);
                })
            }
        };
        if let Err(e) = saved {
            let _ = self.deregister(&session).await;
            return Err(e);
        }
        Ok(())
    }

    async fn deregister(&self, session: &Session) -> Result<(), ServerTrouble> {
        let body = json!({
            "correlation-id": session.zone.session,
            "secret-key": session.secret,
        });
        let asked = Ask::Post("deregister", body.to_string());
        let answer = ask_unless_stopped(&self.inner, session, asked).await?;
        if answer.status == 200 || answer.forgot_session() {
            Ok(())
        } else {
            Err(answer.trouble())
        }
    }

    /// Fetch what is there, then have the server forget the session. With `anyway` only a stop
    /// keeps it from going on.
    async fn end_session(&self, session: &Session, anyway: bool) -> Result<(), ServerTrouble> {
        let go_on = |ended: Result<(), ServerTrouble>| match ended {
            Err(e) if !anyway || e == ServerTrouble::Stopped => Err(e),
            _ => Ok(()),
        };
        go_on(
            self.inner
                .poll(session)
                .await
                .map(drop)
                .map_err(|(what, _)| what),
        )?;
        go_on(self.deregister(session).await)
    }

    /// End the session: what came is fetched a last time, the server forgets the session, then
    /// so does this computer. With `anyway`, also when the server cannot be told.
    ///
    /// # Errors
    /// The server could not be asked or told, or what sends was stopped, and the session goes
    /// on; everything was stopped, and the session stays, paused; or it could not be removed
    /// here.
    pub async fn remove(&self, anyway: bool) -> Result<(), ServerTrouble> {
        // Not asked meanwhile: a session it finds gone is registered anew.
        let session = {
            let mut live = self.inner.live();
            Self::end(&mut live);
            live.session.clone()
        };
        if let Some(session) = session {
            // One piece of work: a stop between its two requests ends it, too.
            let ended = policy::stop::run(WorkKind::Request, self.end_session(&session, anyway))
                .await
                .unwrap_or(Err(ServerTrouble::Stopped));
            if let Err(e) = ended {
                // Unless a stop paused it.
                self.start(&mut self.inner.live());
                return Err(e);
            }
        }
        {
            let mut live = self.inner.live();
            save(&self.inner.store, None)?;
            live.session = None;
            live.standing = ServerStanding::Starting;
        }
        self.inner.turned.send_replace(());
        Ok(())
    }

    /// Change the session and save it, then listen by it.
    fn change(&self, change: impl FnOnce(&mut Session)) -> Result<(), ServerTrouble> {
        let mut live = self.inner.live();
        let mut session = live.session.clone().ok_or(ServerTrouble::NotSet)?;
        let paused = session.paused;
        let token = session.token.clone();
        change(&mut session);
        save(&self.inner.store, Some(&session))?;
        let again = session.paused != paused || session.token != token;
        live.session = Some(session);
        if again {
            self.start(&mut live);
        }
        drop(live);
        self.inner.turned.send_replace(());
        Ok(())
    }

    /// # Errors
    /// The session could not be saved.
    pub fn set_token(&self, token: &str) -> Result<(), ServerTrouble> {
        self.change(|session| session.token = token.trim().to_string())
    }

    /// # Errors
    /// The session could not be saved.
    pub fn set_paused(&self, paused: bool) -> Result<(), ServerTrouble> {
        self.change(|session| session.paused = paused)
    }

    /// # Errors
    /// The session could not be saved.
    pub fn set_new_payloads(&self, here: bool) -> Result<(), ServerTrouble> {
        self.change(|session| session.new_payloads = here)
    }

    /// Ask now, and often for a while: a callback is waited for.
    pub fn ask_now(&self) {
        let mut live = self.inner.live();
        match &live.running {
            Some(running) if !running.task.is_finished() => running.ask.notify_one(),
            _ => self.start(&mut live),
        }
    }

    /// Pause at a stop, as long as the guard is held.
    #[must_use]
    pub fn pause_at_stop(&self) -> policy::stop::HookGuard {
        let server = self.clone();
        policy::stop::on_stop(move || {
            let mut live = server.inner.live();
            // Whether or not it is asked right now: it may be about to be.
            let Some(mut session) = live.session.clone().filter(|session| !session.paused) else {
                return Vec::new();
            };
            Self::end(&mut live);
            session.paused = true;
            let saved = save(&server.inner.store, Some(&session));
            live.session = Some(session);
            live.standing = ServerStanding::Paused;
            drop(live);
            server.inner.turned.send_replace(());
            match saved {
                Ok(()) => vec![NOTE_CALLBACKS_PAUSED.to_string()],
                Err(e) => vec![e.to_string()],
            }
        })
    }

    /// Stop listening and keep the session: what an answer under way holds is still written.
    pub async fn shutdown(&self) {
        let running = {
            let mut live = self.inner.live();
            live.run += 1;
            live.running.take()
        };
        if let Some(running) = &running {
            running.quit.notify_one();
        }
        // An older listener may be at its last answer, too.
        let taken_in = tokio::time::timeout(LAST_ANSWER_WITHIN, self.inner.asking.lock()).await;
        if let (Err(_), Some(running)) = (taken_in, running) {
            running.task.abort();
        }
        // What is still left is lost with this process.
        let _ = self.inner.write_left(Ticket::for_switch());
        let _ = self.inner.store.write_oast_drops();
    }
}
