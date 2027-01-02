//! Collaborator (OAST) pane: built-in HTTP, DNS and SMTP callback catchers
//! (`proxy::oast`, `proxy::oast_dns`, `proxy::oast_smtp`), the callback server a person chose
//! (`server`), payloads and what the HTTP catcher answers each with (`answer`), the request that
//! carried the payload of an interaction (`origin`), and request, lookup and mail detail.

mod answer;
mod origin;
mod server;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use domain::{EventKind, OastCallbackRecord, OastPayload, WorkspaceEvent, WorkspaceStore};
use proxy::oast_dns::{
    RunningDnsCatcher, default_answer_ip, normalize_dns_zone, start_dns_catcher,
};
use proxy::oast_server::{
    CallbackServer, OTHER_LABEL, ServerStanding, ServerStatus, ServerTrouble,
};
use proxy::oast_smtp::{
    RunningSmtpCatcher, SMTP_LABEL, SmtpConversation, SmtpLimits, SmtpOutcome, SmtpTurn,
    smtp_payload_address, start_smtp_catcher,
};
use proxy::{
    RunningOastCatcher, generate_oast_identifier, reachable_callback_addr, start_oast_catcher,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use weft::kit::{ContextMenu, ContextMenuModel, MenuOption, Tone};
use weft::{Act, Align, Builtin, ContextEvent, Cx, El, Strings, col, row};

use crate::App;
use crate::host::Host;
use crate::panes::Pane;
use crate::panes::editor::pair::{self, Half, Pair};
use ui::{self, FadeScroll, Kind, Size, Tokens, grid, space, text as role};

const SETTINGS_KV: &str = domain::COLLABORATOR_SETTINGS_KEY;
/// The operator's comment per interaction, by callback id.
const COMMENTS_KV: &str = "collaborator_comments";
/// Longest comment kept, in characters.
const MAX_COMMENT_CHARS: usize = 500;
/// Payloads the Payloads tab lists, the newest.
const MAX_LISTED: usize = 500;
const MAX_GENERATE_PER_CALL: usize = 100;
const MAX_INTERACTIONS: usize = 1_000;
const INTERACTION_LIMIT: usize = 500;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

// ---- Persisted models & DTOs --------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CollaboratorSettings {
    pub bind_address: String,
    pub port: u16,
    /// URL that reaches the listener root through a tunnel or DNS name; empty when unused.
    pub public_base_url: String,
    /// Interactions with ids up to this one are hidden by "Clear view". Read it with
    /// [`WorkspaceStore::oast_cleared_through`].
    pub cleared_through_id: i64,
    pub dns_bind_address: String,
    pub dns_port: u16,
    /// Zone the DNS catcher answers for; payload hosts are `<identifier>.<zone>`. Empty: none.
    pub dns_zone: String,
    /// IPv4 address `A` answers carry; empty uses this machine's address.
    pub dns_answer_ip: String,
    pub smtp_bind_address: String,
    pub smtp_port: u16,
}

impl Default for CollaboratorSettings {
    fn default() -> Self {
        Self {
            bind_address: "127.0.0.1".to_string(),
            port: 8799,
            public_base_url: String::new(),
            cleared_through_id: 0,
            dns_bind_address: "127.0.0.1".to_string(),
            dns_port: 8853,
            dns_zone: String::new(),
            dns_answer_ip: String::new(),
            smtp_bind_address: "127.0.0.1".to_string(),
            smtp_port: 8825,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCatcherStatus {
    pub listen_addr: String,
    pub zone: String,
    pub hits_total: u64,
    pub network_exposed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpCatcherStatus {
    pub listen_addr: String,
    pub reachable_addr: String,
    pub hits_total: u64,
    pub network_exposed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorStatus {
    pub running: bool,
    pub listen_addr: Option<String>,
    pub reachable_addr: Option<String>,
    pub network_exposed: bool,
    pub hits_total: u64,
    pub settings: CollaboratorSettings,
    pub payload_base: String,
    pub dns: Option<DnsCatcherStatus>,
    pub smtp: Option<SmtpCatcherStatus>,
    /// The callback server, when one is set; `Err` is one that cannot be read.
    pub server: Result<Option<ServerStatus>, ServerTrouble>,
}

impl CollaboratorStatus {
    /// Whether callbacks are fetched from a callback server now.
    fn server_listens(&self) -> bool {
        matches!(&self.server, Ok(Some(server)) if server.standing == ServerStanding::Listening)
    }

    /// Whether anything catches callbacks now.
    fn listens(&self) -> bool {
        self.running || self.dns.is_some() || self.smtp.is_some() || self.server_listens()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorPayload {
    pub identifier: String,
    pub url: String,
    pub dns_host: Option<String>,
    /// The payload as a mail address while the SMTP listener runs.
    pub mail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorIdentifierRow {
    pub identifier: String,
    pub url: String,
    pub dns_host: Option<String>,
    pub mail: Option<String>,
    /// The callback server it is caught at; empty for this computer's listeners.
    pub server: String,
    /// What the HTTP catcher answers it with, where the person set that.
    pub answer: Option<proxy::Answer>,
    /// The ones that are only counted included.
    pub hits: u64,
    pub last_hit_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorInteraction {
    pub record: OastCallbackRecord,
    pub matched_identifier: Option<String>,
    /// The envelope and conversation of an SMTP interaction, read once when polled.
    pub smtp: Option<SmtpConversation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorSnapshot {
    pub status: CollaboratorStatus,
    pub identifiers: Vec<CollaboratorIdentifierRow>,
    pub interactions: Vec<CollaboratorInteraction>,
    /// Interactions before the listed ones, which are the newest.
    pub older: usize,
    /// Callbacks since the list was cleared that were counted and not kept, by payload id.
    pub dropped: HashMap<String, u64>,
    /// The comments of the interactions that have one, by callback id.
    pub comments: BTreeMap<i64, String>,
    /// Who sent the payloads of the listed interactions, by payload id.
    senders: HashMap<String, origin::Sender>,
}

impl CollaboratorSnapshot {
    /// The id of the newest interaction; 0 when there is none.
    fn newest(&self) -> i64 {
        self.interactions.first().map_or(0, |hit| hit.record.id)
    }
}

/// `comments` with `id`'s comment set to `text` (trimmed, one line, cut long), or removed when
/// it is empty.
fn with_comment(mut comments: BTreeMap<i64, String>, id: i64, text: &str) -> BTreeMap<i64, String> {
    let line: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_COMMENT_CHARS)
        .collect();
    if line.is_empty() {
        comments.remove(&id);
    } else {
        comments.insert(id, line);
    }
    comments
}

/// Why the pane could not do what was asked: the pane's own reasons, or a listener's or the
/// store's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    BaseScheme,
    BaseHost,
    BaseChars,
    NotIp(String),
    PortRange,
    NotIpv4(String),
    ListenerForTest,
    ListenerForPayload,
    NoPayload,
    PayloadFailed(String),
    Other(String),
}

impl From<String> for Refusal {
    fn from(why: String) -> Self {
        Self::Other(why)
    }
}

impl Refusal {
    fn say(&self, words: &Strings) -> String {
        let plain = |key| words.get(key).to_string();
        match self {
            Self::BaseScheme => plain("collaborator.error.base_scheme"),
            Self::BaseHost => plain("collaborator.error.base_host"),
            Self::BaseChars => plain("collaborator.error.base_chars"),
            Self::NotIp(address) => {
                words.format("collaborator.error.not_ip", &[("address", address)])
            }
            Self::PortRange => plain("collaborator.error.port_range"),
            Self::NotIpv4(address) => {
                words.format("collaborator.error.not_ipv4", &[("address", address)])
            }
            Self::ListenerForTest => plain("collaborator.error.listener_for_test"),
            Self::ListenerForPayload => plain("collaborator.error.listener_for_payload"),
            Self::NoPayload => plain("collaborator.error.no_payload"),
            Self::PayloadFailed(why) => {
                words.format("collaborator.error.payload_failed", &[("error", why)])
            }
            Self::Other(why) => why.clone(),
        }
    }
}

// ---- Pure helpers & persistence -----------------------------------------------------------

fn load_json<T: serde::de::DeserializeOwned + Default>(store: &WorkspaceStore, key: &str) -> T {
    store
        .get_kv(key)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_json<T: Serialize>(store: &WorkspaceStore, key: &str, value: &T) -> Result<(), String> {
    let raw = serde_json::to_string(value).map_err(|e| e.to_string())?;
    store.set_kv(key, &raw, now_ms()).map_err(|e| e.to_string())
}

fn load_settings(store: &WorkspaceStore) -> CollaboratorSettings {
    load_json(store, SETTINGS_KV)
}

/// Trimmed `http(s)://host[:port][/path]` without a trailing slash, or empty for "no override".
pub fn normalize_public_base(input: &str) -> Result<String, Refusal> {
    let value = input.trim().trim_end_matches('/');
    if value.is_empty() {
        return Ok(String::new());
    }
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .ok_or(Refusal::BaseScheme)?;
    let host = rest.split('/').next().unwrap_or_default();
    if host.is_empty() || host.contains('@') {
        return Err(Refusal::BaseHost);
    }
    if value
        .chars()
        .any(|c| c.is_whitespace() || c == '?' || c == '#')
    {
        return Err(Refusal::BaseChars);
    }
    Ok(value.to_string())
}

pub fn parse_port(text: &str) -> Option<u16> {
    let value = text.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = value.parse::<u16>().ok()?;
    (port >= 1).then_some(port)
}

pub fn parse_payload_count(text: &str) -> usize {
    text.trim()
        .parse::<usize>()
        .map_or(1, |n| n.clamp(1, MAX_GENERATE_PER_CALL))
}

pub fn is_loopback_address(address: &str) -> bool {
    let cleaned = address.trim().trim_start_matches('[').trim_end_matches(']');
    cleaned.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn listen_socket(bind_address: &str, port: u16) -> Result<SocketAddr, Refusal> {
    let ip: IpAddr = bind_address
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .map_err(|_| Refusal::NotIp(bind_address.to_string()))?;
    if port == 0 {
        return Err(Refusal::PortRange);
    }
    Ok(SocketAddr::new(ip, port))
}

fn payload_base(settings: &CollaboratorSettings, catcher: Option<&RunningOastCatcher>) -> String {
    if !settings.public_base_url.is_empty() {
        return format!("{}/cb", settings.public_base_url);
    }
    if let Some(catcher) = catcher {
        return catcher.callback_base();
    }
    listen_socket(&settings.bind_address, settings.port).map_or_else(
        |_| format!("http://{}:{}/cb", settings.bind_address, settings.port),
        |addr| format!("http://{}/cb", reachable_callback_addr(addr)),
    )
}

fn dns_host(settings: &CollaboratorSettings, identifier: &str) -> Option<String> {
    (!settings.dns_zone.is_empty()).then(|| format!("{identifier}.{}", settings.dns_zone))
}

/// The payload as a mail address, while the SMTP listener runs: under the DNS zone when one is
/// set, else at the listener's reachable address.
fn mail_address(
    settings: &CollaboratorSettings,
    smtp: Option<&RunningSmtpCatcher>,
    identifier: &str,
) -> Option<String> {
    let zone = (!settings.dns_zone.is_empty()).then_some(settings.dns_zone.as_str());
    smtp.map(|c| smtp_payload_address(identifier, zone, c.reachable_addr.ip()))
}

fn network_callback_url(status: &CollaboratorStatus) -> Option<String> {
    if !status.running || !status.network_exposed {
        return None;
    }
    status
        .reachable_addr
        .as_ref()
        .map(|addr| format!("http://{addr}/cb/"))
}

/// What kind of callback an interaction is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    Http,
    Dns,
    Smtp,
    /// Anything else a callback server tells of; the interaction's method names it.
    Other,
}

impl Proto {
    fn of(interaction: &CollaboratorInteraction) -> Proto {
        match interaction.record.label.as_str() {
            "dns" => Proto::Dns,
            SMTP_LABEL => Proto::Smtp,
            OTHER_LABEL => Proto::Other,
            _ => Proto::Http,
        }
    }

    /// What the table calls `interaction`.
    fn name(interaction: &CollaboratorInteraction) -> String {
        match Proto::of(interaction) {
            Proto::Http => "HTTP".to_string(),
            Proto::Dns => "DNS".to_string(),
            Proto::Smtp => "SMTP".to_string(),
            Proto::Other => shown(&interaction.record.method),
        }
    }
}

/// One line for an SMTP interaction: who sent to whom.
fn smtp_summary(words: &Strings, conv: &SmtpConversation, recipients: &str) -> String {
    let sender = if conv.mail_from.is_empty() {
        "<>"
    } else {
        &conv.mail_from
    };
    if recipients.is_empty() {
        words.format("collaborator.mail.no_recipient", &[("sender", &sender)])
    } else {
        words.format(
            "collaborator.mail.summary",
            &[("sender", &sender), ("recipients", &recipients)],
        )
    }
}

/// The conversation as it went: client turns `C:`, server turns `S:`, and the message, in
/// place where it was sent, one `M:` line per CRLF line. Everything received is escaped, so a
/// message line or a CR inside a command cannot pass for a turn. A message with no place in the
/// turns that were kept, or in a mail fetched without any, comes last.
fn smtp_transcript(words: &Strings, conv: &SmtpConversation, message: &str) -> String {
    let push_message = |out: &mut String| {
        let body = message.strip_suffix("\r\n").unwrap_or(message);
        for line in body.split("\r\n") {
            out.push_str("M: ");
            out.push_str(&shown(line));
            out.push('\n');
        }
        if conv.outcome == SmtpOutcome::MessageTooLarge {
            out.push_str(&words.format(
                "collaborator.mail.cut_off",
                &[("bytes", &conv.message_bytes)],
            ));
            out.push('\n');
        }
    };
    let mut out = String::new();
    for turn in &conv.turns {
        match turn {
            SmtpTurn::Client(line) => {
                out.push_str("C: ");
                out.push_str(&shown(line));
                out.push('\n');
            }
            SmtpTurn::Server(line) => {
                out.push_str("S: ");
                out.push_str(&shown(line));
                out.push('\n');
            }
            SmtpTurn::Message => push_message(&mut out),
        }
    }
    if conv.turns_cut {
        out.push_str(words.get("collaborator.mail.turns_cut"));
        out.push('\n');
    }
    if !message.is_empty() && !conv.turns.iter().any(|t| matches!(t, SmtpTurn::Message)) {
        push_message(&mut out);
    }
    out
}

fn callback_headers(headers_json: &str) -> Vec<(String, String)> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(headers_json) else {
        return Vec::new();
    };
    if let Some(arr) = val.as_array() {
        return arr
            .iter()
            .filter_map(|pair| {
                let items = pair.as_array()?;
                let name = items.first()?.as_str()?.to_string();
                let value = items.get(1)?.as_str()?.to_string();
                Some((name, value))
            })
            .collect();
    }
    if let Some(obj) = val.as_object() {
        return obj
            .iter()
            .map(|(k, v)| {
                let val_str = v.as_str().map_or_else(|| v.to_string(), str::to_string);
                (k.clone(), val_str)
            })
            .collect();
    }
    Vec::new()
}

fn dns_query_type(interaction: &CollaboratorInteraction) -> String {
    callback_headers(&interaction.record.headers_json)
        .into_iter()
        .find(|(name, _)| name == "qtype")
        .map(|(_, value)| value)
        .unwrap_or_else(|| {
            interaction
                .record
                .method
                .strip_prefix("DNS ")
                .unwrap_or(&interaction.record.method)
                .to_string()
        })
}

/// Which kinds of interaction the Filter shows: HTTP, DNS, SMTP and the rest, each on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kinds {
    http: bool,
    dns: bool,
    smtp: bool,
    other: bool,
}

impl Kinds {
    const ALL: Kinds = Kinds {
        http: true,
        dns: true,
        smtp: true,
        other: true,
    };

    fn keeps(self, item: &CollaboratorInteraction) -> bool {
        match Proto::of(item) {
            Proto::Http => self.http,
            Proto::Dns => self.dns,
            Proto::Smtp => self.smtp,
            Proto::Other => self.other,
        }
    }

    /// How many kinds are turned off.
    fn hidden(self) -> usize {
        [self.http, self.dns, self.smtp, self.other]
            .into_iter()
            .filter(|on| !on)
            .count()
    }
}

fn filter_interactions<'a>(
    interactions: &'a [CollaboratorInteraction],
    query: &str,
    kind: Kinds,
) -> Vec<&'a CollaboratorInteraction> {
    let needle = query.trim().to_ascii_lowercase();
    interactions
        .iter()
        .filter(|item| kind.keeps(item))
        .filter(|item| {
            if needle.is_empty() {
                return true;
            }
            let haystack = format!(
                "{}\n{}\n{}\n{}\n{}\n{}\n{}",
                item.matched_identifier.as_deref().unwrap_or(""),
                item.record.token,
                item.record.method,
                item.record.path,
                item.record.remote_addr,
                item.record.body_preview,
                item.smtp.as_ref().map_or("", |c| c.mail_from.as_str()),
            )
            .to_ascii_lowercase();
            haystack.contains(&needle)
        })
        .collect()
}

/// The three listeners' slots and the callback server, shared with the host.
#[derive(Clone)]
struct Catchers {
    server: CallbackServer,
    http: Arc<Mutex<Option<RunningOastCatcher>>>,
    dns: Arc<Mutex<Option<RunningDnsCatcher>>>,
    smtp: Arc<Mutex<Option<RunningSmtpCatcher>>>,
}

impl Catchers {
    /// A snapshot under all three locks, taken in the order every caller locks them: HTTP,
    /// DNS, SMTP.
    async fn snapshot(
        &self,
        store: &WorkspaceStore,
        limit: usize,
    ) -> Result<CollaboratorSnapshot, String> {
        let http = self.http.lock().await;
        let dns = self.dns.lock().await;
        let smtp = self.smtp.lock().await;
        build_snapshot(
            store,
            Listeners {
                http: http.as_ref(),
                dns: dns.as_ref(),
                smtp: smtp.as_ref(),
                server: Some(&self.server),
            },
            limit,
        )
    }
}

/// The running listeners, borrowed while their locks are held, and the callback server.
#[derive(Clone, Copy, Default)]
struct Listeners<'a> {
    http: Option<&'a RunningOastCatcher>,
    dns: Option<&'a RunningDnsCatcher>,
    smtp: Option<&'a RunningSmtpCatcher>,
    server: Option<&'a CallbackServer>,
}

fn status_of(store: &WorkspaceStore, on: Listeners) -> CollaboratorStatus {
    let settings = load_settings(store);
    let catcher = on.http;
    CollaboratorStatus {
        smtp: on.smtp.map(|c| SmtpCatcherStatus {
            listen_addr: c.listen_addr.to_string(),
            reachable_addr: c.reachable_addr.to_string(),
            hits_total: c.hits_total.load(Ordering::Relaxed),
            network_exposed: !c.listen_addr.ip().is_loopback(),
        }),
        dns: on.dns.map(|d| DnsCatcherStatus {
            listen_addr: d.listen_addr.to_string(),
            zone: d.zone.clone(),
            hits_total: d.hits_total.load(Ordering::Relaxed),
            network_exposed: !d.listen_addr.ip().is_loopback(),
        }),
        running: catcher.is_some(),
        listen_addr: catcher.map(|c| c.listen_addr.to_string()),
        reachable_addr: catcher.map(|c| c.reachable_addr.to_string()),
        network_exposed: catcher.is_some_and(|c| !c.listen_addr.ip().is_loopback()),
        hits_total: catcher.map_or(0, |c| c.hits_total.load(Ordering::Relaxed)),
        payload_base: payload_base(&settings, catcher),
        server: on.server.map_or(Ok(None), CallbackServer::status),
        settings,
    }
}

fn build_snapshot(
    store: &WorkspaceStore,
    on: Listeners,
    limit: usize,
) -> Result<CollaboratorSnapshot, String> {
    let status = status_of(store, on);
    let cleared = store.oast_cleared_through().map_err(|e| e.to_string())?;
    let interactions: Vec<CollaboratorInteraction> = store
        .list_oast_hits(cleared, limit.clamp(1, MAX_INTERACTIONS))
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|hit| CollaboratorInteraction {
            matched_identifier: hit.payload_id,
            smtp: SmtpConversation::of(&hit.callback),
            record: hit.callback,
        })
        .collect();
    let older = store
        .count_oast_callbacks(cleared)
        .map_err(|e| e.to_string())?
        .saturating_sub(interactions.len());
    let payloads = store
        .list_oast_payloads(MAX_LISTED)
        .map_err(|e| e.to_string())?;
    let called: HashSet<&str> = interactions
        .iter()
        .filter_map(|hit| hit.matched_identifier.as_deref())
        .chain(payloads.iter().map(|payload| payload.id.as_str()))
        .collect();
    let counts = store
        .oast_counts(&called.into_iter().collect::<Vec<_>>())
        .map_err(|e| e.to_string())?;
    let mut answers = proxy::answers(store);
    let identifiers = payloads
        .iter()
        .map(|payload| {
            let named = addresses(&status.settings, &status.payload_base, on.smtp, payload);
            let count = counts.get(&payload.id).copied().unwrap_or_default();
            CollaboratorIdentifierRow {
                url: named.url,
                dns_host: named.dns_host,
                mail: named.mail,
                server: payload.server.clone(),
                answer: answers.remove(&payload.id),
                identifier: named.identifier,
                hits: count.kept + count.dropped,
                last_hit_ms: count.last_ms,
            }
        })
        .collect();
    let senders = origin::senders(store, &interactions, &payloads, &counts)?;
    let mut comments: BTreeMap<i64, String> = load_json(store, COMMENTS_KV);
    comments.retain(|id, _| *id > cleared);
    Ok(CollaboratorSnapshot {
        status,
        identifiers,
        interactions,
        older,
        dropped: store
            .oast_dropped_since_clear()
            .map_err(|e| e.to_string())?,
        comments,
        senders,
    })
}

/// What a request can carry of `payload`. `base` and `smtp` are this computer's listeners'.
fn addresses(
    settings: &CollaboratorSettings,
    base: &str,
    smtp: Option<&RunningSmtpCatcher>,
    payload: &OastPayload,
) -> CollaboratorPayload {
    let identifier = payload.id.clone();
    if payload.server.is_empty() {
        CollaboratorPayload {
            url: format!("{base}/{identifier}"),
            dns_host: dns_host(settings, &identifier),
            mail: mail_address(settings, smtp, &identifier),
            identifier,
        }
    } else {
        let host = format!("{identifier}.{}", payload.server);
        CollaboratorPayload {
            url: format!("http://{host}/"),
            mail: Some(format!("mail@{host}")),
            dns_host: Some(host),
            identifier,
        }
    }
}

/// Make `count` payloads, of the callback server when new ones are to name it, and write them
/// down before anyone has them.
fn generate_identifiers(
    store: &WorkspaceStore,
    on: Listeners,
    count: usize,
) -> Result<Vec<CollaboratorPayload>, String> {
    let count = count.clamp(1, MAX_GENERATE_PER_CALL);
    let settings = load_settings(store);
    let base = payload_base(&settings, on.http);
    let zone = on.server.and_then(CallbackServer::zone_for_new);
    let created_at_ms = now_ms();
    let fresh: Vec<OastPayload> = (0..count)
        .map(|_| OastPayload {
            id: zone
                .as_ref()
                .map_or_else(generate_oast_identifier, |zone| zone.payload_id()),
            created_at_ms,
            server: zone
                .as_ref()
                .map_or_else(String::new, |zone| zone.host.clone()),
            run: String::new(),
            probe_json: String::new(),
            settled: false,
        })
        .collect();
    store.add_oast_payloads(&fresh).map_err(|e| e.to_string())?;
    Ok(fresh
        .iter()
        .map(|payload| addresses(&settings, &base, on.smtp, payload))
        .collect())
}

// ---- Host backend wiring ------------------------------------------------------------------

impl Host {
    fn catchers(&self) -> Catchers {
        Catchers {
            server: self.callback_server.clone(),
            http: Arc::clone(&self.active_oast),
            dns: Arc::clone(&self.active_oast_dns),
            smtp: Arc::clone(&self.active_oast_smtp),
        }
    }

    /// Effective callback base for out-of-band probes (`<base>/cb`; append `/<token>`): the public
    /// override when set, otherwise the running listener's reachable address. `None` while the
    /// listener is stopped.
    pub(crate) async fn collaborator_callback_base(&self) -> Option<String> {
        let guard = self.active_oast.lock().await;
        let catcher = guard.as_ref()?;
        Some(payload_base(&load_settings(&self.store), Some(catcher)))
    }

    /// Zone of the running DNS catcher, for out-of-band probes that trigger DNS lookups.
    pub(crate) async fn collaborator_dns_zone(&self) -> Option<String> {
        self.active_oast_dns
            .lock()
            .await
            .as_ref()
            .map(|d| d.zone.clone())
    }

    pub(crate) fn collaborator_poll(
        &self,
        limit: usize,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let catchers = self.catchers();
        async move { catchers.snapshot(&store, limit).await }
    }

    /// Save the comment of interaction `id` ("" removes it); the comments after the change.
    pub(crate) fn collaborator_set_comment(
        &self,
        id: i64,
        text: String,
    ) -> impl Future<Output = Result<BTreeMap<i64, String>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let comments = with_comment(load_json(&store, COMMENTS_KV), id, &text);
                save_json(&store, COMMENTS_KV, &comments)?;
                Ok(comments)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    pub(crate) fn collaborator_start(
        &self,
        bind_address: String,
        port: u16,
        allow_network: bool,
        public_base_url: String,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, Refusal>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let catchers = self.catchers();
        async move {
            let mut settings = load_settings(&store);
            settings.bind_address = bind_address.trim().to_string();
            settings.port = port;
            settings.public_base_url = normalize_public_base(&public_base_url)?;
            let addr = listen_socket(&settings.bind_address, settings.port)?;
            {
                let mut http_guard = catchers.http.lock().await;
                if let Some(mut previous) = http_guard.take() {
                    previous.shutdown().await;
                }
                let catcher =
                    start_oast_catcher(&addr.to_string(), allow_network, store.clone(), bus)
                        .await?;
                save_json(&store, SETTINGS_KV, &settings)?;
                *http_guard = Some(catcher);
            }
            Ok(catchers.snapshot(&store, INTERACTION_LIMIT).await?)
        }
    }

    pub(crate) fn collaborator_stop(
        &self,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let catchers = self.catchers();
        async move {
            if let Some(mut catcher) = catchers.http.lock().await.take() {
                catcher.shutdown().await;
            }
            catchers.snapshot(&store, INTERACTION_LIMIT).await
        }
    }

    pub(crate) fn collaborator_dns_start(
        &self,
        bind_address: String,
        port: u16,
        zone: String,
        answer_ip: String,
        allow_network: bool,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, Refusal>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let catchers = self.catchers();
        async move {
            let mut settings = load_settings(&store);
            settings.dns_bind_address = bind_address.trim().to_string();
            settings.dns_port = port;
            settings.dns_zone = normalize_dns_zone(&zone)?;
            settings.dns_answer_ip = answer_ip.trim().to_string();
            let addr = listen_socket(&settings.dns_bind_address, port)?;
            let answer = if settings.dns_answer_ip.is_empty() {
                default_answer_ip(addr.ip())
            } else {
                settings
                    .dns_answer_ip
                    .parse::<Ipv4Addr>()
                    .map_err(|_| Refusal::NotIpv4(settings.dns_answer_ip.clone()))?
            };
            {
                let mut dns_guard = catchers.dns.lock().await;
                if let Some(mut previous) = dns_guard.take() {
                    previous.shutdown().await;
                }
                let catcher = start_dns_catcher(
                    &addr.to_string(),
                    allow_network,
                    &settings.dns_zone,
                    answer,
                    store.clone(),
                    bus,
                )
                .await?;
                save_json(&store, SETTINGS_KV, &settings)?;
                *dns_guard = Some(catcher);
            }
            Ok(catchers.snapshot(&store, INTERACTION_LIMIT).await?)
        }
    }

    pub(crate) fn collaborator_dns_stop(
        &self,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let catchers = self.catchers();
        async move {
            if let Some(mut catcher) = catchers.dns.lock().await.take() {
                catcher.shutdown().await;
            }
            catchers.snapshot(&store, INTERACTION_LIMIT).await
        }
    }

    pub(crate) fn collaborator_smtp_start(
        &self,
        bind_address: String,
        port: u16,
        allow_network: bool,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, Refusal>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let catchers = self.catchers();
        async move {
            let mut settings = load_settings(&store);
            settings.smtp_bind_address = bind_address.trim().to_string();
            settings.smtp_port = port;
            let addr = listen_socket(&settings.smtp_bind_address, port)?;
            {
                let mut smtp_guard = catchers.smtp.lock().await;
                if let Some(mut previous) = smtp_guard.take() {
                    previous.shutdown().await;
                }
                let catcher = start_smtp_catcher(
                    &addr.to_string(),
                    allow_network,
                    SmtpLimits::default(),
                    store.clone(),
                    bus,
                )
                .await?;
                save_json(&store, SETTINGS_KV, &settings)?;
                *smtp_guard = Some(catcher);
            }
            Ok(catchers.snapshot(&store, INTERACTION_LIMIT).await?)
        }
    }

    pub(crate) fn collaborator_smtp_stop(
        &self,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let catchers = self.catchers();
        async move {
            if let Some(mut catcher) = catchers.smtp.lock().await.take() {
                catcher.shutdown().await;
            }
            catchers.snapshot(&store, INTERACTION_LIMIT).await
        }
    }

    /// Make a payload and send one test mail to its address through the running SMTP listener;
    /// the address it went to. The locks are let go before the mail is sent, so Stop, Start
    /// and Poll never wait on the exchange.
    pub(crate) fn collaborator_smtp_test(
        &self,
    ) -> impl Future<Output = Result<(String, CollaboratorSnapshot), Refusal>> + Send + 'static
    {
        let store = self.store.clone();
        let catchers = self.catchers();
        async move {
            let (target, address) = {
                let http_guard = catchers.http.lock().await;
                let smtp_guard = catchers.smtp.lock().await;
                let Some(smtp) = smtp_guard.as_ref() else {
                    return Err(Refusal::ListenerForTest);
                };
                let made = generate_identifiers(
                    &store,
                    Listeners {
                        http: http_guard.as_ref(),
                        smtp: Some(smtp),
                        ..Listeners::default()
                    },
                    1,
                )?;
                let address = made
                    .into_iter()
                    .find_map(|p| p.mail)
                    .ok_or(Refusal::NoPayload)?;
                (smtp.test_mail_target(), address)
            };
            target.send(&address).await?;
            Ok((address, catchers.snapshot(&store, INTERACTION_LIMIT).await?))
        }
    }

    pub(crate) fn collaborator_set_public_base(
        &self,
        public_base_url: String,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, Refusal>> + Send + 'static {
        let store = self.store.clone();
        let catchers = self.catchers();
        async move {
            let mut settings = load_settings(&store);
            settings.public_base_url = normalize_public_base(&public_base_url)?;
            save_json(&store, SETTINGS_KV, &settings)?;
            Ok(catchers.snapshot(&store, INTERACTION_LIMIT).await?)
        }
    }

    pub(crate) fn collaborator_generate(
        &self,
        count: usize,
    ) -> impl Future<Output = Result<(Vec<CollaboratorPayload>, CollaboratorSnapshot), String>>
    + Send
    + 'static {
        let store = self.store.clone();
        let catchers = self.catchers();
        async move {
            let http = catchers.http.lock().await;
            let dns = catchers.dns.lock().await;
            let smtp = catchers.smtp.lock().await;
            let on = Listeners {
                http: http.as_ref(),
                dns: dns.as_ref(),
                smtp: smtp.as_ref(),
                server: Some(&catchers.server),
            };
            let created = generate_identifiers(&store, on, count)?;
            Ok((created, build_snapshot(&store, on, INTERACTION_LIMIT)?))
        }
    }

    /// Clear what the person saw: the interactions up to `through`, and as many of those not
    /// kept as `dropped` says. What came meanwhile stays.
    pub(crate) fn collaborator_clear_view(
        &self,
        through: i64,
        dropped: HashMap<String, u64>,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let catchers = self.catchers();
        async move {
            let cleared = store.oast_cleared_through().map_err(|e| e.to_string())?;
            let mut settings = load_settings(&store);
            settings.cleared_through_id = cleared.max(through);
            save_json(&store, SETTINGS_KV, &settings)?;
            store
                .clear_oast_drops(&dropped)
                .map_err(|e| e.to_string())?;
            catchers.snapshot(&store, INTERACTION_LIMIT).await
        }
    }

    pub(crate) fn collaborator_forget_identifiers(
        &self,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let catchers = self.catchers();
        async move {
            store.forget_oast_payloads().map_err(|e| e.to_string())?;
            catchers.snapshot(&store, INTERACTION_LIMIT).await
        }
    }
}

// ---- Pane UI state & actions --------------------------------------------------------------

pub struct State {
    loaded: bool,
    busy: bool,
    polling: bool,
    pending_poll: bool,
    snapshot: Option<CollaboratorSnapshot>,
    // HTTP catcher form
    bind_address: String,
    port_text: String,
    public_base: String,
    allow_network: bool,
    confirm_network: bool,
    // DNS catcher form
    dns_bind: String,
    dns_port_text: String,
    dns_zone: String,
    dns_answer_ip: String,
    allow_dns_network: bool,
    confirm_dns_network: bool,
    // SMTP catcher form
    smtp_bind: String,
    smtp_port_text: String,
    allow_smtp_network: bool,
    confirm_smtp_network: bool,
    /// The callback server's form.
    server: server::Form,
    /// The answer being written for a payload.
    answer: Option<answer::Form>,
    /// Late callbacks not told of yet.
    late: Vec<Option<i64>>,
    /// Where the payload of the shown interaction was in its request.
    place: Option<origin::Place>,
    // Payload generator & interactions
    count_text: String,
    filter: String,
    selected_interaction_id: Option<i64>,
    /// The header sub-tab shown.
    tab: Tab,
    /// The toolbar popover that is open.
    panel: Panel,
    kind_filter: Kinds,
    /// Poll when the catchers report an interaction; off, only Poll now reads them.
    auto_poll: bool,
    /// The Comment field of the shown interaction while it is edited: its id and text.
    comment_draft: Option<(i64, String)>,
    /// The payload the toolbar's Copy and the row menu act on.
    selected_payload: Option<String>,
    menu: ContextMenuModel,
    /// The payload over the rest, the interactions table over the chosen one, and its facts
    /// beside its request.
    split_top: ui::SplitState,
    split_list: ui::SplitState,
    split_detail: ui::SplitState,
    /// The shared pair of the chosen interaction's request or conversation.
    pair: pair::State,
    /// Why the last poll failed; cleared by the next good one.
    poll_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Tab {
    #[default]
    Interactions,
    Payloads,
}

/// The toolbar popover that is open: at most one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Panel {
    #[default]
    None,
    Filter,
    Settings,
}

impl Default for State {
    fn default() -> Self {
        let defaults = CollaboratorSettings::default();
        Self {
            loaded: false,
            busy: false,
            polling: false,
            pending_poll: false,
            snapshot: None,
            bind_address: defaults.bind_address,
            port_text: defaults.port.to_string(),
            public_base: defaults.public_base_url,
            allow_network: false,
            confirm_network: false,
            dns_bind: defaults.dns_bind_address,
            dns_port_text: defaults.dns_port.to_string(),
            dns_zone: defaults.dns_zone,
            dns_answer_ip: defaults.dns_answer_ip,
            allow_dns_network: false,
            confirm_dns_network: false,
            smtp_bind: defaults.smtp_bind_address,
            smtp_port_text: defaults.smtp_port.to_string(),
            allow_smtp_network: false,
            confirm_smtp_network: false,
            server: server::Form::default(),
            answer: None,
            late: Vec::new(),
            place: None,
            count_text: "1".to_string(),
            filter: String::new(),
            selected_interaction_id: None,
            tab: Tab::Interactions,
            panel: Panel::None,
            kind_filter: Kinds::ALL,
            auto_poll: true,
            comment_draft: None,
            selected_payload: None,
            menu: ContextMenuModel::new(),
            split_top: ui::SplitState::default(),
            split_list: ui::SplitState::default(),
            split_detail: ui::SplitState::default(),
            pair: pair::State::default(),
            poll_error: None,
        }
    }
}

impl State {
    fn apply_settings(&mut self, settings: &CollaboratorSettings) {
        self.bind_address = settings.bind_address.clone();
        self.port_text = settings.port.to_string();
        self.public_base = settings.public_base_url.clone();
        self.dns_bind = settings.dns_bind_address.clone();
        self.dns_port_text = settings.dns_port.to_string();
        self.dns_zone = settings.dns_zone.clone();
        self.dns_answer_ip = settings.dns_answer_ip.clone();
        self.smtp_bind = settings.smtp_bind_address.clone();
        self.smtp_port_text = settings.smtp_port.to_string();
    }

    /// The form takes the saved settings with the first snapshot, whatever asked for it, and
    /// with `sync_form`.
    fn apply_snapshot(&mut self, snap: CollaboratorSnapshot, sync_form: bool) {
        if sync_form || !self.loaded {
            self.apply_settings(&snap.status.settings);
        }
        // A chosen interaction that is gone (Clear view) closes its detail; none opens by itself.
        if let Some(sel_id) = self.selected_interaction_id
            && !snap.interactions.iter().any(|i| i.record.id == sel_id)
        {
            self.selected_interaction_id = None;
        }
        self.snapshot = Some(snap);
        self.loaded = true;
    }
}

pub fn opened(app: &mut App, _act: &mut Act) {
    pair::load_wrap(app, |app| &mut app.collaborator.pair);
    poll(app, false);
}

fn is_oast_event(ev: &WorkspaceEvent) -> bool {
    if ev.kind == EventKind::HoneytokenTriggered {
        return true;
    }
    if ev.kind != EventKind::TrafficExchangeCaptured {
        return false;
    }
    ev.payload.get("oast").and_then(|v| v.as_bool()) == Some(true)
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if !is_oast_event(ev) {
        return;
    }
    // Nobody waits for these any more: told whether or not the list follows by itself.
    if ev.payload["late"] == true
        && let Some(id) = ev.payload["callback"].as_i64()
    {
        origin::tell_late(app, Some(id));
    }
    if ev.payload["only_counted"] == true {
        origin::tell_late(app, None);
    }
    if ev.payload["unwritten"] == true {
        app.toast(
            Tone::Danger,
            app.text("collaborator.toast.callback_unwritten"),
        );
    }
    if ev.payload["turned_away"] == true {
        app.toast(
            Tone::Danger,
            app.text("collaborator.toast.callback_turned_away"),
        );
    }
    let of_server = ev.payload["server"] == true;
    if of_server {
        server::heard(app, ev);
    }
    if of_server || app.collaborator.auto_poll {
        poll(app, false);
    }
}

fn poll(app: &mut App, announce: bool) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.polling {
        app.collaborator.pending_poll = true;
        return;
    }
    app.collaborator.polling = true;
    app.spawn(
        host.collaborator_poll(INTERACTION_LIMIT),
        move |app, _, res| {
            app.collaborator.polling = false;
            match res {
                Ok(snap) => {
                    app.collaborator.poll_error = None;
                    let count = snap.interactions.len();
                    app.collaborator.apply_snapshot(snap, false);
                    if announce {
                        let words =
                            app.plural("collaborator.toast.polled", count as f64, &[("n", &count)]);
                        app.toast(Tone::Neutral, words);
                    }
                }
                Err(e) => {
                    let words = app.format("collaborator.toast.poll_failed", &[("error", &e)]);
                    app.toast(Tone::Danger, words);
                    app.collaborator.poll_error = Some(e);
                }
            }
            if app.collaborator.pending_poll {
                app.collaborator.pending_poll = false;
                poll(app, false);
            }
        },
    );
}

fn start_http(app: &mut App, force_allow_network: bool) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    let Some(port) = parse_port(&app.collaborator.port_text) else {
        app.toast(Tone::Danger, app.text("collaborator.toast.http_port"));
        return;
    };
    let public_base = match normalize_public_base(&app.collaborator.public_base) {
        Ok(v) => v,
        Err(e) => {
            app.toast(Tone::Danger, e.say(&crate::i18n::words()));
            return;
        }
    };
    let bind = app.collaborator.bind_address.trim().to_string();
    let allow_network = force_allow_network || app.collaborator.allow_network;
    if !is_loopback_address(&bind) && !allow_network {
        app.collaborator.confirm_network = true;
        // The question is asked there.
        app.collaborator.panel = Panel::Settings;
        return;
    }
    app.collaborator.confirm_network = false;
    app.collaborator.busy = true;
    app.spawn(
        async move {
            let snap = host
                .collaborator_start(bind, port, allow_network, public_base)
                .await?;
            let active_base = host.collaborator_callback_base().await;
            Ok::<_, Refusal>((snap, active_base))
        },
        |app, _, res| {
            app.collaborator.busy = false;
            match res {
                Ok((snap, active_base)) => {
                    let addr = snap.status.listen_addr.clone().unwrap_or_default();
                    let words = match active_base {
                        Some(base) => app.format(
                            "collaborator.toast.http_listening_base",
                            &[("address", &addr), ("base", &base)],
                        ),
                        None => {
                            app.format("collaborator.toast.http_listening", &[("address", &addr)])
                        }
                    };
                    app.collaborator.apply_snapshot(snap, true);
                    app.toast(Tone::Success, words);
                }
                Err(e) => {
                    let why = e.say(&crate::i18n::words());
                    let words = app.format("collaborator.toast.http_failed", &[("error", &why)]);
                    app.toast(Tone::Danger, words);
                    // A failed start has already shut the previous catcher down: show that.
                    poll(app, false);
                }
            }
        },
    );
}

fn stop_http(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    app.collaborator.busy = true;
    app.spawn(host.collaborator_stop(), |app, _, res| {
        app.collaborator.busy = false;
        match res {
            Ok(snap) => {
                app.collaborator.apply_snapshot(snap, false);
                app.toast(Tone::Neutral, app.text("collaborator.toast.http_stopped"));
            }
            Err(e) => {
                let words = app.format("collaborator.toast.http_stop_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        }
    });
}

fn save_public_base(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    let normalized = match normalize_public_base(&app.collaborator.public_base) {
        Ok(v) => v,
        Err(e) => {
            app.toast(Tone::Danger, e.say(&crate::i18n::words()));
            return;
        }
    };
    app.collaborator.busy = true;
    app.spawn(
        host.collaborator_set_public_base(normalized.clone()),
        move |app, _, res| {
            app.collaborator.busy = false;
            match res {
                Ok(snap) => {
                    app.collaborator.apply_snapshot(snap, true);
                    let msg = if normalized.is_empty() {
                        app.text("collaborator.toast.base_listener")
                    } else {
                        app.format("collaborator.toast.base_set", &[("base", &normalized)])
                    };
                    app.toast(Tone::Success, msg);
                }
                Err(e) => {
                    let why = e.say(&crate::i18n::words());
                    let words = app.format("collaborator.toast.base_failed", &[("error", &why)]);
                    app.toast(Tone::Danger, words);
                }
            }
        },
    );
}

fn start_dns(app: &mut App, force_allow_network: bool) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    let Some(port) = parse_port(&app.collaborator.dns_port_text) else {
        app.toast(Tone::Danger, app.text("collaborator.toast.dns_port"));
        return;
    };
    let zone = app.collaborator.dns_zone.trim().to_string();
    if zone.is_empty() {
        app.toast(Tone::Danger, app.text("collaborator.toast.dns_zone"));
        return;
    }
    let bind = app.collaborator.dns_bind.trim().to_string();
    let allow_network = force_allow_network || app.collaborator.allow_dns_network;
    if !is_loopback_address(&bind) && !allow_network {
        app.collaborator.confirm_dns_network = true;
        return;
    }
    app.collaborator.confirm_dns_network = false;
    let answer_ip = app.collaborator.dns_answer_ip.trim().to_string();
    app.collaborator.busy = true;
    app.spawn(
        async move {
            let snap = host
                .collaborator_dns_start(bind, port, zone, answer_ip, allow_network)
                .await?;
            let active_zone = host.collaborator_dns_zone().await;
            Ok::<_, Refusal>((snap, active_zone))
        },
        |app, _, res| {
            app.collaborator.busy = false;
            match res {
                Ok((snap, active_zone)) => {
                    let msg = match (&snap.status.dns, active_zone) {
                        (Some(d), zone) => app.format(
                            "collaborator.toast.dns_listening",
                            &[
                                ("address", &d.listen_addr),
                                ("zone", &zone.as_ref().unwrap_or(&d.zone)),
                            ],
                        ),
                        (None, _) => app.text("collaborator.toast.dns_started"),
                    };
                    app.collaborator.apply_snapshot(snap, true);
                    app.toast(Tone::Success, msg);
                }
                Err(e) => {
                    let why = e.say(&crate::i18n::words());
                    let words = app.format("collaborator.toast.dns_failed", &[("error", &why)]);
                    app.toast(Tone::Danger, words);
                    // A failed start has already shut the previous catcher down: show that.
                    poll(app, false);
                }
            }
        },
    );
}

fn stop_dns(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    app.collaborator.busy = true;
    app.spawn(host.collaborator_dns_stop(), |app, _, res| {
        app.collaborator.busy = false;
        match res {
            Ok(snap) => {
                app.collaborator.apply_snapshot(snap, false);
                app.toast(Tone::Neutral, app.text("collaborator.toast.dns_stopped"));
            }
            Err(e) => {
                let words = app.format("collaborator.toast.dns_stop_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        }
    });
}

fn start_smtp(app: &mut App, force_allow_network: bool) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    let Some(port) = parse_port(&app.collaborator.smtp_port_text) else {
        app.toast(Tone::Danger, app.text("collaborator.toast.smtp_port"));
        return;
    };
    let bind = app.collaborator.smtp_bind.trim().to_string();
    let allow_network = force_allow_network || app.collaborator.allow_smtp_network;
    if !is_loopback_address(&bind) && !allow_network {
        app.collaborator.confirm_smtp_network = true;
        return;
    }
    app.collaborator.confirm_smtp_network = false;
    app.collaborator.busy = true;
    app.spawn(
        host.collaborator_smtp_start(bind, port, allow_network),
        |app, _, res| {
            app.collaborator.busy = false;
            match res {
                Ok(snap) => {
                    let addr = snap
                        .status
                        .smtp
                        .as_ref()
                        .map(|s| s.listen_addr.clone())
                        .unwrap_or_default();
                    app.collaborator.apply_snapshot(snap, true);
                    let words =
                        app.format("collaborator.toast.smtp_listening", &[("address", &addr)]);
                    app.toast(Tone::Success, words);
                }
                Err(e) => {
                    let why = e.say(&crate::i18n::words());
                    let words = app.format("collaborator.toast.smtp_failed", &[("error", &why)]);
                    app.toast(Tone::Danger, words);
                    // A failed start has already shut the previous catcher down: show that.
                    poll(app, false);
                }
            }
        },
    );
}

fn stop_smtp(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    app.collaborator.busy = true;
    app.spawn(host.collaborator_smtp_stop(), |app, _, res| {
        app.collaborator.busy = false;
        match res {
            Ok(snap) => {
                app.collaborator.apply_snapshot(snap, false);
                app.toast(Tone::Neutral, app.text("collaborator.toast.smtp_stopped"));
            }
            Err(e) => {
                let words = app.format("collaborator.toast.smtp_stop_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        }
    });
}

fn send_test_mail(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    app.collaborator.busy = true;
    app.spawn(host.collaborator_smtp_test(), |app, _, res| {
        app.collaborator.busy = false;
        match res {
            Ok((address, snap)) => {
                app.collaborator.apply_snapshot(snap, false);
                let words = app.format("collaborator.toast.test_sent", &[("address", &address)]);
                app.toast(Tone::Success, words);
            }
            Err(e) => {
                let why = e.say(&crate::i18n::words());
                let words = app.format("collaborator.toast.test_failed", &[("error", &why)]);
                app.toast(Tone::Danger, words);
            }
        }
    });
}

/// What Generate copies: the URLs, the DNS host names or the mail addresses it made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyAs {
    Url,
    DnsHost,
    Mail,
}

/// What to copy from `created` as `copy`, with the key of the toast that says so and how many
/// it names; the key of why there is nothing to copy.
fn copied(
    created: &[CollaboratorPayload],
    copy: CopyAs,
) -> Result<(String, &'static str, usize), &'static str> {
    let (items, toast, missing): (Vec<&str>, &'static str, &'static str) = match copy {
        CopyAs::Url => (
            created.iter().map(|p| p.url.as_str()).collect(),
            "collaborator.toast.copied_urls",
            "collaborator.error.no_payload",
        ),
        CopyAs::DnsHost => (
            created
                .iter()
                .filter_map(|p| p.dns_host.as_deref())
                .collect(),
            "collaborator.toast.copied_dns",
            "collaborator.error.no_dns",
        ),
        CopyAs::Mail => (
            created.iter().filter_map(|p| p.mail.as_deref()).collect(),
            "collaborator.toast.copied_mails",
            "collaborator.error.no_mail",
        ),
    };
    if items.is_empty() {
        return Err(missing);
    }
    Ok((items.join("\n"), toast, items.len()))
}

fn generate_payloads(app: &mut App, copy: CopyAs) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    let count = parse_payload_count(&app.collaborator.count_text);
    app.collaborator.count_text = count.to_string();
    app.collaborator.busy = true;
    app.spawn(host.collaborator_generate(count), move |app, act, res| {
        app.collaborator.busy = false;
        match res {
            Ok((created, snap)) => {
                app.collaborator.apply_snapshot(snap, false);
                match copied(&created, copy) {
                    Ok((text, toast, n)) => {
                        act.copy(text);
                        let words = app.plural(toast, n as f64, &[("n", &n)]);
                        app.toast(Tone::Success, words);
                    }
                    Err(why) => app.toast(Tone::Warning, app.text(why)),
                }
            }
            Err(e) => {
                let words = app.format("collaborator.toast.generate_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        }
    });
}

fn clear_view(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    let Some(shown) = &app.collaborator.snapshot else {
        return;
    };
    let cleared = host.collaborator_clear_view(shown.newest(), shown.dropped.clone());
    app.collaborator.busy = true;
    app.spawn(cleared, |app, _, res| {
        app.collaborator.busy = false;
        match res {
            Ok(snap) => {
                app.collaborator.selected_interaction_id = None;
                app.collaborator.apply_snapshot(snap, false);
                app.toast(Tone::Neutral, app.text("collaborator.toast.cleared"));
            }
            Err(e) => {
                let words = app.format("collaborator.toast.clear_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        }
    });
}

fn forget_identifiers(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    app.collaborator.busy = true;
    app.spawn(host.collaborator_forget_identifiers(), |app, _, res| {
        app.collaborator.busy = false;
        match res {
            Ok(snap) => {
                app.collaborator.apply_snapshot(snap, false);
                app.toast(Tone::Neutral, app.text("collaborator.toast.forgot"));
            }
            Err(e) => {
                let words = app.format("collaborator.toast.forget_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        }
    });
}

/// Copy `text` and say so with the toast `said`.
fn copy_text(app: &mut App, act: &mut Act, text: String, said: &str) {
    act.copy(text);
    app.toast(Tone::Neutral, app.text(said));
}

// ---- View rendering -----------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`): what called back, and the payloads handed out.
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    super::sections(
        "collaborator-tab",
        [
            app.text("collaborator.tab.interactions").as_str(),
            app.text("collaborator.tab.payloads").as_str(),
        ],
        usize::from(app.collaborator.tab == Tab::Payloads),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.collaborator.tab = if index == 1 {
        Tab::Payloads
    } else {
        Tab::Interactions
    };
    app.collaborator.panel = Panel::None;
}

/// The island header's tools: search and the type Filter over the interactions, Poll now,
/// listener settings, Clear view, Generate payload.
pub fn header_actions(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let tk = Tokens::of(cx.theme());
    let s = &app.collaborator;
    let mut bar = ui::header_tools("collaborator-toolbar");
    if !s.loaded {
        return bar;
    }
    let all = s
        .snapshot
        .as_ref()
        .map_or(&[][..], |sn| sn.interactions.as_slice());
    if s.tab == Tab::Interactions && !all.is_empty() {
        let shown = filter_interactions(all, &s.filter, s.kind_filter).len();
        let older = s.snapshot.as_ref().map_or(0, |sn| sn.older);
        let count = if older > 0 {
            cx.format(
                "collaborator.count.showing",
                &[("n", &shown), ("total", &(all.len() + older))],
            )
        } else if shown == all.len() {
            cx.plural(
                "collaborator.count.interactions",
                shown as f64,
                &[("n", &shown)],
            )
        } else {
            cx.format(
                "collaborator.count.of",
                &[("n", &shown), ("total", &all.len())],
            )
        };
        let panel = (s.panel == Panel::Filter).then(|| kinds_panel(app, cx));
        bar = bar
            .search(
                "collaborator-filter",
                cx.text("collaborator.search"),
                &s.filter,
                |app: &mut App, v| app.collaborator.filter = v,
            )
            .count(count)
            .filter(
                "collaborator-type-filter",
                s.kind_filter.hidden(),
                |app: &mut App, open| {
                    app.collaborator.panel = if open { Panel::Filter } else { Panel::None };
                },
                panel,
            )
            .more(
                MenuOption::new(cx.text("collaborator.clear_view"))
                    .disabled(s.busy)
                    .on_press(|app: &mut App, _| clear_view(app)),
            );
    }
    let settings_open = s.panel == Panel::Settings;
    let settings = ui::chrome_button(
        "collaborator-settings",
        cx.text("collaborator.settings.title"),
        Builtin::Settings,
    )
    .selected(settings_open)
    .expanded(settings_open)
    .on_press(move |app: &mut App, _| {
        app.collaborator.panel = if settings_open {
            Panel::None
        } else {
            Panel::Settings
        };
    })
    .build(cx)
    .tooltip(cx.text("collaborator.settings.title"))
    .children(settings_open.then(|| settings_panel(app, cx)));
    bar.control(settings, tk.control_h)
        .tool(
            "collaborator-poll",
            cx.text("collaborator.poll_now"),
            Builtin::Refresh,
            s.busy,
            |app: &mut App, _| {
                if let Some(host) = &app.host {
                    host.callback_server.ask_now();
                }
                poll(app, true);
            },
        )
        .primary(
            "collaborator-gen-btn",
            cx.text("collaborator.generate"),
            Some(Builtin::Plus),
            s.busy,
            |app: &mut App, _| generate_payloads(app, CopyAs::Url),
        )
}

/// Which kinds of interaction the list shows.
fn kinds_panel(app: &App, cx: &Cx) -> El<App> {
    let s = &app.collaborator;
    ui::popover_panel(
        "collaborator-filter-panel",
        "collaborator-type-filter",
        cx.text("ui.filter"),
    )
    .width(280.0)
    .child(
        ui::checkbox("collaborator-type-http", "HTTP")
            .state(s.kind_filter.http)
            .on_change(|app: &mut App, _, c| app.collaborator.kind_filter.http = c.is_on())
            .build(cx),
    )
    .child(
        ui::checkbox("collaborator-type-dns", "DNS")
            .state(s.kind_filter.dns)
            .on_change(|app: &mut App, _, c| app.collaborator.kind_filter.dns = c.is_on())
            .build(cx),
    )
    .child(
        ui::checkbox("collaborator-type-smtp", "SMTP")
            .state(s.kind_filter.smtp)
            .on_change(|app: &mut App, _, c| app.collaborator.kind_filter.smtp = c.is_on())
            .build(cx),
    )
    .child(
        ui::checkbox(
            "collaborator-type-other",
            cx.text("collaborator.type.other"),
        )
        .state(s.kind_filter.other)
        .on_change(|app: &mut App, _, c| app.collaborator.kind_filter.other = c.is_on())
        .build(cx),
    )
    .on_reset(s.kind_filter != Kinds::ALL, |app: &mut App, _| {
        app.collaborator.kind_filter = Kinds::ALL;
    })
    .on_close(|app: &mut App, _| app.collaborator.panel = Panel::None)
    .build(cx)
}

/// What the payload part's strip and its one row of controls need.
fn payload_h(t: &weft::Theme) -> f32 {
    ui::part::strip_h(t) + Tokens::of(t).control_h + 2.0 * space::SM
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let (width, height) =
        crate::shell::pane_body_size(app, cx, Pane::Collaborator).unwrap_or((0.0, 0.0));
    let size = Size::of(width);
    let s = &app.collaborator;
    let body = if !s.loaded {
        match &s.poll_error {
            Some(err) => ui::error_state(cx, "collaborator-error", err, |app: &mut App, _| {
                poll(app, false);
            }),
            None => ui::loading_state(cx, "collaborator-loading", cx.text("collaborator.loading")),
        }
    } else {
        // The payload and its controls over what called back or what was handed out; the
        // first starts at the height its controls need, which it keeps at least, and the
        // divider moves the share.
        let top = payload_h(cx.theme());
        let split = ui::split(
            "collaborator-top-split",
            cx.text("collaborator.split.top"),
            &s.split_top,
            (width, height),
        )
        .axis(ui::Axis::Vertical)
        .initial_px(top)
        .min(top, 120.0);
        let rest = split.layout().second;
        let lower = match s.tab {
            Tab::Interactions => interactions_view(app, cx, size, rest),
            Tab::Payloads => payloads_view(app, cx, rest),
        };
        split.build(cx, payload_part(app, cx), lower, |app| {
            &mut app.collaborator.split_top
        })
    };
    col()
        .key("collaborator-pane")
        .w_full()
        .h_full()
        .child(body)
        .children(answer::dialog(app, cx))
}

/// The toolbar's word on which listeners run, like "HTTP and SMTP listening".
fn listening_label(words: &Strings, status: Option<&CollaboratorStatus>) -> String {
    let names: Vec<&str> = [
        (status.is_some_and(|st| st.running), "HTTP"),
        (status.is_some_and(|st| st.dns.is_some()), "DNS"),
        (status.is_some_and(|st| st.smtp.is_some()), "SMTP"),
        (
            status.is_some_and(CollaboratorStatus::server_listens),
            words.get("collaborator.listening.server"),
        ),
    ]
    .into_iter()
    .filter_map(|(on, name)| on.then_some(name))
    .collect();
    match names.as_slice() {
        [] => words.get("collaborator.listening.none").to_string(),
        [one] => words.format("collaborator.listening.one", &[("name", one)]),
        [rest @ .., last] => words.format(
            "collaborator.listening.many",
            &[("rest", &rest.join(", ")), ("last", last)],
        ),
    }
}

/// The payload the payload part acts on: the chosen one, else the newest.
fn target_payload(s: &State) -> Option<&CollaboratorIdentifierRow> {
    let ids = s.snapshot.as_ref().map(|sn| sn.identifiers.as_slice())?;
    s.selected_payload
        .as_deref()
        .and_then(|sel| ids.iter().find(|r| r.identifier == sel))
        .or_else(|| ids.first())
}

/// The payload part: the payload to copy and a button for a new one in its body, which
/// listeners run and the poll and settings controls in its strip.
fn payload_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.collaborator;
    let status = s.snapshot.as_ref().map(|sn| &sn.status);
    let listening = listening_label(cx.strings(), status);
    let on = status.is_some_and(CollaboratorStatus::listens);

    let strip = ui::part::title_strip(
        t,
        "collaborator-payload-strip",
        Some(cx.text("collaborator.payload")),
        None,
        Some((listening, if on { Tone::Success } else { Tone::Neutral })),
        [],
    );

    let payload = target_payload(s);
    let target = payload.map(|payload| payload.url.clone());
    let url = match &target {
        Some(url) => role::data(t, url.clone())
            .key("collaborator-payload-url")
            .wrap(true)
            .break_words(true)
            .max_lines(2)
            .tooltip(url.clone()),
        None => role::body(t, cx.text("collaborator.no_payload_yet"))
            .key("collaborator-payload-url")
            .color(t.colors.text_muted),
    };
    let copy_url = target.clone();
    let controls = row()
        .key("collaborator-payload-row")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .pad_xy(tk.inset, space::SM)
        .child(url.w(0.0).grow(1.0).min_w(0.0))
        .child(
            ui::button_row("collaborator-payload-actions")
                .button("collaborator-copy", cx.text("ui.copy"), Kind::Quiet, {
                    let none = target.is_none();
                    move |b| {
                        b.icon(Builtin::Copy)
                            .disabled(none)
                            .on_press(move |app: &mut App, act| {
                                if let Some(url) = copy_url.clone() {
                                    copy_text(app, act, url, "collaborator.copied.url");
                                }
                            })
                    }
                })
                .build(cx)
                .shrink(0.0),
        )
        .children(payload.map(|payload| answer::button(cx, payload)));
    ui::part("collaborator-payload")
        .bar(strip)
        .body([controls])
        .build(t)
}

/// The gear popover: both listeners, the public base URL and how many payloads a press makes.
fn settings_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.collaborator;
    // Each block is as wide as the panel's body, so a long status line truncates instead of
    // widening the panel past its trigger.
    let inner_w = SETTINGS_W - 2.0 * tk.inset;
    let status = s.snapshot.as_ref().map(|sn| &sn.status);
    let http_running = status.is_some_and(|st| st.running);
    let dns_status = status.and_then(|st| st.dns.as_ref());

    let start_word = |running: bool| {
        cx.text(if running {
            "collaborator.button.restart"
        } else {
            "collaborator.button.start"
        })
    };
    let http_state = match status {
        Some(st) if st.running => cx.plural(
            "collaborator.state.http",
            st.hits_total as f64,
            &[
                ("address", &st.listen_addr.as_deref().unwrap_or("")),
                ("n", &st.hits_total),
            ],
        ),
        _ => cx.text("collaborator.state.stopped").to_string(),
    };
    let mut http_buttons = vec![
        ui::button(
            cx,
            "collaborator-http-start",
            start_word(http_running),
            Kind::Quiet,
        )
        .disabled(s.busy)
        .on_press(|app: &mut App, a| {
            start_http(app, false);
            show_confirm(app.collaborator.confirm_network, "http", a);
        })
        .build(cx),
    ];
    if http_running {
        http_buttons.push(
            ui::button(
                cx,
                "collaborator-http-stop",
                cx.text("collaborator.button.stop"),
                Kind::Ghost,
            )
            .disabled(s.busy)
            .on_press(|app: &mut App, _| stop_http(app))
            .build(cx),
        );
    }
    let mut http = col()
        .key("collaborator-http-controls")
        .w(inner_w)
        .gap(tk.gap)
        .child(heading(cx, cx.text("collaborator.http.title"), http_state))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(ui::form::field(
                    cx,
                    "collaborator-http-bind-field",
                    cx.text("collaborator.field.address"),
                    ui::field(
                        cx,
                        "collaborator-http-bind",
                        cx.text("collaborator.http.address"),
                        &s.bind_address,
                    )
                    .placeholder("127.0.0.1")
                    .on_change(|app: &mut App, _, v: String| {
                        app.collaborator.confirm_network = false;
                        app.collaborator.bind_address = v.trim().to_string();
                    })
                    .build(cx)
                    .w(140.0),
                ))
                .child(ui::form::field(
                    cx,
                    "collaborator-http-port-field",
                    "Port",
                    ui::field(
                        cx,
                        "collaborator-http-port",
                        cx.text("collaborator.http.port"),
                        &s.port_text,
                    )
                    .placeholder("8799")
                    .on_change(|app: &mut App, _, v: String| {
                        app.collaborator.port_text = v.trim().to_string();
                    })
                    .build(cx)
                    .w(88.0),
                )),
        )
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::checkbox(
                        "collaborator-http-net",
                        cx.text("collaborator.allow_network"),
                    )
                    .state(s.allow_network)
                    .on_change(|app: &mut App, _, c| {
                        app.collaborator.allow_network = c.is_on();
                        if c.is_on() {
                            app.collaborator.confirm_network = false;
                        }
                    })
                    .build(cx),
                )
                .child(weft::el().grow(1.0))
                .children(http_buttons),
        );
    if s.confirm_network {
        http = http.child(confirm(
            cx,
            "http",
            cx.format(
                "collaborator.confirm.http",
                &[("address", &s.bind_address), ("port", &s.port_text)],
            ),
            |app: &mut App| {
                app.collaborator.allow_network = true;
                start_http(app, true);
            },
            |app: &mut App| app.collaborator.confirm_network = false,
        ));
    }
    if let Some(exposed) = status.and_then(network_callback_url) {
        http = http.child(exposed_words(
            cx,
            "collaborator-exposed-banner",
            cx.format("collaborator.exposed.http", &[("url", &exposed)]),
        ));
    }
    let payload_base = status.map_or_else(String::new, |st| format!("{}/", st.payload_base));
    let base = col()
        .key("collaborator-public-base-row")
        .w(inner_w)
        .gap(tk.gap)
        .child(heading(
            cx,
            cx.text("collaborator.base.title"),
            if payload_base.is_empty() {
                cx.text("collaborator.base.help").to_string()
            } else {
                cx.format("collaborator.base.starts", &[("base", &payload_base)])
            },
        ))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::field(
                        cx,
                        "collaborator-public-base",
                        cx.text("collaborator.base.title"),
                        &s.public_base,
                    )
                    .placeholder("https://callbacks.example.test")
                    .on_change(|app: &mut App, _, v: String| app.collaborator.public_base = v)
                    .build(cx)
                    .w(0.0)
                    .grow(1.0),
                )
                .child(
                    ui::button(
                        cx,
                        "collaborator-save-base",
                        cx.text("ui.save"),
                        Kind::Quiet,
                    )
                    .disabled(s.busy)
                    .on_press(|app: &mut App, _| save_public_base(app))
                    .build(cx),
                ),
        );

    let dns_state = match dns_status {
        Some(d) => cx.plural(
            "collaborator.state.dns",
            d.hits_total as f64,
            &[
                ("zone", &d.zone),
                ("address", &d.listen_addr),
                ("n", &d.hits_total),
            ],
        ),
        None => cx.text("collaborator.state.dns_stopped").to_string(),
    };
    let mut dns_buttons = vec![
        ui::button(
            cx,
            "collaborator-dns-start",
            start_word(dns_status.is_some()),
            Kind::Quiet,
        )
        .disabled(s.busy)
        .on_press(|app: &mut App, a| {
            start_dns(app, false);
            show_confirm(app.collaborator.confirm_dns_network, "dns", a);
        })
        .build(cx),
    ];
    let has_zone = status.is_some_and(|st| !st.settings.dns_zone.is_empty());
    if dns_status.is_some() {
        dns_buttons.push(
            ui::button(
                cx,
                "collaborator-dns-stop",
                cx.text("collaborator.button.stop"),
                Kind::Ghost,
            )
            .disabled(s.busy)
            .on_press(|app: &mut App, _| stop_dns(app))
            .build(cx),
        );
    }
    let mut dns = col()
        .key("collaborator-dns-controls")
        .w(inner_w)
        .gap(tk.gap)
        .child(heading(cx, cx.text("collaborator.dns.title"), dns_state))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(
                    ui::form::field(
                        cx,
                        "collaborator-dns-zone-field",
                        "Zone",
                        ui::field(
                            cx,
                            "collaborator-dns-zone",
                            cx.text("collaborator.dns.zone"),
                            &s.dns_zone,
                        )
                        .placeholder("oast.example.com")
                        .on_change(|app: &mut App, _, v: String| {
                            app.collaborator.dns_zone = v.trim().to_string();
                        })
                        .build(cx)
                        .w_full(),
                    )
                    .w(0.0)
                    .grow(1.0),
                )
                .child(
                    ui::button(
                        cx,
                        "collaborator-gen-dns-btn",
                        cx.text("collaborator.dns.copy"),
                        Kind::Quiet,
                    )
                    .icon(Builtin::Copy)
                    .disabled(!has_zone || s.busy)
                    .on_press(|app: &mut App, _| generate_payloads(app, CopyAs::DnsHost))
                    .build(cx)
                    .tooltip(cx.text("collaborator.dns.copy_tip")),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(ui::form::field(
                    cx,
                    "collaborator-dns-bind-field",
                    cx.text("collaborator.field.address"),
                    ui::field(
                        cx,
                        "collaborator-dns-bind",
                        cx.text("collaborator.dns.address"),
                        &s.dns_bind,
                    )
                    .placeholder("127.0.0.1")
                    .on_change(|app: &mut App, _, v: String| {
                        app.collaborator.confirm_dns_network = false;
                        app.collaborator.dns_bind = v.trim().to_string();
                    })
                    .build(cx)
                    .w(120.0),
                ))
                .child(ui::form::field(
                    cx,
                    "collaborator-dns-port-field",
                    "Port",
                    ui::field(
                        cx,
                        "collaborator-dns-port",
                        cx.text("collaborator.dns.port"),
                        &s.dns_port_text,
                    )
                    .placeholder("8853")
                    .on_change(|app: &mut App, _, v: String| {
                        app.collaborator.dns_port_text = v.trim().to_string();
                    })
                    .build(cx)
                    .w(80.0),
                ))
                .child(
                    ui::form::field(
                        cx,
                        "collaborator-dns-answer-field",
                        cx.text("collaborator.dns.answer"),
                        ui::field(
                            cx,
                            "collaborator-dns-answer",
                            cx.text("collaborator.dns.answer_name"),
                            &s.dns_answer_ip,
                        )
                        .placeholder(cx.text("collaborator.dns.this_machine"))
                        .on_change(|app: &mut App, _, v: String| {
                            app.collaborator.dns_answer_ip = v.trim().to_string();
                        })
                        .build(cx)
                        .w(0.0)
                        .grow(1.0),
                    )
                    .grow(1.0),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::checkbox(
                        "collaborator-dns-net",
                        cx.text("collaborator.allow_network"),
                    )
                    .state(s.allow_dns_network)
                    .on_change(|app: &mut App, _, c| {
                        app.collaborator.allow_dns_network = c.is_on();
                        if c.is_on() {
                            app.collaborator.confirm_dns_network = false;
                        }
                    })
                    .build(cx),
                )
                .child(weft::el().grow(1.0))
                .children(dns_buttons),
        );
    if s.confirm_dns_network {
        dns = dns.child(confirm(
            cx,
            "dns",
            cx.format(
                "collaborator.confirm.dns",
                &[("address", &s.dns_bind), ("port", &s.dns_port_text)],
            ),
            |app: &mut App| {
                app.collaborator.allow_dns_network = true;
                start_dns(app, true);
            },
            |app: &mut App| app.collaborator.confirm_dns_network = false,
        ));
    }

    let smtp = smtp_controls(app, cx, inner_w);

    let count = row()
        .w(inner_w)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .gap(space::XXS)
                .child(role::body_strong(t, cx.text("collaborator.per_press")))
                .child(
                    role::label(t, cx.text("collaborator.per_press_help"))
                        .color(t.colors.text_muted),
                ),
        )
        .child(
            ui::field(
                cx,
                "collaborator-gen-count",
                cx.text("collaborator.per_press"),
                &s.count_text,
            )
            .placeholder("1")
            .on_change(|app: &mut App, _, v: String| {
                app.collaborator.count_text = v.trim().to_string();
            })
            .build(cx)
            .w(80.0),
        );

    let auto = row()
        .key("collaborator-auto-poll-row")
        .w(inner_w)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .gap(space::XXS)
                .child(role::body_strong(t, cx.text("collaborator.auto_poll")))
                .child(
                    role::label(t, cx.text("collaborator.auto_poll_help"))
                        .color(t.colors.text_muted),
                ),
        )
        .child(
            ui::switch("collaborator-auto-poll", cx.text("collaborator.auto_poll"))
                .on(s.auto_poll)
                .hide_label()
                .on_change(|app: &mut App, _, on| {
                    app.collaborator.auto_poll = on;
                    if on {
                        poll(app, false);
                    }
                })
                .build(cx),
        );

    let panel = ui::popover_panel(
        "collaborator-settings-panel",
        "collaborator-settings",
        cx.text("collaborator.settings.title"),
    )
    .width(SETTINGS_W);
    let panel = if s.confirm_network {
        panel.child(http)
    } else if s.confirm_dns_network {
        panel.child(dns)
    } else if s.confirm_smtp_network {
        panel.child(smtp)
    } else if s.server.asks() {
        panel.child(server::controls(app, cx, inner_w))
    } else {
        panel
            .child(http)
            .child(base)
            .child(dns)
            .child(smtp)
            .child(server::controls(app, cx, inner_w))
            .child(count)
            .child(auto)
    };
    panel
        .on_close(|app: &mut App, _| app.collaborator.panel = Panel::None)
        .build(cx)
}

/// The settings popover's width.
const SETTINGS_W: f32 = 420.0;

/// The settings popover's SMTP listener: address, port, network opt-in, Start and Stop, and
/// while it runs a mail payload to copy and a test mail to send.
fn smtp_controls(app: &App, cx: &Cx, inner_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.collaborator;
    let smtp = s.snapshot.as_ref().and_then(|sn| sn.status.smtp.as_ref());
    let state = match smtp {
        Some(st) => cx.plural(
            "collaborator.state.smtp",
            st.hits_total as f64,
            &[("address", &st.listen_addr), ("n", &st.hits_total)],
        ),
        None => cx.text("collaborator.state.smtp_stopped").to_string(),
    };
    let mut buttons = vec![
        ui::button(
            cx,
            "collaborator-smtp-start",
            cx.text(if smtp.is_some() {
                "collaborator.button.restart"
            } else {
                "collaborator.button.start"
            }),
            Kind::Quiet,
        )
        .disabled(s.busy)
        .on_press(|app: &mut App, a| {
            start_smtp(app, false);
            show_confirm(app.collaborator.confirm_smtp_network, "smtp", a);
        })
        .build(cx),
    ];
    if smtp.is_some() {
        buttons.push(
            ui::button(
                cx,
                "collaborator-smtp-stop",
                cx.text("collaborator.button.stop"),
                Kind::Ghost,
            )
            .disabled(s.busy)
            .on_press(|app: &mut App, _| stop_smtp(app))
            .build(cx),
        );
    }
    let mut block = col()
        .key("collaborator-smtp-controls")
        .w(inner_w)
        .gap(tk.gap)
        .child(heading(cx, cx.text("collaborator.smtp.title"), state))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(ui::form::field(
                    cx,
                    "collaborator-smtp-bind-field",
                    cx.text("collaborator.field.address"),
                    ui::field(
                        cx,
                        "collaborator-smtp-bind",
                        cx.text("collaborator.smtp.address"),
                        &s.smtp_bind,
                    )
                    .placeholder("127.0.0.1")
                    .on_change(|app: &mut App, _, v: String| {
                        app.collaborator.confirm_smtp_network = false;
                        app.collaborator.smtp_bind = v.trim().to_string();
                    })
                    .build(cx)
                    .w(140.0),
                ))
                .child(ui::form::field(
                    cx,
                    "collaborator-smtp-port-field",
                    "Port",
                    ui::field(
                        cx,
                        "collaborator-smtp-port",
                        cx.text("collaborator.smtp.port"),
                        &s.smtp_port_text,
                    )
                    .placeholder("8825")
                    .on_change(|app: &mut App, _, v: String| {
                        app.collaborator.smtp_port_text = v.trim().to_string();
                    })
                    .build(cx)
                    .w(88.0),
                )),
        )
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::checkbox(
                        "collaborator-smtp-net",
                        cx.text("collaborator.allow_network"),
                    )
                    .state(s.allow_smtp_network)
                    .on_change(|app: &mut App, _, c| {
                        app.collaborator.allow_smtp_network = c.is_on();
                        if c.is_on() {
                            app.collaborator.confirm_smtp_network = false;
                        }
                    })
                    .build(cx),
                )
                .child(weft::el().grow(1.0))
                .children(buttons),
        );
    if s.confirm_smtp_network {
        block = block.child(confirm(
            cx,
            "smtp",
            cx.format(
                "collaborator.confirm.smtp",
                &[("address", &s.smtp_bind), ("port", &s.smtp_port_text)],
            ),
            |app: &mut App| {
                app.collaborator.allow_smtp_network = true;
                start_smtp(app, true);
            },
            |app: &mut App| app.collaborator.confirm_smtp_network = false,
        ));
    }
    let Some(st) = smtp else { return block };
    if st.network_exposed {
        block = block.child(exposed_words(
            cx,
            "collaborator-smtp-exposed-banner",
            cx.format(
                "collaborator.exposed.smtp",
                &[("address", &st.reachable_addr)],
            ),
        ));
    }
    block.child(ui::controls(
        cx,
        [
            ui::button(
                cx,
                "collaborator-gen-mail-btn",
                cx.text("collaborator.smtp.copy"),
                Kind::Quiet,
            )
            .icon(Builtin::Copy)
            .disabled(s.busy)
            .on_press(|app: &mut App, _| generate_payloads(app, CopyAs::Mail))
            .build(cx)
            .tooltip(cx.text("collaborator.smtp.copy_tip")),
            ui::button(
                cx,
                "collaborator-smtp-test",
                cx.text("collaborator.smtp.test"),
                Kind::Quiet,
            )
            .disabled(s.busy)
            .on_press(|app: &mut App, _| send_test_mail(app))
            .build(cx)
            .tooltip(cx.text("collaborator.smtp.test_tip")),
        ],
    ))
}

/// The name of a settings block and how it stands.
fn heading(cx: &Cx, title: &str, state: String) -> El<App> {
    let t = cx.theme();
    col()
        .w_full()
        .gap(space::XXS)
        .child(role::body_strong(t, title))
        .child(
            role::label(t, state.clone())
                .color(t.colors.text_muted)
                .max_lines(4)
                .tooltip(state),
        )
}

/// What stays true while a listener is open to other machines.
fn exposed_words(cx: &Cx, key: &str, words: String) -> El<App> {
    let t = cx.theme();
    ui::text::label(t, words)
        .key(key)
        .color(t.colors.warning)
        .w_full()
        .max_lines(3)
}

/// Start asked before it opened `which` listener (`asked`): the settings scroll to the question
/// and its buttons, which can be past the end of what a low window shows.
fn show_confirm(asked: bool, which: &str, a: &mut Act) {
    if asked {
        a.glide_into_view(format!("collaborator-confirm-{which}"));
    }
}

/// The question before a listener opens to other machines: what it means, Allow, Cancel.
fn confirm(
    cx: &Cx,
    which: &str,
    words: String,
    allow: fn(&mut App),
    cancel: fn(&mut App),
) -> El<App> {
    let asked = (
        cx.text("collaborator.confirm.title"),
        cx.text("collaborator.confirm.allow"),
    );
    question(cx, which, asked, words, allow, cancel)
}

/// A question in the settings, in place of the other blocks: its title and the word for yes,
/// what that means, yes and Cancel.
fn question(
    cx: &Cx,
    which: &str,
    (title, yes): (&str, &str),
    words: String,
    allow: fn(&mut App),
    cancel: fn(&mut App),
) -> El<App> {
    let tk = Tokens::of(cx.theme());
    col()
        .key(format!("collaborator-confirm-{which}"))
        .w_full()
        .gap(tk.gap)
        .child(ui::text::body_strong(cx.theme(), title))
        .child(
            ui::text::body(cx.theme(), words)
                .key(format!("collaborator-confirm-{which}-net"))
                .w_full()
                .max_lines(6),
        )
        .child(
            // Allow opens the listener to the network: it is the group's main action but
            // stays the danger colour, never a primary, and comes last.
            weft::row().w_full().child(weft::el().grow(1.0)).child(
                ui::button_row(&format!("collaborator-confirm-{which}-actions"))
                    .button(
                        &format!("collaborator-confirm-{which}-cancel"),
                        cx.text("ui.cancel"),
                        Kind::Ghost,
                        move |b| b.on_press(move |app: &mut App, _| cancel(app)),
                    )
                    .button(
                        &format!("collaborator-confirm-{which}-allow"),
                        yes,
                        Kind::Danger,
                        move |b| b.on_press(move |app: &mut App, _| allow(app)),
                    )
                    .build(cx),
            ),
        )
}

/// What the interaction asked for, in one line: the request, the lookup or the mail, with
/// what came off the wire escaped ([`shown`]).
fn request_line(words: &Strings, hit: &CollaboratorInteraction) -> String {
    shown(&match (Proto::of(hit), &hit.smtp) {
        (Proto::Dns, _) => format!("{} {}", dns_query_type(hit), hit.record.path),
        (Proto::Smtp, Some(conv)) => smtp_summary(words, conv, &hit.record.path),
        _ => format!("{} {}", hit.record.method, hit.record.path),
    })
}

/// Text that came off the wire, made safe to show. Use it on every received string before a
/// text or a tooltip.
fn shown(s: &str) -> String {
    proxy::shown_received(s, usize::MAX)
}

/// Received multi-line text (a body or a message) for a code view: one escaped line per CRLF
/// or LF line, so a stray CR or control character shows.
fn shown_lines(text: &str) -> String {
    text.replace("\r\n", "\n")
        .split('\n')
        .map(shown)
        .collect::<Vec<_>>()
        .join("\n")
}

/// A labelled fact of the detail: the name muted on the left, the value after it.
fn fact(cx: &Cx, key: &str, name: &str, value: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let value = shown(value);
    row()
        .key(key)
        .w_full()
        .h(tk.row_h)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::label(t, name)
                .color(t.colors.text_muted)
                .w(FACT_W)
                .shrink(0.0),
        )
        .child(
            role::data(t, value.clone())
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .tooltip(value),
        )
}

/// The height of [`comment_field`].
fn comment_h(tk: &Tokens) -> f32 {
    tk.control_h + 2.0 * space::XXS
}

/// The width of a fact's name.
const FACT_W: f32 = 112.0;

/// The shown interaction's comment: edited in place, saved on Return or when Save is pressed.
fn comment_field(app: &App, cx: &Cx, id: i64, labelled: bool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.collaborator;
    let saved = s
        .snapshot
        .as_ref()
        .and_then(|sn| sn.comments.get(&id))
        .cloned()
        .unwrap_or_default();
    let draft = match &s.comment_draft {
        Some((d, text)) if *d == id => text.clone(),
        _ => saved.clone(),
    };
    let dirty = draft != saved;
    row()
        .key("collaborator-d-comment")
        .w_full()
        .gap(tk.gap)
        .pad_xy(0.0, space::XXS)
        .align(Align::Center)
        .children(labelled.then(|| {
            role::label(t, cx.text("collaborator.comment.label"))
                .color(t.colors.text_muted)
                .w(FACT_W)
                .shrink(0.0)
        }))
        .child(
            ui::field(
                cx,
                "collaborator-comment",
                cx.text("collaborator.comment.label"),
                draft,
            )
            .placeholder(cx.text(if labelled {
                "collaborator.comment.add"
            } else {
                "collaborator.comment.label"
            }))
            .on_change(move |app: &mut App, _, v| {
                app.collaborator.comment_draft = Some((id, v));
            })
            .on_submit(move |app: &mut App, _| save_comment(app, id))
            .build(cx)
            .w(0.0)
            .grow(1.0),
        )
        .child(
            ui::button(
                cx,
                "collaborator-comment-save",
                cx.text("ui.save"),
                Kind::Quiet,
            )
            .disabled(!dirty)
            .on_press(move |app: &mut App, _| save_comment(app, id))
            .build(cx)
            .shrink(0.0),
        )
}

fn save_comment(app: &mut App, id: i64) {
    let Some(host) = app.host.clone() else { return };
    let Some((_, text)) = app
        .collaborator
        .comment_draft
        .clone()
        .filter(|(d, _)| *d == id)
    else {
        return;
    };
    app.spawn(
        host.collaborator_set_comment(id, text),
        move |app, _, res| match res {
            Ok(comments) => {
                if app
                    .collaborator
                    .comment_draft
                    .as_ref()
                    .is_some_and(|(d, _)| *d == id)
                {
                    app.collaborator.comment_draft = None;
                }
                if let Some(sn) = app.collaborator.snapshot.as_mut() {
                    sn.comments = comments;
                }
            }
            Err(e) => {
                let words = app.format("collaborator.toast.comment_failed", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        },
    );
}

/// A fresh Collaborator payload URL for another tool to put in a request (Insert Collaborator
/// payload), made off the UI thread and written down like the toolbar's Generate; `then` takes
/// it.
/// Why none was made goes to a toast.
pub fn payload(app: &mut App, then: impl FnOnce(&mut App, &mut Act, String) + Send + 'static) {
    let Some(host) = app.host.clone() else { return };
    let store = host.store.clone();
    let http = Arc::clone(&host.active_oast);
    let server = host.callback_server.clone();
    app.spawn(
        async move {
            let guard = http.lock().await;
            if guard.is_none() && server.zone_for_new().is_none() {
                return Err(Refusal::ListenerForPayload);
            }
            generate_identifiers(
                &store,
                Listeners {
                    http: guard.as_ref(),
                    server: Some(&server),
                    ..Listeners::default()
                },
                1,
            )
            .map_err(Refusal::PayloadFailed)?
            .into_iter()
            .next()
            .map(|p| p.url)
            .ok_or(Refusal::NoPayload)
        },
        move |app, act, made| match made {
            Ok(url) => then(app, act, url),
            Err(e) => app.toast(Tone::Warning, e.say(&crate::i18n::words())),
        },
    );
}

/// What the interactions part shows: the table and, once a row is chosen, its detail under it.
fn interactions_view(app: &App, cx: &Cx, size: Size, span: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let s = &app.collaborator;
    let all = s
        .snapshot
        .as_ref()
        .map_or(&[][..], |sn| sn.interactions.as_slice());
    let visible = filter_interactions(all, &s.filter, s.kind_filter);
    let selected = s
        .selected_interaction_id
        .and_then(|id| visible.iter().copied().find(|i| i.record.id == id));
    let part_of = |body: Vec<El<App>>| {
        ui::part("collaborator-interactions")
            .body(body)
            .build(cx.theme())
            .w_full()
            .h_full()
    };
    let region = |body: El<App>| part_of(vec![body]);

    let dropped: u64 = s
        .snapshot
        .as_ref()
        .map_or(0, |sn| sn.dropped.values().sum());
    // Under the rows, where it is in sight however narrow the pane and long the list.
    let not_kept = (dropped > 0).then(|| {
        let words = cx.plural(
            "collaborator.list.not_kept",
            dropped as f64,
            &[("n", &dropped)],
        );
        let clear = ui::button(
            cx,
            "collaborator-not-kept-clear",
            cx.text("collaborator.clear_view"),
            Kind::Quiet,
        )
        .disabled(s.busy)
        .on_press(|app: &mut App, _| clear_view(app))
        .build(cx);
        ui::tool::note(cx, "collaborator-not-kept", &words, Some(clear))
    });

    if visible.is_empty() {
        if !all.is_empty() {
            let none = ui::empty_state(
                cx,
                "collaborator-interactions-empty",
                cx.text("collaborator.empty.no_match"),
                None,
                Some(
                    ui::button(
                        cx,
                        "collaborator-filter-clear",
                        cx.text("ui.clear"),
                        Kind::Quiet,
                    )
                    .on_press(|app: &mut App, _| {
                        app.collaborator.filter.clear();
                        app.collaborator.kind_filter = Kinds::ALL;
                    })
                    .build(cx),
                ),
            );
            return part_of(std::iter::once(none).chain(not_kept).collect());
        }
        let running = s.snapshot.as_ref().is_some_and(|sn| sn.status.listens());
        let action = (!running).then(|| {
            ui::button(
                cx,
                "collaborator-empty-start",
                cx.text("collaborator.empty.start_http"),
                Kind::Quiet,
            )
            .disabled(s.busy)
            .on_press(|app: &mut App, _| start_http(app, false))
            .build(cx)
        });
        return region(ui::empty_state(
            cx,
            "collaborator-interactions-empty",
            cx.text("collaborator.empty.none"),
            Some(cx.text(if running {
                "collaborator.empty.running_help"
            } else {
                "collaborator.empty.stopped_help"
            })),
            action,
        ));
    }

    if size == Size::Compact
        && let Some(hit) = selected
    {
        return region(interaction_detail(app, cx, hit, size, span));
    }

    let ink = grid::Ink::of(t);
    let cols = [
        grid::Col::text(cx.text("collaborator.col.time"), 88.0),
        grid::Col::text(cx.text("collaborator.col.type"), 72.0),
        grid::Col::fill(cx.text("collaborator.payload"), 120.0).drops(2),
        grid::Col::fill("Request", 160.0),
        grid::Col::fill(cx.text("collaborator.col.sent_by"), 144.0),
        grid::Col::text(cx.text("collaborator.col.from"), 190.0).drops(3),
        grid::Col::fill(cx.text("collaborator.comment.label"), 140.0).drops(1),
    ];
    let table = grid::Table::new(&ink, &cols).fit(span.0);
    let comments = s.snapshot.as_ref().map(|sn| &sn.comments);
    let rows: Vec<El<App>> = visible
        .iter()
        .map(|hit| {
            let id = hit.record.id;
            let payload = hit
                .matched_identifier
                .clone()
                .unwrap_or_else(|| shown(&hit.record.token));
            let comment = comments
                .and_then(|c| c.get(&id))
                .cloned()
                .unwrap_or_default();
            let cells = [
                grid::mono(&ink, ui::clock_or(hit.record.timestamp_ms, "—"), ink.muted),
                grid::words(&ink, Proto::name(hit), ink.body),
                grid::mono(
                    &ink,
                    payload,
                    if hit.matched_identifier.is_some() {
                        ink.body
                    } else {
                        ink.muted
                    },
                ),
                grid::mono(&ink, request_line(cx.strings(), hit), ink.body),
                grid::words(
                    &ink,
                    origin::sent_by(cx.strings(), s.snapshot.as_ref(), hit),
                    if hit.matched_identifier.is_some() {
                        ink.body
                    } else {
                        ink.muted
                    },
                ),
                grid::mono(&ink, shown(&hit.record.remote_addr), ink.muted),
                grid::words(&ink, comment, ink.body),
            ];
            table
                .row(
                    selected.is_some_and(|sel| sel.record.id == id),
                    cells.into_iter().map(Some),
                )
                .key(format!("collaborator-hit-row-{id}"))
                .on_press(move |app: &mut App| origin::choose(app, id))
        })
        .collect();
    let list = part_of(
        std::iter::once(table.list(cx, "collaborator-hits", "collaborator-hit-rows", rows, None))
            .chain(not_kept)
            .collect(),
    );
    let Some(hit) = selected else {
        return list;
    };
    let split = ui::split(
        "collaborator-split",
        cx.text("collaborator.split.list"),
        &s.split_list,
        span,
    )
    .over(0.5);
    let detail = interaction_detail(app, cx, hit, size, split.layout().second);
    split.build(cx, list, detail, |app| &mut app.collaborator.split_list)
}

/// The height of as many of the first `rows` as fit in `room`, one at least: a list that scrolls
/// does not begin with its last line cut in two.
fn whole_rows(rows: impl Iterator<Item = f32>, room: f32) -> f32 {
    let mut whole = 0.0;
    for row in rows {
        if whole > 0.0 && whole + row > room {
            break;
        }
        whole += row;
    }
    whole
}

/// The chosen interaction: its facts and its comment as a part, and beside it the request or
/// the mail conversation on the shared pair (a DNS lookup has only the facts).
fn interaction_detail(
    app: &App,
    cx: &Cx,
    hit: &CollaboratorInteraction,
    size: Size,
    span: (f32, f32),
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let proto = Proto::of(hit);
    let plain = |key: &str, name: &str, value: &str| (tk.row_h, fact(cx, key, name, value));
    // Each fact with its height. Who sent it comes first: the table has the rest.
    let mut facts = origin::facts(app, cx, hit);
    facts.extend([
        plain(
            "collaborator-d-time",
            cx.text("collaborator.col.time"),
            &ui::clock_or(hit.record.timestamp_ms, "—"),
        ),
        plain(
            "collaborator-d-peer",
            cx.text(match proto {
                Proto::Dns => "collaborator.fact.resolver",
                Proto::Smtp => "collaborator.fact.client",
                Proto::Http | Proto::Other => "collaborator.col.from",
            }),
            &hit.record.remote_addr,
        ),
    ]);
    if let Some(id) = &hit.matched_identifier {
        facts.push(plain(
            "collaborator-d-id",
            cx.text("collaborator.payload"),
            id,
        ));
    }
    let conv = hit.smtp.as_ref().filter(|_| proto == Proto::Smtp);
    if let Some(conv) = conv {
        let sender = if conv.mail_from.is_empty() {
            cx.text("collaborator.mail.no_sender")
        } else {
            &conv.mail_from
        };
        facts.extend([
            plain(
                "collaborator-smtp-d-outcome",
                cx.text("collaborator.fact.result"),
                conv.outcome.describe(),
            ),
            plain(
                "collaborator-smtp-d-from",
                cx.text("collaborator.fact.sender"),
                sender,
            ),
            plain(
                "collaborator-smtp-d-to",
                cx.text("collaborator.fact.recipients"),
                &hit.record.path,
            ),
            plain(
                "collaborator-smtp-d-helo",
                cx.text("collaborator.fact.greeting"),
                &conv.helo,
            ),
        ]);
    } else if proto == Proto::Dns {
        facts.extend([
            plain(
                "collaborator-dns-d-qtype",
                cx.text("collaborator.fact.query_type"),
                &dns_query_type(hit),
            ),
            plain(
                "collaborator-dns-d-name",
                cx.text("collaborator.fact.name"),
                &hit.record.path,
            ),
        ]);
    } else if proto == Proto::Http && !hit.record.label.is_empty() {
        facts.push(plain("collaborator-d-canary", "Canary", &hit.record.label));
    }
    let title = match proto {
        Proto::Dns => format!("DNS {}", shown(&hit.record.path)),
        Proto::Smtp => format!("SMTP {}", request_line(cx.strings(), hit)),
        Proto::Http | Proto::Other => request_line(cx.strings(), hit),
    };
    let hide = ui::icon_button(
        cx,
        "collaborator-detail-hide",
        cx.text("collaborator.detail.hide"),
        Builtin::Close,
    )
    .on_press(|app: &mut App, _| app.collaborator.selected_interaction_id = None)
    .build(cx);
    let split = ui::split(
        "collaborator-detail-split",
        cx.text(if conv.is_some() {
            "collaborator.split.conversation"
        } else {
            "collaborator.split.request"
        }),
        &app.collaborator.split_detail,
        span,
    )
    .stack(size == Size::Compact)
    .initial(if size == Size::Compact { 0.45 } else { 0.35 })
    .min(280.0, 320.0);
    let side_h = if proto == Proto::Dns {
        span.1
    } else {
        split.layout().first.1
    };
    let facts_h = whole_rows(
        facts.iter().map(|(h, _)| *h),
        side_h - ui::part::strip_h(t) - comment_h(&tk) - 2.0 * space::SM,
    );
    let facts_part = ui::part("collaborator-detail")
        .title(title)
        .actions([hide])
        .body([
            col()
                .key("collaborator-detail-facts")
                .w_full()
                .shrink(0.0)
                .pad_edges(weft::Edges {
                    top: space::SM,
                    ..weft::Edges::default()
                })
                .child(
                    col()
                        .w_full()
                        .h(facts_h)
                        .pad_xy(tk.inset, 0.0)
                        .children(facts.into_iter().map(|(_, fact)| fact))
                        .fade_scroll_y(cx, "collaborator-facts-scroll", ui::Surface::Island),
                ),
            // Under the facts, not among them: it is there to be written in however many they are.
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, 0.0)
                .child(comment_field(app, cx, hit.record.id, size != Size::Regular)),
        ])
        .build(t);
    if proto == Proto::Dns {
        return facts_part;
    }

    let (name, text) = match conv {
        Some(conv) => (
            cx.text("collaborator.detail.conversation"),
            smtp_transcript(cx.strings(), conv, &hit.record.body_preview),
        ),
        None => {
            let mut text = format!("{} {}", shown(&hit.record.method), shown(&hit.record.path));
            for (k, v) in callback_headers(&hit.record.headers_json) {
                text.push_str(&format!("\n{}: {}", shown(&k), shown(&v)));
            }
            text.push_str("\n\n");
            text.push_str(&shown_lines(&hit.record.body_preview));
            ("Request", text)
        }
    };
    let pair_w = split.layout().second.0;
    let copied = text.clone();
    let pair = Pair::new("collaborator", &app.collaborator.pair, |app| {
        &mut app.collaborator.pair
    })
    .width(pair_w)
    .request(Half::text(&text, move |_| copied.clone()).title(name))
    .build(app, cx);
    split.build(cx, facts_part, pair, |app| {
        &mut app.collaborator.split_detail
    })
}

/// The Payloads tab: the payloads handed out, with how often each was hit.
fn payloads_view(app: &App, cx: &Cx, span: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let s = &app.collaborator;
    let ids = s
        .snapshot
        .as_ref()
        .map_or(&[][..], |sn| sn.identifiers.as_slice());
    let strip = |count: Option<&str>, actions: Vec<El<App>>| {
        ui::part::title_strip(
            t,
            "collaborator-payloads-strip",
            Some(cx.text("collaborator.tab.payloads")),
            count,
            None,
            actions,
        )
    };
    if ids.is_empty() {
        return ui::part("collaborator-payloads")
            .bar(strip(None, Vec::new()))
            .body([ui::empty_state(
                cx,
                "collaborator-payloads-empty",
                cx.text("collaborator.payloads.none"),
                Some(cx.text("collaborator.payloads.none_help")),
                None,
            )])
            .build(t);
    }
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    // Mail addresses exist only while the SMTP listener runs.
    let mail = ids.iter().any(|r| r.mail.is_some());
    // The URL ends in the ID that names the payload: its column holds the longest whole, and
    // the other addresses give way first.
    let url_w = ids.iter().fold(240.0f32, |w, r| {
        w.max(ui::data_w(Tokens::of(t).text.body.size, &r.url) + 2.0 * ink.pad)
    });
    // A narrow pane keeps the figures beside it.
    let url_w = url_w.min((span.0 - 240.0).max(240.0));
    let mut cols = vec![
        grid::Col::fill("URL", url_w),
        grid::Col::fill(cx.text("collaborator.col.dns_host"), 160.0).drops(2),
    ];
    if mail {
        cols.push(grid::Col::fill(cx.text("collaborator.col.mail"), 180.0).drops(3));
    }
    let answered = ids.iter().any(|r| r.answer.is_some());
    if answered {
        cols.push(grid::Col::fill(cx.text("collaborator.col.answer"), 160.0).drops(1));
    }
    cols.push(grid::Col::num(cx.text("collaborator.col.hits"), 72.0));
    cols.push(grid::Col::num(cx.text("collaborator.col.last_hit"), 96.0));
    let table = grid::Table::new(&ink, &cols).fit(span.0);

    let rows: Vec<El<App>> = ids
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let identifier = item.identifier.clone();
            let menu_id = identifier.clone();
            let mut cells = vec![
                grid::mono(&ink, item.url.clone(), ink.body),
                grid::mono(&ink, item.dns_host.clone().unwrap_or_default(), ink.muted),
            ];
            if mail {
                cells.push(grid::mono(
                    &ink,
                    item.mail.clone().unwrap_or_default(),
                    ink.muted,
                ));
            }
            if answered {
                let answer = item.answer.as_ref().map(answer::summary);
                cells.push(grid::mono(&ink, answer.unwrap_or_default(), ink.muted));
            }
            cells.push(grid::figure(&ink, item.hits.to_string()));
            cells.push(grid::figure(
                &ink,
                item.last_hit_ms
                    .map(|ms| ui::clock_or(ms, "—"))
                    .unwrap_or_default(),
            ));
            table
                .row(
                    s.selected_payload.as_deref() == Some(identifier.as_str()),
                    cells.into_iter().map(Some),
                )
                .key(format!("collaborator-id-row-{idx}"))
                .on_press(move |app: &mut App| {
                    app.collaborator.selected_payload = Some(identifier.clone());
                })
                .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                    app.collaborator.selected_payload = Some(menu_id.clone());
                    app.collaborator.menu.open_at(ev.at);
                })
        })
        .collect();

    let chosen = s
        .selected_payload
        .as_deref()
        .and_then(|sel| ids.iter().find(|r| r.identifier == sel));
    let mut items = Vec::new();
    if let Some(item) = chosen {
        let url = item.url.clone();
        items.push(
            MenuOption::new(cx.text("collaborator.menu.copy_url"))
                .icon(Builtin::Copy)
                .on_press(move |app: &mut App, act| {
                    copy_text(app, act, url.clone(), "collaborator.copied.url")
                }),
        );
        let dns = item.dns_host.clone();
        items.push(
            MenuOption::new(cx.text("collaborator.menu.copy_dns"))
                .disabled(dns.is_none())
                .on_press(move |app: &mut App, act| {
                    if let Some(host) = dns.clone() {
                        copy_text(app, act, host, "collaborator.copied.dns");
                    }
                }),
        );
        let address = item.mail.clone();
        items.push(
            MenuOption::new(cx.text("collaborator.menu.copy_mail"))
                .disabled(address.is_none())
                .on_press(move |app: &mut App, act| {
                    if let Some(address) = address.clone() {
                        copy_text(app, act, address, "collaborator.copied.mail");
                    }
                }),
        );
        let id = item.identifier.clone();
        if item.server.is_empty() {
            let id = id.clone();
            items.push(
                MenuOption::new(cx.text("collaborator.answer.set"))
                    .on_press(move |app: &mut App, _| answer::open(app, &id)),
            );
        }
        items.push(MenuOption::new(cx.text("collaborator.menu.show")).on_press(
            move |app: &mut App, _| {
                app.collaborator.filter = id.clone();
                app.collaborator.tab = Tab::Interactions;
            },
        ));
    }
    let count = cx.plural(
        "collaborator.payloads.kept",
        ids.len() as f64,
        &[("n", &ids.len())],
    );
    let forget = ui::icon_button(
        cx,
        "collaborator-forget",
        cx.text("collaborator.payloads.forget"),
        Builtin::Trash,
    )
    .disabled(s.busy)
    .on_press(|app: &mut App, _| forget_identifiers(app))
    .build(cx);
    let list = ContextMenu::new(
        "collaborator-payload-menu",
        col()
            .key("collaborator-payloads-list")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(table.list(
                cx,
                "collaborator-payloads",
                "collaborator-id-rows",
                rows,
                None,
            )),
    )
    .items(items)
    .bind(&s.menu, |app: &mut App| &mut app.collaborator.menu)
    .build(cx);
    ui::part("collaborator-payloads")
        .bar(strip(Some(&count), vec![forget]))
        .body([list.grow(1.0).h(0.0)])
        .build(t)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn words() -> Strings {
        crate::i18n::catalogs().unwrap().strings_for::<&str>(&[])
    }

    fn temp_workspace(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "penta-weft-collab-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn open_host(dir: &std::path::Path) -> Host {
        let d = dir.to_path_buf();
        tokio::task::spawn_blocking(move || Host::open(&d))
            .await
            .unwrap()
            .unwrap()
    }

    async fn http_get(url: &str) -> Result<String, String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| "expected http:// url".to_string())?;
        let (authority, path) = rest
            .split_once('/')
            .ok_or_else(|| "expected path in url".to_string())?;
        let mut stream = tokio::net::TcpStream::connect(authority)
            .await
            .map_err(|e| e.to_string())?;
        stream
            .write_all(
                format!(
                    "GET /{path} HTTP/1.1\r\nHost: {authority}\r\nX-Test: collab\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&response).into_owned())
    }

    #[test]
    fn a_failed_restart_shows_the_http_catcher_stopped() {
        use std::net::TcpListener;
        let (_temp, mut rt) = window();
        let running = |app: &App| {
            app.collaborator
                .snapshot
                .as_ref()
                .is_some_and(|s| s.status.running)
        };
        let ui = rt.proxy();

        let free = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        ui.send(move |app: &mut App, _| {
            app.collaborator.bind_address = "127.0.0.1".to_string();
            app.collaborator.port_text = free.to_string();
            start_http(app, false);
        });
        rt.run_proxied();
        rt.run_proxied();
        assert!(running(rt.state()));

        // Restarting on a port another socket holds fails after the old catcher is shut down.
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        let taken_port = taken.local_addr().unwrap().port();
        ui.send(move |app: &mut App, _| {
            app.collaborator.port_text = taken_port.to_string();
            start_http(app, false);
        });
        for _ in 0..3 {
            rt.run_proxied();
        }
        assert!(!running(rt.state()));
        drop(taken);
    }

    #[test]
    fn settings_persistence_and_validation_helpers() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        assert_eq!(load_settings(&store), CollaboratorSettings::default());

        let custom = CollaboratorSettings {
            bind_address: "127.0.0.1".to_string(),
            port: 9012,
            public_base_url: "https://oast.example.test".to_string(),
            cleared_through_id: 42,
            dns_bind_address: "127.0.0.1".to_string(),
            dns_port: 8854,
            dns_zone: "cb.example.test".to_string(),
            dns_answer_ip: "127.0.0.1".to_string(),
            smtp_bind_address: "0.0.0.0".to_string(),
            smtp_port: 2525,
        };
        save_json(&store, SETTINGS_KV, &custom).unwrap();
        assert_eq!(load_settings(&store), custom);

        // Settings saved before the SMTP listener existed keep their values and get its defaults.
        store
            .set_kv(
                SETTINGS_KV,
                r#"{"bind_address":"127.0.0.1","port":9000}"#,
                1,
            )
            .unwrap();
        let old = load_settings(&store);
        assert_eq!(old.port, 9000);
        assert_eq!(old.smtp_bind_address, "127.0.0.1");
        assert_eq!(old.smtp_port, 8825);

        assert_eq!(normalize_public_base("  ").as_deref(), Ok(""));
        assert_eq!(
            normalize_public_base(" https://cb.example.test/ ").as_deref(),
            Ok("https://cb.example.test")
        );
        assert!(normalize_public_base("cb.example.test").is_err());
        assert!(normalize_public_base("https://user@cb.example.test").is_err());
        assert!(normalize_public_base("https://cb.example.test/?q=1").is_err());

        assert_eq!(parse_port("8799"), Some(8799));
        assert_eq!(parse_port("0"), None);
        assert_eq!(parse_port("70000"), None);
        assert_eq!(parse_payload_count("0"), 1);
        assert_eq!(parse_payload_count("250"), 100);
        assert_eq!(parse_payload_count("12"), 12);
        assert!(is_loopback_address("127.0.0.1"));
        assert!(is_loopback_address("[::1]"));
        assert!(!is_loopback_address("0.0.0.0"));
    }

    /// Payloads, the requests that carried them and a callback to each.
    fn called_back(store: &WorkspaceStore, sends: &[(&str, &[domain::TrafficTool])]) {
        for (id, tools) in sends {
            store
                .add_oast_payloads(&[OastPayload {
                    id: (*id).to_string(),
                    created_at_ms: 1,
                    server: String::new(),
                    run: String::new(),
                    probe_json: String::new(),
                    settled: false,
                }])
                .unwrap();
            for tool in *tools {
                store
                    .record_traffic_with_fts(
                        &domain::TrafficRecord {
                            timestamp_ms: 10,
                            method: "GET".to_string(),
                            host: "app.test".to_string(),
                            path: format!("/fetch?u={id}\u{202e}"),
                            tool: *tool,
                            ..domain::TrafficRecord::default()
                        },
                        "",
                        "",
                    )
                    .unwrap();
            }
            store
                .record_oast_callback(&hit(0, "", &format!("/cb/{id}")).record)
                .unwrap();
        }
    }

    #[test]
    fn an_interaction_names_who_sent_its_payload_and_never_guesses() {
        use domain::TrafficTool::{Agent, Repeater};
        let store = WorkspaceStore::open_in_memory().unwrap();
        let (one, two, unseen) = (
            "aaaaaaaaaaaaaaaaaaa1",
            "bbbbbbbbbbbbbbbbbbb2",
            "ccccccccccccccccccc3",
        );
        called_back(
            &store,
            &[(one, &[Agent]), (two, &[Repeater, Agent]), (unseen, &[])],
        );
        store
            .record_oast_callback(&hit(0, "", "/cb/ddddddddddddddddddd4").record)
            .unwrap();
        let snapshot = build_snapshot(&store, Listeners::default(), 50).unwrap();
        let said: Vec<String> = snapshot
            .interactions
            .iter()
            .rev()
            .map(|hit| origin::sent_by(&words(), Some(&snapshot), hit))
            .collect();
        assert_eq!(
            said,
            [
                format!("Agent: GET app.test/fetch?u={one}\\u{{202e}}"),
                "2 requests".to_string(),
                "Not in History".to_string(),
                "Unknown payload".to_string(),
            ]
        );
    }

    #[test]
    fn callbacks_past_what_is_kept_are_said_and_the_list_is_a_page() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let (flooded, quiet) = ("aaaaaaaaaaaaaaaaaaa1", "bbbbbbbbbbbbbbbbbbb2");
        called_back(&store, &[(flooded, &[]), (quiet, &[])]);
        let call = hit(0, "", &format!("/cb/{flooded}")).record;
        for _ in 0..domain::MAX_OAST_KEPT + 6 {
            store.record_oast_callback(&call).unwrap();
        }
        let snapshot = build_snapshot(&store, Listeners::default(), 50).unwrap();
        assert_eq!(snapshot.interactions.len(), 50);
        // The 200 of the one and the callback to the other, without those listed.
        assert_eq!(snapshot.older, domain::MAX_OAST_KEPT + 1 - 50);
        assert_eq!(snapshot.dropped, HashMap::from([(flooded.to_string(), 7)]));
        let hits: Vec<(&str, u64)> = snapshot
            .identifiers
            .iter()
            .map(|row| (row.identifier.as_str(), row.hits))
            .collect();
        assert_eq!(hits, [(quiet, 1), (flooded, 207)]);
    }

    /// What is cleared from the list takes no place in it: a payload that had all it is given is
    /// not one that nobody calls.
    #[test]
    fn a_full_payload_is_seen_again_once_the_list_is_cleared() {
        let (_temp, mut rt) = window();
        let host = rt.state().host.clone().unwrap();
        let store = &host.store;
        let id = "aaaaaaaaaaaaaaaaaaa1";
        called_back(store, &[(id, &[])]);
        let call = hit(0, "", &format!("/cb/{id}")).record;
        for _ in 0..domain::MAX_OAST_KEPT + 6 {
            store.record_oast_callback(&call).unwrap();
        }
        let seen = host.runtime().block_on(host.collaborator_poll(50)).unwrap();
        let cleared = host
            .runtime()
            .block_on(host.collaborator_clear_view(seen.newest(), seen.dropped))
            .unwrap();
        assert!(cleared.interactions.is_empty());
        assert_eq!((cleared.older, cleared.dropped.len()), (0, 0));

        store.record_oast_callback(&call).unwrap();
        let called = host.runtime().block_on(host.collaborator_poll(50)).unwrap();
        assert_eq!((called.interactions.len(), called.dropped.len()), (1, 0));
        assert_eq!(called.identifiers[0].hits, 208);

        // Full, and called again after a while.
        rt.proxy().send(|app: &mut App, act| {
            app.collaborator.auto_poll = false;
            let ev = WorkspaceEvent {
                id: 1,
                timestamp_ms: 1,
                actor: domain::Actor::System,
                kind: EventKind::TrafficExchangeCaptured,
                summary: "Callback".to_string(),
                payload: serde_json::json!({ "oast": true, "only_counted": true }),
            };
            on_event(app, act, &ev);
        });
        for _ in 0..4 {
            rt.run_proxied();
        }
        let words = crate::i18n::text("collaborator.toast.only_counted");
        let told = rt.state().shell.notes.iter().filter(|n| n.text == words);
        assert_eq!(told.count(), 1);
    }

    #[test]
    fn clear_view_clears_only_what_was_shown() {
        let (_temp, mut rt) = window();
        let host = rt.state().host.clone().unwrap();
        let store = &host.store;
        let (full, other) = ("aaaaaaaaaaaaaaaaaaa1", "bbbbbbbbbbbbbbbbbbb2");
        called_back(store, &[(full, &[])]);
        let call = hit(0, "", &format!("/cb/{full}")).record;
        for _ in 0..domain::MAX_OAST_KEPT + 1 {
            store.record_oast_callback(&call).unwrap();
        }
        rt.update(|app, _| {
            app.collaborator.auto_poll = false;
            poll(app, false);
        });
        rt.run_proxied();
        let shown = rt.state().collaborator.snapshot.as_ref().unwrap();
        assert_eq!(shown.dropped.values().sum::<u64>(), 2);

        // While the list is read: one more that is kept and one that is only counted.
        called_back(store, &[(other, &[])]);
        store.record_oast_callback(&call).unwrap();
        rt.update(|app, _| clear_view(app));
        rt.run_proxied();
        let left = rt.state().collaborator.snapshot.as_ref().unwrap();
        let paths: Vec<&str> = left
            .interactions
            .iter()
            .map(|hit| hit.record.path.as_str())
            .collect();
        assert_eq!(paths, [format!("/cb/{other}")]);
        assert_eq!(left.dropped.values().sum::<u64>(), 1);
    }

    /// A callback may come before the pane was ever opened.
    #[test]
    fn the_form_takes_the_saved_settings_when_an_event_comes_first() {
        let (_temp, mut rt) = window();
        let host = rt.state().host.clone().unwrap();
        let saved = CollaboratorSettings {
            port: 9012,
            public_base_url: "https://oast.example.test".to_string(),
            ..CollaboratorSettings::default()
        };
        save_json(&host.store, SETTINGS_KV, &saved).unwrap();
        rt.update(|app, act| {
            let ev = WorkspaceEvent {
                id: 1,
                timestamp_ms: 1,
                actor: domain::Actor::System,
                kind: EventKind::TrafficExchangeCaptured,
                summary: "Callback".to_string(),
                payload: serde_json::json!({ "oast": true }),
            };
            on_event(app, act, &ev);
        });
        for _ in 0..3 {
            rt.run_proxied();
        }
        assert!(rt.state().collaborator.loaded);
        rt.update(|app, act| app.open_pane(act, Pane::Collaborator));
        for _ in 0..3 {
            rt.run_proxied();
        }
        let form = &rt.state().collaborator;
        assert_eq!(form.port_text, "9012");
        assert_eq!(form.public_base, "https://oast.example.test");
    }

    #[test]
    fn start_in_the_empty_list_asks_before_it_listens_to_the_network() {
        let (_temp, mut rt) = window();
        rt.update(|app, act| app.open_pane(act, Pane::Collaborator));
        for _ in 0..3 {
            rt.run_proxied();
        }
        rt.update(|app, _| app.collaborator.bind_address = "0.0.0.0".to_string());
        rt.frame();
        assert!(rt.press_key("collaborator-empty-start"));
        rt.frame();
        assert!(rt.rect_of("collaborator-confirm-http").is_some());
    }

    #[test]
    fn a_callback_turned_away_is_told_in_a_toast() {
        let (_temp, mut rt) = window();
        rt.update(|app, act| {
            let ev = WorkspaceEvent {
                id: 1,
                timestamp_ms: 1,
                actor: domain::Actor::System,
                kind: EventKind::TrafficExchangeCaptured,
                summary: "Callback".to_string(),
                payload: serde_json::json!({ "oast": true, "turned_away": true }),
            };
            on_event(app, act, &ev);
        });
        let words = crate::i18n::text("collaborator.toast.callback_turned_away");
        let told = rt.state().shell.notes.iter().filter(|n| n.text == words);
        assert_eq!(told.count(), 1);
    }

    /// A workspace from somebody else may say that what is still to come was cleared.
    #[test]
    fn a_clear_ahead_of_every_callback_hides_none() {
        let (_temp, rt) = window();
        let host = rt.state().host.clone().unwrap();
        let settings = CollaboratorSettings {
            cleared_through_id: i64::MAX,
            ..CollaboratorSettings::default()
        };
        save_json(&host.store, SETTINGS_KV, &settings).unwrap();
        let call = hit(0, "", "/cb/aaaaaaaaaaaaaaaaaaa1").record;
        let id = host
            .store
            .record_oast_callback(&call)
            .unwrap()
            .id()
            .unwrap();
        save_json(
            &host.store,
            COMMENTS_KV,
            &BTreeMap::from([(id, "seen".to_string())]),
        )
        .unwrap();
        let listed = host.runtime().block_on(host.collaborator_poll(50)).unwrap();
        assert_eq!(listed.interactions.len(), 1);
        assert_eq!((listed.older, listed.comments.len()), (0, 1));
    }

    fn window() -> (tempfile::TempDir, weft::Runtime<App>) {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut rt = weft::Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        (temp, rt)
    }

    #[test]
    fn a_late_callback_is_told_in_a_toast_even_when_the_list_does_not_follow() {
        let (_temp, mut rt) = window();
        let store = rt.state().host.as_ref().unwrap().store.clone();
        called_back(
            &store,
            &[("aaaaaaaaaaaaaaaaaaa1", &[domain::TrafficTool::Repeater])],
        );
        let id = store.list_oast_hits(0, 1).unwrap()[0].callback.id;
        rt.proxy().send(move |app: &mut App, act| {
            app.collaborator.auto_poll = false;
            let mut ev = WorkspaceEvent {
                id: 1,
                timestamp_ms: 1,
                actor: domain::Actor::System,
                kind: EventKind::TrafficExchangeCaptured,
                summary: "Callback".to_string(),
                payload: serde_json::json!({ "oast": true, "callback": id, "late": false }),
            };
            on_event(app, act, &ev);
            assert!(app.collaborator.late.is_empty());
            ev.payload["late"] = true.into();
            on_event(app, act, &ev);
        });
        for _ in 0..4 {
            rt.run_proxied();
        }
        let told: Vec<&str> = rt
            .state()
            .shell
            .notes
            .iter()
            .map(|note| note.text.as_str())
            .filter(|text| text.contains("Late callback"))
            .collect();
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("GET app.test/fetch"), "{told:?}");
    }

    #[tokio::test]
    async fn host_starts_hits_and_stops_loopback_oast_and_dns_catchers() {
        let dir = temp_workspace("loopback");
        let host = open_host(&dir).await;

        assert_eq!(host.collaborator_callback_base().await, None);
        assert_eq!(host.collaborator_dns_zone().await, None);

        // Pick an ephemeral port by binding first, then releasing for Host::collaborator_start.
        let free_http_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let snap = host
            .collaborator_start(
                "127.0.0.1".to_string(),
                free_http_port,
                false,
                String::new(),
            )
            .await
            .unwrap();
        assert!(snap.status.running);
        assert!(!snap.status.network_exposed);

        let cb_base = host.collaborator_callback_base().await.unwrap();
        assert_eq!(cb_base, format!("http://127.0.0.1:{free_http_port}/cb"));

        let (payloads, _) = host.collaborator_generate(2).await.unwrap();
        assert_eq!(payloads.len(), 2);
        let resp = http_get(&payloads[0].url).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");

        let polled = host.collaborator_poll(50).await.unwrap();
        assert_eq!(polled.interactions.len(), 1);
        assert_eq!(
            polled.interactions[0].matched_identifier.as_deref(),
            Some(payloads[0].identifier.as_str())
        );

        let cleared = host
            .collaborator_clear_view(polled.newest(), polled.dropped)
            .await
            .unwrap();
        assert!(cleared.interactions.is_empty());

        let forgotten = host.collaborator_forget_identifiers().await.unwrap();
        assert!(forgotten.identifiers.is_empty());

        let stopped = host.collaborator_stop().await.unwrap();
        assert!(!stopped.status.running);
        assert_eq!(host.collaborator_callback_base().await, None);

        // DNS catcher start/stop on loopback.
        let free_dns_port = {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().port()
        };
        let dns_snap = host
            .collaborator_dns_start(
                "127.0.0.1".to_string(),
                free_dns_port,
                "OAST.Example.Test.".to_string(),
                String::new(),
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            dns_snap.status.dns.as_ref().map(|d| d.zone.as_str()),
            Some("oast.example.test")
        );
        assert_eq!(
            host.collaborator_dns_zone().await.as_deref(),
            Some("oast.example.test")
        );

        let dns_stopped = host.collaborator_dns_stop().await.unwrap();
        assert!(dns_stopped.status.dns.is_none());
        assert_eq!(host.collaborator_dns_zone().await, None);

        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn host_runs_the_smtp_catcher_and_attributes_its_mail() {
        let dir = temp_workspace("smtp");
        let host = open_host(&dir).await;

        let refused = host
            .collaborator_smtp_test()
            .await
            .expect_err("no test mail without a listener")
            .say(&words());
        assert!(refused.contains("Start the SMTP listener"), "{refused}");
        assert!(
            host.collaborator_smtp_start("0.0.0.0".to_string(), 2525, false)
                .await
                .is_err(),
            "a network bind needs the opt-in"
        );

        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let snap = host
            .collaborator_smtp_start("127.0.0.1".to_string(), free, false)
            .await
            .unwrap();
        let smtp = snap.status.smtp.as_ref().unwrap();
        assert_eq!(smtp.listen_addr, format!("127.0.0.1:{free}"));
        assert!(!smtp.network_exposed);
        assert_eq!(load_settings(&host.store).smtp_port, free);

        let (created, _) = host.collaborator_generate(1).await.unwrap();
        let id = &created[0].identifier;
        assert_eq!(created[0].mail, Some(format!("{id}@[127.0.0.1]")));

        let (address, after) = host.collaborator_smtp_test().await.unwrap();
        let hit = after
            .interactions
            .iter()
            .find(|i| Proto::of(i) == Proto::Smtp)
            .expect("the test mail was recorded");
        let tested = address.split('@').next().unwrap();
        assert_eq!(hit.matched_identifier.as_deref(), Some(tested));
        let conv = hit.smtp.as_ref().expect("its conversation is read");
        assert_eq!(conv.outcome, SmtpOutcome::Delivered);
        assert!(
            hit.record
                .body_preview
                .contains("Subject: Penta Collaborator test")
        );
        let payload = after
            .identifiers
            .iter()
            .find(|r| r.identifier == tested)
            .unwrap();
        assert_eq!(payload.hits, 1);
        assert!(payload.mail.is_some());

        let stopped = host.collaborator_smtp_stop().await.unwrap();
        assert!(stopped.status.smtp.is_none());
        assert!(
            stopped.identifiers.iter().all(|r| r.mail.is_none()),
            "mail addresses go with the listener"
        );
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", free))
                .await
                .is_err(),
            "the listener is closed"
        );

        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn hit(id: i64, label: &str, path: &str) -> CollaboratorInteraction {
        CollaboratorInteraction {
            record: OastCallbackRecord {
                id,
                token: format!("tok{id}"),
                label: label.to_string(),
                method: if label == "dns" { "DNS A" } else { "GET" }.to_string(),
                path: path.to_string(),
                headers_json: "[]".to_string(),
                body_preview: String::new(),
                remote_addr: "127.0.0.1:5000".to_string(),
                timestamp_ms: 0,
            },
            matched_identifier: None,
            smtp: None,
        }
    }

    fn mail_hit(id: i64, from: &str, to: &str, message: &str) -> CollaboratorInteraction {
        let conv = SmtpConversation {
            helo: "mx.target.test".to_string(),
            mail_from: from.to_string(),
            rcpt_to: vec![to.to_string()],
            outcome: SmtpOutcome::Delivered,
            message_bytes: message.len(),
            turns: vec![
                SmtpTurn::Client(format!("MAIL FROM:<{from}>")),
                SmtpTurn::Server("250 2.1.0 Ok".to_string()),
                SmtpTurn::Client("DATA".to_string()),
                SmtpTurn::Server("354 End data with <CR><LF>.<CR><LF>".to_string()),
                SmtpTurn::Message,
                SmtpTurn::Client(".".to_string()),
                SmtpTurn::Server("250 2.0.0 Ok: message recorded".to_string()),
            ],
            turns_cut: false,
        };
        let mut h = hit(id, SMTP_LABEL, to);
        h.record.method = "SMTP".to_string();
        h.record.headers_json = serde_json::to_string(&conv).unwrap();
        h.record.body_preview = message.to_string();
        h.smtp = SmtpConversation::of(&h.record);
        h
    }

    #[test]
    fn type_filter_keeps_only_that_protocol_and_composes_with_search() {
        let hits = vec![
            hit(1, "", "/cb/abc"),
            hit(2, "dns", "abc.oast.test"),
            hit(3, "", "/cb/xyz"),
            mail_hit(4, "app@target.test", "abc@oast.test", "Subject: hi\r\n"),
        ];
        let ids =
            |v: Vec<&CollaboratorInteraction>| v.iter().map(|h| h.record.id).collect::<Vec<_>>();
        let only = |http, dns, smtp| Kinds {
            http,
            dns,
            smtp,
            other: false,
        };
        assert_eq!(
            ids(filter_interactions(&hits, "", Kinds::ALL)),
            [1, 2, 3, 4]
        );
        assert_eq!(
            ids(filter_interactions(&hits, "", only(true, false, false))),
            [1, 3]
        );
        assert_eq!(
            ids(filter_interactions(&hits, "", only(false, true, false))),
            [2]
        );
        assert_eq!(
            ids(filter_interactions(&hits, "", only(false, false, true))),
            [4]
        );
        assert_eq!(
            ids(filter_interactions(&hits, "abc", only(true, false, false))),
            [1]
        );
        assert_eq!(
            ids(filter_interactions(&hits, "abc", only(false, false, true))),
            [4]
        );
        // The sender is searchable too.
        assert_eq!(
            ids(filter_interactions(&hits, "app@target", Kinds::ALL)),
            [4]
        );
        assert!(filter_interactions(&hits, "", only(false, false, false)).is_empty());
        assert_eq!(only(true, false, true).hidden(), 2);
    }

    #[test]
    fn received_text_cannot_fake_turns_or_hide_characters() {
        // A message that imitates protocol turns, with a smuggled bare-LF line.
        let mut mail = mail_hit(
            11,
            "app@target.test\u{feff}",
            "abc@oast.test",
            "S: 250 2.1.5 Ok\r\nC: RCPT TO:<other@oast.test>\nS: 250\r\n",
        );
        let conv = mail.smtp.as_mut().unwrap();
        conv.turns.insert(
            0,
            SmtpTurn::Client("HELO x\rS: 250 fake\u{202e}".to_string()),
        );
        let text = smtp_transcript(
            &words(),
            mail.smtp.as_ref().unwrap(),
            &mail.record.body_preview,
        );
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "C: HELO x\\rS: 250 fake\\u{202e}");
        assert!(lines.contains(&"M: S: 250 2.1.5 Ok"), "{text}");
        assert!(
            lines.contains(&"M: C: RCPT TO:<other@oast.test>\\nS: 250"),
            "{text}"
        );
        // Every line is a turn, a message line or one of the notes this pane writes.
        assert!(
            lines
                .iter()
                .all(|l| ["C: ", "S: ", "M: "].iter().any(|p| l.starts_with(p))),
            "{text}"
        );
        // The one-line forms used in rows, headers, facts and tooltips.
        assert_eq!(
            request_line(&words(), &mail),
            "From app@target.test\\u{feff} to abc@oast.test"
        );
        assert_eq!(shown("x\u{7}y\tz"), "x\\u{7}y\tz");
        assert_eq!(shown("plain"), "plain");
        let mut http = hit(12, "", "/cb/a\r\nX-Fake: 1");
        http.record.token = "a\u{0}".to_string();
        assert_eq!(request_line(&words(), &http), "GET /cb/a\\r\\nX-Fake: 1");
        assert_eq!(shown(&http.record.token), "a\\u{0}");
        assert_eq!(shown_lines("a\r\nb\rc\nd"), "a\nb\\rc\nd");
    }

    #[test]
    fn a_message_is_shown_also_without_its_place_in_the_conversation() {
        let mut mail = mail_hit(11, "a@x.test", "b@oast.test", "Subject: hi\r\n\r\nbody\r\n");
        let message = mail.record.body_preview.clone();
        let conv = mail.smtp.as_mut().unwrap();
        let shown_in = |conv: &SmtpConversation| {
            let text = smtp_transcript(&words(), conv, &message);
            text.matches("M: Subject: hi\nM: \nM: body\n").count()
        };
        assert_eq!(shown_in(conv), 1);
        // The turns were cut before the message, and a fetched mail has none.
        conv.turns.truncate(2);
        conv.turns_cut = true;
        assert_eq!(shown_in(conv), 1);
        conv.turns.clear();
        conv.turns_cut = false;
        assert_eq!(shown_in(conv), 1);
        assert_eq!(smtp_transcript(&words(), conv, ""), "");
    }

    #[tokio::test]
    async fn stopping_smtp_does_not_wait_for_a_test_mail() {
        let dir = temp_workspace("smtp-stop");
        let host = open_host(&dir).await;
        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        host.collaborator_smtp_start("127.0.0.1".to_string(), free, false)
            .await
            .unwrap();

        // Drive a test mail until it waits on the network, then leave it in flight. On a fast
        // machine the whole exchange with the listener can finish in that first step: send
        // another.
        let mut finished = Vec::new();
        let in_flight = loop {
            let mut mail = Box::pin(host.collaborator_smtp_test());
            match tokio::time::timeout(std::time::Duration::ZERO, &mut mail).await {
                Err(_) => break mail,
                Ok(done) if finished.len() < 20 => finished.push(done.map(|(to, _)| to)),
                Ok(done) => panic!(
                    "no test mail stayed in flight: {:?}, {finished:?}",
                    done.map(|(to, _)| to)
                ),
            }
        };
        let stopped = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            host.collaborator_smtp_stop(),
        )
        .await
        .expect("Stop does not wait for the test mail")
        .unwrap();
        assert!(stopped.status.smtp.is_none());
        drop(in_flight);

        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
