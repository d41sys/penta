//! Collaborator (OAST) pane: built-in HTTP and DNS callback catchers (`penta_proxy::oast`,
//! `penta_proxy::oast_dns`), unique payload identifier generation, live interaction attribution,
//! and headers/body detail inspection.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use penta_core::{EventKind, OastCallbackRecord, WorkspaceEvent, WorkspaceStore};
use penta_proxy::oast_dns::{
    RunningDnsCatcher, default_answer_ip, normalize_dns_zone, start_dns_catcher,
};
use penta_proxy::{
    RunningOastCatcher, attribute_oast_callback, generate_oast_identifier, reachable_callback_addr,
    start_oast_catcher,
};
use serde::{Deserialize, Serialize};
use weft::kit::{Banner, Checkbox, ContextMenu, ContextMenuModel, MenuOption, Switch, Tone};
use weft::{Act, Align, Builtin, ContextEvent, Cx, El, col, row};

use crate::App;
use crate::host::Host;
use crate::panes::Pane;
use crate::panes::scans::table::{self, W};
use crate::ui::{self, FadeScroll, Item, Kind, Size, Tokens, grid, space, text as role};

const SETTINGS_KV: &str = "collaborator_settings";
const IDENTIFIERS_KV: &str = "collaborator_identifiers";
/// The operator's comment per interaction, by callback id.
const COMMENTS_KV: &str = "collaborator_comments";
/// Longest comment kept, in characters.
const MAX_COMMENT_CHARS: usize = 500;
const MAX_IDENTIFIERS: usize = 500;
const MAX_GENERATE_PER_CALL: usize = 100;
const MAX_INTERACTIONS: usize = 1_000;
const INTERACTION_LIMIT: usize = 500;
const HIT_COUNT_WINDOW: usize = 10_000;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn format_time(ms: i64) -> String {
    if ms <= 0 {
        return "—".to_string();
    }
    let secs = ms.div_euclid(1000).rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

// ---- Persisted models & DTOs --------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CollaboratorSettings {
    pub bind_address: String,
    pub port: u16,
    /// URL that reaches the listener root through a tunnel or DNS name; empty when unused.
    pub public_base_url: String,
    /// Interactions with ids up to this one are hidden by "Clear view".
    pub cleared_through_id: i64,
    pub dns_bind_address: String,
    pub dns_port: u16,
    /// Zone the DNS catcher answers for; payload hosts are `<identifier>.<zone>`. Empty: none.
    pub dns_zone: String,
    /// IPv4 address `A` answers carry; empty uses this machine's address.
    pub dns_answer_ip: String,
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
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GeneratedIdentifier {
    identifier: String,
    created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCatcherStatus {
    pub listen_addr: String,
    pub zone: String,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorPayload {
    pub identifier: String,
    pub url: String,
    pub dns_host: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorIdentifierRow {
    pub identifier: String,
    pub url: String,
    pub dns_host: Option<String>,
    pub created_at_ms: i64,
    pub hits: usize,
    pub last_hit_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorInteraction {
    pub record: OastCallbackRecord,
    pub matched_identifier: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaboratorSnapshot {
    pub status: CollaboratorStatus,
    pub identifiers: Vec<CollaboratorIdentifierRow>,
    pub interactions: Vec<CollaboratorInteraction>,
    /// The comments of the interactions that have one, by callback id.
    pub comments: BTreeMap<i64, String>,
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
pub fn normalize_public_base(input: &str) -> Result<String, String> {
    let value = input.trim().trim_end_matches('/');
    if value.is_empty() {
        return Ok(String::new());
    }
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .ok_or_else(|| "Public base URL must start with http:// or https://".to_string())?;
    let host = rest.split('/').next().unwrap_or_default();
    if host.is_empty() || host.contains('@') {
        return Err("Public base URL needs a host name, without credentials".to_string());
    }
    if value
        .chars()
        .any(|c| c.is_whitespace() || c == '?' || c == '#')
    {
        return Err("Public base URL cannot contain spaces, a query or a fragment".to_string());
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

fn listen_socket(bind_address: &str, port: u16) -> Result<SocketAddr, String> {
    let ip: IpAddr = bind_address
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .map_err(|_| format!("'{bind_address}' is not an IP address"))?;
    if port == 0 {
        return Err("Port must be from 1 to 65535".to_string());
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

fn network_callback_url(status: &CollaboratorStatus) -> Option<String> {
    if !status.running || !status.network_exposed {
        return None;
    }
    status
        .reachable_addr
        .as_ref()
        .map(|addr| format!("http://{addr}/cb/"))
}

fn is_dns_interaction(interaction: &CollaboratorInteraction) -> bool {
    interaction.record.label == "dns"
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

/// Which kinds of interaction the Filter shows: HTTP, DNS, each on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kinds {
    http: bool,
    dns: bool,
}

impl Kinds {
    const ALL: Kinds = Kinds {
        http: true,
        dns: true,
    };

    fn keeps(self, item: &CollaboratorInteraction) -> bool {
        if is_dns_interaction(item) {
            self.dns
        } else {
            self.http
        }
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
                "{}\n{}\n{}\n{}\n{}\n{}",
                item.matched_identifier.as_deref().unwrap_or(""),
                item.record.token,
                item.record.method,
                item.record.path,
                item.record.remote_addr,
                item.record.body_preview,
            )
            .to_ascii_lowercase();
            haystack.contains(&needle)
        })
        .collect()
}

fn status_of(
    store: &WorkspaceStore,
    catcher: Option<&RunningOastCatcher>,
    dns: Option<&RunningDnsCatcher>,
) -> CollaboratorStatus {
    let settings = load_settings(store);
    CollaboratorStatus {
        dns: dns.map(|d| DnsCatcherStatus {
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
        settings,
    }
}

fn build_snapshot(
    store: &WorkspaceStore,
    catcher: Option<&RunningOastCatcher>,
    dns: Option<&RunningDnsCatcher>,
    limit: usize,
) -> Result<CollaboratorSnapshot, String> {
    let status = status_of(store, catcher, dns);
    let generated: Vec<GeneratedIdentifier> = load_json(store, IDENTIFIERS_KV);
    let callbacks = store
        .list_oast_callbacks(HIT_COUNT_WINDOW)
        .map_err(|e| e.to_string())?;
    let mut hits: HashMap<&str, (usize, i64)> = HashMap::new();
    let mut interactions = Vec::new();
    let shown = limit.clamp(1, MAX_INTERACTIONS);
    for record in callbacks {
        let matched =
            attribute_oast_callback(&record, generated.iter().map(|g| g.identifier.as_str()));
        if let Some(id) = matched {
            let entry = hits.entry(id).or_insert((0, record.timestamp_ms));
            entry.0 += 1;
            entry.1 = entry.1.max(record.timestamp_ms);
        }
        if record.id > status.settings.cleared_through_id && interactions.len() < shown {
            interactions.push(CollaboratorInteraction {
                matched_identifier: matched.map(str::to_string),
                record,
            });
        }
    }
    let identifiers = generated
        .iter()
        .rev()
        .map(|g| {
            let (count, last) = hits.get(g.identifier.as_str()).copied().unzip();
            CollaboratorIdentifierRow {
                identifier: g.identifier.clone(),
                url: format!("{}/{}", status.payload_base, g.identifier),
                dns_host: dns_host(&status.settings, &g.identifier),
                created_at_ms: g.created_at_ms,
                hits: count.unwrap_or(0),
                last_hit_ms: last,
            }
        })
        .collect();
    let mut comments: BTreeMap<i64, String> = load_json(store, COMMENTS_KV);
    comments.retain(|id, _| *id > status.settings.cleared_through_id);
    Ok(CollaboratorSnapshot {
        status,
        identifiers,
        interactions,
        comments,
    })
}

fn generate_identifiers(
    store: &WorkspaceStore,
    catcher: Option<&RunningOastCatcher>,
    count: usize,
) -> Result<Vec<CollaboratorPayload>, String> {
    let count = count.clamp(1, MAX_GENERATE_PER_CALL);
    let settings = load_settings(store);
    let base = payload_base(&settings, catcher);
    let mut generated: Vec<GeneratedIdentifier> = load_json(store, IDENTIFIERS_KV);
    let created_at_ms = now_ms();
    let fresh: Vec<GeneratedIdentifier> = (0..count)
        .map(|_| GeneratedIdentifier {
            identifier: generate_oast_identifier(),
            created_at_ms,
        })
        .collect();
    generated.extend(fresh.iter().cloned());
    let overflow = generated.len().saturating_sub(MAX_IDENTIFIERS);
    generated.drain(..overflow);
    save_json(store, IDENTIFIERS_KV, &generated)?;
    Ok(fresh
        .into_iter()
        .map(|g| CollaboratorPayload {
            url: format!("{base}/{}", g.identifier),
            dns_host: dns_host(&settings, &g.identifier),
            identifier: g.identifier,
            created_at_ms: g.created_at_ms,
        })
        .collect())
}

// ---- Host backend wiring ------------------------------------------------------------------

impl Host {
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
        let http = Arc::clone(&self.active_oast);
        let dns = Arc::clone(&self.active_oast_dns);
        async move {
            let http_guard = http.lock().await;
            let dns_guard = dns.lock().await;
            build_snapshot(&store, http_guard.as_ref(), dns_guard.as_ref(), limit)
        }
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
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let http = Arc::clone(&self.active_oast);
        let dns = Arc::clone(&self.active_oast_dns);
        async move {
            let mut settings = load_settings(&store);
            settings.bind_address = bind_address.trim().to_string();
            settings.port = port;
            settings.public_base_url = normalize_public_base(&public_base_url)?;
            let addr = listen_socket(&settings.bind_address, settings.port)?;
            let mut http_guard = http.lock().await;
            if let Some(mut previous) = http_guard.take() {
                previous.shutdown();
            }
            let catcher = start_oast_catcher(
                &addr.to_string(),
                allow_network,
                store.clone(),
                bus,
                None,
                None,
            )
            .await?;
            save_json(&store, SETTINGS_KV, &settings)?;
            *http_guard = Some(catcher);
            let dns_guard = dns.lock().await;
            build_snapshot(
                &store,
                http_guard.as_ref(),
                dns_guard.as_ref(),
                INTERACTION_LIMIT,
            )
        }
    }

    pub(crate) fn collaborator_stop(
        &self,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let http = Arc::clone(&self.active_oast);
        let dns = Arc::clone(&self.active_oast_dns);
        async move {
            let mut http_guard = http.lock().await;
            if let Some(mut catcher) = http_guard.take() {
                catcher.shutdown();
            }
            let dns_guard = dns.lock().await;
            build_snapshot(
                &store,
                http_guard.as_ref(),
                dns_guard.as_ref(),
                INTERACTION_LIMIT,
            )
        }
    }

    pub(crate) fn collaborator_dns_start(
        &self,
        bind_address: String,
        port: u16,
        zone: String,
        answer_ip: String,
        allow_network: bool,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let http = Arc::clone(&self.active_oast);
        let dns = Arc::clone(&self.active_oast_dns);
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
                    .map_err(|_| format!("'{}' is not an IPv4 address", settings.dns_answer_ip))?
            };
            {
                let mut dns_guard = dns.lock().await;
                if let Some(mut previous) = dns_guard.take() {
                    previous.shutdown();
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
            let http_guard = http.lock().await;
            let dns_guard = dns.lock().await;
            build_snapshot(
                &store,
                http_guard.as_ref(),
                dns_guard.as_ref(),
                INTERACTION_LIMIT,
            )
        }
    }

    pub(crate) fn collaborator_dns_stop(
        &self,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let http = Arc::clone(&self.active_oast);
        let dns = Arc::clone(&self.active_oast_dns);
        async move {
            {
                let mut dns_guard = dns.lock().await;
                if let Some(mut catcher) = dns_guard.take() {
                    catcher.shutdown();
                }
            }
            let http_guard = http.lock().await;
            let dns_guard = dns.lock().await;
            build_snapshot(
                &store,
                http_guard.as_ref(),
                dns_guard.as_ref(),
                INTERACTION_LIMIT,
            )
        }
    }

    pub(crate) fn collaborator_set_public_base(
        &self,
        public_base_url: String,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let http = Arc::clone(&self.active_oast);
        let dns = Arc::clone(&self.active_oast_dns);
        async move {
            let mut settings = load_settings(&store);
            settings.public_base_url = normalize_public_base(&public_base_url)?;
            save_json(&store, SETTINGS_KV, &settings)?;
            let http_guard = http.lock().await;
            let dns_guard = dns.lock().await;
            build_snapshot(
                &store,
                http_guard.as_ref(),
                dns_guard.as_ref(),
                INTERACTION_LIMIT,
            )
        }
    }

    pub(crate) fn collaborator_generate(
        &self,
        count: usize,
    ) -> impl Future<Output = Result<(Vec<CollaboratorPayload>, CollaboratorSnapshot), String>>
    + Send
    + 'static {
        let store = self.store.clone();
        let http = Arc::clone(&self.active_oast);
        let dns = Arc::clone(&self.active_oast_dns);
        async move {
            let http_guard = http.lock().await;
            let created = generate_identifiers(&store, http_guard.as_ref(), count)?;
            let dns_guard = dns.lock().await;
            let snap = build_snapshot(
                &store,
                http_guard.as_ref(),
                dns_guard.as_ref(),
                INTERACTION_LIMIT,
            )?;
            Ok((created, snap))
        }
    }

    pub(crate) fn collaborator_clear_view(
        &self,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let http = Arc::clone(&self.active_oast);
        let dns = Arc::clone(&self.active_oast_dns);
        async move {
            let newest = store
                .list_oast_callbacks(1)
                .map_err(|e| e.to_string())?
                .first()
                .map_or(0, |r| r.id);
            let mut settings = load_settings(&store);
            settings.cleared_through_id = newest;
            save_json(&store, SETTINGS_KV, &settings)?;
            let http_guard = http.lock().await;
            let dns_guard = dns.lock().await;
            build_snapshot(
                &store,
                http_guard.as_ref(),
                dns_guard.as_ref(),
                INTERACTION_LIMIT,
            )
        }
    }

    pub(crate) fn collaborator_forget_identifiers(
        &self,
    ) -> impl Future<Output = Result<CollaboratorSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        let http = Arc::clone(&self.active_oast);
        let dns = Arc::clone(&self.active_oast_dns);
        async move {
            save_json(&store, IDENTIFIERS_KV, &Vec::<GeneratedIdentifier>::new())?;
            let http_guard = http.lock().await;
            let dns_guard = dns.lock().await;
            build_snapshot(
                &store,
                http_guard.as_ref(),
                dns_guard.as_ref(),
                INTERACTION_LIMIT,
            )
        }
    }
}

// ---- Pane UI state & actions --------------------------------------------------------------

#[derive(Debug)]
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
    /// The interactions table's share over the detail, and the facts' beside the request.
    split_list: ui::SplitState,
    split_detail: ui::SplitState,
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
            split_list: ui::SplitState::default(),
            split_detail: ui::SplitState::new(0.35),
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
    }

    fn apply_snapshot(&mut self, snap: CollaboratorSnapshot, sync_form: bool) {
        if sync_form {
            self.apply_settings(&snap.status.settings);
        }
        if let Some(sel_id) = self.selected_interaction_id
            && !snap.interactions.iter().any(|i| i.record.id == sel_id)
        {
            self.selected_interaction_id = snap.interactions.first().map(|i| i.record.id);
        } else if self.selected_interaction_id.is_none() {
            self.selected_interaction_id = snap.interactions.first().map(|i| i.record.id);
        }
        self.snapshot = Some(snap);
        self.loaded = true;
    }
}

pub fn opened(app: &mut App, _act: &mut Act) {
    let sync = !app.collaborator.loaded;
    poll(app, sync, false);
}

fn is_oast_event(ev: &WorkspaceEvent) -> bool {
    if ev.kind == EventKind::HoneytokenTriggered {
        return true;
    }
    if ev.kind != EventKind::TrafficExchangeCaptured {
        return false;
    }
    ev.payload.get("oast").and_then(|v| v.as_bool()) == Some(true)
        || ev.summary.contains("OAST hit")
        || ev.summary.starts_with("DNS callback")
}

pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if !app.collaborator.auto_poll || !is_oast_event(ev) {
        return;
    }
    poll(app, false, false);
}

fn poll(app: &mut App, sync_form: bool, announce: bool) {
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
                    app.collaborator.apply_snapshot(snap, sync_form);
                    if announce {
                        app.toast(
                            Tone::Neutral,
                            format!("Polled Collaborator ({count} interaction(s))."),
                        );
                    }
                }
                Err(e) => {
                    app.toast(Tone::Danger, format!("Collaborator poll failed: {e}"));
                    app.collaborator.poll_error = Some(e);
                }
            }
            if app.collaborator.pending_poll {
                app.collaborator.pending_poll = false;
                poll(app, false, false);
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
        app.toast(Tone::Danger, "HTTP port must be a number from 1 to 65535.");
        return;
    };
    let public_base = match normalize_public_base(&app.collaborator.public_base) {
        Ok(v) => v,
        Err(e) => {
            app.toast(Tone::Danger, e);
            return;
        }
    };
    let bind = app.collaborator.bind_address.trim().to_string();
    let allow_network = force_allow_network || app.collaborator.allow_network;
    if !is_loopback_address(&bind) && !allow_network {
        app.collaborator.confirm_network = true;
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
            Ok::<_, String>((snap, active_base))
        },
        |app, _, res| {
            app.collaborator.busy = false;
            match res {
                Ok((snap, active_base)) => {
                    let addr = snap.status.listen_addr.clone().unwrap_or_default();
                    let detail = active_base.map(|b| format!(" ({b}/…)")).unwrap_or_default();
                    app.collaborator.apply_snapshot(snap, true);
                    app.toast(
                        Tone::Success,
                        format!("HTTP catcher listening on {addr}{detail}."),
                    );
                }
                Err(e) => {
                    app.toast(Tone::Danger, format!("HTTP catcher did not start: {e}"));
                    // A failed start has already shut the previous catcher down: show that.
                    poll(app, false, false);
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
                app.toast(Tone::Neutral, "HTTP catcher stopped.");
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to stop HTTP catcher: {e}")),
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
            app.toast(Tone::Danger, e);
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
                        "Payloads now use the listener address.".to_string()
                    } else {
                        format!("Payloads now use {normalized}/cb/…")
                    };
                    app.toast(Tone::Success, msg);
                }
                Err(e) => app.toast(Tone::Danger, format!("Could not save public base: {e}")),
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
        app.toast(Tone::Danger, "DNS port must be a number from 1 to 65535.");
        return;
    };
    let zone = app.collaborator.dns_zone.trim().to_string();
    if zone.is_empty() {
        app.toast(Tone::Danger, "Enter the DNS zone the catcher answers for.");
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
            Ok::<_, String>((snap, active_zone))
        },
        |app, _, res| {
            app.collaborator.busy = false;
            match res {
                Ok((snap, active_zone)) => {
                    let msg = match (&snap.status.dns, active_zone) {
                        (Some(d), Some(z)) => {
                            format!("DNS catcher listening on {} for {z}.", d.listen_addr)
                        }
                        (Some(d), None) => {
                            format!("DNS catcher listening on {} for {}.", d.listen_addr, d.zone)
                        }
                        (None, _) => "DNS catcher started.".to_string(),
                    };
                    app.collaborator.apply_snapshot(snap, true);
                    app.toast(Tone::Success, msg);
                }
                Err(e) => {
                    app.toast(Tone::Danger, format!("DNS catcher did not start: {e}"));
                    // A failed start has already shut the previous catcher down: show that.
                    poll(app, false, false);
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
                app.toast(Tone::Neutral, "DNS catcher stopped.");
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to stop DNS catcher: {e}")),
        }
    });
}

fn generate_payloads(app: &mut App, copy_dns: bool) {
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
                if copy_dns {
                    let hosts: Vec<String> =
                        created.iter().filter_map(|p| p.dns_host.clone()).collect();
                    if !hosts.is_empty() {
                        let n = hosts.len();
                        act.copy(hosts.join("\n"));
                        app.toast(
                            Tone::Success,
                            format!("Generated and copied {n} DNS host(s)."),
                        );
                    } else {
                        app.toast(
                            Tone::Warning,
                            "Generated payloads; configure a DNS zone to copy DNS hosts.",
                        );
                    }
                } else if !created.is_empty() {
                    let urls: Vec<&str> = created.iter().map(|p| p.url.as_str()).collect();
                    act.copy(urls.join("\n"));
                    app.toast(
                        Tone::Success,
                        format!("Generated and copied {} payload URL(s).", created.len()),
                    );
                }
            }
            Err(e) => app.toast(Tone::Danger, format!("Failed to generate payloads: {e}")),
        }
    });
}

fn clear_view(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.collaborator.busy {
        return;
    }
    app.collaborator.busy = true;
    app.spawn(host.collaborator_clear_view(), |app, _, res| {
        app.collaborator.busy = false;
        match res {
            Ok(snap) => {
                app.collaborator.selected_interaction_id = None;
                app.collaborator.apply_snapshot(snap, false);
                app.toast(Tone::Neutral, "Cleared Collaborator interaction view.");
            }
            Err(e) => app.toast(Tone::Danger, format!("Could not clear view: {e}")),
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
                app.toast(Tone::Neutral, "Forgot all generated payload identifiers.");
            }
            Err(e) => app.toast(Tone::Danger, format!("Could not forget identifiers: {e}")),
        }
    });
}

fn copy_text(app: &mut App, act: &mut Act, text: String, label: &str) {
    act.copy(text);
    app.toast(Tone::Neutral, format!("Copied {label}."));
}

// ---- View rendering -----------------------------------------------------------------------

fn btn_w(cx: &Cx, label: &str, with_icon: bool) -> f32 {
    let tk = Tokens::of(cx.theme());
    ui::text_w(tk.text.label.size, label)
        + space::XL
        + if with_icon { tk.icon + space::XS } else { 0.0 }
}

/// The header's sub-tabs (`panes::subtabs`): what called back, and the payloads handed out.
pub fn subtabs(app: &App) -> Vec<super::SubTab> {
    super::sections(
        "collaborator-tab",
        ["Interactions", "Payloads"],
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

/// The island header's actions: none; the toolbar carries this pane's actions.
pub fn header_actions(_app: &App, _cx: &Cx) -> Vec<El<App>> {
    Vec::new()
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let width = app.pane_width(cx, Pane::Collaborator);
    let size = Size::of(width);
    let s = &app.collaborator;
    let body = if !s.loaded {
        match &s.poll_error {
            Some(err) => error_state(cx, err),
            None => ui::empty_state(cx, "collaborator-loading", "Loading…", None, None),
        }
    } else {
        match s.tab {
            Tab::Interactions => interactions_view(app, cx, size),
            Tab::Payloads => payloads_view(app, cx, size),
        }
    };
    col()
        .key("collaborator-pane")
        .w_full()
        .h_full()
        .child(toolbar(app, cx, width))
        .child(ui::divider(t))
        .child(body)
}

fn error_state(cx: &Cx, err: &str) -> El<App> {
    ui::empty_state(
        cx,
        "collaborator-error",
        "Collaborator could not be read",
        Some(err),
        Some(
            ui::button(cx, "collaborator-retry", "Try again", Kind::Quiet)
                .on_press(|app: &mut App, _| poll(app, true, false))
                .build(cx),
        ),
    )
}

/// The URL of the payload the toolbar's Copy takes: the chosen one, else the newest.
fn copy_target(s: &State) -> Option<String> {
    let ids = s.snapshot.as_ref().map(|sn| sn.identifiers.as_slice())?;
    s.selected_payload
        .as_deref()
        .and_then(|sel| ids.iter().find(|r| r.identifier == sel))
        .or_else(|| ids.first())
        .map(|r| r.url.clone())
}

fn toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.collaborator;
    let status = s.snapshot.as_ref().map(|sn| &sn.status);
    let http = status.is_some_and(|st| st.running);
    let dns = status.and_then(|st| st.dns.as_ref()).is_some();
    let listening = match (http, dns) {
        (true, true) => "HTTP and DNS listening",
        (true, false) => "HTTP listening",
        (false, true) => "DNS listening",
        (false, false) => "Not listening",
    };
    let listening_w = ui::text_w(tk.text.label.size, listening) + space::XS;
    let gen_w = btn_w(cx, "Generate payload", true);
    let copy_w = btn_w(cx, "Copy", true);
    let search_w =
        (width - 2.0 * tk.inset - gen_w - copy_w - listening_w - 4.0 * tk.control_h - 7.0 * tk.gap)
            .clamp(140.0, 280.0);

    let search = ui::field(cx, "collaborator-filter", "Search interactions", &s.filter)
        .placeholder("Search payload, path, address…")
        .on_change(|app: &mut App, _, v: String| app.collaborator.filter = v)
        .build(cx)
        .w(search_w);
    let generate = ui::button(
        cx,
        "collaborator-gen-btn",
        "Generate payload",
        Kind::Primary,
    )
    .icon(Builtin::Plus)
    .disabled(s.busy)
    .on_press(|app: &mut App, _| generate_payloads(app, false))
    .build(cx);
    let target = copy_target(s);
    let copy_menu = target.clone();
    let copy = ui::button(cx, "collaborator-copy", "Copy", Kind::Quiet)
        .icon(Builtin::Copy)
        .disabled(target.is_none())
        .on_press(move |app: &mut App, act| {
            if let Some(url) = target.clone() {
                copy_text(app, act, url, "payload URL");
            }
        })
        .build(cx);
    let poll_btn = ui::icon_button(cx, "collaborator-poll", "Poll now", Builtin::Refresh)
        .disabled(s.busy)
        .on_press(|app: &mut App, _| poll(app, false, true))
        .build(cx)
        .tooltip("Poll now");

    let filter_panel = (s.panel == Panel::Filter).then(|| {
        ui::popover_panel(
            "collaborator-filter-panel",
            "collaborator-type-filter",
            "Filter",
        )
        .width(280.0)
        .child(
            Checkbox::new("collaborator-type-http", "HTTP")
                .state(s.kind_filter.http)
                .on_change(|app: &mut App, _, c| app.collaborator.kind_filter.http = c.is_on())
                .build(cx),
        )
        .child(
            Checkbox::new("collaborator-type-dns", "DNS")
                .state(s.kind_filter.dns)
                .on_change(|app: &mut App, _, c| app.collaborator.kind_filter.dns = c.is_on())
                .build(cx),
        )
        .on_reset(s.kind_filter != Kinds::ALL, |app: &mut App, _| {
            app.collaborator.kind_filter = Kinds::ALL;
        })
        .on_close(|app: &mut App, _| app.collaborator.panel = Panel::None)
        .build(cx)
    });

    let settings_open = s.panel == Panel::Settings;
    let settings = ui::icon_button(
        cx,
        "collaborator-settings",
        "Listener settings",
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
    .shrink(0.0)
    .children(settings_open.then(|| settings_panel(app, cx)));

    ui::toolbar("collaborator-toolbar", width)
        .start(Item::new(search, search_w))
        .start(Item::new(generate, gen_w))
        .start(
            Item::new(copy, copy_w).fold(
                2,
                MenuOption::new("Copy payload URL")
                    .disabled(copy_menu.is_none())
                    .on_press(move |app: &mut App, act| {
                        if let Some(url) = copy_menu.clone() {
                            copy_text(app, act, url, "payload URL");
                        }
                    }),
            ),
        )
        .end(
            Item::new(
                role::label(t, listening).color(t.colors.text_muted),
                listening_w,
            )
            .fold(1, MenuOption::new(listening).disabled(true)),
        )
        .end(Item::new(poll_btn, tk.control_h).fold(
            3,
            MenuOption::new("Poll now").on_press(|app: &mut App, _| poll(app, false, true)),
        ))
        .filter(
            cx,
            "collaborator-type-filter",
            usize::from(!s.kind_filter.http) + usize::from(!s.kind_filter.dns),
            |app: &mut App, open| {
                app.collaborator.panel = if open { Panel::Filter } else { Panel::None };
            },
            filter_panel,
        )
        .end(Item::new(settings, tk.control_h))
        .more(
            MenuOption::new("Clear view")
                .disabled(s.busy)
                .on_press(|app: &mut App, _| clear_view(app)),
        )
        .build(app, cx)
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

    let heading = |title: &str, state: String| {
        col()
            .w_full()
            .gap(space::XXS)
            .child(role::body_strong(t, title))
            .child(
                role::label(t, state.clone())
                    .color(t.colors.text_muted)
                    .tooltip(state),
            )
    };

    let http_state = match status {
        Some(st) if st.running => format!(
            "Listening on {}, {} hits since it started.",
            st.listen_addr.as_deref().unwrap_or(""),
            st.hits_total
        ),
        _ => "Stopped.".to_string(),
    };
    let mut http_buttons = vec![
        ui::button(
            cx,
            "collaborator-http-start",
            if http_running { "Restart" } else { "Start" },
            Kind::Quiet,
        )
        .disabled(s.busy)
        .on_press(|app: &mut App, _| start_http(app, false))
        .build(cx),
    ];
    if http_running {
        http_buttons.push(
            ui::button(cx, "collaborator-http-stop", "Stop", Kind::Ghost)
                .disabled(s.busy)
                .on_press(|app: &mut App, _| stop_http(app))
                .build(cx),
        );
    }
    let mut http = col()
        .key("collaborator-http-controls")
        .w(inner_w)
        .gap(tk.gap)
        .child(heading("HTTP listener", http_state))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .child(ui::form::field(
                    cx,
                    "collaborator-http-bind-field",
                    "Address",
                    ui::field(
                        cx,
                        "collaborator-http-bind",
                        "HTTP address",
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
                    ui::field(cx, "collaborator-http-port", "HTTP port", &s.port_text)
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
                    Checkbox::new("collaborator-http-net", "Allow other machines")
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
            format!(
                "Anyone who can reach {}:{} can write interactions into this workspace. Expose it only for tests you may run.",
                s.bind_address, s.port_text
            ),
            |app: &mut App| {
                app.collaborator.allow_network = true;
                start_http(app, true);
            },
            |app: &mut App| app.collaborator.confirm_network = false,
        ));
    }
    if let Some(exposed) = status.and_then(network_callback_url) {
        http = http.child(
            Banner::callout(
                "collaborator-exposed-banner",
                Tone::Warning,
                format!("Other machines can call {exposed}<identifier>."),
            )
            .build(cx),
        );
    }
    let payload_base = status.map_or_else(String::new, |st| format!("{}/", st.payload_base));
    let base = col()
        .key("collaborator-public-base-row")
        .w(inner_w)
        .gap(tk.gap)
        .child(heading(
            "Public base URL",
            if payload_base.is_empty() {
                "Where a tunnel or DNS name reaches the HTTP listener.".to_string()
            } else {
                format!("Payloads start with {payload_base}")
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
                        "Public base URL",
                        &s.public_base,
                    )
                    .placeholder("https://callbacks.example.test")
                    .on_change(|app: &mut App, _, v: String| app.collaborator.public_base = v)
                    .build(cx)
                    .w(0.0)
                    .grow(1.0),
                )
                .child(
                    ui::button(cx, "collaborator-save-base", "Save", Kind::Quiet)
                        .disabled(s.busy)
                        .on_press(|app: &mut App, _| save_public_base(app))
                        .build(cx),
                ),
        );

    let dns_state = match dns_status {
        Some(d) => format!(
            "Answering for {} on {}, {} lookups.",
            d.zone, d.listen_addr, d.hits_total
        ),
        None => {
            "Stopped. Internet lookups need the zone delegated (NS) to UDP port 53.".to_string()
        }
    };
    let mut dns_buttons = vec![
        ui::button(
            cx,
            "collaborator-dns-start",
            if dns_status.is_some() {
                "Restart"
            } else {
                "Start"
            },
            Kind::Quiet,
        )
        .disabled(s.busy)
        .on_press(|app: &mut App, _| start_dns(app, false))
        .build(cx),
    ];
    let has_zone = status.is_some_and(|st| !st.settings.dns_zone.is_empty());
    if dns_status.is_some() {
        dns_buttons.push(
            ui::button(cx, "collaborator-dns-stop", "Stop", Kind::Ghost)
                .disabled(s.busy)
                .on_press(|app: &mut App, _| stop_dns(app))
                .build(cx),
        );
    }
    let mut dns = col()
        .key("collaborator-dns-controls")
        .w(inner_w)
        .gap(tk.gap)
        .child(heading("DNS listener", dns_state))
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
                        ui::field(cx, "collaborator-dns-zone", "DNS zone", &s.dns_zone)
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
                        "Copy a DNS payload",
                        Kind::Quiet,
                    )
                    .icon(Builtin::Copy)
                    .disabled(!has_zone || s.busy)
                    .on_press(|app: &mut App, _| generate_payloads(app, true))
                    .build(cx)
                    .tooltip("Make a payload host name under the saved zone and copy it"),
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
                    "Address",
                    ui::field(cx, "collaborator-dns-bind", "DNS address", &s.dns_bind)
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
                    ui::field(cx, "collaborator-dns-port", "DNS port", &s.dns_port_text)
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
                        "Answer",
                        ui::field(
                            cx,
                            "collaborator-dns-answer",
                            "DNS answer address",
                            &s.dns_answer_ip,
                        )
                        .placeholder("This machine")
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
                    Checkbox::new("collaborator-dns-net", "Allow other machines")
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
            format!(
                "Anyone who can reach {}:{} over UDP can write DNS interactions into this workspace.",
                s.dns_bind, s.dns_port_text
            ),
            |app: &mut App| {
                app.collaborator.allow_dns_network = true;
                start_dns(app, true);
            },
            |app: &mut App| app.collaborator.confirm_dns_network = false,
        ));
    }

    let count = row()
        .w(inner_w)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            col()
                .w(0.0)
                .grow(1.0)
                .gap(space::XXS)
                .child(role::body_strong(t, "Payloads per press"))
                .child(
                    role::label(t, "1 to 100. Generate copies them all.")
                        .color(t.colors.text_muted),
                ),
        )
        .child(
            ui::field(
                cx,
                "collaborator-gen-count",
                "Payloads per press",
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
                .child(role::body_strong(t, "Poll automatically"))
                .child(
                    role::label(t, "Off: only Poll now reads new ones.").color(t.colors.text_muted),
                ),
        )
        .child(
            Switch::new("collaborator-auto-poll", "Poll automatically")
                .on(s.auto_poll)
                .hide_label()
                .on_change(|app: &mut App, _, on| {
                    app.collaborator.auto_poll = on;
                    if on {
                        poll(app, false, false);
                    }
                })
                .build(cx),
        );

    ui::popover_panel(
        "collaborator-settings-panel",
        "collaborator-settings",
        "Listener settings",
    )
    .width(SETTINGS_W)
    .child(http)
    .child(ui::divider(t))
    .child(base)
    .child(ui::divider(t))
    .child(dns)
    .child(ui::divider(t))
    .child(count)
    .child(ui::divider(t))
    .child(auto)
    .on_close(|app: &mut App, _| app.collaborator.panel = Panel::None)
    .build(cx)
}

/// The settings popover's width.
const SETTINGS_W: f32 = 420.0;

/// The question before a listener opens to other machines: what it means, Allow, Cancel.
fn confirm(
    cx: &Cx,
    which: &str,
    words: String,
    allow: fn(&mut App),
    cancel: fn(&mut App),
) -> El<App> {
    let tk = Tokens::of(cx.theme());
    col()
        .w_full()
        .gap(tk.gap)
        .child(
            Banner::callout(
                format!("collaborator-confirm-{which}-net"),
                Tone::Warning,
                words,
            )
            .title("Open the listener to other machines?")
            .build(cx),
        )
        .child(ui::controls(
            cx,
            [
                ui::button(
                    cx,
                    &format!("collaborator-confirm-{which}-allow"),
                    "Allow",
                    Kind::Danger,
                )
                .on_press(move |app: &mut App, _| allow(app))
                .build(cx),
                ui::button(
                    cx,
                    &format!("collaborator-confirm-{which}-cancel"),
                    "Cancel",
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| cancel(app))
                .build(cx),
            ],
        ))
}

fn interactions_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let s = &app.collaborator;
    let all = s
        .snapshot
        .as_ref()
        .map_or(&[][..], |sn| sn.interactions.as_slice());
    let visible = filter_interactions(all, &s.filter, s.kind_filter);
    let selected = s
        .selected_interaction_id
        .and_then(|id| visible.iter().copied().find(|i| i.record.id == id))
        .or_else(|| visible.first().copied());

    if visible.is_empty() {
        if !all.is_empty() {
            return ui::empty_state(
                cx,
                "collaborator-interactions-empty",
                "No matching interactions",
                Some("Clear the search or turn HTTP and DNS back on in Filter."),
                None,
            );
        }
        let running = s
            .snapshot
            .as_ref()
            .is_some_and(|sn| sn.status.running || sn.status.dns.is_some());
        let action = if running {
            ui::button(
                cx,
                "collaborator-empty-generate",
                "Generate payload",
                Kind::Primary,
            )
            .icon(Builtin::Plus)
            .disabled(s.busy)
            .on_press(|app: &mut App, _| generate_payloads(app, false))
            .build(cx)
        } else {
            ui::button(
                cx,
                "collaborator-empty-start",
                "Start the HTTP listener",
                Kind::Primary,
            )
            .disabled(s.busy)
            .on_press(|app: &mut App, _| start_http(app, false))
            .build(cx)
        };
        return ui::empty_state(
            cx,
            "collaborator-interactions-empty",
            "No interactions yet",
            Some(if running {
                "An interaction is a request or DNS lookup that reaches one of your payloads: proof the target called out. Put a payload in a request and anything that calls it appears here."
            } else {
                "An interaction is a request or DNS lookup that reaches one of your payloads: proof the target called out. Start a listener, then put a payload in a request."
            }),
            Some(action),
        );
    }

    let ink = grid::Ink::of(t);
    let wide = size != Size::Compact;
    let mut cols: Vec<table::Col> = vec![
        ("Time", table::fit(&ink, "00:00:00"), false),
        ("Type", table::fit(&ink, "HTTP"), false),
        ("Payload", W::Grow(1.2), false),
        ("Request", W::Grow(2.2), false),
    ];
    if wide {
        cols.push(("From", table::fit(&ink, "255.255.255.255:65535"), false));
    }
    cols.push(("Comment", W::Grow(1.0), false));
    let comments = s.snapshot.as_ref().map(|sn| &sn.comments);
    let mut rows = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "collaborator-hit-rows",
        ui::Surface::Island,
    );
    for hit in &visible {
        let id = hit.record.id;
        let dns = is_dns_interaction(hit);
        let payload = hit
            .matched_identifier
            .clone()
            .unwrap_or_else(|| hit.record.token.clone());
        let request = if dns {
            format!("{} {}", dns_query_type(hit), hit.record.path)
        } else {
            format!("{} {}", hit.record.method, hit.record.path)
        };
        let mut cells = vec![
            table::data(&ink, format_time(hit.record.timestamp_ms), ink.muted),
            table::words(&ink, if dns { "DNS" } else { "HTTP" }, ink.body),
            table::data(
                &ink,
                payload,
                if hit.matched_identifier.is_some() {
                    ink.body
                } else {
                    ink.muted
                },
            ),
            table::data(&ink, request, ink.body),
        ];
        if wide {
            cells.push(table::data(&ink, hit.record.remote_addr.clone(), ink.muted));
        }
        let comment = comments
            .and_then(|c| c.get(&id))
            .cloned()
            .unwrap_or_default();
        cells.push(table::words(&ink, comment, ink.body));
        rows = rows.child(
            table::row_of(
                &ink,
                format!("collaborator-hit-row-{id}"),
                selected.is_some_and(|sel| sel.record.id == id),
                &cols,
                cells,
            )
            .on_press(move |app: &mut App| app.collaborator.selected_interaction_id = Some(id)),
        );
    }

    let table_region = col()
        .w_full()
        .h_full()
        .child(table::head(cx, &ink, "collaborator-hit-head", &cols))
        .child(rows);
    let out = col()
        .key("collaborator-interactions")
        .w_full()
        .grow(1.0)
        .h(0.0);
    match selected {
        Some(hit) => {
            let split = ui::split(
                "collaborator-split",
                "Resize the interactions and the selected one",
                &s.split_list,
                (
                    app.pane_width(cx, Pane::Collaborator),
                    app.below_toolbar(cx, Pane::Collaborator),
                ),
            )
            .axis(ui::Axis::Vertical);
            let detail = interaction_detail(app, cx, hit, size, split.layout().second);
            out.child(split.build(cx, table_region, col().child(detail), |app| {
                &mut app.collaborator.split_list
            }))
        }
        None => out.child(table_region),
    }
}

/// A labelled fact of the detail: the name muted on the left, the value after it.
fn fact(cx: &Cx, key: &str, name: &str, value: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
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
            role::data(t, value)
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .tooltip(value.to_string()),
        )
}

/// The width of a fact's name.
const FACT_W: f32 = 112.0;

/// The shown interaction's comment: edited in place, saved on Return or when Save is pressed.
fn comment_field(app: &App, cx: &Cx, id: i64) -> El<App> {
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
        .child(
            role::label(t, "Comment")
                .color(t.colors.text_muted)
                .w(FACT_W)
                .shrink(0.0),
        )
        .child(
            ui::field(cx, "collaborator-comment", "Comment", draft)
                .placeholder("Add a note")
                .on_change(move |app: &mut App, _, v| {
                    app.collaborator.comment_draft = Some((id, v));
                })
                .on_submit(move |app: &mut App, _| save_comment(app, id))
                .build(cx)
                .w(0.0)
                .grow(1.0),
        )
        .child(
            ui::button(cx, "collaborator-comment-save", "Save", Kind::Quiet)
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
            Err(e) => app.toast(Tone::Danger, format!("Comment not saved: {e}")),
        },
    );
}

/// A fresh Collaborator payload URL for another tool to put in a request (Insert Collaborator
/// payload), made off the UI thread and registered like the toolbar's Generate (under the
/// same listener lock, so the two never lose each other's identifiers); `then` takes it.
/// Why none was made goes to a toast.
pub fn payload(app: &mut App, then: impl FnOnce(&mut App, &mut Act, String) + Send + 'static) {
    let Some(host) = app.host.clone() else { return };
    let store = host.store.clone();
    let http = Arc::clone(&host.active_oast);
    app.spawn(
        async move {
            let guard = http.lock().await;
            let Some(catcher) = guard.as_ref() else {
                return Err("Start the Collaborator HTTP listener to make a payload.".to_string());
            };
            generate_identifiers(&store, Some(catcher), 1)
                .map_err(|e| format!("No payload made: {e}"))?
                .into_iter()
                .next()
                .map(|p| p.url)
                .ok_or_else(|| "No payload made.".to_string())
        },
        move |app, act, made| match made {
            Ok(url) => then(app, act, url),
            Err(e) => app.toast(Tone::Warning, e),
        },
    );
}

fn interaction_detail(
    app: &App,
    cx: &Cx,
    hit: &CollaboratorInteraction,
    size: Size,
    span: (f32, f32),
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let dns = is_dns_interaction(hit);
    let mut facts = col()
        .key("collaborator-detail-facts")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .child(fact(
            cx,
            "collaborator-d-time",
            "Time",
            &format_time(hit.record.timestamp_ms),
        ))
        .child(fact(
            cx,
            "collaborator-d-peer",
            if dns { "Resolver" } else { "From" },
            &hit.record.remote_addr,
        ));
    if let Some(id) = &hit.matched_identifier {
        facts = facts.child(fact(cx, "collaborator-d-id", "Payload", id));
    }
    facts = facts.child(comment_field(app, cx, hit.record.id));
    if dns {
        facts = facts
            .child(fact(
                cx,
                "collaborator-dns-d-qtype",
                "Query type",
                &dns_query_type(hit),
            ))
            .child(fact(
                cx,
                "collaborator-dns-d-name",
                "Name",
                &hit.record.path,
            ));
    } else if !hit.record.label.is_empty() {
        facts = facts.child(fact(
            cx,
            "collaborator-d-canary",
            "Canary",
            &hit.record.label,
        ));
    }
    let head = ui::section_header(
        cx,
        "collaborator-detail-head",
        &if dns {
            format!("DNS {}", hit.record.path)
        } else {
            format!("{} {}", hit.record.method, hit.record.path)
        },
        [],
    );
    if dns {
        return col()
            .key("collaborator-detail")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(head)
            .child(facts.fade_scroll_y(cx, "collaborator-dns-detail", ui::Surface::Island));
    }

    let headers = callback_headers(&hit.record.headers_json);
    let mut text = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    text.push_str("\n\n");
    text.push_str(&role::sanitize_display(hit.record.body_preview.clone()));
    let version = ui::text_version(&text);
    let request = ui::code_view(
        format!("collaborator-body-{}", hit.record.id),
        text,
        version,
    )
    .build(cx);

    let body = col().w_full().grow(1.0).h(0.0).child(
        ui::split(
            "collaborator-detail-split",
            "Resize the facts and the request",
            &app.collaborator.split_detail,
            span,
        )
        .stack(size == Size::Compact)
        .build(
            cx,
            col().child(facts.fade_scroll_y(cx, "collaborator-facts-scroll", ui::Surface::Island)),
            request,
            |app| &mut app.collaborator.split_detail,
        ),
    );
    col()
        .key("collaborator-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(head)
        .child(body)
}

fn payloads_view(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let s = &app.collaborator;
    let ids = s
        .snapshot
        .as_ref()
        .map_or(&[][..], |sn| sn.identifiers.as_slice());
    if ids.is_empty() {
        return ui::empty_state(
            cx,
            "collaborator-payloads-empty",
            "No payloads yet",
            Some(
                "A payload is a unique URL or host name. Put it in a request; whatever calls it back is matched to it here.",
            ),
            Some(
                ui::button(
                    cx,
                    "collaborator-payloads-generate",
                    "Generate payload",
                    Kind::Primary,
                )
                .icon(Builtin::Plus)
                .disabled(s.busy)
                .on_press(|app: &mut App, _| generate_payloads(app, false))
                .build(cx),
            ),
        );
    }
    let ink = grid::Ink::of(t);
    let wide = size != Size::Compact;
    let mut cols: Vec<table::Col> = vec![("URL", W::Grow(2.0), false)];
    if wide {
        cols.push(("DNS host", W::Grow(1.6), false));
    }
    cols.push(("Hits", table::fit(&ink, "Hits"), true));
    cols.push(("Last hit", table::fit(&ink, "00:00:00"), false));

    let mut rows = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "collaborator-id-rows",
        ui::Surface::Island,
    );
    for (idx, item) in ids.iter().enumerate() {
        let identifier = item.identifier.clone();
        let mut cells = vec![table::data(&ink, item.url.clone(), ink.body)];
        if wide {
            cells.push(table::data(
                &ink,
                item.dns_host.clone().unwrap_or_default(),
                ink.muted,
            ));
        }
        cells.push(table::figure(&ink, item.hits.to_string()));
        cells.push(table::data(
            &ink,
            item.last_hit_ms.map(format_time).unwrap_or_default(),
            ink.muted,
        ));
        let menu_id = identifier.clone();
        rows = rows.child(
            table::row_of(
                &ink,
                format!("collaborator-id-row-{idx}"),
                s.selected_payload.as_deref() == Some(identifier.as_str()),
                &cols,
                cells,
            )
            .on_press(move |app: &mut App| {
                app.collaborator.selected_payload = Some(identifier.clone());
            })
            .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                app.collaborator.selected_payload = Some(menu_id.clone());
                app.collaborator.menu.open_at(ev.at);
            }),
        );
    }

    let chosen = s
        .selected_payload
        .as_deref()
        .and_then(|sel| ids.iter().find(|r| r.identifier == sel));
    let mut items = Vec::new();
    if let Some(item) = chosen {
        let url = item.url.clone();
        items.push(
            MenuOption::new("Copy URL")
                .icon(Builtin::Copy)
                .on_press(move |app: &mut App, act| {
                    copy_text(app, act, url.clone(), "payload URL")
                }),
        );
        let dns = item.dns_host.clone();
        items.push(
            MenuOption::new("Copy DNS host")
                .disabled(dns.is_none())
                .on_press(move |app: &mut App, act| {
                    if let Some(host) = dns.clone() {
                        copy_text(app, act, host, "DNS host");
                    }
                }),
        );
        let id = item.identifier.clone();
        items.push(
            MenuOption::new("Show its interactions").on_press(move |app: &mut App, _| {
                app.collaborator.filter = id.clone();
                app.collaborator.tab = Tab::Interactions;
            }),
        );
    }
    let tk = Tokens::of(t);
    let footer = row()
        .key("collaborator-payloads-footer")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::SM)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::label(
                t,
                format!(
                    "{} {}, kept in this workspace",
                    ids.len(),
                    if ids.len() == 1 {
                        "payload"
                    } else {
                        "payloads"
                    }
                ),
            )
            .color(t.colors.text_muted)
            .w(0.0)
            .grow(1.0),
        )
        .child(
            ui::button(cx, "collaborator-forget", "Forget all", Kind::Ghost)
                .icon(Builtin::Trash)
                .disabled(s.busy)
                .on_press(|app: &mut App, _| forget_identifiers(app))
                .build(cx),
        );
    ContextMenu::new(
        "collaborator-payload-menu",
        col()
            .key("collaborator-payloads")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(table::head(cx, &ink, "collaborator-id-head", &cols))
            .child(rows)
            .child(ui::divider(t))
            .child(footer),
    )
    .items(items)
    .bind(&s.menu, |app: &mut App| &mut app.collaborator.menu)
    .build(cx)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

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
        use weft::Runtime;

        use crate::backend::workspace_catalog::create_workspace_dir;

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
        };
        save_json(&store, SETTINGS_KV, &custom).unwrap();
        assert_eq!(load_settings(&store), custom);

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

    #[test]
    fn identifier_generation_and_callback_attribution() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let created = generate_identifiers(&store, None, 3).unwrap();
        assert_eq!(created.len(), 3);
        assert_ne!(created[0].identifier, created[1].identifier);
        assert_ne!(created[1].identifier, created[2].identifier);

        let target_id = created[1].identifier.clone();
        store
            .record_oast_callback(&OastCallbackRecord {
                id: 0,
                token: target_id.clone(),
                label: String::new(),
                method: "GET".to_string(),
                path: format!("/cb/{target_id}/ping?a=1"),
                headers_json: r#"[["host","127.0.0.1:8799"]]"#.to_string(),
                body_preview: "hello".to_string(),
                remote_addr: "127.0.0.1:54321".to_string(),
                timestamp_ms: 1_700_000_000_000,
            })
            .unwrap();

        let snap = build_snapshot(&store, None, None, 50).unwrap();
        assert_eq!(snap.interactions.len(), 1);
        assert_eq!(
            snap.interactions[0].matched_identifier.as_deref(),
            Some(target_id.as_str())
        );
        let row = snap
            .identifiers
            .iter()
            .find(|r| r.identifier == target_id)
            .unwrap();
        assert_eq!(row.hits, 1);
        assert_eq!(row.last_hit_ms, Some(1_700_000_000_000));
        assert_eq!(
            callback_headers(&snap.interactions[0].record.headers_json),
            vec![("host".to_string(), "127.0.0.1:8799".to_string())]
        );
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

        let cleared = host.collaborator_clear_view().await.unwrap();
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
        }
    }

    #[test]
    fn type_filter_keeps_only_that_protocol_and_composes_with_search() {
        let hits = vec![
            hit(1, "", "/cb/abc"),
            hit(2, "dns", "abc.oast.test"),
            hit(3, "", "/cb/xyz"),
        ];
        let ids =
            |v: Vec<&CollaboratorInteraction>| v.iter().map(|h| h.record.id).collect::<Vec<_>>();
        let http = Kinds {
            http: true,
            dns: false,
        };
        let dns = Kinds {
            http: false,
            dns: true,
        };
        assert_eq!(ids(filter_interactions(&hits, "", Kinds::ALL)), [1, 2, 3]);
        assert_eq!(ids(filter_interactions(&hits, "", http)), [1, 3]);
        assert_eq!(ids(filter_interactions(&hits, "", dns)), [2]);
        assert_eq!(ids(filter_interactions(&hits, "abc", http)), [1]);
        let none = Kinds {
            http: false,
            dns: false,
        };
        assert!(filter_interactions(&hits, "", none).is_empty());
    }

    #[test]
    fn a_comment_is_one_trimmed_line_and_an_empty_one_removes_it() {
        let c = with_comment(BTreeMap::new(), 7, "  leaked\n\tvia  \u{7}img ");
        assert_eq!(c.get(&7).map(String::as_str), Some("leaked via img"));
        let long = "x".repeat(MAX_COMMENT_CHARS + 20);
        assert_eq!(
            with_comment(c.clone(), 8, &long)[&8].chars().count(),
            MAX_COMMENT_CHARS
        );
        assert!(with_comment(c, 7, "   ").is_empty());
    }
}
