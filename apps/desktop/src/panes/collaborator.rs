//! Collaborator (OAST) pane: built-in HTTP and DNS callback catchers (`penta_proxy::oast`,
//! `penta_proxy::oast_dns`), unique payload identifier generation, live interaction attribution,
//! and headers/body detail inspection.

use std::collections::HashMap;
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
use weft::kit::{Banner, CodeEditor, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, Family, Role, TextAlign, col, el, row, wrap_row};

use crate::App;
use crate::host::Host;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, grid, space, text as role};

const SETTINGS_KV: &str = "collaborator_settings";
const IDENTIFIERS_KV: &str = "collaborator_identifiers";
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

fn filter_interactions<'a>(
    interactions: &'a [CollaboratorInteraction],
    query: &str,
) -> Vec<&'a CollaboratorInteraction> {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return interactions.iter().collect();
    }
    interactions
        .iter()
        .filter(|item| {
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
    Ok(CollaboratorSnapshot {
        status,
        identifiers,
        interactions,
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
    if !is_oast_event(ev) {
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
                    let count = snap.interactions.len();
                    app.collaborator.apply_snapshot(snap, sync_form);
                    if announce {
                        app.toast(
                            Tone::Neutral,
                            format!("Polled Collaborator ({count} interaction(s))."),
                        );
                    }
                }
                Err(e) => app.toast(Tone::Danger, format!("Collaborator poll failed: {e}")),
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

fn tag_w(cx: &Cx, label: &str) -> f32 {
    let tk = Tokens::of(cx.theme());
    ui::text_w(tk.text.label.size, label) + space::LG
}

fn top_toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let s = &app.collaborator;
    let status = s.snapshot.as_ref().map(|sn| &sn.status);
    let http_running = status.is_some_and(|st| st.running);
    let dns_running = status.and_then(|st| st.dns.as_ref()).is_some();
    let net_exposed = status
        .is_some_and(|st| st.network_exposed || st.dns.as_ref().is_some_and(|d| d.network_exposed));
    let has_ids = s
        .snapshot
        .as_ref()
        .is_some_and(|sn| !sn.identifiers.is_empty());

    let http_label = if http_running {
        "HTTP running"
    } else {
        "HTTP stopped"
    };
    let dns_label = if dns_running {
        "DNS running"
    } else {
        "DNS stopped"
    };

    let mut tb = ui::toolbar("collaborator-toolbar", width)
        .start(Item::new(
            ui::tag(
                cx,
                http_label,
                if http_running {
                    Tone::Success
                } else {
                    Tone::Neutral
                },
            ),
            tag_w(cx, http_label),
        ))
        .start(Item::new(
            ui::tag(
                cx,
                dns_label,
                if dns_running {
                    Tone::Success
                } else {
                    Tone::Neutral
                },
            ),
            tag_w(cx, dns_label),
        ));

    if net_exposed {
        tb = tb.start(Item::new(
            ui::tag(cx, "Network exposed", Tone::Warning),
            tag_w(cx, "Network exposed"),
        ));
    }

    let poll_btn = ui::button(cx, "collaborator-poll", "Poll Now", Kind::Quiet)
        .icon(Builtin::Refresh)
        .disabled(s.busy)
        .on_press(|app: &mut App, _| poll(app, false, true))
        .build(cx);

    let clear_btn = ui::button(cx, "collaborator-clear", "Clear View", Kind::Ghost)
        .disabled(s.busy)
        .on_press(|app: &mut App, _| clear_view(app))
        .build(cx);

    let forget_btn = ui::button(cx, "collaborator-forget", "Forget Identifiers", Kind::Ghost)
        .disabled(s.busy || !has_ids)
        .on_press(|app: &mut App, _| forget_identifiers(app))
        .build(cx);

    tb = tb
        .end(Item::new(poll_btn, btn_w(cx, "Poll Now", true)).fold(
            2,
            MenuOption::new("Poll Now").on_press(|app: &mut App, _| poll(app, false, true)),
        ))
        .end(Item::new(clear_btn, btn_w(cx, "Clear View", false)).fold(
            1,
            MenuOption::new("Clear View").on_press(|app: &mut App, _| clear_view(app)),
        ))
        .end(
            Item::new(forget_btn, btn_w(cx, "Forget Identifiers", false)).fold(
                0,
                MenuOption::new("Forget Identifiers")
                    .disabled(!has_ids)
                    .on_press(|app: &mut App, _| forget_identifiers(app)),
            ),
        );

    tb.build(app, cx)
}

fn catchers_section(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.collaborator;
    let status = s.snapshot.as_ref().map(|sn| &sn.status);
    let http_running = status.is_some_and(|st| st.running);
    let dns_status = status.and_then(|st| st.dns.as_ref());

    let http_summary = match status {
        Some(st) if st.running => format!(
            "{} · {} hit(s) since start",
            st.listen_addr.as_deref().unwrap_or(""),
            st.hits_total
        ),
        _ => "Not listening".to_string(),
    };

    let dns_summary = match dns_status {
        Some(d) => format!(
            "{} · zone {} · {} lookup(s)",
            d.listen_addr, d.zone, d.hits_total
        ),
        None => "Not listening".to_string(),
    };

    let mut http_controls = wrap_row()
        .key("collaborator-http-controls")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::labeled_field(
            cx,
            "Bind",
            ui::field(
                cx,
                "collaborator-http-bind",
                "HTTP bind address",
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
        .child(ui::labeled_field(
            cx,
            "Port",
            ui::field(cx, "collaborator-http-port", "HTTP port", &s.port_text)
                .placeholder("8799")
                .on_change(|app: &mut App, _, v: String| {
                    app.collaborator.port_text = v.trim().to_string();
                })
                .build(cx)
                .w(84.0),
        ))
        .child(
            ui::chip_toggle(
                cx,
                "collaborator-http-net",
                "Allow network",
                s.allow_network,
            )
            .on_change(|app: &mut App, _, on| {
                app.collaborator.allow_network = on;
                if on {
                    app.collaborator.confirm_network = false;
                }
            })
            .build(cx),
        )
        .child(
            ui::button(
                cx,
                "collaborator-http-start",
                if http_running {
                    "Restart HTTP"
                } else {
                    "Start HTTP"
                },
                Kind::Quiet,
            )
            .disabled(s.busy)
            .on_press(|app: &mut App, _| start_http(app, false))
            .build(cx),
        );

    if http_running {
        http_controls = http_controls.child(
            ui::button(cx, "collaborator-http-stop", "Stop HTTP", Kind::Danger)
                .disabled(s.busy)
                .on_press(|app: &mut App, _| stop_http(app))
                .build(cx),
        );
    }

    let public_base_row = wrap_row()
        .key("collaborator-public-base-row")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::labeled_field(
                cx,
                "Public base",
                ui::field(
                    cx,
                    "collaborator-public-base",
                    "Public base URL",
                    &s.public_base,
                )
                .placeholder("https://callbacks.example.test")
                .on_change(|app: &mut App, _, v: String| {
                    app.collaborator.public_base = v;
                })
                .build(cx)
                .w(0.0)
                .min_w(220.0)
                .grow(1.0),
            )
            .w(360.0)
            .min_w(300.0)
            .grow(1.0),
        )
        .child(
            ui::button(cx, "collaborator-save-base", "Save Base", Kind::Quiet)
                .disabled(s.busy)
                .on_press(|app: &mut App, _| save_public_base(app))
                .build(cx),
        );

    let payload_base_line = status.map_or_else(
        || "Payload base: —".to_string(),
        |st| format!("Payload base: {}/", st.payload_base),
    );

    let mut dns_controls = wrap_row()
        .key("collaborator-dns-controls")
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            ui::labeled_field(
                cx,
                "Zone",
                ui::field(cx, "collaborator-dns-zone", "DNS zone", &s.dns_zone)
                    .placeholder("oast.example.com")
                    .on_change(|app: &mut App, _, v: String| {
                        app.collaborator.dns_zone = v.trim().to_string();
                    })
                    .build(cx)
                    .w(0.0)
                    .min_w(150.0)
                    .grow(1.0),
            )
            .w(220.0)
            .min_w(196.0)
            .grow(1.0),
        )
        .child(ui::labeled_field(
            cx,
            "Bind",
            ui::field(cx, "collaborator-dns-bind", "DNS bind address", &s.dns_bind)
                .placeholder("127.0.0.1")
                .on_change(|app: &mut App, _, v: String| {
                    app.collaborator.confirm_dns_network = false;
                    app.collaborator.dns_bind = v.trim().to_string();
                })
                .build(cx)
                .w(130.0),
        ))
        .child(ui::labeled_field(
            cx,
            "Port",
            ui::field(cx, "collaborator-dns-port", "DNS port", &s.dns_port_text)
                .placeholder("8853")
                .on_change(|app: &mut App, _, v: String| {
                    app.collaborator.dns_port_text = v.trim().to_string();
                })
                .build(cx)
                .w(84.0),
        ))
        .child(ui::labeled_field(
            cx,
            "Answer IP",
            ui::field(
                cx,
                "collaborator-dns-answer",
                "DNS answer IP",
                &s.dns_answer_ip,
            )
            .placeholder("auto")
            .on_change(|app: &mut App, _, v: String| {
                app.collaborator.dns_answer_ip = v.trim().to_string();
            })
            .build(cx)
            .w(120.0),
        ))
        .child(
            ui::chip_toggle(
                cx,
                "collaborator-dns-net",
                "Allow network",
                s.allow_dns_network,
            )
            .on_change(|app: &mut App, _, on| {
                app.collaborator.allow_dns_network = on;
                if on {
                    app.collaborator.confirm_dns_network = false;
                }
            })
            .build(cx),
        )
        .child(
            ui::button(
                cx,
                "collaborator-dns-start",
                if dns_status.is_some() {
                    "Restart DNS"
                } else {
                    "Start DNS"
                },
                Kind::Quiet,
            )
            .disabled(s.busy)
            .on_press(|app: &mut App, _| start_dns(app, false))
            .build(cx),
        );

    if dns_status.is_some() {
        dns_controls = dns_controls.child(
            ui::button(cx, "collaborator-dns-stop", "Stop DNS", Kind::Danger)
                .disabled(s.busy)
                .on_press(|app: &mut App, _| stop_dns(app))
                .build(cx),
        );
    }

    let mut body = col()
        .key("collaborator-catchers-body")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            col()
                .w_full()
                .gap(space::SM)
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(role::body_strong(t, "HTTP Catcher"))
                        .child(
                            role::data_muted(t, http_summary.clone())
                                .min_w(0.0)
                                .grow(1.0)
                                .tooltip(http_summary),
                        ),
                )
                .child(http_controls)
                .child(public_base_row)
                .child(
                    role::data_muted(t, payload_base_line.clone())
                        .min_w(0.0)
                        .tooltip(payload_base_line),
                ),
        );

    if s.confirm_network {
        body = body.child(
            col()
                .w_full()
                .gap(space::SM)
                .child(
                    Banner::callout(
                        "collaborator-confirm-http-net",
                        Tone::Warning,
                        format!(
                            "Any host that can reach {}:{} can write interaction records into this workspace. Only expose this listener for authorized tests.",
                            s.bind_address, s.port_text
                        ),
                    )
                    .title("Expose HTTP catcher to the network?")
                    .build(cx),
                )
                .child(ui::controls(
                    cx,
                    [
                        ui::button(
                            cx,
                            "collaborator-confirm-http-allow",
                            "Allow Network Access",
                            Kind::Danger,
                        )
                        .on_press(|app: &mut App, _| {
                            app.collaborator.allow_network = true;
                            start_http(app, true);
                        })
                        .build(cx),
                        ui::button(
                            cx,
                            "collaborator-confirm-http-cancel",
                            "Cancel",
                            Kind::Ghost,
                        )
                        .on_press(|app: &mut App, _| app.collaborator.confirm_network = false)
                        .build(cx),
                    ],
                )),
        );
    }

    if let Some(exposed) = status.and_then(network_callback_url) {
        body = body.child(
            Banner::callout(
                "collaborator-exposed-banner",
                Tone::Warning,
                format!("Remote targets can call {exposed}<identifier>"),
            )
            .title("Reachable from the network")
            .build(cx),
        );
    }

    body = body.child(ui::divider(t)).child(
        col()
            .w_full()
            .gap(space::SM)
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(role::body_strong(t, "DNS Catcher"))
                    .child(
                        role::data_muted(t, dns_summary.clone())
                            .min_w(0.0)
                            .grow(1.0)
                            .tooltip(dns_summary),
                    ),
            )
            .child(dns_controls)
            .child(
                role::body(
                    t,
                    "Answers lookups for <identifier>.<zone>. Loopback on port 8853 is for local testing; internet lookups require delegating the zone (NS) to UDP port 53.",
                )
                .color(t.colors.text_muted),
            ),
    );

    if s.confirm_dns_network {
        body = body.child(
            col()
                .w_full()
                .gap(space::SM)
                .child(
                    Banner::callout(
                        "collaborator-confirm-dns-net",
                        Tone::Warning,
                        format!(
                            "Any host that can reach {}:{} over UDP can write DNS interaction records into this workspace.",
                            s.dns_bind, s.dns_port_text
                        ),
                    )
                    .title("Expose DNS catcher to the network?")
                    .build(cx),
                )
                .child(ui::controls(
                    cx,
                    [
                        ui::button(
                            cx,
                            "collaborator-confirm-dns-allow",
                            "Allow Network Access",
                            Kind::Danger,
                        )
                        .on_press(|app: &mut App, _| {
                            app.collaborator.allow_dns_network = true;
                            start_dns(app, true);
                        })
                        .build(cx),
                        ui::button(
                            cx,
                            "collaborator-confirm-dns-cancel",
                            "Cancel",
                            Kind::Ghost,
                        )
                        .on_press(|app: &mut App, _| app.collaborator.confirm_dns_network = false)
                        .build(cx),
                    ],
                )),
        );
    }

    col()
        .key("collaborator-catchers")
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "collaborator-catchers-head",
            "Listeners",
            [],
        ))
        .child(body)
}

fn payloads_section(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.collaborator;
    let has_dns_zone = s
        .snapshot
        .as_ref()
        .is_some_and(|sn| !sn.status.settings.dns_zone.is_empty());
    let identifiers = s
        .snapshot
        .as_ref()
        .map_or(&[][..], |sn| sn.identifiers.as_slice());

    let mut gen_row = wrap_row()
        .key("collaborator-gen-controls")
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::labeled_field(
            cx,
            "Count",
            ui::field(
                cx,
                "collaborator-gen-count",
                "Payload count (1..100)",
                &s.count_text,
            )
            .placeholder("1")
            .on_change(|app: &mut App, _, v: String| {
                app.collaborator.count_text = v.trim().to_string();
            })
            .build(cx)
            .w(72.0),
        ))
        .child(
            ui::button(
                cx,
                "collaborator-gen-btn",
                "Generate Payloads",
                Kind::Primary,
            )
            .icon(Builtin::Plus)
            .disabled(s.busy)
            .on_press(|app: &mut App, _| generate_payloads(app, false))
            .build(cx),
        );

    if has_dns_zone {
        gen_row = gen_row.child(
            ui::button(
                cx,
                "collaborator-gen-dns-btn",
                "Generate & Copy DNS",
                Kind::Quiet,
            )
            .disabled(s.busy)
            .on_press(|app: &mut App, _| generate_payloads(app, true))
            .build(cx),
        );
    }

    let mut section = col()
        .key("collaborator-payloads")
        .w_full()
        .shrink(0.0)
        .child(ui::section_header(
            cx,
            "collaborator-payloads-head",
            "Payload Generator",
            [ui::tag(
                cx,
                format!("{} tracked", identifiers.len()),
                Tone::Neutral,
            )],
        ))
        .child(gen_row);

    if identifiers.is_empty() {
        return section.child(
            row().w_full().pad_xy(tk.inset, space::SM).child(
                role::body(
                    t,
                    "Generate unique payload identifiers to embed in requests; incoming callbacks are attributed here.",
                )
                .color(t.colors.text_muted),
            ),
        );
    }

    let ink = grid::Ink::of(t);
    let compact = size == Size::Compact;

    let mut head = row()
        .key("collaborator-id-head")
        .role(Role::Row)
        .w_full()
        .h(tk.row_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::label(t, "Identifier")
                .w(0.0)
                .grow(if compact { 2.0 } else { 1.6 })
                .min_w(0.0),
        );
    if !compact {
        head = head.child(role::label(t, "DNS host").w(0.0).grow(2.0).min_w(0.0));
    }
    head = head
        .child(
            role::label(t, "Hits")
                .w(56.0)
                .shrink(0.0)
                .text_align(TextAlign::End),
        )
        .child(role::label(t, "Last hit").w(76.0).shrink(0.0))
        .child(
            role::label(t, "Copy")
                .w(if has_dns_zone { 180.0 } else { 104.0 })
                .shrink(0.0)
                .text_align(TextAlign::End),
        );

    let mut rows_col = col()
        .key("collaborator-id-rows")
        .w_full()
        .max_h(210.0)
        .scroll_y();

    for (idx, item) in identifiers.iter().enumerate() {
        let url = item.url.clone();
        let dns = item.dns_host.clone();
        let id_str = item.identifier.clone();
        let last_hit = item
            .last_hit_ms
            .map_or_else(|| "—".to_string(), format_time);

        let mut actions = row().gap(space::XS).align(Align::Center).shrink(0.0).child(
            ui::button(
                cx,
                &format!("collaborator-copy-url-{idx}"),
                "Copy URL",
                Kind::Ghost,
            )
            .on_press(move |app: &mut App, act| {
                copy_text(app, act, url.clone(), "HTTP payload URL")
            })
            .build(cx),
        );
        if let Some(dns_val) = dns.clone() {
            actions = actions.child(
                ui::button(
                    cx,
                    &format!("collaborator-copy-dns-{idx}"),
                    "Copy DNS",
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, act| {
                    copy_text(app, act, dns_val.clone(), "DNS payload hostname")
                })
                .build(cx),
            );
        }

        let mut r = row()
            .key(format!("collaborator-id-row-{idx}"))
            .role(Role::Row)
            .w_full()
            .h(tk.control_h + space::XS)
            .pad_xy(tk.inset, 0.0)
            .gap(tk.gap)
            .align(Align::Center)
            .hover_fill(ink.hover)
            .child(
                role::data(t, id_str.clone())
                    .w(0.0)
                    .grow(if compact { 2.0 } else { 1.6 })
                    .min_w(0.0)
                    .tooltip(item.url.clone()),
            );

        if !compact {
            let dns_text = dns.clone().unwrap_or_else(|| "—".to_string());
            r = r.child(
                role::data_muted(t, dns_text.clone())
                    .w(0.0)
                    .grow(2.0)
                    .min_w(0.0)
                    .tooltip(dns_text),
            );
        }

        let hit_el = if item.hits > 0 {
            row()
                .w(56.0)
                .shrink(0.0)
                .align(Align::Center)
                .child(el().grow(1.0))
                .child(ui::tag(cx, item.hits.to_string(), Tone::Success))
        } else {
            role::figure(t, "0")
                .color(t.colors.text_muted)
                .w(56.0)
                .shrink(0.0)
        };

        r = r
            .child(hit_el)
            .child(role::data_muted(t, last_hit).w(76.0).shrink(0.0))
            .child(actions);

        rows_col = rows_col.child(r).child(ui::divider(t));
    }

    section = section
        .child(ui::divider(t))
        .child(head)
        .child(ui::divider(t))
        .child(rows_col);
    section
}

fn interactions_section(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.collaborator;
    let all_interactions = s
        .snapshot
        .as_ref()
        .map_or(&[][..], |sn| sn.interactions.as_slice());
    let visible = filter_interactions(all_interactions, &s.filter);
    let selected = s
        .selected_interaction_id
        .and_then(|id| visible.iter().copied().find(|i| i.record.id == id))
        .or_else(|| visible.first().copied());

    let filter_field = ui::field(cx, "collaborator-filter", "Filter interactions", &s.filter)
        .placeholder("Filter identifier, path, IP…")
        .on_change(|app: &mut App, _, v: String| app.collaborator.filter = v)
        .build(cx)
        .w(if size == Size::Compact { 200.0 } else { 260.0 });

    let header = ui::section_header(
        cx,
        "collaborator-interactions-head",
        "Live Interactions",
        [
            ui::tag(cx, format!("{} shown", visible.len()), Tone::Neutral),
            filter_field,
        ],
    );

    if visible.is_empty() {
        let running = s
            .snapshot
            .as_ref()
            .is_some_and(|sn| sn.status.running || sn.status.dns.is_some());
        let msg = if !s.filter.trim().is_empty() {
            "No interactions match the current filter."
        } else if running {
            "Waiting for callbacks. Requests to a payload URL and lookups of a payload hostname will appear here live."
        } else {
            "Start the HTTP or DNS catcher above, generate a payload, and inject it into a target request."
        };
        return col()
            .key("collaborator-interactions")
            .w_full()
            .grow(1.0)
            .child(header)
            .child(ui::empty_state(
                cx,
                "collaborator-interactions-empty",
                "No interactions recorded",
                Some(msg),
                None,
            ));
    }

    let ink = grid::Ink::of(t);
    let compact = size == Size::Compact;
    // The method column is as wide as its head, which is its longest word.
    let method_w = ui::text_w(tk.text.label.size, "Protocol / Method").ceil();

    let mut head = row()
        .key("collaborator-hit-head")
        .role(Role::Row)
        .w_full()
        .h(tk.row_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(role::label(t, "Time").w(72.0).shrink(0.0))
        .child(role::label(t, "Identifier").w(0.0).grow(1.4).min_w(0.0))
        .child(role::label(t, "Protocol / Method").w(method_w).shrink(0.0))
        .child(role::label(t, "Path / Query").w(0.0).grow(2.2).min_w(0.0));
    if !compact {
        head = head.child(role::label(t, "Client IP").w(140.0).shrink(0.0));
    }

    let mut list_col = col()
        .key("collaborator-hit-rows")
        .w_full()
        .max_h(240.0)
        .scroll_y();

    for hit in &visible {
        let id = hit.record.id;
        let is_selected = selected.is_some_and(|sel| sel.record.id == id);
        let time_s = format_time(hit.record.timestamp_ms);
        let id_cell = match &hit.matched_identifier {
            Some(matched) => row()
                .w(0.0)
                .grow(1.4)
                .min_w(0.0)
                .align(Align::Center)
                .tooltip(matched.clone())
                .child(ui::tag(cx, matched.clone(), Tone::Success)),
            None => role::data_muted(t, hit.record.token.clone())
                .w(0.0)
                .grow(1.4)
                .min_w(0.0)
                .tooltip(hit.record.token.clone()),
        };

        let method_el = if is_dns_interaction(hit) {
            row()
                .w(method_w)
                .shrink(0.0)
                .align(Align::Center)
                .child(ui::tag(cx, hit.record.method.clone(), Tone::Neutral))
        } else {
            role::method(t, &hit.record.method)
                .w(method_w)
                .shrink(0.0)
                .tooltip(hit.record.method.clone())
        };

        let mut r = row()
            .key(format!("collaborator-hit-row-{id}"))
            .role(Role::Row)
            .selected(is_selected)
            .w_full()
            .h(tk.row_h)
            .pad_xy(tk.inset, 0.0)
            .gap(tk.gap)
            .align(Align::Center)
            .hover_fill(if is_selected {
                ink.selection
            } else {
                ink.hover
            })
            .on_press(move |app: &mut App| app.collaborator.selected_interaction_id = Some(id))
            .child(role::data_muted(t, time_s).w(72.0).shrink(0.0))
            .child(id_cell)
            .child(method_el)
            .child(
                role::data(t, hit.record.path.clone())
                    .w(0.0)
                    .grow(2.2)
                    .min_w(0.0)
                    .tooltip(hit.record.path.clone()),
            );

        if is_selected {
            r = r.fill(ink.selection);
        }

        if !compact {
            r = r.child(
                role::data_muted(t, hit.record.remote_addr.clone())
                    .w(140.0)
                    .shrink(0.0)
                    .tooltip(hit.record.remote_addr.clone()),
            );
        }

        list_col = list_col.child(r).child(ui::divider(t));
    }

    let mut out = col()
        .key("collaborator-interactions")
        .w_full()
        .shrink(0.0)
        .child(header)
        .child(head)
        .child(ui::divider(t))
        .child(list_col);

    if let Some(hit) = selected {
        out = out.child(interaction_detail(cx, hit, size));
    }
    out
}

fn kv_row(cx: &Cx, key: &str, name: &str, value: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(key)
        .w_full()
        .pad_xy(tk.inset, space::XS)
        .gap(tk.gap)
        .align(Align::Center)
        .child(
            role::data_muted(t, name)
                .w(140.0)
                .shrink(0.0)
                .tooltip(name.to_string()),
        )
        .child(
            role::data(t, value)
                .w(0.0)
                .grow(1.0)
                .min_w(0.0)
                .tooltip(value.to_string()),
        )
}

fn interaction_detail(cx: &Cx, hit: &CollaboratorInteraction, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let title = format!("{} {}", hit.record.method, hit.record.path);

    let mut meta_parts = vec![
        format!("Time {}", format_time(hit.record.timestamp_ms)),
        format!("Source {}", hit.record.remote_addr),
    ];
    if let Some(id) = &hit.matched_identifier {
        meta_parts.push(format!("Payload {id}"));
    }
    if !hit.record.label.is_empty() && !is_dns_interaction(hit) {
        meta_parts.push(format!("Canary {}", hit.record.label));
    }
    let meta = meta_parts.join(" · ");

    let detail_head = ui::section_header(
        cx,
        "collaborator-detail-head",
        "Interaction Inspector",
        [ui::tag(
            cx,
            if is_dns_interaction(hit) {
                "DNS"
            } else {
                "HTTP"
            },
            Tone::Neutral,
        )],
    );

    if is_dns_interaction(hit) {
        let qtype = dns_query_type(hit);
        let mut details = col()
            .key("collaborator-dns-detail")
            .w_full()
            .child(kv_row(cx, "collaborator-dns-d-qtype", "Query type", &qtype))
            .child(ui::divider(t))
            .child(kv_row(
                cx,
                "collaborator-dns-d-name",
                "Queried name",
                &hit.record.path,
            ))
            .child(ui::divider(t))
            .child(kv_row(
                cx,
                "collaborator-dns-d-peer",
                "Resolver",
                &hit.record.remote_addr,
            ))
            .child(ui::divider(t))
            .child(kv_row(
                cx,
                "collaborator-dns-d-time",
                "Timestamp",
                &format_time(hit.record.timestamp_ms),
            ));
        if let Some(id) = &hit.matched_identifier {
            details = details.child(ui::divider(t)).child(kv_row(
                cx,
                "collaborator-dns-d-id",
                "Matched payload",
                id,
            ));
        }
        return col()
            .key("collaborator-detail")
            .w_full()
            .shrink(0.0)
            .child(detail_head)
            .child(details);
    }

    let headers = callback_headers(&hit.record.headers_json);
    let mut headers_col = col()
        .key("collaborator-http-headers")
        .w_full()
        .gap(space::XXS);
    if headers.is_empty() {
        headers_col = headers_col.child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .child(role::label(t, "No headers captured.")),
        );
    } else {
        for (i, (k, v)) in headers.iter().enumerate() {
            headers_col = headers_col
                .child(kv_row(cx, &format!("collaborator-hdr-{i}"), k, v))
                .child(ui::divider(t));
        }
    }

    let headers_panel = col()
        .key("collaborator-detail-headers-panel")
        .w_full()
        .child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .child(role::body_strong(t, "Headers")),
        )
        .child(ui::divider(t))
        .child(headers_col);

    let body_text = if hit.record.body_preview.is_empty() {
        "(empty body)".to_string()
    } else {
        role::sanitize_display(hit.record.body_preview.clone())
    };
    let body_panel = col()
        .key("collaborator-detail-body-panel")
        .w_full()
        .h(200.0)
        .child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .child(role::body_strong(t, "Body preview")),
        )
        .child(ui::divider(t))
        .child(ui::code_editor(
            cx,
            &format!("collaborator-body-{}", hit.record.id),
            CodeEditor::new(
                format!("collaborator-body-code-{}", hit.record.id),
                "Callback body preview",
                body_text,
            )
            .language("http")
            .read_only(true),
        ));

    let split = if size == Size::Compact {
        col()
            .w_full()
            .child(headers_panel)
            .child(ui::divider(t))
            .child(body_panel)
    } else {
        row()
            .w_full()
            .align(Align::Start)
            .child(col().w(0.0).grow(1.0).min_w(0.0).child(headers_panel))
            .child(ui::vdivider(t))
            .child(col().w(0.0).grow(1.0).min_w(0.0).child(body_panel))
    };

    col()
        .key("collaborator-detail")
        .w_full()
        .shrink(0.0)
        .child(detail_head)
        .child(
            col()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .gap(space::XXS)
                .child(
                    role::data(t, title.clone())
                        .weight(ui::tokens::SEMIBOLD)
                        .family(Family::Mono)
                        .min_w(0.0)
                        .tooltip(title),
                )
                .child(role::caption(t, meta.clone()).min_w(0.0).tooltip(meta)),
        )
        .child(ui::divider(t))
        .child(split)
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let width = app.pane_width(cx, Pane::Collaborator);
    let size = Size::of(width);

    col()
        .key("collaborator-pane")
        .w_full()
        .h_full()
        .child(top_toolbar(app, cx, width))
        .child(ui::divider(t))
        .child(
            col()
                .key("collaborator-scroll")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .scroll_y()
                .child(catchers_section(app, cx))
                .child(ui::divider(t))
                .child(payloads_section(app, cx, size))
                .child(ui::divider(t))
                .child(interactions_section(app, cx, size)),
        )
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
}
