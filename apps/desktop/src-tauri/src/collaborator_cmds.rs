//! Collaborator: listener settings, payload identifiers and recorded interactions for Penta's own
//! HTTP and DNS callback catchers (`penta_proxy::oast`, `penta_proxy::oast_dns`). Callbacks are
//! stored in the workspace `oast_callbacks` table and attributed to generated identifiers when
//! listed; a DNS payload is `<identifier>.<zone>`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use penta_core::{OastCallbackRecord, WorkspaceStore};
use penta_proxy::oast_dns::{
    RunningDnsCatcher, default_answer_ip, normalize_dns_zone, start_dns_catcher,
};
use penta_proxy::{
    RunningOastCatcher, attribute_oast_callback, generate_oast_identifier, reachable_callback_addr,
    start_oast_catcher,
};
use serde::{Deserialize, Serialize};

use crate::{DesktopState, now_ms};

const SETTINGS_KV: &str = "collaborator_settings";
const IDENTIFIERS_KV: &str = "collaborator_identifiers";
/// Generated identifiers kept; the oldest are dropped past this.
const MAX_IDENTIFIERS: usize = 500;
const MAX_GENERATE_PER_CALL: usize = 100;
const MAX_INTERACTIONS: usize = 1_000;
/// Newest callbacks scanned when counting hits per identifier (the store's query cap).
const HIT_COUNT_WINDOW: usize = 10_000;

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
    /// Zone the DNS catcher answers for; payload hosts are `<identifier>.<zone>`. Empty: no DNS
    /// payloads.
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

#[derive(Debug, Serialize)]
pub struct DnsCatcherStatus {
    pub listen_addr: String,
    pub zone: String,
    pub hits_total: u64,
    pub network_exposed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GeneratedIdentifier {
    identifier: String,
    created_at_ms: i64,
}

#[derive(Debug, Serialize)]
pub struct CollaboratorStatus {
    pub running: bool,
    pub listen_addr: Option<String>,
    /// Address remote hosts use when the listener is bound to all interfaces.
    pub reachable_addr: Option<String>,
    pub network_exposed: bool,
    pub hits_total: u64,
    pub settings: CollaboratorSettings,
    /// Payload URLs are `<payload_base>/<identifier>`.
    pub payload_base: String,
    /// The DNS catcher, when running.
    pub dns: Option<DnsCatcherStatus>,
}

#[derive(Debug, Serialize)]
pub struct CollaboratorPayload {
    pub identifier: String,
    pub url: String,
    /// `<identifier>.<zone>` when a DNS zone is configured.
    pub dns_host: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Debug, Serialize)]
pub struct CollaboratorIdentifierRow {
    pub identifier: String,
    pub url: String,
    pub dns_host: Option<String>,
    pub created_at_ms: i64,
    pub hits: usize,
    pub last_hit_ms: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct CollaboratorInteraction {
    #[serde(flatten)]
    pub record: OastCallbackRecord,
    pub matched_identifier: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CollaboratorSnapshot {
    pub status: CollaboratorStatus,
    pub identifiers: Vec<CollaboratorIdentifierRow>,
    /// Newest first, excluding those hidden by "Clear view".
    pub interactions: Vec<CollaboratorInteraction>,
}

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
fn normalize_public_base(input: &str) -> Result<String, String> {
    let value = input.trim().trim_end_matches('/');
    if value.is_empty() {
        return Ok(String::new());
    }
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .ok_or("Public base URL must start with http:// or https://")?;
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

fn listen_socket(settings: &CollaboratorSettings) -> Result<SocketAddr, String> {
    let ip: IpAddr = settings
        .bind_address
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .map_err(|_| format!("'{}' is not an IP address", settings.bind_address))?;
    if settings.port == 0 {
        return Err("Port must be from 1 to 65535".to_string());
    }
    Ok(SocketAddr::new(ip, settings.port))
}

/// `<base>/cb`, where base is the public override, else the running listener, else the
/// configured address (what the listener will use once started).
fn payload_base(settings: &CollaboratorSettings, catcher: Option<&RunningOastCatcher>) -> String {
    if !settings.public_base_url.is_empty() {
        return format!("{}/cb", settings.public_base_url);
    }
    if let Some(catcher) = catcher {
        return catcher.callback_base();
    }
    listen_socket(settings).map_or_else(
        |_| format!("http://{}:{}/cb", settings.bind_address, settings.port),
        |addr| format!("http://{}/cb", reachable_callback_addr(addr)),
    )
}

/// Payload host for `identifier` under the configured DNS zone.
fn dns_host(settings: &CollaboratorSettings, identifier: &str) -> Option<String> {
    (!settings.dns_zone.is_empty()).then(|| format!("{identifier}.{}", settings.dns_zone))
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

/// Effective callback base for out-of-band probes, `<base>/cb` (append `/<token>`): the public
/// override when set, otherwise the running listener's reachable address. `None` when the
/// listener is not running, since nothing would record the callbacks.
pub(crate) async fn collaborator_callback_base(state: &DesktopState) -> Option<String> {
    let guard = state.active_oast.lock().await;
    let catcher = guard.as_ref()?;
    Some(payload_base(&load_settings(&state.store), Some(catcher)))
}

/// Zone of the running DNS catcher, for out-of-band probes that use DNS lookups.
pub(crate) async fn collaborator_dns_zone(state: &DesktopState) -> Option<String> {
    state
        .active_oast_dns
        .lock()
        .await
        .as_ref()
        .map(|d| d.zone.clone())
}

fn snapshot(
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

fn generate(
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

#[tauri::command]
pub async fn collaborator_status(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<CollaboratorStatus, String> {
    current_status(&state).await
}

async fn current_status(state: &DesktopState) -> Result<CollaboratorStatus, String> {
    let http = state.active_oast.lock().await;
    let dns = state.active_oast_dns.lock().await;
    Ok(status_of(&state.store, http.as_ref(), dns.as_ref()))
}

/// (Re)start the listener on `bind_address:port`. A non-loopback address needs
/// `allow_network`, which the UI sets only after the operator confirms.
#[tauri::command]
pub async fn collaborator_start(
    state: tauri::State<'_, Arc<DesktopState>>,
    bind_address: String,
    port: u16,
    allow_network: bool,
    public_base_url: String,
) -> Result<CollaboratorStatus, String> {
    let mut settings = load_settings(&state.store);
    settings.bind_address = bind_address.trim().to_string();
    settings.port = port;
    settings.public_base_url = normalize_public_base(&public_base_url)?;
    let addr = listen_socket(&settings)?;
    let mut guard = state.active_oast.lock().await;
    if let Some(mut previous) = guard.take() {
        previous.shutdown();
    }
    let catcher = start_oast_catcher(
        &addr.to_string(),
        allow_network,
        state.store.clone(),
        state.bus.clone(),
        None,
        None,
    )
    .await?;
    save_json(&state.store, SETTINGS_KV, &settings)?;
    *guard = Some(catcher);
    drop(guard);
    current_status(&state).await
}

#[tauri::command]
pub async fn collaborator_stop(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<CollaboratorStatus, String> {
    let mut guard = state.active_oast.lock().await;
    if let Some(mut catcher) = guard.take() {
        catcher.shutdown();
    }
    drop(guard);
    current_status(&state).await
}

/// (Re)start the DNS catcher for `zone` on UDP `bind_address:port`. A non-loopback address
/// needs `allow_network`. To receive lookups from the internet, the zone's NS record must point
/// at this host and the catcher must listen on port 53.
#[tauri::command]
pub async fn collaborator_dns_start(
    state: tauri::State<'_, Arc<DesktopState>>,
    bind_address: String,
    port: u16,
    zone: String,
    answer_ip: String,
    allow_network: bool,
) -> Result<CollaboratorStatus, String> {
    let mut settings = load_settings(&state.store);
    settings.dns_bind_address = bind_address.trim().to_string();
    settings.dns_port = port;
    settings.dns_zone = normalize_dns_zone(&zone)?;
    settings.dns_answer_ip = answer_ip.trim().to_string();
    let addr = listen_socket(&CollaboratorSettings {
        bind_address: settings.dns_bind_address.clone(),
        port,
        ..CollaboratorSettings::default()
    })?;
    let answer = if settings.dns_answer_ip.is_empty() {
        default_answer_ip(addr.ip())
    } else {
        settings
            .dns_answer_ip
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("'{}' is not an IPv4 address", settings.dns_answer_ip))?
    };
    let mut guard = state.active_oast_dns.lock().await;
    if let Some(mut previous) = guard.take() {
        previous.shutdown();
    }
    let catcher = start_dns_catcher(
        &addr.to_string(),
        allow_network,
        &settings.dns_zone,
        answer,
        state.store.clone(),
        state.bus.clone(),
    )
    .await?;
    save_json(&state.store, SETTINGS_KV, &settings)?;
    *guard = Some(catcher);
    drop(guard);
    current_status(&state).await
}

#[tauri::command]
pub async fn collaborator_dns_stop(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<CollaboratorStatus, String> {
    if let Some(mut catcher) = state.active_oast_dns.lock().await.take() {
        catcher.shutdown();
    }
    current_status(&state).await
}

/// Change the public base URL without restarting the listener.
#[tauri::command]
pub async fn collaborator_set_public_base(
    state: tauri::State<'_, Arc<DesktopState>>,
    public_base_url: String,
) -> Result<CollaboratorStatus, String> {
    let mut settings = load_settings(&state.store);
    settings.public_base_url = normalize_public_base(&public_base_url)?;
    save_json(&state.store, SETTINGS_KV, &settings)?;
    current_status(&state).await
}

#[tauri::command]
pub async fn collaborator_generate(
    state: tauri::State<'_, Arc<DesktopState>>,
    count: usize,
) -> Result<Vec<CollaboratorPayload>, String> {
    let guard = state.active_oast.lock().await;
    generate(&state.store, guard.as_ref(), count)
}

#[tauri::command]
pub async fn collaborator_poll(
    state: tauri::State<'_, Arc<DesktopState>>,
    limit: usize,
) -> Result<CollaboratorSnapshot, String> {
    let http = state.active_oast.lock().await;
    let dns = state.active_oast_dns.lock().await;
    snapshot(&state.store, http.as_ref(), dns.as_ref(), limit)
}

/// Hide every interaction recorded so far; the records stay in the workspace.
#[tauri::command]
pub fn collaborator_clear_view(state: tauri::State<'_, Arc<DesktopState>>) -> Result<(), String> {
    let newest = state
        .store
        .list_oast_callbacks(1)
        .map_err(|e| e.to_string())?
        .first()
        .map_or(0, |r| r.id);
    let mut settings = load_settings(&state.store);
    settings.cleared_through_id = newest;
    save_json(&state.store, SETTINGS_KV, &settings)
}

#[tauri::command]
pub fn collaborator_forget_identifiers(
    state: tauri::State<'_, Arc<DesktopState>>,
) -> Result<(), String> {
    save_json(
        &state.store,
        IDENTIFIERS_KV,
        &Vec::<GeneratedIdentifier>::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::EventBus;

    #[test]
    fn public_base_is_normalized_or_rejected() {
        assert_eq!(normalize_public_base("  ").as_deref(), Ok(""));
        assert_eq!(
            normalize_public_base(" https://cb.example.test/ ").as_deref(),
            Ok("https://cb.example.test")
        );
        assert!(normalize_public_base("cb.example.test").is_err());
        assert!(normalize_public_base("https://user@cb.example.test").is_err());
        assert!(normalize_public_base("https://cb.example.test/?x=1").is_err());
    }

    #[tokio::test]
    async fn payloads_use_public_base_and_hits_are_counted_per_identifier()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let mut catcher = start_oast_catcher(
            "127.0.0.1:0",
            false,
            store.clone(),
            EventBus::new(),
            None,
            None,
        )
        .await?;
        let payloads = generate(&store, Some(&catcher), 2)?;
        assert_eq!(payloads.len(), 2);
        assert_eq!(
            payloads[0].url,
            format!("{}/{}", catcher.callback_base(), payloads[0].identifier)
        );

        http_get(&payloads[1].url).await?;
        save_json(
            &store,
            SETTINGS_KV,
            &CollaboratorSettings {
                public_base_url: "https://cb.example.test".to_string(),
                ..CollaboratorSettings::default()
            },
        )?;
        let snap = snapshot(&store, Some(&catcher), None, 50)?;
        assert_eq!(snap.status.payload_base, "https://cb.example.test/cb");
        let row = |id: &str| snap.identifiers.iter().find(|r| r.identifier == id);
        assert_eq!(row(&payloads[1].identifier).map(|r| r.hits), Some(1));
        assert_eq!(row(&payloads[0].identifier).map(|r| r.hits), Some(0));
        assert_eq!(snap.interactions.len(), 1);
        assert_eq!(
            snap.interactions[0].matched_identifier.as_deref(),
            Some(payloads[1].identifier.as_str())
        );
        catcher.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn dns_lookups_of_generated_hosts_are_attributed()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        save_json(
            &store,
            SETTINGS_KV,
            &CollaboratorSettings {
                dns_zone: "oast.example.test".to_string(),
                ..CollaboratorSettings::default()
            },
        )?;
        let dns = start_dns_catcher(
            "127.0.0.1:0",
            false,
            "oast.example.test",
            Ipv4Addr::LOCALHOST,
            store.clone(),
            EventBus::new(),
        )
        .await?;
        let payloads = generate(&store, None, 1)?;
        let host = payloads[0].dns_host.clone().ok_or("no dns host")?;
        assert_eq!(
            host,
            format!("{}.oast.example.test", payloads[0].identifier)
        );

        let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in host.split('.') {
            query.push(u8::try_from(label.len())?);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        sock.send_to(&query, dns.listen_addr).await?;
        let mut buf = [0_u8; 512];
        sock.recv(&mut buf).await?;

        let snap = snapshot(&store, None, Some(&dns), 50)?;
        assert_eq!(snap.identifiers[0].hits, 1);
        assert_eq!(
            snap.interactions[0].matched_identifier.as_deref(),
            Some(payloads[0].identifier.as_str())
        );
        assert_eq!(
            snap.status.dns.as_ref().map(|d| d.zone.as_str()),
            Some("oast.example.test")
        );
        Ok(())
    }

    /// Minimal HTTP/1.1 GET so the test does not need an HTTP client dependency.
    async fn http_get(url: &str) -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rest = url.strip_prefix("http://").ok_or("not http")?;
        let (authority, path) = rest.split_once('/').ok_or("no path")?;
        let mut stream = tokio::net::TcpStream::connect(authority).await?;
        stream
            .write_all(
                format!("GET /{path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        Ok(())
    }
}
