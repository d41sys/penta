//! Alerts for new findings: where a workspace's channels are kept, and their delivery to Slack,
//! Discord, Telegram, DingTalk, Feishu/Lark, WeCom and webhooks of one's own (ARTEX `notify/`).
//!
//! A channel's address lets anyone who has it post there, so the channels are kept with the
//! other secrets, outside the workspace (see [`crate::secret_file`]). The store queues each new
//! finding while a channel is on; [`deliver_new_findings`] empties the queue. What may leave is
//! an [`AlertSnapshot`] and nothing else. An address is resolved once and pinned for each try,
//! private, link-local and metadata addresses are refused, and a redirect is not followed.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use domain::{
    AlertChannelConfig, AlertChannelKind, AlertDeliveryRecord, AlertOutcome, AlertSnapshot,
    FindingRecord, WorkspaceStore, finding_is_resolved, mask_alert_endpoint, render_alert_payload,
    severity_rank, should_dispatch_alert,
};
use policy::stop::{self, Ticket, WorkKind};
use policy::{ActionRisk, DnsPinError, PinnedResolver, ScopePolicy};
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::passive::secret_scanner;
use crate::secret_file::{ALERT_CHANNELS, Secrets};

const WEBHOOK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WEBHOOK_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of delivery attempts permitted by `AlertRetryPolicy`.
pub const MAX_ALERT_RETRY_ATTEMPTS: usize = 4;
/// Maximum backoff delay in milliseconds permitted by `AlertRetryPolicy`.
pub const MAX_ALERT_RETRY_BACKOFF_MS: u64 = 5_000;
/// How often whoever delivers looks for new findings.
pub const ALERT_POLL: Duration = Duration::from_secs(2);
/// The severities a channel can start at, the worst first.
pub const ALERT_SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];

/// More findings than this at once, as an import brings, go to a channel as one message.
const TOLD_ONE_BY_ONE: usize = 3;
/// The classes and hosts such a message names.
const NAMES_LISTED: usize = 5;
const MAX_TITLE_CHARS: usize = 300;
const MAX_NAME_CHARS: usize = 200;
const MAX_CHANNELS: usize = 20;
/// How much of an answer is read for the error some services put in a 200.
const MAX_ANSWER_BYTES: usize = 16 * 1024;
const LOCAL_ONLY: &str = "this workspace keeps its data local, so nothing was sent";

// ---- The channels -------------------------------------------------------------------------

/// A channel to add.
pub struct NewAlertChannel {
    pub name: String,
    pub kind: AlertChannelKind,
    pub address: Zeroizing<String>,
    /// One of [`ALERT_SEVERITIES`].
    pub min_severity: String,
    /// Words a finding's class must hold one of; empty for every class.
    pub only: Vec<String>,
    /// Words it must hold none of.
    pub except: Vec<String>,
}

/// Without the address.
impl std::fmt::Debug for NewAlertChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAlertChannel")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// The alert channels of `store`, each with its address: show [`AlertChannelConfig::masked_target`].
///
/// # Errors
/// They cannot be read.
pub fn alert_channels(store: &WorkspaceStore) -> Result<Vec<AlertChannelConfig>, String> {
    Secrets::of(store)?.map_or_else(|| Ok(Vec::new()), |secrets| read(&secrets))
}

/// Whether the workspace had channels that are not on this computer: it was moved, copied or
/// restored, and nobody is told of its findings.
#[must_use]
pub fn alert_channels_left_behind(store: &WorkspaceStore, here: &[AlertChannelConfig]) -> bool {
    here.is_empty() && store.alerts_on().unwrap_or(false)
}

/// Queue new findings exactly when a channel here is on. For when a workspace is opened: its
/// database may be older than its channels.
///
/// # Errors
/// The channels cannot be read, or the database not written.
pub fn sync_alert_channels(store: &WorkspaceStore) -> Result<(), String> {
    let channels = alert_channels(store)?;
    if channels.is_empty() {
        return Ok(());
    }
    queue_for(store, &channels)
}

/// Add a channel, on from now. One of the same name is replaced.
///
/// # Errors
/// The channel is not valid, its address may not be sent to, or it cannot be saved outside the
/// workspace.
pub fn add_alert_channel(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    new: NewAlertChannel,
) -> Result<Vec<AlertChannelConfig>, String> {
    let name = new.name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err("give the channel a name".to_string());
    }
    if name.chars().any(char::is_control) {
        return Err("the name holds a character that cannot be shown".to_string());
    }
    check_severity(&new.min_severity)?;
    let address = check_address(new.kind, &new.address, scope)?;
    let words = |words: Vec<String>| {
        let words = words.into_iter().map(|w| w.trim().to_string());
        words.filter(|w| !w.is_empty()).collect::<Vec<_>>()
    };
    let channel = AlertChannelConfig {
        id: String::new(),
        name: name.to_string(),
        kind: new.kind,
        endpoint_url: address.to_string(),
        min_severity: new.min_severity,
        enabled: true,
        vulnclass_include: words(new.only),
        vulnclass_exclude: words(new.except),
    };
    edit(store, move |channels| {
        if let Some(held) = channels.iter_mut().find(|c| c.name == channel.name) {
            let id = std::mem::take(&mut held.id);
            *held = AlertChannelConfig { id, ..channel };
            return Ok(());
        }
        if channels.len() >= MAX_CHANNELS {
            return Err(format!("a workspace has at most {MAX_CHANNELS} channels"));
        }
        let mut number = crate::now_ms();
        while channels.iter().any(|c| c.id == format!("alert-{number}")) {
            number += 1;
        }
        channels.push(AlertChannelConfig {
            id: format!("alert-{number}"),
            ..channel
        });
        Ok(())
    })
}

/// Switch the channel `id` on or off.
///
/// # Errors
/// There is no such channel, or it cannot be saved.
pub fn switch_alert_channel(
    store: &WorkspaceStore,
    id: &str,
    on: bool,
) -> Result<Vec<AlertChannelConfig>, String> {
    edit(store, |channels| {
        held(channels, id)?.enabled = on;
        Ok(())
    })
}

/// Have the channel `id` told of findings of `severity` and worse.
///
/// # Errors
/// There is no such channel or severity, or it cannot be saved.
pub fn set_alert_severity(
    store: &WorkspaceStore,
    id: &str,
    severity: &str,
) -> Result<Vec<AlertChannelConfig>, String> {
    check_severity(severity)?;
    edit(store, |channels| {
        held(channels, id)?.min_severity = severity.to_string();
        Ok(())
    })
}

/// Remove the channel `id` with its address.
///
/// # Errors
/// There is no such channel, or the rest cannot be saved.
pub fn remove_alert_channel(
    store: &WorkspaceStore,
    id: &str,
) -> Result<Vec<AlertChannelConfig>, String> {
    edit(store, |channels| {
        held(channels, id)?;
        channels.retain(|c| c.id != id);
        Ok(())
    })
}

fn held<'a>(
    channels: &'a mut [AlertChannelConfig],
    id: &str,
) -> Result<&'a mut AlertChannelConfig, String> {
    let found = channels.iter_mut().find(|c| c.id == id);
    found.ok_or_else(|| "this channel is gone".to_string())
}

fn read(secrets: &Secrets) -> Result<Vec<AlertChannelConfig>, String> {
    match secrets.read(ALERT_CHANNELS)? {
        // Serde's message may quote what it read.
        Some(text) => serde_json::from_slice(&text)
            .map_err(|e| format!("{ALERT_CHANNELS} is not valid (line {})", e.line())),
        None => Ok(Vec::new()),
    }
}

fn queue_for(store: &WorkspaceStore, channels: &[AlertChannelConfig]) -> Result<(), String> {
    store
        .set_alerts_on(channels.iter().any(|c| c.enabled))
        .map_err(|e| e.to_string())
}

fn edit(
    store: &WorkspaceStore,
    change: impl FnOnce(&mut Vec<AlertChannelConfig>) -> Result<(), String>,
) -> Result<Vec<AlertChannelConfig>, String> {
    let secrets = Secrets::of(store)?.ok_or("this workspace has no folder to keep channels for")?;
    if !secrets.are_ours() {
        return Err(
            "the workspace or Penta's folder belongs to another user; run Penta as that user"
                .to_string(),
        );
    }
    secrets.can_save()?;
    let _lock = secrets.lock(ALERT_CHANNELS)?;
    let mut channels = read(&secrets)?;
    if channels.is_empty() {
        // What a workspace from elsewhere queued was not for the channel added now.
        store.set_alerts_on(false).map_err(|e| e.to_string())?;
    }
    change(&mut channels)?;
    if channels.is_empty() {
        secrets.remove(ALERT_CHANNELS)?;
    } else {
        let text = Zeroizing::new(serde_json::to_vec(&channels).map_err(|e| e.to_string())?);
        secrets.write(ALERT_CHANNELS, &text)?;
    }
    queue_for(store, &channels)?;
    Ok(channels)
}

fn check_severity(severity: &str) -> Result<(), String> {
    if ALERT_SEVERITIES.contains(&severity) {
        return Ok(());
    }
    Err(format!(
        "severity is one of {}",
        ALERT_SEVERITIES.join(", ")
    ))
}

/// What can be told of an address without asking DNS, so that a wrong one is refused while the
/// person types it and not at the first finding.
fn check_address<'a>(
    kind: AlertChannelKind,
    address: &'a str,
    scope: &ScopePolicy,
) -> Result<&'a str, String> {
    let address = address.trim();
    // The parser's own message may quote the address.
    let parsed = Url::parse(address)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .ok_or("the address is not an http or https URL")?;
    let host = parsed.host_str().ok_or("the address names no host")?;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
        && !egress(scope, String::new()).is_dial_ip_allowed(ip)
    {
        return Err(refused_address(ip));
    }
    if kind == AlertChannelKind::Telegram && !parsed.query_pairs().any(|(k, _)| k == "chat_id") {
        return Err(format!(
            "a Telegram address ends in the chat to post to: {}",
            kind.address_example()
        ));
    }
    Ok(address)
}

fn refused_address(ip: IpAddr) -> String {
    format!("{ip} is a private, local or metadata address, and alerts go only to public ones")
}

// ---- What an alert says -------------------------------------------------------------------

/// `text` with the secrets in it masked, on one line, `max` characters at most.
fn safe(text: &str, max: usize) -> String {
    let (masked, _) = secret_scanner().redact_safe(text);
    let mut out: String = masked
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect();
    if masked.chars().count() > max {
        out.push('…');
    }
    out
}

/// The host a finding is about: of its exchange, else of its asset. Empty for what names no
/// host, such as a bare path.
fn host_of(store: &WorkspaceStore, finding: &FindingRecord) -> String {
    let exchange = finding
        .traffic_id
        .and_then(|id| store.get_traffic_by_id(id).ok().flatten());
    if let Some(exchange) = exchange {
        return exchange.host;
    }
    let asset = finding.asset_id.as_deref().unwrap_or_default();
    if let Some((_, rest)) = asset.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        return authority.rsplit('@').next().unwrap_or_default().to_string();
    }
    // `origin:shop.test`, but not the port of `shop.test:443`.
    let named = match asset.split_once(':') {
        Some((_, rest)) if rest.parse::<u16>().is_err() => rest,
        _ => asset,
    };
    if named.contains(['/', '?', '#', '@']) {
        return String::new();
    }
    named.to_string()
}

fn snapshot(store: &WorkspaceStore, finding: &FindingRecord) -> AlertSnapshot {
    AlertSnapshot {
        title: safe(&finding.title, MAX_TITLE_CHARS),
        severity: safe(&finding.severity, MAX_NAME_CHARS),
        vuln_class: safe(&finding.vuln_class, MAX_NAME_CHARS),
        asset: safe(&host_of(store, finding), MAX_NAME_CHARS),
    }
}

/// The first few different `names`, and how many more there are.
fn listed<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let names: BTreeSet<&str> = names.filter(|n| !n.is_empty()).collect();
    let more = names.len().saturating_sub(NAMES_LISTED);
    let mut text = names
        .into_iter()
        .take(NAMES_LISTED)
        .collect::<Vec<_>>()
        .join(", ");
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

/// What `channel` is sent of `alerts`: those it asks for, or one message counting them.
fn messages(channel: &AlertChannelConfig, alerts: &[AlertSnapshot]) -> Vec<AlertSnapshot> {
    let wanted: Vec<&AlertSnapshot> = alerts
        .iter()
        .filter(|alert| should_dispatch_alert(channel, alert))
        .collect();
    if wanted.len() <= TOLD_ONE_BY_ONE {
        return wanted.into_iter().cloned().collect();
    }
    let worst = wanted
        .iter()
        .max_by_key(|alert| severity_rank(&alert.severity))
        .map_or_else(String::new, |alert| alert.severity.clone());
    vec![AlertSnapshot {
        title: format!("{} new findings", wanted.len()),
        severity: worst,
        vuln_class: listed(wanted.iter().map(|alert| alert.vuln_class.as_str())),
        asset: listed(wanted.iter().map(|alert| alert.asset.as_str())),
    }]
}

// ---- Delivery -----------------------------------------------------------------------------

/// Bounded exponential backoff retry policy for outbound alert webhook deliveries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertRetryPolicy {
    pub max_attempts: usize,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

impl Default for AlertRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff_ms: 500,
            max_backoff_ms: 2_000,
        }
    }
}

impl AlertRetryPolicy {
    /// One try, for a person who waits for the answer.
    const ONCE: Self = Self {
        max_attempts: 1,
        initial_backoff_ms: 0,
        max_backoff_ms: 0,
    };

    /// Clamp retry attempts to `1..=4` and backoff bounds to `<= 5_000` ms so callers cannot hang.
    #[must_use]
    pub fn clamped(self) -> Self {
        let max_attempts = self.max_attempts.clamp(1, MAX_ALERT_RETRY_ATTEMPTS);
        let max_backoff_ms = self.max_backoff_ms.min(MAX_ALERT_RETRY_BACKOFF_MS);
        let initial_backoff_ms = self.initial_backoff_ms.min(max_backoff_ms);
        Self {
            max_attempts,
            initial_backoff_ms,
            max_backoff_ms,
        }
    }

    /// Compute the bounded exponential backoff delay before retry `retry_index` (0-based).
    #[must_use]
    pub fn backoff_duration(self, retry_index: usize) -> Duration {
        let clamped = self.clamped();
        let shift = u32::try_from(retry_index).unwrap_or(u32::MAX).min(16);
        let factor = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
        let delay_ms = clamped
            .initial_backoff_ms
            .saturating_mul(factor)
            .min(clamped.max_backoff_ms);
        Duration::from_millis(delay_ms)
    }
}

/// Send the findings that wait to the channels that ask for them, and keep what became of each
/// message. Returns those. A finding is taken off the queue before it is sent: one is told of
/// once at most, whoever else delivers.
///
/// # Errors
/// The queue or the channels cannot be read; what waits keeps waiting.
pub async fn deliver_new_findings(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    retry: &AlertRetryPolicy,
) -> Result<Vec<AlertDeliveryRecord>, String> {
    let ticket = Ticket::now();
    if !store.finding_alerts_waiting().map_err(|e| e.to_string())? {
        return Ok(Vec::new());
    }
    let channels = alert_channels(store)?;
    let alerts: Vec<AlertSnapshot> = store
        .take_finding_alerts()
        .map_err(|e| e.to_string())?
        .iter()
        .filter(|finding| !finding_is_resolved(&finding.status, ""))
        .map(|finding| snapshot(store, finding))
        .collect();
    // Beside one another: a channel that does not answer holds up no other.
    let sends = channels.iter().map(|channel| {
        let messages = messages(channel, &alerts);
        async move {
            let mut records = Vec::with_capacity(messages.len());
            for message in &messages {
                records.push(deliver(store, scope, channel, message, retry, ticket).await);
            }
            records
        }
    });
    Ok(futures_util::future::join_all(sends)
        .await
        .into_iter()
        .flatten()
        .collect())
}

/// Send the channel `id` a message that says it is a test, whatever its severity or switch.
///
/// # Errors
/// There is no such channel, or the channels cannot be read.
pub async fn send_test_alert(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    id: &str,
) -> Result<AlertDeliveryRecord, String> {
    let mut channels = alert_channels(store)?;
    let channel = held(&mut channels, id)?;
    let message = AlertSnapshot {
        title: "Test message from Penta".to_string(),
        severity: channel.min_severity.clone(),
        vuln_class: String::new(),
        asset: String::new(),
    };
    let once = AlertRetryPolicy::ONCE;
    Ok(deliver(store, scope, channel, &message, &once, Ticket::now()).await)
}

/// How one message ended.
struct End {
    outcome: AlertOutcome,
    http_status: Option<u16>,
    error: String,
}

impl End {
    fn without_answer(outcome: AlertOutcome, error: impl Into<String>) -> Self {
        Self {
            outcome,
            http_status: None,
            error: error.into(),
        }
    }
}

async fn deliver(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    channel: &AlertChannelConfig,
    message: &AlertSnapshot,
    retry: &AlertRetryPolicy,
    ticket: Ticket,
) -> AlertDeliveryRecord {
    let timestamp_ms = crate::now_ms();
    let started = Instant::now();
    let payload = render_alert_payload(channel.kind, message);
    // A stop ends the message under way, its retries and those behind it.
    let end = if ticket.is_stopped() {
        End::without_answer(AlertOutcome::Stopped, stop::Stopped.to_string())
    } else {
        let sending = send_with_retry(store, scope, channel, &payload, retry);
        stop::run(WorkKind::Request, sending)
            .await
            .unwrap_or_else(|stopped| {
                End::without_answer(AlertOutcome::Stopped, stopped.to_string())
            })
    };
    let mut record = AlertDeliveryRecord {
        id: 0,
        channel_id: channel.id.clone(),
        channel_name: channel.name.clone(),
        timestamp_ms,
        status: end.outcome,
        http_status: end.http_status,
        latency_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
        error_text: end.error,
        payload_json: payload.to_string(),
    };
    // A database that cannot be written loses the record; the message is gone all the same.
    record.id = store.record_alert_delivery(&record).unwrap_or_default();
    record
}

/// Try until the channel takes the message, backing off after what may pass: HTTP 429 and 5xx,
/// a failed lookup or connection. A refused address, a redirect or another 4xx is final.
async fn send_with_retry(
    store: &WorkspaceStore,
    scope: &ScopePolicy,
    channel: &AlertChannelConfig,
    payload: &Value,
    retry: &AlertRetryPolicy,
) -> End {
    let retry = retry.clamped();
    let mut attempt = 0;
    loop {
        // Asked before each try: it may be switched on while one waits.
        if store.local_only().on {
            return End::without_answer(AlertOutcome::Held, LOCAL_ONLY);
        }
        let failure = match post(channel, payload, scope).await {
            Ok(status) => {
                return End {
                    outcome: AlertOutcome::Sent,
                    http_status: Some(status),
                    error: String::new(),
                };
            }
            Err(failure) => failure,
        };
        attempt += 1;
        if !failure.may_pass || attempt >= retry.max_attempts {
            return End {
                outcome: AlertOutcome::Failed,
                http_status: failure.http_status,
                error: failure.why,
            };
        }
        tokio::time::sleep(retry.backoff_duration(attempt - 1)).await;
    }
}

struct Failure {
    http_status: Option<u16>,
    why: String,
    /// Whether another try may do better.
    may_pass: bool,
}

impl Failure {
    fn last(why: impl Into<String>) -> Self {
        Self {
            http_status: None,
            why: why.into(),
            may_pass: false,
        }
    }

    fn passing(why: String) -> Self {
        Self {
            may_pass: true,
            ..Self::last(why)
        }
    }
}

/// The policy an alert is sent under: only the channel's own host, never one the workspace
/// denies, and a loopback address only where the workspace has the loopback lab on.
fn egress(scope: &ScopePolicy, host: String) -> ScopePolicy {
    ScopePolicy::new(
        vec![host],
        scope.deny_hosts().to_vec(),
        scope.allow_loopback_lab(),
    )
}

/// Post `payload` once. Returns the status of an answer that took it.
async fn post(
    channel: &AlertChannelConfig,
    payload: &Value,
    scope: &ScopePolicy,
) -> Result<u16, Failure> {
    // All that any message below may say of the address.
    let masked = mask_alert_endpoint(&channel.endpoint_url);
    let parsed = Url::parse(channel.endpoint_url.trim())
        .map_err(|e| Failure::last(format!("the address of this channel does not read: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Failure::last("the address is not an http or https URL"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| Failure::last("the address names no host"))?;
    let bare_host = host.trim_matches(['[', ']']);
    let port = parsed.port_or_known_default().unwrap_or(443);
    let named = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };

    let resolver = PinnedResolver::from_system()
        .map_err(|e| Failure::last(format!("cannot look up {masked}: {e}")))?;
    let addr = resolver
        .resolve_and_pin(&egress(scope, named), host, port, ActionRisk::Passive)
        .await
        .map_err(|e| match e {
            DnsPinError::ResolveFailed { .. } | DnsPinError::NoAddresses { .. } => {
                Failure::passing(format!("cannot look up {masked}: {e}"))
            }
            DnsPinError::ForbiddenIp { ip, .. } => Failure::last(refused_address(ip)),
            e => Failure::last(format!("{masked} was refused: {e}")),
        })?
        .first()
        .copied()
        .ok_or_else(|| Failure::passing(format!("{masked} has no address")))?;

    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(WEBHOOK_CONNECT_TIMEOUT)
        .timeout(WEBHOOK_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    if bare_host.parse::<IpAddr>().is_err() {
        builder = builder.resolve(bare_host, addr);
    }
    let client = builder
        .build()
        .map_err(|e| Failure::last(format!("cannot send: {}", e.without_url())))?;
    let mut answer = client
        .post(parsed)
        .json(payload)
        .send()
        .await
        .map_err(|e| Failure::passing(format!("{masked} did not answer: {}", e.without_url())))?;
    let status = answer.status().as_u16();
    if !answer.status().is_success() {
        return Err(Failure {
            http_status: Some(status),
            why: format!("{masked} answered HTTP {status}"),
            may_pass: matches!(status, 429 | 500..=599),
        });
    }
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = answer.chunk().await {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_ANSWER_BYTES {
            break;
        }
    }
    match refusal_in(channel.kind, &body) {
        Some(why) => Err(Failure {
            http_status: Some(status),
            why: format!("{masked} refused the message: {why}"),
            may_pass: false,
        }),
        None => Ok(status),
    }
}

/// Why the service did not take the message though it answered 200: DingTalk, WeCom and Feishu
/// say so in the body.
fn refusal_in(kind: AlertChannelKind, body: &[u8]) -> Option<String> {
    let (code, words) = match kind {
        AlertChannelKind::DingTalk | AlertChannelKind::WeCom => ("errcode", "errmsg"),
        AlertChannelKind::Feishu => ("code", "msg"),
        _ => return None,
    };
    let answer: Value = serde_json::from_slice(body).ok()?;
    let number = answer[code].as_i64().filter(|number| *number != 0)?;
    let words = safe(answer[words].as_str().unwrap_or_default(), MAX_NAME_CHARS);
    Some(format!("{words} ({number})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_names_the_host_and_never_a_path_a_query_or_a_secret()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let token = format!("ghp_{}", "a8Kd03Lm56Qr9sTu2VwX4yZ7bC1eF0gHiJ5k");
        let about = |asset: &str| FindingRecord {
            id: "f".to_string(),
            title: format!("Token {token} in a page"),
            severity: "high".to_string(),
            vuln_class: "CWE-200".to_string(),
            status: "candidate".to_string(),
            asset_id: Some(asset.to_string()),
            traffic_id: None,
            summary: "the body said: hunter2".to_string(),
            poc_script: Some("curl hunter2".to_string()),
            created_at_ms: 1,
        };
        for (asset, host) in [
            ("origin:127.0.0.1:3000", "127.0.0.1:3000"),
            (
                "endpoint:https://u:p@shop.test:8443/a?key=1",
                "shop.test:8443",
            ),
            ("shop.test:443", "shop.test:443"),
            ("endpoint:/api/invoices/101", ""),
        ] {
            assert_eq!(snapshot(&store, &about(asset)).asset, host, "{asset}");
        }
        for kind in AlertChannelKind::ALL {
            let said = render_alert_payload(kind, &snapshot(&store, &about("origin:a.test")));
            let said = said.to_string();
            assert!(
                !said.contains(&token) && !said.contains("hunter2"),
                "{said}"
            );
            assert!(said.contains("a.test"), "{said}");
        }
        Ok(())
    }

    #[test]
    fn a_service_that_refuses_inside_a_200_did_not_take_the_message() {
        let refused = br#"{"errcode":310000,"errmsg":"keywords not in content"}"#;
        let why = refusal_in(AlertChannelKind::DingTalk, refused);
        assert!(why.is_some_and(|why| why.contains("keywords not in content")));
        let taken = br#"{"errcode":0,"errmsg":"ok"}"#;
        assert_eq!(refusal_in(AlertChannelKind::WeCom, taken), None);
        let refused = br#"{"code":19001,"msg":"param invalid"}"#;
        assert!(refusal_in(AlertChannelKind::Feishu, refused).is_some());
    }
}
