//! Alerts for new findings: where a workspace's channels are kept, and their delivery to Slack,
//! Discord, Telegram, DingTalk, Feishu/Lark, WeCom and webhooks of one's own (ARTEX `notify/`).
//!
//! A channel's address lets anyone who has it post there, so the channels are kept with the
//! other secrets, outside the workspace (see [`crate::secret_file`]). The store queues each new
//! finding, and one whose severity rises, while a channel is on; [`deliver_new_findings`] empties
//! the queue. What may leave is an [`AlertSnapshot`] and nothing else. An address is resolved once
//! and pinned for each try, private, link-local and metadata addresses are refused, and a redirect
//! is not followed.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use domain::{
    AlertChannelConfig, AlertChannelKind, AlertDeliveryRecord, AlertOutcome, AlertPlan,
    AlertSnapshot, FindingRecord, StoreError, WorkspaceStore, finding_is_resolved,
    mask_alert_endpoint, render_alert_payload, severity_rank, should_dispatch_alert,
};
use policy::stop::{self, Ticket, WorkKind};
use policy::{ActionRisk, DnsPinError, PinnedResolver, PolicyDecision, ScopePolicy, ScopeRuleKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::passive::secret_scanner;
use crate::secret_file::{ALERT_CHANNELS, Secrets};

const WEBHOOK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ANSWER_WITHIN_MS: u64 = 10_000;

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
const NOT_HTTPS: &str = "the address must be https: over http anyone on the way can read it";
const EXCLUDED: &str = "this workspace's scope excludes that address";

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

/// What the channel file holds. The folder it is in stands for a path, where another workspace
/// may be by now: channels are only those of the workspace they name.
#[derive(Serialize, Deserialize)]
struct Kept {
    workspace: String,
    channels: Vec<AlertChannelConfig>,
}

/// The alert channels of `store`, each with its address: show [`AlertChannelConfig::masked_target`].
///
/// # Errors
/// They cannot be read.
pub fn alert_channels(store: &WorkspaceStore) -> Result<Vec<AlertChannelConfig>, String> {
    Secrets::of(store)?.map_or_else(|| Ok(Vec::new()), |secrets| read(store, &secrets))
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

fn parse(text: &[u8]) -> Result<Kept, String> {
    // Serde's message may quote what it read.
    serde_json::from_slice(text).map_err(|e| {
        format!(
            "the file with the alert channels is damaged ({ALERT_CHANNELS}, line {}), so no \
             alert is sent; start anew in Settings › General or with `penta-cli alerts reset`",
            e.line()
        )
    })
}

fn read(store: &WorkspaceStore, secrets: &Secrets) -> Result<Vec<AlertChannelConfig>, String> {
    let Some(text) = secrets.read(ALERT_CHANNELS)? else {
        return Ok(Vec::new());
    };
    let kept = parse(&text)?;
    let ours = store
        .is_workspace(&kept.workspace)
        .map_err(|e| e.to_string())?;
    Ok(if ours { kept.channels } else { Vec::new() })
}

fn damaged(secrets: &Secrets) -> Result<bool, String> {
    let text = secrets.read(ALERT_CHANNELS)?;
    Ok(text.is_some_and(|text| parse(&text).is_err()))
}

/// Whether the channels were saved and their file no longer reads.
#[must_use]
pub fn alert_channels_damaged(store: &WorkspaceStore) -> bool {
    Secrets::of(store)
        .ok()
        .flatten()
        .is_some_and(|secrets| damaged(&secrets).unwrap_or(false))
}

/// Start without channels where their file is damaged. The file, which may hold addresses, is
/// kept beside it. Returns where.
///
/// # Errors
/// The file is not damaged, or cannot be set aside.
pub fn reset_alert_channels(store: &WorkspaceStore) -> Result<PathBuf, String> {
    let secrets = to_change(store)?;
    let _lock = secrets.lock(ALERT_CHANNELS)?;
    if !damaged(&secrets)? {
        return Err("the file with the alert channels is not damaged".to_string());
    }
    let aside = secrets.set_aside(ALERT_CHANNELS)?;
    store.set_alerts_on(false).map_err(|e| e.to_string())?;
    Ok(aside)
}

/// The secrets of `store`, when they are this user's to change.
fn to_change(store: &WorkspaceStore) -> Result<Secrets<'_>, String> {
    let secrets = Secrets::of(store)?.ok_or("this workspace has no folder to keep channels for")?;
    if !secrets.are_ours() {
        return Err(
            "the workspace or Penta's folder belongs to another user; run Penta as that user"
                .to_string(),
        );
    }
    secrets.can_save()?;
    Ok(secrets)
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
    let secrets = to_change(store)?;
    let _lock = secrets.lock(ALERT_CHANNELS)?;
    let mut channels = read(store, &secrets)?;
    if channels.is_empty() {
        // What a workspace from elsewhere queued was not for the channel added now.
        store.set_alerts_on(false).map_err(|e| e.to_string())?;
    }
    change(&mut channels)?;
    if channels.is_empty() {
        secrets.remove(ALERT_CHANNELS)?;
    } else {
        let kept = Kept {
            workspace: store.workspace_id().map_err(|e| e.to_string())?,
            channels,
        };
        let text = Zeroizing::new(serde_json::to_vec(&kept).map_err(|e| e.to_string())?);
        secrets.write(ALERT_CHANNELS, &text)?;
        channels = kept.channels;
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
    if parsed.scheme() == "http" && !is_this_computer(host) {
        return Err(NOT_HTTPS.to_string());
    }
    if excluded(scope, &parsed) {
        return Err(EXCLUDED.to_string());
    }
    if kind == AlertChannelKind::Telegram && !parsed.query_pairs().any(|(k, _)| k == "chat_id") {
        return Err(format!(
            "a Telegram address ends in the chat to post to: {}",
            kind.address_example()
        ));
    }
    Ok(address)
}

fn is_this_computer(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Whether the scope's exclude rules or deny list hold `address`.
fn excluded(scope: &ScopePolicy, address: &Url) -> bool {
    let host = address.host_str().unwrap_or_default().to_string();
    matches!(
        egress(scope, host).evaluate_url(address.as_str(), ActionRisk::Passive),
        PolicyDecision::Deny { .. }
    )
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
fn host_of(finding: &FindingRecord, exchange_host: Option<&str>) -> String {
    if let Some(host) = exchange_host {
        return host.to_string();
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

fn snapshot(finding: &FindingRecord, exchange_host: Option<&str>) -> AlertSnapshot {
    AlertSnapshot {
        title: safe(&finding.title, MAX_TITLE_CHARS),
        severity: safe(&finding.severity, MAX_NAME_CHARS),
        vuln_class: safe(&finding.vuln_class, MAX_NAME_CHARS),
        asset: safe(&host_of(finding, exchange_host), MAX_NAME_CHARS),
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

/// The alerts of `alerts`, each with its finding's id, that `channel` asks for and was not told
/// of. From now on it was.
fn claimed<'a>(
    plan: &AlertPlan<'_>,
    channel: &AlertChannelConfig,
    alerts: &'a [(&str, AlertSnapshot)],
) -> Result<Vec<&'a AlertSnapshot>, StoreError> {
    let wanted: Vec<&(&str, AlertSnapshot)> = alerts
        .iter()
        .filter(|(_, alert)| should_dispatch_alert(channel, alert))
        .collect();
    let ranks: Vec<(&str, u8)> = wanted
        .iter()
        .map(|(id, alert)| (*id, severity_rank(&alert.severity)))
        .collect();
    let new = plan.claim(&channel.id, &ranks)?;
    Ok(wanted
        .into_iter()
        .zip(new)
        .filter_map(|((_, alert), new)| new.then_some(alert))
        .collect())
}

/// `wanted` as messages: each its own, or one counting them.
fn messages(wanted: Vec<&AlertSnapshot>) -> Vec<AlertSnapshot> {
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
    /// How long a channel has to answer one try.
    pub answer_within_ms: u64,
}

impl Default for AlertRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff_ms: 500,
            max_backoff_ms: 2_000,
            answer_within_ms: MAX_ANSWER_WITHIN_MS,
        }
    }
}

impl AlertRetryPolicy {
    /// One try, for a person who waits for the answer.
    const ONCE: Self = Self {
        max_attempts: 1,
        initial_backoff_ms: 0,
        max_backoff_ms: 0,
        answer_within_ms: MAX_ANSWER_WITHIN_MS,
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
            answer_within_ms: self.answer_within_ms.min(MAX_ANSWER_WITHIN_MS),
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

/// Send the findings that wait, 500 at most, to the channels that ask for them, and keep what
/// became of each message. Returns those. The findings are taken off the queue, and each message recorded, in
/// one step before the first is sent: a channel is told once at most, and a message that was
/// cut off is still listed.
///
/// # Errors
/// The channels cannot be read, or the database not written: what waits keeps waiting.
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
    let lowest = channels
        .iter()
        .filter(|channel| channel.enabled)
        .map(|channel| severity_rank(&channel.min_severity))
        .min();
    let planned = store
        .take_finding_alerts(|waiting, plan| {
            let alerts: Vec<(&str, AlertSnapshot)> = waiting
                .iter()
                .filter(|waits| !finding_is_resolved(&waits.finding.status, ""))
                // Looking for secrets is the slow part: not in what no channel asks for.
                .filter(|waits| {
                    lowest.is_some_and(|lowest| severity_rank(&waits.finding.severity) >= lowest)
                })
                .map(|waits| {
                    let alert = snapshot(&waits.finding, waits.exchange_host.as_deref());
                    (waits.finding.id.as_str(), alert)
                })
                .collect();
            let mut planned = Vec::with_capacity(channels.len());
            for channel in &channels {
                let mut messages = messages(claimed(plan, channel, &alerts)?)
                    .iter()
                    .map(|message| draft(channel, message))
                    .collect::<Vec<_>>();
                for (record, _) in &mut messages {
                    record.id = plan.record(record)?;
                }
                planned.push(messages);
            }
            Ok(planned)
        })
        .map_err(|e| e.to_string())?;
    // Beside one another: a channel that does not answer holds up no other.
    let mut sends = Vec::with_capacity(channels.len());
    for (channel, messages) in channels.iter().zip(planned) {
        let messages: Vec<Outgoing<'_>> = messages
            .into_iter()
            .map(|(record, payload)| Outgoing {
                store,
                record,
                payload,
            })
            .collect();
        sends.push(send_in_turn(scope, channel, messages, retry, ticket));
    }
    Ok(futures_util::future::join_all(sends)
        .await
        .into_iter()
        .flatten()
        .collect())
}

/// Send `channel` its messages, one after the other.
async fn send_in_turn(
    scope: &ScopePolicy,
    channel: &AlertChannelConfig,
    messages: Vec<Outgoing<'_>>,
    retry: &AlertRetryPolicy,
    ticket: Ticket,
) -> Vec<AlertDeliveryRecord> {
    let mut records = Vec::with_capacity(messages.len());
    for message in messages {
        records.push(deliver(scope, channel, message, retry, ticket).await);
    }
    records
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
    let (mut record, payload) = draft(channel, &message);
    // A database that cannot be written loses the record and not the message.
    record.id = store.record_alert_delivery(&record).unwrap_or_default();
    let message = Outgoing {
        store,
        record,
        payload,
    };
    Ok(deliver(scope, channel, message, &once, Ticket::now()).await)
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

/// A recorded message on its way. Dropped before it has an end, it is recorded as cut off.
struct Outgoing<'a> {
    store: &'a WorkspaceStore,
    record: AlertDeliveryRecord,
    payload: Value,
}

impl Drop for Outgoing<'_> {
    fn drop(&mut self) {
        if self.record.status == AlertOutcome::Sending {
            // Not written, it reads as unsure later.
            let _ = self.store.leave_alert_delivery(self.record.id);
        }
    }
}

/// `message` as `channel` is sent it, and its record, which has no id yet.
fn draft(channel: &AlertChannelConfig, message: &AlertSnapshot) -> (AlertDeliveryRecord, Value) {
    let payload = render_alert_payload(channel.kind, message);
    let record = AlertDeliveryRecord {
        id: 0,
        channel_id: channel.id.clone(),
        channel_name: channel.name.clone(),
        timestamp_ms: crate::now_ms(),
        status: AlertOutcome::Sending,
        http_status: None,
        latency_ms: 0,
        error_text: String::new(),
        payload_json: payload.to_string(),
    };
    (record, payload)
}

async fn deliver(
    scope: &ScopePolicy,
    channel: &AlertChannelConfig,
    mut message: Outgoing<'_>,
    retry: &AlertRetryPolicy,
    ticket: Ticket,
) -> AlertDeliveryRecord {
    let started = Instant::now();
    let store = message.store;
    // A stop ends the message under way, its retries and those behind it.
    let end = if ticket.is_stopped() {
        End::without_answer(AlertOutcome::Stopped, stop::Stopped.to_string())
    } else {
        let sending = send_with_retry(store, scope, channel, &message.payload, retry);
        stop::run(WorkKind::Request, sending)
            .await
            .unwrap_or_else(|stopped| {
                End::without_answer(AlertOutcome::Stopped, stopped.to_string())
            })
    };
    let record = &mut message.record;
    record.status = end.outcome;
    record.http_status = end.http_status;
    record.latency_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    record.error_text = end.error;
    // Not written, it reads as unsure later; the caller has what became of it.
    let _ = store.finish_alert_delivery(record);
    record.clone()
}

/// Try until the channel takes the message, backing off after what may pass: HTTP 429 and 5xx,
/// a failed lookup or connection. A refused address, a redirect or another 4xx is final, and so
/// is a missing answer: the message may have arrived. A wait the service asks for is kept to, and
/// one longer than [`MAX_ALERT_RETRY_BACKOFF_MS`] ends the tries.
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
        let within = Duration::from_millis(retry.answer_within_ms);
        let failure = match post(channel, payload, scope, within).await {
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
                outcome: failure.outcome,
                http_status: failure.http_status,
                error: failure.why,
            };
        }
        let wait = failure.wait.unwrap_or_default();
        tokio::time::sleep(wait.max(retry.backoff_duration(attempt - 1))).await;
    }
}

struct Failure {
    outcome: AlertOutcome,
    http_status: Option<u16>,
    why: String,
    /// Whether another try may do better.
    may_pass: bool,
    /// How long the service asks to be left alone.
    wait: Option<Duration>,
}

impl Failure {
    fn last(why: impl Into<String>) -> Self {
        Self {
            outcome: AlertOutcome::Failed,
            http_status: None,
            why: why.into(),
            may_pass: false,
            wait: None,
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
/// denies or excludes, and a loopback address only where the workspace has the loopback lab on.
fn egress(scope: &ScopePolicy, host: String) -> ScopePolicy {
    ScopePolicy::new(
        vec![host],
        scope.deny_hosts().to_vec(),
        scope.allow_loopback_lab(),
    )
    .with_rules(
        scope
            .rules()
            .iter()
            .filter(|rule| rule.spec().kind == ScopeRuleKind::Exclude)
            .cloned()
            .collect(),
    )
}

/// Post `payload` once. Returns the status of an answer that took it.
async fn post(
    channel: &AlertChannelConfig,
    payload: &Value,
    scope: &ScopePolicy,
    answer_within: Duration,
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
    if excluded(scope, &parsed) {
        return Err(Failure::last(EXCLUDED));
    }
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
        // The error's own words name the host, which may hold the secret.
        .map_err(|e| match e {
            DnsPinError::ResolveFailed { .. } | DnsPinError::NoAddresses { .. } => {
                Failure::passing(format!("cannot look up {masked}"))
            }
            DnsPinError::ForbiddenIp { ip, .. } => Failure::last(refused_address(ip)),
            _ => Failure::last(EXCLUDED),
        })?
        .first()
        .copied()
        .ok_or_else(|| Failure::passing(format!("{masked} has no address")))?;
    if parsed.scheme() == "http" && !addr.ip().is_loopback() {
        return Err(Failure::last(NOT_HTTPS));
    }

    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(WEBHOOK_CONNECT_TIMEOUT)
        .timeout(answer_within)
        .redirect(reqwest::redirect::Policy::none());
    if bare_host.parse::<IpAddr>().is_err() {
        builder = builder.resolve(bare_host, addr);
    }
    let unsure = |http_status| Failure {
        outcome: AlertOutcome::Unsure,
        http_status,
        why: format!("{masked} gave no clear answer; the message may have arrived"),
        may_pass: false,
        wait: None,
    };
    let client = builder
        .build()
        .map_err(|e| Failure::last(format!("cannot send: {}", e.without_url())))?;
    let mut answer = client
        .post(parsed)
        .json(payload)
        .send()
        .await
        .map_err(|e| {
            if e.is_connect() {
                Failure::passing(format!("cannot connect to {masked}"))
            } else {
                unsure(None)
            }
        })?;
    let status = answer.status().as_u16();
    // A gateway that gave up waiting may have passed it on.
    if status == 504 {
        return Err(unsure(Some(status)));
    }
    if !answer.status().is_success() {
        let wait = answer
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()?.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        let too_long =
            wait.filter(|wait| *wait > Duration::from_millis(MAX_ALERT_RETRY_BACKOFF_MS));
        return Err(Failure {
            outcome: AlertOutcome::Failed,
            http_status: Some(status),
            why: match too_long {
                Some(wait) => format!(
                    "{masked} answered HTTP {status} and asks to wait {} s",
                    wait.as_secs()
                ),
                None => format!("{masked} answered HTTP {status}"),
            },
            may_pass: matches!(status, 429 | 500..=599) && too_long.is_none(),
            wait,
        });
    }
    let Some(fields) = verdict_fields(channel.kind) else {
        return Ok(status);
    };
    let mut body = Vec::new();
    loop {
        match answer.chunk().await {
            Ok(Some(chunk)) if body.len() <= MAX_ANSWER_BYTES => body.extend_from_slice(&chunk),
            Ok(None) => break,
            _ => return Err(unsure(Some(status))),
        }
    }
    let Ok(said) = serde_json::from_slice::<Value>(&body) else {
        return Err(unsure(Some(status)));
    };
    match refusal_in(fields, &said) {
        Some(why) => Err(Failure {
            http_status: Some(status),
            ..Failure::last(format!("{masked} refused the message: {why}"))
        }),
        None => Ok(status),
    }
}

/// Where DingTalk, WeCom and Feishu, which answer 200 also to what they did not take, say so:
/// a number that is 0 for what they took, and the reason.
fn verdict_fields(kind: AlertChannelKind) -> Option<[&'static str; 2]> {
    match kind {
        AlertChannelKind::DingTalk | AlertChannelKind::WeCom => Some(["errcode", "errmsg"]),
        AlertChannelKind::Feishu => Some(["code", "msg"]),
        _ => None,
    }
}

/// Why the service did not take the message, by its answer `said`.
fn refusal_in([code, words]: [&str; 2], said: &Value) -> Option<String> {
    let number = said[code].as_i64().filter(|number| *number != 0)?;
    let words = safe(said[words].as_str().unwrap_or_default(), MAX_NAME_CHARS);
    Some(format!("{words} ({number})"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_message_names_the_host_and_never_a_path_a_query_or_a_secret() {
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
            assert_eq!(snapshot(&about(asset), None).asset, host, "{asset}");
        }
        for kind in AlertChannelKind::ALL {
            let said = render_alert_payload(kind, &snapshot(&about("origin:a.test"), None));
            let said = said.to_string();
            assert!(
                !said.contains(&token) && !said.contains("hunter2"),
                "{said}"
            );
            assert!(said.contains("a.test"), "{said}");
        }
    }

    #[test]
    fn a_service_that_refuses_inside_a_200_did_not_take_the_message() {
        let refusal = |kind, said: Value| refusal_in(verdict_fields(kind)?, &said);
        let refused = json!({ "errcode": 310_000, "errmsg": "keywords not in content" });
        let why = refusal(AlertChannelKind::DingTalk, refused);
        assert!(why.is_some_and(|why| why.contains("keywords not in content")));
        let taken = json!({ "errcode": 0, "errmsg": "ok" });
        assert_eq!(refusal(AlertChannelKind::WeCom, taken), None);
        let refused = json!({ "code": 19001, "msg": "param invalid" });
        assert!(refusal(AlertChannelKind::Feishu, refused).is_some());
    }
}
