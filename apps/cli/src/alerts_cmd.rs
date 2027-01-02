//! `penta-cli alerts`: the channels told of new findings, and their delivery while a command
//! that records findings runs.

use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use domain::{
    AlertChannelConfig, AlertChannelKind, AlertDeliveryRecord, AlertOutcome, WorkspaceLayout,
    WorkspaceStore, load_manifest,
};
use policy::ScopePolicy;
use proxy::alerts::{self, AlertRetryPolicy, NewAlertChannel};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::{open_guest_store, open_reader, printable, scope_policy};

/// How many deliveries `list` shows.
const DELIVERIES_SHOWN: usize = 10;
const MAX_ADDRESS_BYTES: u64 = 8 * 1024;
/// How long a command that is done waits for its last alerts.
const FINISH_WITHIN: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Kind {
    Slack,
    Discord,
    Telegram,
    Dingtalk,
    Feishu,
    Wecom,
    /// Any other address: it is posted plain JSON.
    Webhook,
}

impl From<Kind> for AlertChannelKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Slack => Self::Slack,
            Kind::Discord => Self::Discord,
            Kind::Telegram => Self::Telegram,
            Kind::Dingtalk => Self::DingTalk,
            Kind::Feishu => Self::Feishu,
            Kind::Wecom => Self::WeCom,
            Kind::Webhook => Self::Webhook,
        }
    }
}

#[derive(Debug, Args)]
pub struct Named {
    #[arg(long)]
    workspace: PathBuf,
    /// The channel's name.
    name: String,
}

#[derive(Debug, Subcommand)]
pub enum AlertsAction {
    /// The channels, their addresses masked, and the last deliveries.
    List {
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Add a channel, or replace the one of this name. Its address is read from standard input
    /// or an environment variable, never from the command line.
    Add {
        #[command(flatten)]
        channel: Named,
        #[arg(long, value_enum)]
        kind: Kind,
        /// The environment variable that holds the webhook address (without it: standard input).
        #[arg(long, value_name = "NAME")]
        address_env: Option<String>,
        /// Alert on findings of this severity and worse.
        #[arg(long, default_value = "high", value_parser = alerts::ALERT_SEVERITIES)]
        min_severity: String,
        /// Only findings whose class holds this word (repeatable).
        #[arg(long, value_name = "WORD")]
        only: Vec<String>,
        /// No findings whose class holds this word (repeatable).
        #[arg(long, value_name = "WORD")]
        except: Vec<String>,
    },
    /// Send a channel a test message.
    Test(Named),
    /// Switch a channel on.
    On(Named),
    /// Switch a channel off and keep it.
    Off(Named),
    /// Remove a channel and its address.
    Remove(Named),
    /// Start without channels when their file is damaged. The damaged file is kept.
    Reset {
        #[arg(long)]
        workspace: PathBuf,
    },
}

impl AlertsAction {
    /// The workspace it writes.
    pub fn writes(&self) -> Option<&Path> {
        match self {
            Self::List { .. } => None,
            Self::Add { channel, .. }
            | Self::Test(channel)
            | Self::On(channel)
            | Self::Off(channel)
            | Self::Remove(channel) => Some(&channel.workspace),
            Self::Reset { workspace } => Some(workspace),
        }
    }
}

pub async fn run(action: AlertsAction) -> Result<(), String> {
    match action {
        AlertsAction::List { workspace, json } => list(&workspace, json),
        AlertsAction::Add {
            channel: Named { workspace, name },
            kind,
            address_env,
            min_severity,
            only,
            except,
        } => {
            let (store, scope) = open(&workspace)?;
            let new = NewAlertChannel {
                name,
                kind: kind.into(),
                address: read_address(address_env.as_deref())?,
                min_severity,
                only,
                except,
            };
            let name = new.name.trim().to_string();
            let channels = alerts::add_alert_channel(&store, &scope, new)?;
            println!("{}", line(find(&channels, &name)?));
            println!(
                "Findings recorded from now on are sent there: title, severity, class and host \
                 only. Try it with `penta-cli alerts test`."
            );
            Ok(())
        }
        AlertsAction::Test(Named { workspace, name }) => {
            let (store, scope) = open(&workspace)?;
            let id = find(&alerts::alert_channels(&store)?, &name)?.id.clone();
            let sent = alerts::send_test_alert(&store, &scope, &id).await?;
            if sent.status != AlertOutcome::Sent {
                return Err(printable(&sent.error_text));
            }
            println!("Sent a test message to {}.", printable(&name));
            Ok(())
        }
        AlertsAction::On(named) => switch(&named, true),
        AlertsAction::Off(named) => switch(&named, false),
        AlertsAction::Remove(Named { workspace, name }) => {
            let (store, _) = open(&workspace)?;
            let id = find(&alerts::alert_channels(&store)?, &name)?.id.clone();
            alerts::remove_alert_channel(&store, &id)?;
            println!("Removed {} and its address.", printable(&name));
            Ok(())
        }
        AlertsAction::Reset { workspace } => {
            let (store, _) = open(&workspace)?;
            let kept = alerts::reset_alert_channels(&store)?;
            println!(
                "This workspace has no alert channels now. The damaged file, which may hold \
                 addresses, is kept as {}.",
                kept.display()
            );
            Ok(())
        }
    }
}

fn switch(named: &Named, on: bool) -> Result<(), String> {
    let (store, _) = open(&named.workspace)?;
    let id = find(&alerts::alert_channels(&store)?, &named.name)?
        .id
        .clone();
    let channels = alerts::switch_alert_channel(&store, &id, on)?;
    println!("{}", line(find(&channels, &named.name)?));
    Ok(())
}

fn open(workspace: &Path) -> Result<(WorkspaceStore, ScopePolicy), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
    let store = open_guest_store(&layout.db_file)?;
    let scope = scope_policy(&layout, &manifest, &store)?;
    Ok((store, scope))
}

fn find<'a>(
    channels: &'a [AlertChannelConfig],
    name: &str,
) -> Result<&'a AlertChannelConfig, String> {
    channels
        .iter()
        .find(|channel| channel.name == name)
        .ok_or_else(|| format!("no alert channel is named '{}'", printable(name)))
}

fn read_address(env: Option<&str>) -> Result<Zeroizing<String>, String> {
    if let Some(name) = env {
        return std::env::var(name)
            .map(Zeroizing::new)
            .map_err(|_| format!("the environment variable {name} holds no address"));
    }
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err(
            "give the webhook address on standard input (`pbpaste | penta-cli alerts add …`) or \
             name the environment variable that holds it with --address-env"
                .to_string(),
        );
    }
    let mut address = Zeroizing::new(String::new());
    stdin
        .take(MAX_ADDRESS_BYTES)
        .read_to_string(&mut address)
        .map_err(|e| format!("could not read the address: {e}"))?;
    Ok(address)
}

fn line(channel: &AlertChannelConfig) -> String {
    let mut text = format!(
        "{}  {}  {}  {}  {} and worse",
        if channel.enabled { "on " } else { "off" },
        printable(&channel.name),
        channel.kind.name(),
        channel.masked_target(),
        channel.min_severity
    );
    for (label, words) in [
        ("only", &channel.vulnclass_include),
        ("except", &channel.vulnclass_exclude),
    ] {
        if !words.is_empty() {
            text.push_str(&format!("  {label} {}", printable(&words.join(", "))));
        }
    }
    text
}

fn delivery_line(record: &AlertDeliveryRecord) -> String {
    let mut text = format!(
        "{}  {}  {}",
        domain::format_epoch_ms_iso8601(record.timestamp_ms),
        record.status,
        printable(&record.channel_name)
    );
    if !record.error_text.is_empty() {
        text.push_str(&format!("  {}", printable(&record.error_text)));
    }
    text
}

fn list(workspace: &Path, json: bool) -> Result<(), String> {
    let layout = WorkspaceLayout::from_root(workspace);
    let store = open_reader(&layout)?;
    let manifest = load_manifest(&layout).map_err(|e| e.to_string())?;
    let passive_only = scope_policy(&layout, &manifest, &store)?.passive_only_lock();
    let channels = alerts::alert_channels(&store)?;
    let deliveries = store
        .list_alert_deliveries(DELIVERIES_SHOWN)
        .map_err(|e| e.to_string())?;
    let left_behind = alerts::alert_channels_left_behind(&store, &channels);
    let held = store.local_only().on;
    if json {
        let channels: Vec<_> = channels
            .iter()
            .map(|channel| {
                serde_json::json!({
                    "name": channel.name,
                    "kind": channel.kind,
                    "address": channel.masked_target(),
                    "min_severity": channel.min_severity,
                    "enabled": channel.enabled,
                    "only": channel.vulnclass_include,
                    "except": channel.vulnclass_exclude,
                })
            })
            .collect();
        let all = serde_json::json!({
            "channels": channels,
            "channels_left_behind": left_behind,
            "held_by_local_only": held,
            "passive_only": passive_only,
            "deliveries": deliveries,
        });
        let text = serde_json::to_string_pretty(&all).map_err(|e| e.to_string())?;
        println!("{text}");
        return Ok(());
    }
    if left_behind {
        println!(
            "This workspace had alert channels, but they stayed on the computer or in the folder \
             it came from. Nobody is told of new findings until you add one."
        );
    } else if channels.is_empty() {
        println!("No alert channels.");
    }
    for channel in &channels {
        println!("{}", line(channel));
    }
    if held && !channels.is_empty() {
        println!("This workspace keeps its data local, so no alert is sent.");
    } else if passive_only && !channels.is_empty() {
        println!(
            "The passive-only lock does not hold alerts back: they go to your channels, never to a target."
        );
    }
    if !deliveries.is_empty() {
        println!("Last deliveries:");
    }
    for record in &deliveries {
        println!("  {}", delivery_line(record));
    }
    Ok(())
}

/// Sends alerts while a command records findings.
pub struct Sending {
    ended: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Sending {
    pub fn start(workspace: PathBuf) -> Self {
        let (ended, end) = oneshot::channel();
        Self {
            ended,
            task: tokio::spawn(send_until(workspace, end)),
        }
    }

    /// Send what the command left waiting. After a stop, or when the time is over, the rest stays
    /// queued, and goes out with the next command or in the desktop app.
    pub async fn finish(mut self) {
        drop(self.ended);
        // It only ends early by a panic, which has been reported.
        if tokio::time::timeout(FINISH_WITHIN, &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
            // Until what was cut off is recorded as that.
            let _ = self.task.await;
            eprintln!(
                "warning: an alert channel does not answer, so some alerts may not have been \
                 sent: see `penta-cli alerts list`"
            );
        }
    }
}

async fn send_until(workspace: PathBuf, end: oneshot::Receiver<()>) {
    let layout = WorkspaceLayout::from_root(&workspace);
    let mut end = pin!(end);
    let mut store = None;
    // Said once while it lasts.
    let mut failing = false;
    let mut last = false;
    loop {
        if !last {
            last = tokio::select! {
                _ = &mut end => true,
                () = tokio::time::sleep(alerts::ALERT_POLL) => false,
            };
        }
        if crate::STARTED.is_stopped() {
            return;
        }
        if store.is_none() {
            // Not there yet while the command creates or upgrades it.
            store = WorkspaceStore::open_current(&layout.db_file).ok();
            if let Some(Err(err)) = store.as_ref().map(alerts::sync_alert_channels) {
                eprintln!("warning: alerts for new findings: {}", printable(&err));
            }
        }
        if let Some(store) = &store {
            let sent = send_waiting(&layout, store).await;
            if let Err(err) = &sent
                && !failing
            {
                eprintln!("warning: alerts for new findings: {}", printable(err));
            }
            failing = sent.is_err();
        }
        // One pass takes only so many; the last ones go on until nothing waits.
        let more = store
            .as_ref()
            .is_some_and(|store| store.finding_alerts_waiting().unwrap_or(false));
        if last && (failing || !more) {
            return;
        }
    }
}

async fn send_waiting(layout: &WorkspaceLayout, store: &WorkspaceStore) -> Result<(), String> {
    if !store.finding_alerts_waiting().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let manifest = load_manifest(layout).map_err(|e| e.to_string())?;
    let scope = scope_policy(layout, &manifest, store)?;
    let retry = AlertRetryPolicy::default();
    for record in alerts::deliver_new_findings(store, &scope, &retry).await? {
        if record.status != AlertOutcome::Sent {
            eprintln!("warning: alert not sent: {}", delivery_line(&record));
        }
    }
    Ok(())
}
