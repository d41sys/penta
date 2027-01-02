//! The scans that guess names (paths, virtual hosts, parameters) as tasks of the registry: what
//! they found and hid, where one that ended early goes on, and another filter over answers that
//! are in already.

use std::collections::BTreeMap;
use std::sync::Arc;

use domain::{BlobStore, HeaderList, WorkspaceStore};
use proxy::active::AuditRequest;
use proxy::calibrate::{AnswerFilter, Learned};
use proxy::decode_body_for_text;
use proxy::discovery::{
    DiscoveredPath, DiscoveryCheckpoint, DiscoveryConfig, DiscoveryEvent, Hidden, Tally,
    resume_content_discovery,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::param_miner::{
    ParamMinerCheckpoint, ParamMinerEvent, needs_confirming, resume_param_miner,
};
use proxy::scan_report::{ScanEnding, Untested, UntestedReason};
use proxy::wordlists::WordSource;
use weft::Proxy;

use super::host::{ScanDeps, ScanRegistry, TaskEntry, request_from_traffic, update_and_emit};
use super::model::{ScanKind, ScanTaskSpec, seed_requests};
use crate::App;
use crate::host::Host;

/// What is left of a run that ended early.
#[derive(Debug, Clone)]
pub(super) enum Left {
    /// The seeds not worked through, each by its place in the spec and where it was; `None` was
    /// not begun.
    Seeds(Vec<(usize, Option<Box<DiscoveryCheckpoint>>)>),
    Requests(Box<ParamMinerCheckpoint>),
}

/// What a run that guesses names keeps besides its results.
#[derive(Debug, Default)]
pub(crate) struct Guessed {
    /// Answers that look like nothing is there.
    nothing: Vec<Arc<DiscoveredPath>>,
    /// How many answers the filter hid that are among the results.
    filtered: usize,
    /// What each seed's names were answered, by its place in the spec.
    seeds: BTreeMap<usize, (Tally, Vec<Learned>)>,
    /// The same of the requests whose parameters are guessed.
    requests: (Tally, Vec<Learned>),
    /// What each seed left out.
    untested: BTreeMap<usize, Untested>,
    /// What was left out of the requests before the first run.
    held_back: Untested,
    /// The rows of History the requests of the last part come from, in their order.
    rows: Vec<i64>,
    left: Option<Left>,
}

impl Guessed {
    pub(super) fn can_go_on(&self) -> bool {
        self.left.is_some()
    }

    /// The next part has the requests of `rows`. Those of `unread` are still in History and
    /// could not be read.
    pub(super) fn read_rows(&mut self, rows: Vec<i64>, unread: &[i64]) {
        if let Some(Left::Requests(at)) = &mut self.left {
            let places = self.rows.iter().enumerate();
            let places = places.filter(|(_, row)| unread.contains(row));
            at.could_not_read(&places.map(|(place, _)| place).collect::<Vec<_>>());
        }
        self.rows = rows;
    }

    pub(super) fn nothing(&self) -> Vec<Arc<DiscoveredPath>> {
        self.nothing.clone()
    }

    /// How many answers the filter hid that are only in History.
    pub(super) fn unlisted(&self) -> usize {
        self.tally().filtered.saturating_sub(self.filtered)
    }

    pub(super) fn learned(&self) -> Vec<Learned> {
        let seeds = self.seeds.values().flat_map(|(_, learned)| learned);
        seeds.chain(&self.requests.1).cloned().collect()
    }

    pub(super) fn tally(&self) -> Tally {
        self.seeds
            .values()
            .chain([&self.requests])
            .fold(Tally::default(), |sum, (one, _)| Tally {
                tried: sum.tried + one.tried,
                missing: sum.missing + one.missing,
                nothing: sum.nothing + one.nothing,
                filtered: sum.filtered + one.filtered,
                unanswered: sum.unanswered + one.unanswered,
                refused: sum.refused + one.refused,
                unusable: sum.unusable + one.unusable,
            })
    }
}

impl TaskEntry {
    /// Counts what is shown and what is hidden again.
    fn recount(&mut self) {
        self.summary.paths_found = self
            .discovered
            .iter()
            .filter(|path| path.hidden.is_none())
            .count()
            + self.params.iter().filter(|param| !param.hidden).count();
        let tally = self.guessed.tally();
        self.summary.hidden = tally.nothing;
    }

    fn log_learned(&mut self) {
        let Tally {
            unanswered,
            unusable,
            ..
        } = self.guessed.tally();
        if unanswered > 0 {
            self.log("warn", format!("{unanswered} name(s) got no answer"));
        }
        if unusable > 0 {
            self.log("info", format!("{unusable} name(s) cannot be sent"));
        }
        for learned in self.guessed.learned() {
            let repeats = if learned.repeats {
                ", repeats the name"
            } else {
                ""
            };
            let length = match (learned.varies, learned.min_length, learned.max_length) {
                (true, _, _) => "any length".to_string(),
                (_, min, max) if min == max => format!("{min} bytes"),
                (_, min, max) => format!("{min} to {max} bytes"),
            };
            let place = [learned.place.as_str(), learned.names.as_str()]
                .join(" ")
                .trim_end()
                .to_string();
            self.log(
                "info",
                format!(
                    "Nothing at {place} is answered {}, {length}{repeats}: {} hidden",
                    learned.status, learned.hidden
                ),
            );
        }
    }
}

/// The server `url` names.
fn origin(url: &str) -> Option<url::Origin> {
    url::Url::parse(url).ok().map(|url| url.origin())
}

/// Guesses the paths or the virtual hosts of the seeds that are left.
pub(super) async fn search(
    registry: &ScanRegistry,
    ui: &Option<Proxy<App>>,
    id: u64,
    spec: &ScanTaskSpec,
    ctx: AttackContext<'_>,
    control: &AttackControl,
) {
    let mut left = None;
    let mut sent = 0;
    update_and_emit(registry, ui, id, |e| {
        left = e.guessed.left.take();
        sent = e.summary.requests_sent;
    });
    let todo = match left {
        Some(Left::Seeds(seeds)) => seeds,
        _ => (0..spec.seeds.len()).map(|seed| (seed, None)).collect(),
    };
    let mut todo = todo.into_iter();
    let mut unfinished = Vec::new();
    let mut ending = ScanEnding::Completed;
    // Servers that turned the run away: their other seeds wait for the run to go on.
    let mut halted = Vec::new();
    while let Some((seed, from)) = todo.next() {
        let Some(base) = spec.seeds.get(seed) else {
            continue;
        };
        if control.is_stopped() || ending == ScanEnding::Stopped {
            ending = ScanEnding::Stopped;
            unfinished.push((seed, from));
            continue;
        }
        let server = origin(base);
        if halted.contains(&server) {
            registry.update(id, |e| {
                e.log("info", format!("Not sent: {base}, on the same server"));
            });
            unfinished.push((seed, from));
            continue;
        }
        let cfg = DiscoveryConfig {
            base_url: base.clone(),
            ..spec.discovery.clone()
        };
        let on_event = |event| match event {
            DiscoveryEvent::Directory { url } => update_and_emit(registry, ui, id, |e| {
                e.log("info", format!("Searching {url}"));
                e.summary.current_url = Some(url);
            }),
            DiscoveryEvent::Found { item } => update_and_emit(registry, ui, id, |e| {
                e.log("issue", found_line(&item));
                e.summary.paths_found += 1;
                e.discovered.push(Arc::new(item));
            }),
            DiscoveryEvent::Hidden { item } => {
                registry.update(id, |e| match item.hidden {
                    Some(Hidden::Nothing) => e.guessed.nothing.push(Arc::new(item)),
                    _ => {
                        e.guessed.filtered += 1;
                        e.discovered.push(Arc::new(item));
                    }
                });
            }
            DiscoveryEvent::Progress {
                requests_sent,
                tally,
                learned,
            } => update_and_emit(registry, ui, id, |e| {
                e.summary.requests_sent = sent + requests_sent;
                e.guessed.seeds.insert(seed, (tally, learned));
                e.recount();
            }),
        };
        let report =
            resume_content_discovery(&cfg, from.map(|at| *at), ctx, control, on_event).await;
        sent += report.requests_sent;
        let failed = report.error.is_some();
        update_and_emit(registry, ui, id, |e| {
            e.summary.requests_sent = sent;
            e.summary.items_done += usize::from(!failed && report.checkpoint.is_none());
            e.guessed.seeds.insert(seed, (report.tally, report.learned));
            e.guessed.untested.insert(seed, report.untested);
            e.recount();
            if let Some(warning) = &report.warning {
                e.log("warn", format!("{base}: {warning}"));
            }
            // The task has one ending, which a later target's can be.
            if let Some(halt) = report.halt.filter(|_| spec.seeds.len() > 1) {
                e.log("warn", format!("{base}: Ended early: {halt}"));
            }
            if let Some(err) = &report.error {
                e.log("error", format!("{base}: {err}"));
                e.summary.error = Some(err.clone());
            }
        });
        // One that could not begin is tried again too: without it the scan is not finished.
        if failed || report.checkpoint.is_some() {
            unfinished.push((seed, report.checkpoint));
        }
        if report.history_failed {
            unfinished.extend(todo);
            break;
        }
        if let Some(halt) = report.halt {
            ending = ScanEnding::Halted { halt };
            halted.push(server);
        } else if report.stopped {
            ending = ScanEnding::Stopped;
        } else if report.spent && ending == ScanEnding::Completed {
            ending = ScanEnding::BudgetSpent;
        }
    }
    update_and_emit(registry, ui, id, |e| {
        e.log_learned();
        e.guessed.left = (!unfinished.is_empty()).then_some(Left::Seeds(unfinished));
        let mut untested = Untested::default();
        for left_out in e.guessed.untested.values() {
            untested.merge(left_out.clone());
        }
        e.end(ending, untested);
    });
}

fn found_line(item: &DiscoveredPath) -> String {
    let mut line = match &item.host {
        Some(host) => format!("{} {host} at {}", item.shape.status, item.url),
        None => format!("{} {}", item.shape.status, item.url),
    };
    if item.is_directory {
        line.push_str(" (directory)");
    }
    if item.leaves_scope
        && let Some(location) = &item.location
    {
        line.push_str(&format!(
            ": redirects out of scope to {location}, not followed"
        ));
    }
    match item.unchecked {
        None => {}
        Some(UntestedReason::NotSent) => {
            line.push_str(" (not compared: the request that would tell was not sent)");
        }
        Some(_) => line.push_str(" (not compared: a name that cannot exist got no answer)"),
    }
    line
}

/// Guesses the parameters of the requests that are left.
pub(super) async fn mine(
    registry: &ScanRegistry,
    ui: &Option<Proxy<App>>,
    id: u64,
    spec: &ScanTaskSpec,
    (requests, mut held_back): (&[AuditRequest], Untested),
    ctx: AttackContext<'_>,
    control: &AttackControl,
) {
    let mut left = None;
    let mut sent = 0;
    update_and_emit(registry, ui, id, |e| {
        left = e.guessed.left.take();
        if left.is_some() {
            held_back = e.guessed.held_back.clone();
        } else {
            e.guessed.held_back = held_back.clone();
        }
        sent = e.summary.requests_sent;
        e.summary.items_total = requests.len();
        e.log(
            "info",
            format!("Mining hidden parameters on {} request(s)", requests.len()),
        );
    });
    let from = match left {
        Some(Left::Requests(at)) => Some(*at),
        _ => None,
    };
    let on_event = |event| match event {
        ParamMinerEvent::Item { index, total, url } => update_and_emit(registry, ui, id, |e| {
            e.summary.items_done = index;
            e.summary.items_total = total;
            e.log("debug", format!("[{}/{total}] {url}", index + 1));
            e.summary.current_url = Some(url);
        }),
        ParamMinerEvent::Found { param } => update_and_emit(registry, ui, id, |e| {
            // A run that went on can find a name of its last batch again.
            let known = e.params.iter().any(|held| {
                (&held.method, &held.url, held.location, &held.name)
                    == (&param.method, &param.url, param.location, &param.name)
            });
            if known {
                return;
            }
            e.log(
                "issue",
                format!(
                    "{:?} parameter `{}` on {} {} ({})",
                    param.location, param.name, param.method, param.url, param.reason
                ),
            );
            e.params.push(Arc::new(param));
            e.recount();
        }),
        ParamMinerEvent::Progress {
            requests_sent,
            tally,
            learned,
        } => update_and_emit(registry, ui, id, |e| {
            e.summary.requests_sent = sent + requests_sent;
            e.guessed.requests = (tally, learned);
            e.recount();
        }),
    };
    let mut report = resume_param_miner(requests, &spec.params, from, ctx, control, on_event).await;
    report.untested.merge(held_back);
    update_and_emit(registry, ui, id, |e| {
        e.summary.items_done = report.items_done;
        e.summary.requests_sent = sent + report.requests_sent;
        e.guessed.requests = (report.tally, report.learned);
        e.recount();
        e.log_learned();
        if let Some(warning) = &report.warning {
            e.log("warn", warning.clone());
        }
        e.guessed.left = report.checkpoint.map(Left::Requests);
        e.end(report.ending, report.untested);
    });
}

/// The answers `filter` is over, each by its exchange in History and what it measures.
type Answers = Vec<(i64, proxy::calibrate::Shape)>;

impl ScanRegistry {
    /// The answers of a task that is not running: those found, then those to names of
    /// parameters.
    fn answers(&self, id: u64) -> Option<(Answers, Answers)> {
        let mut answers = None;
        self.update(id, |e| {
            if !e.running {
                let paths = e.discovered.iter().map(|p| (p.traffic_id, p.shape));
                let params = e.params.iter().map(|p| (p.traffic_id, p.shape));
                answers = Some((paths.collect(), params.collect()));
            }
        });
        answers
    }
}

impl Host {
    /// Shows the answers of task `id` by another filter, from what History holds: nothing is
    /// sent. A run that goes on after it uses the filter too. Gives how many answers History
    /// does not hold any more, which stay shown when the filter reads the body.
    pub fn filter_scan_answers(
        &self,
        id: u64,
        filter: AnswerFilter,
        ui: Option<Proxy<App>>,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let registry = Arc::clone(&self.scan_tasks);
        let deps = ScanDeps::from_host(self);
        async move { filter_answers(registry, deps, id, filter, ui).await }
    }

    /// [`asks_first`], off the UI thread: it reads the requests from History.
    pub fn scan_asks_first(
        &self,
        spec: ScanTaskSpec,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let (store, blobs) = (self.store.clone(), self.blobs.clone());
        async move {
            tokio::task::spawn_blocking(move || asks_first(&store, &blobs, &spec))
                .await
                .map_err(|e| e.to_string())
        }
    }
}

/// How many requests whose parameters `spec` guesses take a person's word first.
fn asks_first(store: &WorkspaceStore, blobs: &BlobStore, spec: &ScanTaskSpec) -> usize {
    if spec.kind != ScanKind::ParamDiscovery {
        return 0;
    }
    let recorded = spec.traffic_ids.iter();
    let recorded = recorded
        .filter_map(|id| request_from_traffic(store, blobs, *id).ok())
        .filter(needs_confirming);
    let given = spec.requests.iter().filter(|req| needs_confirming(req));
    let seeds = seed_requests(&spec.seeds);
    recorded.count() + given.count() + seeds.iter().filter(|req| needs_confirming(req)).count()
}

/// A scan asked for through the REST API. It cannot do what a person at this computer has to:
/// pick a file, or agree that data may change.
pub(crate) fn spec_of_api(
    mut spec: serde_json::Value,
    store: &WorkspaceStore,
    blobs: &BlobStore,
) -> Result<ScanTaskSpec, String> {
    // A wordlist can be given as the plain list of its names; an empty one is the built-in list.
    if let Some(words) = spec.pointer_mut("/discovery/wordlist")
        && let Some(list) = words.as_array()
    {
        *words = if list.is_empty() {
            serde_json::json!(WordSource::default())
        } else {
            serde_json::json!({ "words": words.take() })
        };
    }
    let spec: ScanTaskSpec =
        serde_json::from_value(spec).map_err(|e| format!("Invalid scan spec: {e}"))?;
    let file = |words: &WordSource| matches!(words, WordSource::File(_));
    if file(&spec.discovery.wordlist) || spec.params.wordlist.as_ref().is_some_and(file) {
        return Err(
            "The REST API does not open wordlist files: send the names, or choose the file in Scans."
                .into(),
        );
    }
    if spec.discovery.confirmed || spec.params.confirmed {
        return Err(
            "The REST API cannot confirm requests that may change data: start this scan in Scans."
                .into(),
        );
    }
    let asks = asks_first(store, blobs, &spec);
    if spec.unconfirmed() || asks > 0 {
        return Err(
            "This scan repeats requests that may change data, so a person has to start it in Scans."
                .into(),
        );
    }
    Ok(spec)
}

/// The text of the answer History holds under `id`; `None` when it does not any more.
fn answer_text(store: &WorkspaceStore, blobs: &BlobStore, id: i64) -> Option<String> {
    let record = store.get_traffic_by_id(id).ok()??;
    let raw = match record.response_blob_hash.as_deref() {
        Some(hash) => blobs.get(hash).ok()?,
        None => Vec::new(),
    };
    let headers = HeaderList::from_json(&record.response_headers_json).unwrap_or_default();
    Some(decode_body_for_text(
        headers.get_joined("content-encoding").as_deref(),
        &raw,
    ))
}

pub(super) async fn filter_answers(
    registry: Arc<ScanRegistry>,
    deps: ScanDeps,
    id: u64,
    filter: AnswerFilter,
    ui: Option<Proxy<App>>,
) -> Result<usize, String> {
    let compiled = filter.compile()?;
    let (paths, params) = registry
        .answers(id)
        .ok_or_else(|| crate::i18n::text("scans.error.filter_running"))?;
    let (paths, params, gone) = tokio::task::spawn_blocking(move || {
        let mut gone = 0;
        let mut shown = |answers: Answers| -> Vec<bool> {
            answers
                .into_iter()
                .map(|(traffic_id, shape)| {
                    if !compiled.reads_body() {
                        return compiled.shows(&shape, "");
                    }
                    let Some(body) = answer_text(&deps.store, &deps.blobs, traffic_id) else {
                        gone += 1;
                        return true;
                    };
                    compiled.shows(&shape, &body)
                })
                .collect()
        };
        let (paths, params) = (shown(paths), shown(params));
        (paths, params, gone)
    })
    .await
    .map_err(|e| e.to_string())?;
    let mut running = false;
    update_and_emit(&registry, &ui, id, |e| {
        // It went on while the answers were read.
        if e.running {
            running = true;
            return;
        }
        for (path, shown) in e.discovered.iter_mut().zip(paths) {
            if path.hidden.is_none() != shown {
                Arc::make_mut(path).hidden = (!shown).then_some(Hidden::Filter);
            }
        }
        for (param, shown) in e.params.iter_mut().zip(params) {
            if param.hidden == shown {
                Arc::make_mut(param).hidden = !shown;
            }
        }
        if e.spec.kind == ScanKind::ParamDiscovery {
            e.spec.params.filter = filter;
        } else {
            e.spec.discovery.filter = filter;
        }
        e.recount();
    });
    if running {
        return Err(crate::i18n::text("scans.error.filter_running"));
    }
    Ok(gone)
}
