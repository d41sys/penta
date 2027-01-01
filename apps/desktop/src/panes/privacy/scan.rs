//! Finding personal data in the exchanges the workspace holds: one exchange's headers, cookies,
//! path, query and bodies read with `protect::find_pii_matches`, and a run over the
//! store that pages through the exchanges in order, off the UI thread, and hands each page of
//! groups to a sink as it goes. Bounded per exchange and in total; it stops between exchanges
//! when cancelled and its cursor says where to resume.
//!
//! A value is never kept: the groups it builds hold a type, a place, a count and a masked
//! sample ([`super::model::mask`]). Finding the value again (to highlight it in the message,
//! to reveal it on request) is [`locate`] and [`reveal`], run on the text on screen.

use std::collections::{BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use domain::store::{ScopeCheck, TrafficPage, TrafficQueryFilter, TrafficSort, TrafficSortColumn};
use domain::{BlobStore, HeaderList, TrafficRecord, WorkspaceStore};
use policy::ScopePolicy;
use protect::{PiiCategory, PiiMatch, find_pii_matches};

use super::model::{Dir, Group, GroupKey, Part, ScanFilter, mask};
use crate::host::Host;

/// Exchanges read from the store at a time; a page is also what the sink gets.
pub const PAGE: usize = 500;
/// The most exchanges one run reads.
pub const MAX_EXCHANGES: u64 = 200_000;
/// The most of one body that is read for personal data.
const MAX_BODY_BYTES: usize = 256 * 1024;
/// The most of one exchange's headers that is read.
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// The most matches one exchange adds.
const MAX_MATCHES: usize = 200;
/// The longest path a group keeps.
const MAX_PATH: usize = 256;

/// What a run reads and looks for.
#[derive(Debug, Clone)]
pub struct Job {
    pub filter: ScanFilter,
    /// Categories not looked for.
    pub off: BTreeSet<PiiCategory>,
    /// The oldest time read; none for all.
    pub since: Option<i64>,
    /// Read exchanges after this id: 0 for a fresh run, the cursor to resume.
    pub after: i64,
}

/// A page of what a run found, as groups keyed by where the values sit.
#[derive(Debug, Default)]
pub struct Page {
    pub groups: Vec<Group>,
    /// Exchanges read so far in this run.
    pub scanned: u64,
    /// The last exchange this page covers: where a stopped run resumes.
    pub last_id: i64,
}

pub enum Event {
    /// How many exchanges the run will read, at most.
    Total(u64),
    Page(Page),
}

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    Finished,
    /// Stopped at the cap of exchanges for one run.
    Capped,
    Cancelled,
    Failed(String),
}

/// Where a run reads from.
pub struct Source<'a> {
    pub store: &'a WorkspaceStore,
    pub blobs: &'a BlobStore,
    /// Keeps the exchanges whose URL it allows; none for every exchange.
    pub scope: Option<&'a ScopePolicy>,
}

/// Reads exchanges after `job.after` page by page, handing each page's groups to `sink`.
/// `cancel` is looked at between exchanges: a page cut short is still delivered, with the last
/// exchange it covers, so a resumed run misses none and counts none twice.
pub fn run(
    source: &Source<'_>,
    job: &Job,
    cancel: &AtomicBool,
    sink: &mut dyn FnMut(Event),
) -> End {
    let sort = TrafficSort {
        column: TrafficSortColumn::Id,
        descending: false,
    };
    let keep = |url: &str| source.scope.is_none_or(|s| s.url_in_scope(url));
    let host_filter = job.filter.host.trim().to_ascii_lowercase();
    let mut after = job.after;
    let mut scanned = 0u64;
    let mut first = true;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return End::Cancelled;
        }
        let filter = TrafficQueryFilter {
            after_id: Some(after),
            ..TrafficQueryFilter::default()
        };
        let page = TrafficPage {
            offset: 0,
            limit: PAGE,
        };
        let result = match source.store.query_traffic_where(
            &filter,
            sort,
            page,
            Some(ScopeCheck {
                contains: &keep,
                only: true,
            }),
        ) {
            Ok(r) => r,
            Err(e) => return End::Failed(e.to_string()),
        };
        if first {
            first = false;
            sink(Event::Total(result.total.min(MAX_EXCHANGES)));
        }
        if result.rows.is_empty() {
            return End::Finished;
        }
        let mut groups: HashMap<GroupKey, Group> = HashMap::new();
        let mut last_id = after;
        let mut stopped = false;
        for row in &result.rows {
            if cancel.load(Ordering::Relaxed) {
                stopped = true;
                break;
            }
            let rec = &row.record;
            last_id = rec.id;
            scanned += 1;
            if job.since.is_some_and(|since| rec.timestamp_ms < since)
                || (!host_filter.is_empty()
                    && !rec.host.to_ascii_lowercase().contains(&host_filter))
            {
                continue;
            }
            scan_exchange(rec, source.blobs, &job.off, &mut groups);
        }
        sink(Event::Page(Page {
            groups: groups.into_values().collect(),
            scanned,
            last_id,
        }));
        if stopped {
            return End::Cancelled;
        }
        after = last_id;
        if scanned >= MAX_EXCHANGES {
            return End::Capped;
        }
    }
}

/// Adds what one exchange holds to `groups`.
fn scan_exchange(
    rec: &TrafficRecord,
    blobs: &BlobStore,
    off: &BTreeSet<PiiCategory>,
    groups: &mut HashMap<GroupKey, Group>,
) {
    let enabled = |c: PiiCategory| !off.contains(&c);
    let mut budget = MAX_MATCHES;
    let mut add = |text: &str, dir: Dir, part: Part, path: &str| {
        if budget == 0 || text.is_empty() {
            return;
        }
        let found = find_pii_matches(text, enabled, budget);
        budget -= found.len();
        for m in found {
            let value = &text[m.start..m.end];
            let g = Group {
                category: m.category,
                host: rec.host.clone(),
                path: path.to_string(),
                dir,
                part,
                count: 1,
                validated: m.validated,
                first_ms: rec.timestamp_ms,
                last_ms: rec.timestamp_ms,
                sample: mask(value),
                exchange: Some(rec.id),
            };
            match groups.get_mut(&g.key()) {
                Some(have) => have.merge(&g),
                None => {
                    groups.insert(g.key(), g);
                }
            }
        }
    };

    let (path, query) = rec.path.split_once('?').unwrap_or((rec.path.as_str(), ""));
    let path = clip(path, MAX_PATH);
    // A value in the path is masked in the path the group keeps.
    let masked_path = {
        let found = find_pii_matches(path, enabled, MAX_MATCHES);
        if found.is_empty() {
            path.to_string()
        } else {
            mask_ranges(path, &found)
        }
    };
    add(path, Dir::Request, Part::Path, &masked_path);
    add(&decode_pct(query), Dir::Request, Part::Query, &masked_path);

    for (dir, json, hash) in [
        (
            Dir::Request,
            &rec.request_headers_json,
            rec.request_blob_hash.as_deref(),
        ),
        (
            Dir::Response,
            &rec.response_headers_json,
            rec.response_blob_hash.as_deref(),
        ),
    ] {
        let headers = if json.len() <= MAX_HEADER_BYTES {
            HeaderList::from_json(json).unwrap_or_default()
        } else {
            HeaderList::new()
        };
        for (name, value) in &headers {
            let part =
                if name.eq_ignore_ascii_case("cookie") || name.eq_ignore_ascii_case("set-cookie") {
                    Part::Cookie
                } else {
                    Part::Header
                };
            add(clip(value, MAX_HEADER_BYTES), dir, part, &masked_path);
        }
        if let Some(raw) = hash.and_then(|h| blobs.get(h).ok()) {
            let encoding = headers.get("content-encoding");
            let text = proxy::decode_body_for_text(encoding, &raw);
            let text = clip(&text, MAX_BODY_BYTES);
            let form = headers
                .get("content-type")
                .is_some_and(|t| t.contains("x-www-form-urlencoded"));
            if form {
                add(&decode_pct(text), dir, Part::Body, &masked_path);
            } else {
                add(text, dir, Part::Body, &masked_path);
            }
        }
    }
}

/// `text` cut to at most `max` bytes at a character boundary.
fn clip(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn mask_ranges(text: &str, found: &[PiiMatch]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for m in found {
        out.push_str(&text[at..m.start]);
        out.push_str(&mask(&text[m.start..m.end]));
        at = m.end;
    }
    out.push_str(&text[at..]);
    out
}

// ---- Percent-encoding ---------------------------------------------------------------------

fn hex(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).map(|d| d as u8)
}

/// `raw` with each `%XX` that is an ASCII byte decoded; a sequence for another byte stays as
/// written, so the result is always text.
fn decode_pct(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.contains('%') {
        return std::borrow::Cow::Borrowed(raw);
    }
    std::borrow::Cow::Owned(decode_pct_map(raw).0)
}

/// [`decode_pct`] and, for each byte of the result, the range of `raw` it came from.
fn decode_pct_map(raw: &str) -> (String, Vec<Range<usize>>) {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut spans = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let decoded = (bytes[i] == b'%' && i + 2 < bytes.len())
            .then(|| Some((hex(bytes[i + 1])? << 4) | hex(bytes[i + 2])?))
            .flatten()
            .filter(u8::is_ascii);
        match decoded {
            Some(b) => {
                out.push(b);
                spans.push(i..i + 3);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                spans.push(i..i + 1);
                i += 1;
            }
        }
    }
    // ASCII replaced ASCII and the rest was copied whole: still valid text.
    (String::from_utf8_lossy(&out).into_owned(), spans)
}

// ---- Finding a value again ----------------------------------------------------------------

/// The most of a message looked through when a value is found again.
const LOCATE_BYTES: usize = 1024 * 1024;

/// The matches of `g`'s type in `text` whose mask is `g`'s sample.
fn find_again(text: &str, g: &Group) -> (String, Vec<Range<usize>>, Vec<PiiMatch>) {
    if g.sample.is_empty() {
        return (String::new(), Vec::new(), Vec::new());
    }
    let (decoded, spans) = decode_pct_map(clip(text, LOCATE_BYTES));
    let found: Vec<PiiMatch> = find_pii_matches(&decoded, |c| c == g.category, 1_000)
        .into_iter()
        .filter(|m| mask(&decoded[m.start..m.end]) == g.sample)
        .collect();
    (decoded, spans, found)
}

/// Where in `text` (a message as it is shown) the values `g` stands for sit, as byte ranges of
/// `text`: a percent-encoded value is marked as written.
pub fn locate(text: &str, g: &Group) -> Vec<Range<usize>> {
    let (_, spans, found) = find_again(text, g);
    found
        .iter()
        .filter(|m| m.end > m.start)
        .map(|m| spans[m.start].start..spans[m.end - 1].end)
        .collect()
}

/// The first value `g` stands for in `text`, as written in it, for a person who asked to see
/// it. Never kept.
pub fn reveal(text: &str, g: &Group) -> Option<String> {
    let (decoded, _, found) = find_again(text, g);
    found.first().map(|m| decoded[m.start..m.end].to_string())
}

// ---- The host side ------------------------------------------------------------------------

impl Host {
    /// A run of `job` over the workspace's exchanges, on a thread of its own. `sink` is called
    /// from that thread; `cancel` stops it between exchanges.
    pub fn privacy_scan(
        &self,
        job: Job,
        cancel: Arc<AtomicBool>,
        mut sink: impl FnMut(Event) + Send + 'static,
    ) -> impl Future<Output = End> + Send + 'static {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let scope = Arc::clone(&self.scope);
        async move {
            let scope = if job.filter.in_scope_only {
                Some(scope.lock().await.clone())
            } else {
                None
            };
            tokio::task::spawn_blocking(move || {
                let source = Source {
                    store: &store,
                    blobs: &blobs,
                    scope: scope.as_ref(),
                };
                run(&source, &job, &cancel, &mut sink)
            })
            .await
            .unwrap_or_else(|e| End::Failed(e.to_string()))
        }
    }
}
