//! Content discovery: guesses the files and folders under a URL, or the virtual hosts one
//! address answers for.
//!
//! What the server answers for names that cannot exist is learned first, for each folder and
//! each kind of name ([`crate::calibrate`]), and an answer that looks like it is hidden. One that
//! does not is reported only once a fresh name that cannot exist, in the same place, was
//! answered otherwise: that catches the kinds of name nothing was learned about, and a server
//! whose answers change half way. When it turns the run away, the run ends and says so.
//!
//! Every request goes through the scope-gated replay path and is recorded as Discovery traffic.
//! A virtual host is asked for in the `Host` header and the TLS handshake of a request to the
//! fixed address, and scope must allow both: the address, and the name at that port.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use domain::HeaderList;
use futures_util::StreamExt as _;
use policy::{ActionRisk, PolicyDecision};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::active::{AuditRequest, canary};
use crate::calibrate::{
    AnswerFilter, CompiledFilter, Learned, Look, Nothing, Shape, is_throttled, turns_away,
};
use crate::intruder::{AttackContext, AttackControl};
use crate::intruder_rank::hash64;
use crate::replay::{
    ForeignHost, Refusals, ReplayError, ReplayOptions, ReplayRequest, replay_with_options,
};
use crate::scan_report::{Halt, Untested, UntestedReason};
use crate::suite::ToolSource;
use crate::wordlists::{FileState, Word, WordReader, WordSource, unreadable};

pub const MAX_DISCOVERY_REQUESTS: usize = 1_000_000;
const MAX_DISCOVERY_CONCURRENCY: usize = 32;
/// Where the name goes in [`DiscoveryConfig::hosts`].
pub const HOST_PLACE: &str = "FUZZ";

/// The times a request is sent that the server turns away for being one too many; the pace waits
/// longer before each.
const THROTTLED_TRIES: usize = 3;
/// Requests in a row without an answer that end a run.
const MAX_SILENT: usize = 10;
/// The times a request is sent whose answer decides what every other answer means.
const DECIDING_TRIES: usize = 3;
/// The times what is learned about one kind of name may change.
const MAX_RELEARNED: usize = 5;
/// Names remembered so that none is tried twice; a list with more may repeat later ones.
pub(crate) const MAX_REMEMBERED: usize = 500_000;
/// Places and kinds of name what was learned is kept for, past those the run is in.
const MAX_LEARNED: usize = 200;
/// Answers hidden for looking like nothing that are listed; the rest are counted.
pub const MAX_LISTED_HIDDEN: usize = 1_000;
/// Answers hidden by the person's filter that are listed, for another filter to show.
pub const MAX_LISTED_FILTERED: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoveryConfig {
    /// Folder to start in, e.g. `https://app.test/` or `https://app.test/static/`. With
    /// [`Self::hosts`], the address and the page every host is asked for.
    pub base_url: String,
    /// The virtual hosts to guess, e.g. `FUZZ.example.test`. `None` guesses paths.
    pub hosts: Option<String>,
    pub method: String,
    /// A person agreed to send a method that may change data.
    pub confirmed: bool,
    pub wordlist: WordSource,
    /// Extensions appended to names without one (e.g. `php`, `bak`); the bare name is always tried.
    pub extensions: Vec<String>,
    /// How many levels below the base folder to search found folders. Only methods that change
    /// nothing go down.
    pub max_depth: usize,
    pub max_requests: usize,
    pub concurrency: usize,
    pub filter: AnswerFilter,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            hosts: None,
            method: "GET".into(),
            confirmed: false,
            wordlist: WordSource::default(),
            extensions: Vec::new(),
            max_depth: 1,
            max_requests: 5_000,
            concurrency: 8,
            filter: AnswerFilter::default(),
        }
    }
}

/// Whether a request with `method` only reads.
#[must_use]
pub fn only_reads(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS")
}

/// Whether `pattern` is a host name with one [`HOST_PLACE`], under a domain that stays fixed.
#[must_use]
pub fn is_host_pattern(pattern: &str) -> bool {
    let fixed = pattern.replacen(HOST_PLACE, "", 1);
    fixed.len() < pattern.len()
        && !fixed.contains(HOST_PLACE)
        && fixed
            .trim_matches(['.', '-'])
            .contains(|c: char| c.is_ascii_alphanumeric())
        && named_host(pattern, "x").is_some()
}

/// The host `name` makes of `pattern`; `None` when it is no host name.
fn named_host(pattern: &str, name: &str) -> Option<String> {
    match url::Host::parse(&pattern.replacen(HOST_PLACE, name, 1)).ok()? {
        url::Host::Domain(host)
            if host.len() <= 253
                && host.split('.').all(|label| (1..=63).contains(&label.len())) =>
        {
            Some(host)
        }
        _ => None,
    }
}

/// Why an answer is not shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hidden {
    /// It looks like the answers to names that cannot exist.
    Nothing,
    /// The person's own filter.
    Filter,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPath {
    pub method: String,
    pub url: String,
    /// The virtual host asked for at `url`.
    pub host: Option<String>,
    #[serde(flatten)]
    pub shape: Shape,
    pub is_directory: bool,
    pub location: Option<String>,
    /// `location` leads out of scope. It is never followed.
    pub leaves_scope: bool,
    pub traffic_id: i64,
    pub hidden: Option<Hidden>,
    /// Why it was compared with no name that cannot exist: that one got no answer, or what it
    /// takes was not sent.
    #[serde(default)]
    pub unchecked: Option<UntestedReason>,
}

/// How many names got which answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    /// Names worked through: all but [`Self::unanswered`].
    pub tried: usize,
    /// Answered 404 or 410.
    pub missing: usize,
    /// Hidden for looking like nothing is there.
    pub nothing: usize,
    /// Hidden by the person's filter.
    pub filtered: usize,
    /// Names still without an answer. A run that goes on tries them again.
    pub unanswered: usize,
    /// Refused by scope or a `Host` rule, and not sent.
    pub refused: usize,
    /// Lines of the list that are no name.
    pub unusable: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DiscoveryEvent {
    Directory {
        url: String,
    },
    Found {
        item: DiscoveredPath,
    },
    Hidden {
        item: DiscoveredPath,
    },
    Progress {
        requests_sent: usize,
        tally: Tally,
        learned: Vec<Learned>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct DiscoveryReport {
    pub found: Vec<DiscoveredPath>,
    /// The first [`MAX_LISTED_HIDDEN`] and [`MAX_LISTED_FILTERED`] answers that are not shown.
    pub hidden: Vec<DiscoveredPath>,
    /// What the server answers for names that do not exist, and, as `tally`, over every part of
    /// a run that went on.
    pub learned: Vec<Learned>,
    pub tally: Tally,
    pub directories_scanned: usize,
    pub requests_sent: usize,
    pub stopped: bool,
    /// Why the run ended itself.
    pub halt: Option<Halt>,
    pub error: Option<String>,
    /// `error` says History could not record a request that was sent: nothing more is to be
    /// sent.
    pub history_failed: bool,
    /// How many requests scope or a `Host` rule refused, and why the first one was.
    pub warning: Option<String>,
    /// The budget ended the run.
    pub spent: bool,
    /// Names that got no answer or were not sent, and a folder nothing can be said of, over
    /// every part of a run that went on. One that got its answer since is no longer here.
    pub untested: Untested,
    /// Where the run goes on from; `None` when every name got an answer.
    pub checkpoint: Option<Box<DiscoveryCheckpoint>>,
}

/// Where a run was when it ended early.
#[derive(Debug, Clone)]
pub struct DiscoveryCheckpoint {
    /// The folders it was in and has names left for, and which of them are done.
    begun: VecDeque<(Folder, Done)>,
    queue: VecDeque<Folder>,
    visited: BTreeSet<String>,
    book: Book,
    tally: Tally,
    /// The names and the folders that were refused.
    refused: Untested,
    /// The folder whose names that cannot exist got no answer, which ended the run.
    unlearned: Option<String>,
    directories_scanned: usize,
    file: Option<FileState>,
}

impl DiscoveryCheckpoint {
    /// What a run that ends here left out, asking by `method`.
    fn untested(&self, method: &str) -> Untested {
        let mut untested = self.refused.clone();
        let silent = self.begun.iter().flat_map(|(_, done)| done.silent.values());
        for url in silent.chain(&self.unlearned) {
            untested.add_request(&request(method, url), UntestedReason::NoAnswer);
        }
        untested
    }
}

/// The request for `url`, as a list of what was not tested names it.
fn request(method: &str, url: &str) -> AuditRequest {
    AuditRequest {
        method: method.to_string(),
        url: url.to_string(),
        headers: HeaderList::new(),
        body: Vec::new(),
    }
}

#[derive(Debug, Clone)]
struct Folder {
    url: Url,
    depth: usize,
}

/// Which names of a list are done: all before `next` but those in `left`.
#[derive(Debug, Clone, Default)]
struct Done {
    next: usize,
    left: BTreeSet<usize>,
    /// Those of `left` that were sent and got no answer, with the URL of each.
    silent: BTreeMap<usize, String>,
    /// The list was walked to its end: what is left got no answer.
    finished: bool,
}

impl Done {
    fn holds(&self, at: usize) -> bool {
        at < self.next && !self.left.contains(&at)
    }

    fn reach(&mut self, at: usize) {
        if at >= self.next {
            self.left.extend(self.next..=at);
            self.next = at + 1;
        }
    }

    /// `at` is done; whether it had got no answer before.
    fn insert(&mut self, at: usize) -> bool {
        self.reach(at);
        self.left.remove(&at);
        self.silent.remove(&at).is_some()
    }

    /// `at`, which asked for `url`, got no answer; false when it had got none before either.
    fn no_answer(&mut self, at: usize, url: String) -> bool {
        self.reach(at);
        self.silent.insert(at, url).is_none()
    }
}

/// A place and a kind of name in it: what a server answers for nothing goes by both.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    /// The folder's URL, or the pattern of the hosts.
    place: String,
    kind: NameKind,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum NameKind {
    Plain,
    /// Ends so, with its dot.
    Extension(String),
    /// Begins so, with its dot: servers keep rules for names like `.ht…`.
    Dotted(String),
}

impl NameKind {
    fn of(name: &str) -> (Self, bool) {
        let path = name.split('?').next().unwrap_or_default();
        let slash = path.ends_with('/');
        let last = path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        let kind = if last.starts_with('.') {
            Self::Dotted(last.chars().take(3).collect())
        } else {
            match last.rsplit_once('.') {
                Some((_, extension)) if !extension.is_empty() => {
                    Self::Extension(format!(".{}", extension.to_ascii_lowercase()))
                }
                _ => Self::Plain,
            }
        };
        (kind, slash)
    }

    fn shown(&self) -> String {
        match self {
            Self::Plain => String::new(),
            Self::Extension(extension) => extension.clone(),
            Self::Dotted(start) => format!("{start}*"),
        }
    }

    /// A name of this kind that no application has, unique per call. `size` sets how long it is:
    /// a length that follows the name's shows only between names of different lengths.
    fn impossible(&self, size: usize) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let fresh = || {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            canary(&format!("missing{n}"))
        };
        let name = match size % 3 {
            0 => fresh().chars().take(7).collect(),
            1 => fresh(),
            _ => fresh() + &fresh(),
        };
        match self {
            Self::Plain => name,
            Self::Extension(extension) => name + extension,
            Self::Dotted(start) => format!("{start}{name}"),
        }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    key: Key,
    nothing: Nothing,
    learned: Learned,
    /// Compared with answers; off once the run learns the place anew.
    live: bool,
}

/// Whether two answers, `None` for a 404, are not the same page.
fn differs(one: Option<&Look>, other: Option<&Look>) -> bool {
    match (one, other) {
        (Some(one), Some(other)) => one.is_another_page(other),
        (one, other) => one.is_some() != other.is_some(),
    }
}

/// What was learned about names that cannot exist.
#[derive(Debug, Clone, Default)]
struct Book {
    /// In the order it was learned.
    entries: Vec<Entry>,
    /// The kinds of names that were answered 404 or 410, for which there is no entry.
    missing: BTreeSet<Key>,
}

impl Book {
    /// Whether anything was learned about names of `key`.
    fn knows(&self, key: &Key) -> bool {
        self.missing.contains(key) || self.of_key(key).next().is_some()
    }

    /// Whether `look`, got for a name of `key`, is known for this kind of name or for plain
    /// ones, there or in a folder above. What another kind gets says nothing: a server often
    /// refuses a few names with the page it blocks with.
    fn explains(&self, key: &Key, look: &Look) -> bool {
        self.entries
            .iter()
            .filter(|e| e.live && key.place.starts_with(&e.key.place))
            .filter(|e| e.key.kind == key.kind || e.key.kind == NameKind::Plain)
            .any(|e| e.nothing.matches(look))
    }

    /// Learns names of `key` anew: some are `missing`, and the others are answered as `learned`.
    fn learn_anew(&mut self, key: &Key, learned: Vec<Nothing>, missing: bool) {
        for entry in &mut self.entries {
            entry.live &= entry.key != *key;
        }
        if missing {
            self.missing.insert(key.clone());
        } else {
            self.missing.remove(key);
        }
        for nothing in learned {
            self.learn(key, nothing);
        }
    }

    /// Keeps the one answer `first` to a name of `key`, `None` for a 404, as what the server did
    /// before it changed.
    fn know(&mut self, key: &Key, first: Option<&Look>) {
        match first {
            None => {
                self.missing.insert(key.clone());
            }
            Some(look) if self.find(key, look).is_none() => {
                for nothing in Nothing::of(std::slice::from_ref(look)) {
                    self.learn(key, nothing);
                }
            }
            Some(_) => {}
        }
    }

    /// What `look` is like of what was learned about this kind of name, in its place or in a
    /// folder above it.
    fn find(&mut self, key: &Key, look: &Look) -> Option<&mut Entry> {
        self.entries.iter_mut().rev().find(|e| {
            e.live
                && e.key.kind == key.kind
                && key.place.starts_with(&e.key.place)
                && e.nothing.matches(look)
        })
    }

    /// Whether `look` is nothing being there, which is then counted.
    fn hides(&mut self, key: &Key, look: &Look) -> bool {
        self.find(key, look)
            .map(|entry| entry.learned.hidden += 1)
            .is_some()
    }

    fn of_key(&self, key: &Key) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(move |e| e.live && e.key == *key)
    }

    fn learn(&mut self, key: &Key, nothing: Nothing) {
        // A list of many folders does not keep them all: what is above this one stays.
        if self.entries.len() >= MAX_LEARNED
            && let Some(at) = self
                .entries
                .iter()
                .position(|e| !key.place.starts_with(&e.key.place))
        {
            self.entries.remove(at);
        }
        self.entries.push(Entry {
            learned: nothing.learned(key.place.clone(), key.kind.shown()),
            key: key.clone(),
            nothing,
            live: true,
        });
    }

    /// For a person: what was learned, with the answers hidden by it.
    fn learned(&self) -> Vec<Learned> {
        self.entries
            .iter()
            .filter(|e| e.live || e.learned.hidden > 0)
            .map(|e| Learned {
                hidden: e.learned.hidden,
                ..e.nothing
                    .learned(e.learned.place.clone(), e.learned.names.clone())
            })
            .collect()
    }
}

/// One request: where it goes, and what of it an answer may repeat.
struct Target {
    url: String,
    /// What the `Host` header names instead of the URL's host.
    host: Option<String>,
    sent: Vec<String>,
}

struct Reply {
    shape: Shape,
    body: String,
    location: Option<String>,
    traffic_id: i64,
    throttled: bool,
}

impl Reply {
    fn look(&self, sent: &[String]) -> Look {
        Look::of(
            self.shape.status,
            self.location.as_deref(),
            &self.body,
            self.shape.length,
            sent,
        )
    }
}

enum Asked {
    Got(Reply),
    Silent,
    Refused,
    /// The run is over, and this was not answered for good.
    Over,
}

/// The answer to a name that cannot exist.
enum Probed {
    Look(Look),
    /// 404 or 410.
    Missing,
    /// It got none.
    Unknown,
    /// It was not sent.
    Refused,
    Over,
}

/// What an answer that is new for names that cannot exist says of the server.
enum Turned {
    /// It turns the run away.
    Away,
    /// It answers other requests as before.
    No,
    /// The request that would say so is not one to send.
    Unsure,
    Over,
}

/// What became of one name.
enum Verdict {
    /// Not tried to the end: the run is over.
    Undone,
    Missing,
    /// The URL that got no answer.
    Silent(String),
    /// The URL that was not sent.
    Refused(String),
    Unusable,
    Nothing(Target, Reply),
    Real {
        target: Target,
        reply: Reply,
        unchecked: Option<UntestedReason>,
    },
}

/// Whether a name that got an answer is there.
enum Judged {
    /// A name that cannot exist was answered otherwise, or why that is not known.
    Real {
        unchecked: Option<UntestedReason>,
    },
    Nothing,
    Over,
}

struct Run<'a> {
    cfg: &'a DiscoveryConfig,
    ctx: AttackContext<'a>,
    control: &'a AttackControl,
    base: Url,
    /// The names an application has for `cfg.extensions`.
    extensions: Vec<String>,
    budget: usize,
    sent: AtomicUsize,
    /// A request was due and the budget had none left.
    spent: AtomicBool,
    /// Requests in a row without an answer.
    silent: AtomicUsize,
    last_failure: Mutex<Option<String>>,
    refused: Refusals,
    /// The signed scope it runs under no longer holds, so every request would be refused.
    unsigned: AtomicBool,
    halt: Mutex<Option<Halt>>,
    /// The folder whose names that cannot exist got no answer.
    unlearned: Mutex<Option<String>>,
    error: Mutex<Option<(String, bool)>>,
    book: Mutex<Book>,
    /// How often what was learned about a kind of name changed.
    relearned: Mutex<BTreeMap<Key, usize>>,
    /// Held while something is learned, so that the requests under way do not learn it again.
    learning: tokio::sync::Mutex<()>,
}

fn lock<T>(held: &Mutex<T>) -> MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `name` as it goes in a URL's path and query: percent-encoded where it must be, its own
/// escapes kept. `None` when it is empty or climbs out of the folder.
fn encoded_name(name: &[u8]) -> Option<String> {
    use std::fmt::Write as _;
    let start = name.iter().position(|&b| b != b'/')?;
    let name = &name[start..];
    let mut out = String::with_capacity(name.len());
    for (at, &byte) in name.iter().enumerate() {
        let escape = byte == b'%'
            && name
                .get(at + 1..at + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit));
        if escape || byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    let path = out.split('?').next().unwrap_or_default();
    let climbs = path.split('/').any(|segment| {
        matches!(
            segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
            "." | ".."
        )
    });
    (!path.is_empty() && !climbs).then_some(out)
}

fn decoded(name: &str) -> String {
    percent_encoding::percent_decode_str(name)
        .decode_utf8_lossy()
        .into_owned()
}

/// The names to try in one folder, with the extensions, none twice.
struct Names {
    words: WordReader,
    extensions: Vec<String>,
    seen: HashSet<u64>,
    due: VecDeque<Vec<u8>>,
}

impl Names {
    fn new(words: WordReader, extensions: Vec<String>) -> Self {
        Self {
            words,
            extensions,
            seen: HashSet::new(),
            due: VecDeque::new(),
        }
    }

    fn is_new(&mut self, name: &[u8]) -> bool {
        let hash = hash64(name);
        !self.seen.contains(&hash) && (self.seen.len() >= MAX_REMEMBERED || self.seen.insert(hash))
    }
}

impl Iterator for Names {
    type Item = std::io::Result<Word>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(name) = self.due.pop_front() {
                return Some(Ok(if self.is_new(&name) {
                    Word::Name(name)
                } else {
                    Word::Reading
                }));
            }
            let word = match self.words.next()? {
                Ok(Word::Name(word)) => word,
                other => return Some(other),
            };
            let start = word.iter().position(|&b| b != b'/').unwrap_or(word.len());
            let word = &word[start..];
            let last = word.rsplit(|&b| b == b'/').next().unwrap_or_default();
            if !last.is_empty() && !last.contains(&b'.') && !last.contains(&b'?') {
                self.due.extend(
                    self.extensions
                        .iter()
                        .map(|extension| [word, extension.as_bytes()].concat()),
                );
            }
            self.due.push_front(word.to_vec());
        }
    }
}

fn folder_of(base: &str) -> Option<Url> {
    let mut url = Url::parse(base).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Some(url)
}

/// A hit that names a folder: a redirect to the same URL with a trailing slash, or a forbidden
/// or sign-in answer for a name without an extension.
fn looks_like_directory(url: &str, reply: &Reply) -> bool {
    let Ok(asked) = Url::parse(url) else {
        return false;
    };
    let last = asked.path().rsplit('/').next().unwrap_or_default();
    if last.is_empty() || last.contains('.') || asked.query().is_some() {
        return false;
    }
    match reply.shape.status {
        301 | 302 | 307 | 308 => reply
            .location
            .as_deref()
            .and_then(|to| asked.join(to.trim()).ok())
            .is_some_and(|to| {
                to.host_str() == asked.host_str() && to.path() == format!("{}/", asked.path())
            }),
        401 | 403 => true,
        _ => false,
    }
}

impl<'a> Run<'a> {
    fn over(&self) -> bool {
        self.is_stopped()
            || self.spent.load(Ordering::Relaxed)
            || lock(&self.halt).is_some()
            || lock(&self.error).is_some()
    }

    fn is_stopped(&self) -> bool {
        self.control.is_stopped() || self.unsigned.load(Ordering::Relaxed)
    }

    /// The scope refused a request with `reason`.
    fn denied(&self, reason: String) -> Asked {
        if self.ctx.policy.signed_refusal().is_some() {
            self.unsigned.store(true, Ordering::Relaxed);
            return Asked::Over;
        }
        self.refused.note(reason);
        Asked::Refused
    }

    fn end(&self, halt: Halt) {
        lock(&self.halt).get_or_insert(halt);
    }

    fn fail(&self, why: String, history: bool) {
        lock(&self.error).get_or_insert((why, history));
    }

    fn is_missing(&self, status: u16) -> bool {
        // A host that answers 404 for the page asked for is still a host.
        self.cfg.hosts.is_none() && matches!(status, 404 | 410)
    }

    /// The request for `name`, percent-encoded, in `place`.
    fn target(&self, place: &str, name: &str) -> Option<Target> {
        if let Some(pattern) = &self.cfg.hosts {
            let host = named_host(pattern, name)?;
            return Some(Target {
                url: self.base.to_string(),
                sent: vec![host.clone(), name.to_string()],
                host: Some(host),
            });
        }
        let url = Url::parse(&format!("{place}{name}")).ok()?;
        let path = url.path().to_string();
        let mut sent = vec![name.to_string(), path];
        for part in [name, url.path()] {
            let plain = decoded(part);
            if plain != part {
                sent.push(plain);
            }
        }
        Some(Target {
            url: url.to_string(),
            host: None,
            sent,
        })
    }

    /// The base URL as the host `name` has it, at the port connected to.
    fn url_as(&self, name: &str) -> String {
        let mut url = self.base.clone();
        // The name is one `url` read from a host already.
        let _ = url.set_host(Some(name));
        url.to_string()
    }

    /// What `target` asks for, as a URL.
    fn asked_url(&self, target: &Target) -> String {
        match &target.host {
            Some(name) => self.url_as(name),
            None => target.url.clone(),
        }
    }

    /// The `Host` value for `name` at the port connected to.
    fn authority(&self, name: &str) -> String {
        match self.base.port() {
            Some(port) => format!("{name}:{port}"),
            None => name.to_string(),
        }
    }

    fn reserve(&self) -> bool {
        let took = self
            .sent
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |sent| {
                (sent < self.budget).then_some(sent + 1)
            })
            .is_ok();
        if !took {
            self.spent.store(true, Ordering::Relaxed);
        }
        took
    }

    /// Sends `target`, again while the server says there are too many requests.
    async fn ask(&self, target: &Target) -> Asked {
        let named = target.host.as_deref().map(|name| self.url_as(name));
        for url in [Some(&target.url), named.as_ref()].into_iter().flatten() {
            if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } =
                self.ctx.policy.evaluate_url(url, ActionRisk::Active)
            {
                return self.denied(reason);
            }
        }
        let Some(host) = self.base.host_str().map(str::to_string) else {
            return Asked::Refused;
        };
        let mut headers = HeaderList::new();
        if let Some(name) = &target.host {
            headers.set("Host", self.authority(name));
        }
        let req = ReplayRequest {
            method: self.cfg.method.clone(),
            url: target.url.clone(),
            headers,
            body: Vec::new(),
        };
        for attempt in 1.. {
            if !self.control.proceed().await || self.over() || !self.reserve() {
                return Asked::Over;
            }
            let Some(_slot) = self.control.paced(self.ctx.pacer, &host).await else {
                return Asked::Over;
            };
            let options = ReplayOptions {
                blobs: self.ctx.blobs,
                bus: self.ctx.bus,
                tool_source: ToolSource::Discovery,
                foreign_host: ForeignHost::IfInScope,
                host_in_tls: true,
                ..ReplayOptions::default()
            };
            let sent = self
                .control
                .in_flight(replay_with_options(
                    &req,
                    self.ctx.policy,
                    self.ctx.store,
                    options,
                ))
                .await;
            let resp = match sent {
                // Nothing may be concluded from what is missing in an answer that broke off.
                Ok(resp) if resp.broke_off() => {
                    return self.went_silent(resp.cut.map(|cut| cut.to_string()));
                }
                Ok(resp) => resp,
                Err(err @ (ReplayError::Unrecorded { .. } | ReplayError::Vault(_))) => {
                    self.fail(err.to_string(), true);
                    return Asked::Over;
                }
                Err(ReplayError::PolicyDenied(reason)) => return self.denied(reason),
                Err(_) if self.control.is_stopped() => return Asked::Over,
                Err(err) => return self.went_silent(Some(err.to_string())),
            };
            self.silent.store(0, Ordering::Relaxed);
            let retry_after = resp.headers.get("retry-after");
            self.ctx
                .pacer
                .record_status(&host, resp.status_code, retry_after);
            let throttled = is_throttled(resp.status_code, retry_after);
            if throttled && attempt < THROTTLED_TRIES {
                continue;
            }
            let length = (self.cfg.method == "HEAD")
                .then(|| resp.headers.get("content-length")?.trim().parse().ok())
                .flatten()
                // The server says what it likes: sums are made with it.
                .map(|length: usize| length.min(u32::MAX as usize))
                .unwrap_or(resp.body_utf8.len());
            return Asked::Got(Reply {
                shape: Shape::of(resp.status_code, &resp.body_utf8, length, resp.duration_ms),
                location: resp.headers.get("location").map(str::to_string),
                body: resp.body_utf8,
                traffic_id: resp.traffic_id,
                throttled,
            });
        }
        Asked::Over
    }

    fn went_silent(&self, why: Option<String>) -> Asked {
        *lock(&self.last_failure) = why;
        if self.silent.fetch_add(1, Ordering::Relaxed) + 1 >= MAX_SILENT {
            self.end(Halt::NoAnswer);
        }
        Asked::Silent
    }

    /// [`Self::ask`] for an answer that decides what every other one means: without it nothing
    /// can be said, so none ends the run.
    async fn ask_firmly(&self, target: &Target) -> Asked {
        for _ in 0..DECIDING_TRIES {
            match self.ask(target).await {
                Asked::Silent if self.over() => return Asked::Over,
                Asked::Silent => {}
                asked => return asked,
            }
        }
        self.end(Halt::NoAnswer);
        Asked::Over
    }

    /// Asks for a name of `key` that cannot exist.
    async fn probe(&self, key: &Key, size: usize) -> Probed {
        let Some(target) = self.target(&key.place, &key.kind.impossible(size)) else {
            return Probed::Refused;
        };
        let asked = self.ask(&target).await;
        self.probed(&target, asked)
    }

    /// [`Self::probe`] for an answer that decides what the others mean: a look, or `None` for a
    /// 404. Nothing when the run is over, as it is without one.
    async fn probe_firmly(&self, key: &Key, size: usize) -> Option<Option<Look>> {
        let target = self.target(&key.place, &key.kind.impossible(size));
        let probed = match &target {
            Some(target) => self.probed(target, self.ask_firmly(target).await),
            None => Probed::Refused,
        };
        match probed {
            Probed::Look(look) => Some(Some(look)),
            Probed::Missing => Some(None),
            Probed::Over => None,
            // The scope took the others, so it changed: the place is learned when it goes on.
            Probed::Unknown | Probed::Refused => {
                self.end(Halt::NoAnswer);
                None
            }
        }
    }

    fn probed(&self, target: &Target, asked: Asked) -> Probed {
        match asked {
            Asked::Got(reply) if reply.throttled => {
                self.end(Halt::RateLimited);
                Probed::Over
            }
            Asked::Got(reply) if self.is_missing(reply.shape.status) => Probed::Missing,
            Asked::Got(reply) => Probed::Look(reply.look(&target.sent)),
            Asked::Silent if self.over() => Probed::Over,
            Asked::Silent => Probed::Unknown,
            Asked::Refused => Probed::Refused,
            Asked::Over => Probed::Over,
        }
    }

    /// The plain names of `folder`, which are asked about before any other.
    fn plain(&self, folder: &Folder) -> Key {
        Key {
            place: self
                .cfg
                .hosts
                .clone()
                .unwrap_or_else(|| folder.url.to_string()),
            kind: NameKind::Plain,
        }
    }

    /// Learns what nothing looks like in `folder`, for plain names and each extension. False
    /// when its names are out of scope, which ends the run when it is the one asked for.
    async fn calibrate(&self, folder: &Folder) -> bool {
        let plain = self.plain(folder);
        let root = self.root();
        // What is asked for below stays known until it is learned anew: a server that turns the
        // run away since is told by it.
        for entry in &mut lock(&self.book).entries {
            let asked_for = match &entry.key.kind {
                NameKind::Plain => true,
                NameKind::Extension(extension) => self.extensions.contains(extension),
                NameKind::Dotted(_) => false,
            };
            entry.live &= asked_for || entry.key.place != plain.place;
        }
        let kinds = std::iter::once((NameKind::Plain, 3)).chain(
            self.extensions
                .iter()
                .map(|extension| (NameKind::Extension(extension.clone()), 2)),
        );
        for (kind, probes) in kinds {
            let key = Key {
                place: plain.place.clone(),
                kind,
            };
            // `None` is a 404.
            let (mut answers, mut silent) = (Vec::new(), false);
            for size in 0..probes {
                match self.probe(&key, size).await {
                    Probed::Look(look) => answers.push(Some(look)),
                    Probed::Missing => answers.push(None),
                    Probed::Unknown => silent = true,
                    Probed::Refused => {}
                    Probed::Over => return true,
                }
            }
            // The last one is unlike the first: a rule for long names, or a server that began
            // to answer all so. A short one tells, and then what it did before is known.
            let mut changed = false;
            if let [first, .., last] = &answers[..]
                && differs(first.as_ref(), last.as_ref())
            {
                let Some(again) = self.probe_firmly(&key, 0).await else {
                    return true;
                };
                changed = differs(first.as_ref(), again.as_ref());
                if changed {
                    lock(&self.book).know(&key, first.as_ref());
                }
                answers.push(again);
            }
            if answers.is_empty() {
                if key.kind != NameKind::Plain {
                    continue;
                }
                // Without this nothing could be told from a page that is there.
                if silent {
                    *lock(&self.unlearned) = Some(folder.url.to_string());
                    self.end(Halt::NoAnswer);
                    return true;
                }
                if folder.depth == 0 {
                    self.fail(
                        format!(
                            "names that cannot exist under {} have to be in scope too, to learn \
                             what the server answers for them: {}",
                            plain.place,
                            self.refused.warning().unwrap_or_default()
                        ),
                        false,
                    );
                }
                return false;
            }
            let missing = answers.iter().any(Option::is_none);
            let mut looks: Vec<Look> = answers.into_iter().flatten().collect();
            let learned = Nothing::of(&looks);
            // An answer not seen before may be a rule of this folder, or the server turning the
            // run away since: what is known here says which, or else the folder it began with.
            let compared_in = {
                let book = lock(&self.book);
                let all = looks.len();
                looks.retain(|look| !book.explains(&key, look));
                if looks.is_empty() || (!changed && (missing || looks.len() < all)) {
                    None
                } else if changed || book.knows(&key) {
                    Some(folder)
                } else {
                    book.knows(&self.plain(&root)).then_some(&root)
                }
            };
            if let Some(known) = compared_in {
                let new = Nothing::of(&looks);
                match self.turned_away(&key, &new, known).await {
                    Turned::Over => return true,
                    Turned::Away => {
                        self.blocked(&new);
                        return true;
                    }
                    // Not learned, so that each name is compared and none is hidden by it.
                    Turned::Unsure => continue,
                    Turned::No => {}
                }
            }
            lock(&self.book).learn_anew(&key, learned, missing);
        }
        true
    }

    /// The folder the run began with.
    fn root(&self) -> Folder {
        Folder {
            url: self.base.clone(),
            depth: 0,
        }
    }

    /// The page of `folder` itself. `None` when asking for it may change it.
    fn page_of(&self, folder: &Folder) -> Option<Target> {
        only_reads(&self.cfg.method).then(|| Target {
            url: folder.url.to_string(),
            host: None,
            sent: vec![folder.url.path().to_string()],
        })
    }

    /// Ends the run: the server answers everything as `learned`, and did not before. That page
    /// is not kept: a run that goes on is told again by what was known before it, and a folder
    /// may refuse its own names with the same page.
    fn blocked(&self, learned: &[Nothing]) {
        let status = learned.first().map_or(0, Nothing::status);
        self.end(Halt::Blocked { status });
    }

    /// Why a run that went through all its names may have missed what is there.
    async fn doubt(&self, tally: &Tally) -> Option<String> {
        if tally.tried + tally.unanswered == 0 {
            return Some("the wordlist has no names".into());
        }
        // Every name got the answer for nothing, and so may what is there. Each host has a page
        // of its own, so the one of the address says nothing.
        let all_hidden =
            tally.nothing > 0 && tally.nothing + tally.refused + tally.unusable == tally.tried;
        // A server that refuses names that do not exist may have begun to refuse all the same way.
        let refused = lock(&self.book)
            .entries
            .iter()
            .any(|e| e.learned.hidden > 0 && turns_away(e.nothing.status()));
        if !(all_hidden || refused)
            || self.cfg.hosts.is_some()
            // Its tries must not be what spends the budget of a run that is done.
            || self.sent.load(Ordering::Relaxed) + THROTTLED_TRIES > self.budget
        {
            return None;
        }
        let root = self.root();
        let page = self.page_of(&root)?;
        let reply = match self.ask(&page).await {
            Asked::Got(reply) if !reply.throttled => reply,
            // Said as such already.
            Asked::Refused => return None,
            Asked::Got(_) | Asked::Silent | Asked::Over => {
                return Some(format!(
                    "Whether {} itself is answered like names that do not exist could not be \
                     checked at the end",
                    root.url
                ));
            }
        };
        let look = reply.look(&page.sent);
        let same = lock(&self.book)
            .entries
            .iter()
            .any(|e| e.learned.hidden > 0 && e.nothing.matches(&look));
        same.then(|| {
            format!(
                "{} itself is answered {} like names that do not exist, so what is there may be \
                 hidden",
                root.url, reply.shape.status
            )
        })
    }

    /// Judges the answer `look` to a name of `key` that nothing learned explains, by a name next
    /// to it that cannot exist.
    async fn compare(&self, key: &Key, look: &Look, folder: &Folder) -> Judged {
        let _learning = self.learning.lock().await;
        // The run may have ended while this waited: the name is tried again when it goes on.
        if self.over() {
            return Judged::Over;
        }
        let judged = |book: &mut Book| {
            if book.hides(key, look) {
                Judged::Nothing
            } else {
                Judged::Real { unchecked: None }
            }
        };
        if lock(&self.book).hides(key, look) {
            return Judged::Nothing;
        }
        let first = match self.probe(key, 1).await {
            Probed::Over => return Judged::Over,
            Probed::Missing => return Judged::Real { unchecked: None },
            Probed::Unknown => {
                return Judged::Real {
                    unchecked: Some(UntestedReason::NoAnswer),
                };
            }
            Probed::Refused => {
                return Judged::Real {
                    unchecked: Some(UntestedReason::NotSent),
                };
            }
            Probed::Look(first) => first,
        };
        {
            let mut book = lock(&self.book);
            if let Some(entry) = book.find(key, &first) {
                entry.nothing.absorb(&first);
                return judged(&mut book);
            }
        }
        // Nothing looks otherwise here than what is known: a rule of the server for this kind of
        // name, or a server that changed.
        let mut looks = vec![first];
        let mut as_before = false;
        for size in [0, 2] {
            match self.probe(key, size).await {
                Probed::Over => return Judged::Over,
                Probed::Missing => as_before = true,
                Probed::Unknown | Probed::Refused => {}
                Probed::Look(other) => {
                    if lock(&self.book).find(key, &other).is_some() {
                        as_before = true;
                    } else {
                        looks.push(other);
                    }
                }
            }
        }
        let learned = Nothing::of(&looks);
        if !as_before {
            match self.turned_away(key, &learned, folder).await {
                Turned::Over => return Judged::Over,
                Turned::Unsure => {
                    return Judged::Real {
                        unchecked: Some(UntestedReason::NotSent),
                    };
                }
                Turned::Away => {
                    self.blocked(&learned);
                    return Judged::Over;
                }
                Turned::No => {}
            }
        }
        let relearned = {
            let mut relearned = lock(&self.relearned);
            let times = relearned.entry(key.clone()).or_default();
            *times += 1;
            *times
        };
        if relearned > MAX_RELEARNED {
            self.end(Halt::Changing);
            return Judged::Over;
        }
        let mut book = lock(&self.book);
        for nothing in learned {
            book.learn(key, nothing);
        }
        judged(&mut book)
    }

    /// Whether the server, which now answers `learned` for names of `key`, turns the run away.
    async fn turned_away(&self, key: &Key, learned: &[Nothing], folder: &Folder) -> Turned {
        let plain = self.plain(folder);
        // A plain name still gets what it got: the new answer is a rule for this kind of name.
        if *key != plain {
            let Some(target) = self.target(&plain.place, &plain.kind.impossible(1)) else {
                return Turned::Unsure;
            };
            let asked = self.ask_firmly(&target).await;
            match self.probed(&target, asked) {
                Probed::Over => return Turned::Over,
                Probed::Missing => return Turned::No,
                Probed::Unknown | Probed::Refused => return Turned::Unsure,
                Probed::Look(look) => {
                    if lock(&self.book).find(&plain, &look).is_some() {
                        return Turned::No;
                    }
                }
            }
        }
        let new_status = learned.iter().all(|n| {
            lock(&self.book)
                .of_key(&plain)
                .all(|e| e.nothing.status() != n.status())
        });
        if new_status && learned.iter().all(|n| turns_away(n.status())) {
            return Turned::Away;
        }
        // Another page with an ordinary status: the same one for what is surely there is a block.
        let Some(there) = self.page_of(folder) else {
            return Turned::Unsure;
        };
        match self.ask_firmly(&there).await {
            Asked::Got(reply) if reply.throttled => {
                self.end(Halt::RateLimited);
                Turned::Over
            }
            Asked::Got(reply) => {
                let look = reply.look(&there.sent);
                if learned.iter().any(|n| n.matches(&look)) {
                    Turned::Away
                } else {
                    Turned::No
                }
            }
            Asked::Refused => Turned::Unsure,
            Asked::Silent | Asked::Over => Turned::Over,
        }
    }

    async fn judge(&self, name: &[u8], folder: &Folder) -> Verdict {
        if self.over() {
            return Verdict::Undone;
        }
        let name = if self.cfg.hosts.is_some() {
            std::str::from_utf8(name).ok().map(str::to_ascii_lowercase)
        } else {
            encoded_name(name)
        };
        let Some((name, target)) = name.and_then(|name| {
            let target = self.target(folder.url.as_str(), &name)?;
            Some((name, target))
        }) else {
            return Verdict::Unusable;
        };
        let reply = match self.ask(&target).await {
            Asked::Got(reply) => reply,
            Asked::Silent => return Verdict::Silent(self.asked_url(&target)),
            Asked::Refused => return Verdict::Refused(self.asked_url(&target)),
            Asked::Over => return Verdict::Undone,
        };
        // One page may have a limit of its own; the server as a whole has one when a name that
        // cannot exist is turned away too. One request finds that out for all under way.
        if reply.throttled {
            let _learning = self.learning.lock().await;
            if self.over() || matches!(self.probe(&self.plain(folder), 1).await, Probed::Over) {
                return Verdict::Undone;
            }
        }
        if self.is_missing(reply.shape.status) {
            return Verdict::Missing;
        }
        let key = self.key_of(&name, folder);
        let look = reply.look(&target.sent);
        let known = lock(&self.book).hides(&key, &look);
        let judged = if known {
            Judged::Nothing
        } else {
            self.compare(&key, &look, folder).await
        };
        match judged {
            Judged::Over => Verdict::Undone,
            Judged::Nothing => Verdict::Nothing(target, reply),
            Judged::Real { unchecked } => Verdict::Real {
                target,
                reply,
                unchecked,
            },
        }
    }

    fn key_of(&self, name: &str, folder: &Folder) -> Key {
        if self.cfg.hosts.is_some() {
            return self.plain(folder);
        }
        let (kind, slash) = NameKind::of(name);
        let path = name.split('?').next().unwrap_or_default();
        let path = if slash {
            path.trim_end_matches('/')
        } else {
            path
        };
        let parent = path.rfind('/').map_or("", |at| &path[..=at]);
        Key {
            place: format!("{}{parent}", folder.url),
            kind,
        }
    }

    fn item(&self, target: Target, reply: &Reply, hidden: Option<Hidden>) -> DiscoveredPath {
        let asked = self.asked_url(&target);
        DiscoveredPath {
            method: self.cfg.method.clone(),
            is_directory: target.host.is_none() && looks_like_directory(&target.url, reply),
            leaves_scope: reply
                .location
                .as_deref()
                .and_then(|to| Url::parse(&asked).ok()?.join(to.trim()).ok())
                .is_some_and(|to| !self.ctx.policy.url_in_scope(to.as_str())),
            url: target.url,
            host: target.host,
            shape: reply.shape,
            location: reply.location.clone(),
            traffic_id: reply.traffic_id,
            hidden,
            unchecked: None,
        }
    }
}

pub async fn run_content_discovery<F>(
    cfg: &DiscoveryConfig,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    on_event: F,
) -> DiscoveryReport
where
    F: FnMut(DiscoveryEvent),
{
    resume_content_discovery(cfg, None, ctx, control, on_event).await
}

/// [`run_content_discovery`] from where an earlier run of the same configuration ended, with a
/// budget of its own. Names that run finished are not sent again. One that cannot begin gives
/// the checkpoint back, and the account of what was done until there.
pub async fn resume_content_discovery<F>(
    cfg: &DiscoveryConfig,
    from: Option<DiscoveryCheckpoint>,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    mut on_event: F,
) -> DiscoveryReport
where
    F: FnMut(DiscoveryEvent),
{
    let _work = policy::stop::begin(policy::stop::WorkKind::Crawl);
    let failed = |error: String, from: Option<DiscoveryCheckpoint>| DiscoveryReport {
        error: Some(error),
        ..from.map_or_else(DiscoveryReport::default, |state| DiscoveryReport {
            untested: state.untested(&cfg.method),
            tally: state.tally,
            learned: state.book.learned(),
            directories_scanned: state.directories_scanned,
            checkpoint: Some(Box::new(state)),
            ..DiscoveryReport::default()
        })
    };
    let (base, filter, file) = match ready(cfg, ctx) {
        Ok(ready) => ready,
        Err(why) => return failed(why, from),
    };
    let mut state = from.unwrap_or_else(|| DiscoveryCheckpoint {
        begun: VecDeque::new(),
        queue: VecDeque::from([Folder {
            url: base.clone(),
            depth: 0,
        }]),
        visited: BTreeSet::new(),
        book: Book::default(),
        tally: Tally::default(),
        refused: Untested::default(),
        unlearned: None,
        directories_scanned: 0,
        file: file.clone(),
    });
    if state.file != file {
        return failed(
            "the wordlist changed since the run stopped, so it cannot go on".into(),
            Some(state),
        );
    }
    let run = Run {
        cfg,
        ctx,
        control,
        base,
        extensions: extensions(cfg),
        budget: cfg.max_requests.clamp(1, MAX_DISCOVERY_REQUESTS),
        sent: AtomicUsize::new(0),
        spent: AtomicBool::new(false),
        silent: AtomicUsize::new(0),
        last_failure: Mutex::default(),
        refused: Refusals::default(),
        unsigned: AtomicBool::new(false),
        halt: Mutex::default(),
        unlearned: Mutex::default(),
        error: Mutex::default(),
        book: Mutex::new(std::mem::take(&mut state.book)),
        relearned: Mutex::default(),
        learning: tokio::sync::Mutex::default(),
    };
    let mut report = DiscoveryReport::default();
    // Folders searched to the end with names that got no answer.
    let mut silent = Vec::new();
    while !run.over() {
        // A folder with nothing left but names that got no answer waits for the folders not
        // begun: asked for first, those names could end every run before it got further.
        let waits =
            !state.queue.is_empty() && state.begun.front().is_some_and(|(_, done)| done.finished);
        let begun = if waits { None } else { state.begun.pop_front() };
        let (folder, mut done) = match begun {
            Some(current) => current,
            None => {
                let Some(folder) = state.queue.pop_front() else {
                    break;
                };
                if !state.visited.insert(folder.url.to_string()) {
                    continue;
                }
                state.directories_scanned += 1;
                (folder, Done::default())
            }
        };
        on_event(DiscoveryEvent::Directory {
            url: folder.url.to_string(),
        });
        if !run.calibrate(&folder).await && !run.over() {
            // Nothing in it may be asked for. Names that got no answer were, before the scope
            // changed.
            state.tally.unanswered -= done.silent.len();
            state.directories_scanned -= 1;
            state.refused.add_request(
                &request(&cfg.method, folder.url.as_str()),
                UntestedReason::NotSent,
            );
            continue;
        }
        search(
            &run,
            &folder,
            &mut done,
            &mut state,
            &filter,
            &mut report,
            &mut on_event,
        )
        .await;
        if run.over() {
            state.begun.push_front((folder, done));
        } else if !done.silent.is_empty() {
            done.finished = true;
            silent.push((folder, done));
        }
    }
    state.begun.extend(silent);
    let doubt = if run.over() {
        None
    } else {
        run.doubt(&state.tally).await
    };
    report.requests_sent = run.sent.load(Ordering::Relaxed);
    report.stopped = run.is_stopped();
    report.spent = run.spent.load(Ordering::Relaxed);
    report.halt = *lock(&run.halt);
    if let Some((error, history)) = lock(&run.error).take() {
        report.error = Some(error);
        report.history_failed = history;
    }
    report.warning = match (run.refused.warning(), doubt) {
        (Some(refused), Some(doubt)) => Some(format!("{refused}. {doubt}")),
        (refused, doubt) => refused.or(doubt),
    };
    if report.stopped
        && let Some(because) = control.stopped_because(ctx.policy)
    {
        report.warning = Some(match report.warning {
            Some(warning) => format!("{because}. {warning}"),
            None => because,
        });
    }
    if report.halt == Some(Halt::NoAnswer) {
        let why = lock(&run.last_failure).take();
        report.warning = report.warning.or(why);
    }
    state.book = std::mem::take(&mut *lock(&run.book));
    report.learned = state.book.learned();
    state.unlearned = lock(&run.unlearned).take();
    report.untested = state.untested(&cfg.method);
    report.tally = state.tally;
    report.directories_scanned = state.directories_scanned;
    on_event(DiscoveryEvent::Progress {
        requests_sent: report.requests_sent,
        tally: report.tally,
        learned: report.learned.clone(),
    });
    if !state.begun.is_empty() || !state.queue.is_empty() {
        report.checkpoint = Some(Box::new(state));
    }
    report
}

/// The extensions of `cfg`, each with its dot. Hosts have none.
fn extensions(cfg: &DiscoveryConfig) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if cfg.hosts.is_some() {
        return out;
    }
    for extension in &cfg.extensions {
        let extension = extension.trim().trim_start_matches('.');
        let dotted = format!(".{extension}");
        if !extension.is_empty() && !out.contains(&dotted) {
            out.push(dotted);
        }
    }
    out
}

/// What a run needs before its first request.
type Ready = (Url, CompiledFilter, Option<FileState>);

fn ready(cfg: &DiscoveryConfig, ctx: AttackContext<'_>) -> Result<Ready, String> {
    let base = match &cfg.hosts {
        Some(pattern) if !is_host_pattern(pattern) => {
            return Err(format!(
                "{pattern} is not a host name with one {HOST_PLACE} in it"
            ));
        }
        Some(_) => Url::parse(&cfg.base_url)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https")),
        None => folder_of(&cfg.base_url),
    }
    .ok_or_else(|| format!("not an http(s) URL: {}", cfg.base_url))?;
    let is_token = !cfg.method.is_empty() && cfg.method.bytes().all(|b| b.is_ascii_uppercase());
    if !is_token || matches!(cfg.method.as_str(), "CONNECT" | "TRACE") {
        return Err(format!("{} cannot be used here", cfg.method));
    }
    if !only_reads(&cfg.method) && !cfg.confirmed {
        return Err(format!(
            "{} may change or delete data, so a person has to agree to it first",
            cfg.method
        ));
    }
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } = ctx
        .policy
        .evaluate_action_risk(ActionRisk::Active, "content_discovery")
    {
        return Err(reason);
    }
    if !matches!(
        ctx.policy.evaluate_url(base.as_str(), ActionRisk::Active),
        PolicyDecision::Allow
    ) {
        return Err(format!("{base} is out of scope"));
    }
    let filter = cfg.filter.compile()?;
    Ok((base, filter, cfg.wordlist.state()?))
}

/// Tries every name of the list in `folder` that is not `done`.
async fn search(
    run: &Run<'_>,
    folder: &Folder,
    done: &mut Done,
    state: &mut DiscoveryCheckpoint,
    filter: &CompiledFilter,
    report: &mut DiscoveryReport,
    on_event: &mut impl FnMut(DiscoveryEvent),
) {
    let mut names = match run.cfg.wordlist.open() {
        Ok(words) => Names::new(words, run.extensions.clone()),
        Err(why) => return run.fail(why, false),
    };
    let goes_down =
        run.cfg.hosts.is_none() && only_reads(&run.cfg.method) && folder.depth < run.cfg.max_depth;
    let before = done.clone();
    let mut at = 0;
    // Names that got no answer before come after those never asked for.
    let mut later = VecDeque::new();
    let due = std::iter::from_fn(move || {
        while !run.over() {
            let Some(word) = names.next() else {
                return later.pop_front();
            };
            let name = match word {
                Ok(Word::Name(name)) => Some(name),
                Ok(Word::Unusable) => None,
                Ok(Word::Reading) => continue,
                Err(e) => {
                    run.fail(unreadable(&e), false);
                    return None;
                }
            };
            at += 1;
            if !before.holds(at - 1) {
                if before.silent.contains_key(&(at - 1)) {
                    later.push_back((at - 1, name));
                    continue;
                }
                return Some((at - 1, name));
            }
        }
        None
    });
    let mut under_way =
        futures_util::stream::iter(due.map(|(at, name): (usize, Option<Vec<u8>>)| async move {
            let verdict = match name {
                Some(name) => run.judge(&name, folder).await,
                None => Verdict::Unusable,
            };
            (at, verdict)
        }))
        .buffer_unordered(run.cfg.concurrency.clamp(1, MAX_DISCOVERY_CONCURRENCY));
    while let Some((at, verdict)) = under_way.next().await {
        let tally = &mut state.tally;
        let mut unchecked = None;
        let answer = match verdict {
            Verdict::Undone => continue,
            Verdict::Missing => {
                tally.missing += 1;
                None
            }
            Verdict::Silent(url) => {
                tally.unanswered += usize::from(done.no_answer(at, url));
                continue;
            }
            Verdict::Refused(url) => {
                tally.refused += 1;
                state
                    .refused
                    .add_request(&request(&run.cfg.method, &url), UntestedReason::NotSent);
                None
            }
            Verdict::Unusable => {
                tally.unusable += 1;
                None
            }
            Verdict::Nothing(target, reply) => {
                tally.nothing += 1;
                Some((target, reply, Some(Hidden::Nothing)))
            }
            Verdict::Real {
                target,
                reply,
                unchecked: why,
            } => {
                unchecked = why;
                let shown = filter.shows(&reply.shape, &reply.body);
                tally.filtered += usize::from(!shown);
                Some((target, reply, (!shown).then_some(Hidden::Filter)))
            }
        };
        tally.unanswered -= usize::from(done.insert(at));
        tally.tried += 1;
        if tally.tried.is_multiple_of(25) {
            on_event(DiscoveryEvent::Progress {
                requests_sent: run.sent.load(Ordering::Relaxed),
                tally: *tally,
                learned: lock(&run.book).learned(),
            });
        }
        let Some((target, reply, hidden)) = answer else {
            continue;
        };
        let item = DiscoveredPath {
            unchecked,
            ..run.item(target, &reply, hidden)
        };
        // A folder that only the filter hides is there, and so may be what it holds.
        if goes_down
            && hidden != Some(Hidden::Nothing)
            && item.is_directory
            && let Ok(below) = Url::parse(&format!("{}/", item.url))
        {
            state.queue.push_back(Folder {
                url: below,
                depth: folder.depth + 1,
            });
        }
        if let Some(why) = hidden {
            let listed = match why {
                Hidden::Nothing => state.tally.nothing <= MAX_LISTED_HIDDEN,
                Hidden::Filter => state.tally.filtered <= MAX_LISTED_FILTERED,
            };
            if listed {
                on_event(DiscoveryEvent::Hidden { item: item.clone() });
                report.hidden.push(item);
            }
            continue;
        }
        on_event(DiscoveryEvent::Found { item: item.clone() });
        report.found.push(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(words: &[&str], extensions: &[&str]) -> Vec<String> {
        let words = WordSource::Words(words.iter().map(ToString::to_string).collect());
        let extensions = extensions.iter().map(ToString::to_string).collect();
        words
            .open()
            .map(|words| Names::new(words, extensions))
            .into_iter()
            .flatten()
            .filter_map(|word| match word {
                Ok(Word::Name(name)) => Some(String::from_utf8_lossy(&name).into_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn names_take_extensions_only_when_bare_and_none_comes_twice() {
        assert_eq!(
            names(
                &["admin", "/admin", "a.txt", "# note", "dir/x", "dir/"],
                &[".bak", ".php"]
            ),
            [
                "admin",
                "admin.bak",
                "admin.php",
                "a.txt",
                "dir/x",
                "dir/x.bak",
                "dir/x.php",
                "dir/"
            ]
        );
    }

    #[test]
    fn names_are_encoded_and_none_leaves_the_folder() {
        let encoded = |name: &[u8]| encoded_name(name);
        assert_eq!(encoded(b"a b#c").as_deref(), Some("a%20b%23c"));
        assert_eq!(encoded(b"caf\xe9").as_deref(), Some("caf%E9"));
        assert_eq!(
            encoded("caf\u{e9}".as_bytes()).as_deref(),
            Some("caf%C3%A9")
        );
        assert_eq!(encoded(b"a%2fb%zz").as_deref(), Some("a%2fb%25zz"));
        assert_eq!(encoded(b"x.php?id=1").as_deref(), Some("x.php?id=1"));
        assert_eq!(
            encoded(b"//evil.test/a").as_deref(),
            Some("evil.test/a"),
            "a name is never a host"
        );
        for out in [&b"../etc"[..], b"a/..", b"%2e%2E/x", b"./", b"/", b"?x"] {
            assert_eq!(encoded(out), None, "{}", String::from_utf8_lossy(out));
        }
    }

    #[test]
    fn a_host_pattern_has_one_place_under_a_fixed_domain() {
        for good in [
            "FUZZ.example.test",
            "dev-FUZZ.example.test",
            "www.FUZZ.test",
        ] {
            assert!(is_host_pattern(good), "{good}");
        }
        for bad in [
            "example.test",
            "FUZZ",
            "FUZZ.FUZZ.test",
            "FUZZ.ex ample",
            "",
        ] {
            assert!(!is_host_pattern(bad), "{bad}");
        }
        let host = |name| named_host("FUZZ.example.test", name);
        assert_eq!(
            host("m\u{fc}nchen").as_deref(),
            Some("xn--mnchen-3ya.example.test")
        );
        for bad in ["a/b", "a b", "a..b", "a@b", "a:1", &"l".repeat(64)] {
            assert_eq!(host(bad), None, "{bad}");
        }
    }

    #[test]
    fn done_names_are_kept_out_of_order() {
        let mut done = Done::default();
        for at in [0, 3, 1] {
            done.insert(at);
        }
        assert_eq!((done.next, done.left.len()), (4, 1));
        assert!(done.holds(1) && !done.holds(2) && done.holds(3) && !done.holds(4));
        assert!(done.no_answer(2, "/2".into()) && !done.no_answer(2, "/2".into()));
        assert!(!done.holds(2), "one without an answer is not done");
        assert!(done.insert(2));
        assert_eq!((done.next, done.left.len()), (4, 0));
    }

    #[test]
    fn what_is_learned_about_many_folders_is_capped_and_reaches_the_folders_below() {
        let key = |place: &str| Key {
            place: format!("http://a.test/{place}"),
            kind: NameKind::Plain,
        };
        let look = |body: &str| Look::of(200, None, body, body.len(), &[]);
        let mut book = Book::default();
        let learn = |book: &mut Book, place: &str, body: &str| {
            for nothing in Nothing::of(&[look(body)]) {
                book.learn(&key(place), nothing);
            }
        };
        learn(&mut book, "", "nobody lives here");
        for i in 0..2 * MAX_LEARNED {
            learn(&mut book, &format!("f{i}/"), "an empty folder of files");
        }
        assert_eq!(book.entries.len(), MAX_LEARNED);
        assert!(book.hides(&key("x/y/"), &look("nobody lives here")));
        assert!(!book.hides(&key("f0/"), &look("an empty folder of files")));
        assert!(book.hides(&key("f399/"), &look("an empty folder of files")));
        assert!(!book.hides(&key("f3/"), &look("an empty folder of files")));
        let hidden: usize = book.learned().iter().map(|l| l.hidden).sum();
        assert_eq!(hidden, 2);
    }

    #[test]
    fn a_redirect_elsewhere_names_no_folder() {
        let reply = |status, to: Option<&str>| Reply {
            shape: Shape {
                status,
                ..Shape::default()
            },
            body: String::new(),
            location: to.map(str::to_string),
            traffic_id: 1,
            throttled: false,
        };
        let is = |url, status, to| looks_like_directory(url, &reply(status, to));
        assert!(is("http://a.test/x", 301, Some("/x/")));
        assert!(is("http://a.test/x", 301, Some("https://a.test/x/")));
        assert!(!is("http://a.test/x", 301, Some("http://evil.test/x/")));
        assert!(!is("http://a.test/x", 302, Some("/login")));
        assert!(is("http://a.test/x", 403, None));
        assert!(!is("http://a.test/x.zip", 403, None));
    }
}
