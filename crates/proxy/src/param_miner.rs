//! Hidden parameter discovery: guess query, header and body parameter names in batches and
//! binary-search the batches that change the response. What names that cannot exist do to the
//! response is learned first ([`crate::calibrate`]). A name counts when its unique value is
//! reflected, or when it alone changes the response beyond that, confirmed by a second request
//! and by a name that cannot exist, sent right after: a server that changed half way is no
//! parameter.

use std::collections::{BTreeSet, HashSet, VecDeque};

use domain::TryReason;
use policy::{ActionRisk, PolicyDecision};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::active::{AuditRequest, Probe, Scan, canary};
use crate::calibrate::{
    AnswerFilter, CompiledFilter, Learned, Look, Nothing, Shape, is_throttled, turns_away,
};
use crate::discovery::{MAX_REMEMBERED, Tally, only_reads};
use crate::intruder::{AttackContext, AttackControl};
use crate::intruder_rank::hash64;
use crate::scan_report::{Halt, ScanEnding, Untested, UntestedReason};
use crate::traffic_schema::unanswered;
use crate::wordlists::{FileState, Word, WordSource, unreadable};

const MAX_MINER_REQUESTS: usize = 20_000;
/// The times a request is sent that the server turns away for being one too many.
const THROTTLED_TRIES: usize = 3;
/// The times a request is sent that gets no answer, when nothing else says whether the server
/// is there, and when it carries names that may be why.
const SILENT_TRIES: usize = 3;
const SILENT_NAME_TRIES: usize = 2;
/// The times what is learned about one request may change.
const MAX_RELEARNED: usize = 5;
/// The longest name tried.
const MAX_NAME: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamLocation {
    Query,
    Header,
    Form,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParamMinerConfig {
    #[serde(default = "yes")]
    pub query: bool,
    #[serde(default = "yes")]
    pub headers: bool,
    /// Form or JSON body names, for requests that carry such a body.
    #[serde(default = "yes")]
    pub body: bool,
    /// The names tried; `None` is the built-in list for the place a name goes.
    #[serde(default)]
    pub wordlist: Option<WordSource>,
    /// Names tried in addition to the list.
    #[serde(default)]
    pub extra_words: Vec<String>,
    /// A person agreed to repeat requests that may change or delete data.
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub filter: AnswerFilter,
    #[serde(default = "default_batch")]
    pub batch_size: usize,
    #[serde(default = "default_max_requests")]
    pub max_requests: usize,
}

const fn yes() -> bool {
    true
}
const fn default_batch() -> usize {
    48
}
const fn default_max_requests() -> usize {
    3_000
}

impl Default for ParamMinerConfig {
    fn default() -> Self {
        Self {
            query: true,
            headers: true,
            body: true,
            wordlist: None,
            extra_words: Vec::new(),
            confirmed: false,
            filter: AnswerFilter::default(),
            batch_size: default_batch(),
            max_requests: default_max_requests(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredParam {
    pub method: String,
    pub url: String,
    pub location: ParamLocation,
    pub name: String,
    /// `reflected`, `status`, `redirect`, `length` or `content`.
    pub reason: String,
    pub detail: String,
    /// The answer to the request with this name alone.
    #[serde(flatten)]
    pub shape: Shape,
    /// The person's filter does not show that answer.
    #[serde(default)]
    pub hidden: bool,
    pub traffic_id: i64,
}

#[derive(Debug, Clone)]
pub struct ParamMinerReport {
    pub discovered: Vec<DiscoveredParam>,
    pub requests_sent: usize,
    /// Requests worked through to the end.
    pub items_done: usize,
    /// The requests that were not mined, or not to the end.
    pub untested: Untested,
    pub ending: ScanEnding,
    /// Why a login could not sign in.
    pub warning: Option<String>,
    /// What names that cannot exist do to each request, and how many names did no more.
    pub learned: Vec<Learned>,
    /// How many names did what, over every part of a run that went on.
    pub tally: Tally,
    /// Where the run goes on from; `None` when every name of every request got an answer.
    pub checkpoint: Option<Box<ParamMinerCheckpoint>>,
}

/// Where a run was when it ended early.
#[derive(Debug, Clone)]
pub struct ParamMinerCheckpoint {
    left: VecDeque<Left>,
    items_done: usize,
    /// What earlier requests left out.
    untested: Untested,
    learned: Vec<Learned>,
    tally: Tally,
    /// The page the run was turned away with.
    block: Vec<Nothing>,
    witnesses: Vec<Witness>,
    /// The pages that took the place of the answers of requests that were used up, by server.
    replaced: Vec<(Option<url::Origin>, Look)>,
    file: Option<FileState>,
}

/// The first request of a server that it answered. It is sent once more at the end: a request
/// that was first sent after a block began has no answer from before to tell it by.
#[derive(Debug, Clone)]
struct Witness {
    server: Option<url::Origin>,
    mark: u64,
    plain: Look,
    /// Something was tried since that only this can vouch for.
    due: bool,
}

/// Keeps what `left` was answered with as it is; `unchecked` when the check at the end of its
/// place got no answer.
fn witness(witnesses: &mut Vec<Witness>, left: &Left, unchecked: bool) {
    let Some(plain) = &left.plain else {
        return;
    };
    let server = origin(&left.url);
    let Some(known) = witnesses.iter_mut().find(|known| known.server == server) else {
        witnesses.push(Witness {
            server,
            mark: left.mark,
            plain: plain.clone(),
            due: unchecked,
        });
        return;
    };
    known.due |= unchecked || known.mark != left.mark;
    // One that was refused from the start would not show a block.
    if turns_away(known.plain.status()) && !turns_away(plain.status()) {
        known.mark = left.mark;
        known.plain = plain.clone();
    }
}

/// What the requests that stand for their servers get at the end of a run: how many get another
/// page than before, and how many got no answer that tells.
async fn look_again(
    scan: &mut Scan<'_, '_>,
    witnesses: &[Witness],
    requests: &[AuditRequest],
) -> (usize, usize) {
    let (mut changed, mut unknown) = (0, 0);
    for known in witnesses.iter().filter(|known| known.due) {
        let req = requests.iter().find(|req| mark(req) == known.mark);
        let probe = match req {
            Some(req) => scan.send(req).await,
            None => None,
        };
        match probe {
            Some(probe) if !throttled(&probe) && !scan.dead => {
                changed += usize::from(known.plain.is_another_page(&look_of(&probe, &[])));
            }
            _ => unknown += 1,
        }
    }
    (changed, unknown)
}

/// How `probe` looks, which was asked with the names and values `sent`.
fn look_of(probe: &Probe, sent: &[String]) -> Look {
    Look::of(
        probe.status,
        probe.headers.get("location"),
        &probe.body,
        probe.body.len(),
        sent,
    )
}

impl ParamMinerCheckpoint {
    /// The requests at these places of the list the last part was given could not be read for
    /// the next one: they are not told to be gone.
    pub fn could_not_read(&mut self, requests: &[usize]) {
        for left in &mut self.left {
            left.unread = requests.contains(&left.request);
        }
    }
}

/// A request that is not worked through, and where it was.
#[derive(Debug, Clone)]
struct Left {
    /// Its index among the run's requests, and what is there: the next part of a run may be
    /// given others.
    request: usize,
    mark: u64,
    method: String,
    url: String,
    /// Of the request's places for names.
    place: usize,
    /// Names done there.
    names: usize,
    /// The names to try, all at `place`, when only those that got no answer are left.
    only: Option<Vec<String>>,
    /// Why another of its places was not tested, which is said once it is worked through.
    missed: Option<UntestedReason>,
    /// What it was last answered with as it is, without a name added.
    plain: Option<Look>,
    /// The login's session was dead for what came after this.
    signed_out: bool,
    /// It could not be read for this part of the run.
    unread: bool,
}

impl Left {
    /// The request, as a list of what was not tested names it.
    fn request(&self) -> AuditRequest {
        AuditRequest {
            method: self.method.clone(),
            url: self.url.clone(),
            headers: domain::HeaderList::new(),
            body: Vec::new(),
        }
    }

    /// How many names of a list of its own are not done.
    fn unheard(&self) -> usize {
        self.only
            .as_ref()
            .map_or(0, |only| only.len().saturating_sub(self.names))
    }
}

fn mark(req: &AuditRequest) -> u64 {
    let headers: Vec<_> = req.headers.iter().collect();
    hash64((&req.method, &req.url, headers, &req.body))
}

/// Where `url` is sent: a server that does not answer one request does not answer the others.
fn origin(url: &str) -> Option<url::Origin> {
    Url::parse(url).ok().map(|url| url.origin())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ParamMinerEvent {
    Item {
        index: usize,
        total: usize,
        url: String,
    },
    Found {
        param: DiscoveredParam,
    },
    Progress {
        requests_sent: usize,
        tally: Tally,
        learned: Vec<Learned>,
    },
}

/// Common hidden or debug parameter names (Penta-authored list).
const QUERY_WORDS: &[&str] = &[
    "id",
    "user",
    "username",
    "uid",
    "user_id",
    "account",
    "email",
    "name",
    "q",
    "query",
    "search",
    "s",
    "term",
    "keyword",
    "page",
    "limit",
    "offset",
    "per_page",
    "size",
    "sort",
    "order",
    "orderby",
    "dir",
    "filter",
    "fields",
    "include",
    "expand",
    "embed",
    "format",
    "type",
    "view",
    "mode",
    "lang",
    "locale",
    "language",
    "callback",
    "jsonp",
    "cb",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "return",
    "returnurl",
    "return_to",
    "next",
    "url",
    "uri",
    "dest",
    "destination",
    "continue",
    "goto",
    "target",
    "path",
    "file",
    "filename",
    "folder",
    "dir_path",
    "template",
    "tpl",
    "theme",
    "skin",
    "layout",
    "debug",
    "test",
    "testing",
    "dev",
    "admin",
    "is_admin",
    "isadmin",
    "role",
    "roles",
    "group",
    "access",
    "privilege",
    "level",
    "auth",
    "token",
    "access_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "signature",
    "sig",
    "hash",
    "nonce",
    "state",
    "code",
    "session",
    "sessionid",
    "sid",
    "csrf",
    "csrf_token",
    "_method",
    "method",
    "action",
    "do",
    "cmd",
    "command",
    "exec",
    "func",
    "function",
    "op",
    "operation",
    "task",
    "step",
    "stage",
    "env",
    "environment",
    "config",
    "conf",
    "settings",
    "options",
    "preview",
    "draft",
    "version",
    "v",
    "api_version",
    "beta",
    "feature",
    "flag",
    "flags",
    "experiment",
    "variant",
    "cache",
    "nocache",
    "refresh",
    "force",
    "raw",
    "pretty",
    "verbose",
    "trace",
    "log",
    "loglevel",
    "show",
    "hidden",
    "internal",
    "private",
    "public",
    "source",
    "src",
    "ref",
    "referrer",
    "from",
    "to",
    "start",
    "end",
    "date",
    "time",
    "ts",
    "timestamp",
    "year",
    "month",
    "day",
    "category",
    "cat",
    "tag",
    "tags",
    "label",
    "status",
    "enabled",
    "active",
    "visible",
    "count",
    "max",
    "min",
    "amount",
    "price",
    "currency",
    "qty",
    "quantity",
    "product",
    "item",
    "sku",
    "order_id",
    "cart",
    "coupon",
    "discount",
    "promo",
    "invite",
    "referral",
    "domain",
    "host",
    "ip",
    "port",
    "proxy",
    "endpoint",
    "service",
    "region",
    "zone",
    "tenant",
    "org",
    "organization",
    "company",
    "team",
    "project",
    "workspace",
    "channel",
    "topic",
    "message",
    "msg",
    "text",
    "content",
    "body",
    "data",
    "payload",
    "json",
    "xml",
    "input",
    "value",
    "val",
    "param",
    "params",
    "args",
    "arg",
    "context",
    "scope",
    "grant",
    "grant_type",
    "client_id",
    "client_secret",
    "response_type",
    "prompt",
    "login",
    "logout",
    "password",
    "pass",
    "pwd",
    "new_password",
    "reset",
    "verify",
    "confirm",
    "otp",
    "mfa",
    "remember",
    "share",
    "download",
    "export",
    "import",
    "upload",
    "image",
    "img",
    "avatar",
    "width",
    "height",
    "w",
    "h",
    "quality",
    "lat",
    "lng",
    "lon",
    "location",
    "country",
    "city",
];

const HEADER_WORDS: &[&str] = &[
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "X-Forwarded-Port",
    "X-Forwarded-Prefix",
    "X-Forwarded-Server",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Original-Host",
    "X-Host",
    "X-Real-IP",
    "X-Client-IP",
    "X-Remote-IP",
    "X-Remote-Addr",
    "X-Originating-IP",
    "True-Client-IP",
    "CF-Connecting-IP",
    "Forwarded",
    "X-HTTP-Method-Override",
    "X-HTTP-Method",
    "X-Method-Override",
    "X-Debug",
    "X-Debug-Mode",
    "Debug",
    "X-Api-Version",
    "Api-Version",
    "X-Version",
    "X-Feature",
    "X-Feature-Flag",
    "X-Beta",
    "X-Internal",
    "X-Admin",
    "X-Role",
    "X-User",
    "X-User-Id",
    "X-Username",
    "X-Auth-User",
    "X-Remote-User",
    "X-Tenant",
    "X-Tenant-Id",
    "X-Request-Id",
    "X-Correlation-Id",
    "X-Wap-Profile",
    "X-Requested-With",
    "X-Csrf-Token",
    "X-Api-Key",
    "X-Access-Token",
    "X-Auth-Token",
    "X-Cache-Key",
    "X-Locale",
    "Accept-Version",
    "X-Device",
    "X-Platform",
    "X-Client",
    "X-Env",
    "X-Environment",
];

/// Request with `names` (each set to its own canary value) added at `location`.
fn with_params(
    req: &AuditRequest,
    location: ParamLocation,
    names: &[&str],
    value_of: &dyn Fn(&str) -> String,
) -> Option<AuditRequest> {
    let mut out = req.clone();
    match location {
        ParamLocation::Query => {
            let mut url = Url::parse(&req.url).ok()?;
            {
                let mut pairs = url.query_pairs_mut();
                for name in names {
                    pairs.append_pair(name, &value_of(name));
                }
            }
            out.url = url.into();
        }
        ParamLocation::Header => {
            for name in names {
                out.headers.set(name, value_of(name));
            }
        }
        ParamLocation::Form => {
            let encoded: String = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(names.iter().map(|n| (*n, value_of(n))))
                .finish();
            if !out.body.is_empty() {
                out.body.push(b'&');
            }
            out.body.extend_from_slice(encoded.as_bytes());
        }
        ParamLocation::Json => {
            let mut json: serde_json::Value = serde_json::from_slice(&req.body).ok()?;
            let obj = json.as_object_mut()?;
            for name in names {
                obj.insert(
                    (*name).to_string(),
                    serde_json::Value::String(value_of(name)),
                );
            }
            out.body = json.to_string().into_bytes();
        }
    }
    Some(out)
}

fn header_value<'a>(req: &'a AuditRequest, name: &str) -> Option<&'a str> {
    req.headers.get(name)
}

/// Locations that apply to `req`, with the names it already carries there; those of headers in
/// lower case.
fn locations(req: &AuditRequest, cfg: &ParamMinerConfig) -> Vec<(ParamLocation, BTreeSet<String>)> {
    let mut out = Vec::new();
    if cfg.query
        && let Ok(url) = Url::parse(&req.url)
    {
        out.push((
            ParamLocation::Query,
            url.query_pairs().map(|(k, _)| k.into_owned()).collect(),
        ));
    }
    if cfg.headers {
        out.push((
            ParamLocation::Header,
            req.headers
                .iter()
                .map(|(k, _)| k.to_ascii_lowercase())
                .collect(),
        ));
    }
    if cfg.body {
        let ct = header_value(req, "content-type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if ct.contains("json") {
            if let Ok(serde_json::Value::Object(obj)) = serde_json::from_slice(&req.body) {
                out.push((ParamLocation::Json, obj.keys().cloned().collect()));
            }
        } else if ct.contains("x-www-form-urlencoded") {
            out.push((
                ParamLocation::Form,
                url::form_urlencoded::parse(&req.body)
                    .map(|(k, _)| k.into_owned())
                    .collect(),
            ));
        }
    }
    out
}

/// Whether mining `req` takes a person's word first: it sends the request many times, and its
/// method does more than read, or it may sign out or delete.
#[must_use]
pub fn needs_confirming(req: &AuditRequest) -> bool {
    !only_reads(&req.method.trim().to_ascii_uppercase()) || crate::may_sign_out_or_destroy(req)
}

/// Guess hidden parameters on each request. Discovered names are reported, not persisted as
/// findings: they are attack surface for the other tools.
pub async fn run_param_miner(
    requests: &[AuditRequest],
    cfg: &ParamMinerConfig,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    on_event: impl FnMut(ParamMinerEvent),
) -> ParamMinerReport {
    resume_param_miner(requests, cfg, None, ctx, control, on_event).await
}

/// [`run_param_miner`] from where an earlier run of the same requests and configuration ended,
/// with a budget of its own. A name found in the batch that run was in may be found again. A
/// request that is no longer among `requests` is listed as not tested.
pub async fn resume_param_miner(
    requests: &[AuditRequest],
    cfg: &ParamMinerConfig,
    from: Option<ParamMinerCheckpoint>,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    mut on_event: impl FnMut(ParamMinerEvent),
) -> ParamMinerReport {
    let _work = policy::stop::begin(policy::stop::WorkKind::Scan);
    let mut scan = Scan::new(ctx, control, cfg.max_requests.clamp(1, MAX_MINER_REQUESTS));
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } = ctx
        .policy
        .evaluate_action_risk(ActionRisk::Active, "param_discovery")
    {
        scan.halted = Some(ScanEnding::Refused { reason });
    }
    let file = cfg.wordlist.as_ref().map_or(Ok(None), WordSource::state);
    let file = refuse(&mut scan, file).flatten();
    let filter = refuse(&mut scan, cfg.filter.compile());
    let resumed = from.is_some();
    let mut state = from.unwrap_or_else(|| ParamMinerCheckpoint {
        left: requests
            .iter()
            .enumerate()
            .map(|(request, req)| Left {
                request,
                mark: mark(req),
                method: req.method.clone(),
                url: req.url.clone(),
                place: 0,
                names: 0,
                only: None,
                missed: None,
                plain: None,
                signed_out: false,
                unread: false,
            })
            .collect(),
        items_done: 0,
        untested: Untested::default(),
        learned: Vec::new(),
        tally: Tally::default(),
        block: Vec::new(),
        witnesses: Vec::new(),
        replaced: Vec::new(),
        file: file.clone(),
    });
    if state.file != file {
        refuse::<()>(
            &mut scan,
            Err("the wordlist changed since the run stopped, so it cannot go on".into()),
        );
    }
    let (gone, unread) = if resumed && scan.over().is_none() {
        find_again(&mut state, requests)
    } else {
        (0, 0)
    };
    let mut discovered = Vec::new();
    let mut unheard = false;
    // A name was due, and the requests that get another page than they did before.
    let mut named = false;
    let mut changed = BTreeSet::new();
    // Those that get the page that took the place of an earlier request's answer.
    let mut like_replaced = BTreeSet::new();
    // What waits for the run to go on: names without an answer, and every request to a server
    // that gave none.
    let mut waiting: VecDeque<Left> = VecDeque::new();
    // Servers left alone for the rest of the run: one that gave no answer, and one that limits
    // or turns the run away. The others are still tried, and the run ends as the first did.
    let mut silent: Vec<Option<url::Origin>> = Vec::new();
    let mut limited: Vec<Option<url::Origin>> = Vec::new();
    let mut held: Option<Halt> = None;
    while let (None, Some(filter)) = (scan.over(), filter.as_ref()) {
        let Some(mut left) = state.left.pop_front() else {
            break;
        };
        let Some(req) = requests.get(left.request) else {
            continue;
        };
        let server = origin(&req.url);
        if silent.contains(&server) || limited.contains(&server) {
            waiting.push_back(left);
            continue;
        }
        on_event(ParamMinerEvent::Item {
            index: requests.len().saturating_sub(state.left.len() + 1),
            total: requests.len(),
            url: req.url.clone(),
        });
        if !cfg.confirmed && needs_confirming(req) {
            state
                .untested
                .add_request(req, UntestedReason::RequestDestroys);
            continue;
        }
        let places = locations(req, cfg);
        // They are counted again by what they get now.
        state.tally.unanswered -= left.unheard().min(state.tally.unanswered);
        left.signed_out = false;
        let mut dead = false;
        // Where it was when the login's session died: what came after was not tested.
        let mut alive: Option<Left> = None;
        while let Some((location, existing)) = places.get(left.place) {
            let names = match names(cfg, *location, existing, left.only.clone()) {
                Ok(names) => names,
                Err(why) => {
                    refuse::<()>(&mut scan, Err(why));
                    break;
                }
            };
            let limit = if *location == ParamLocation::Header {
                12
            } else {
                128
            };
            let mined = Mining {
                scan: &mut scan,
                req,
                location: *location,
                seed: format!("{}{}{location:?}", req.method, req.url),
                filter,
                learned: &mut state.learned,
                block: &mut state.block,
                tally: &mut state.tally,
                done: &mut left.names,
                plain: &mut left.plain,
                barred: false,
                changed: false,
                used_up: None,
                nothing: Vec::new(),
                learned_at: 0,
                repeats: false,
            }
            .mine(names, cfg.batch_size.clamp(1, limit))
            .await;
            if !mined.silent.is_empty() {
                state.tally.unanswered += mined.silent.len();
                waiting.push_back(Left {
                    names: 0,
                    only: Some(mined.silent),
                    ..left.clone()
                });
            }
            let refused = mined.refused.then_some(UntestedReason::Refused);
            for param in mined.found {
                on_event(ParamMinerEvent::Found {
                    param: param.clone(),
                });
                discovered.push(param);
            }
            on_event(ParamMinerEvent::Progress {
                requests_sent: scan.sent,
                tally: state.tally,
                learned: state.learned.clone(),
            });
            if scan.dead && alive.is_none() {
                alive = Some(Left {
                    signed_out: true,
                    ..left.clone()
                });
            }
            dead = mined.dead;
            named |= mined.named;
            if mined.changed {
                changed.insert(left.request);
            }
            if let Some(page) = mined.used_up {
                state.replaced.push((server.clone(), page));
                left.missed = left.missed.or(Some(UntestedReason::Unstable));
                break;
            }
            if let Some(plain) = &left.plain
                && state
                    .replaced
                    .iter()
                    .any(|(at, page)| *at == server && !page.is_another_page(plain))
            {
                like_replaced.insert(left.request);
            }
            witness(&mut state.witnesses, &left, mined.unchecked);
            let missed = scan.missed.take();
            if dead || scan.over().is_some() {
                break;
            }
            let unstable = mined.unstable.then_some(UntestedReason::Unstable);
            left.missed = left.missed.or(missed).or(unstable).or(refused);
            if left.only.is_some() {
                break;
            }
            left.place += 1;
            left.names = 0;
        }
        // A dead baseline and dead guesses look alike: nothing found says nothing.
        let signed_out = std::mem::take(&mut scan.dead);
        unheard |= signed_out;
        // A limit or a block is of this server only.
        let turned_away = match scan.halted.take() {
            Some(ScanEnding::Halted { halt }) => {
                held.get_or_insert(halt);
                limited.push(server.clone());
                true
            }
            other => {
                scan.halted = other;
                false
            }
        };
        let over = scan.over().is_some();
        if dead || signed_out || turned_away || over {
            let left = alive.unwrap_or(left);
            state.tally.unanswered += left.unheard();
            if over {
                state.left.push_front(left);
                break;
            }
            if dead {
                held.get_or_insert(Halt::NoAnswer);
                silent.push(server);
            }
            waiting.push_back(left);
            continue;
        }
        // What is left of it says in the end what became of it.
        let mut rest = state.left.iter_mut().chain(&mut waiting);
        let rest = rest.find(|rest| rest.request == left.request);
        match (rest, left.missed) {
            (Some(rest), missed) => rest.missed = rest.missed.or(missed),
            (None, Some(reason)) => state.untested.add_request(req, reason),
            (None, None) => state.items_done += 1,
        }
    }
    let mut untested = state.untested.clone();
    let reason = scan.over().unwrap_or(UntestedReason::Stopped);
    let mut listed = BTreeSet::new();
    let due = state.left.iter().map(|left| (left, reason));
    let waits = waiting.iter().map(|left| {
        let server = requests.get(left.request).and_then(|req| origin(&req.url));
        if limited.contains(&server) {
            (left, UntestedReason::Stopped)
        } else {
            (left, UntestedReason::NoAnswer)
        }
    });
    for (left, reason) in due.chain(waits) {
        let reason = match (left.missed, left.signed_out, &left.only) {
            (Some(missed), ..) => missed,
            (_, true, _) => UntestedReason::SignInFailed,
            // Only some of its names are left, and those got no answer.
            (.., Some(_)) => UntestedReason::NoAnswer,
            _ => reason,
        };
        if listed.insert(left.request) {
            untested.add_request(&left.request(), reason);
        }
    }
    if let Some(halt) = held
        && scan.over().is_none()
    {
        scan.halted = Some(ScanEnding::Halted { halt });
    }
    state.left.extend(waiting);
    let ending = scan.ending();
    // After the ending, which a stop or a spent budget here does not change: all names are done.
    let (now_other, not_seen) = if ending == ScanEnding::Completed {
        look_again(&mut scan, &state.witnesses, requests).await
    } else {
        (0, 0)
    };
    let tried = state.tally.tried + state.tally.unanswered;
    let no_names = ending == ScanEnding::Completed && state.items_done > 0 && !named && tried == 0;
    let begun = resumed || scan.sent > 0 || !matches!(ending, ScanEnding::Refused { .. });
    let because = (ending == ScanEnding::Stopped)
        .then(|| control.stopped_because(ctx.policy))
        .flatten();
    let warnings: Vec<String> = [
        because,
        scan.signed_out.take(),
        unheard.then(|| {
            "Answers failed the login's check, so hidden parameters may be missed".to_string()
        }),
        (gone > 0).then(|| {
            format!("{gone} request(s) left to try are no longer in History, so they were not sent")
        }),
        (unread > 0)
            .then(|| format!("{unread} request(s) left to try could not be read from History")),
        (!changed.is_empty()).then(|| {
            format!(
                "{} request(s) got another page than before, with no name added; if that is a \
                 block, hidden parameters were missed",
                changed.len()
            )
        }),
        (!like_replaced.is_empty()).then(|| {
            format!(
                "{} request(s) got the page that took the place of an earlier request's answer; \
                 if that is a block, hidden parameters were missed",
                like_replaced.len()
            )
        }),
        (now_other > 0).then(|| {
            format!(
                "At the end {now_other} server(s) gave another page than at first for the same \
                 request; if that is a block, hidden parameters were missed"
            )
        }),
        (not_seen > 0).then(|| {
            format!(
                "Whether {not_seen} server(s) still answered as at first could not be checked at \
                 the end"
            )
        }),
        no_names.then(|| "The wordlist has no names to try".to_string()),
    ]
    .into_iter()
    .flatten()
    .collect();
    ParamMinerReport {
        discovered,
        requests_sent: scan.sent,
        items_done: state.items_done,
        untested,
        ending,
        warning: (!warnings.is_empty()).then(|| warnings.join(". ")),
        learned: state.learned.clone(),
        tally: state.tally,
        checkpoint: (begun && !state.left.is_empty()).then(|| Box::new(state)),
    }
}

/// Points what is left at the same requests among `requests`, and lists as not tested those
/// that are not there any more. Gives how many are gone, and how many could not be read.
fn find_again(state: &mut ParamMinerCheckpoint, requests: &[AuditRequest]) -> (usize, usize) {
    let marks: Vec<u64> = requests.iter().map(mark).collect();
    let (mut gone, mut unread) = (BTreeSet::new(), BTreeSet::new());
    for mut left in std::mem::take(&mut state.left) {
        if marks.get(left.request) != Some(&left.mark) {
            let Some(at) = marks.iter().position(|mark| *mark == left.mark) else {
                state.tally.unanswered -= left.unheard().min(state.tally.unanswered);
                let (lost, reason) = if left.unread {
                    (&mut unread, UntestedReason::NotRead)
                } else {
                    (&mut gone, UntestedReason::Gone)
                };
                if lost.insert(left.request) {
                    state.untested.add_request(&left.request(), reason);
                }
                continue;
            };
            left.request = at;
        }
        state.left.push_back(left);
    }
    (gone.len(), unread.len())
}

/// What `tried` gave; why not ends the run.
fn refuse<T>(scan: &mut Scan<'_, '_>, tried: Result<T, String>) -> Option<T> {
    tried
        .map_err(|reason| {
            scan.halted.get_or_insert(ScanEnding::Refused { reason });
        })
        .ok()
}

type Names = Box<dyn Iterator<Item = std::io::Result<Word<String>>> + Send>;

/// The names to try at `location`, which has `existing` ones, each once; `only` are those left
/// of an earlier part of the run.
fn names(
    cfg: &ParamMinerConfig,
    location: ParamLocation,
    existing: &BTreeSet<String>,
    only: Option<Vec<String>>,
) -> Result<Names, String> {
    if let Some(only) = only {
        return Ok(Box::new(only.into_iter().map(|name| Ok(Word::Name(name)))));
    }
    let list: Names = match &cfg.wordlist {
        // A name that is not text is none a request of ours can carry.
        Some(source) => Box::new(source.open()?.map(|word| {
            word.map(|word| match word {
                Word::Name(name) => String::from_utf8(name).map_or(Word::Unusable, Word::Name),
                Word::Unusable => Word::Unusable,
                Word::Reading => Word::Reading,
            })
        })),
        None => {
            let words = if location == ParamLocation::Header {
                HEADER_WORDS
            } else {
                QUERY_WORDS
            };
            Box::new(words.iter().map(|word| Ok(Word::Name((*word).to_string()))))
        }
    };
    let extra = cfg
        .extra_words
        .clone()
        .into_iter()
        .map(|name| Ok(Word::Name(name)));
    let existing = existing.clone();
    let mut seen = HashSet::new();
    Ok(Box::new(list.chain(extra).map(move |name| {
        let name = match name {
            Ok(Word::Name(name)) => name.trim().to_string(),
            other => return other,
        };
        if name.is_empty() {
            return Ok(Word::Reading);
        }
        // Only the names of headers are the same in another case.
        let known = if location == ParamLocation::Header {
            name.to_ascii_lowercase()
        } else {
            name.clone()
        };
        let hash = hash64(&known);
        if existing.contains(&known)
            || seen.contains(&hash)
            || (seen.len() < MAX_REMEMBERED && !seen.insert(hash))
        {
            return Ok(Word::Reading);
        }
        let fits = name.len() <= MAX_NAME
            && (location != ParamLocation::Header
                || name
                    .parse::<hyper::header::HeaderName>()
                    .is_ok_and(|name| !is_framing(&name)));
        Ok(if fits {
            Word::Name(name)
        } else {
            Word::Unusable
        })
    })))
}

/// The headers that say where a request goes and where it ends, which are not guessed at.
fn is_framing(name: &hyper::header::HeaderName) -> bool {
    use hyper::header::{CONNECTION, CONTENT_LENGTH, HOST, TE, TRANSFER_ENCODING, UPGRADE};
    [
        HOST,
        CONTENT_LENGTH,
        TRANSFER_ENCODING,
        CONNECTION,
        TE,
        UPGRADE,
    ]
    .contains(name)
}

/// The names of one place of one request being tried.
struct Mining<'m, 'a, 'c> {
    scan: &'m mut Scan<'a, 'c>,
    req: &'m AuditRequest,
    location: ParamLocation,
    seed: String,
    filter: &'m CompiledFilter,
    learned: &'m mut Vec<Learned>,
    block: &'m mut Vec<Nothing>,
    tally: &'m mut Tally,
    /// How many names were done, here and by a run before this one.
    done: &'m mut usize,
    /// What the request was last answered with as it is.
    plain: &'m mut Option<Look>,
    /// The server turns the request away, whatever the name and also without one.
    barred: bool,
    /// As it is, the request is answered otherwise than `plain` was.
    changed: bool,
    /// As [`Mined::used_up`].
    used_up: Option<Look>,
    /// What the response is with names that cannot exist.
    nothing: Vec<Nothing>,
    /// Where `nothing` stands in `learned`.
    learned_at: usize,
    /// Values come back whatever the name, so that is no sign.
    repeats: bool,
}

/// What trying the names of one place gave.
#[derive(Default)]
struct Mined {
    found: Vec<DiscoveredParam>,
    /// Names that got no answer while others did.
    silent: Vec<String>,
    /// The server answers nothing any more.
    dead: bool,
    /// The answers follow no pattern, so the names after the last found were not told apart.
    unstable: bool,
    /// The request, which does more than read, was answered otherwise once it was sent: it may
    /// work only once, as deleting something does. It is not sent again. This is the page it got
    /// then, which may also be that of a block.
    used_up: Option<Look>,
    /// There was a name to try.
    named: bool,
    /// The server turns the request away, so that its names say nothing.
    refused: bool,
    /// As [`Mining::changed`].
    changed: bool,
    /// Whether the server refuses everything by now was due to be checked, and was not.
    unchecked: bool,
}

/// Adds `param` unless its batch, which was tried again, gave it already.
fn add(found: &mut Vec<DiscoveredParam>, param: DiscoveredParam) {
    if !found.iter().any(|held| held.name == param.name) {
        found.push(param);
    }
}

impl Mining<'_, '_, '_> {
    fn value_of(&self, name: &str) -> String {
        canary(&format!("{}{name}", self.seed))
    }

    fn junk(&self, count: usize) -> Vec<String> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        (0..count)
            .map(|_| {
                let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                canary(&format!("{}junk{n}", self.seed))
            })
            .collect()
    }

    /// The last request got no answer, and the run is not over for another reason.
    fn unheard(&self) -> bool {
        self.scan.missed == Some(UntestedReason::NoAnswer) && self.scan.over().is_none()
    }

    /// The answer to `req`, which is sent up to `tries` times when none comes.
    async fn heard(&mut self, req: &AuditRequest, tries: usize) -> Option<Probe> {
        for _ in 1..tries {
            if let Some(probe) = self.scan.send(req).await {
                return Some(probe);
            }
            if !self.unheard() {
                return None;
            }
            self.scan.missed = None;
        }
        self.scan.send(req).await
    }

    /// The answer to the request with `names` in it, and how it looks.
    async fn ask(&mut self, names: &[String]) -> Option<(Probe, Look)> {
        self.ask_up_to(SILENT_NAME_TRIES, names).await
    }

    async fn ask_up_to(&mut self, tries: usize, names: &[String]) -> Option<(Probe, Look)> {
        let asked: Vec<&str> = names.iter().map(String::as_str).collect();
        let req = if asked.is_empty() {
            self.req.clone()
        } else {
            with_params(self.req, self.location, &asked, &|name| self.value_of(name))?
        };
        let mut probe = self.heard(&req, tries).await?;
        for _ in 1..THROTTLED_TRIES {
            if !throttled(&probe) {
                break;
            }
            probe = self.heard(&req, tries).await?;
        }
        let mut sent = names.to_vec();
        sent.extend(names.iter().map(|name| self.value_of(name)));
        let look = look_of(&probe, &sent);
        Some((probe, look))
    }

    /// [`Self::ask`] for `count` names that cannot exist. A server that turns those away too
    /// limits requests as a whole, which ends the run.
    async fn ask_junk(&mut self, count: usize) -> Option<(Probe, Look)> {
        let junk = self.junk(count);
        let (probe, look) = self.ask_up_to(SILENT_TRIES, &junk).await?;
        if throttled(&probe) {
            self.end(Halt::RateLimited);
            return None;
        }
        self.repeats |= junk
            .iter()
            .any(|name| appears(&probe, &self.value_of(name)));
        Some((probe, look))
    }

    fn end(&mut self, halt: Halt) {
        self.scan.halted.get_or_insert(ScanEnding::Halted { halt });
    }

    fn is_nothing(&self, look: &Look) -> bool {
        self.nothing.iter().any(|n| n.matches(look))
    }

    fn difference(&self, look: &Look) -> Option<(&'static str, String)> {
        if self.is_nothing(look) {
            return None;
        }
        self.nothing.first().and_then(|n| n.difference(look))
    }

    fn learn(&mut self, nothing: Vec<Nothing>) {
        self.learned_at = self.learned.len();
        let place = format!("{} {}", self.req.method, self.req.url);
        let names = match self.location {
            ParamLocation::Query => "query",
            ParamLocation::Header => "header",
            ParamLocation::Form => "form",
            ParamLocation::Json => "json",
        };
        self.learned
            .extend(nothing.first().map(|n| n.learned(place, names.to_string())));
        self.nothing = nothing;
    }

    /// Learns what names that cannot exist do, and how many names go in one request. `None`:
    /// there is nothing to compare with.
    async fn calibrate(&mut self, mut batch: usize) -> Option<usize> {
        let (mut plain, mut as_is) = self.ask_up_to(SILENT_TRIES, &[]).await?;
        if let Some(block) = self.block.iter().find(|n| n.matches(&as_is)) {
            let status = block.status();
            self.end(Halt::Blocked { status });
            return None;
        }
        // The same request got another answer before. Once more, as one failure is no block.
        if self.is_turned_away(&plain) {
            (plain, as_is) = self.ask_up_to(SILENT_TRIES, &[]).await?;
            if self.is_turned_away(&plain) {
                let status = plain.status;
                self.block.extend(Nothing::of(&[as_is]));
                self.end(Halt::Blocked { status });
                return None;
            }
        }
        // What a limit or a dead session answers says nothing about the request.
        let heard = !throttled(&plain) && !self.scan.dead;
        if heard {
            self.changed = self
                .plain
                .as_ref()
                .is_some_and(|was| was.is_another_page(&as_is));
            *self.plain = Some(as_is.clone());
            // It answers again, so that page is no sign of a block any more: a request may
            // always be refused with it.
            if !turns_away(plain.status) {
                self.block.clear();
            }
        }
        let whole = loop {
            match self.ask_junk(batch).await {
                Some((probe, look)) if !is_too_big(probe.status) || batch == 1 => break look,
                Some(_) => batch /= 2,
                // It answered without names: so many at once may be what it does not answer.
                None if batch > 1 && self.unheard() => {
                    self.scan.missed = None;
                    batch = 1;
                }
                None => return None,
            }
        };
        let (_, one) = self.ask_junk(1).await?;
        let (_, half) = self.ask_junk(batch.div_ceil(2)).await?;
        // A block that began since shows in the last of them. It is told before they become one
        // pattern, in which a page with the same status would be lost.
        if heard
            && as_is.is_another_page(&half)
            && self.turned_away(|look| !half.is_another_page(look)).await?
        {
            if needs_confirming(self.req) {
                self.used_up = Some(half);
            } else {
                self.blocked(Nothing::of(std::slice::from_ref(&half)));
            }
            return None;
        }
        let mut nothing = Nothing::of(&[one, half, whole]);
        if nothing.len() > 1 {
            // Many names are answered otherwise than one, so they go one by one.
            batch = 1;
            nothing.truncate(1);
        }
        if let Some(known) = nothing.iter_mut().find(|n| n.matches(&as_is)) {
            known.absorb(&as_is);
            self.barred = heard && (turns_away(plain.status) || self.asks_sign_in(&plain));
        } else {
            // An unknown name changes the response by itself: beside one, no other shows.
            batch = 1;
        }
        self.learn(nothing);
        Some(batch)
    }

    /// Whether the server began to turn the run away: the request as it is, sent once more, gets
    /// the page for names that cannot exist, which `is_new` tells, and not the one it had.
    /// `None`: no answer, or the run is over.
    async fn turned_away(&mut self, is_new: impl Fn(&Look) -> bool) -> Option<bool> {
        let (probe, look) = self.ask_up_to(SILENT_TRIES, &[]).await?;
        if throttled(&probe) {
            self.end(Halt::RateLimited);
            return None;
        }
        let another = match self.plain.as_ref() {
            Some(was) => was.is_another_page(&look),
            None => !self.is_nothing(&look),
        };
        Some(another && !self.scan.dead && is_new(&look))
    }

    /// Ends the run: everything is answered with the page `new`, which is kept to know it again.
    fn blocked(&mut self, new: Vec<Nothing>) {
        let status = new.first().map_or(0, Nothing::status);
        self.block.extend(new);
        self.end(Halt::Blocked { status });
    }

    /// Whether the names of a place that is done say nothing. A server that refuses unknown
    /// names may have begun to refuse everything with the same page, which no name shows.
    /// `None`: it could not be checked.
    async fn is_refused(&mut self, found: bool) -> Option<bool> {
        if self.barred {
            return Some(!found);
        }
        let nothing = std::mem::take(&mut self.nothing);
        if !nothing.iter().any(|n| turns_away(n.status())) {
            return Some(false);
        }
        self.turned_away(|look| nothing.iter().any(|n| n.matches(look)))
            .await
    }

    /// Whether `plain`, the answer to the request as it is, sends it to sign in.
    fn asks_sign_in(&self, plain: &Probe) -> bool {
        let location = plain.headers.get("location").unwrap_or_default();
        unanswered(&self.req.url, plain.status, location) == Some(TryReason::SessionExpired)
    }

    /// Whether `plain`, the answer to the request as it is, turns it away with a status it did
    /// not have before.
    fn is_turned_away(&self, plain: &Probe) -> bool {
        turns_away(plain.status)
            && !throttled(plain)
            && !self.scan.dead
            && self
                .plain
                .as_ref()
                .is_some_and(|before| before.status() != plain.status)
    }

    /// The names that do something, from the `done`th on.
    async fn mine(mut self, mut names: Names, batch: usize) -> Mined {
        let mut mined = Mined::default();
        let mut done = *self.done;
        // The next names, and how many lines beside them are none; `None` when the run is over.
        let mut next = |scan: &Scan<'_, '_>, count: usize| {
            let (mut group, mut unusable) = (Vec::new(), 0);
            while group.len() < count {
                if scan.over().is_some() {
                    return Ok(None);
                }
                let name = match names.next() {
                    Some(Ok(Word::Name(name))) => Some(name),
                    Some(Ok(Word::Unusable)) => None,
                    Some(Ok(Word::Reading)) => continue,
                    Some(Err(e)) => return Err(unreadable(&e)),
                    None => break,
                };
                if done > 0 {
                    done -= 1;
                    continue;
                }
                match name {
                    Some(name) => group.push(name),
                    None => unusable += 1,
                }
            }
            Ok(Some((group, unusable)))
        };
        let first = next(self.scan, batch);
        let Some((mut group, mut unusable)) = refuse(self.scan, first).flatten() else {
            return mined;
        };
        if group.is_empty() {
            self.pass(0, unusable, 0, 0);
            return mined;
        }
        mined.named = true;
        let batch = self.calibrate(group.len()).await;
        mined.changed = self.changed;
        mined.used_up = self.used_up.take();
        let Some(batch) = batch else {
            mined.dead = self.is_dead();
            return mined;
        };
        let mut relearned = 0;
        loop {
            let found_before = mined.found.len();
            // Kept apart until the group is done: one that is not is tried again whole.
            let mut silent = Vec::new();
            let mut stack: Vec<Vec<String>> =
                group.chunks(batch).rev().map(<[String]>::to_vec).collect();
            while let Some(names) = stack.pop() {
                match self.test(&names, &mut mined.found).await {
                    None => {
                        if !self.unheard() {
                            return mined;
                        }
                        self.scan.missed = None;
                        // It is these names when the server answers others.
                        if self.ask_junk(1).await.is_none() {
                            mined.dead = self.is_dead();
                            return mined;
                        }
                        if names.len() > 1 {
                            let (a, b) = names.split_at(names.len() / 2);
                            stack.push(b.to_vec());
                            stack.push(a.to_vec());
                        } else if !mined.found.iter().any(|held| held.name == names[0]) {
                            silent.extend(names);
                        }
                    }
                    Some(Tested::Done) => {}
                    Some(Tested::Split(rest)) => {
                        let (a, b) = rest.split_at(rest.len() / 2);
                        stack.push(b.to_vec());
                        stack.push(a.to_vec());
                    }
                    Some(Tested::Again) => {
                        relearned += 1;
                        if relearned > MAX_RELEARNED {
                            mined.unstable = true;
                            return mined;
                        }
                        stack.push(names);
                    }
                }
            }
            let found = mined.found.len() - found_before;
            self.pass(group.len(), unusable, found, silent.len());
            if !self.scan.dead {
                mined.silent.append(&mut silent);
            }
            let more = next(self.scan, batch);
            match refuse(self.scan, more).flatten() {
                Some((more, rest)) if !more.is_empty() => (group, unusable) = (more, rest),
                Some((_, rest)) => {
                    let refused = self.is_refused(!mined.found.is_empty()).await;
                    mined.refused = refused == Some(true);
                    mined.unchecked = refused.is_none();
                    self.pass(0, rest, 0, 0);
                    return mined;
                }
                None => return mined,
            }
        }
    }

    /// The server gives no answer, also not without the names it was asked with.
    fn is_dead(&mut self) -> bool {
        let dead = self.unheard();
        if dead {
            self.scan.missed = None;
        }
        dead
    }

    /// Counts a group of `tried` names that is done, and the lines passed over with it. None is
    /// from the moment the login's session is dead: they are tried again when the run goes on.
    fn pass(&mut self, tried: usize, unusable: usize, found: usize, silent: usize) {
        if self.scan.dead {
            return;
        }
        let nothing = tried.saturating_sub(found + silent);
        *self.done += tried + unusable;
        self.tally.tried += tried - silent + unusable;
        self.tally.unusable += unusable;
        self.tally.nothing += nothing;
        if let Some(learned) = self.learned.get_mut(self.learned_at) {
            learned.hidden += nothing;
        }
    }

    fn param(&self, name: &str, reason: &str, detail: String, probe: &Probe) -> DiscoveredParam {
        let shape = Shape::of(
            probe.status,
            &probe.body,
            probe.body.len(),
            probe.duration_ms,
        );
        DiscoveredParam {
            method: self.req.method.clone(),
            url: self.req.url.clone(),
            location: self.location,
            name: name.to_string(),
            reason: reason.to_string(),
            detail,
            shape,
            hidden: !self.filter.shows(&shape, &probe.body),
            traffic_id: probe.traffic_id,
        }
    }

    /// Tries `names` in one request. `None`: a request got no answer, or the run is over.
    async fn test(&mut self, names: &[String], found: &mut Vec<DiscoveredParam>) -> Option<Tested> {
        let (probe, look) = self.ask(names).await?;
        if throttled(&probe) {
            // One name can have a limit of its own; this ends the run when the server has one.
            self.ask_junk(1).await?;
        }
        let reflected: Vec<&String> = if self.repeats {
            Vec::new()
        } else {
            names
                .iter()
                .filter(|name| appears(&probe, &self.value_of(name)))
                .collect()
        };
        let rest: Vec<String> = names
            .iter()
            .filter(|name| !reflected.contains(name))
            .cloned()
            .collect();
        for name in &reflected {
            let detail = format!("The value sent as {name} appears in the response.");
            // On its own, so that the exchange shown is the one of this name.
            let alone = if names.len() > 1 {
                Some(self.ask(std::slice::from_ref(name)).await?.0)
            } else {
                None
            };
            let shown = alone
                .as_ref()
                .filter(|p| appears(p, &self.value_of(name)))
                .unwrap_or(&probe);
            add(found, self.param(name, "reflected", detail, shown));
        }
        if rest.is_empty() {
            return Some(Tested::Done);
        }
        // Oversized batches are rejected wholesale; split them without counting a change.
        if is_too_big(probe.status) && rest.len() > 1 {
            return Some(Tested::Split(rest));
        }
        // Re-measure the rest when reflections were removed from the group.
        let look = if reflected.is_empty() {
            look
        } else {
            self.ask(&rest).await?.1
        };
        if self.difference(&look).is_none() {
            return Some(Tested::Done);
        }
        if rest.len() > 1 {
            return Some(Tested::Split(rest));
        }
        // A single name: confirm once so a flaky response does not count.
        let (confirm, look) = self.ask(&rest).await?;
        let Some((reason, detail)) = self.difference(&look) else {
            return Some(Tested::Done);
        };
        let (_, control) = self.ask_junk(1).await?;
        if !self.is_nothing(&control) {
            return self.relearn(control).await.then_some(Tested::Again);
        }
        let detail = format!("Adding {} changes the response: {detail}.", rest[0]);
        add(found, self.param(&rest[0], reason, detail, &confirm));
        Some(Tested::Done)
    }

    /// A name that cannot exist got the answer `first`, unlike before: learns what such names do
    /// now. False when the server turns the run away, which ends it.
    async fn relearn(&mut self, first: Look) -> bool {
        let (mut looks, mut as_before) = (vec![first], false);
        for _ in 0..2 {
            let Some((_, look)) = self.ask_junk(1).await else {
                return false;
            };
            if self.is_nothing(&look) {
                as_before = true;
                break;
            }
            looks.push(look);
        }
        let new = Nothing::of(&looks);
        let known = |status| self.nothing.iter().any(|n| n.status() == status);
        let refuses = new
            .iter()
            .all(|n| turns_away(n.status()) && !known(n.status()));
        if as_before {
            // Both answers stand for nothing, but for a refusal that came once: kept, it would
            // hide a block that begins later.
            if !refuses {
                self.nothing.extend(new);
            }
            return true;
        }
        let blocked = refuses || {
            let is_new = |look: &Look| new.iter().any(|n| n.matches(look));
            let Some(away) = self.turned_away(is_new).await else {
                return false;
            };
            away
        };
        if blocked {
            self.blocked(new);
            return false;
        }
        self.learn(new);
        true
    }
}

/// What became of a group of names.
enum Tested {
    Done,
    /// One of these does something.
    Split(Vec<String>),
    /// What nothing looks like was learned anew.
    Again,
}

fn throttled(probe: &Probe) -> bool {
    is_throttled(probe.status, probe.headers.get("retry-after"))
}

const fn is_too_big(status: u16) -> bool {
    matches!(status, 413 | 414 | 431)
}

fn appears(probe: &Probe, value: &str) -> bool {
    probe.body.contains(value) || probe.headers.iter().any(|(_, h)| h.contains(value))
}
