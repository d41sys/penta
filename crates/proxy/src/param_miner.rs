//! Hidden parameter discovery: guess query, header and body parameter names in batches and
//! binary-search the batches that change the response. A name counts when its unique value is
//! reflected, or when it alone changes the status or length beyond the baseline's own variance,
//! confirmed by a second request.

use std::collections::BTreeSet;

use policy::{ActionRisk, PolicyDecision};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::active::{AuditRequest, Probe, Scan, canary};
use crate::intruder::{AttackContext, AttackControl};
use crate::scan_report::{ScanEnding, Untested, UntestedReason};

const MAX_MINER_REQUESTS: usize = 20_000;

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
    /// Names tried in addition to the built-in list.
    #[serde(default)]
    pub extra_words: Vec<String>,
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
            extra_words: Vec::new(),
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
    /// `reflected`, `status` or `length`.
    pub reason: String,
    pub detail: String,
    pub traffic_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParamMinerReport {
    pub discovered: Vec<DiscoveredParam>,
    pub requests_sent: usize,
    /// Requests worked through to the end.
    pub items_done: usize,
    /// The requests that were not mined, or not to the end.
    pub untested: Untested,
    pub ending: ScanEnding,
    /// Why a login could not sign in.
    #[serde(default)]
    pub warning: Option<String>,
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

/// Response features compared against the baseline.
struct Fingerprint {
    status: u16,
    min_len: usize,
    max_len: usize,
}

impl Fingerprint {
    /// Status or length (with reflected values removed) outside the baseline.
    fn differs(&self, probe: &Probe, values: &[String]) -> Option<(&'static str, String)> {
        if probe.status != self.status {
            return Some((
                "status",
                format!("status {} instead of {}", probe.status, self.status),
            ));
        }
        let len = values.iter().fold(probe.body.len(), |len, v| {
            len.saturating_sub(probe.body.matches(v.as_str()).count() * v.len())
        });
        let slack = 16.max(self.max_len / 100);
        if len + slack < self.min_len || len > self.max_len + slack {
            return Some((
                "length",
                format!(
                    "body length {len} outside the baseline {}..{}",
                    self.min_len, self.max_len
                ),
            ));
        }
        None
    }
}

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

/// Locations that apply to `req`, with the names it already carries there.
fn locations(req: &AuditRequest, cfg: &ParamMinerConfig) -> Vec<(ParamLocation, BTreeSet<String>)> {
    let mut out = Vec::new();
    if cfg.query
        && let Ok(url) = Url::parse(&req.url)
    {
        out.push((
            ParamLocation::Query,
            url.query_pairs()
                .map(|(k, _)| k.to_ascii_lowercase())
                .collect(),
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
                out.push((
                    ParamLocation::Json,
                    obj.keys().map(|k| k.to_ascii_lowercase()).collect(),
                ));
            }
        } else if ct.contains("x-www-form-urlencoded") {
            out.push((
                ParamLocation::Form,
                url::form_urlencoded::parse(&req.body)
                    .map(|(k, _)| k.to_ascii_lowercase())
                    .collect(),
            ));
        }
    }
    out
}

/// Guess hidden parameters on each request. Discovered names are reported, not persisted as
/// findings: they are attack surface for the other tools.
pub async fn run_param_miner(
    requests: &[AuditRequest],
    cfg: &ParamMinerConfig,
    ctx: AttackContext<'_>,
    control: &AttackControl,
    mut on_event: impl FnMut(ParamMinerEvent),
) -> ParamMinerReport {
    let _work = policy::stop::begin(policy::stop::WorkKind::Scan);
    let mut report = ParamMinerReport {
        discovered: Vec::new(),
        requests_sent: 0,
        items_done: 0,
        untested: Untested::default(),
        ending: ScanEnding::Completed,
        warning: None,
    };
    let mut scan = Scan::new(ctx, control, cfg.max_requests.clamp(1, MAX_MINER_REQUESTS));
    if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } = ctx
        .policy
        .evaluate_action_risk(ActionRisk::Active, "param_discovery")
    {
        scan.halted = Some(ScanEnding::Refused { reason });
    }
    let extra: Vec<String> = cfg
        .extra_words
        .iter()
        .map(|w| w.trim().to_string())
        .filter(|w| !w.is_empty() && w.len() <= 64)
        .collect();
    let mut unheard = false;
    for (index, req) in requests.iter().enumerate() {
        if let Some(reason) = scan.over() {
            report.untested.add_request(req, reason);
            continue;
        }
        on_event(ParamMinerEvent::Item {
            index,
            total: requests.len(),
            url: req.url.clone(),
        });
        for (location, existing) in locations(req, cfg) {
            if let Some(reason) = scan.over() {
                scan.missed = Some(reason);
                break;
            }
            let builtin: &[&str] = if location == ParamLocation::Header {
                HEADER_WORDS
            } else {
                QUERY_WORDS
            };
            let mut seen = BTreeSet::new();
            let words: Vec<&str> = builtin
                .iter()
                .copied()
                .chain(extra.iter().map(String::as_str))
                .filter(|w| !existing.contains(&w.to_ascii_lowercase()))
                .filter(|w| seen.insert(w.to_ascii_lowercase()))
                .collect();
            let batch = if location == ParamLocation::Header {
                cfg.batch_size.clamp(1, 12)
            } else {
                cfg.batch_size.clamp(1, 128)
            };
            let found = mine_location(&mut scan, req, location, &words, batch).await;
            for param in found {
                on_event(ParamMinerEvent::Found {
                    param: param.clone(),
                });
                report.discovered.push(param);
            }
            on_event(ParamMinerEvent::Progress {
                requests_sent: scan.sent,
            });
        }
        match scan.missed.take() {
            Some(reason) => report.untested.add_request(req, reason),
            None => report.items_done += 1,
        }
        // A dead baseline and dead guesses look alike: nothing found says nothing.
        if std::mem::take(&mut scan.dead) {
            unheard = true;
            report
                .untested
                .add_request(req, UntestedReason::SignInFailed);
        }
    }
    report.requests_sent = scan.sent;
    report.ending = scan.ending();
    report.warning = scan.signed_out.take().or_else(|| {
        unheard.then(|| {
            "Answers failed the login's check, so hidden parameters may be missed".to_string()
        })
    });
    report
}

async fn mine_location(
    scan: &mut Scan<'_, '_>,
    req: &AuditRequest,
    location: ParamLocation,
    words: &[&str],
    batch: usize,
) -> Vec<DiscoveredParam> {
    let seed = format!("{}{}{location:?}", req.method, req.url);
    let value_of = |name: &str| canary(&format!("{seed}{name}"));
    // Baseline: the request as-is three times, then a full batch of junk names: if those change
    // the response, any name would, so nothing can be told apart; if their values come back,
    // reflection is no signal.
    let mut statuses = BTreeSet::new();
    let (mut min_len, mut max_len) = (usize::MAX, 0);
    for _ in 0..3 {
        let Some(p) = scan.send(req).await else {
            return Vec::new();
        };
        statuses.insert(p.status);
        min_len = min_len.min(p.body.len());
        max_len = max_len.max(p.body.len());
    }
    if statuses.len() != 1 {
        scan.missed = Some(UntestedReason::Unstable);
        return Vec::new();
    }
    let base = Fingerprint {
        status: statuses.into_iter().next().unwrap_or_default(),
        min_len,
        max_len,
    };
    let junk: Vec<String> = (0..batch.min(words.len()).max(1))
        .map(|i| canary(&format!("{seed}junk{i}")))
        .collect();
    let junk_names: Vec<&str> = junk.iter().map(String::as_str).collect();
    let Some(junk_req) = with_params(req, location, &junk_names, &value_of) else {
        return Vec::new();
    };
    let Some(junk_probe) = scan.send(&junk_req).await else {
        return Vec::new();
    };
    let junk_values: Vec<String> = junk.iter().map(|n| value_of(n)).collect();
    let echoes_everything = junk_values
        .iter()
        .any(|v| junk_probe.body.contains(v.as_str()));
    if base.differs(&junk_probe, &junk_values).is_some() {
        scan.missed = Some(UntestedReason::Unstable);
        return Vec::new();
    }

    let mut found = Vec::new();
    let mut stack: Vec<Vec<&str>> = words.chunks(batch).rev().map(<[&str]>::to_vec).collect();
    while let Some(group) = stack.pop() {
        let Some(probe_req) = with_params(req, location, &group, &value_of) else {
            continue;
        };
        let Some(probe) = scan.send(&probe_req).await else {
            break;
        };
        let values: Vec<String> = group.iter().map(|n| value_of(n)).collect();
        let reflected: Vec<&str> = if echoes_everything {
            Vec::new()
        } else {
            group
                .iter()
                .zip(&values)
                .filter(|(_, v)| {
                    probe.body.contains(v.as_str())
                        || probe.headers.iter().any(|(_, h)| h.contains(v.as_str()))
                })
                .map(|(n, _)| *n)
                .collect()
        };
        for name in &reflected {
            found.push(DiscoveredParam {
                method: req.method.clone(),
                url: req.url.clone(),
                location,
                name: (*name).to_string(),
                reason: "reflected".into(),
                detail: format!("The value sent as {name} appears in the response."),
                traffic_id: probe.traffic_id,
            });
        }
        let rest: Vec<&str> = group
            .iter()
            .copied()
            .filter(|n| !reflected.contains(n))
            .collect();
        if rest.is_empty() {
            continue;
        }
        // Oversized batches are rejected wholesale; split them without counting a change.
        if matches!(probe.status, 413 | 414 | 431) && rest.len() > 1 {
            let (a, b) = rest.split_at(rest.len() / 2);
            stack.push(b.to_vec());
            stack.push(a.to_vec());
            continue;
        }
        // Re-measure the rest when reflections were removed from the group.
        let changed = if reflected.is_empty() {
            base.differs(&probe, &values)
        } else {
            let Some(again) = with_params(req, location, &rest, &value_of) else {
                continue;
            };
            let Some(p) = scan.send(&again).await else {
                break;
            };
            base.differs(&p, &values)
        };
        let Some((reason, detail)) = changed else {
            continue;
        };
        if rest.len() > 1 {
            let (a, b) = rest.split_at(rest.len() / 2);
            stack.push(b.to_vec());
            stack.push(a.to_vec());
            continue;
        }
        // A single name: confirm once so a flaky response does not count.
        let Some(confirm_req) = with_params(req, location, &rest, &value_of) else {
            continue;
        };
        let Some(confirm) = scan.send(&confirm_req).await else {
            break;
        };
        if base.differs(&confirm, &values).is_some() {
            found.push(DiscoveredParam {
                method: req.method.clone(),
                url: req.url.clone(),
                location,
                name: rest[0].to_string(),
                reason: reason.into(),
                detail: format!("Adding {} changes the response: {detail}.", rest[0]),
                traffic_id: confirm.traffic_id,
            });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_are_added_at_each_location() {
        let req = AuditRequest {
            method: "POST".into(),
            url: "http://h/p?a=1".into(),
            headers: [("Content-Type", "application/json")].into_iter().collect(),
            body: br#"{"a":1}"#.to_vec(),
        };
        let v = |n: &str| format!("v{n}");
        let q = with_params(&req, ParamLocation::Query, &["x", "y z"], &v).map(|r| r.url);
        assert_eq!(q.as_deref(), Some("http://h/p?a=1&x=vx&y+z=vy+z"));
        let j = with_params(&req, ParamLocation::Json, &["debug"], &v).map(|r| r.body);
        assert_eq!(
            j.as_deref(),
            Some(br#"{"a":1,"debug":"vdebug"}"#.as_slice())
        );
        let h = with_params(&req, ParamLocation::Header, &["X-Debug"], &v);
        assert_eq!(
            h.and_then(|r| r.headers.get("X-Debug").map(str::to_string))
                .as_deref(),
            Some("vX-Debug")
        );
        let locs: Vec<ParamLocation> = locations(&req, &ParamMinerConfig::default())
            .into_iter()
            .map(|(l, _)| l)
            .collect();
        assert_eq!(
            locs,
            [
                ParamLocation::Query,
                ParamLocation::Header,
                ParamLocation::Json
            ]
        );
    }
}
