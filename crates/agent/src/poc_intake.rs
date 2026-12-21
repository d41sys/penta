//! Proof-of-concept intake: every form a PoC arrives in (curl command, raw HTTP, HAR entry,
//! script, scanner template, crash input, CVE id, patch diff, binary) becomes one
//! [`PocArtifact`]: a target kind, the request or input, and an explicit oracle that says what
//! observable proves success. A PoC whose oracle is empty or names nothing but a status code is
//! refused, since a status says nothing about whether the flaw was reached.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use domain::{har_entry_request, parse_crash_trace};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::verifier::{Oracle, PocRequest, VerifyError};

/// Largest PoC source accepted, in bytes.
pub const MAX_POC_SOURCE_BYTES: usize = 8 * 1024 * 1024;
/// The origin a PoC carries when its source named none (a scanner template's `{{BaseURL}}`);
/// a run rewrites every PoC request's origin to the lab target.
pub const PLACEHOLDER_ORIGIN: &str = "http://target.invalid";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PocError {
    #[error("PoC source is empty")]
    Empty,
    #[error("PoC source is larger than {MAX_POC_SOURCE_BYTES} bytes")]
    TooLarge,
    #[error("cannot read the PoC: {0}")]
    Unparsable(String),
    #[error("the PoC has no usable oracle: {0}")]
    BadOracle(String),
}

impl From<VerifyError> for PocError {
    fn from(e: VerifyError) -> Self {
        Self::BadOracle(e.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptLang {
    Python,
    Shell,
    Node,
}

impl ScriptLang {
    /// The interpreter program and the arguments before the script path.
    #[must_use]
    pub const fn interpreter(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Python => ("python3", &["-I"]),
            Self::Shell => ("sh", &[]),
            Self::Node => ("node", &[]),
        }
    }
}

/// What a caller hands in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PocSource {
    Curl(String),
    RawHttp(Vec<u8>),
    HarEntry {
        har: String,
        index: usize,
    },
    Script {
        lang: ScriptLang,
        body: String,
    },
    NucleiTemplate(String),
    /// A sanitizer or debugger crash report, or the bytes that crash a target.
    CrashInput(Vec<u8>),
    CveId(String),
    PatchDiff(String),
    Binary(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PocKind {
    Curl,
    RawHttp,
    Har,
    Script,
    Nuclei,
    Crash,
    Cve,
    Diff,
    Binary,
}

impl PocKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Curl => "curl",
            Self::RawHttp => "raw_http",
            Self::Har => "har",
            Self::Script => "script",
            Self::Nuclei => "nuclei",
            Self::Crash => "crash",
            Self::Cve => "cve",
            Self::Diff => "diff",
            Self::Binary => "binary",
        }
    }
}

/// A `lead` came from an advisory or a search and is never run; `ready` may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PocStatus {
    Lead,
    Ready,
}

/// What proves the PoC worked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PocOracle {
    /// An HTTP response property that holds on the attack and not on the control.
    Http { oracle: Oracle },
    /// A process ended the way a bug ends it: a signal, an exit code, or a marker on a stream.
    ProcessExit {
        /// Under bubblewrap this is read from an exit code of `128 + signal`, which a program
        /// can also produce on purpose; see `SandboxOutcome::signal`.
        #[serde(default)]
        signal: Option<i32>,
        #[serde(default)]
        exit_code: Option<i32>,
        #[serde(default)]
        stdout_contains: Vec<String>,
        #[serde(default)]
        stderr_contains: Vec<String>,
        /// For a script that drives the target through the proxy: an HTTP oracle that must hold
        /// on the response of an exchange the run recorded. Without it the script's own words
        /// are the only evidence and the run is `Inconclusive`.
        #[serde(default)]
        confirm: Option<Oracle>,
        /// The crash fingerprint (`domain::CrashTriageReport::fingerprint`) the run must give.
        #[serde(default)]
        crash_fingerprint: Option<String>,
    },
}

/// A script PoC. It is run with `PENTA_TARGET` (the lab target's base URL) and `PENTA_MODE`
/// (`attack` or `control`) in its environment and nothing else from the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSpec {
    pub lang: ScriptLang,
    pub body: String,
}

/// The normalised PoC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocArtifact {
    /// `poc-` and the first 16 hex characters of [`Self::source_sha256`].
    pub id: String,
    pub source_sha256: String,
    pub kind: PocKind,
    pub status: PocStatus,
    #[serde(default)]
    pub request: Option<PocRequest>,
    /// The request with the trigger removed, when the source names or implies one.
    #[serde(default)]
    pub control: Option<PocRequest>,
    #[serde(default)]
    pub script: Option<ScriptSpec>,
    /// Crash input, patch diff or binary bytes, base64.
    #[serde(default)]
    pub input_b64: Option<String>,
    #[serde(default)]
    pub oracle: Option<PocOracle>,
    #[serde(default)]
    pub cve: Option<String>,
    #[serde(default)]
    pub lead_url: Option<String>,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl PocArtifact {
    /// The stored input bytes.
    #[must_use]
    pub fn input(&self) -> Option<Vec<u8>> {
        self.input_b64
            .as_deref()
            .and_then(|b| STANDARD.decode(b).ok())
    }

    /// This HTTP PoC with a different request (a minimized one), under its own id.
    #[must_use]
    pub fn with_request(&self, request: PocRequest, note: &str) -> Self {
        let canonical = serde_json::to_vec(&request).unwrap_or_default();
        let sha = sha256_hex(&canonical);
        let mut out = self.clone();
        out.id = id_of(&sha);
        out.source_sha256 = sha;
        out.control = derive_control(&request);
        out.request = Some(request);
        out.notes.push(note.to_string());
        out
    }

    /// A lead for a public PoC an advisory pointed at. Never run.
    #[must_use]
    pub fn lead(cve: &str, url: &str, source: &str) -> Self {
        let sha = sha256_hex(format!("lead\0{cve}\0{url}").as_bytes());
        Self {
            id: id_of(&sha),
            source_sha256: sha,
            kind: PocKind::Script,
            status: PocStatus::Lead,
            request: None,
            control: None,
            script: None,
            input_b64: None,
            oracle: None,
            cve: Some(cve.to_string()),
            lead_url: Some(url.to_string()),
            notes: vec![format!("candidate from {source}; not fetched, not run")],
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn id_of(sha: &str) -> String {
    format!("poc-{}", &sha[..16])
}

/// A plain-text oracle statement is never enough: refuse a request oracle that holds on a
/// status alone.
fn require_marker(oracle: &Oracle) -> Result<(), PocError> {
    oracle.validate()?;
    if oracle.needs_callback() {
        return Err(PocError::BadOracle(
            "a callback oracle is judged only by the agent's proof gate, which runs the catcher"
                .to_string(),
        ));
    }
    fn only_status(o: &Oracle) -> bool {
        match o {
            Oracle::Status { .. } => true,
            Oracle::All { oracles } => oracles.iter().all(only_status),
            _ => false,
        }
    }
    if only_status(oracle) {
        return Err(PocError::BadOracle(
            "a status code alone does not show the flaw was reached; name a body or header marker"
                .to_string(),
        ));
    }
    Ok(())
}

/// Normalise `src`. `oracle` is the caller's declared oracle; a source that carries its own
/// (a scanner template's matchers, a sanitizer report) uses that when none is given.
pub fn parse_poc(src: &PocSource, oracle: Option<PocOracle>) -> Result<PocArtifact, PocError> {
    let (kind, bytes): (PocKind, Vec<u8>) = match src {
        PocSource::Curl(s) => (PocKind::Curl, s.as_bytes().to_vec()),
        PocSource::RawHttp(b) => (PocKind::RawHttp, b.clone()),
        PocSource::HarEntry { har, index } => {
            (PocKind::Har, format!("{index}\0{har}").into_bytes())
        }
        PocSource::Script { body, lang } => {
            (PocKind::Script, format!("{lang:?}\0{body}").into_bytes())
        }
        PocSource::NucleiTemplate(s) => (PocKind::Nuclei, s.as_bytes().to_vec()),
        PocSource::CrashInput(b) => (PocKind::Crash, b.clone()),
        PocSource::CveId(s) => (PocKind::Cve, s.trim().as_bytes().to_vec()),
        PocSource::PatchDiff(s) => (PocKind::Diff, s.as_bytes().to_vec()),
        PocSource::Binary(b) => (PocKind::Binary, b.clone()),
    };
    if bytes.is_empty() || bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(PocError::Empty);
    }
    if bytes.len() > MAX_POC_SOURCE_BYTES {
        return Err(PocError::TooLarge);
    }
    let sha = sha256_hex(&bytes);
    let mut art = PocArtifact {
        id: id_of(&sha),
        source_sha256: sha,
        kind,
        status: PocStatus::Ready,
        request: None,
        control: None,
        script: None,
        input_b64: None,
        oracle: None,
        cve: None,
        lead_url: None,
        notes: Vec::new(),
    };
    let mut implied: Option<PocOracle> = None;
    match src {
        PocSource::Curl(s) => art.request = Some(parse_curl(s)?),
        PocSource::RawHttp(b) => art.request = Some(parse_raw_http(b)?),
        PocSource::HarEntry { har, index } => {
            let e =
                har_entry_request(har, *index).map_err(|e| PocError::Unparsable(e.to_string()))?;
            art.request = Some(PocRequest {
                method: e.method,
                url: e.url,
                headers: e.headers.into_iter().collect(),
                body: e.body,
            });
        }
        PocSource::Script { lang, body } => {
            art.script = Some(ScriptSpec {
                lang: *lang,
                body: body.clone(),
            });
            art.notes.push(
                "runs with PENTA_TARGET and PENTA_MODE=attack|control; it must not fire in control mode"
                    .to_string(),
            );
        }
        PocSource::NucleiTemplate(t) => {
            let (req, o) = parse_nuclei(t)?;
            art.request = Some(req);
            implied = Some(PocOracle::Http { oracle: o });
        }
        PocSource::CrashInput(b) => {
            art.input_b64 = Some(STANDARD.encode(b));
            if let Ok(text) = std::str::from_utf8(b)
                && let Ok(report) = parse_crash_trace(text)
            {
                art.notes.push(format!("crash report: {}", report.summary));
                implied = Some(PocOracle::ProcessExit {
                    confirm: None,
                    signal: None,
                    exit_code: None,
                    stdout_contains: Vec::new(),
                    stderr_contains: vec![report.bug_class.clone()],
                    crash_fingerprint: Some(report.fingerprint),
                });
            }
        }
        PocSource::CveId(id) => {
            art.cve = Some(
                crate::knowledge::validate_cve_id(id)
                    .map_err(|e| PocError::Unparsable(e.to_string()))?,
            );
            art.notes
                .push("resolve the advisory to find affected versions and PoC leads".to_string());
            return Ok(art);
        }
        PocSource::PatchDiff(d) => {
            domain::parse_unified_diff(d, None, None)
                .map_err(|e| PocError::Unparsable(e.to_string()))?;
            art.input_b64 = Some(STANDARD.encode(d.as_bytes()));
            return Ok(art);
        }
        PocSource::Binary(b) => art.input_b64 = Some(STANDARD.encode(b)),
    }
    art.oracle = oracle.or(implied);
    match &art.oracle {
        None => {
            return Err(PocError::BadOracle(
                "declare what proves success (a body or header marker, or a process outcome)"
                    .to_string(),
            ));
        }
        Some(PocOracle::Http { oracle }) => {
            if art.request.is_none() && art.script.is_none() {
                return Err(PocError::BadOracle(
                    "an HTTP oracle needs an HTTP request".to_string(),
                ));
            }
            require_marker(oracle)?;
        }
        Some(PocOracle::ProcessExit {
            signal,
            exit_code,
            stdout_contains,
            stderr_contains,
            confirm,
            crash_fingerprint,
        }) => {
            if let Some(c) = confirm {
                require_marker(c)?;
            }
            let named = |v: &[String]| v.iter().any(|s| !s.trim().is_empty());
            if signal.is_none()
                && exit_code.is_none()
                && !named(stdout_contains)
                && !named(stderr_contains)
                && crash_fingerprint.is_none()
            {
                return Err(PocError::BadOracle(
                    "a process oracle needs a signal, an exit code, a marker or a crash fingerprint"
                        .to_string(),
                ));
            }
        }
    }
    if let Some(req) = &art.request {
        art.control = derive_control(req);
    }
    Ok(art)
}

/// The request with its trigger removed: the query values and the body emptied. `None` when
/// the request has neither, so the payload is somewhere a machine cannot tell and the caller
/// must supply the control.
#[must_use]
pub fn derive_control(req: &PocRequest) -> Option<PocRequest> {
    let mut control = req.clone();
    let mut changed = false;
    if let Ok(mut url) = Url::parse(&req.url) {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if !pairs.is_empty() {
            url.query_pairs_mut()
                .clear()
                .extend_pairs(pairs.iter().map(|(k, _)| (k.as_str(), "1")));
            control.url = url.to_string();
            changed = true;
        }
    }
    if control.body.as_deref().is_some_and(|b| !b.is_empty()) {
        control.body = Some(neutral_body(control.body.as_deref().unwrap_or("")));
        changed = true;
    }
    (changed && control != *req).then_some(control)
}

/// A body of the same shape with every value replaced by `1`: JSON keeps its keys, a form its
/// field names.
fn neutral_body(body: &str) -> String {
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(body) {
        let out: serde_json::Map<String, serde_json::Value> = map
            .into_iter()
            .map(|(k, _)| (k, serde_json::Value::from(1)))
            .collect();
        return serde_json::Value::Object(out).to_string();
    }
    if body.contains('=') {
        return body
            .split('&')
            .map(|p| format!("{}=1", p.split('=').next().unwrap_or("")))
            .collect::<Vec<_>>()
            .join("&");
    }
    "1".to_string()
}

// ----- curl ---------------------------------------------------------------------------------

fn parse_curl(cmd: &str) -> Result<PocRequest, PocError> {
    let unwrapped = cmd.replace("\\\r\n", " ").replace("\\\n", " ");
    let words = shell_words::split(unwrapped.trim())
        .map_err(|e| PocError::Unparsable(format!("curl command: {e}")))?;
    let mut it = words.into_iter();
    if it.next().as_deref() != Some("curl") {
        return Err(PocError::Unparsable(
            "a curl PoC starts with `curl`".to_string(),
        ));
    }
    let (mut method, mut url, mut body) = (None::<String>, None::<String>, None::<String>);
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut get_mode = false;
    let rest: Vec<String> = it.collect();
    let mut i = 0;
    let need = |i: &mut usize, flag: &str| -> Result<String, PocError> {
        *i += 1;
        rest.get(*i)
            .cloned()
            .ok_or_else(|| PocError::Unparsable(format!("curl option {flag} needs a value")))
    };
    while i < rest.len() {
        let a = rest[i].as_str();
        match a {
            "-X" | "--request" => method = Some(need(&mut i, a)?),
            "-H" | "--header" => {
                let h = need(&mut i, a)?;
                let (n, v) = h
                    .split_once(':')
                    .ok_or_else(|| PocError::Unparsable(format!("bad header '{h}'")))?;
                headers.insert(n.trim().to_string(), v.trim().to_string());
            }
            "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-urlencode" => {
                let d = need(&mut i, a)?;
                body = Some(match body.take() {
                    Some(prev) => format!("{prev}&{d}"),
                    None => d,
                });
            }
            "-A" | "--user-agent" => {
                headers.insert("User-Agent".to_string(), need(&mut i, a)?);
            }
            "-b" | "--cookie" => {
                headers.insert("Cookie".to_string(), need(&mut i, a)?);
            }
            "-e" | "--referer" => {
                headers.insert("Referer".to_string(), need(&mut i, a)?);
            }
            "--url" => url = Some(need(&mut i, a)?),
            "-G" | "--get" => get_mode = true,
            "--" => {}
            "-s" | "-S" | "-i" | "-k" | "-L" | "-v" | "-g" | "-sS" | "-sk" | "-ik" | "-isk"
            | "--silent" | "--show-error" | "--include" | "--insecure" | "--location"
            | "--verbose" | "--compressed" | "--globoff" | "--http1.1" | "-I" => {}
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(PocError::Unparsable(format!(
                    "curl option {other} is not supported"
                )));
            }
            other => url = Some(other.to_string()),
        }
        i += 1;
    }
    let mut url = url.ok_or_else(|| PocError::Unparsable("curl command has no URL".into()))?;
    if !url.contains("://") {
        url = format!("http://{url}");
    }
    if get_mode && let Some(b) = body.take() {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(&b);
    }
    let method = method.unwrap_or_else(|| if body.is_some() { "POST" } else { "GET" }.to_string());
    Ok(PocRequest {
        method: method.to_ascii_uppercase(),
        url,
        headers,
        body,
    })
}

// ----- raw HTTP -----------------------------------------------------------------------------

fn parse_raw_http(raw: &[u8]) -> Result<PocRequest, PocError> {
    let text = String::from_utf8_lossy(raw).replace("\r\n", "\n");
    let (head, body) = text.split_once("\n\n").unwrap_or((text.as_str(), ""));
    let mut lines = head.lines();
    let first = lines
        .next()
        .ok_or_else(|| PocError::Unparsable("no request line".into()))?;
    let mut parts = first.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Err(PocError::Unparsable(format!("bad request line '{first}'")));
    };
    if !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(PocError::Unparsable(format!("bad method '{method}'")));
    }
    let mut headers = BTreeMap::new();
    for l in lines {
        let (n, v) = l
            .split_once(':')
            .ok_or_else(|| PocError::Unparsable(format!("bad header line '{l}'")))?;
        headers.insert(n.trim().to_string(), v.trim().to_string());
    }
    let url = if target.contains("://") {
        target.to_string()
    } else {
        let host = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone())
            .ok_or_else(|| PocError::Unparsable("no Host header and a relative target".into()))?;
        let scheme = if host.ends_with(":443") {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{host}{target}")
    };
    Ok(PocRequest {
        method: method.to_ascii_uppercase(),
        url,
        headers,
        body: (!body.is_empty()).then(|| body.to_string()),
    })
}

// ----- scanner template ---------------------------------------------------------------------

fn parse_nuclei(text: &str) -> Result<(PocRequest, Oracle), PocError> {
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(text)
        .map_err(|e| PocError::Unparsable(format!("template: {e}")))?;
    let http = doc
        .get("http")
        .or_else(|| doc.get("requests"))
        .and_then(|v| v.as_sequence())
        .and_then(|s| s.first())
        .ok_or_else(|| PocError::Unparsable("template has no http request".into()))?;
    let base = |s: &str| {
        s.replace("{{BaseURL}}", PLACEHOLDER_ORIGIN)
            .replace("{{RootURL}}", PLACEHOLDER_ORIGIN)
    };
    let request = if let Some(raw) = http
        .get("raw")
        .and_then(|r| r.as_sequence())
        .and_then(|s| s.first())
        .and_then(|v| v.as_str())
    {
        let mut raw = base(raw.trim_start());
        raw = raw.replace("{{Hostname}}", "target.invalid");
        let mut r = parse_raw_http(raw.as_bytes())?;
        if !r.url.contains("://") {
            r.url = format!("{PLACEHOLDER_ORIGIN}{}", r.url);
        }
        r
    } else {
        let path = http
            .get("path")
            .and_then(|p| p.as_sequence())
            .and_then(|s| s.first())
            .and_then(|v| v.as_str())
            .ok_or_else(|| PocError::Unparsable("template request has no path".into()))?;
        let method = http
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let headers = http
            .get("headers")
            .and_then(|h| h.as_mapping())
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| Some((k.as_str()?.to_string(), v.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        PocRequest {
            method,
            url: base(path),
            headers,
            body: http
                .get("body")
                .and_then(|b| b.as_str())
                .map(str::to_string),
        }
    };
    let matchers = http
        .get("matchers")
        .and_then(|m| m.as_sequence())
        .ok_or_else(|| PocError::BadOracle("template has no matchers".into()))?;
    let or_condition = http
        .get("matchers-condition")
        .and_then(|c| c.as_str())
        .is_some_and(|c| c.eq_ignore_ascii_case("or"));
    let mut terms = Vec::new();
    for m in matchers {
        if m.get("negative")
            .and_then(serde_yaml_ng::Value::as_bool)
            .unwrap_or(false)
        {
            return Err(PocError::BadOracle(
                "a `negative: true` matcher says what must be absent; an oracle only names what must hold, so the template cannot be used as written".into(),
            ));
        }
        let part = m.get("part").and_then(|p| p.as_str()).unwrap_or("body");
        match m.get("type").and_then(|t| t.as_str()).unwrap_or("") {
            "status" => {
                if let Some(s) = m
                    .get("status")
                    .and_then(|s| s.as_sequence())
                    .and_then(|s| s.first())
                    .and_then(serde_yaml_ng::Value::as_u64)
                    .and_then(|s| u16::try_from(s).ok())
                {
                    terms.push(Oracle::Status { status: s });
                }
            }
            kind @ ("word" | "regex") if part == "body" => {
                let key = if kind == "word" { "words" } else { "regex" };
                let items: Vec<String> = m
                    .get(key)
                    .and_then(|w| w.as_sequence())
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                if items.is_empty() {
                    return Err(PocError::BadOracle("a matcher lists nothing".into()));
                }
                let esc = |s: &String| {
                    if kind == "word" {
                        regex::escape(s)
                    } else {
                        s.clone()
                    }
                };
                let and = m
                    .get("condition")
                    .and_then(|c| c.as_str())
                    .is_some_and(|c| c.eq_ignore_ascii_case("and"));
                if and {
                    terms.extend(items.iter().map(|i| Oracle::BodyRegex { pattern: esc(i) }));
                } else {
                    terms.push(Oracle::BodyRegex {
                        pattern: items.iter().map(esc).collect::<Vec<_>>().join("|"),
                    });
                }
            }
            other => {
                return Err(PocError::BadOracle(format!(
                    "template matcher '{other}' on part '{part}' is not supported"
                )));
            }
        }
    }
    if terms.is_empty() {
        return Err(PocError::BadOracle("template matchers are empty".into()));
    }
    let oracle = if or_condition && terms.len() > 1 {
        let all_body = terms.iter().all(|t| matches!(t, Oracle::BodyRegex { .. }));
        if !all_body {
            return Err(PocError::BadOracle(
                "an `or` of status and body matchers cannot name one marker".into(),
            ));
        }
        Oracle::BodyRegex {
            pattern: terms
                .iter()
                .filter_map(|t| match t {
                    Oracle::BodyRegex { pattern } => Some(format!("(?:{pattern})")),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("|"),
        }
    } else if terms.len() == 1 {
        terms.remove(0)
    } else {
        Oracle::All { oracles: terms }
    };
    Ok((request, oracle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker() -> Option<PocOracle> {
        Some(PocOracle::Http {
            oracle: Oracle::BodyRegex {
                pattern: "SQL syntax".into(),
            },
        })
    }

    #[test]
    fn curl_with_method_headers_and_body_parses() {
        let a = parse_poc(
            &PocSource::Curl(
                "curl -sS -X POST 'http://shop.test/api/s?q=a' -H 'X-A: b' -d '{\"q\":\"x'\"'\"'\"}'"
                    .into(),
            ),
            marker(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let r = a.request.unwrap_or_else(|| panic!("request"));
        assert_eq!(
            (r.method.as_str(), r.url.as_str()),
            ("POST", "http://shop.test/api/s?q=a")
        );
        assert_eq!(r.headers.get("X-A").map(String::as_str), Some("b"));
        assert_eq!(r.body.as_deref(), Some("{\"q\":\"x'\"}"));
        assert!(a.control.is_some());
        assert_eq!(a.id, parse_poc(&PocSource::Curl("curl -sS -X POST 'http://shop.test/api/s?q=a' -H 'X-A: b' -d '{\"q\":\"x'\"'\"'\"}'".into()), marker()).unwrap_or_else(|e| panic!("{e}")).id);
    }

    #[test]
    fn raw_http_har_script_crash_cve_diff_binary_and_template_all_parse() {
        let raw =
            b"GET /api/products/search?q=%27 HTTP/1.1\r\nHost: shop.test:8080\r\nX-T: 1\r\n\r\n";
        let a = parse_poc(&PocSource::RawHttp(raw.to_vec()), marker())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            a.request.as_ref().map(|r| r.url.as_str()),
            Some("http://shop.test:8080/api/products/search?q=%27")
        );

        let har = r#"{"log":{"entries":[{"request":{"method":"GET","url":"http://a/x"}},
            {"request":{"method":"POST","url":"http://a/y?z=1","headers":[{"name":"A","value":"b"}],
             "postData":{"text":"k=v"}}}]}}"#;
        let a = parse_poc(
            &PocSource::HarEntry {
                har: har.into(),
                index: 1,
            },
            marker(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.request.as_ref().map(|r| r.method.as_str()), Some("POST"));
        assert!(
            parse_poc(
                &PocSource::HarEntry {
                    har: har.into(),
                    index: 9
                },
                marker()
            )
            .is_err()
        );

        let proc_oracle = Some(PocOracle::ProcessExit {
            confirm: None,
            signal: None,
            exit_code: Some(0),
            stdout_contains: vec!["pwned".into()],
            stderr_contains: vec![],
            crash_fingerprint: None,
        });
        let a = parse_poc(
            &PocSource::Script {
                lang: ScriptLang::Python,
                body: "print('pwned')".into(),
            },
            proc_oracle.clone(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.kind, PocKind::Script);

        let asan = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2\nREAD of size 4 at 0x1\n    #0 0x1 in parse_header /src/h.c:10:5\n    #1 0x2 in main /src/m.c:3:1\n";
        let a = parse_poc(&PocSource::CrashInput(asan.as_bytes().to_vec()), None)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            a.oracle,
            Some(PocOracle::ProcessExit {
                crash_fingerprint: Some(_),
                ..
            })
        ));

        let a = parse_poc(&PocSource::CveId(" cve-2021-44228 ".into()), None)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.cve.as_deref(), Some("CVE-2021-44228"));

        let diff =
            "diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1,1 +1,1 @@\n-bad\n+good\n";
        let a =
            parse_poc(&PocSource::PatchDiff(diff.into()), None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.kind, PocKind::Diff);
        assert!(a.input().is_some());

        let a = parse_poc(
            &PocSource::Binary(vec![0x7f, b'E', b'L', b'F']),
            proc_oracle,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.kind, PocKind::Binary);

        let tpl = "id: t\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/search?q=%27\"\n    matchers-condition: and\n    matchers:\n      - type: word\n        words: [\"SQL syntax\", \"sqlite\"]\n        condition: or\n      - type: status\n        status: [500]\n";
        let a = parse_poc(&PocSource::NucleiTemplate(tpl.into()), None)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            a.request.as_ref().map(|r| r.url.as_str()),
            Some("http://target.invalid/search?q=%27")
        );
        assert!(matches!(
            &a.oracle,
            Some(PocOracle::Http {
                oracle: Oracle::All { .. }
            })
        ));
    }

    #[test]
    fn a_negative_nuclei_matcher_is_refused_not_read_as_positive() {
        let tpl = "http:\n  - path: [\"{{BaseURL}}/x\"]\n    matchers-condition: and\n    matchers:\n      - type: status\n        status: [200]\n      - type: word\n        words: [\"error\"]\n        negative: true\n";
        assert!(matches!(
            parse_poc(&PocSource::NucleiTemplate(tpl.into()), None),
            Err(PocError::BadOracle(why)) if why.contains("negative")
        ));
    }

    #[test]
    fn an_empty_status_only_or_missing_oracle_is_refused() {
        let curl = PocSource::Curl("curl http://a/x?q=1".into());
        assert!(matches!(
            parse_poc(&curl, None),
            Err(PocError::BadOracle(_))
        ));
        let status = Some(PocOracle::Http {
            oracle: Oracle::Status { status: 200 },
        });
        assert!(matches!(
            parse_poc(&curl, status),
            Err(PocError::BadOracle(_))
        ));
        let empty = Some(PocOracle::Http {
            oracle: Oracle::BodyRegex {
                pattern: "  ".into(),
            },
        });
        assert!(matches!(
            parse_poc(&curl, empty),
            Err(PocError::BadOracle(_))
        ));
        let blank = Some(PocOracle::ProcessExit {
            confirm: None,
            signal: None,
            exit_code: None,
            stdout_contains: vec![" ".into()],
            stderr_contains: vec![],
            crash_fingerprint: None,
        });
        assert!(matches!(
            parse_poc(&PocSource::Binary(vec![1]), blank),
            Err(PocError::BadOracle(_))
        ));
        assert_eq!(
            parse_poc(&PocSource::Curl("  ".into()), marker()),
            Err(PocError::Empty)
        );
        assert!(parse_poc(&PocSource::Curl("wget http://a".into()), marker()).is_err());
        let status_tpl = "http:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: status\n        status: [200]\n";
        assert!(matches!(
            parse_poc(&PocSource::NucleiTemplate(status_tpl.into()), None),
            Err(PocError::BadOracle(_))
        ));
    }

    #[test]
    fn the_derived_control_keeps_the_shape_and_drops_the_payload() {
        let a = parse_poc(
            &PocSource::Curl("curl 'http://a/s?q=%27+OR+1=1--&page=2' -d 'name=x&pw=y'".into()),
            marker(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let c = a.control.unwrap_or_else(|| panic!("control"));
        assert_eq!(c.url, "http://a/s?q=1&page=1");
        assert_eq!(c.body.as_deref(), Some("name=1&pw=1"));
        let path_only = parse_poc(
            &PocSource::Curl("curl http://a/files/..%2f..%2fetc/passwd".into()),
            marker(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(path_only.control.is_none());
    }

    #[test]
    fn a_lead_is_never_ready() {
        let l = PocArtifact::lead("CVE-2099-0001", "https://example.org/p.py", "osv");
        assert_eq!(l.status, PocStatus::Lead);
        assert!(l.request.is_none() && l.script.is_none() && l.oracle.is_none());
    }
}
