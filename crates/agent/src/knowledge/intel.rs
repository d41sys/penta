//! Online vulnerability intelligence: CVE record (NVD), CISA KEV membership, EPSS score and an
//! exploit index search.
//!
//! Every request goes through [`policy::IntelEgress`] (fixed host allowlist, https only, DNS
//! pinned to public addresses, paced, size capped). Only a validated CVE id or a bounded search
//! string ever leaves the process. A source that is down degrades to "unknown" for its fields;
//! it never fails the whole lookup. Text that comes back from the network is untrusted and is
//! framed by the caller before the model sees it.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use policy::{IntelEgress, IntelEgressError, MAX_INTEL_REDIRECTS};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL: &str = "https://api.first.org/data/v1/epss";
const EXPLOIT_URL: &str = "https://www.exploit-db.com/search";

const CVE_TTL: Duration = Duration::from_secs(6 * 3600);
const EXPLOIT_TTL: Duration = Duration::from_secs(3600);
const MAX_CACHE_ENTRIES: usize = 256;
const MAX_EXPLOIT_QUERY_CHARS: usize = 100;
/// Most hits one exploit search returns.
pub const MAX_EXPLOIT_HITS: usize = 20;

#[derive(Debug, Error)]
pub enum IntelError {
    #[error("'{0}' is not a CVE id (expected CVE-YYYY-NNNN)")]
    InvalidCveId(String),
    #[error("invalid exploit search query: {0}")]
    InvalidQuery(&'static str),
    #[error(transparent)]
    Egress(#[from] IntelEgressError),
    #[error("request failed: {0}")]
    Transport(String),
    #[error("HTTP {status} ({})", if *.transient { "transient, retry later" } else { "permanent" })]
    Http { status: u16, transient: bool },
    #[error("response larger than {limit} bytes")]
    TooLarge { limit: usize },
    #[error("unexpected response: {0}")]
    Parse(String),
}

impl IntelError {
    /// Whether the same request may succeed later (rate limit, timeout, server error).
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Http { transient, .. } => *transient,
            Self::Transport(_) | Self::Egress(IntelEgressError::Paced(_)) => true,
            _ => false,
        }
    }
}

/// Status codes worth retrying later; every other non-2xx code is permanent.
pub fn classify_status(status: u16) -> Result<(), IntelError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    Err(IntelError::Http {
        status,
        transient: matches!(status, 408 | 425 | 429 | 500..=599),
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CvssSummary {
    pub version: String,
    pub score: f64,
    pub severity: Option<String>,
    pub vector: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevEntry {
    pub date_added: String,
    pub required_action: String,
    pub known_ransomware: bool,
    pub catalog_version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Epss {
    pub score: f64,
    pub percentile: f64,
    pub date: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceStatus {
    pub source: String,
    pub available: bool,
    pub detail: Option<String>,
}

/// What the public feeds say about one CVE. A field a source did not supply is `None`/empty and
/// the matching entry of `sources` says why.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CveIntel {
    pub id: String,
    pub description: Option<String>,
    pub cvss: Option<CvssSummary>,
    pub cwes: Vec<String>,
    /// `Some` when the CVE is in CISA's Known Exploited Vulnerabilities catalog.
    pub kev: Option<KevEntry>,
    pub epss: Option<Epss>,
    /// Public exploits, scanner templates, framework modules and lab images the offline
    /// snapshot links to this CVE. Empty for a live lookup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exploits: Vec<ExploitRef>,
    pub sources: Vec<SourceStatus>,
}

/// One thing that exploits, detects or reproduces a CVE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploitRef {
    /// `exploit-db`, `nuclei`, `metasploit` or `lab`.
    pub kind: String,
    pub id: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploitHit {
    pub title: String,
    pub url: String,
    pub kind: String,
    pub published: Option<String>,
}

/// The CVE record fields Penta reads.
#[derive(Debug, Clone, PartialEq)]
pub struct CveRecord {
    pub description: Option<String>,
    pub cvss: Option<CvssSummary>,
    pub cwes: Vec<String>,
}

/// CISA's KEV catalog, indexed by CVE id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevCatalog {
    pub version: String,
    entries: HashMap<String, KevEntry>,
}

impl KevCatalog {
    #[must_use]
    pub fn get(&self, cve: &str) -> Option<&KevEntry> {
        self.entries.get(cve)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Every entry with its CVE id.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &KevEntry)> {
        self.entries.iter()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// `CVE-YYYY-N{4,19}`, upper-cased. Anything else is rejected before a request is built.
pub fn validate_cve_id(raw: &str) -> Result<String, IntelError> {
    let id = raw.trim().to_ascii_uppercase();
    let ok = id.strip_prefix("CVE-").is_some_and(|rest| {
        rest.split_once('-').is_some_and(|(year, seq)| {
            year.len() == 4
                && year.bytes().all(|b| b.is_ascii_digit())
                && (4..=19).contains(&seq.len())
                && seq.bytes().all(|b| b.is_ascii_digit())
        })
    });
    if ok {
        Ok(id)
    } else {
        Err(IntelError::InvalidCveId(raw.chars().take(40).collect()))
    }
}

fn parse_json(body: &str) -> Result<Value, IntelError> {
    serde_json::from_str(body).map_err(|e| IntelError::Parse(e.to_string()))
}

fn english(descriptions: &Value) -> Option<String> {
    descriptions
        .as_array()?
        .iter()
        .find(|d| d["lang"] == "en")
        .and_then(|d| d["value"].as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parse an NVD 2.0 response for `id`. `Ok(None)` means NVD has no such record.
pub fn parse_cve_record(body: &str, id: &str) -> Result<Option<CveRecord>, IntelError> {
    let doc = parse_json(body)?;
    let vulns = doc["vulnerabilities"]
        .as_array()
        .ok_or_else(|| IntelError::Parse("no vulnerabilities array".to_string()))?;
    let Some(cve) = vulns
        .iter()
        .map(|v| &v["cve"])
        .find(|c| c["id"].as_str().is_some_and(|i| i.eq_ignore_ascii_case(id)))
    else {
        return Ok(None);
    };
    Ok(Some(record_from_cve(cve)))
}

/// The record fields Penta reads from one NVD `cve` object.
pub(crate) fn record_from_cve(cve: &Value) -> CveRecord {
    let cvss = [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ]
    .iter()
    .find_map(|key| {
        let metrics = cve["metrics"][*key].as_array()?;
        let m = metrics
            .iter()
            .find(|m| m["type"] == "Primary")
            .or_else(|| metrics.first())?;
        let data = &m["cvssData"];
        Some(CvssSummary {
            version: data["version"].as_str()?.to_string(),
            score: data["baseScore"].as_f64()?,
            severity: data["baseSeverity"]
                .as_str()
                .or_else(|| m["baseSeverity"].as_str())
                .map(str::to_string),
            vector: data["vectorString"].as_str().map(str::to_string),
        })
    });
    let mut cwes: Vec<String> = cve["weaknesses"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|w| w["description"].as_array().into_iter().flatten())
        .filter_map(|d| d["value"].as_str())
        .filter(|v| v.starts_with("CWE-"))
        .map(str::to_string)
        .collect();
    cwes.sort();
    cwes.dedup();
    CveRecord {
        description: english(&cve["descriptions"]),
        cvss,
        cwes,
    }
}

pub fn parse_kev(body: &str) -> Result<KevCatalog, IntelError> {
    let doc = parse_json(body)?;
    let version = doc["catalogVersion"]
        .as_str()
        .ok_or_else(|| IntelError::Parse("KEV catalog has no catalogVersion".to_string()))?
        .to_string();
    let vulns = doc["vulnerabilities"]
        .as_array()
        .ok_or_else(|| IntelError::Parse("KEV catalog has no vulnerabilities".to_string()))?;
    let entries = vulns
        .iter()
        .filter_map(|v| {
            Some((
                v["cveID"].as_str()?.to_ascii_uppercase(),
                KevEntry {
                    date_added: v["dateAdded"].as_str()?.to_string(),
                    required_action: v["requiredAction"].as_str().unwrap_or("").to_string(),
                    known_ransomware: v["knownRansomwareCampaignUse"] == "Known",
                    catalog_version: version.clone(),
                },
            ))
        })
        .collect();
    Ok(KevCatalog { version, entries })
}

/// Parse a FIRST EPSS response for `id`. `Ok(None)` means no score is published for it.
pub fn parse_epss(body: &str, id: &str) -> Result<Option<Epss>, IntelError> {
    let doc = parse_json(body)?;
    let data = doc["data"]
        .as_array()
        .ok_or_else(|| IntelError::Parse("EPSS response has no data".to_string()))?;
    let number = |v: &Value| -> Option<f64> {
        v.as_str()
            .and_then(|s| s.parse::<f64>().ok())
            .or_else(|| v.as_f64())
    };
    Ok(data
        .iter()
        .find(|r| {
            r["cve"]
                .as_str()
                .is_some_and(|c| c.eq_ignore_ascii_case(id))
        })
        .and_then(|r| {
            Some(Epss {
                score: number(&r["epss"])?,
                percentile: number(&r["percentile"])?,
                date: r["date"].as_str()?.to_string(),
            })
        }))
}

/// Every `(cve, score)` row of a FIRST EPSS response.
pub fn parse_epss_rows(body: &str) -> Result<Vec<(String, Epss)>, IntelError> {
    let doc = parse_json(body)?;
    let data = doc["data"]
        .as_array()
        .ok_or_else(|| IntelError::Parse("EPSS response has no data".to_string()))?;
    let number = |v: &Value| -> Option<f64> {
        v.as_str()
            .and_then(|s| s.parse::<f64>().ok())
            .or_else(|| v.as_f64())
    };
    Ok(data
        .iter()
        .filter_map(|r| {
            Some((
                r["cve"].as_str()?.to_ascii_uppercase(),
                Epss {
                    score: number(&r["epss"])?,
                    percentile: number(&r["percentile"])?,
                    date: r["date"].as_str()?.to_string(),
                },
            ))
        })
        .collect())
}

fn decode_entities(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#039;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// Parse an exploit index response into at most `limit` typed hits.
pub fn parse_exploit_hits(body: &str, limit: usize) -> Result<Vec<ExploitHit>, IntelError> {
    let doc = parse_json(body)?;
    let rows = doc["data"]
        .as_array()
        .ok_or_else(|| IntelError::Parse("exploit index response has no data".to_string()))?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let id = r["id"]
                .as_str()
                .filter(|i| i.bytes().all(|b| b.is_ascii_digit()))?;
            let title = r["description"][1]
                .as_str()
                .or_else(|| r["description"].as_str())?;
            Some(ExploitHit {
                title: decode_entities(title),
                url: format!("https://www.exploit-db.com/exploits/{id}"),
                kind: r["type_id"].as_str().unwrap_or("unknown").to_string(),
                published: r["date_published"].as_str().map(str::to_string),
            })
        })
        .take(limit)
        .collect())
}

pub(crate) struct Reply {
    pub status: u16,
    pub body: String,
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type Headers = &'static [(&'static str, &'static str)];

trait Transport: Send + Sync + std::fmt::Debug {
    fn get<'a>(
        &'a self,
        url: &'a str,
        headers: Headers,
    ) -> BoxFuture<'a, Result<Reply, IntelError>>;
}

/// The production transport: every hop is admitted by [`IntelEgress`].
#[derive(Debug)]
struct EgressTransport {
    egress: IntelEgress,
}

impl Transport for EgressTransport {
    fn get<'a>(
        &'a self,
        url: &'a str,
        headers: Headers,
    ) -> BoxFuture<'a, Result<Reply, IntelError>> {
        Box::pin(async move {
            let mut next = url.to_string();
            for _ in 0..=MAX_INTEL_REDIRECTS {
                let req = self.egress.admit(&next).await?;
                let builder = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(req.timeout)
                    .user_agent("penta-intel/1");
                let builder = match &req.proxy {
                    Some(proxy) => builder.proxy(
                        reqwest::Proxy::all(proxy)
                            .map_err(|e| IntelError::Transport(e.to_string()))?,
                    ),
                    None => builder
                        .no_proxy()
                        .resolve_to_addrs(req.feed.host, &req.addrs),
                };
                let client = builder
                    .build()
                    .map_err(|e| IntelError::Transport(e.to_string()))?;
                let mut builder = client.get(req.url.clone());
                for (name, value) in headers {
                    builder = builder.header(*name, *value);
                }
                let mut resp = builder
                    .send()
                    .await
                    .map_err(|e| IntelError::Transport(e.to_string()))?;
                let status = resp.status().as_u16();
                self.egress.record_status(req.feed.host, status);
                if resp.status().is_redirection() {
                    let location = resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            IntelError::Transport("redirect without Location".to_string())
                        })?;
                    next = IntelEgress::redirect_target(&req.url, location)?.to_string();
                    continue;
                }
                let limit = req.feed.max_response_bytes;
                if resp.content_length().is_some_and(|l| l > limit as u64) {
                    return Err(IntelError::TooLarge { limit });
                }
                let mut body = Vec::new();
                while let Some(chunk) = resp
                    .chunk()
                    .await
                    .map_err(|e| IntelError::Transport(e.to_string()))?
                {
                    if body.len() + chunk.len() > limit {
                        return Err(IntelError::TooLarge { limit });
                    }
                    body.extend_from_slice(&chunk);
                }
                return Ok(Reply {
                    status,
                    body: String::from_utf8_lossy(&body).into_owned(),
                });
            }
            Err(IntelError::Transport("too many redirects".to_string()))
        })
    }
}

const JSON_HEADERS: Headers = &[("Accept", "application/json")];
const EXPLOIT_HEADERS: Headers = &[
    ("Accept", "application/json"),
    ("X-Requested-With", "XMLHttpRequest"),
];

/// Handle for online lookups. It owns the response cache, so one client should live for the
/// whole run; the only way to build one is from an [`IntelEgress`].
#[derive(Debug)]
pub struct IntelClient {
    transport: Box<dyn Transport>,
    cache: Mutex<HashMap<String, (Instant, Arc<str>)>>,
    kev: Mutex<Option<(Instant, Arc<KevCatalog>)>>,
}

impl IntelClient {
    #[must_use]
    pub fn new(egress: IntelEgress) -> Self {
        Self::with_transport(Box::new(EgressTransport { egress }))
    }

    fn with_transport(transport: Box<dyn Transport>) -> Self {
        Self {
            transport,
            cache: Mutex::new(HashMap::new()),
            kev: Mutex::new(None),
        }
    }

    async fn get_text(
        &self,
        url: &str,
        headers: Headers,
        ttl: Duration,
    ) -> Result<Arc<str>, IntelError> {
        if let Some((at, body)) = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(url)
            && at.elapsed() < ttl
        {
            return Ok(Arc::clone(body));
        }
        let reply = self.transport.get(url, headers).await?;
        classify_status(reply.status)?;
        let body: Arc<str> = reply.body.into();
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= MAX_CACHE_ENTRIES {
            cache.retain(|_, (at, _)| at.elapsed() < ttl);
            if cache.len() >= MAX_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(url.to_string(), (Instant::now(), Arc::clone(&body)));
        Ok(body)
    }

    /// Body of an allowlisted advisory URL (OSV, GitHub advisories, NVD), cached for six hours.
    pub(crate) async fn advisory_text(&self, url: &str) -> Result<Arc<str>, IntelError> {
        self.get_text(url, JSON_HEADERS, CVE_TTL).await
    }

    /// Body of a feed URL, uncached: for the large files a snapshot sync reads once.
    pub(crate) async fn bulk_text(&self, url: &str) -> Result<String, IntelError> {
        let reply = self.transport.get(url, JSON_HEADERS).await?;
        classify_status(reply.status)?;
        Ok(reply.body)
    }

    /// The NVD record URL of a validated CVE id.
    pub(crate) fn nvd_url(id: &str) -> String {
        format!("{NVD_URL}?cveId={id}")
    }

    async fn kev_catalog(&self) -> Result<Arc<KevCatalog>, IntelError> {
        if let Some((at, cat)) = &*self.kev.lock().unwrap_or_else(PoisonError::into_inner)
            && at.elapsed() < CVE_TTL
        {
            return Ok(Arc::clone(cat));
        }
        let reply = self.transport.get(KEV_URL, JSON_HEADERS).await?;
        classify_status(reply.status)?;
        let cat = Arc::new(parse_kev(&reply.body)?);
        *self.kev.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Instant::now(), Arc::clone(&cat)));
        Ok(cat)
    }

    async fn cve_record(&self, id: &str) -> Result<Option<CveRecord>, IntelError> {
        let url = format!("{NVD_URL}?cveId={id}");
        let body = self.get_text(&url, JSON_HEADERS, CVE_TTL).await?;
        parse_cve_record(&body, id)
    }

    async fn epss(&self, id: &str) -> Result<Option<Epss>, IntelError> {
        let url = format!("{EPSS_URL}?cve={id}");
        let body = self.get_text(&url, JSON_HEADERS, CVE_TTL).await?;
        parse_epss(&body, id)
    }
}

fn status_of<T>(
    source: &str,
    result: &Result<Option<T>, IntelError>,
    missing: &str,
) -> SourceStatus {
    let (available, detail) = match result {
        Ok(Some(_)) => (true, None),
        Ok(None) => (true, Some(missing.to_string())),
        Err(e) => (false, Some(e.to_string())),
    };
    SourceStatus {
        source: source.to_string(),
        available,
        detail,
    }
}

/// CVE record, KEV membership and EPSS for `id`. The three sources are queried together; one
/// being down leaves its fields unknown and says so in `sources`. Only a malformed id is an error.
pub async fn cve_intel(id: &str, client: &IntelClient) -> Result<CveIntel, IntelError> {
    let id = validate_cve_id(id)?;
    let (record, epss, kev) = tokio::join!(
        client.cve_record(&id),
        client.epss(&id),
        client.kev_catalog()
    );
    let kev_status = match &kev {
        Ok(cat) => SourceStatus {
            source: "cisa_kev".to_string(),
            available: true,
            detail: cat
                .get(&id)
                .is_none()
                .then(|| format!("not in the KEV catalog (version {})", cat.version)),
        },
        Err(e) => SourceStatus {
            source: "cisa_kev".to_string(),
            available: false,
            detail: Some(e.to_string()),
        },
    };
    let sources = vec![
        status_of("nvd", &record, "no record for this id"),
        kev_status,
        status_of("first_epss", &epss, "no score published"),
    ];
    let record = record.ok().flatten();
    Ok(CveIntel {
        description: record.as_ref().and_then(|r| r.description.clone()),
        cvss: record.as_ref().and_then(|r| r.cvss.clone()),
        cwes: record.map(|r| r.cwes).unwrap_or_default(),
        kev: kev.ok().and_then(|cat| cat.get(&id).cloned()),
        epss: epss.ok().flatten(),
        exploits: Vec::new(),
        id,
        sources,
    })
}

/// Search the public exploit index. `query` is sent as-is, so it must never be built from
/// target-derived secrets; it is bounded and stripped of control characters.
/// Longest run of base64/hex characters a product or bug name needs. Anything longer could
/// carry encoded workspace data to a public host.
const MAX_PLAIN_RUN: usize = 24;

fn has_encoded_blob(query: &str) -> bool {
    query
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/'))
        .any(|run| run.len() >= MAX_PLAIN_RUN)
}

pub async fn exploit_search(
    query: &str,
    limit: usize,
    client: &IntelClient,
) -> Result<Vec<ExploitHit>, IntelError> {
    let query = query.trim();
    if query.chars().count() < 2 {
        return Err(IntelError::InvalidQuery("shorter than 2 characters"));
    }
    if query.chars().count() > MAX_EXPLOIT_QUERY_CHARS {
        return Err(IntelError::InvalidQuery("longer than 100 characters"));
    }
    if !query
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " ._:/+-".contains(c))
    {
        return Err(IntelError::InvalidQuery(
            "only letters, digits, space and . _ : / + - are allowed",
        ));
    }
    if has_encoded_blob(query) {
        return Err(IntelError::InvalidQuery(
            "contains a long encoded-looking token",
        ));
    }
    let limit = limit.clamp(1, MAX_EXPLOIT_HITS);
    let mut url = url::Url::parse(EXPLOIT_URL).map_err(|e| IntelError::Transport(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("q", query)
        .append_pair("draw", "1")
        .append_pair("start", "0")
        .append_pair("length", &limit.to_string());
    let body = client
        .get_text(url.as_str(), EXPLOIT_HEADERS, EXPLOIT_TTL)
        .await?;
    parse_exploit_hits(&body, limit)
}

/// Recorded-response transport shared by the unit tests of this module and the tool glue.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    pub(crate) const NVD_KEV: &str =
        include_str!("../../tests/fixtures/intel/nvd-CVE-2021-44228.json");
    pub(crate) const NVD_PLAIN: &str = include_str!("../../tests/fixtures/intel/nvd-notkev.json");
    pub(crate) const EPSS_KEV: &str =
        include_str!("../../tests/fixtures/intel/epss-CVE-2021-44228.json");
    pub(crate) const EPSS_PLAIN: &str = include_str!("../../tests/fixtures/intel/epss-notkev.json");
    pub(crate) const KEV: &str = include_str!("../../tests/fixtures/intel/kev-sample.json");
    pub(crate) const EXPLOITS: &str =
        include_str!("../../tests/fixtures/intel/exploitdb-sample.json");

    pub(crate) type Routes = Vec<(&'static str, u16, &'static str)>;

    /// Serves recorded responses by URL substring and counts requests.
    #[derive(Debug)]
    struct Recorded {
        routes: Routes,
        calls: Arc<AtomicUsize>,
    }

    impl Transport for Recorded {
        fn get<'a>(
            &'a self,
            url: &'a str,
            _headers: Headers,
        ) -> BoxFuture<'a, Result<Reply, IntelError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let hit = self
                .routes
                .iter()
                .find(|(needle, _, _)| url.contains(needle));
            Box::pin(async move {
                match hit {
                    Some((_, status, body)) => Ok(Reply {
                        status: *status,
                        body: (*body).to_string(),
                    }),
                    None => Err(IntelError::Transport(format!("no route for {url}"))),
                }
            })
        }
    }

    pub(crate) fn client(routes: Routes) -> (IntelClient, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = Recorded {
            routes,
            calls: Arc::clone(&calls),
        };
        (IntelClient::with_transport(Box::new(transport)), calls)
    }

    pub(crate) fn feeds() -> Routes {
        vec![
            ("cveId=CVE-2021-44228", 200, NVD_KEV),
            ("cveId=CVE-2022-42889", 200, NVD_PLAIN),
            ("epss?cve=CVE-2021-44228", 200, EPSS_KEV),
            ("epss?cve=CVE-2022-42889", 200, EPSS_PLAIN),
            ("known_exploited", 200, KEV),
            ("exploit-db.com/search", 200, EXPLOITS),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    use super::testing::{NVD_KEV, client, feeds};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Done-when: a CVE lookup returns KEV and EPSS fields.
    #[tokio::test]
    async fn cve_in_kev_returns_record_kev_and_epss() -> TestResult {
        let (c, _) = client(feeds());
        let intel = cve_intel("cve-2021-44228", &c).await?;
        assert_eq!(intel.id, "CVE-2021-44228");
        assert!(
            intel
                .description
                .as_deref()
                .is_some_and(|d| d.contains("Log4j"))
        );
        let cvss = intel.cvss.ok_or("cvss")?;
        assert_eq!((cvss.version.as_str(), cvss.score), ("3.1", 10.0));
        assert_eq!(cvss.severity.as_deref(), Some("CRITICAL"));
        assert!(intel.cwes.iter().any(|c| c == "CWE-502"));
        let kev = intel.kev.ok_or("kev")?;
        assert_eq!(kev.date_added, "2021-12-10");
        assert!(kev.required_action.contains("Apply updates"));
        assert!(kev.known_ransomware);
        assert_eq!(kev.catalog_version, "2026.12.18");
        let epss = intel.epss.ok_or("epss")?;
        assert!(epss.score > 0.9 && epss.percentile > 0.9);
        assert_eq!(epss.date, "2026-12-18");
        assert!(intel.sources.iter().all(|s| s.available));
        Ok(())
    }

    #[tokio::test]
    async fn cve_not_in_kev_has_no_kev_but_keeps_epss() -> TestResult {
        let (c, _) = client(feeds());
        let intel = cve_intel("CVE-2022-42889", &c).await?;
        assert!(intel.kev.is_none());
        assert!(intel.epss.is_some() && intel.cvss.is_some());
        let kev_status = intel
            .sources
            .iter()
            .find(|s| s.source == "cisa_kev")
            .ok_or("status")?;
        assert!(kev_status.available);
        assert!(
            kev_status
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("not in the KEV"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_source_outage_leaves_its_fields_unknown_without_failing() -> TestResult {
        let (c, _) = client(vec![
            ("cveId=", 200, NVD_KEV),
            ("epss", 503, "busy"),
            ("known_exploited", 429, "slow down"),
        ]);
        let intel = cve_intel("CVE-2021-44228", &c).await?;
        assert!(intel.description.is_some());
        assert!(intel.kev.is_none() && intel.epss.is_none());
        let down: Vec<&SourceStatus> = intel.sources.iter().filter(|s| !s.available).collect();
        assert_eq!(down.len(), 2);
        assert!(
            down.iter()
                .all(|s| s.detail.as_deref().is_some_and(|d| d.contains("transient")))
        );
        Ok(())
    }

    #[tokio::test]
    async fn responses_are_cached_per_run() -> TestResult {
        let (c, calls) = client(feeds());
        cve_intel("CVE-2021-44228", &c).await?;
        let first = calls.load(Ordering::SeqCst);
        assert_eq!(first, 3);
        cve_intel("CVE-2021-44228", &c).await?;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            first,
            "second lookup hit the network"
        );
        // The KEV catalog is shared by every CVE.
        cve_intel("CVE-2022-42889", &c).await?;
        assert_eq!(calls.load(Ordering::SeqCst), first + 2);
        Ok(())
    }

    #[tokio::test]
    async fn malformed_ids_never_reach_the_network() -> TestResult {
        let (c, calls) = client(feeds());
        for bad in [
            "",
            "CVE-21-1",
            "CVE-2021-12",
            "CVE-2021-44228/../x",
            "cve-2021-44228&a=b",
            "CWE-79",
            "CVE-2021-4422a",
        ] {
            let r = cve_intel(bad, &c).await;
            assert!(matches!(r, Err(IntelError::InvalidCveId(_))), "{bad:?}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(validate_cve_id(" cve-2021-44228 ")?, "CVE-2021-44228");
        Ok(())
    }

    #[tokio::test]
    async fn exploit_search_returns_bounded_typed_hits() -> TestResult {
        let (c, _) = client(feeds());
        let hits = exploit_search("log4j", 1, &c).await?;
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].title,
            "Apache Log4j2 2.14.1 - Information Disclosure"
        );
        assert_eq!(hits[0].url, "https://www.exploit-db.com/exploits/50590");
        assert_eq!(hits[0].kind, "remote");
        assert_eq!(hits[0].published.as_deref(), Some("2021-12-14"));
        // Short dotted/hyphenated names and version strings pass.
        for ok in [
            "Apache Log4j 2.14.1",
            "wp-file_manager 6.0",
            "cve-2021-44228",
        ] {
            assert!(exploit_search(ok, 5, &c).await.is_ok(), "{ok}");
        }
        let all = exploit_search("log4j", 20, &c).await?;
        assert_eq!(all.len(), 2);
        assert!(all[1].title.contains("'Log4Shell'"), "entities are decoded");
        let blob = "aGVsbG8gd29ybGQgc2VjcmV0IHRva2Vu";
        let hex = "9f86d081884c7d659a2feaa0c55ad015";
        for bad in [
            "",
            "a",
            &"x".repeat(101),
            "bad\nquery",
            "log4j;drop",
            "a=b",
            "name\u{e9}",
            blob,
            hex,
            &format!("log4j {blob}"),
            &format!("log4j/{hex}"),
        ] {
            assert!(matches!(
                exploit_search(bad, 5, &c).await,
                Err(IntelError::InvalidQuery(_))
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn exploit_index_failures_are_classified() {
        for (status, transient) in [
            (429, true),
            (503, true),
            (408, true),
            (403, false),
            (404, false),
        ] {
            let (c, _) = client(vec![("exploit-db", status, "")]);
            match exploit_search("log4j", 5, &c).await {
                Err(e @ IntelError::Http { .. }) => {
                    assert_eq!(e.is_transient(), transient, "HTTP {status}");
                }
                other => panic!("HTTP {status}: {other:?}"),
            }
        }
        let (c, _) = client(vec![("exploit-db", 200, "<html>blocked</html>")]);
        assert!(matches!(
            exploit_search("log4j", 5, &c).await,
            Err(IntelError::Parse(_))
        ));
    }

    #[test]
    fn parsers_tolerate_missing_fields() -> TestResult {
        assert_eq!(
            parse_cve_record(r#"{"vulnerabilities":[]}"#, "CVE-2021-1")?,
            None
        );
        let bare = parse_cve_record(
            r#"{"vulnerabilities":[{"cve":{"id":"CVE-2021-44228"}}]}"#,
            "CVE-2021-44228",
        )?
        .ok_or("record")?;
        assert!(bare.description.is_none() && bare.cvss.is_none() && bare.cwes.is_empty());
        assert_eq!(parse_epss(r#"{"data":[]}"#, "CVE-2021-1")?, None);
        assert!(parse_kev(r#"{"vulnerabilities":[]}"#).is_err());
        assert!(parse_kev("not json").is_err());
        assert!(
            parse_exploit_hits(r#"{"data":[{"id":"../x","description":["1","t"]}]}"#, 5)?
                .is_empty()
        );
        Ok(())
    }
}
