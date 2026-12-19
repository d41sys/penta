//! Delta debugging: shrink a working PoC to a 1-minimal one, so that removing any single part
//! of what is left stops the exploit.
//!
//! The algorithm is classic ddmin with a three-valued test: a candidate that still triggers the
//! oracle [`Verdict::Fail`]s, one that does not [`Verdict::Pass`]es, and one that could not be
//! judged (the target errored, a different crash appeared, a reset failed) is
//! [`Verdict::Unresolved`] and never counts as a reduction. The run is bounded by a number of
//! tests and by time; when the bound is hit the result says `truncated` and does not claim to
//! be 1-minimal.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::verifier::PocRequest;

/// What one candidate did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The oracle fired: the candidate still exploits the target.
    Fail,
    /// The oracle did not fire.
    Pass,
    Unresolved,
}

#[derive(Debug, Clone, Copy)]
pub struct Budget {
    pub max_tests: u32,
    pub max_time: Duration,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_tests: 200,
            max_time: Duration::from_secs(300),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinResult<T> {
    pub minimal: Vec<T>,
    pub tests_run: u32,
    /// Removing any single remaining part was tested and none still triggered the oracle.
    pub one_minimal: bool,
    /// A bound stopped the search before it finished.
    pub truncated: bool,
    /// Candidates that could not be judged.
    pub unresolved: u32,
}

struct Runner<F> {
    test: F,
    tests: u32,
    unresolved: u32,
    budget: Budget,
    started: Instant,
    cache: HashMap<Vec<usize>, Verdict>,
    truncated: bool,
}

impl<F> Runner<F> {
    /// `None` once the budget is spent.
    async fn ask<T, Fut>(&mut self, parts: &[T], idx: &[usize]) -> Option<Verdict>
    where
        T: Clone,
        F: FnMut(Vec<T>) -> Fut,
        Fut: Future<Output = Verdict>,
    {
        if let Some(v) = self.cache.get(idx) {
            return Some(*v);
        }
        if self.tests >= self.budget.max_tests || self.started.elapsed() >= self.budget.max_time {
            self.truncated = true;
            return None;
        }
        self.tests += 1;
        let candidate: Vec<T> = idx.iter().map(|i| parts[*i].clone()).collect();
        let v = (self.test)(candidate).await;
        if v == Verdict::Unresolved {
            self.unresolved += 1;
        }
        self.cache.insert(idx.to_vec(), v);
        Some(v)
    }
}

/// Reduce `parts` to a 1-minimal subset that still makes `test` say [`Verdict::Fail`]. The
/// full set is assumed to fail (the caller has reproduced it); it is not tested again.
pub async fn ddmin<T, F, Fut>(parts: &[T], budget: Budget, test: F) -> MinResult<T>
where
    T: Clone,
    F: FnMut(Vec<T>) -> Fut,
    Fut: Future<Output = Verdict>,
{
    let mut run = Runner {
        test,
        tests: 0,
        unresolved: 0,
        budget,
        started: Instant::now(),
        cache: HashMap::new(),
        truncated: false,
    };
    let mut current: Vec<usize> = (0..parts.len()).collect();
    let mut n = 2usize;
    'outer: while current.len() >= 2 {
        let chunk = current.len().div_ceil(n);
        let subsets: Vec<Vec<usize>> = current.chunks(chunk).map(<[usize]>::to_vec).collect();
        for s in &subsets {
            match run.ask(parts, s).await {
                None => break 'outer,
                Some(Verdict::Fail) => {
                    current = s.clone();
                    n = 2;
                    continue 'outer;
                }
                Some(_) => {}
            }
        }
        if subsets.len() > 2 || n > 2 {
            for s in &subsets {
                let complement: Vec<usize> =
                    current.iter().copied().filter(|i| !s.contains(i)).collect();
                if complement.is_empty() {
                    continue;
                }
                match run.ask(parts, &complement).await {
                    None => break 'outer,
                    Some(Verdict::Fail) => {
                        current = complement;
                        n = n.saturating_sub(1).max(2);
                        continue 'outer;
                    }
                    Some(_) => {}
                }
            }
        }
        if n >= current.len() {
            break;
        }
        n = (n * 2).min(current.len());
    }
    // The single-removal pass that earns the 1-minimal claim; a removal that still fails
    // keeps the reduction going.
    let mut one_minimal = false;
    if !run.truncated {
        'verify: loop {
            for i in 0..current.len() {
                let without: Vec<usize> = current
                    .iter()
                    .copied()
                    .enumerate()
                    .filter_map(|(j, v)| (j != i).then_some(v))
                    .collect();
                match run.ask(parts, &without).await {
                    None => break 'verify,
                    Some(Verdict::Fail) => {
                        current = without;
                        continue 'verify;
                    }
                    Some(_) => {}
                }
            }
            one_minimal = !run.truncated;
            break;
        }
    }
    MinResult {
        minimal: current.iter().map(|i| parts[*i].clone()).collect(),
        tests_run: run.tests,
        one_minimal,
        truncated: run.truncated,
        unresolved: run.unresolved,
    }
}

// ----- HTTP parts ---------------------------------------------------------------------------

/// A removable piece of an HTTP PoC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Part {
    Query {
        key: String,
        value: String,
    },
    Header {
        name: String,
        value: String,
    },
    JsonKey {
        key: String,
        value: serde_json::Value,
    },
    FormField {
        key: String,
        value: String,
    },
    BodyChunk(String),
}

/// Headers that identify the caller or frame the request: never dropped by default.
const PROTECTED_HEADERS: &[&str] = &[
    "host",
    "authorization",
    "cookie",
    "content-type",
    "content-length",
    "x-api-key",
    "proxy-authorization",
];

fn is_protected(name: &str) -> bool {
    PROTECTED_HEADERS
        .iter()
        .any(|p| name.eq_ignore_ascii_case(p))
}

enum BodyKind {
    Json,
    Form,
    Text,
}

fn body_kind(body: &str) -> BodyKind {
    if matches!(
        serde_json::from_str::<serde_json::Value>(body),
        Ok(serde_json::Value::Object(_))
    ) {
        BodyKind::Json
    } else if body.contains('=') && !body.contains('\n') {
        BodyKind::Form
    } else {
        BodyKind::Text
    }
}

/// The removable parts of `p`: query parameters, unprotected headers, and the body's JSON keys,
/// form fields or lines.
#[must_use]
pub fn split_http(p: &PocRequest) -> Vec<Part> {
    let mut parts = Vec::new();
    if let Ok(u) = Url::parse(&p.url) {
        for (k, v) in u.query_pairs() {
            parts.push(Part::Query {
                key: k.into_owned(),
                value: v.into_owned(),
            });
        }
    }
    for (k, v) in &p.headers {
        if !is_protected(k) {
            parts.push(Part::Header {
                name: k.clone(),
                value: v.clone(),
            });
        }
    }
    if let Some(body) = p.body.as_deref().filter(|b| !b.is_empty()) {
        match body_kind(body) {
            BodyKind::Json => {
                if let Ok(serde_json::Value::Object(map)) = serde_json::from_str(body) {
                    parts.extend(
                        map.into_iter()
                            .map(|(key, value)| Part::JsonKey { key, value }),
                    );
                }
            }
            BodyKind::Form => {
                for pair in body.split('&') {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    parts.push(Part::FormField {
                        key: k.to_string(),
                        value: v.to_string(),
                    });
                }
            }
            BodyKind::Text => {
                parts.extend(
                    body.split_inclusive('\n')
                        .map(|l| Part::BodyChunk(l.to_string())),
                );
            }
        }
    }
    parts
}

/// `base` rebuilt from `parts`: the request line's path, the protected headers and exactly the
/// given parts.
#[must_use]
pub fn join_http(parts: &[Part], base: &PocRequest) -> PocRequest {
    let mut out = base.clone();
    if let Ok(mut u) = Url::parse(&base.url) {
        u.set_query(None);
        let pairs: Vec<(&str, &str)> = parts
            .iter()
            .filter_map(|p| match p {
                Part::Query { key, value } => Some((key.as_str(), value.as_str())),
                _ => None,
            })
            .collect();
        if !pairs.is_empty() {
            u.query_pairs_mut().extend_pairs(pairs);
        }
        out.url = u.to_string();
    }
    let mut headers: BTreeMap<String, String> = base
        .headers
        .iter()
        .filter(|(k, _)| is_protected(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut json = serde_json::Map::new();
    let (mut form, mut text) = (Vec::new(), String::new());
    for p in parts {
        match p {
            Part::Header { name, value } => {
                headers.insert(name.clone(), value.clone());
            }
            Part::JsonKey { key, value } => {
                json.insert(key.clone(), value.clone());
            }
            Part::FormField { key, value } => form.push(format!("{key}={value}")),
            Part::BodyChunk(c) => text.push_str(c),
            Part::Query { .. } => {}
        }
    }
    out.headers = headers;
    out.body = match base
        .body
        .as_deref()
        .filter(|b| !b.is_empty())
        .map(body_kind)
    {
        None => None,
        Some(BodyKind::Json) => {
            (!json.is_empty()).then(|| serde_json::Value::Object(json).to_string())
        }
        Some(BodyKind::Form) => (!form.is_empty()).then(|| form.join("&")),
        Some(BodyKind::Text) => (!text.is_empty()).then_some(text),
    };
    out
}

// ----- bytes --------------------------------------------------------------------------------

/// Chunks of at most `chunk` bytes, for a crash input or a file the exploit needs part of.
#[must_use]
pub fn split_bytes(input: &[u8], max_parts: usize) -> Vec<Vec<u8>> {
    let chunk = input.len().div_ceil(max_parts.max(1)).max(1);
    input.chunks(chunk).map(<[u8]>::to_vec).collect()
}

#[must_use]
pub fn join_bytes(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

/// A crash is judged by its fingerprint: the same fingerprint is `Fail` (still exploits), a
/// different crash class is `Unresolved` (the bug may have changed), no crash is `Pass`.
#[must_use]
pub fn crash_verdict(expected_fingerprint: &str, stderr: &str) -> Verdict {
    match domain::parse_crash_trace(stderr) {
        Ok(r) if r.fingerprint == expected_fingerprint => Verdict::Fail,
        Ok(_) => Verdict::Unresolved,
        Err(_) => Verdict::Pass,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fails when every needed part is present.
    fn needs(needed: &'static [char]) -> impl FnMut(Vec<char>) -> std::future::Ready<Verdict> {
        move |c: Vec<char>| {
            std::future::ready(if needed.iter().all(|n| c.contains(n)) {
                Verdict::Fail
            } else {
                Verdict::Pass
            })
        }
    }

    #[tokio::test]
    async fn the_result_is_exactly_the_parts_the_oracle_needs() {
        let r = ddmin(&['a', 'b', 'c', 'd'], Budget::default(), needs(&['a', 'c'])).await;
        assert_eq!(r.minimal, vec!['a', 'c']);
        assert!(r.one_minimal && !r.truncated);
        // Removing either remaining part stops it.
        for drop in 0..2 {
            let rest: Vec<char> = r
                .minimal
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != drop)
                .map(|(_, c)| *c)
                .collect();
            assert!(!['a', 'c'].iter().all(|n| rest.contains(n)));
        }
    }

    #[tokio::test]
    async fn a_larger_input_shrinks_in_few_tests() {
        let parts: Vec<u32> = (0..64).collect();
        let r = ddmin(&parts, Budget::default(), |c: Vec<u32>| {
            std::future::ready(if c.contains(&7) && c.contains(&50) {
                Verdict::Fail
            } else {
                Verdict::Pass
            })
        })
        .await;
        assert_eq!(r.minimal, vec![7, 50]);
        assert!(r.tests_run < 120, "{}", r.tests_run);
    }

    #[tokio::test]
    async fn unresolved_candidates_never_count_as_reductions() {
        let r = ddmin(&['a', 'b', 'c'], Budget::default(), |c: Vec<char>| {
            std::future::ready(match c.len() {
                3 | 2 if c.contains(&'a') => Verdict::Fail,
                1 if c == vec!['a'] => Verdict::Unresolved,
                _ => Verdict::Pass,
            })
        })
        .await;
        assert!(r.minimal.contains(&'a'));
        assert!(r.unresolved >= 1);
        assert!(
            r.minimal.len() > 1,
            "an unresolved single part must not be taken as the minimum"
        );
    }

    #[tokio::test]
    async fn a_budget_stops_the_search_and_says_so() {
        let parts: Vec<u32> = (0..64).collect();
        let r = ddmin(
            &parts,
            Budget {
                max_tests: 5,
                max_time: Duration::from_secs(60),
            },
            |c: Vec<u32>| {
                std::future::ready(if c.contains(&7) && c.contains(&50) {
                    Verdict::Fail
                } else {
                    Verdict::Pass
                })
            },
        )
        .await;
        assert!(r.truncated && !r.one_minimal);
        assert!(r.tests_run <= 5);
    }

    #[tokio::test]
    async fn a_single_part_poc_is_its_own_minimum() {
        let r = ddmin(&['x'], Budget::default(), needs(&['x'])).await;
        assert_eq!(r.minimal, vec!['x']);
        assert!(r.one_minimal);
    }

    #[test]
    fn http_parts_split_and_join_round_trip_and_keep_protected_headers() {
        let req = PocRequest {
            method: "POST".into(),
            url: "http://t/api/s?q=%27&page=2&debug=1".into(),
            headers: BTreeMap::from([
                ("Authorization".to_string(), "Bearer x".to_string()),
                ("X-Trace".to_string(), "1".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ]),
            body: Some(r#"{"name":"a","filter":"' OR 1=1--"}"#.into()),
        };
        let parts = split_http(&req);
        assert_eq!(parts.len(), 3 + 1 + 2);
        let full = join_http(&parts, &req);
        assert_eq!(full.url, req.url);
        assert_eq!(full.headers, req.headers);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(full.body.as_deref().unwrap_or("")).ok(),
            serde_json::from_str::<serde_json::Value>(req.body.as_deref().unwrap_or("")).ok()
        );
        let only_q = join_http(
            &[Part::Query {
                key: "q".into(),
                value: "'".into(),
            }],
            &req,
        );
        assert_eq!(only_q.url, "http://t/api/s?q=%27");
        assert!(
            only_q.headers.contains_key("Authorization") && !only_q.headers.contains_key("X-Trace")
        );
        assert!(only_q.body.is_none());
    }

    #[test]
    fn crash_minimisation_keeps_the_same_crash_class_only() {
        let a = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n    #0 0x1 in f /a.c:1:1\n    #1 0x2 in main /a.c:2:1\n";
        let fp = domain::parse_crash_trace(a)
            .map(|r| r.fingerprint)
            .unwrap_or_default();
        assert_eq!(crash_verdict(&fp, a), Verdict::Fail);
        let other = "==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x1\n    #0 0x1 in g /a.c:9:1\n";
        assert_eq!(crash_verdict(&fp, other), Verdict::Unresolved);
        assert_eq!(crash_verdict(&fp, "all fine"), Verdict::Pass);
        let parts = split_bytes(b"0123456789", 4);
        assert_eq!(join_bytes(&parts), b"0123456789");
    }
}
