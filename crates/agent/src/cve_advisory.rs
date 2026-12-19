//! A CVE id resolved from public advisory databases into affected and fixed versions, fix
//! commits and candidate public PoCs.
//!
//! Sources are structured APIs only (OSV, GitHub advisories, NVD), reached through
//! [`policy::IntelEgress`]: a fixed host allowlist, https only, DNS pinned, paced and size
//! capped. Everything that comes back is a lead, not a fact: a PoC lead is a link that is never
//! fetched or run here, and a version range is what an advisory claims, which the reproduction
//! checks against the running target.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use domain::{DistroEcosystem, compare_ecosystem_versions};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::knowledge::{IntelClient, IntelError, SourceStatus, validate_cve_id};

const MAX_RANGES: usize = 64;
const MAX_LEADS: usize = 32;
const MAX_COMMITS: usize = 32;

/// One affected span of one package, as an advisory states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRange {
    pub ecosystem: String,
    pub package: String,
    /// First affected version; `None` means from the beginning.
    pub introduced: Option<String>,
    /// Versions after this one are affected (a `>` bound): the lower bound is exclusive.
    #[serde(default)]
    pub after: Option<String>,
    /// First fixed version; the range is open-ended when `None`.
    pub fixed: Option<String>,
    /// Last affected version, for advisories that name no fix.
    pub last_affected: Option<String>,
    pub source: String,
}

impl VersionRange {
    /// Whether `version` lies in the range; `None` when a version does not parse or the range
    /// states no bound at all (it then says nothing about any version).
    #[must_use]
    pub fn contains(&self, version: &str) -> Option<bool> {
        if self.introduced.is_none()
            && self.after.is_none()
            && self.fixed.is_none()
            && self.last_affected.is_none()
        {
            return None;
        }
        let cmp = |a: &str, b: &str| compare_ecosystem_versions(DistroEcosystem::Semver, a, b).ok();
        if let Some(after) = &self.after
            && cmp(version, after)? != Ordering::Greater
        {
            return Some(false);
        }
        if let Some(intro) = self.introduced.as_deref().filter(|i| *i != "0")
            && cmp(version, intro)? == Ordering::Less
        {
            return Some(false);
        }
        if let Some(fixed) = &self.fixed
            && cmp(version, fixed)? != Ordering::Less
        {
            return Some(false);
        }
        if let Some(last) = &self.last_affected
            && cmp(version, last)? == Ordering::Greater
        {
            return Some(false);
        }
        Some(true)
    }
}

/// A commit that fixes the flaw.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CommitRef {
    pub repo: Option<String>,
    pub hash: String,
    pub url: Option<String>,
}

/// A public PoC the advisories point at. Never fetched or run by the resolver.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PocLead {
    pub url: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CveAdvisory {
    pub cve: String,
    pub affected: Vec<VersionRange>,
    pub fixed: Vec<String>,
    pub fix_commits: Vec<CommitRef>,
    pub poc_leads: Vec<PocLead>,
    pub fetched_at_ms: i64,
    pub sources: Vec<SourceStatus>,
}

impl CveAdvisory {
    /// Whether `version` of `package` is affected by any range of the advisory: `Some(true)`
    /// when one range holds it, `Some(false)` when every range of the package excludes it and
    /// `None` when no range names the package or a version does not parse.
    #[must_use]
    pub fn affects(&self, package: &str, version: &str) -> Option<bool> {
        let mut known = false;
        for range in self
            .affected
            .iter()
            .filter(|r| r.package.eq_ignore_ascii_case(package))
        {
            match range.contains(version) {
                Some(true) => return Some(true),
                Some(false) => known = true,
                None => {}
            }
        }
        known.then_some(false)
    }
}

fn is_commit_hash(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `https://github.com/o/r/commit/<hash>` and the same on GitLab-style hosts.
fn commit_from_url(url: &str) -> Option<CommitRef> {
    let (head, tail) = url.split_once("/commit/")?;
    let hash = tail
        .split(['/', '?', '#'])
        .next()
        .filter(|h| is_commit_hash(h))?;
    Some(CommitRef {
        repo: Some(head.to_string()),
        hash: hash.to_ascii_lowercase(),
        url: Some(url.to_string()),
    })
}

fn parse_osv(body: &str, out: &mut Collected) -> Result<(), IntelError> {
    let doc: Value =
        serde_json::from_str(body).map_err(|e| IntelError::Parse(format!("OSV: {e}")))?;
    for aff in doc["affected"].as_array().into_iter().flatten() {
        let ecosystem = aff["package"]["ecosystem"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let package = aff["package"]["name"].as_str().unwrap_or("").to_string();
        for range in aff["ranges"].as_array().into_iter().flatten() {
            let kind = range["type"].as_str().unwrap_or("");
            let repo = range["repo"].as_str().map(str::to_string);
            let (mut intro, mut fixed, mut last) = (None, None, None);
            for ev in range["events"].as_array().into_iter().flatten() {
                if let Some(v) = ev["introduced"].as_str() {
                    intro = Some(v.to_string());
                }
                if let Some(v) = ev["fixed"].as_str() {
                    fixed = Some(v.to_string());
                    if kind == "GIT" && is_commit_hash(v) {
                        out.commits.insert(CommitRef {
                            repo: repo.clone(),
                            hash: v.to_ascii_lowercase(),
                            url: None,
                        });
                    }
                }
                if let Some(v) = ev["last_affected"].as_str() {
                    last = Some(v.to_string());
                }
            }
            // A git range lists commits, not versions: it adds the fix commit only.
            if kind != "GIT" {
                out.range(VersionRange {
                    ecosystem: ecosystem.clone(),
                    package: package.clone(),
                    introduced: intro,
                    after: None,
                    fixed,
                    last_affected: last,
                    source: "osv".to_string(),
                });
            }
        }
    }
    for r in doc["references"].as_array().into_iter().flatten() {
        let Some(url) = r["url"].as_str() else {
            continue;
        };
        match r["type"].as_str().unwrap_or("") {
            "FIX" => {
                if let Some(c) = commit_from_url(url) {
                    out.commits.insert(c);
                }
            }
            "EVIDENCE" | "REPORT" | "EXPLOIT" => out.lead(url, "osv"),
            _ => {}
        }
    }
    Ok(())
}

/// The bounds a GHSA range string states.
#[derive(Default)]
struct Bounds {
    introduced: Option<String>,
    after: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
}

/// `">= 2.0, < 2.15"`, `"> 1.0, <= 1.9"` or `"= 1.2.3"` into bounds. A part that is none of
/// these is ignored, so a range of only such parts has no bound.
fn parse_ghsa_range(raw: &str) -> Bounds {
    let mut b = Bounds::default();
    for part in raw.split(',').map(str::trim) {
        let take = |op: &str| part.strip_prefix(op).map(|v| v.trim().to_string());
        if let Some(v) = take(">=") {
            b.introduced = Some(v);
        } else if let Some(v) = take("<=") {
            b.last_affected = Some(v);
        } else if let Some(v) = take(">") {
            b.after = Some(v);
        } else if let Some(v) = take("<") {
            b.fixed = Some(v);
        } else if let Some(v) = take("==").or_else(|| take("=")) {
            b.introduced = Some(v.clone());
            b.last_affected = Some(v);
        }
    }
    b
}

fn parse_ghsa(body: &str, out: &mut Collected) -> Result<(), IntelError> {
    let doc: Value =
        serde_json::from_str(body).map_err(|e| IntelError::Parse(format!("GHSA: {e}")))?;
    for adv in doc.as_array().into_iter().flatten() {
        for v in adv["vulnerabilities"].as_array().into_iter().flatten() {
            let raw = v["vulnerable_version_range"].as_str().unwrap_or("");
            let Bounds {
                introduced,
                after,
                mut fixed,
                last_affected,
            } = parse_ghsa_range(raw);
            if fixed.is_none() {
                fixed = v["first_patched_version"]
                    .as_str()
                    .or_else(|| v["first_patched_version"]["identifier"].as_str())
                    .map(str::to_string);
            }
            out.range(VersionRange {
                ecosystem: v["package"]["ecosystem"].as_str().unwrap_or("").to_string(),
                package: v["package"]["name"].as_str().unwrap_or("").to_string(),
                introduced,
                after,
                fixed,
                last_affected,
                source: "ghsa".to_string(),
            });
        }
        for url in adv["references"].as_array().into_iter().flatten() {
            if let Some(url) = url.as_str().or_else(|| url["url"].as_str())
                && let Some(c) = commit_from_url(url)
            {
                out.commits.insert(c);
            }
        }
    }
    Ok(())
}

fn parse_nvd(body: &str, out: &mut Collected) -> Result<(), IntelError> {
    let doc: Value =
        serde_json::from_str(body).map_err(|e| IntelError::Parse(format!("NVD: {e}")))?;
    for item in doc["vulnerabilities"].as_array().into_iter().flatten() {
        let cve = &item["cve"];
        for r in cve["references"].as_array().into_iter().flatten() {
            let Some(url) = r["url"].as_str() else {
                continue;
            };
            let tags: Vec<&str> = r["tags"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if tags.contains(&"Patch")
                && let Some(c) = commit_from_url(url)
            {
                out.commits.insert(c);
            }
            if tags.contains(&"Exploit") {
                out.lead(url, "nvd");
            }
        }
        for conf in cve["configurations"].as_array().into_iter().flatten() {
            for node in conf["nodes"].as_array().into_iter().flatten() {
                for m in node["cpeMatch"].as_array().into_iter().flatten() {
                    if m["vulnerable"].as_bool() != Some(true) {
                        continue;
                    }
                    let cpe = m["criteria"].as_str().unwrap_or("");
                    // cpe:2.3:a:vendor:product:version:...
                    let mut parts = cpe.split(':');
                    let (vendor, product) = (parts.nth(3), parts.next());
                    let (Some(vendor), Some(product)) = (vendor, product) else {
                        continue;
                    };
                    let pick = |k: &str| m[k].as_str().map(str::to_string);
                    let (introduced, after, fixed, last_affected) = (
                        pick("versionStartIncluding"),
                        pick("versionStartExcluding"),
                        pick("versionEndExcluding"),
                        pick("versionEndIncluding"),
                    );
                    if introduced.is_none()
                        && after.is_none()
                        && fixed.is_none()
                        && last_affected.is_none()
                    {
                        continue;
                    }
                    out.range(VersionRange {
                        ecosystem: format!("cpe:{vendor}"),
                        package: product.to_string(),
                        introduced,
                        after,
                        fixed,
                        last_affected,
                        source: "nvd".to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct Collected {
    ranges: Vec<VersionRange>,
    commits: BTreeSet<CommitRef>,
    leads: BTreeSet<PocLead>,
}

impl Collected {
    fn range(&mut self, r: VersionRange) {
        if self.ranges.len() < MAX_RANGES && !self.ranges.contains(&r) {
            self.ranges.push(r);
        }
    }

    fn lead(&mut self, url: &str, source: &str) {
        if url.starts_with("https://") || url.starts_with("http://") {
            self.leads.insert(PocLead {
                url: url.to_string(),
                source: source.to_string(),
            });
        }
    }
}

fn status(source: &str, result: &Result<(), IntelError>) -> SourceStatus {
    SourceStatus {
        source: source.to_string(),
        available: result.is_ok(),
        detail: result.as_ref().err().map(ToString::to_string),
    }
}

/// Resolve `id` into a [`CveAdvisory`]. One source being down leaves its part empty and says so
/// in `sources`; every source being down is an error, because an empty result would read as
/// "nothing is known" rather than "nothing could be fetched".
pub async fn resolve_cve(
    client: &IntelClient,
    id: &str,
    now_ms: i64,
) -> Result<CveAdvisory, IntelError> {
    let id = validate_cve_id(id)?;
    let osv = format!("https://api.osv.dev/v1/vulns/{id}");
    let ghsa = format!("https://api.github.com/advisories?cve_id={id}");
    let nvd = IntelClient::nvd_url(&id);
    let (osv_body, ghsa_body, nvd_body) = tokio::join!(
        client.advisory_text(&osv),
        client.advisory_text(&ghsa),
        client.advisory_text(&nvd)
    );
    let mut out = Collected::default();
    let osv_status = osv_body.and_then(|b| parse_osv(&b, &mut out));
    let ghsa_status = ghsa_body.and_then(|b| parse_ghsa(&b, &mut out));
    let nvd_status = nvd_body.and_then(|b| parse_nvd(&b, &mut out));
    let sources = vec![
        status("osv", &osv_status),
        status("github_advisories", &ghsa_status),
        status("nvd", &nvd_status),
    ];
    if sources.iter().all(|s| !s.available) {
        let detail = sources
            .iter()
            .filter_map(|s| s.detail.as_deref())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(IntelError::Transport(format!(
            "no advisory source answered: {detail}"
        )));
    }
    let fixed: BTreeSet<String> = out.ranges.iter().filter_map(|r| r.fixed.clone()).collect();
    Ok(CveAdvisory {
        cve: id,
        affected: out.ranges,
        fixed: fixed.into_iter().collect(),
        fix_commits: out.commits.into_iter().take(MAX_COMMITS).collect(),
        poc_leads: out.leads.into_iter().take(MAX_LEADS).collect(),
        fetched_at_ms: now_ms,
        sources,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn ghsa_ranges_read_every_operator_and_a_range_without_a_bound_says_nothing() {
        let range = |raw: &str| {
            let b = parse_ghsa_range(raw);
            VersionRange {
                ecosystem: "npm".into(),
                package: "p".into(),
                introduced: b.introduced,
                after: b.after,
                fixed: b.fixed,
                last_affected: b.last_affected,
                source: "ghsa".into(),
            }
        };
        let r = range("> 1.0.0, <= 1.9.0");
        assert_eq!(
            r.contains("1.0.0"),
            Some(false),
            "a `>` bound excludes its version"
        );
        assert_eq!(r.contains("1.0.1"), Some(true));
        assert_eq!(r.contains("1.9.0"), Some(true));
        assert_eq!(r.contains("1.9.1"), Some(false));
        let exact = range("= 2.3.4");
        assert_eq!(exact.contains("2.3.4"), Some(true));
        assert_eq!(exact.contains("2.3.5"), Some(false));
        assert_eq!(range(">= 2.0.0, < 2.15.0").contains("2.14.9"), Some(true));
        for none in ["", "*", "garbage"] {
            assert_eq!(range(none).contains("1.0.0"), None, "{none:?}");
        }
    }

    use super::*;
    use crate::knowledge::intel::testing::client;

    const OSV: &str = r#"{"id":"GHSA-x","aliases":["CVE-2099-0001"],
      "affected":[{"package":{"ecosystem":"npm","name":"shopkit"},
        "ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.4.2"}]},
                  {"type":"GIT","repo":"https://github.com/acme/shopkit",
                   "events":[{"introduced":"0"},{"fixed":"abcdef0123456789abcdef0123456789abcdef01"}]}]}],
      "references":[{"type":"FIX","url":"https://github.com/acme/shopkit/commit/ABCDEF0123456789abcdef0123456789abcdef01"},
                    {"type":"EVIDENCE","url":"https://example.org/poc.py"},
                    {"type":"WEB","url":"https://example.org/blog"}]}"#;
    const GHSA: &str = r#"[{"ghsa_id":"GHSA-x","cve_id":"CVE-2099-0001",
      "vulnerabilities":[{"package":{"ecosystem":"npm","name":"shopkit"},
        "vulnerable_version_range":">= 1.0.0, < 1.4.2","first_patched_version":"1.4.2"}],
      "references":["https://github.com/acme/shopkit/pull/9"]}]"#;
    const NVD: &str = r#"{"vulnerabilities":[{"cve":{"references":[
        {"url":"https://github.com/acme/shopkit/commit/1111111222222233333334444444555555566666","tags":["Patch"]},
        {"url":"https://exploit.example/e1","tags":["Exploit"]}]}}]}"#;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn ranges_fix_commit_and_poc_leads_come_from_the_advisories() -> TestResult {
        let (c, _) = client(vec![
            ("api.osv.dev/v1/vulns/CVE-2099-0001", 200, OSV),
            ("api.github.com/advisories", 200, GHSA),
            ("cveId=CVE-2099-0001", 200, NVD),
        ]);
        let adv = resolve_cve(&c, "cve-2099-0001", 7).await?;
        assert_eq!(adv.cve, "CVE-2099-0001");
        assert_eq!(adv.fixed, vec!["1.4.2".to_string()]);
        assert!(
            adv.fix_commits
                .iter()
                .any(|f| f.hash == "abcdef0123456789abcdef0123456789abcdef01")
        );
        assert!(
            adv.fix_commits
                .iter()
                .any(|f| f.hash.starts_with("111111122"))
        );
        let urls: Vec<&str> = adv.poc_leads.iter().map(|l| l.url.as_str()).collect();
        assert_eq!(
            urls,
            ["https://example.org/poc.py", "https://exploit.example/e1"]
        );
        assert_eq!(adv.affects("shopkit", "1.3.0"), Some(true));
        assert_eq!(adv.affects("shopkit", "1.4.2"), Some(false));
        assert_eq!(adv.affects("shopkit", "0.9.0"), Some(false));
        assert_eq!(adv.affects("other", "1.3.0"), None);
        assert!(adv.sources.iter().all(|s| s.available));
        Ok(())
    }

    #[tokio::test]
    async fn one_source_down_is_reported_and_all_down_is_an_error() -> TestResult {
        let (c, _) = client(vec![
            ("api.osv.dev", 200, OSV),
            ("api.github.com", 503, "busy"),
            ("cveId=", 429, "slow"),
        ]);
        let adv = resolve_cve(&c, "CVE-2099-0001", 0).await?;
        assert_eq!(adv.sources.iter().filter(|s| !s.available).count(), 2);
        assert!(!adv.affected.is_empty());

        let (c, _) = client(vec![
            ("api.osv.dev", 500, "x"),
            ("api.github.com", 500, "x"),
            ("cveId=", 500, "x"),
        ]);
        assert!(resolve_cve(&c, "CVE-2099-0001", 0).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn a_malformed_id_never_leaves_the_process() {
        let (c, calls) = client(Vec::new());
        assert!(resolve_cve(&c, "1; DROP", 0).await.is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn only_the_advisory_hosts_are_reachable() {
        use policy::IntelEgress;
        assert!(IntelEgress::authorize("https://api.osv.dev/v1/vulns/CVE-2099-0001").is_ok());
        assert!(IntelEgress::authorize("https://example.org/poc.py").is_err());
        assert!(IntelEgress::authorize("https://api.osv.dev.evil.example/v1/vulns/x").is_err());
    }
}
