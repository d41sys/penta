//! Fixed egress allowlist for public vulnerability-intelligence feeds (CVE records, CISA KEV,
//! EPSS, exploit index).
//!
//! These hosts are not assessment targets, so the workspace scope never covers them. Rather than
//! widening scope, every intel request goes through [`IntelEgress`]: HTTPS only, one of the exact
//! hosts and path prefixes in [`INTEL_FEEDS`], the default port, no credentials in the URL, a
//! per-host pacer, a dial-time DNS pin that refuses private, loopback and metadata addresses, and
//! a per-feed response size cap. Redirects are followed only to another allowlisted URL.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use thiserror::Error;
use url::Url;

use crate::dns_pin::{DnsPinError, PinnedResolver};
use crate::identity::validate_upstream_proxy_url;
use crate::pace::{EgressPacer, PaceConfig, PacerError};
use crate::scope::{ActionRisk, ScopePolicy};

/// What a feed serves; lets callers pick the cap and cache policy without matching hostnames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntelFeedKind {
    CveRecord,
    Kev,
    Epss,
    ExploitIndex,
    /// Package advisories with affected version ranges and fix commits (OSV).
    Advisory,
    /// A whole index file for the offline snapshot: exploit database CSV, nuclei template
    /// index, Metasploit module index.
    SnapshotIndex,
    /// One public PoC file named by an advisory or exploit index. Capped small; the body is
    /// data and is never executed on fetch.
    PocSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntelFeed {
    pub kind: IntelFeedKind,
    pub host: &'static str,
    /// Segment-boundary path prefix every request to this host must start with.
    pub path_prefix: &'static str,
    pub max_response_bytes: usize,
}

/// The complete list of hosts Penta may contact for vulnerability intelligence.
pub const INTEL_FEEDS: &[IntelFeed] = &[
    IntelFeed {
        kind: IntelFeedKind::CveRecord,
        host: "services.nvd.nist.gov",
        path_prefix: "/rest/json/cves/2.0",
        // One page of a snapshot sync is 2000 records.
        max_response_bytes: 48 * 1024 * 1024,
    },
    IntelFeed {
        kind: IntelFeedKind::Kev,
        host: "www.cisa.gov",
        path_prefix: "/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        max_response_bytes: 16 * 1024 * 1024,
    },
    IntelFeed {
        kind: IntelFeedKind::Epss,
        host: "api.first.org",
        path_prefix: "/data/v1/epss",
        max_response_bytes: 1024 * 1024,
    },
    IntelFeed {
        kind: IntelFeedKind::ExploitIndex,
        host: "www.exploit-db.com",
        path_prefix: "/search",
        max_response_bytes: 1024 * 1024,
    },
    IntelFeed {
        kind: IntelFeedKind::Advisory,
        host: "api.osv.dev",
        path_prefix: "/v1/vulns",
        max_response_bytes: 2 * 1024 * 1024,
    },
    IntelFeed {
        kind: IntelFeedKind::Advisory,
        host: "api.github.com",
        path_prefix: "/advisories",
        max_response_bytes: 2 * 1024 * 1024,
    },
    IntelFeed {
        kind: IntelFeedKind::SnapshotIndex,
        host: "raw.githubusercontent.com",
        path_prefix: "/offensive-security/exploitdb/master/files_exploits.csv",
        max_response_bytes: 64 * 1024 * 1024,
    },
    IntelFeed {
        kind: IntelFeedKind::SnapshotIndex,
        host: "raw.githubusercontent.com",
        path_prefix: "/projectdiscovery/nuclei-templates/main/cves.json",
        max_response_bytes: 48 * 1024 * 1024,
    },
    IntelFeed {
        kind: IntelFeedKind::SnapshotIndex,
        host: "raw.githubusercontent.com",
        path_prefix: "/rapid7/metasploit-framework/master/db/modules_metadata_base.json",
        max_response_bytes: 128 * 1024 * 1024,
    },
    // PoC files. Listed after the index files so those keep their larger caps.
    IntelFeed {
        kind: IntelFeedKind::PocSource,
        host: "raw.githubusercontent.com",
        path_prefix: "/",
        max_response_bytes: MAX_POC_BYTES,
    },
    IntelFeed {
        kind: IntelFeedKind::PocSource,
        host: "www.exploit-db.com",
        path_prefix: "/raw",
        max_response_bytes: MAX_POC_BYTES,
    },
];

/// Largest PoC file one fetch returns.
pub const MAX_POC_BYTES: usize = 256 * 1024;

pub const INTEL_TIMEOUT: Duration = Duration::from_secs(20);
/// Total time for a bulk read: a snapshot index file, or an NVD page of 2000 records.
pub const BULK_TIMEOUT: Duration = Duration::from_secs(300);

/// The total timeout for a request to `url` served by `feed`.
fn timeout_for(feed: &IntelFeed, url: &Url) -> Duration {
    let paged_nvd = feed.kind == IntelFeedKind::CveRecord
        && url.query_pairs().any(|(k, _)| k == "resultsPerPage");
    if feed.kind == IntelFeedKind::SnapshotIndex || paged_nvd {
        BULK_TIMEOUT
    } else {
        INTEL_TIMEOUT
    }
}
/// Redirect hops followed per request; each hop is checked against the allowlist again.
pub const MAX_INTEL_REDIRECTS: usize = 3;

#[derive(Debug, Error)]
pub enum IntelEgressError {
    #[error("intel egress denied for '{url}': {reason}")]
    NotAllowlisted { url: String, reason: String },
    #[error("intel egress DNS check failed: {0}")]
    Dns(#[from] DnsPinError),
    #[error("intel egress paced out: {0}")]
    Paced(#[from] PacerError),
    #[error("intel egress upstream proxy rejected: {0}")]
    InvalidProxy(String),
}

/// An admitted request: the checked URL plus how to dial it: the pinned addresses, or the
/// upstream proxy that dials for us.
#[derive(Debug, Clone)]
pub struct IntelRequest {
    pub url: Url,
    pub feed: IntelFeed,
    /// Pinned public addresses for a direct dial; empty when `proxy` is set.
    pub addrs: Vec<SocketAddr>,
    /// The operator's upstream proxy, when intel traffic must leave through it.
    pub proxy: Option<String>,
    pub timeout: Duration,
}

/// Policy handle for intel traffic. It is the only way the agent reaches the intel hosts.
#[derive(Debug, Clone)]
pub struct IntelEgress {
    resolver: PinnedResolver,
    pacer: EgressPacer,
    dial_policy: ScopePolicy,
    upstream_proxy: Option<String>,
}

impl IntelEgress {
    pub fn new() -> Result<Self, IntelEgressError> {
        // NVD allows 5 unauthenticated requests per 30 s; the same budget is applied to every
        // intel host, and results are cached by the caller.
        let pacer = EgressPacer::new(PaceConfig {
            requests_per_second: 0.16,
            burst: 3.0,
        });
        let hosts = INTEL_FEEDS.iter().map(|f| f.host.to_string()).collect();
        Ok(Self {
            resolver: PinnedResolver::from_system()?,
            pacer,
            dial_policy: ScopePolicy::new(hosts, Vec::new(), false),
            upstream_proxy: None,
        })
    }

    /// Send intel traffic through the operator's upstream proxy instead of dialling directly.
    /// The allowlist, https-only rule, pacing and size caps still apply on our side; the proxy
    /// resolves and dials the host, so the local DNS pin is not used on this path (TLS to the
    /// feed stays end to end through a CONNECT tunnel).
    pub fn with_upstream_proxy(mut self, raw: &str) -> Result<Self, IntelEgressError> {
        validate_upstream_proxy_url(raw).map_err(IntelEgressError::InvalidProxy)?;
        self.upstream_proxy = Some(raw.trim().to_string());
        Ok(self)
    }

    /// Check `raw` against the allowlist without touching the network.
    pub fn authorize(raw: &str) -> Result<(Url, IntelFeed), IntelEgressError> {
        let deny = |reason: &str| IntelEgressError::NotAllowlisted {
            url: raw.chars().take(200).collect(),
            reason: reason.to_string(),
        };
        let url = Url::parse(raw).map_err(|_| deny("not a valid URL"))?;
        if url.scheme() != "https" {
            return Err(deny("only https is allowed"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(deny("credentials in the URL are not allowed"));
        }
        if url.port().is_some_and(|p| p != 443) {
            return Err(deny("only the default https port is allowed"));
        }
        let host = url
            .host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            .ok_or_else(|| deny("URL has no host"))?;
        if !INTEL_FEEDS.iter().any(|f| f.host == host) {
            return Err(deny("host is not an intel feed"));
        }
        let feed = INTEL_FEEDS
            .iter()
            .find(|f| f.host == host && path_has_prefix(url.path(), f.path_prefix))
            .ok_or_else(|| deny("path is not served by this intel feed"))?;
        Ok((url, *feed))
    }

    /// Resolve a redirect `Location` against `from` and check the result against the allowlist.
    pub fn redirect_target(from: &Url, location: &str) -> Result<Url, IntelEgressError> {
        let next = from
            .join(location)
            .map_err(|_| IntelEgressError::NotAllowlisted {
                url: location.chars().take(200).collect(),
                reason: "redirect target is not a valid URL".to_string(),
            })?;
        Self::authorize(next.as_str()).map(|(url, _)| url)
    }

    /// Admit a request: allowlist check, pacing, then a dial-time DNS pin.
    pub async fn admit(&self, raw: &str) -> Result<IntelRequest, IntelEgressError> {
        let (url, feed) = Self::authorize(raw)?;
        self.pacer.acquire_checked(feed.host).await?;
        let timeout = timeout_for(&feed, &url);
        if let Some(proxy) = &self.upstream_proxy {
            return Ok(IntelRequest {
                url,
                feed,
                addrs: Vec::new(),
                proxy: Some(proxy.clone()),
                timeout,
            });
        }
        let addrs = self
            .resolver
            .resolve_and_pin(&self.dial_policy, feed.host, 443, ActionRisk::Passive)
            .await?;
        Ok(IntelRequest {
            url,
            feed,
            addrs,
            proxy: None,
            timeout,
        })
    }

    /// Feed an HTTP status back to the pacer so 429s and 5xx trip its circuit breaker.
    pub fn record_status(&self, host: &str, status: u16) {
        self.pacer.record_status(host, status);
    }

    /// Whether intel traffic may be dialled to `ip` (public addresses only).
    #[must_use]
    pub fn dial_ip_allowed(&self, ip: IpAddr) -> bool {
        self.dial_policy.is_dial_ip_allowed(ip)
    }
}

fn path_has_prefix(path: &str, prefix: &str) -> bool {
    prefix == "/"
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_reads_get_a_longer_total_timeout_than_a_single_lookup()
    -> Result<(), Box<dyn std::error::Error>> {
        let timeout = |raw: &str| -> Result<Duration, Box<dyn std::error::Error>> {
            let (url, feed) = IntelEgress::authorize(raw)?;
            Ok(timeout_for(&feed, &url))
        };
        let nvd = "https://services.nvd.nist.gov/rest/json/cves/2.0";
        assert_eq!(
            timeout(&format!("{nvd}?cveId=CVE-2021-44228"))?,
            INTEL_TIMEOUT
        );
        assert_eq!(
            timeout(&format!("{nvd}?resultsPerPage=2000&startIndex=0"))?,
            BULK_TIMEOUT
        );
        assert_eq!(
            timeout(
                "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
            )?,
            BULK_TIMEOUT
        );
        assert_eq!(
            timeout("https://raw.githubusercontent.com/o/r/main/poc.py")?,
            INTEL_TIMEOUT
        );
        Ok(())
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn exact_feed_urls_are_authorized() -> TestResult {
        for raw in [
            "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://api.first.org/data/v1/epss?cve=CVE-2021-44228",
            "https://www.exploit-db.com/search?q=log4j&length=5",
            "https://api.osv.dev/v1/vulns/CVE-2021-44228",
            "https://api.github.com/advisories?cve_id=CVE-2021-44228",
            "https://API.FIRST.ORG./data/v1/epss",
            "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex=0",
            "https://raw.githubusercontent.com/offensive-security/exploitdb/master/files_exploits.csv",
            "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json",
            "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json",
            "https://raw.githubusercontent.com/someone/poc/main/exploit.py",
            "https://www.exploit-db.com/raw/50383",
        ] {
            IntelEgress::authorize(raw)?;
        }
        Ok(())
    }

    #[test]
    fn everything_else_is_refused() {
        for raw in [
            "http://api.first.org/data/v1/epss",
            "https://api.first.org:8443/data/v1/epss",
            "https://user:pw@api.first.org/data/v1/epss",
            "https://api.first.org/data/v1/epssx",
            "https://api.first.org/data/v1",
            "https://api.first.org.evil.example/data/v1/epss",
            "https://evil.example/data/v1/epss",
            "https://www.cisa.gov/",
            "https://api.github.com/repos/o/r/contents",
            "https://api.osv.dev/v1/query",
            "https://169.254.169.254/latest/meta-data",
            "https://127.0.0.1/search",
            "ftp://www.exploit-db.com/search",
            "not a url",
            "https://www.exploit-db.com/exploits/50383",
            "https://www.exploit-db.com/rawx/1",
            "https://raw.githubusercontent.com.evil.example/a/b",
            "http://raw.githubusercontent.com/a/b/c/d.py",
            "https://gist.githubusercontent.com/a/b/raw/c.py",
        ] {
            assert!(IntelEgress::authorize(raw).is_err(), "{raw} was admitted");
        }
    }

    #[test]
    fn redirects_must_stay_on_the_allowlist() -> TestResult {
        let from = Url::parse("https://api.first.org/data/v1/epss?cve=CVE-2021-44228")?;
        assert!(IntelEgress::redirect_target(&from, "/data/v1/epss?cve=CVE-2020-0001").is_ok());
        assert!(IntelEgress::redirect_target(&from, "https://evil.example/data/v1/epss").is_err());
        assert!(IntelEgress::redirect_target(&from, "http://api.first.org/data/v1/epss").is_err());
        assert!(IntelEgress::redirect_target(&from, "/internal/admin").is_err());
        Ok(())
    }

    #[test]
    fn index_files_keep_their_large_cap_and_poc_files_get_the_small_one() -> TestResult {
        let cap =
            |raw: &str| IntelEgress::authorize(raw).map(|(_, f)| (f.kind, f.max_response_bytes));
        let (kind, bytes) = cap(
            "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json",
        )?;
        assert_eq!(kind, IntelFeedKind::SnapshotIndex);
        assert!(bytes > MAX_POC_BYTES);
        let (kind, bytes) = cap("https://raw.githubusercontent.com/a/b/main/poc.py")?;
        assert_eq!((kind, bytes), (IntelFeedKind::PocSource, MAX_POC_BYTES));
        let (kind, _) = cap("https://www.exploit-db.com/raw/1")?;
        assert_eq!(kind, IntelFeedKind::PocSource);
        Ok(())
    }

    #[tokio::test]
    async fn a_configured_upstream_proxy_carries_admitted_requests_only() -> TestResult {
        let egress = IntelEgress::new()?.with_upstream_proxy("socks5h://127.0.0.1:9050")?;
        let req = egress
            .admit("https://api.first.org/data/v1/epss?cve=CVE-2021-44228")
            .await?;
        assert_eq!(req.proxy.as_deref(), Some("socks5h://127.0.0.1:9050"));
        assert!(req.addrs.is_empty());
        assert!(
            egress
                .admit("https://evil.example/data/v1/epss")
                .await
                .is_err()
        );
        assert!(
            egress
                .admit("http://api.first.org/data/v1/epss")
                .await
                .is_err()
        );
        for bad in ["", "ftp://p:21", "http://proxy", "http://p:80/path"] {
            assert!(
                IntelEgress::new()?.with_upstream_proxy(bad).is_err(),
                "{bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn dial_policy_is_public_addresses_only() -> TestResult {
        let egress = IntelEgress::new()?;
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "::1",
        ] {
            assert!(!egress.dial_ip_allowed(ip.parse()?), "{ip} dialable");
        }
        assert!(egress.dial_ip_allowed("93.184.216.34".parse()?));
        Ok(())
    }
}
