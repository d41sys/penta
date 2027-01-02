//! On-demand refresh of the KEV and EPSS catalogs. Every fetch goes through the scope policy, so
//! the two feed hosts must be in scope before a refresh is allowed. There is no background
//! poller, and a failed fetch leaves the previous catalog in place.

use std::collections::BTreeMap;

use domain::{StoreError, WorkspaceStore, normalize_cve_id, parse_epss_feed, parse_kev_catalog};
use policy::ScopePolicy;
use proxy::Upstream;
use thiserror::Error;

use crate::verifier::{PocRequest, SendVia, VerifyError, send_limited};

/// CISA's Known Exploited Vulnerabilities catalog.
pub const KEV_FEED_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/// FIRST's EPSS API; queried with `?cve=<id>,<id>`.
pub const EPSS_FEED_URL: &str = "https://api.first.org/data/v1/epss";
/// Largest feed body accepted. The KEV catalog is a few MiB and grows.
const MAX_FEED_BYTES: usize = 32 * 1024 * 1024;
/// EPSS ids per request.
const EPSS_BATCH: usize = 50;
/// A catalog older than this is reported as stale.
pub const CATALOG_MAX_AGE_MS: i64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Debug, Error)]
pub enum RefreshError {
    #[error("feed request failed: {0}")]
    Fetch(#[from] VerifyError),
    #[error("feed returned HTTP {0}")]
    Status(u16),
    #[error("'{0}' is not a CVE id")]
    BadCveId(String),
    #[error("the KEV feed lists no vulnerabilities, so the stored catalog was kept")]
    EmptyKev,
    #[error("feed could not be parsed: {0}")]
    Parse(String),
    #[error("could not store the catalog: {0}")]
    Store(#[from] StoreError),
}

/// How many entries a refresh stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshReport {
    pub entries: usize,
}

async fn fetch(policy: &ScopePolicy, url: &str, via: SendVia<'_>) -> Result<String, RefreshError> {
    let obs = send_limited(
        policy,
        &PocRequest {
            account: None,
            method: "GET".to_string(),
            url: url.to_string(),
            headers: BTreeMap::new(),
            body: None,
        },
        via,
        MAX_FEED_BYTES,
    )
    .await?;
    if obs.status != 200 {
        return Err(RefreshError::Status(obs.status));
    }
    String::from_utf8(obs.body).map_err(|e| RefreshError::Parse(e.to_string()))
}

/// The workspace's way out. A feed is no target, so what the workspace says of those is left.
fn saved_way_out(store: &WorkspaceStore) -> Result<Upstream, VerifyError> {
    Upstream::load(store)
        .map(Upstream::for_own_traffic)
        .map_err(VerifyError::PolicyDenied)
}

/// Fetch the KEV catalog from `feed_url` and replace the stored one in a single transaction.
pub async fn refresh_kev(
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    feed_url: &str,
    proxy_url: Option<&str>,
    now_ms: i64,
) -> Result<RefreshReport, RefreshError> {
    let upstream = saved_way_out(store)?;
    let via = proxy_url.map_or(SendVia::Direct(&upstream), |url| {
        SendVia::Proxy(url, Some(&upstream))
    });
    let body = fetch(policy, feed_url, via).await?;
    let entries = parse_kev_catalog(&body).map_err(|e| RefreshError::Parse(e.to_string()))?;
    if entries.is_empty() {
        return Err(RefreshError::EmptyKev);
    }
    store.replace_kev_catalog(&entries, now_ms)?;
    Ok(RefreshReport {
        entries: entries.len(),
    })
}

/// Fetch EPSS scores for `cve_ids` from `feed_url` and merge them into the stored scores.
pub async fn refresh_epss(
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    feed_url: &str,
    cve_ids: &[String],
    proxy_url: Option<&str>,
    now_ms: i64,
) -> Result<RefreshReport, RefreshError> {
    let ids = cve_ids
        .iter()
        .map(|id| normalize_cve_id(id).map_err(|_| RefreshError::BadCveId(id.clone())))
        .collect::<Result<Vec<_>, _>>()?;
    let upstream = saved_way_out(store)?;
    let via = proxy_url.map_or(SendVia::Direct(&upstream), |url| {
        SendVia::Proxy(url, Some(&upstream))
    });
    let mut all = Vec::new();
    for batch in ids.chunks(EPSS_BATCH) {
        let url = format!("{feed_url}?cve={}", batch.join(","));
        let body = fetch(policy, &url, via).await?;
        all.extend(parse_epss_feed(&body).map_err(|e| RefreshError::Parse(e.to_string()))?);
    }
    store.upsert_epss_scores(&all, now_ms)?;
    Ok(RefreshReport { entries: all.len() })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use domain::{EPSS_CATALOG, KEV_CATALOG};

    use super::*;
    use crate::test_support::serve;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const KEV_JSON: &str = r#"{"vulnerabilities":[
        {"cveID":"CVE-2024-0001","vendorProject":"v","product":"p","vulnerabilityName":"n",
         "dateAdded":"2024-01-01","dueDate":"2024-01-22","knownRansomwareCampaignUse":"Known"}]}"#;

    #[tokio::test]
    async fn kev_refresh_replaces_the_catalog_and_a_failed_fetch_keeps_it() -> TestResult {
        let addr = serve(|target, _| {
            if target.starts_with("/kev") {
                (200, KEV_JSON.to_string(), Duration::ZERO)
            } else {
                (503, "down".to_string(), Duration::ZERO)
            }
        })
        .await?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let store = WorkspaceStore::open_in_memory()?;

        let report =
            refresh_kev(&policy, &store, &format!("http://{addr}/kev"), None, 1_000).await?;
        assert_eq!(report.entries, 1);
        assert!(store.is_in_kev("CVE-2024-0001")?);
        assert_eq!(
            store
                .catalog_status(KEV_CATALOG, 1_000, CATALOG_MAX_AGE_MS)?
                .fetched_at_ms,
            Some(1_000)
        );

        let failed =
            refresh_kev(&policy, &store, &format!("http://{addr}/down"), None, 2_000).await;
        assert!(matches!(failed, Err(RefreshError::Status(503))));
        assert!(store.is_in_kev("CVE-2024-0001")?, "previous catalog kept");
        assert_eq!(
            store
                .catalog_status(KEV_CATALOG, 2_000, CATALOG_MAX_AGE_MS)?
                .fetched_at_ms,
            Some(1_000)
        );
        Ok(())
    }

    #[tokio::test]
    async fn epss_refresh_queries_by_cve_and_merges() -> TestResult {
        let addr = serve(|target, _| {
            let body = if target.contains("CVE-2024-0001") {
                r#"{"data":[{"cve":"CVE-2024-0001","epss":"0.42","percentile":"0.9","date":"2024-02-01"}]}"#
            } else {
                r#"{"data":[]}"#
            };
            (200, body.to_string(), Duration::ZERO)
        })
        .await?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let store = WorkspaceStore::open_in_memory()?;
        let report = refresh_epss(
            &policy,
            &store,
            &format!("http://{addr}/epss"),
            &["CVE-2024-0001".to_string()],
            None,
            5,
        )
        .await?;
        assert_eq!(report.entries, 1);
        let got = store.get_epss_score("CVE-2024-0001")?.ok_or("stored")?;
        assert!((got.epss - 0.42).abs() < f64::EPSILON);
        assert!(
            !store
                .catalog_status(EPSS_CATALOG, 5, CATALOG_MAX_AGE_MS)?
                .stale
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_feed_outside_scope_is_denied_by_policy() -> TestResult {
        let addr = serve(|_, _| (200, KEV_JSON.to_string(), Duration::ZERO)).await?;
        let policy = ScopePolicy::new(vec!["127.0.0.1:9".to_string()], vec![], true);
        let store = WorkspaceStore::open_in_memory()?;
        let denied = refresh_kev(&policy, &store, &format!("http://{addr}/kev"), None, 1).await;
        assert!(matches!(
            denied,
            Err(RefreshError::Fetch(VerifyError::PolicyDenied(_)))
        ));
        assert!(store.load_kev_catalog()?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn an_empty_kev_feed_and_a_bad_cve_id_are_refused() -> TestResult {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = std::sync::Arc::clone(&seen);
        let addr = serve(move |target, _| {
            if let Ok(mut l) = log.lock() {
                l.push(target.to_string());
            }
            if target.starts_with("/kev") {
                (200, r#"{"vulnerabilities":[]}"#.to_string(), Duration::ZERO)
            } else {
                (200, r#"{"data":[]}"#.to_string(), Duration::ZERO)
            }
        })
        .await?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let store = WorkspaceStore::open_in_memory()?;
        store.replace_kev_catalog(&[], 1)?;

        let empty = refresh_kev(&policy, &store, &format!("http://{addr}/kev"), None, 2).await;
        assert!(matches!(empty, Err(RefreshError::EmptyKev)));

        let injected = refresh_epss(
            &policy,
            &store,
            &format!("http://{addr}/epss"),
            &["CVE-2024-0001&pretty=true".to_string()],
            None,
            3,
        )
        .await;
        assert!(matches!(injected, Err(RefreshError::BadCveId(_))));
        assert!(
            seen.lock()
                .map_err(|e| e.to_string())?
                .iter()
                .all(|t| !t.starts_with("/epss")),
            "no request is sent for an invalid id"
        );
        Ok(())
    }
}
