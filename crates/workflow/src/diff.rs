//! Delta-Driven Continuous Recon Diff Engine (Hakluke / NahamSec / Assetnote / ProjectDiscovery pattern).
//!
//! Instead of dumping static subdomains into noisy scanners, `BaselineDiffEngine` compares two
//! structured `ReconSnapshot` baselines to surface high-signal deltas:
//! - Newly discovered & removed hosts/subdomains
//! - HTTP status-code flips (e.g., `403 -> 200`, `404 -> 500`)
//! - JavaScript bundle BLAKE3 hash shifts, removals & newly introduced/removed API endpoints
//! - Newly exposed & closed TCP ports, plus technology stack shifts

use std::collections::{BTreeMap, BTreeSet};

use domain::{Actor, EventBus, EventKind};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Compute a deterministic BLAKE3 hex digest for a JavaScript bundle body.
#[must_use]
pub fn hash_js_bundle(body: &[u8]) -> String {
    blake3::hash(body).to_hex().to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostObservation {
    pub host: String,
    pub status_code: u16,
    #[serde(default)]
    pub open_ports: Vec<u16>,
    #[serde(default)]
    pub tech: Vec<String>,
    /// Map of JS bundle URL/path -> BLAKE3 content hash.
    #[serde(default)]
    pub js_bundle_hashes: BTreeMap<String, String>,
    /// Extracted API paths/endpoints from JS bundles or crawling.
    #[serde(default)]
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconSnapshot {
    pub label: String,
    pub captured_at_ms: u64,
    pub hosts: BTreeMap<String, HostObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusFlip {
    pub host: String,
    pub previous_status: u16,
    pub current_status: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsBundleChange {
    pub host: String,
    pub bundle_path: String,
    pub previous_hash: Option<String>,
    pub current_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TechChange {
    pub host: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconDeltaReport {
    pub baseline_label: String,
    pub current_label: String,
    pub new_hosts: Vec<String>,
    pub removed_hosts: Vec<String>,
    pub status_flips: Vec<StatusFlip>,
    pub new_open_ports: Vec<(String, u16)>,
    #[serde(default)]
    pub closed_ports: Vec<(String, u16)>,
    pub changed_js_bundles: Vec<JsBundleChange>,
    #[serde(default)]
    pub removed_js_bundles: Vec<(String, String)>,
    pub new_endpoints: Vec<(String, String)>,
    #[serde(default)]
    pub removed_endpoints: Vec<(String, String)>,
    #[serde(default)]
    pub tech_changes: Vec<TechChange>,
}

impl ReconDeltaReport {
    #[must_use]
    pub fn total_signals(&self) -> usize {
        self.new_hosts.len()
            + self.removed_hosts.len()
            + self.status_flips.len()
            + self.new_open_ports.len()
            + self.closed_ports.len()
            + self.changed_js_bundles.len()
            + self.removed_js_bundles.len()
            + self.new_endpoints.len()
            + self.removed_endpoints.len()
            + self.tech_changes.len()
    }

    #[must_use]
    pub fn has_high_signal_changes(&self) -> bool {
        self.total_signals() > 0
    }
}

struct NormalizedHost {
    status_code: u16,
    open_ports: BTreeSet<u16>,
    tech: BTreeSet<String>,
    js_bundle_hashes: BTreeMap<String, String>,
    endpoints: BTreeSet<String>,
}

fn normalize_host_key(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_snapshot(snapshot: &ReconSnapshot) -> BTreeMap<String, NormalizedHost> {
    let mut map: BTreeMap<String, NormalizedHost> = BTreeMap::new();
    for (raw_key, obs) in &snapshot.hosts {
        let key = normalize_host_key(if raw_key.trim().is_empty() {
            &obs.host
        } else {
            raw_key
        });
        if key.is_empty() {
            continue;
        }
        let entry = map.entry(key).or_insert_with(|| NormalizedHost {
            status_code: obs.status_code,
            open_ports: BTreeSet::new(),
            tech: BTreeSet::new(),
            js_bundle_hashes: BTreeMap::new(),
            endpoints: BTreeSet::new(),
        });
        entry.status_code = obs.status_code;
        for &p in &obs.open_ports {
            entry.open_ports.insert(p);
        }
        for t in &obs.tech {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                entry.tech.insert(trimmed.to_string());
            }
        }
        for (bundle, hash) in &obs.js_bundle_hashes {
            let b = bundle.trim();
            if !b.is_empty() {
                entry.js_bundle_hashes.insert(b.to_string(), hash.clone());
            }
        }
        for ep in &obs.endpoints {
            let trimmed = ep.trim();
            if !trimmed.is_empty() {
                entry.endpoints.insert(trimmed.to_string());
            }
        }
    }
    map
}

/// Compare `baseline` vs `current` recon snapshots and emit a `BaselineDeltaDetected` event if changes exist.
#[must_use]
pub fn compute_recon_delta(
    baseline: &ReconSnapshot,
    current: &ReconSnapshot,
    bus: Option<&EventBus>,
) -> ReconDeltaReport {
    let base_hosts = normalize_snapshot(baseline);
    let cur_hosts = normalize_snapshot(current);

    let mut new_hosts = Vec::new();
    let mut removed_hosts = Vec::new();
    let mut status_flips = Vec::new();
    let mut new_open_ports = Vec::new();
    let mut closed_ports = Vec::new();
    let mut changed_js_bundles = Vec::new();
    let mut removed_js_bundles = Vec::new();
    let mut new_endpoints = Vec::new();
    let mut removed_endpoints = Vec::new();
    let mut tech_changes = Vec::new();

    for (host, cur) in &cur_hosts {
        match base_hosts.get(host) {
            None => {
                new_hosts.push(host.clone());
                for &p in &cur.open_ports {
                    new_open_ports.push((host.clone(), p));
                }
                for ep in &cur.endpoints {
                    new_endpoints.push((host.clone(), ep.clone()));
                }
                for (bundle, hash) in &cur.js_bundle_hashes {
                    changed_js_bundles.push(JsBundleChange {
                        host: host.clone(),
                        bundle_path: bundle.clone(),
                        previous_hash: None,
                        current_hash: hash.clone(),
                    });
                }
            }
            Some(prev) => {
                if prev.status_code != cur.status_code {
                    status_flips.push(StatusFlip {
                        host: host.clone(),
                        previous_status: prev.status_code,
                        current_status: cur.status_code,
                    });
                }
                for &p in cur.open_ports.difference(&prev.open_ports) {
                    new_open_ports.push((host.clone(), p));
                }
                for &p in prev.open_ports.difference(&cur.open_ports) {
                    closed_ports.push((host.clone(), p));
                }
                for (bundle, cur_hash) in &cur.js_bundle_hashes {
                    let prev_hash = prev.js_bundle_hashes.get(bundle);
                    if prev_hash != Some(cur_hash) {
                        changed_js_bundles.push(JsBundleChange {
                            host: host.clone(),
                            bundle_path: bundle.clone(),
                            previous_hash: prev_hash.cloned(),
                            current_hash: cur_hash.clone(),
                        });
                    }
                }
                for bundle in prev.js_bundle_hashes.keys() {
                    if !cur.js_bundle_hashes.contains_key(bundle) {
                        removed_js_bundles.push((host.clone(), bundle.clone()));
                    }
                }
                for ep in cur.endpoints.difference(&prev.endpoints) {
                    new_endpoints.push((host.clone(), ep.clone()));
                }
                for ep in prev.endpoints.difference(&cur.endpoints) {
                    removed_endpoints.push((host.clone(), ep.clone()));
                }
                let added_tech: Vec<String> = cur.tech.difference(&prev.tech).cloned().collect();
                let removed_tech: Vec<String> = prev.tech.difference(&cur.tech).cloned().collect();
                if !added_tech.is_empty() || !removed_tech.is_empty() {
                    tech_changes.push(TechChange {
                        host: host.clone(),
                        added: added_tech,
                        removed: removed_tech,
                    });
                }
            }
        }
    }

    for host in base_hosts.keys() {
        if !cur_hosts.contains_key(host) {
            removed_hosts.push(host.clone());
        }
    }

    let report = ReconDeltaReport {
        baseline_label: baseline.label.clone(),
        current_label: current.label.clone(),
        new_hosts,
        removed_hosts,
        status_flips,
        new_open_ports,
        closed_ports,
        changed_js_bundles,
        removed_js_bundles,
        new_endpoints,
        removed_endpoints,
        tech_changes,
    };

    if report.has_high_signal_changes()
        && let Some(bus) = bus
    {
        bus.publish_with_payload(
            Actor::System,
            EventKind::BaselineDeltaDetected,
            format!(
                "Recon delta detected {} signal(s) between '{}' and '{}'",
                report.total_signals(),
                report.baseline_label,
                report.current_label
            ),
            json!({
                "new_hosts": report.new_hosts.len(),
                "removed_hosts": report.removed_hosts.len(),
                "status_flips": report.status_flips.len(),
                "new_open_ports": report.new_open_ports.len(),
                "closed_ports": report.closed_ports.len(),
                "changed_js_bundles": report.changed_js_bundles.len(),
                "removed_js_bundles": report.removed_js_bundles.len(),
                "new_endpoints": report.new_endpoints.len(),
                "removed_endpoints": report.removed_endpoints.len(),
                "tech_changes": report.tech_changes.len(),
            }),
        );
    }

    report
}

/// Most distinct request paths kept per host in a snapshot.
const MAX_SNAPSHOT_ENDPOINTS_PER_HOST: usize = 500;
/// Most recent exchanges a snapshot is built from.
const MAX_SNAPSHOT_EXCHANGES: usize = 10_000;

/// A recon snapshot of what the workspace recorded: per host, the latest response status, the
/// distinct request paths, the script bundles (a `.js` path with its response body hash) and the
/// technologies the responses named (`Server`, `X-Powered-By`).
///
/// # Errors
/// Returns the store error when the traffic cannot be read.
pub fn snapshot_from_store(
    store: &domain::WorkspaceStore,
    label: &str,
    captured_at_ms: u64,
) -> Result<ReconSnapshot, domain::StoreError> {
    let mut exchanges = store.list_traffic(MAX_SNAPSHOT_EXCHANGES)?;
    // `list_traffic` is newest first; walk oldest first so the last status wins.
    exchanges.reverse();
    let mut hosts: BTreeMap<String, HostObservation> = BTreeMap::new();
    for ex in exchanges {
        if ex.host.is_empty() {
            continue;
        }
        let obs = hosts
            .entry(ex.host.clone())
            .or_insert_with(|| HostObservation {
                host: ex.host.clone(),
                status_code: 0,
                open_ports: Vec::new(),
                tech: Vec::new(),
                js_bundle_hashes: BTreeMap::new(),
                endpoints: Vec::new(),
            });
        if ex.status_code != 0 {
            obs.status_code = ex.status_code;
        }
        let path = ex.path.split('?').next().unwrap_or(&ex.path).to_string();
        if obs.endpoints.len() < MAX_SNAPSHOT_ENDPOINTS_PER_HOST && !obs.endpoints.contains(&path) {
            obs.endpoints.push(path.clone());
        }
        if path.ends_with(".js")
            && let Some(hash) = &ex.response_blob_hash
        {
            obs.js_bundle_hashes.insert(path, hash.clone());
        }
        if let Ok(headers) = serde_json::from_str::<domain::HeaderList>(&ex.response_headers_json) {
            for name in ["server", "x-powered-by"] {
                if let Some(value) = headers.get(name) {
                    let value = value.trim().to_string();
                    if !value.is_empty() && !obs.tech.contains(&value) {
                        obs.tech.push(value);
                    }
                }
            }
        }
    }
    for obs in hosts.values_mut() {
        obs.endpoints.sort();
        obs.tech.sort();
    }
    Ok(ReconSnapshot {
        label: label.to_string(),
        captured_at_ms,
        hosts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_status_flips_new_hosts_and_js_endpoint_diffs() {
        let mut base = ReconSnapshot {
            label: "day-1".to_string(),
            captured_at_ms: 1000,
            hosts: BTreeMap::new(),
        };
        base.hosts.insert(
            "api.example.com".to_string(),
            HostObservation {
                host: "api.example.com".to_string(),
                status_code: 403,
                open_ports: vec![443],
                tech: vec!["nginx".to_string()],
                js_bundle_hashes: BTreeMap::from([(
                    "app.js".to_string(),
                    hash_js_bundle(b"console.log('v1')"),
                )]),
                endpoints: vec!["/api/v1/health".to_string()],
            },
        );

        let mut cur = base.clone();
        cur.label = "day-2".to_string();
        if let Some(h) = cur.hosts.get_mut("api.example.com") {
            h.status_code = 200;
            h.open_ports.push(8443);
            h.js_bundle_hashes
                .insert("app.js".to_string(), hash_js_bundle(b"console.log('v2')"));
            h.endpoints.push("/api/v3/auth/token".to_string());
        }
        cur.hosts.insert(
            "staging-02.example.com".to_string(),
            HostObservation {
                host: "staging-02.example.com".to_string(),
                status_code: 200,
                open_ports: vec![443],
                tech: vec!["express".to_string()],
                js_bundle_hashes: BTreeMap::new(),
                endpoints: vec!["/swagger.json".to_string()],
            },
        );

        let bus = EventBus::new();
        let diff = compute_recon_delta(&base, &cur, Some(&bus));
        assert_eq!(diff.new_hosts, vec!["staging-02.example.com"]);
        assert_eq!(diff.status_flips.len(), 1);
        assert_eq!(diff.status_flips[0].previous_status, 403);
        assert_eq!(diff.status_flips[0].current_status, 200);
        assert_eq!(
            diff.new_open_ports,
            vec![
                ("api.example.com".to_string(), 8443),
                ("staging-02.example.com".to_string(), 443),
            ]
        );
        assert_eq!(diff.changed_js_bundles.len(), 1);
        assert_eq!(diff.new_endpoints.len(), 2);
        assert_eq!(bus.snapshot().len(), 1);
    }

    #[test]
    fn tracks_removed_hosts_closed_ports_tech_changes_removals_and_deduplicates() {
        let h1 = hash_js_bundle(b"bundle-v1");
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, hash_js_bundle(b"bundle-v2"));

        let base = ReconSnapshot {
            label: "base".to_string(),
            captured_at_ms: 1000,
            hosts: BTreeMap::from([
                (
                    "API.Example.COM.".to_string(),
                    HostObservation {
                        host: "API.Example.COM.".to_string(),
                        status_code: 200,
                        open_ports: vec![80, 443, 443, 8080],
                        tech: vec!["nginx".to_string(), "nginx".to_string(), "php".to_string()],
                        js_bundle_hashes: BTreeMap::from([
                            ("main.js".to_string(), h1.clone()),
                            ("legacy.js".to_string(), hash_js_bundle(b"old")),
                        ]),
                        endpoints: vec![
                            "/api/v1".to_string(),
                            "/api/v1".to_string(),
                            "/api/legacy".to_string(),
                        ],
                    },
                ),
                (
                    "retired.example.com".to_string(),
                    HostObservation {
                        host: "retired.example.com".to_string(),
                        status_code: 200,
                        open_ports: vec![443],
                        tech: Vec::new(),
                        js_bundle_hashes: BTreeMap::new(),
                        endpoints: Vec::new(),
                    },
                ),
            ]),
        };

        let cur = ReconSnapshot {
            label: "cur".to_string(),
            captured_at_ms: 2000,
            hosts: BTreeMap::from([(
                "api.example.com".to_string(),
                HostObservation {
                    host: "api.example.com".to_string(),
                    status_code: 200,
                    open_ports: vec![443, 443],
                    tech: vec!["nginx".to_string(), "graphql".to_string()],
                    js_bundle_hashes: BTreeMap::from([("main.js".to_string(), h1)]),
                    endpoints: vec!["/api/v1".to_string()],
                },
            )]),
        };

        let bus = EventBus::new();
        let diff = compute_recon_delta(&base, &cur, Some(&bus));
        assert_eq!(diff.removed_hosts, vec!["retired.example.com"]);
        assert_eq!(
            diff.closed_ports,
            vec![
                ("api.example.com".to_string(), 80),
                ("api.example.com".to_string(), 8080),
            ]
        );
        assert_eq!(
            diff.removed_js_bundles,
            vec![("api.example.com".to_string(), "legacy.js".to_string())]
        );
        assert_eq!(
            diff.removed_endpoints,
            vec![("api.example.com".to_string(), "/api/legacy".to_string())]
        );
        assert_eq!(
            diff.tech_changes,
            vec![TechChange {
                host: "api.example.com".to_string(),
                added: vec!["graphql".to_string()],
                removed: vec!["php".to_string()],
            }]
        );
        assert!(diff.has_high_signal_changes());
        assert_eq!(diff.total_signals(), 6);
        let events = bus.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].payload["removed_hosts"], json!(1));
        assert_eq!(events[0].payload["closed_ports"], json!(2));
        assert_eq!(events[0].payload["tech_changes"], json!(1));
    }

    #[test]
    fn identical_snapshots_produce_zero_delta_and_emit_no_event() {
        let snap = ReconSnapshot {
            label: "same".to_string(),
            captured_at_ms: 1000,
            hosts: BTreeMap::from([(
                "Api.Example.Com".to_string(),
                HostObservation {
                    host: "Api.Example.Com".to_string(),
                    status_code: 200,
                    open_ports: vec![443, 443],
                    tech: vec!["nginx".to_string()],
                    js_bundle_hashes: BTreeMap::from([(
                        "app.js".to_string(),
                        hash_js_bundle(b"a"),
                    )]),
                    endpoints: vec!["/health".to_string(), "/health".to_string()],
                },
            )]),
        };
        let mut snap2 = snap.clone();
        snap2.label = "same-2".to_string();
        let bus = EventBus::new();
        let diff = compute_recon_delta(&snap, &snap2, Some(&bus));
        assert_eq!(diff.total_signals(), 0);
        assert!(!diff.has_high_signal_changes());
        assert!(bus.snapshot().is_empty());
    }
}
