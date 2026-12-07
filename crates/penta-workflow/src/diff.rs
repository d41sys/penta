//! Delta-Driven Continuous Recon Diff Engine (Hakluke / NahamSec / Assetnote / ProjectDiscovery pattern).
//!
//! Instead of dumping static subdomains into noisy scanners, `BaselineDiffEngine` compares two
//! structured `ReconSnapshot` baselines to surface high-signal deltas:
//! - Newly discovered live hosts/subdomains
//! - HTTP status-code flips (e.g., `403 -> 200`, `404 -> 500`)
//! - JavaScript bundle hash shifts & newly introduced API endpoints (`/v3/auth/token`)
//! - Newly exposed TCP ports

use std::collections::{BTreeMap, BTreeSet};

use penta_core::{Actor, EventBus, EventKind};
use serde::{Deserialize, Serialize};
use serde_json::json;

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
pub struct ReconDeltaReport {
    pub baseline_label: String,
    pub current_label: String,
    pub new_hosts: Vec<String>,
    pub removed_hosts: Vec<String>,
    pub status_flips: Vec<StatusFlip>,
    pub new_open_ports: Vec<(String, u16)>,
    pub changed_js_bundles: Vec<JsBundleChange>,
    pub new_endpoints: Vec<(String, String)>,
}

impl ReconDeltaReport {
    #[must_use]
    pub fn total_signals(&self) -> usize {
        self.new_hosts.len()
            + self.status_flips.len()
            + self.new_open_ports.len()
            + self.changed_js_bundles.len()
            + self.new_endpoints.len()
    }

    #[must_use]
    pub fn has_high_signal_changes(&self) -> bool {
        self.total_signals() > 0
    }
}

/// Compare `baseline` vs `current` recon snapshots and emit a `BaselineDeltaDetected` event if changes exist.
#[must_use]
pub fn compute_recon_delta(
    baseline: &ReconSnapshot,
    current: &ReconSnapshot,
    bus: Option<&EventBus>,
) -> ReconDeltaReport {
    let mut new_hosts = Vec::new();
    let mut removed_hosts = Vec::new();
    let mut status_flips = Vec::new();
    let mut new_open_ports = Vec::new();
    let mut changed_js_bundles = Vec::new();
    let mut new_endpoints = Vec::new();

    for (host, cur) in &current.hosts {
        match baseline.hosts.get(host) {
            None => {
                new_hosts.push(host.clone());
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
                let prev_ports: BTreeSet<u16> = prev.open_ports.iter().copied().collect();
                for &p in &cur.open_ports {
                    if !prev_ports.contains(&p) {
                        new_open_ports.push((host.clone(), p));
                    }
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
                let prev_eps: BTreeSet<&str> = prev.endpoints.iter().map(String::as_str).collect();
                for ep in &cur.endpoints {
                    if !prev_eps.contains(ep.as_str()) {
                        new_endpoints.push((host.clone(), ep.clone()));
                    }
                }
            }
        }
    }

    for host in baseline.hosts.keys() {
        if !current.hosts.contains_key(host) {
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
        changed_js_bundles,
        new_endpoints,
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
                "status_flips": report.status_flips.len(),
                "new_open_ports": report.new_open_ports.len(),
                "changed_js_bundles": report.changed_js_bundles.len(),
                "new_endpoints": report.new_endpoints.len(),
            }),
        );
    }

    report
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
                js_bundle_hashes: BTreeMap::from([("app.js".to_string(), "hash-v1".to_string())]),
                endpoints: vec!["/api/v1/health".to_string()],
            },
        );

        let mut cur = base.clone();
        cur.label = "day-2".to_string();
        if let Some(h) = cur.hosts.get_mut("api.example.com") {
            h.status_code = 200;
            h.open_ports.push(8443);
            h.js_bundle_hashes
                .insert("app.js".to_string(), "hash-v2".to_string());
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
            vec![("api.example.com".to_string(), 8443)]
        );
        assert_eq!(diff.changed_js_bundles.len(), 1);
        assert_eq!(diff.new_endpoints.len(), 2);
        assert_eq!(bus.snapshot().len(), 1);
    }
}
