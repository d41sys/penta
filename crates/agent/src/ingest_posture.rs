//! Cloud, cluster and infrastructure-as-code posture reports (`prowler` OCSF JSON, `kube-bench`
//! JSON, `checkov` JSON) and identity-edge sources (Kubernetes RBAC, AWS IAM, BloodHound).
//!
//! Every failed check becomes one finding carrying the tool's own check id as its rule. Passed
//! checks are not findings; they are counted in the coverage ledger so a run shows what was
//! checked.

use std::collections::BTreeMap;

use domain::{
    AssetKind, AssetNode, IdentityAttackEdge, WorkspaceStore, parse_aws_iam_policy_json,
    parse_bloodhound_edges_json, parse_k8s_rbac_yaml,
};
use serde_json::{Value, json};

use crate::ingest::{
    MAX_INGEST_RECORDS, ScanFormat, ScanIngestionReport, normalize_severity,
    sanitize_untrusted_text,
};
use crate::ingest_sink::{NewFinding, Tally};

const MAX_COMPLIANCE_FRAMEWORKS: usize = 12;
const MAX_CONTROLS_PER_FRAMEWORK: usize = 8;

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// The records of a report that is either one JSON object or an array of them.
fn objects(val: &Value) -> Vec<&Value> {
    match val {
        Value::Array(items) => items.iter().filter(|v| v.is_object()).collect(),
        Value::Object(_) => vec![val],
        _ => Vec::new(),
    }
}

fn parse_json(raw: &str, what: &str) -> Result<Value, String> {
    serde_json::from_str(raw).map_err(|e| format!("Invalid {what} JSON: {e}"))
}

// ---- prowler --------------------------------------------------------------------------------

/// `compliance` maps a framework to the control ids a check satisfies:
/// `{"CIS-1.4": ["1.5"], "PCI-3.2.1": ["2.1", "8.2"]}`.
fn compliance_summary(unmapped: Option<&Value>) -> String {
    let Some(map) = unmapped
        .and_then(|u| u.get("compliance"))
        .and_then(Value::as_object)
    else {
        return String::new();
    };
    let mut parts = Vec::new();
    for (framework, controls) in map.iter().take(MAX_COMPLIANCE_FRAMEWORKS) {
        let ids: Vec<&str> = controls
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if ids.is_empty() {
            continue;
        }
        let shown = ids
            .iter()
            .take(MAX_CONTROLS_PER_FRAMEWORK)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("{framework}: {shown}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" Controls: {}.", sanitize_untrusted_text(&parts.join("; ")))
    }
}

pub(crate) fn ingest_prowler_ocsf(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val = parse_json(raw, "Prowler OCSF")?;
    if !val.is_array() && !val.is_object() {
        return Err("Invalid Prowler OCSF JSON: expected an array of findings".to_string());
    }
    let mut tally = Tally::new(store, ts, ScanFormat::ProwlerOcsf.as_str());
    // surface -> (failed, passed) per cloud account; at most one coverage row per account and
    // never more accounts than the record cap.
    let mut surfaces: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for rec in objects(&val) {
        let status = text(rec, "status_code").unwrap_or("");
        let Some(check_id) = rec
            .get("metadata")
            .and_then(|m| text(m, "event_code"))
            .map(sanitize_untrusted_text)
        else {
            continue;
        };
        let cloud = rec.get("cloud");
        let provider = sanitize_untrusted_text(
            &cloud
                .and_then(|c| text(c, "provider"))
                .unwrap_or("cloud")
                .to_ascii_lowercase(),
        );
        let account = sanitize_untrusted_text(
            cloud
                .and_then(|c| c.get("account"))
                .and_then(|a| text(a, "uid"))
                .unwrap_or("unknown-account"),
        );
        let surface = format!("prowler:{provider}:{account}");
        let counted = status.eq_ignore_ascii_case("PASS");
        if !counted && !status.eq_ignore_ascii_case("FAIL") {
            continue;
        }
        if !surfaces.contains_key(&surface) && surfaces.len() >= MAX_INGEST_RECORDS {
            continue;
        }
        let slot = surfaces.entry(surface.clone()).or_default();
        if counted {
            slot.1 += 1;
            continue;
        }
        if !tally.take_record() {
            break;
        }
        slot.0 += 1;

        let resource = rec
            .get("resources")
            .and_then(Value::as_array)
            .and_then(|a| a.first());
        let resource_uid = sanitize_untrusted_text(
            resource
                .and_then(|r| text(r, "uid").or_else(|| text(r, "name")))
                .unwrap_or("unknown-resource"),
        );
        let region = sanitize_untrusted_text(
            resource
                .and_then(|r| text(r, "region"))
                .or_else(|| cloud.and_then(|c| text(c, "region")))
                .unwrap_or(""),
        );
        let resource_type =
            sanitize_untrusted_text(resource.and_then(|r| text(r, "type")).unwrap_or(""));
        let asset_id = format!("cloud:{provider}:{account}:{resource_uid}");
        tally.asset(&AssetNode {
            id: asset_id.clone(),
            kind: AssetKind::CloudResource,
            label: resource_uid.to_string(),
            metadata: json!({
                "provider": provider,
                "account": account,
                "region": region,
                "type": resource_type,
                "source": "prowler",
            }),
        })?;

        let title = rec
            .get("finding_info")
            .and_then(|f| text(f, "title"))
            .unwrap_or(check_id.as_str());
        let title = sanitize_untrusted_text(title);
        let severity = normalize_severity(text(rec, "severity").unwrap_or("info"));
        let remediation = rec
            .get("remediation")
            .and_then(|r| text(r, "desc"))
            .map(|d| format!(" Remediation: {}", sanitize_untrusted_text(d)))
            .unwrap_or_default();
        tally.finding(&NewFinding {
            tool: "prowler",
            rule_id: check_id.clone(),
            title: format!("{check_id}: {title}"),
            severity,
            asset_id: Some(asset_id),
            location: vec![
                provider.clone(),
                account.clone(),
                region.clone(),
                resource_uid.clone(),
            ],
            summary: format!(
                "Prowler check `{check_id}` failed for `{resource_uid}` ({provider} account {account}{}).{}{remediation}",
                if region.is_empty() {
                    String::new()
                } else {
                    format!(", {region}")
                },
                compliance_summary(rec.get("unmapped")),
            ),
        })?;
    }
    for (surface, (failed, passed)) in &surfaces {
        tally.coverage("prowler", surface, "Cloud Posture", *failed, *passed)?;
    }
    tally.finish("prowler")
}

// ---- kube-bench -----------------------------------------------------------------------------

pub(crate) fn ingest_kube_bench_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val = parse_json(raw, "kube-bench")?;
    // Newer releases emit `{"Controls": [...], "Totals": {...}}`, older ones the bare array of
    // controls, and some an array of such objects.
    let mut controls: Vec<&Value> = Vec::new();
    for item in objects(&val) {
        if let Some(list) = item.get("Controls").and_then(Value::as_array) {
            controls.extend(list.iter().filter(|c| c.is_object()));
        } else if item.get("tests").is_some() {
            controls.push(item);
        }
    }
    if controls.is_empty() {
        return Err("Invalid kube-bench JSON: no `Controls` with `tests`".to_string());
    }
    let mut tally = Tally::new(store, ts, ScanFormat::KubeBenchJson.as_str());
    'controls: for control in controls {
        let node_type = sanitize_untrusted_text(text(control, "node_type").unwrap_or("node"));
        let benchmark =
            sanitize_untrusted_text(text(control, "version").unwrap_or("unknown-benchmark"));
        let asset_id = format!("kube-bench:{node_type}:{benchmark}");
        tally.asset(&AssetNode {
            id: asset_id.clone(),
            kind: AssetKind::ClusterWorkload,
            label: format!("Kubernetes {node_type} node ({benchmark})"),
            metadata: json!({
                "node_type": node_type,
                "benchmark": benchmark,
                "section": sanitize_untrusted_text(text(control, "text").unwrap_or("")),
                "source": "kube-bench",
            }),
        })?;
        let (mut failed, mut passed) = (0usize, 0usize);
        for section in control
            .get("tests")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for result in section
                .get("results")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let status = text(result, "status").unwrap_or("").to_ascii_uppercase();
                let scored = result
                    .get("scored")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let (severity, manual) = match status.as_str() {
                    "PASS" => {
                        passed += 1;
                        continue;
                    }
                    "FAIL" if scored => ("high", false),
                    "FAIL" => ("medium", false),
                    // A WARN is a check the benchmark leaves to a person.
                    "WARN" => ("low", true),
                    _ => continue,
                };
                if !tally.take_record() {
                    break 'controls;
                }
                failed += 1;
                let number =
                    sanitize_untrusted_text(text(result, "test_number").unwrap_or("unnumbered"));
                let number = number.as_str();
                let desc = text(result, "test_desc").unwrap_or(number);
                let remediation = text(result, "remediation")
                    .map(|r| format!(" Remediation: {}", sanitize_untrusted_text(r)))
                    .unwrap_or_default();
                tally.finding(&NewFinding {
                    tool: "kube-bench",
                    rule_id: number.to_string(),
                    title: format!(
                        "{number} {}{}",
                        sanitize_untrusted_text(desc),
                        if manual { " [manual check]" } else { "" }
                    ),
                    severity,
                    asset_id: Some(asset_id.clone()),
                    location: vec![node_type.clone(), benchmark.clone()],
                    summary: format!(
                        "kube-bench {} control `{number}` of `{benchmark}` on a {node_type} node {}.{remediation}",
                        if manual { "manual" } else { "automated" },
                        if manual {
                            "needs a manual review"
                        } else {
                            "failed"
                        },
                    ),
                })?;
            }
        }
        tally.coverage(
            "kube-bench",
            &format!("{node_type} ({benchmark})"),
            "Cluster Posture",
            failed,
            passed,
        )?;
    }
    tally.finish("kube-bench")
}

// ---- checkov --------------------------------------------------------------------------------

pub(crate) fn ingest_checkov_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let val = parse_json(raw, "Checkov")?;
    let reports: Vec<&Value> = objects(&val)
        .into_iter()
        .filter(|r| r.get("results").is_some_and(Value::is_object))
        .collect();
    if reports.is_empty() {
        return Err("Invalid Checkov JSON: expected objects with `results`".to_string());
    }
    let mut tally = Tally::new(store, ts, ScanFormat::CheckovJson.as_str());
    'reports: for report in reports {
        let check_type = sanitize_untrusted_text(text(report, "check_type").unwrap_or("iac"));
        let results = &report["results"];
        let failed_checks = results
            .get("failed_checks")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        // `--quiet` leaves passed checks out of the list; the summary still counts them.
        let passed = results
            .get("passed_checks")
            .and_then(Value::as_array)
            .map(Vec::len)
            .or_else(|| {
                report
                    .get("summary")
                    .and_then(|s| s.get("passed"))
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
            })
            .unwrap_or(0);
        let mut failed = 0usize;
        for check in failed_checks {
            if !tally.take_record() {
                break 'reports;
            }
            let Some(check_id) = text(check, "check_id").map(sanitize_untrusted_text) else {
                continue;
            };
            let check_id = check_id.as_str();
            failed += 1;
            let file = sanitize_untrusted_text(text(check, "file_path").unwrap_or("unknown-file"));
            let resource = sanitize_untrusted_text(text(check, "resource").unwrap_or(""));
            let range = check
                .get("file_line_range")
                .and_then(Value::as_array)
                .map(|r| r.iter().filter_map(Value::as_u64).collect::<Vec<_>>())
                .unwrap_or_default();
            let line = range.first().map(u64::to_string).unwrap_or_default();
            let asset_id = format!("checkov-file:{file}");
            tally.asset(&AssetNode {
                id: asset_id.clone(),
                kind: AssetKind::Repository,
                label: file.clone(),
                metadata: json!({ "check_type": check_type, "source": "checkov" }),
            })?;
            // Unlicensed runs leave severity null; a failed check is at least a medium.
            let severity = normalize_severity(text(check, "severity").unwrap_or("medium"));
            let name = text(check, "check_name").unwrap_or(check_id);
            let guideline = text(check, "guideline")
                .map(|g| format!(" Guideline: {}", sanitize_untrusted_text(g)))
                .unwrap_or_default();
            let benchmarks = check
                .get("benchmarks")
                .filter(|b| !b.is_null())
                .map(|b| format!(" Benchmarks: {}.", sanitize_untrusted_text(&b.to_string())))
                .unwrap_or_default();
            let lines = match (range.first(), range.get(1)) {
                (Some(a), Some(b)) if a != b => format!("lines {a}-{b}"),
                (Some(a), _) => format!("line {a}"),
                _ => "unknown line".to_string(),
            };
            tally.finding(&NewFinding {
                tool: "checkov",
                rule_id: check_id.to_string(),
                title: format!("{check_id}: {}", sanitize_untrusted_text(name)),
                severity,
                asset_id: Some(asset_id),
                location: vec![file.clone(), resource.clone(), line],
                summary: format!(
                    "Checkov {check_type} check `{check_id}` failed for `{resource}` in `{file}` ({lines}).{benchmarks}{guideline}"
                ),
            })?;
        }
        tally.coverage(
            "checkov",
            &format!("checkov:{check_type}"),
            "Infrastructure as Code Posture",
            failed,
            passed,
        )?;
    }
    tally.finish("checkov")
}

// ---- identity edges -------------------------------------------------------------------------

/// Persist parsed identity edges: both ends as assets, then the edge, so `load_asset_graph`
/// finds them for the assume-breach path search.
fn store_identity_edges(
    edges: &[IdentityAttackEdge],
    store: &WorkspaceStore,
    ts: i64,
    format: &'static str,
    tool: &str,
) -> Result<ScanIngestionReport, String> {
    let mut tally = Tally::new(store, ts, format);
    for edge in edges {
        if !tally.take_record() {
            break;
        }
        for (id, kind, label) in [
            (&edge.source_id, edge.source_kind, &edge.source_label),
            (&edge.target_id, edge.target_kind, &edge.target_label),
        ] {
            tally.asset(&AssetNode {
                id: sanitize_untrusted_text(id),
                kind,
                label: sanitize_untrusted_text(label),
                metadata: json!({ "plane": "cross_plane_identity", "source": tool }),
            })?;
        }
        tally.edge(
            &sanitize_untrusted_text(&edge.source_id),
            &sanitize_untrusted_text(&edge.target_id),
            &sanitize_untrusted_text(&edge.relation),
        )?;
    }
    tally.finish(tool)
}

pub(crate) fn ingest_k8s_rbac_yaml(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let edges = parse_k8s_rbac_yaml(raw);
    if edges.is_empty() {
        return Err(
            "no RBAC bindings, roles or service accounts with escalation edges".to_string(),
        );
    }
    store_identity_edges(
        &edges,
        store,
        ts,
        ScanFormat::K8sRbacYaml.as_str(),
        "k8s-rbac",
    )
}

pub(crate) fn ingest_bloodhound_json(
    raw: &str,
    store: &WorkspaceStore,
    ts: i64,
) -> Result<ScanIngestionReport, String> {
    let edges = parse_bloodhound_edges_json(raw);
    if edges.is_empty() {
        return Err("no exploitable BloodHound edges found".to_string());
    }
    store_identity_edges(
        &edges,
        store,
        ts,
        ScanFormat::BloodhoundJson.as_str(),
        "bloodhound",
    )
}

/// Ingest an AWS IAM policy document attached to `principal_id` (an asset id such as
/// `iam:role/app-worker`; the policy itself does not say whom it belongs to).
pub fn ingest_aws_iam_policy(
    principal_id: &str,
    policy_json: &str,
    store: &WorkspaceStore,
) -> Result<ScanIngestionReport, String> {
    if principal_id.trim().is_empty() {
        return Err("an IAM policy needs the principal it is attached to".to_string());
    }
    if policy_json.len() > crate::ingest::MAX_INGEST_BYTES {
        return Err("IAM policy exceeds the maximum ingest size".to_string());
    }
    let edges = parse_aws_iam_policy_json(principal_id.trim(), policy_json);
    if edges.is_empty() {
        return Err("no privilege-escalation or secret-access edges in the policy".to_string());
    }
    store_identity_edges(
        &edges,
        store,
        crate::ingest::now_ms(),
        "aws_iam_policy",
        "aws-iam",
    )
}
