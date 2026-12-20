//! Vulnerability Exploitability eXchange: what is known about whether a vulnerable package is
//! exploitable *here*, as OpenVEX 0.2 JSON.
//!
//! Written from Penta's own evidence and nothing else:
//! - `affected` only for a finding the proof gate marked exploited (a reproduction exists);
//! - `not_affected` only for a finding refuted (the refuting review is recorded and its reason
//!   becomes the impact statement);
//! - `fixed` for a package the distro or the lockfile has past the fix;
//! - `under_investigation` for everything else. A scanner's version match alone never says
//!   `affected`.
//!
//! Read back, a document sets the findings it names to what its author decided.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::sbom::component_of;
use super::{rfc3339_utc, uuid_from};
use crate::graph::AssetNode;
use crate::store::{FindingLane, StoreError, WorkspaceStore};

const CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";
/// Most statements one document is read with.
pub const MAX_VEX_STATEMENTS: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VexStatus {
    NotAffected,
    Affected,
    Fixed,
    UnderInvestigation,
}

impl VexStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAffected => "not_affected",
            Self::Affected => "affected",
            Self::Fixed => "fixed",
            Self::UnderInvestigation => "under_investigation",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "not_affected" => Some(Self::NotAffected),
            "affected" => Some(Self::Affected),
            "fixed" => Some(Self::Fixed),
            "under_investigation" => Some(Self::UnderInvestigation),
            _ => None,
        }
    }
}

/// The justifications OpenVEX defines for `not_affected`.
pub const JUSTIFICATIONS: [&str; 5] = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VexStatement {
    /// The vulnerability id (`CVE-…`, `GHSA-…`).
    pub vulnerability: String,
    pub aliases: Vec<String>,
    /// Package URLs the statement is about; empty means every product the document names.
    pub products: Vec<String>,
    pub status: VexStatus,
    pub justification: Option<String>,
    pub impact_statement: Option<String>,
    pub action_statement: Option<String>,
}

/// The statements Penta's evidence supports for the package findings in `store`.
pub fn statements_from_store(store: &WorkspaceStore) -> Result<Vec<VexStatement>, StoreError> {
    let findings = store.list_findings()?;
    let lanes: BTreeMap<String, FindingLane> = store
        .list_finding_lifecycles()?
        .into_iter()
        .map(|l| (l.finding_id, l.lane))
        .collect();
    // Newest review first.
    let mut latest_review: BTreeMap<String, (crate::store::RefuteVerdict, String)> =
        BTreeMap::new();
    for r in store.list_refutations(None)? {
        latest_review
            .entry(r.finding_id)
            .or_insert((r.verdict, r.reason));
    }
    let nodes: BTreeMap<String, AssetNode> = store
        .load_asset_graph()?
        .export_snapshot()
        .nodes
        .into_iter()
        .map(|n| (n.id.clone(), n))
        .collect();
    let mut out: BTreeMap<(String, String), VexStatement> = BTreeMap::new();
    for f in findings {
        let Some(component) = f
            .asset_id
            .as_ref()
            .and_then(|id| nodes.get(id))
            .and_then(component_of)
        else {
            continue;
        };
        let Some(purl) = component.purl else { continue };
        let lane = lanes.get(&f.id).copied().unwrap_or_default();
        let review = latest_review.get(&f.id);
        let fix = super::fix_version(&f.summary).flatten();
        let mut st = VexStatement {
            vulnerability: f.vuln_class.clone(),
            aliases: Vec::new(),
            products: vec![purl.clone()],
            status: VexStatus::UnderInvestigation,
            justification: None,
            impact_statement: None,
            action_statement: None,
        };
        if lane == FindingLane::Exploited {
            st.status = VexStatus::Affected;
            st.action_statement = Some(fix.map_or_else(
                || {
                    "No fixed version is available; apply a mitigation or remove the package."
                        .to_string()
                },
                |v| format!("Upgrade {} to {v} or later.", component.name),
            ));
        } else if lane == FindingLane::Refuted
            || review.is_some_and(|(v, _)| *v == crate::store::RefuteVerdict::Refute)
        {
            st.status = VexStatus::NotAffected;
            // A failed reproduction does not show the code is out of the execute path, so no
            // justification is claimed; the impact statement says what was observed.
            st.impact_statement = Some(
                review
                    .map(|(_, reason)| reason.chars().take(500).collect::<String>())
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| {
                        "A reproduction attempt showed the flaw is not exploitable here."
                            .to_string()
                    }),
            );
        } else if f.summary.contains("patched-by-backport") || f.status == "fixed" {
            st.status = VexStatus::Fixed;
        }
        out.entry((f.vuln_class, purl)).or_insert(st);
    }
    Ok(out.into_values().collect())
}

/// An OpenVEX 0.2 document.
#[must_use]
pub fn build_openvex(statements: &[VexStatement], author: &str, created_unix: i64) -> Value {
    let rendered: Vec<Value> = statements
        .iter()
        .map(|s| {
            let mut v = json!({
                "vulnerability": { "name": s.vulnerability },
                "products": s.products.iter().map(|p| json!({ "@id": p })).collect::<Vec<_>>(),
                "status": s.status.as_str(),
            });
            if !s.aliases.is_empty() {
                v["vulnerability"]["aliases"] = json!(s.aliases);
            }
            if let Some(j) = &s.justification {
                v["justification"] = json!(j);
            }
            if let Some(i) = &s.impact_statement {
                v["impact_statement"] = json!(i);
            }
            if let Some(a) = &s.action_statement {
                v["action_statement"] = json!(a);
            }
            v
        })
        .collect();
    let seed = serde_json::to_vec(&rendered).unwrap_or_default();
    json!({
        "@context": CONTEXT,
        "@id": format!("https://openvex.dev/docs/penta/vex-{}", uuid_from(&seed)),
        "author": author,
        "timestamp": rfc3339_utc(created_unix),
        "version": 1,
        "tooling": "penta",
        "statements": rendered,
    })
}

/// The statements of an OpenVEX document.
pub fn parse_openvex(raw: &str) -> Result<Vec<VexStatement>, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid OpenVEX JSON: {e}"))?;
    let context = v.get("@context").and_then(Value::as_str).unwrap_or("");
    if !context.starts_with("https://openvex.dev/ns") {
        return Err("Invalid OpenVEX JSON: `@context` is not an OpenVEX namespace".to_string());
    }
    let statements = v
        .get("statements")
        .and_then(Value::as_array)
        .ok_or("Invalid OpenVEX JSON: missing `statements`")?;
    let mut out = Vec::new();
    for s in statements.iter().take(MAX_VEX_STATEMENTS) {
        let vuln = s.get("vulnerability");
        let name = vuln
            .and_then(|v| v.get("name").and_then(Value::as_str).or_else(|| v.as_str()))
            .map(str::trim)
            .filter(|n| !n.is_empty());
        let status = s
            .get("status")
            .and_then(Value::as_str)
            .and_then(VexStatus::parse);
        let (Some(name), Some(status)) = (name, status) else {
            continue;
        };
        let text = |key: &str| {
            s.get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string)
        };
        let products = s
            .get("products")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|p| {
                p.get("@id")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        p.get("identifiers")
                            .and_then(|i| i.get("purl"))
                            .and_then(Value::as_str)
                    })
                    .or_else(|| p.as_str())
            })
            .map(str::to_string)
            .collect();
        out.push(VexStatement {
            vulnerability: name.to_string(),
            aliases: vuln
                .and_then(|v| v.get("aliases"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            products,
            status,
            justification: text("justification"),
            impact_statement: text("impact_statement"),
            action_statement: text("action_statement"),
        });
    }
    Ok(out)
}

/// A package URL without its qualifiers and subpath.
fn bare_purl(purl: &str) -> &str {
    purl.split(['?', '#']).next().unwrap_or(purl)
}

/// Whether a statement's `product` names the package `purl` (a product without a version
/// names every version).
#[must_use]
pub fn product_matches(product: &str, purl: &str) -> bool {
    let (product, purl) = (bare_purl(product), bare_purl(purl));
    if product == purl {
        return true;
    }
    let unversioned = !product
        .rsplit('/')
        .next()
        .is_some_and(|last| last.contains('@'));
    unversioned
        && purl
            .rsplit_once('@')
            .is_some_and(|(base, _)| base == product)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VexApplyReport {
    pub statements: usize,
    /// Findings whose status a statement changed or annotated.
    pub findings_updated: usize,
    /// Statements that named no finding in the workspace.
    pub unmatched: usize,
}

/// Apply `statements` to the findings in `store`: `not_affected` marks a matching finding a
/// false positive, `fixed` marks it fixed, and every status leaves a note with the author's
/// justification. The finding stays in the ledger; nothing is deleted.
pub fn apply_statements(
    store: &WorkspaceStore,
    statements: &[VexStatement],
) -> Result<VexApplyReport, StoreError> {
    let findings = store.list_findings()?;
    let nodes: BTreeMap<String, AssetNode> = store
        .load_asset_graph()?
        .export_snapshot()
        .nodes
        .into_iter()
        .map(|n| (n.id.clone(), n))
        .collect();
    let purl_of = |asset: &Option<String>| -> Option<String> {
        asset
            .as_ref()
            .and_then(|id| nodes.get(id))
            .and_then(component_of)
            .and_then(|c| c.purl)
    };
    let mut report = VexApplyReport {
        statements: statements.len(),
        ..VexApplyReport::default()
    };
    let mut touched: BTreeSet<String> = BTreeSet::new();
    for st in statements {
        let ids: BTreeSet<&str> = std::iter::once(st.vulnerability.as_str())
            .chain(st.aliases.iter().map(String::as_str))
            .collect();
        let mut matched = false;
        for f in findings
            .iter()
            .filter(|f| ids.contains(f.vuln_class.as_str()))
        {
            if !st.products.is_empty() {
                let Some(purl) = purl_of(&f.asset_id) else {
                    continue;
                };
                if !st.products.iter().any(|p| product_matches(p, &purl)) {
                    continue;
                }
            }
            matched = true;
            let new_status = match st.status {
                VexStatus::NotAffected => Some("false_positive"),
                VexStatus::Fixed => Some("fixed"),
                VexStatus::Affected | VexStatus::UnderInvestigation => None,
            };
            if let Some(status) = new_status {
                let mut updated = f.clone();
                updated.status = status.to_string();
                store.upsert_finding(&updated)?;
            }
            let detail = [
                &st.justification,
                &st.impact_statement,
                &st.action_statement,
            ]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("; ");
            let note = format!(
                "VEX {}{}{}",
                st.status.as_str(),
                if detail.is_empty() { "" } else { ": " },
                detail
            );
            let triage = match st.status {
                VexStatus::NotAffected => "false_positive",
                VexStatus::Fixed => "fixed",
                VexStatus::Affected => "confirmed",
                VexStatus::UnderInvestigation => "needs_review",
            };
            store.update_finding_triage_preserving_fingerprint(&f.id, triage, None, Some(&note))?;
            touched.insert(f.id.clone());
        }
        if !matched {
            report.unmatched += 1;
        }
    }
    report.findings_updated = touched.len();
    Ok(report)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn product_without_a_version_names_every_version() {
        assert!(product_matches(
            "pkg:npm/lodash@4.17.15",
            "pkg:npm/lodash@4.17.15?x=y"
        ));
        assert!(product_matches("pkg:npm/lodash", "pkg:npm/lodash@4.17.15"));
        assert!(!product_matches(
            "pkg:npm/lodash@4.17.21",
            "pkg:npm/lodash@4.17.15"
        ));
        assert!(!product_matches(
            "pkg:npm/lodash",
            "pkg:npm/lodash-es@4.17.15"
        ));
        assert!(product_matches("pkg:npm/%40a/b", "pkg:npm/%40a/b@1.0.0"));
    }

    #[test]
    fn openvex_round_trips() {
        let st = VexStatement {
            vulnerability: "CVE-2020-8203".to_string(),
            aliases: vec!["GHSA-p6mc-m468-83gw".to_string()],
            products: vec!["pkg:npm/lodash@4.17.15".to_string()],
            status: VexStatus::NotAffected,
            justification: Some("vulnerable_code_not_in_execute_path".to_string()),
            impact_statement: Some("zipObjectDeep is never called".to_string()),
            action_statement: None,
        };
        let doc = build_openvex(std::slice::from_ref(&st), "Penta", 1_700_000_000);
        assert_eq!(doc["@context"], CONTEXT);
        assert_eq!(
            doc["statements"][0]["vulnerability"]["name"],
            "CVE-2020-8203"
        );
        assert_eq!(
            doc["statements"][0]["products"][0]["@id"],
            "pkg:npm/lodash@4.17.15"
        );
        assert_eq!(parse_openvex(&doc.to_string()).unwrap(), [st]);
    }

    #[test]
    fn openvex_reader_skips_unknown_statuses_and_refuses_other_json() {
        let doc = r#"{"@context":"https://openvex.dev/ns/v0.2.0","statements":[
          {"vulnerability":{"name":"CVE-1"},"products":[{"identifiers":{"purl":"pkg:npm/a@1"}}],"status":"not_affected"},
          {"vulnerability":{"name":"CVE-2"},"status":"mystery"},
          {"vulnerability":"CVE-3","status":"fixed"}]}"#;
        let st = parse_openvex(doc).unwrap();
        assert_eq!(st.len(), 2);
        assert_eq!(st[0].products, ["pkg:npm/a@1"]);
        assert_eq!(st[1].vulnerability, "CVE-3");
        assert!(parse_openvex(r#"{"statements":[]}"#).is_err());
    }
}
