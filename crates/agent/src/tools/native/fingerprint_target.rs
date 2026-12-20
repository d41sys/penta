//! `fingerprint_target`: banners, headers and script URLs already observed on a target become CPE
//! names, and the offline snapshot says which CVEs state those versions as affected. Each candidate
//! is recorded as an open hypothesis in the ledger. A version claimed by a banner is not a finding,
//! so nothing here ever creates one.

use domain::HypothesisRecord;
use plugins::{ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin, ToolOutput};
use policy::{ActionRisk, EffectClass};
use serde_json::{Value, json};

use super::{NativeEngine, clip, failed, int_arg, invalid, now_ms, opt_str_arg};
use crate::cpe_map::{Confidence, Cpe, Evidence, map_evidence};
use crate::knowledge::snapshot::IntelSnapshot;

const MAX_EVIDENCE: usize = 60;
const MAX_FIELD: usize = 1024;
const DEFAULT_CANDIDATES: usize = 8;
const MAX_CANDIDATES: usize = 20;

pub(super) struct FingerprintTarget;

fn evidence_items(args: &Value) -> Result<Vec<Evidence>, ToolError> {
    let default_endpoint = opt_str_arg(args, "url")?.map(str::to_string);
    let mut items = Vec::new();
    match args.get("evidence") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for e in list {
                let source = e.get("source").and_then(Value::as_str).unwrap_or("").trim();
                let value = e.get("value").and_then(Value::as_str).unwrap_or("").trim();
                if source.is_empty() || value.is_empty() {
                    return Err(invalid(
                        "every evidence item needs text 'source' (header:Server, banner, script, meta:generator) and 'value'",
                    ));
                }
                items.push(Evidence {
                    source: source.chars().take(MAX_FIELD).collect(),
                    value: value.chars().take(MAX_FIELD).collect(),
                    endpoint: e
                        .get("endpoint")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or_else(|| default_endpoint.clone()),
                });
            }
        }
        Some(_) => return Err(invalid("'evidence' must be a list")),
    }
    match args.get("headers") {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (name, value) in map {
                let Some(value) = value.as_str() else {
                    return Err(invalid("'headers' values must be text"));
                };
                items.push(Evidence {
                    source: format!("header:{name}"),
                    value: value.chars().take(MAX_FIELD).collect(),
                    endpoint: default_endpoint.clone(),
                });
            }
        }
        Some(_) => {
            return Err(invalid(
                "'headers' must be an object of header name to value",
            ));
        }
    }
    if items.is_empty() {
        return Err(invalid("give 'evidence' and/or 'headers'"));
    }
    if items.len() > MAX_EVIDENCE {
        return Err(invalid(format!(
            "at most {MAX_EVIDENCE} evidence items per call"
        )));
    }
    Ok(items)
}

fn hypothesis_text(cpe: &Cpe, cve: &str, matched: &str) -> String {
    let version = cpe.version.as_deref().unwrap_or("?");
    let at = cpe.endpoint.as_deref().unwrap_or("the target");
    let mut text = format!(
        "{cve} may affect {} {} {version} at {at}. Basis: {} ({matched}). Unconfirmed: the version is only what the service said about itself, and neither a backported fix nor whether the vulnerable feature is reachable has been tested.",
        cpe.vendor, cpe.product, cpe.evidence,
    );
    if let Some(distro) = &cpe.distro_build {
        text.push_str(&format!(
            " The banner names a {distro} build, which may carry the fix under the same version number."
        ));
    }
    text
}

/// Record a candidate as an open hypothesis unless the ledger already has one for it (a closed or
/// refuted hypothesis is not reopened without new evidence).
fn record(cx: &ToolCx<'_>, id: &str, text: String) -> Result<Recorded, ToolError> {
    let existing = cx
        .store
        .list_hypotheses()
        .map_err(failed)?
        .into_iter()
        .find(|h| h.id == id);
    if let Some(h) = existing {
        return Ok(if h.status == "open" {
            Recorded::AlreadyOpen
        } else {
            Recorded::Closed(h.status)
        });
    }
    cx.store
        .upsert_hypothesis(&HypothesisRecord {
            id: id.to_string(),
            hypothesis: text,
            direction: "version-based CVE candidate: reproduce against a lab or the target before reporting".to_string(),
            status: "open".to_string(),
            close_reason: String::new(),
            new_evidence: String::new(),
            reopen_reason: String::new(),
            updated_at_ms: now_ms(),
        })
        .map_err(failed)?;
    Ok(Recorded::New)
}

enum Recorded {
    New,
    AlreadyOpen,
    Closed(String),
}

fn fingerprint(
    cx: &ToolCx<'_>,
    cpes: &[Cpe],
    snapshot: Option<&IntelSnapshot>,
    per_cpe: usize,
) -> Result<Value, ToolError> {
    let mut rows = Vec::new();
    let (mut created, mut kept) = (0_usize, 0_usize);
    for cpe in cpes {
        let mut row = json!({
            "cpe": cpe.cpe,
            "vendor": cpe.vendor,
            "product": cpe.product,
            "version": cpe.version,
            "confidence": cpe.confidence,
            "evidence": cpe.evidence,
            "endpoint": cpe.endpoint,
        });
        if let Some(distro) = &cpe.distro_build {
            row["distro_build"] = json!(distro);
        }
        match (cpe.confidence, cpe.version.as_deref(), snapshot) {
            (Confidence::Exact, Some(version), Some(snap)) => {
                let hits = snap
                    .affected(Some(&cpe.vendor), &cpe.product, version, per_cpe)
                    .map_err(failed)?;
                let mut cands = Vec::new();
                for hit in &hits {
                    let id = format!(
                        "cve-{}-{}",
                        hit.cve.to_ascii_lowercase(),
                        cpe.product.to_ascii_lowercase()
                    );
                    let state = match record(cx, &id, hypothesis_text(cpe, &hit.cve, &hit.matched))?
                    {
                        Recorded::New => {
                            created += 1;
                            "recorded".to_string()
                        }
                        Recorded::AlreadyOpen => {
                            kept += 1;
                            "already open".to_string()
                        }
                        Recorded::Closed(status) => {
                            format!("hypothesis already {status}; left as is")
                        }
                    };
                    cands.push(json!({
                        "cve": hit.cve,
                        "cvss": hit.cvss,
                        "severity": hit.severity,
                        "kev": hit.kev,
                        "epss": hit.epss,
                        "public_exploit": hit.exploit_kinds,
                        "matched": hit.matched,
                        "summary": hit.summary,
                        "hypothesis": id,
                        "state": state,
                        "status": "unconfirmed",
                    }));
                }
                row["candidates"] = Value::Array(cands);
            }
            (Confidence::Exact, _, None) => {
                row["note"] = json!(
                    "no offline snapshot in this workspace; `penta intel sync` builds one to list candidate CVEs"
                );
            }
            _ => {
                row["note"] = json!(
                    "no usable version, so no CVE is selected; observe the version (a banner, a changelog, a file hash) first"
                );
            }
        }
        rows.push(row);
    }
    Ok(json!({
        "products": rows,
        "snapshot": snapshot.map(IntelSnapshot::identity),
        "hypotheses": { "created": created, "already_open": kept },
        "findings_created": 0,
        "caution": "Candidates are version matches only. Confirm each with a lab reproduction or a safe check before it is reported.",
    }))
}

impl NativeEngine for FingerprintTarget {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "fingerprint_target".to_string(),
            description: "Turn banners, response headers and script URLs you have already collected into product names, \
                          CPE 2.3 names and, from the workspace's offline intel snapshot, candidate CVEs ranked by KEV, \
                          public exploit and EPSS. Candidates are recorded as open hypotheses, never as findings; confirm \
                          one with a lab reproduction or a safe check. Sends nothing to the target."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Where the evidence was observed." },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Response headers, name to value." },
                    "evidence": {
                        "type": "array",
                        "description": "Other observations: source is header:<Name>, banner, script, meta:generator or html.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "source": { "type": "string" },
                                "value": { "type": "string" },
                                "endpoint": { "type": "string" }
                            },
                            "required": ["source", "value"]
                        }
                    },
                    "max_cves": { "type": "integer", "description": "Candidates per product (default 8, at most 20)." }
                },
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Passive,
                class: EffectClass::Read,
                reaches_target: false,
                writes_workspace: true,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["web", "api"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let items = evidence_items(args)?;
            let per_cpe = int_arg(args, "max_cves", DEFAULT_CANDIDATES, 1, MAX_CANDIDATES)?;
            let cpes = map_evidence(&items);
            if cpes.is_empty() {
                return Ok(ToolOutput::text(
                    "fingerprint_target: no known product in that evidence (it reads Server, X-Powered-By, X-Generator, service banners, generator meta tags and versioned script URLs).",
                ));
            }
            let snapshot = match cx.workspace.map(IntelSnapshot::of_workspace).transpose() {
                Ok(found) => found.flatten(),
                Err(e) => {
                    return Err(failed(format!(
                        "the offline intel snapshot cannot be used: {e}"
                    )));
                }
            };
            let report = fingerprint(cx, &cpes, snapshot.as_deref(), per_cpe)?;
            Ok(ToolOutput::text(clip(
                serde_json::to_string_pretty(&report).map_err(failed)?,
            )))
        })
    }
}
