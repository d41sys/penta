//! Exports of a posture: an OSCAL assessment-results subset, CSV, and a readable report. The
//! OSCAL and CSV forms read back ([`parse_oscal_results`], [`parse_csv`]), so an export is also
//! a backup.
//!
//! **Why assessment-results.** It is the OSCAL model for "what we found per control, with the
//! evidence": a finding per control with a status, observations that point at the evidence. A
//! component-definition says how a component implements controls, which is not what a workspace
//! knows. The subset keeps `metadata`, `import-ap`, one `result` with `reviewed-controls`,
//! `observations` and `findings`. OSCAL's target status has two states (satisfied,
//! not-satisfied), so the exact Penta status, owner, review date and note travel as properties in
//! Penta's namespace; a reader that does not know them still sees the OSCAL status.

use std::collections::HashSet;

use serde_json::{Value, json};

use super::catalogue::{Catalogue, clip};
use super::posture::{
    ControlState, EvidenceLink, EvidenceRef, GapKind, ImplStatus, MAX_POSTURE_BYTES, Posture, gaps,
    valid_date,
};
use crate::triage::sanitize_markdown_cell;

const NS: &str = "https://penta.local/oscal";
const OSCAL_VERSION: &str = "1.1.2";

/// A deterministic UUID-shaped id from `parts`.
fn uuid(parts: &[&str]) -> String {
    let mut h = blake3::Hasher::new();
    for p in parts {
        h.update(&u64::try_from(p.len()).unwrap_or(0).to_le_bytes());
        h.update(p.as_bytes());
    }
    let b = h.finalize();
    let x = b.as_bytes();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-a{:01x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        x[0],
        x[1],
        x[2],
        x[3],
        x[4],
        x[5],
        x[6] & 0xf,
        x[7],
        x[8] & 0xf,
        x[9],
        x[10],
        x[11],
        x[12],
        x[13],
        x[14],
        x[15]
    )
}

/// `2026-12-16T10:30:00Z` for `ms` since the epoch.
#[must_use]
pub fn iso_of_ms(ms: i64) -> String {
    let secs = ms.div_euclid(1000).rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        super::posture::date_of_ms(ms),
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

fn href(link: &EvidenceLink) -> String {
    format!("penta://{}", link.reference().replacen(':', "/", 1))
}

fn link_of_href(h: &str) -> Option<EvidenceLink> {
    EvidenceLink::parse_reference(&h.strip_prefix("penta://")?.replacen('/', ":", 1))
}

fn prop(name: &str, value: &str) -> Value {
    json!({"name": name, "ns": NS, "value": value})
}

/// The OSCAL assessment-results document of the controls of `cat` that have a state.
#[must_use]
pub fn oscal_results(cat: &Catalogue, posture: &Posture, workspace: &str, now_ms: i64) -> String {
    let stamp = iso_of_ms(now_ms);
    let mut include = Vec::new();
    let mut observations = Vec::new();
    let mut findings = Vec::new();
    for c in &cat.controls {
        let Some(state) = posture.get(&c.id) else {
            continue;
        };
        include.push(json!({"control-id": c.id}));
        let mut related = Vec::new();
        for e in &state.evidence {
            let ouid = uuid(&["observation", &cat.id, &c.id, &e.link.reference()]);
            let label = if e.label.is_empty() {
                e.link.reference()
            } else {
                e.label.clone()
            };
            observations.push(json!({
                "uuid": ouid,
                "title": format!("{} evidence for {}", e.link.kind_label(), c.id),
                "description": label,
                "methods": ["EXAMINE"],
                "collected": stamp,
                "relevant-evidence": [{"href": href(&e.link), "description": label}],
            }));
            related.push(json!({"observation-uuid": ouid}));
        }
        let satisfied = matches!(
            state.status,
            ImplStatus::Implemented | ImplStatus::NotApplicable
        );
        let mut props = vec![prop("penta-status", state.status.as_str())];
        if !state.owner.is_empty() {
            props.push(prop("penta-owner", &state.owner));
        }
        if !state.review_date.is_empty() {
            props.push(prop("penta-review-date", &state.review_date));
        }
        if !state.note.is_empty() {
            props.push(prop("penta-note", &state.note));
        }
        findings.push(json!({
            "uuid": uuid(&["finding", &cat.id, &c.id]),
            "title": format!("{} {}", c.id, c.title),
            "description": format!("{}: {}", state.status.label(), c.title),
            "props": props,
            "target": {
                "type": "objective-id",
                "target-id": c.id,
                "status": {"state": if satisfied { "satisfied" } else { "not-satisfied" }},
            },
            "related-observations": related,
        }));
    }
    let doc = json!({"assessment-results": {
        "uuid": uuid(&["results", &cat.id, workspace, &stamp]),
        "metadata": {
            "title": format!("{} assessment results: {workspace}", cat.name),
            "last-modified": stamp,
            "version": cat.version,
            "oscal-version": OSCAL_VERSION,
            "props": [prop("penta-catalogue", &cat.id)],
        },
        "import-ap": {"href": "#penta-no-assessment-plan"},
        "results": [{
            "uuid": uuid(&["result", &cat.id, workspace, &stamp]),
            "title": format!("{} posture", cat.name),
            "description": "Control statuses and evidence links recorded in a Penta workspace.",
            "start": stamp,
            "reviewed-controls": {"control-selections": [{"include-controls": include}]},
            "observations": observations,
            "findings": findings,
        }],
    }});
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

/// The states an [`oscal_results`] document holds, and the catalogue it is about.
///
/// # Errors
/// The text is not an assessment-results document, or is too large.
pub fn parse_oscal_results(text: &str) -> Result<(String, Posture), String> {
    if text.len() > MAX_POSTURE_BYTES {
        return Err("the file is too large".to_string());
    }
    let doc: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let ar = doc
        .get("assessment-results")
        .ok_or("no assessment-results object")?;
    let prop_of = |v: &Value, name: &str| -> Option<String> {
        v.get("props")?
            .as_array()?
            .iter()
            .find(|p| p["name"] == name)
            .and_then(|p| p["value"].as_str())
            .map(str::to_string)
    };
    let catalogue = prop_of(&ar["metadata"], "penta-catalogue")
        .ok_or("not a Penta export: no catalogue property")?;
    let result = ar["results"].get(0).ok_or("no result")?;
    let mut evidence = std::collections::HashMap::new();
    for o in result["observations"].as_array().into_iter().flatten() {
        let (Some(uid), Some(h)) = (
            o["uuid"].as_str(),
            o["relevant-evidence"][0]["href"].as_str(),
        ) else {
            continue;
        };
        if let Some(link) = link_of_href(h) {
            let label = o["relevant-evidence"][0]["description"]
                .as_str()
                .unwrap_or("")
                .to_string();
            evidence.insert(uid.to_string(), EvidenceRef { link, label });
        }
    }
    let mut posture = Posture::new(&catalogue);
    for f in result["findings"].as_array().into_iter().flatten() {
        let Some(id) = f["target"]["target-id"].as_str() else {
            continue;
        };
        let status = prop_of(f, "penta-status")
            .and_then(|s| ImplStatus::parse(&s))
            .unwrap_or_default();
        let refs: Vec<EvidenceRef> = f["related-observations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| evidence.get(r["observation-uuid"].as_str()?).cloned())
            .collect();
        let state = ControlState {
            status,
            owner: prop_of(f, "penta-owner").unwrap_or_default(),
            note: prop_of(f, "penta-note").unwrap_or_default(),
            review_date: prop_of(f, "penta-review-date").unwrap_or_default(),
            evidence: refs,
        };
        posture.edit(id, |s| *s = state);
    }
    Ok((catalogue, posture))
}

// ---- CSV ------------------------------------------------------------------------------------

const CSV_HEADER: &str = "framework,control_id,family,title,status,owner,review_date,evidence,note";

/// A field made safe to open in a spreadsheet: a leading `=`, `+`, `-` or `@` is neutralised
/// with a quote (read back by [`parse_csv`]), then quoted when it needs it.
fn csv_field(s: &str) -> String {
    let mut text = s.replace(['\r', '\n'], " ");
    if text.starts_with(['=', '+', '-', '@']) {
        text.insert(0, '\'');
    }
    if text.contains([',', '"', '\'']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

/// Every control of `cat` as a CSV row, with its status, owner, review date, evidence
/// (`kind:id` joined by ` | `) and note.
#[must_use]
pub fn csv(cat: &Catalogue, posture: &Posture) -> String {
    let mut out = String::from(CSV_HEADER);
    out.push('\n');
    let empty = ControlState::default();
    for c in &cat.controls {
        let s = posture.get(&c.id).unwrap_or(&empty);
        let evidence: Vec<String> = s.evidence.iter().map(|e| e.link.reference()).collect();
        let row = [
            cat.id.as_str(),
            &c.id,
            cat.family_of(c),
            &c.title,
            s.status.as_str(),
            &s.owner,
            &s.review_date,
            &evidence.join(" | "),
            &s.note,
        ];
        out.push_str(&row.map(csv_field).join(","));
        out.push('\n');
    }
    out
}

/// The states a [`csv`] export holds, and the framework id of its rows.
///
/// # Errors
/// The text is not such a CSV.
pub fn parse_csv(text: &str) -> Result<(String, Posture), String> {
    if text.len() > MAX_POSTURE_BYTES {
        return Err("the file is too large".to_string());
    }
    let rows = super::import::parse_csv(text, super::import::MAX_CSV_ROWS + 1)
        .map_err(|e| e.to_string())?;
    let mut rows = rows.into_iter();
    let header = rows.next().ok_or("the file is empty")?;
    if header.join(",") != CSV_HEADER {
        return Err("not a Penta CSV export: the header row differs".to_string());
    }
    let unquote = |s: &str| match s.strip_prefix('\'') {
        Some(rest) if rest.starts_with(['=', '+', '-', '@']) => rest.to_string(),
        _ => s.to_string(),
    };
    let mut framework = String::new();
    let mut posture = Posture::default();
    for r in rows {
        if r.len() < 9 {
            continue;
        }
        if framework.is_empty() {
            framework.clone_from(&r[0]);
            posture = Posture::new(&framework);
        }
        let evidence = r[7]
            .split(" | ")
            .filter_map(EvidenceLink::parse_reference)
            .map(|link| EvidenceRef {
                link,
                label: String::new(),
            })
            .collect();
        let state = ControlState {
            status: ImplStatus::parse(&r[4]).unwrap_or_default(),
            owner: unquote(&r[5]),
            review_date: if valid_date(&r[6]) {
                r[6].clone()
            } else {
                String::new()
            },
            note: unquote(&r[8]),
            evidence,
        };
        posture.edit(&r[1], |s| *s = state);
    }
    if framework.is_empty() {
        return Err("the file has no rows".to_string());
    }
    Ok((framework, posture))
}

// ---- Report ---------------------------------------------------------------------------------

/// A readable Markdown report: the counts, the gaps, then the controls that have a status.
#[must_use]
pub fn markdown_report(
    cat: &Catalogue,
    posture: &Posture,
    workspace: &str,
    today: &str,
    dangling: &HashSet<EvidenceLink>,
) -> String {
    let cell = |s: &str| sanitize_markdown_cell(&clip(s, 160));
    let counts = super::posture::Counts::of(cat, posture);
    let list = gaps(cat, posture, today, dangling);
    let mut out = format!(
        "# {} posture: {}\n\nGenerated {today}. Catalogue {} {} ({} controls).\n\n## Status\n\n| Status | Controls |\n| --- | ---: |\n",
        cell(&cat.name),
        cell(workspace),
        cell(&cat.id),
        cell(&cat.version),
        counts.total
    );
    for s in ImplStatus::ALL {
        out.push_str(&format!("| {} | {} |\n", s.label(), counts.of_status(s)));
    }
    out.push_str(&format!("\n## Gaps ({})\n\n", list.len()));
    if list.is_empty() {
        out.push_str("No applicable control falls short.\n");
    } else {
        out.push_str("| Control | Title | Status | Why |\n| --- | --- | --- | --- |\n");
        for g in &list {
            let c = &cat.controls[g.index];
            let why: Vec<&str> = g.kinds.iter().map(|k: &GapKind| k.label()).collect();
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                cell(&c.id),
                cell(&c.title),
                posture.status_of(&c.id).label(),
                why.join(", ")
            ));
        }
    }
    out.push_str("\n## Assessed controls\n\n| Control | Title | Status | Owner | Review | Evidence |\n| --- | --- | --- | --- | --- | --- |\n");
    for c in &cat.controls {
        let Some(s) = posture.get(&c.id) else {
            continue;
        };
        let evidence: Vec<String> = s
            .evidence
            .iter()
            .map(|e| {
                let gone = if dangling.contains(&e.link) {
                    " (missing)"
                } else {
                    ""
                };
                format!("{}{gone}", e.link.reference())
            })
            .collect();
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            cell(&c.id),
            cell(&c.title),
            s.status.label(),
            cell(&s.owner),
            cell(&s.review_date),
            cell(&evidence.join(", "))
        ));
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample() -> (Catalogue, Posture) {
        let cat = Catalogue::bundled("nist_csf_2").unwrap();
        let mut p = Posture::new("nist_csf_2");
        let first = cat.controls[0].id.clone();
        let second = cat.controls[1].id.clone();
        p.edit(&first, |s| {
            s.status = ImplStatus::Partial;
            s.owner = "=cmd|' /C calc'!A0".into();
            s.note = "line, with \"quotes\"\nand a break".into();
            s.review_date = "2026-03-01".into();
        });
        p.link(
            &first,
            EvidenceRef {
                link: EvidenceLink::Finding("f 1|x".into()),
                label: "XSS in login".into(),
            },
        );
        p.link(
            &first,
            EvidenceRef {
                link: EvidenceLink::Scan {
                    session: crate::grc::posture::ScanSession(4),
                    task: 4,
                },
                label: "Crawl".into(),
            },
        );
        p.edit(&second, |s| s.status = ImplStatus::NotApplicable);
        (cat, p)
    }

    #[test]
    fn oscal_results_read_back_exactly() {
        let (cat, p) = sample();
        let text = oscal_results(&cat, &p, "Acme", 1_796_119_200_000);
        let doc: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            doc["assessment-results"]["metadata"]["oscal-version"],
            "1.1.2"
        );
        assert_eq!(
            doc["assessment-results"]["results"][0]["findings"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let (id, back) = parse_oscal_results(&text).unwrap();
        assert_eq!(id, "nist_csf_2");
        let first = &cat.controls[0].id;
        assert_eq!(back.states[first].status, ImplStatus::Partial);
        assert_eq!(back.states[first].review_date, "2026-03-01");
        assert_eq!(back.states[first].evidence.len(), 2);
        assert_eq!(
            back.states[first].evidence[0].link,
            EvidenceLink::Finding("f 1|x".into())
        );
        assert_eq!(back.states[first].evidence[0].label, "XSS in login");
        assert_eq!(
            back.states[&cat.controls[1].id].status,
            ImplStatus::NotApplicable
        );
        assert_eq!(back.states, {
            let mut want = p.states.clone();
            for s in want.values_mut() {
                s.note = s.note.clone();
            }
            want
        });
    }

    #[test]
    fn csv_reads_back_and_neutralises_formulas() {
        let (cat, p) = sample();
        let text = csv(&cat, &p);
        assert!(
            text.lines()
                .next()
                .unwrap()
                .starts_with("framework,control_id")
        );
        assert!(text.contains("'=cmd"), "a formula is quoted out");
        let (fw, back) = parse_csv(&text).unwrap();
        assert_eq!(fw, "nist_csf_2");
        let first = &cat.controls[0].id;
        assert_eq!(back.states[first].owner, "=cmd|' /C calc'!A0");
        assert_eq!(back.states[first].note, "line, with \"quotes\" and a break");
        assert_eq!(back.states[first].evidence.len(), 2);
        assert_eq!(back.states.len(), 2);
        assert!(parse_csv("a,b\n1,2\n").is_err());
    }

    #[test]
    fn the_report_lists_gaps_and_marks_missing_evidence() {
        let (cat, p) = sample();
        let dangling: HashSet<_> = [EvidenceLink::Scan {
            session: crate::grc::posture::ScanSession(4),
            task: 4,
        }]
        .into();
        let text = markdown_report(&cat, &p, "Acme", "2026-06-01", &dangling);
        assert!(text.contains("## Gaps ("));
        assert!(text.contains("scan:4-4 \\(missing\\)"));
        assert!(text.contains("Review overdue"));
    }
}
