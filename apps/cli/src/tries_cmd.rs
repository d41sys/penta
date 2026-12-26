//! `penta tries`: what was tried on the endpoints seen, and what could not be.

use std::fmt::Write as _;

use domain::{
    Cell, EndpointKey, EndpointLedger, LinkId, TryReason, TryRecord, Verdict, WorkspaceLayout,
    WorkspaceStore,
};
use serde_json::{Value, json};

/// Said with every listing: the endpoints are those on record, not those there are.
const OPEN_END: &str = "These are the endpoints seen; there may be more.";

/// Names come from captured traffic: none may move the cursor or start a line of its own.
fn plain(line: &str) -> String {
    line.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// How a try reads: its outcome, why there is no conclusion, who tried and what of its evidence
/// is gone.
fn try_text(tried: &TryRecord) -> String {
    let mut text = tried.verdict.outcome().to_string();
    if let Some(reason) = tried.verdict.reason() {
        let _ = write!(text, " ({})", reason.words());
    }
    let _ = write!(text, ", by {}", tried.actor.as_str());
    if tried.exchanges.iter().any(|e| e.deleted) {
        text.push_str(", evidence deleted");
    }
    text
}

/// SQL injection tried in a fixed word of the path, with nothing found: rows nobody reads.
fn is_noise(cell: &Cell, template: &str) -> bool {
    cell.check.starts_with("sql_injection")
        && cell.param.is_fixed_word(template)
        && cell.standing.verdict != Verdict::Issue
        && cell.standing.verdict.reason() != Some(TryReason::LeadOnly)
}

fn cell_line(cell: &Cell, template: &str) -> String {
    let check = if cell.check.is_empty() {
        "any check"
    } else {
        &cell.check
    };
    let mut line = format!(
        "  {} | {check} | {}: {}",
        cell.param.shown(template),
        cell.role,
        try_text(&cell.standing)
    );
    if let Some(later) = &cell.later_no_issue {
        let _ = write!(
            line,
            "; a later try found no_issue, by {}",
            later.actor.as_str()
        );
    }
    line
}

fn text(ledger: &[EndpointLedger], all: bool) -> String {
    let mut unlisted = 0;
    let mut out = format!("Endpoints seen: {}. {OPEN_END}\n", ledger.len());
    for entry in ledger {
        let Some(endpoint) = &entry.subject.endpoint else {
            let kind = plain(entry.subject.kind.as_str());
            let _ = writeln!(out, "\n(written by a newer version) {kind}");
            continue;
        };
        let _ = writeln!(out, "\n{}", plain(&endpoint.to_string()));
        for (joined, link) in &entry.linked {
            if let Some(seen) = &joined.endpoint {
                let seen = plain(&seen.to_string());
                let _ = writeln!(out, "  includes {seen} (link {})", link.0);
            }
        }
        if entry.cells.is_empty() {
            out.push_str("  nothing tried on record\n");
        }
        let template = endpoint.template();
        let mut here = 0;
        for cell in &entry.cells {
            if !all && is_noise(cell, template) {
                here += 1;
            } else {
                let _ = writeln!(out, "{}", plain(&cell_line(cell, template)));
            }
        }
        if here > 0 {
            let _ = writeln!(
                out,
                "  {here} rows of SQL injection in fixed words of the path"
            );
            unlisted += here;
        }
    }
    if unlisted > 0 {
        let _ = writeln!(
            out,
            "\n{unlisted} rows of SQL injection in fixed words of paths found nothing and are not listed; --all lists them."
        );
    }
    out
}

fn try_json(tried: &TryRecord) -> Value {
    json!({
        "id": tried.id.as_str(),
        "outcome": tried.verdict.outcome(),
        "reason": tried.verdict.reason().map(|r| r.as_str().to_string()),
        "actor": tried.actor.as_str(),
        "checkVersion": tried.check.as_ref().map(|c| c.version.as_str()),
        "run": tried.run,
        "atMs": tried.at_ms,
        "exchanges": tried.exchanges.iter().map(|e| json!({
            "role": e.role.as_str(),
            "trafficId": e.traffic_id,
            "deleted": e.deleted,
        })).collect::<Vec<_>>(),
    })
}

fn ledger_json(ledger: &[EndpointLedger]) -> Value {
    let endpoints: Vec<Value> = ledger
        .iter()
        .map(|entry| {
            let endpoint = entry.subject.endpoint.as_ref();
            json!({
                "id": entry.subject.id.as_str(),
                "method": endpoint.map(EndpointKey::method),
                "server": endpoint.and_then(EndpointKey::server).map(ToString::to_string),
                "path": endpoint.map(EndpointKey::template),
                "operation": endpoint.and_then(EndpointKey::operation).map(|o| o.as_str()),
                "linked": entry.linked.iter().map(|(joined, link)| json!({
                    "id": joined.id.as_str(),
                    "path": joined.endpoint.as_ref().map(EndpointKey::template),
                    "link": link.0,
                })).collect::<Vec<_>>(),
                "cells": entry.cells.iter().map(|cell| json!({
                    "param": endpoint.map_or_else(
                        || cell.param.to_string(),
                        |e| cell.param.shown(e.template()),
                    ),
                    "check": cell.check,
                    "role": cell.role.to_string(),
                    "standing": try_json(&cell.standing),
                    "laterNoIssue": cell.later_no_issue.as_ref().map(try_json),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({ "note": OPEN_END, "endpoints": endpoints })
}

/// A person's word on the link `link`: it holds, or the endpoint is not a case of that route.
pub(crate) fn judge(layout: &WorkspaceLayout, link: i64, holds: bool) -> Result<(), String> {
    let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
    store
        .judge_link(LinkId(link), holds)
        .map_err(|e| e.to_string())
}

pub(crate) fn run(
    store: &WorkspaceStore,
    host: Option<&str>,
    as_json: bool,
    all: bool,
) -> Result<(), String> {
    let ledger = store.ledger(host).map_err(|e| e.to_string())?;
    if as_json {
        let out = serde_json::to_string_pretty(&ledger_json(&ledger)).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        print!("{}", text(&ledger, all));
    }
    Ok(())
}
