//! What a report says about the endpoints it could not conclude on: what was not tried, or
//! tried without a result, and why.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{LinkedReport, ReportFormat, html_escape};
use crate::store::{Cell, EndpointLedger};
use crate::triage::sanitize_markdown_cell;

/// Rows a report lists before it only counts the rest.
const MAX_ROWS: usize = 500;
/// Inputs named in one row.
const MAX_NAMED: usize = 8;

const HEADING: &str = "Not tried, or without a conclusion";

struct Row {
    endpoint: String,
    why: String,
    inputs: String,
}

fn input(cell: &Cell, template: &str) -> String {
    let param = cell.param.shown(template);
    match (&cell.check, cell.role.to_string()) {
        (check, role) if check.is_empty() => format!("{param} ({role})"),
        (check, role) => format!("{param} ({check}, {role})"),
    }
}

/// One row for each endpoint and reason.
fn rows(ledger: &[EndpointLedger]) -> Vec<Row> {
    let mut rows = Vec::new();
    for entry in ledger {
        let Some(endpoint) = &entry.subject.endpoint else {
            continue;
        };
        let mut reasons: BTreeMap<String, Vec<&Cell>> = BTreeMap::new();
        for cell in &entry.cells {
            if let Some(reason) = cell.standing.verdict.reason() {
                reasons.entry(reason.words().into()).or_default().push(cell);
            }
        }
        for (why, cells) in reasons {
            let mut inputs: Vec<String> = cells
                .iter()
                .take(MAX_NAMED)
                .map(|c| input(c, endpoint.template()))
                .collect();
            if cells.len() > MAX_NAMED {
                inputs.push(format!("and {} more", cells.len() - MAX_NAMED));
            }
            rows.push(Row {
                endpoint: endpoint.to_string(),
                why,
                inputs: inputs.join(", "),
            });
        }
    }
    rows
}

fn html(rows: &[Row], mask: &mut dyn FnMut(&str) -> String) -> String {
    let mut cell = |text: &str| html_escape(&mask(text));
    let mut out = format!(
        "<h2>{HEADING}</h2>\n  <table><tr><th>Endpoint</th><th>Inputs</th><th>Why</th></tr>"
    );
    for row in rows.iter().take(MAX_ROWS) {
        let _ = write!(
            out,
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            cell(&row.endpoint),
            cell(&row.inputs),
            cell(&row.why)
        );
    }
    out.push_str("</table>\n");
    if rows.len() > MAX_ROWS {
        let _ = writeln!(
            out,
            "  <p class=\"sub\">{} more rows.</p>",
            rows.len() - MAX_ROWS
        );
    }
    out
}

fn markdown(rows: &[Row], mask: &mut dyn FnMut(&str) -> String) -> String {
    let mut cell = |text: &str| sanitize_markdown_cell(&mask(text));
    let mut out = format!("\n## {HEADING}\n\n| Endpoint | Inputs | Why |\n|---|---|---|\n");
    for row in rows.iter().take(MAX_ROWS) {
        let _ = writeln!(
            out,
            "| {} | {} | {} |",
            cell(&row.endpoint),
            cell(&row.inputs),
            cell(&row.why)
        );
    }
    if rows.len() > MAX_ROWS {
        let _ = writeln!(out, "\n{} more rows.", rows.len() - MAX_ROWS);
    }
    out
}

impl LinkedReport {
    /// Add to an HTML or Markdown report what `ledger` could not conclude on and why; nothing
    /// when there is no such thing. Every word from the ledger goes through `mask`.
    #[must_use]
    pub fn with_untried(
        self,
        ledger: &[EndpointLedger],
        mut mask: impl FnMut(&str) -> String,
    ) -> Self {
        let rows = rows(ledger);
        if rows.is_empty() {
            return self;
        }
        match self.format() {
            ReportFormat::Html => {
                let section = html(&rows, &mut mask);
                self.map_tail(|tail| match tail.rfind("</body>") {
                    Some(at) => tail.insert_str(at, &section),
                    None => tail.push_str(&section),
                })
            }
            ReportFormat::Markdown => {
                let section = markdown(&rows, &mut mask);
                self.map_tail(|tail| tail.push_str(&section))
            }
            ReportFormat::Text => self,
        }
    }
}
