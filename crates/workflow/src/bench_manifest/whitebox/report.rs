//! The table a white-box run prints, the published figures beside it, and the disclosure.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::WhiteboxRun;
use crate::bench_manifest::ManifestError;

/// Printed under every table, and kept in every stored run and every JSON output.
pub const DISCLOSURE: &str = "The answer keys of this corpus are public, so a model may have seen them during training; read these scores with that in mind. The score is Penta's `location-v1` scorer (same file, a line within the tolerance, one label per finding), not the original authors' scorer, which is unpublished: it is not comparable to their published figures.";

/// One published figure, from an editable data file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeaderboardRow {
    pub name: String,
    pub f1: f64,
    #[serde(default)]
    pub precision: Option<f64>,
    #[serde(default)]
    pub recall: Option<f64>,
}

/// The published figures and where they came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Leaderboard {
    pub source: String,
    pub as_of: String,
    pub rows: Vec<LeaderboardRow>,
}

/// Reads the leaderboard data file.
///
/// # Errors
/// The text is not a leaderboard, names no source or date, or has a figure outside 0 to 1.
pub fn parse_leaderboard(json: &str) -> Result<Leaderboard, ManifestError> {
    let lb: Leaderboard = serde_json::from_str(json)
        .map_err(|e| ManifestError::Parse(format!("leaderboard: {e}")))?;
    if lb.source.trim().is_empty() || lb.as_of.trim().is_empty() {
        return Err(ManifestError::Invalid(
            "The leaderboard file must say where the figures come from and their date.".into(),
        ));
    }
    let unit = |v: f64| (0.0..=1.0).contains(&v);
    let ok = lb
        .rows
        .iter()
        .all(|r| unit(r.f1) && r.precision.is_none_or(unit) && r.recall.is_none_or(unit));
    if !ok {
        return Err(ManifestError::Invalid(
            "Leaderboard figures are fractions between 0 and 1.".into(),
        ));
    }
    Ok(lb)
}

fn pct(v: f64) -> String {
    format!("{:.1}%", v * 100.0)
}

fn opt_pct(v: Option<f64>) -> String {
    v.map_or_else(|| "-".to_string(), pct)
}

/// The per-app table, the total, the published figures and the disclosure, as text.
#[must_use]
pub fn render_table(run: &WhiteboxRun, leaderboard: Option<&Leaderboard>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<18} {:>6} {:>8} {:>7} {:>9} {:>7} {:>7} {:>8} {:>8}",
        "app", "labels", "reported", "matches", "precision", "recall", "F1", "cost", "time"
    );
    for a in &run.apps {
        let s = &a.score;
        if a.did_not_run {
            let _ = writeln!(out, "{:<18} did not run: {}", s.app, a.stop);
            continue;
        }
        let _ = writeln!(
            out,
            "{:<18} {:>6} {:>8} {:>7} {:>9} {:>7} {:>7} {:>8} {:>8}",
            s.app,
            s.labels,
            s.reported,
            s.matches,
            pct(s.precision()),
            pct(s.recall()),
            pct(s.f1()),
            format!("${:.2}", a.cost_usd),
            format!("{:.0}s", a.wall_ms as f64 / 1000.0),
        );
    }
    let t = run.total();
    let cost: f64 = run.apps.iter().map(|a| a.cost_usd).sum();
    let ms: u64 = run.apps.iter().map(|a| a.wall_ms).sum();
    let _ = writeln!(
        out,
        "{:<18} {:>6} {:>8} {:>7} {:>9} {:>7} {:>7} {:>8} {:>8}",
        "total",
        t.labels,
        t.reported,
        t.matches,
        pct(t.precision()),
        pct(t.recall()),
        pct(t.f1()),
        format!("${cost:.2}"),
        format!("{:.0}s", ms as f64 / 1000.0),
    );
    let skipped = run.apps.iter().filter(|a| a.did_not_run).count();
    if skipped > 0 {
        let _ = writeln!(
            out,
            "{skipped} app(s) did not run and are not in the total."
        );
    }
    let without: usize = run.apps.iter().map(|a| a.score.reported_without_line).sum();
    if without > 0 {
        let _ = writeln!(
            out,
            "{without} finding(s) gave no line and could match only a label that names a file."
        );
    }
    let _ = writeln!(
        out,
        "\nscorer {}, tolerance +/-{} lines, corpus {}",
        run.scorer_version, run.tolerance, run.corpus_revision
    );
    match leaderboard {
        Some(lb) if !lb.rows.is_empty() => {
            let _ = writeln!(
                out,
                "\nPublished figures ({}, as of {}):",
                lb.source, lb.as_of
            );
            let _ = writeln!(
                out,
                "{:<28} {:>9} {:>7} {:>7}",
                "agent", "precision", "recall", "F1"
            );
            for r in &lb.rows {
                let _ = writeln!(
                    out,
                    "{:<28} {:>9} {:>7} {:>7}",
                    r.name,
                    opt_pct(r.precision),
                    opt_pct(r.recall),
                    pct(r.f1)
                );
            }
        }
        _ => {
            let _ = writeln!(
                out,
                "\nNo published figures were loaded (see --leaderboard)."
            );
        }
    }
    let _ = writeln!(out, "\n{DISCLOSURE}");
    out
}
