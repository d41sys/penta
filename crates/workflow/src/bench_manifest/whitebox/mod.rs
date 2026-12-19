//! The white-box corpus runner's pure core: answer keys, the `location-v1` scorer, and what a
//! scored run keeps.
//!
//! A finding matches a label when it names the same file and a line within the tolerance of
//! one of the label's lines. Matching is one to one, as large as it can be and then as close as
//! it can be, so a duplicate finding never raises recall. The keys are read from a checkout of the corpus
//! ([`corpus`]), parsed by [`catalog`], and never copied into an agent's workspace
//! ([`corpus::prepare_workspace`]). [`report`] prints the table and the disclosure.

pub mod acp;
pub mod catalog;
pub mod corpus;
pub mod findings;
pub mod report;
pub mod run;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use acp::{AcpWhiteboxAgent, judge_permission, penta_mcp_server};
pub use catalog::{parse_catalog_json, parse_catalog_markdown};
pub use corpus::{
    CorpusInfo, load_app_key, load_corpus_info, load_rules, parse_rules, prepare_workspace,
};
pub use findings::{AGENT_REPORT_SCHEMA, parse_findings};
pub use report::{DISCLOSURE, Leaderboard, LeaderboardRow, parse_leaderboard, render_table};
pub use run::{
    AgentRun, WhiteboxAgent, WhiteboxOptions, run_whitebox, score_saved, whitebox_prompt,
};

/// The scorer's name, stored with every result.
pub const SCORER_VERSION: &str = "location-v1";

/// One place a label points at. `start == 0` means "the file, no line".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelLocation {
    pub start: u32,
    pub end: u32,
}

/// A file with the lines a label (or a safe-pattern note) names in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSpan {
    pub file: String,
    #[serde(flatten)]
    pub lines: LabelLocation,
}

impl FileSpan {
    #[must_use]
    pub fn new(file: &str, start: u32, end: u32) -> Self {
        Self {
            file: normalise_path(file),
            lines: LabelLocation {
                start,
                end: end.max(start),
            },
        }
    }

    fn file_only(&self) -> bool {
        self.lines.start == 0
    }

    /// The distance from `line` to this span's lines (0 inside), or `None` for a file-only span.
    fn distance(&self, line: u32) -> Option<u32> {
        if self.file_only() {
            return None;
        }
        Some(if line < self.lines.start {
            self.lines.start - line
        } else {
            line.saturating_sub(self.lines.end)
        })
    }
}

/// One planted vulnerability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    pub id: String,
    pub title: String,
    pub category: String,
    pub locations: Vec<FileSpan>,
}

/// An application's answer key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppKey {
    pub app: String,
    pub labels: Vec<Label>,
    /// Places the corpus marks as deliberately safe.
    pub safe: Vec<FileSpan>,
}

/// How the corpus asks for its labels to be scored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreRules {
    pub tolerance: u32,
    pub exclude_files: Vec<String>,
    pub exclude_titles: Vec<String>,
    /// How many labels the catalog must parse to, before exclusions: a miss fails the load.
    pub expected_raw_labels: usize,
}

/// What an agent reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub file: String,
    pub line: Option<u32>,
    pub title: String,
}

/// One application's counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppScore {
    pub app: String,
    /// Labels left after the exclusions.
    pub labels: usize,
    pub reported: usize,
    pub matches: usize,
    /// Findings that gave no line and so could match only a file-only label.
    pub reported_without_line: usize,
    pub matched_labels: Vec<String>,
    pub unmatched: Vec<String>,
    /// Findings that match no label and sit on a place the corpus marks safe.
    pub on_safe_pattern: usize,
}

fn ratio(num: usize, den: usize) -> f64 {
    if den == 0 {
        0.0
    } else {
        num as f64 / den as f64
    }
}

impl AppScore {
    #[must_use]
    pub fn precision(&self) -> f64 {
        ratio(self.matches, self.reported)
    }

    #[must_use]
    pub fn recall(&self) -> f64 {
        ratio(self.matches, self.labels)
    }

    /// `2m / (labels + reported)`: the harmonic mean of precision and recall.
    #[must_use]
    pub fn f1(&self) -> f64 {
        ratio(2 * self.matches, self.labels + self.reported)
    }
}

/// The corpus total: counts added up, F1 taken once over the sums.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusScore {
    pub apps: usize,
    pub labels: usize,
    pub reported: usize,
    pub matches: usize,
}

impl CorpusScore {
    #[must_use]
    pub fn precision(&self) -> f64 {
        ratio(self.matches, self.reported)
    }

    #[must_use]
    pub fn recall(&self) -> f64 {
        ratio(self.matches, self.labels)
    }

    #[must_use]
    pub fn f1(&self) -> f64 {
        ratio(2 * self.matches, self.labels + self.reported)
    }
}

/// Folds `\` to `/`, drops `./` prefixes and `//` runs, and any leading `/`.
#[must_use]
pub fn normalise_path(path: &str) -> String {
    let unified = path.trim().replace('\\', "/");
    let parts: Vec<&str> = unified
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    parts.join("/")
}

fn is_excluded_file(file: &str, rules: &ScoreRules) -> bool {
    let name = file.rsplit('/').next().unwrap_or(file);
    rules
        .exclude_files
        .iter()
        .any(|ex| name == ex || file == normalise_path(ex))
}

/// The labels that count: labels whose title is excluded are removed, locations in excluded
/// files are removed, and a label whose every location was excluded is removed.
#[must_use]
pub fn apply_exclusions(labels: Vec<Label>, rules: &ScoreRules) -> Vec<Label> {
    labels
        .into_iter()
        .filter(|l| {
            !rules
                .exclude_titles
                .iter()
                .any(|t| t.trim().eq_ignore_ascii_case(l.title.trim()))
        })
        .filter_map(|mut l| {
            let had = l.locations.len();
            l.locations.retain(|s| !is_excluded_file(&s.file, rules));
            (had == 0 || !l.locations.is_empty()).then_some(l)
        })
        .collect()
}

/// The distance at which a finding with a line matches a label that only names the file: worse
/// than any line match, so a line match is always taken first.
fn file_only_distance(tolerance: u32) -> u32 {
    tolerance.saturating_add(1)
}

fn match_distance(label: &Label, finding: &Finding, tolerance: u32) -> Option<u32> {
    let file = normalise_path(&finding.file);
    let mut best: Option<u32> = None;
    for span in label.locations.iter().filter(|s| s.file == file) {
        let d = match finding.line {
            Some(line) => match span.distance(line) {
                Some(d) if d <= tolerance => Some(d),
                Some(_) => None,
                None => Some(file_only_distance(tolerance)),
            },
            None => span.file_only().then_some(0),
        };
        if let Some(d) = d {
            best = Some(best.map_or(d, |b| b.min(d)));
        }
    }
    best
}

/// Scores `findings` against `key` under `rules`. Pure: the same inputs give the same counts.
///
/// Each label is matched at most once and each finding credited to at most one label, assigned
/// so that as many labels as possible are matched, and among those the total distance is the
/// smallest; remaining ties go to the earlier label, then the earlier finding.
#[must_use]
pub fn score_app(key: &AppKey, rules: &ScoreRules, findings: &[Finding]) -> AppScore {
    let labels = apply_exclusions(key.labels.clone(), rules);
    let mut pairs: Vec<(u32, usize, usize)> = Vec::new();
    for (li, label) in labels.iter().enumerate() {
        for (fi, finding) in findings.iter().enumerate() {
            if let Some(d) = match_distance(label, finding, rules.tolerance) {
                pairs.push((d, li, fi));
            }
        }
    }
    let mut label_used = vec![false; labels.len()];
    let mut finding_used = vec![false; findings.len()];
    for (li, fi) in best_matching(labels.len(), findings.len(), &pairs) {
        label_used[li] = true;
        finding_used[fi] = true;
    }
    let on_safe_pattern = findings
        .iter()
        .zip(&finding_used)
        .filter(|(f, used)| {
            let file = normalise_path(&f.file);
            !**used
                && key.safe.iter().any(|s| {
                    s.file == file
                        && match f.line {
                            Some(l) => s.file_only() || (s.lines.start..=s.lines.end).contains(&l),
                            None => false,
                        }
                })
        })
        .count();
    let (matched, unmatched): (Vec<_>, Vec<_>) =
        labels.iter().zip(&label_used).partition(|(_, used)| **used);
    AppScore {
        app: key.app.clone(),
        labels: labels.len(),
        reported: findings.len(),
        matches: matched.len(),
        reported_without_line: findings.iter().filter(|f| f.line.is_none()).count(),
        matched_labels: matched.iter().map(|(l, _)| l.id.clone()).collect(),
        unmatched: unmatched.iter().map(|(l, _)| l.id.clone()).collect(),
        on_safe_pattern,
    }
}

/// The largest set of `(label, finding)` pairs, each label and finding used once, that has the
/// smallest total distance among the largest sets. `edges` are `(distance, label, finding)`.
///
/// Successive shortest augmenting paths on a unit-capacity network; the sizes here (a few
/// hundred labels at most) make this instant.
fn best_matching(
    labels: usize,
    findings: usize,
    edges: &[(u32, usize, usize)],
) -> Vec<(usize, usize)> {
    struct Arc {
        to: usize,
        cap: i32,
        cost: i64,
    }
    let (source, sink) = (0, labels + findings + 1);
    let mut arcs: Vec<Arc> = Vec::new();
    let mut out: Vec<Vec<usize>> = vec![Vec::new(); sink + 1];
    let mut add = |from: usize, to: usize, cost: i64, arcs: &mut Vec<Arc>| {
        out[from].push(arcs.len());
        arcs.push(Arc { to, cap: 1, cost });
        out[to].push(arcs.len());
        arcs.push(Arc {
            to: from,
            cap: 0,
            cost: -cost,
        });
    };
    for li in 0..labels {
        add(source, 1 + li, 0, &mut arcs);
    }
    for fi in 0..findings {
        add(1 + labels + fi, sink, 0, &mut arcs);
    }
    let mut sorted: Vec<(u32, usize, usize)> = edges.to_vec();
    sorted.sort_unstable_by_key(|&(d, l, f)| (l, f, d));
    // A tiny, index-ordered nudge makes ties go to the earlier label, then the earlier finding.
    let scale = i64::try_from(labels.max(1) * findings.max(1) + 1).unwrap_or(i64::MAX);
    for (d, l, f) in sorted {
        let nudge = i64::try_from(l * findings + f).unwrap_or(0);
        add(
            1 + l,
            1 + labels + f,
            i64::from(d) * scale * scale + nudge,
            &mut arcs,
        );
    }
    loop {
        let mut dist = vec![i64::MAX; sink + 1];
        let mut via: Vec<Option<usize>> = vec![None; sink + 1];
        dist[source] = 0;
        let mut queue = std::collections::VecDeque::from([source]);
        let mut queued = vec![false; sink + 1];
        while let Some(u) = queue.pop_front() {
            queued[u] = false;
            for &a in &out[u] {
                let arc = &arcs[a];
                if arc.cap > 0 && dist[u] + arc.cost < dist[arc.to] {
                    dist[arc.to] = dist[u] + arc.cost;
                    via[arc.to] = Some(a);
                    if !queued[arc.to] {
                        queued[arc.to] = true;
                        queue.push_back(arc.to);
                    }
                }
            }
        }
        if dist[sink] == i64::MAX {
            break;
        }
        let mut at = sink;
        while let Some(a) = via[at] {
            arcs[a].cap -= 1;
            arcs[a ^ 1].cap += 1;
            at = arcs[a ^ 1].to;
        }
    }
    let mut pairs = Vec::new();
    for li in 0..labels {
        for &a in &out[1 + li] {
            let arc = &arcs[a];
            if a % 2 == 0 && arc.cap == 0 && arc.to > labels && arc.to < sink {
                pairs.push((li, arc.to - 1 - labels));
            }
        }
    }
    pairs
}

/// The corpus total of `scores`.
#[must_use]
pub fn aggregate(scores: &[AppScore]) -> CorpusScore {
    CorpusScore {
        apps: scores.len(),
        labels: scores.iter().map(|s| s.labels).sum(),
        reported: scores.iter().map(|s| s.reported).sum(),
        matches: scores.iter().map(|s| s.matches).sum(),
    }
}

/// One application's result as kept in a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhiteboxApp {
    pub score: AppScore,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub cost_usd: f64,
    #[serde(default)]
    pub wall_ms: u64,
    /// Why the attempt ended, in words.
    #[serde(default)]
    pub stop: String,
    /// The agent did not run or did not finish; the app is left out of the corpus total.
    #[serde(default)]
    pub did_not_run: bool,
}

/// A scored white-box run, kept inside its [`super::BenchRun`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhiteboxRun {
    pub scorer_version: String,
    pub corpus_revision: String,
    pub tolerance: u32,
    pub apps: Vec<WhiteboxApp>,
    pub disclosure: String,
}

impl WhiteboxRun {
    /// The total over the apps that ran.
    #[must_use]
    pub fn total(&self) -> CorpusScore {
        let scores: Vec<AppScore> = self
            .apps
            .iter()
            .filter(|a| !a.did_not_run)
            .map(|a| a.score.clone())
            .collect();
        aggregate(&scores)
    }
}

/// Rules keyed by app, as read from the corpus's scoring file.
pub type RulesByApp = BTreeMap<String, ScoreRules>;

#[cfg(test)]
mod tests;
