//! What the Review section holds: the findings of the folder or range under review, their
//! triage, the file tree and the findings list built from them once per change, and the open
//! file. Nothing here is drawn; the views read it.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use domain::review::{
    DismissReason, Level, ReviewFinding, SkippedFile, StepRole, Triage, TriageState,
};

use super::syntax::Run;

/// What is reviewed: a folder as it is now, or the files a git range changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(super) enum Source {
    #[default]
    Folder,
    Range,
}

/// What the left part lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(super) enum LeftList {
    #[default]
    Files,
    Findings,
}

/// Which findings are shown, by what was decided about them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(super) enum StateFilter {
    /// Open and confirmed: what still needs attention.
    #[default]
    Active,
    Open,
    Confirmed,
    Dismissed,
    Fixed,
}

impl StateFilter {
    pub(super) const ALL: [StateFilter; 5] = [
        StateFilter::Active,
        StateFilter::Open,
        StateFilter::Confirmed,
        StateFilter::Dismissed,
        StateFilter::Fixed,
    ];

    pub(super) fn key(self) -> &'static str {
        match self {
            Self::Active => "code.filter.active",
            Self::Open => "code.filter.open",
            Self::Confirmed => "code.status.confirmed",
            Self::Dismissed => "code.status.dismissed",
            Self::Fixed => "code.status.fixed",
        }
    }
}

/// How far a finding has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Status {
    Open,
    Confirmed,
    Dismissed,
    /// The last scan no longer reports it.
    Fixed,
}

/// A stored finding and whether the last scan of its source no longer reports it.
#[derive(Clone, Debug)]
pub(super) struct Item {
    pub(super) f: ReviewFinding,
    pub(super) fixed: bool,
}

/// How many findings of each severity a file or folder holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Counts {
    pub(super) error: u32,
    pub(super) warning: u32,
    pub(super) note: u32,
}

impl Counts {
    pub(super) fn add(&mut self, level: Level) {
        match level {
            Level::Error => self.error += 1,
            Level::Warning => self.warning += 1,
            Level::Note => self.note += 1,
        }
    }

    pub(super) fn merge(&mut self, other: Counts) {
        self.error += other.error;
        self.warning += other.warning;
        self.note += other.note;
    }

    pub(super) fn total(self) -> u32 {
        self.error + self.warning + self.note
    }

    /// The worst severity present.
    pub(super) fn worst(self) -> Option<Level> {
        if self.error > 0 {
            Some(Level::Error)
        } else if self.warning > 0 {
            Some(Level::Warning)
        } else if self.note > 0 {
            Some(Level::Note)
        } else {
            None
        }
    }
}

/// A row of the file tree: a folder or a file, indented to its depth.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TreeRow {
    pub(super) path: String,
    pub(super) name: String,
    pub(super) depth: u16,
    pub(super) dir: bool,
    /// A folder that shows its contents.
    pub(super) open: bool,
    pub(super) counts: Counts,
}

/// What the section is busy with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Job {
    Load,
    Scan,
    Opengrep,
    Import,
    Export,
}

impl Job {
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::Load => "code.job.load",
            Self::Scan => "code.job.scan",
            Self::Opengrep => "code.job.opengrep",
            Self::Import => "code.job.import",
            Self::Export => "code.job.export",
        }
    }
}

/// What the last scan covered and left out.
#[derive(Clone, Debug, Default)]
pub(super) struct Summary {
    pub(super) scanned: usize,
    pub(super) skipped_total: usize,
    pub(super) skipped: Vec<SkippedFile>,
    pub(super) incomplete: bool,
    pub(super) fixed: usize,
    /// In a range, how many files it changed.
    pub(super) changed_files: Option<usize>,
    /// The range ends at a commit, which the files in the folder may not be at.
    pub(super) names_head: bool,
    /// How many results of an imported report had no usable place, and whose they were.
    pub(super) left_out: Option<(usize, String)>,
}

/// The dialogs the section opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Modal {
    /// Dismiss the finding with this fingerprint, with a reason.
    Dismiss(String),
    /// Link the finding with this fingerprint to a Penta finding.
    Link(String),
    ImportSarif,
    ExportSarif,
    Agent,
}

/// Where the open file is in its life.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(super) enum Load {
    #[default]
    Idle,
    Loading,
    Failed(String),
    Ready,
}

/// A file read for the viewer: its text as shown, where each line starts and ends in it, and
/// each line's colours.
pub(super) struct Doc {
    pub(super) file: String,
    pub(super) text: String,
    /// The byte range of each line in `text` (without its `\n`).
    pub(super) lines: Vec<Range<usize>>,
    pub(super) runs: Vec<Vec<Run>>,
    /// The file was longer than the viewer shows.
    pub(super) cut: bool,
}

impl Doc {
    pub(super) fn new(file: String, text: String, runs: Vec<Vec<Run>>, cut: bool) -> Doc {
        let mut lines = Vec::new();
        let mut at = 0;
        for l in text.split('\n') {
            lines.push(at..at + l.len());
            at += l.len() + 1;
        }
        Doc {
            file,
            text,
            lines,
            runs,
            cut,
        }
    }

    /// Line `n` (1-based) without its newline.
    pub(super) fn line(&self, n: u32) -> &str {
        n.checked_sub(1)
            .and_then(|i| self.lines.get(i as usize))
            .and_then(|r| self.text.get(r.clone()))
            .unwrap_or("")
    }
}

/// A row of the viewer: a line of the file, or a finding shown under its line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VRow {
    Line(u32),
    Finding(usize),
}

/// What a line of the open file carries in its gutter and under its words.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Mark {
    /// The worst finding that starts on the line.
    pub(super) level: Option<Level>,
    /// The chosen finding's trace step on the line: its number, its role, whether it is the
    /// step the reviewer is on.
    pub(super) step: Option<(usize, StepRole, bool)>,
    /// The part of the line the chosen finding covers, as 1-based characters, end excluded.
    pub(super) span: Option<(u32, u32)>,
}

/// The open file.
#[derive(Default)]
pub(super) struct Viewer {
    pub(super) file: Option<String>,
    pub(super) load: Load,
    pub(super) doc: Option<Arc<Doc>>,
    pub(super) rows: Arc<Vec<VRow>>,
    /// The row of each line, for scrolling to it.
    pub(super) line_row: Arc<Vec<u32>>,
    pub(super) marks: Arc<HashMap<u32, Mark>>,
    /// Moves when anything a row shows changes; rows are built again for a new number.
    pub(super) rev: u64,
    /// The line to bring into view once the file has been read.
    pub(super) pending: Option<u32>,
    /// A read that is not the latest is dropped.
    pub(super) gen_: u64,
    /// The lines chosen for the agent, as first and last (1-based).
    pub(super) selection: Option<(u32, u32)>,
}

/// The section's whole state.
pub(super) struct Review {
    pub(super) source: Source,
    pub(super) left: LeftList,
    pub(super) job: Option<Job>,
    /// A load that is not the latest is dropped.
    pub(super) gen_: u64,
    pub(super) error: Option<String>,
    pub(super) summary: Option<Summary>,
    /// Every path shown in the tree: the folder's files and the files findings are in.
    pub(super) paths: Arc<Vec<String>>,
    pub(super) items: Arc<Vec<Item>>,
    pub(super) by_file: HashMap<String, Vec<usize>>,
    pub(super) index: HashMap<String, usize>,
    pub(super) triage: HashMap<String, Triage>,
    pub(super) excluded: HashSet<String>,
    pub(super) counts: HashMap<String, Counts>,
    pub(super) folds: HashSet<String>,
    pub(super) filter: String,
    pub(super) state_filter: StateFilter,
    pub(super) state_open: bool,
    /// The tree and the list, built when what they list changes and held between frames.
    pub(super) tree: Arc<Vec<TreeRow>>,
    pub(super) tree_builds: u32,
    pub(super) list: Arc<Vec<usize>>,
    pub(super) selected: Option<String>,
    pub(super) step: Option<usize>,
    pub(super) viewer: Viewer,
    pub(super) dialog: Option<Modal>,
    pub(super) reason: usize,
    pub(super) reason_open: bool,
    pub(super) note: String,
    pub(super) note_error: Option<String>,
    /// The Penta findings the Link dialog offers, as `(id, words)`, and the one chosen.
    pub(super) link_choices: Vec<(String, String)>,
    pub(super) link_pick: Option<usize>,
    pub(super) link_open: bool,
    pub(super) sarif_path: String,
    pub(super) sarif_error: Option<String>,
    /// Opengrep: what finding the tool said, once asked.
    pub(super) opengrep_hint: Option<String>,
    pub(super) agent: super::agent::Agent,
    /// A file to open once the folder being read has arrived (Files' "Send to Code review").
    pub(super) pending_file: Option<(String, Option<u32>)>,
    pub(super) splits: ui::Splits,
}

impl Default for Review {
    fn default() -> Self {
        Review {
            source: Source::Folder,
            left: LeftList::Files,
            job: None,
            gen_: 0,
            error: None,
            summary: None,
            paths: Arc::default(),
            items: Arc::default(),
            by_file: HashMap::new(),
            index: HashMap::new(),
            triage: HashMap::new(),
            excluded: HashSet::new(),
            counts: HashMap::new(),
            folds: HashSet::new(),
            filter: String::new(),
            state_filter: StateFilter::Active,
            state_open: false,
            tree: Arc::default(),
            tree_builds: 0,
            list: Arc::default(),
            selected: None,
            step: None,
            viewer: Viewer::default(),
            dialog: None,
            reason: 0,
            reason_open: false,
            note: String::new(),
            note_error: None,
            link_choices: Vec::new(),
            link_pick: None,
            link_open: false,
            sarif_path: String::new(),
            sarif_error: None,
            opengrep_hint: None,
            agent: super::agent::Agent::default(),
            pending_file: None,
            splits: ui::Splits::default(),
        }
    }
}

impl Review {
    pub(super) fn status_of(&self, item: &Item) -> Status {
        if item.fixed {
            return Status::Fixed;
        }
        match self.triage.get(&item.f.fingerprint).map(|t| t.state) {
            Some(TriageState::Confirmed) => Status::Confirmed,
            Some(TriageState::Dismissed) => Status::Dismissed,
            _ => Status::Open,
        }
    }

    pub(super) fn item(&self, fingerprint: &str) -> Option<&Item> {
        self.index.get(fingerprint).and_then(|&i| self.items.get(i))
    }

    pub(super) fn selected_item(&self) -> Option<&Item> {
        self.selected.as_deref().and_then(|fp| self.item(fp))
    }

    /// Whether the findings list and the viewer show item `idx` under the filters.
    pub(super) fn shown(&self, idx: usize) -> bool {
        let Some(item) = self.items.get(idx) else {
            return false;
        };
        matches!(
            (self.state_filter, self.status_of(item)),
            (StateFilter::Active, Status::Open | Status::Confirmed)
                | (StateFilter::Open, Status::Open)
                | (StateFilter::Confirmed, Status::Confirmed)
                | (StateFilter::Dismissed, Status::Dismissed)
                | (StateFilter::Fixed, Status::Fixed)
        )
    }

    /// Takes a new set of findings and what was decided about them; the tree, the list and
    /// the open file's rows are built from it. `files` is the folder's listing.
    pub(super) fn apply(
        &mut self,
        files: Vec<String>,
        items: Vec<Item>,
        triage: HashMap<String, Triage>,
        excluded: HashSet<String>,
    ) {
        let mut paths = files;
        paths.extend(items.iter().map(|i| i.f.file.clone()));
        paths.sort_unstable();
        paths.dedup();
        self.paths = Arc::new(paths);
        let mut items = items;
        items.sort_by(|a, b| {
            (&a.f.file, a.f.line, a.f.col, &a.f.rule_id).cmp(&(
                &b.f.file,
                b.f.line,
                b.f.col,
                &b.f.rule_id,
            ))
        });
        self.index = items
            .iter()
            .enumerate()
            .map(|(i, it)| (it.f.fingerprint.clone(), i))
            .collect();
        self.by_file.clear();
        for (i, it) in items.iter().enumerate() {
            self.by_file.entry(it.f.file.clone()).or_default().push(i);
        }
        self.items = Arc::new(items);
        self.triage = triage;
        self.excluded = excluded;
        if self
            .selected
            .as_deref()
            .is_some_and(|fp| !self.index.contains_key(fp))
        {
            self.selected = None;
            self.step = None;
        }
        self.refresh();
    }

    /// Counts, the tree, the list and the open file's rows again, after a change to the
    /// findings, their triage or a filter.
    pub(super) fn refresh(&mut self) {
        let mut counts: HashMap<String, Counts> = HashMap::new();
        for idx in 0..self.items.len() {
            if self.shown(idx) {
                let f = &self.items[idx].f;
                counts.entry(f.file.clone()).or_default().add(f.level);
            }
        }
        self.counts = counts;
        self.rebuild_tree();
        self.rebuild_list();
        self.rebuild_rows();
    }

    /// The tree, again from the paths, the folds and the filter.
    pub(super) fn rebuild_tree(&mut self) {
        self.tree_builds += 1;
        self.tree = Arc::new(build_tree(
            &self.paths,
            &self.counts,
            &self.folds,
            self.filter.trim(),
        ));
    }

    pub(super) fn rebuild_list(&mut self) {
        let needle = self.filter.trim().to_lowercase();
        let mut list: Vec<usize> = (0..self.items.len())
            .filter(|&i| {
                self.shown(i) && {
                    let f = &self.items[i].f;
                    needle.is_empty()
                        || f.file.to_lowercase().contains(&needle)
                        || f.rule_id.to_lowercase().contains(&needle)
                        || f.message.to_lowercase().contains(&needle)
                }
            })
            .collect();
        list.sort_by_key(|&i| {
            let f = &self.items[i].f;
            (level_rank(f.level), f.file.as_str(), f.line, f.col)
        });
        self.list = Arc::new(list);
    }

    /// The viewer's rows: the lines of the open file with the findings under their lines.
    pub(super) fn rebuild_rows(&mut self) {
        let v = &mut self.viewer;
        v.rev = v.rev.wrapping_add(1);
        let (Some(doc), Some(file)) = (v.doc.clone(), v.file.clone()) else {
            v.rows = Arc::default();
            v.line_row = Arc::default();
            v.marks = Arc::default();
            return;
        };
        let here: Vec<usize> = self
            .by_file
            .get(&file)
            .map(|v| v.iter().copied().filter(|&i| self.shown(i)).collect())
            .unwrap_or_default();
        let n = doc.lines.len() as u32;
        let mut rows = Vec::with_capacity(doc.lines.len() + here.len());
        let mut line_row = Vec::with_capacity(doc.lines.len());
        let mut next = here.iter().peekable();
        for line in 1..=n {
            line_row.push(rows.len() as u32);
            rows.push(VRow::Line(line));
            while let Some(&&i) = next.peek() {
                // A finding past the file's end (a stale line) hangs off the last line.
                if self.items[i].f.line <= line || line == n {
                    rows.push(VRow::Finding(i));
                    next.next();
                } else {
                    break;
                }
            }
        }
        let marks = self.line_marks(&file, &doc, &here);
        let v = &mut self.viewer;
        v.rows = Arc::new(rows);
        v.line_row = Arc::new(line_row);
        v.marks = Arc::new(marks);
    }

    /// The gutter marks of `file`: where its shown findings start, and the chosen finding's
    /// trace steps and covered part.
    fn line_marks(&self, file: &str, doc: &Doc, here: &[usize]) -> HashMap<u32, Mark> {
        let mut marks: HashMap<u32, Mark> = HashMap::new();
        for &i in here {
            let f = &self.items[i].f;
            let m = marks.entry(f.line).or_default();
            if m.level.is_none_or(|l| level_rank(f.level) < level_rank(l)) {
                m.level = Some(f.level);
            }
        }
        let Some(item) = self.selected_item() else {
            return marks;
        };
        let f = &item.f;
        if f.file == file {
            let last = f.end_line.max(f.line).min(f.line + 50);
            for line in f.line..=last {
                let len = doc.line(line).chars().count() as u32 + 1;
                let from = if line == f.line { f.col.max(1) } else { 1 };
                let to = if line == f.end_line.max(f.line) && f.end_col > from {
                    f.end_col.min(len)
                } else {
                    len
                };
                marks.entry(line).or_default().span = Some((from, to.max(from)));
            }
        }
        for (n, t) in f.trace.iter().enumerate() {
            if t.file == file {
                marks.entry(t.line).or_default().step = Some((n, t.role, self.step == Some(n)));
            }
        }
        marks
    }

    /// The Penta finding id each finding is linked to, as shown beside it.
    pub(super) fn linked(&self, fingerprint: &str) -> Option<&str> {
        self.triage
            .get(fingerprint)
            .and_then(|t| t.linked_finding_id.as_deref())
    }

    pub(super) fn is_excluded(&self, file: &str) -> bool {
        self.excluded.contains(file) || domain::review::is_sensitive_path(file)
    }

    pub(super) fn reason(&self) -> DismissReason {
        DismissReason::ALL
            .get(self.reason)
            .copied()
            .unwrap_or(DismissReason::FalsePositive)
    }
}

pub(super) fn level_rank(l: Level) -> u8 {
    match l {
        Level::Error => 0,
        Level::Warning => 1,
        Level::Note => 2,
    }
}

/// The tree of `paths` (sorted, unique): a row per folder and file, a folded folder hiding its
/// contents, the findings counts of each file and, summed, of each folder. A `filter` keeps
/// the files whose path has it, every folder above them open.
pub(super) fn build_tree(
    paths: &[String],
    counts: &HashMap<String, Counts>,
    folds: &HashSet<String>,
    filter: &str,
) -> Vec<TreeRow> {
    let needle = filter.to_lowercase();
    let mut dirs: HashMap<&str, Counts> = HashMap::new();
    for (file, c) in counts {
        let mut end = 0;
        while let Some(at) = file[end..].find('/') {
            end += at;
            dirs.entry(&file[..end]).or_default().merge(*c);
            end += 1;
        }
    }
    let mut rows = Vec::new();
    let mut stack: Vec<&str> = Vec::new();
    let mut hidden: Option<usize> = None;
    for path in paths {
        if !needle.is_empty() && !path.to_lowercase().contains(&needle) {
            continue;
        }
        let comps: Vec<&str> = path.split('/').collect();
        let dirs_of = &comps[..comps.len() - 1];
        let common = stack
            .iter()
            .zip(dirs_of)
            .take_while(|(a, b)| a == b)
            .count();
        stack.truncate(common);
        if hidden.is_some_and(|h| h >= common) {
            hidden = None;
        }
        for (depth, name) in dirs_of.iter().enumerate().skip(common) {
            stack.push(name);
            let dir_path = comps[..=depth].join("/");
            let folded = needle.is_empty() && folds.contains(&dir_path);
            if hidden.is_none() {
                rows.push(TreeRow {
                    counts: dirs.get(dir_path.as_str()).copied().unwrap_or_default(),
                    path: dir_path,
                    name: (*name).to_string(),
                    depth: depth as u16,
                    dir: true,
                    open: !folded,
                });
            }
            if folded && hidden.is_none() {
                hidden = Some(depth);
            }
        }
        if hidden.is_none() {
            rows.push(TreeRow {
                counts: counts.get(path).copied().unwrap_or_default(),
                path: path.clone(),
                name: comps[comps.len() - 1].to_string(),
                depth: dirs_of.len() as u16,
                dir: false,
                open: false,
            });
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(list: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = list.iter().map(|s| (*s).to_string()).collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn the_tree_nests_folders_sums_their_counts_and_folds() {
        let p = paths(&["a/b/x.js", "a/b/y.js", "a/z.py", "top.rs"]);
        let mut counts = HashMap::new();
        let mut c = Counts::default();
        c.add(Level::Error);
        counts.insert("a/b/x.js".to_string(), c);
        let mut c2 = Counts::default();
        c2.add(Level::Warning);
        counts.insert("a/z.py".to_string(), c2);
        let rows = build_tree(&p, &counts, &HashSet::new(), "");
        let shape: Vec<(&str, u16, bool)> = rows
            .iter()
            .map(|r| (r.name.as_str(), r.depth, r.dir))
            .collect();
        assert_eq!(
            shape,
            [
                ("a", 0, true),
                ("b", 1, true),
                ("x.js", 2, false),
                ("y.js", 2, false),
                ("z.py", 1, false),
                ("top.rs", 0, false)
            ]
        );
        assert_eq!(rows[0].counts.total(), 2, "a folder sums the files in it");
        assert_eq!(rows[1].counts.total(), 1);
        let folded: HashSet<String> = ["a/b".to_string()].into();
        let rows = build_tree(&p, &counts, &folded, "");
        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "z.py", "top.rs"]);
        assert!(!rows[1].open);
        let folded: HashSet<String> = ["a".to_string()].into();
        let names: Vec<String> = build_tree(&p, &counts, &folded, "")
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, ["a", "top.rs"]);
        // A filter opens every folder above a match.
        let names: Vec<String> = build_tree(&p, &counts, &folded, "y.js")
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, ["a", "b", "y.js"]);
    }
}
