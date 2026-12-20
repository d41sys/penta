//! `penta agent --diff-base <ref>`: scope a code review to a change set (CI diff mode).
//!
//! The change set is `git diff <base>..<head>` run through the hardened git runner of the
//! domain crate. It limits the run in three ways: the objective names the changed files and
//! added line ranges, the repository tools show only the changed files, and the report keeps
//! only findings on added lines. The built-in rules scan the changed files before any model is
//! asked, so the SARIF report and the `--fail-on` gate have a deterministic part.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use domain::code_review::{ConfinedRepo, FileChangeKind};
use domain::review::{
    Level, ReviewFinding, changed_lines, export_sarif, mark_in_diff, removed_guard_findings,
    scan_files,
};
use domain::{FindingRecord, WorkspaceLayout, WorkspaceStore};
use serde_json::Value;

use crate::doctor::{GateFilter, GateFinding, GateLane, SeverityThreshold, evaluate_severity_gate};

/// Files named in the objective; the rest are counted.
const MAX_FILES_IN_OBJECTIVE: usize = 150;
const MAX_RANGES_PER_FILE: usize = 12;

/// A change set and what the built-in rules found on its added lines.
#[derive(Debug)]
pub struct DiffReview {
    pub base: String,
    pub head: String,
    /// Changed, non-deleted, non-binary files, relative to the repository root.
    pub files: BTreeSet<String>,
    /// Added line ranges per file.
    pub added: HashMap<String, Vec<(u32, u32)>>,
    /// Built-in rule findings on added lines, and removed authentication checks.
    pub static_findings: Vec<ReviewFinding>,
}

impl DiffReview {
    pub fn load(repo_root: &Path, base: &str, head: &str) -> Result<Self, String> {
        let repo = ConfinedRepo::open(repo_root).map_err(|e| e.to_string())?;
        let diff = repo.git_diff(base, head).map_err(|e| e.to_string())?;
        let files: BTreeSet<String> = diff
            .files
            .iter()
            .filter(|f| f.change_kind != FileChangeKind::Deleted && !f.is_binary)
            .map(|f| f.path.clone())
            .collect();
        let added = changed_lines(&diff);
        let listed: Vec<String> = files.iter().cloned().collect();
        let never = AtomicBool::new(false);
        let mut static_findings = scan_files(&repo, &listed, &never).findings;
        mark_in_diff(&mut static_findings, &added);
        static_findings.retain(|f| f.in_diff);
        for mut guard in removed_guard_findings(&diff) {
            guard.in_diff = true;
            static_findings.push(guard);
        }
        static_findings.sort_by(|a, b| {
            (a.level, &a.file, a.line, &a.rule_id).cmp(&(b.level, &b.file, b.line, &b.rule_id))
        });
        Ok(Self {
            base: base.to_string(),
            head: head.to_string(),
            files,
            added,
            static_findings,
        })
    }

    /// The operator's objective, preceded by the change set the run is limited to.
    pub fn scoped_objective(&self, objective: &str) -> String {
        let mut out = format!(
            "CHANGE-SET SCOPE. This run reviews only the change from `{}` to `{}`. Read the changed files with `read_repo_file` (other files are not available) and report only issues on the added lines below, or that those lines make reachable. Do not report on unchanged code.\nChanged files and added line ranges:\n",
            self.base, self.head
        );
        for file in self.files.iter().take(MAX_FILES_IN_OBJECTIVE) {
            let mut ranges = self.added.get(file).cloned().unwrap_or_default();
            ranges.sort_unstable();
            let shown: Vec<String> = ranges
                .iter()
                .take(MAX_RANGES_PER_FILE)
                .map(|&(a, b)| {
                    if a == b {
                        a.to_string()
                    } else {
                        format!("{a}-{b}")
                    }
                })
                .collect();
            let more = ranges.len().saturating_sub(MAX_RANGES_PER_FILE);
            out.push_str(&format!("- {file}: lines {}", shown.join(", ")));
            if more > 0 {
                out.push_str(&format!(" (+{more} more ranges)"));
            }
            out.push('\n');
        }
        if self.files.len() > MAX_FILES_IN_OBJECTIVE {
            out.push_str(&format!(
                "- and {} more changed files\n",
                self.files.len() - MAX_FILES_IN_OBJECTIVE
            ));
        }
        out.push_str("\nObjective:\n");
        out.push_str(objective);
        out
    }

    pub fn repo_scope(&self) -> Arc<BTreeSet<String>> {
        Arc::new(self.files.clone())
    }

    /// Write the SARIF report (when asked) and apply the `--fail-on` gate. Findings the run
    /// stored since `since_ms` join the built-in ones.
    pub fn finish(
        &self,
        layout: &WorkspaceLayout,
        since_ms: i64,
        sarif_out: Option<&Path>,
        fail_on: Option<SeverityThreshold>,
    ) -> Result<Option<ExitCode>, String> {
        let store = WorkspaceStore::open(&layout.db_file).map_err(|e| e.to_string())?;
        let run_findings: Vec<FindingRecord> = store
            .list_findings()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|f| f.created_at_ms >= since_ms)
            .collect();
        println!(
            "Diff {}..{}: {} changed file(s), {} finding(s) on added lines from the built-in rules, {} finding(s) from the agent run.",
            self.base,
            self.head,
            self.files.len(),
            self.static_findings.len(),
            run_findings.len()
        );
        if let Some(path) = sarif_out {
            let body = self.sarif(&run_findings)?;
            crate::write_private_no_symlink(path, body.as_bytes())?;
            println!("SARIF report written to {}", path.display());
        }
        let Some(threshold) = fail_on else {
            return Ok(None);
        };
        let gated: Vec<GateFinding> = self
            .static_findings
            .iter()
            .map(|f| GateFinding {
                lane: domain::FindingLane::default(),
                record: FindingRecord {
                    id: f.fingerprint.clone(),
                    title: f.message.clone(),
                    severity: level_severity(f.level).to_string(),
                    vuln_class: f.cwe.clone().unwrap_or_else(|| f.rule_id.clone()),
                    status: "open".to_string(),
                    asset_id: Some(f.file.clone()),
                    traffic_id: None,
                    summary: f.message.clone(),
                    poc_script: None,
                    created_at_ms: 0,
                },
            })
            .chain(run_findings.into_iter().map(|record| GateFinding {
                lane: domain::FindingLane::default(),
                record,
            }))
            .collect();
        let gate = evaluate_severity_gate(
            &gated,
            threshold,
            false,
            GateLane::Any,
            &GateFilter::default(),
        );
        if gate.breached {
            println!(
                "Gate failed: {} finding(s) at or above {}.",
                gate.breaching_count,
                threshold.as_str()
            );
            return Ok(Some(ExitCode::from(2)));
        }
        println!("Gate passed: nothing at or above {}.", threshold.as_str());
        Ok(None)
    }

    /// One SARIF document: the built-in findings with file and line, then the agent run's.
    fn sarif(&self, run_findings: &[FindingRecord]) -> Result<String, String> {
        let mut doc: Value =
            serde_json::from_str(&export_sarif(&self.static_findings, &HashMap::new()))
                .map_err(|e| e.to_string())?;
        if !run_findings.is_empty()
            && let Some(runs) = doc.get_mut("runs").and_then(Value::as_array_mut)
            && let Some(more) = crate::render_sarif(run_findings)
                .get("runs")
                .and_then(Value::as_array)
        {
            runs.extend(more.iter().cloned());
        }
        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
    }
}

const fn level_severity(level: Level) -> &'static str {
    match level {
        Level::Error => "high",
        Level::Warning => "medium",
        Level::Note => "low",
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::process::Command;

    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .status()
            .expect("git runs");
        assert!(status.success(), "git {args:?}");
    }

    fn repo_with_change() -> tempfile_dir::Dir {
        let dir = tempfile_dir::Dir::new();
        let p = dir.path();
        git(p, &["init", "-q", "-b", "main"]);
        std::fs::write(
            p.join("old.py"),
            "import os\ncmd = input()\nos.system(cmd)\n",
        )
        .expect("write");
        std::fs::write(p.join("app.py"), "def f(x):\n    return x\n").expect("write");
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "base"]);
        std::fs::write(
            p.join("app.py"),
            "import os\ndef f(x):\n    return x\n\ndef g():\n    cmd = input()\n    os.system(cmd)\n",
        )
        .expect("write");
        std::fs::write(p.join("new.txt"), "nothing\n").expect("write");
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "change"]);
        dir
    }

    mod tempfile_dir {
        use std::path::{Path, PathBuf};
        pub struct Dir(PathBuf);
        impl Dir {
            pub fn new() -> Self {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let p = std::env::temp_dir().join(format!("penta-diff-{}-{n}", std::process::id()));
                std::fs::create_dir_all(&p).expect("mkdir");
                Self(p)
            }
            pub fn path(&self) -> &Path {
                &self.0
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn scope_holds_only_changed_files_and_added_lines() {
        let dir = repo_with_change();
        let review = DiffReview::load(dir.path(), "HEAD~1", "HEAD").expect("load");
        assert_eq!(
            review.files.iter().map(String::as_str).collect::<Vec<_>>(),
            ["app.py", "new.txt"]
        );
        assert!(!review.files.contains("old.py"));
        let objective = review.scoped_objective("find bugs");
        assert!(objective.contains("- app.py: lines"));
        assert!(!objective.contains("old.py"));
        assert!(objective.ends_with("find bugs"));
    }

    #[test]
    fn static_findings_are_limited_to_added_lines() {
        let dir = repo_with_change();
        let review = DiffReview::load(dir.path(), "HEAD~1", "HEAD").expect("load");
        assert!(
            review.static_findings.iter().any(|f| f.file == "app.py"),
            "the added command injection is found"
        );
        assert!(
            review.static_findings.iter().all(|f| f.file != "old.py"),
            "an unchanged file must not be reported"
        );
        assert!(review.static_findings.iter().all(|f| {
            review.added[&f.file]
                .iter()
                .any(|&(a, b)| f.line >= a && f.line <= b)
        }));
    }

    #[test]
    fn unknown_base_is_an_error() {
        let dir = repo_with_change();
        assert!(DiffReview::load(dir.path(), "no-such-ref", "HEAD").is_err());
    }
}
