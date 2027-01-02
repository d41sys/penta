//! `penta-cli review`: the rules of Code review on a folder, or on what changed in it, for a
//! terminal and for CI.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

use clap::{Args, ValueEnum};
use domain::review::{self, Changes, Level, ReviewFinding, ScanReport, SkippedFile};
use domain::{CodeReviewError, ConfinedRepo};
use serde_json::json;

use crate::printable;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    Error,
    Warning,
    Note,
}

impl FailOn {
    fn level(self) -> Level {
        match self {
            Self::Error => Level::Error,
            Self::Warning => Level::Warning,
            Self::Note => Level::Note,
        }
    }
}

#[derive(Debug, Args)]
pub struct ReviewArgs {
    /// The folder to review. Nothing in it is run. Folders of built or installed code
    /// (node_modules, dist, build, target) are left out.
    #[arg(default_value = ".")]
    folder: PathBuf,
    /// Review only what the folder changed since it left this branch or commit, new files and
    /// uncommitted work included. A changed workflow or agent settings file is reviewed whole.
    /// In CI, fetch the whole history first.
    #[arg(long)]
    base: Option<String>,
    /// With `--base`, also report what did not change in the changed files. It never fails the run.
    #[arg(long, requires = "base")]
    all: bool,
    /// Leave this file or folder out. The report says so. Can be given more than once.
    #[arg(long, value_name = "PATH")]
    exclude: Vec<String>,
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
    /// Write the report to this file.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Exit with code 2 when a finding is this serious or more.
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,
}

/// Runs the review. Exit code 2 when `--fail-on` is met, 3 when something was not read and the
/// rest would have passed.
pub fn run(args: &ReviewArgs) -> Result<ExitCode, String> {
    let repo =
        ConfinedRepo::open(&args.folder).map_err(|e| format!("{}: {e}", args.folder.display()))?;
    let screen = |text: &str| plugins::blocked_text(text);
    let never = AtomicBool::new(false);
    let report = match &args.base {
        Some(base) => Changes::read(&repo, base, None, &args.exclude)
            .map_err(|e| cannot_compare(base, &e))?
            .scan(&repo, &screen, &never),
        None => {
            review::scan_folder(&repo, &args.exclude, &screen, &never).map_err(|e| e.to_string())?
        }
    };
    let counts = |f: &ReviewFinding| args.base.is_none() || f.in_diff;
    let failed = args.fail_on.is_some_and(|limit| {
        report
            .findings
            .iter()
            .any(|f| counts(f) && f.level <= limit.level())
    });
    let shown: Vec<ReviewFinding> = report
        .findings
        .iter()
        .filter(|f| args.all || counts(f))
        .cloned()
        .collect();
    let shown = protect::safe_review_findings(&shown);
    let text = match args.format {
        Format::Text => text(&shown, &report, &args.exclude),
        Format::Json => {
            let skipped: Vec<_> = report
                .skipped
                .iter()
                .map(|s| json!({"file": s.file, "reason": s.reason, "missed": s.missed}))
                .collect();
            let whole = json!({
                "base": args.base,
                "excluded": args.exclude,
                "scanned": report.scanned,
                "skipped": skipped,
                "skipped_total": report.skipped_total,
                "incomplete": report.incomplete,
                "cut": report.cut,
                "findings": shown,
            });
            protect::SecretScanner::new()
                .redact_safe_strings(&whole)
                .and_then(|(safe, _)| serde_json::to_string_pretty(&safe))
                .map(|json| escaped(&json))
                .map_err(|e| e.to_string())?
        }
        Format::Sarif => {
            let (shown, report) =
                placed(&review::place_in_repository(&repo), shown, report.clone());
            escaped(&protect::safe_review_sarif(
                &shown,
                &HashMap::new(),
                Some(&report),
            ))
        }
    };
    match &args.out {
        // The folder under review may have put a link there.
        Some(path) => {
            no_link_on_the_way(&args.folder, path)?;
            crate::write_private_no_symlink(path, text.as_bytes())?;
        }
        None => println!("{}", text.trim_end()),
    }
    Ok(if failed {
        ExitCode::from(2)
    } else if report.incomplete {
        eprintln!(
            "Not everything could be read, so this is not a pass. What needs no review can be left out with --exclude."
        );
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    })
}

/// The report with its files named from the top of the repository, as GitHub reads them.
fn placed(
    place: &str,
    mut findings: Vec<ReviewFinding>,
    mut report: ScanReport,
) -> (Vec<ReviewFinding>, ScanReport) {
    let files = findings
        .iter_mut()
        .flat_map(|f| f.trace.iter_mut().map(|s| &mut s.file).chain([&mut f.file]))
        .chain(report.skipped.iter_mut().map(|s| &mut s.file));
    for file in files {
        file.insert_str(0, place);
    }
    (findings, report)
}

/// Refuses a path that goes through a linked folder of the folder under review.
fn no_link_on_the_way(folder: &Path, out: &Path) -> Result<(), String> {
    let whole = |p: &Path| std::path::absolute(p).map_err(|e| format!("{}: {e}", p.display()));
    let (mut at, out) = (whole(folder)?, whole(out)?);
    let Some(inside) = out.parent().and_then(|p| p.strip_prefix(&at).ok()) else {
        return Ok(());
    };
    for part in inside.components() {
        at.push(part);
        if at.is_symlink() {
            return Err(format!(
                "{} is a link",
                printable(&at.display().to_string())
            ));
        }
    }
    Ok(())
}

fn cannot_compare(base: &str, e: &CodeReviewError) -> String {
    let hint = match e {
        CodeReviewError::GitMarksOff { reason } if reason.contains("configuration") => {
            " Git is not started here. In GitHub Actions, give actions/checkout `persist-credentials: false`."
        }
        CodeReviewError::GitCommandFailed { .. } => {
            " Is the base fetched? In GitHub Actions, give actions/checkout `fetch-depth: 0`."
        }
        _ => "",
    };
    format!("cannot compare with {}: {e}.{hint}", printable(base))
}

/// JSON with the characters a terminal acts on, or hides, written as escapes, and `##[` too:
/// GitHub's log takes it as an order anywhere in a line.
fn escaped(json: &str) -> String {
    let json = json.replace("##[", "##\\u005b");
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        let hides = matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
        if hides || c.is_control() && c != '\n' {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// A file as a line starts with it: GitHub's log takes a line that starts with `::` as an order.
fn place(file: &str) -> String {
    let order = file.trim_start().starts_with(':');
    format!("{}{}", if order { "./" } else { "" }, printable(file))
}

fn text(findings: &[ReviewFinding], report: &ScanReport, exclude: &[String]) -> String {
    let mut out = String::new();
    for f in findings {
        out.push_str(&format!(
            "{}:{}:{}: {} {}\n  {}\n",
            place(&f.file),
            f.line,
            f.col,
            f.level.as_str(),
            printable(&f.rule_id),
            printable(&f.message)
        ));
        for s in &f.trace {
            out.push_str(&format!(
                "    {}:{} {}\n",
                place(&s.file),
                s.line,
                printable(&s.message)
            ));
        }
    }
    if !findings.is_empty() {
        out.push('\n');
    }
    let of = |level| findings.iter().filter(|f| f.level == level).count();
    out.push_str(&format!(
        "{} files read, {} skipped. Errors: {}, warnings: {}, notes: {}{}\n",
        report.scanned,
        report.skipped_total,
        of(Level::Error),
        of(Level::Warning),
        of(Level::Note),
        if report.incomplete {
            ". Not complete"
        } else {
            ""
        }
    ));
    let named = |s: &&SkippedFile| s.missed || review::is_vendored(&s.file);
    for s in report.skipped.iter().filter(named) {
        let why = printable(&s.reason);
        out.push_str(&format!("  not read: {} ({why})\n", place(&s.file)));
    }
    if report.cut {
        out.push_str("  not read: the files past the most one review looks at\n");
    }
    for path in exclude {
        out.push_str(&format!("  left out: {}\n", printable(path)));
    }
    // As in `escaped`.
    let out = out.replace("##[", "## [");
    protect::SecretScanner::new().redact_safe(&out).0
}
