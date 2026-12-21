//! `code_review`: pattern and taint analysis of the workspace's source folder.

use std::sync::atomic::AtomicBool;

use domain::ConfinedRepo;
use domain::review::{Level, ReviewFinding, scan_files};
use plugins::{ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin, ToolOutput};
use policy::{ActionRisk, EffectClass};
use serde_json::{Value, json};

use super::{Candidate, NativeEngine, clip, failed, int_arg, invalid, save_candidate, string_list};

const MAX_FILES_PER_CALL: usize = 2_000;
const FINDINGS_LISTED: usize = 40;

pub(super) struct CodeReview;

const fn severity(level: Level) -> &'static str {
    match level {
        Level::Error => "high",
        Level::Warning => "medium",
        Level::Note => "low",
    }
}

impl NativeEngine for CodeReview {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "code_review".to_string(),
            description: "Analyse the workspace's source folder with Penta's built-in rules and taint tracking: injection, \
                          unsafe deserialisation, weak crypto, hard-coded credentials, path handling and more, each with the \
                          source-to-sink trace. Give `files` (paths inside the folder) or leave it empty to scan the whole \
                          folder. Findings are stored as candidates."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "files": { "type": "array", "items": { "type": "string" }, "description": "Paths relative to the source folder." },
                    "limit": { "type": "integer", "description": "Findings to list (default 40)." }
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
            tags: plugins::tags(["code"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let root = cx.repo_root.ok_or_else(|| {
                ToolError::Failed("no source folder is set for this workspace".into())
            })?;
            let repo = ConfinedRepo::open(root).map_err(failed)?;
            let mut files = string_list(args, "files", MAX_FILES_PER_CALL)?;
            if files.is_empty() {
                files = repo.list_files(MAX_FILES_PER_CALL).map_err(failed)?;
            }
            if files.iter().any(|f| f.contains('\0')) {
                return Err(invalid("a file path holds a NUL byte"));
            }
            let limit = int_arg(args, "limit", FINDINGS_LISTED, 1, 200)?;
            let never = AtomicBool::new(false);
            let cancel = cx.cancel.unwrap_or(&never);
            let report = tokio::task::block_in_place(|| scan_files(&repo, &files, cancel));
            let mut stored = 0_usize;
            for finding in &report.findings {
                if save_review_finding(cx, finding).is_some() {
                    stored += 1;
                }
            }
            let mut text = format!(
                "code_review: {} file(s) scanned, {} skipped, {} finding(s){}{}; {} stored as candidates.",
                report.scanned,
                report.skipped_total,
                report.findings.len(),
                if report.truncated {
                    " (more than the cap; the first are kept)"
                } else {
                    ""
                },
                if report.cancelled { ", cancelled" } else { "" },
                stored,
            );
            for f in report.findings.iter().take(limit) {
                text.push_str(&format!(
                    "\n- [{}] {} {}:{} {}{}{}",
                    severity(f.level),
                    f.rule_id,
                    f.file,
                    f.line,
                    f.message,
                    f.cwe
                        .as_deref()
                        .map_or(String::new(), |c| format!(" ({c})")),
                    if f.trace.is_empty() {
                        String::new()
                    } else {
                        format!(" [trace of {} step(s)]", f.trace.len())
                    },
                ));
            }
            Ok(ToolOutput::text(clip(text)))
        })
    }
}

fn save_review_finding(cx: &ToolCx<'_>, f: &ReviewFinding) -> Option<String> {
    let place = format!("{}:{}", f.file, f.line);
    save_candidate(
        cx,
        Candidate {
            vuln_class: f.cwe.as_deref().unwrap_or(&f.rule_id),
            asset: "source",
            place: &place,
            title: format!("{} ({})", f.message, f.rule_id),
            severity: severity(f.level),
            summary: format!(
                "{}\n\nRule: {}\nLocation: {}:{}:{}\nTrace steps: {}",
                f.message,
                f.rule_id,
                f.file,
                f.line,
                f.col,
                f.trace.len()
            ),
            traffic_id: None,
        },
    )
}
