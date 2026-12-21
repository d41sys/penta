//! `iac_scan`: Dockerfile, Kubernetes manifest and Terraform checks over the source folder.

use domain::ConfinedRepo;
use domain::iac::{IacOptions, scan_files};
use domain::supply::date_utc;
use plugins::{ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin, ToolOutput};
use policy::{ActionRisk, EffectClass};
use serde_json::{Value, json};

use super::{Candidate, NativeEngine, clip, failed, save_candidate, string_list};
use crate::ingest::now_ms;

const MAX_FILES_PER_CALL: usize = 20_000;
const FINDINGS_LISTED: usize = 40;
const MAX_SUPPRESSED_SAVED: usize = 200;

pub(super) struct IacScan;

impl NativeEngine for IacScan {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "iac_scan".to_string(),
            description: "Check Dockerfiles, Kubernetes manifests and Terraform files in the source folder against \
                          Penta's built-in infrastructure rules (privileged containers, open security groups, public \
                          buckets, secrets in configuration, unpinned images, wildcard IAM and more). Every finding gives \
                          the rule id and the exact line range. Silence a finding in the file with a \
                          `penta:ignore=RULE-ID` comment (optionally `exp=YYYY-MM-DD`). Findings are saved as candidates."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "files": { "type": "array", "items": { "type": "string" } } },
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Passive,
                class: EffectClass::Read,
                reaches_target: false,
                writes_workspace: true,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["code", "cloud"]),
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
            let today = date_utc(now_ms() / 1000);
            let report = scan_files(
                &repo,
                &files,
                &|| cx.is_cancelled(),
                IacOptions { today: &today },
            );
            let mut stored = 0_usize;
            for f in &report.findings {
                let place = format!("{}:{}-{}", f.file, f.start_line, f.end_line);
                let saved = save_candidate(
                    cx,
                    Candidate {
                        vuln_class: &f.rule_id,
                        asset: "source",
                        place: &place,
                        title: format!("{} ({})", f.title, f.rule_id),
                        severity: f.severity.as_str(),
                        summary: format!(
                            "{}\n\nRule: {} ({})\nResource: {}\nLocation: {}:{}-{}\nFix: {}",
                            f.message,
                            f.rule_id,
                            f.cwe,
                            f.resource,
                            f.file,
                            f.start_line,
                            f.end_line,
                            f.resolution
                        ),
                        traffic_id: None,
                    },
                );
                stored += usize::from(saved.is_some());
            }
            // What an ignore comment hid stays on record: one info finding per silenced
            // finding, and a finding for every ignore that covers more than one setting.
            for f in report.suppressed.iter().take(MAX_SUPPRESSED_SAVED) {
                let line = f.ignored_by.unwrap_or(0);
                let place = format!("{}:{}-{}#ignored", f.file, f.start_line, f.end_line);
                save_candidate(
                    cx,
                    Candidate {
                        vuln_class: "iac-ignored",
                        asset: "source",
                        place: &place,
                        title: format!("{} silenced by an ignore comment in {}", f.rule_id, f.file),
                        severity: "info",
                        summary: format!(
                            "{} ({}) at {}:{}-{} is silenced by the `penta:ignore` comment on line {line}.",
                            f.title, f.rule_id, f.file, f.start_line, f.end_line
                        ),
                        traffic_id: None,
                    },
                );
            }
            let broad: Vec<_> = report.ignores.iter().filter(|n| n.is_broad()).collect();
            for n in &broad {
                let place = format!("{}:{}#broad-ignore", n.file, n.line);
                save_candidate(
                    cx,
                    Candidate {
                        vuln_class: "iac-broad-ignore",
                        asset: "source",
                        place: &place,
                        title: format!("Broad ignore comment in {}", n.file),
                        severity: "medium",
                        summary: format!(
                            "`penta:ignore{}={}` on line {} of {} hides {} finding(s) and any added later. Check who added it and why.",
                            if n.whole_file { "-file" } else { "" },
                            n.ids.join(","),
                            n.line,
                            n.file,
                            n.silenced
                        ),
                        traffic_id: None,
                    },
                );
            }
            let mut text = format!(
                "iac_scan: {} file(s) checked, {} finding(s) ({stored} saved), {} silenced by ignore comments.",
                report.scanned,
                report.findings.len(),
                report.suppressed.len(),
            );
            if report.cancelled {
                text.push_str(" The run was cancelled before every file was read.");
            }
            if report.truncated {
                text.push_str(" The finding limit was reached; fix these and run again.");
            }
            for n in &broad {
                text.push_str(&format!(
                    "\nbroad ignore: {}:{} ({}{}) hides {} finding(s)",
                    n.file,
                    n.line,
                    if n.whole_file { "whole file, " } else { "" },
                    n.ids.join(","),
                    n.silenced
                ));
            }
            for f in report.suppressed.iter().take(FINDINGS_LISTED) {
                text.push_str(&format!(
                    "\nsilenced: {} {}:{}-{} (ignore on line {})",
                    f.rule_id,
                    f.file,
                    f.start_line,
                    f.end_line,
                    f.ignored_by.unwrap_or(0)
                ));
            }
            for (file, why) in report.skipped.iter().take(5) {
                text.push_str(&format!("\nskipped {file}: {why}"));
            }
            for f in report.findings.iter().take(FINDINGS_LISTED) {
                text.push_str(&format!(
                    "\n- [{}] {} {}:{}-{} {}",
                    f.severity.as_str(),
                    f.rule_id,
                    f.file,
                    f.start_line,
                    f.end_line,
                    f.message
                ));
            }
            Ok(ToolOutput::text(clip(text)))
        })
    }
}
