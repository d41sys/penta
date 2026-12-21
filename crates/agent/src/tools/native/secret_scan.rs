//! `secret_scan`: secrets and personal data in a piece of text or in the source folder.

use domain::ConfinedRepo;
use plugins::{ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin, ToolOutput};
use policy::{ActionRisk, EffectClass};
use protect::{ScanSurface, SecretScanHit, SecretScanner};
use serde_json::{Value, json};

use super::{NativeEngine, clip, failed, invalid, opt_str_arg, string_list};

const MAX_TEXT_BYTES: usize = 1024 * 1024;
const MAX_FILES: usize = 2_000;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const HITS_LISTED: usize = 50;

pub(super) struct SecretScan;

impl NativeEngine for SecretScan {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "secret_scan".to_string(),
            description: "Find API keys, tokens, private keys, passwords and personal data. Give `text` to scan a piece of \
                          text, or `files` (paths inside the source folder; empty scans the whole folder). Results show a \
                          masked preview and a fingerprint, never the secret itself."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "files": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Passive,
                class: EffectClass::Read,
                reaches_target: false,
                writes_workspace: false,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["code", "cloud"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let scanner = SecretScanner::new();
            let mut hits: Vec<SecretScanHit> = Vec::new();
            let mut scanned = 0_usize;
            if let Some(text) = opt_str_arg(args, "text")? {
                if text.len() > MAX_TEXT_BYTES {
                    return Err(invalid(format!(
                        "'text' is longer than {MAX_TEXT_BYTES} bytes"
                    )));
                }
                hits.extend(scanner.scan_text(
                    text,
                    ScanSurface::RepositoryFile,
                    "text",
                    None,
                    None,
                ));
                scanned = 1;
            } else {
                let root = cx.repo_root.ok_or_else(|| {
                    ToolError::Failed("no source folder is set for this workspace".into())
                })?;
                let repo = ConfinedRepo::open(root).map_err(failed)?;
                let mut files = string_list(args, "files", MAX_FILES)?;
                if files.is_empty() {
                    files = repo.list_files(MAX_FILES).map_err(failed)?;
                }
                for file in files {
                    if cx.is_cancelled() {
                        break;
                    }
                    // A binary or oversized file is skipped, as the whole-folder scan skips it.
                    let Ok(text) = repo.read_file_to_string_with_limit(&file, MAX_FILE_BYTES)
                    else {
                        continue;
                    };
                    scanned += 1;
                    hits.extend(scanner.scan_text(
                        &text,
                        ScanSurface::RepositoryFile,
                        &file,
                        None,
                        None,
                    ));
                }
            }
            let mut text = format!(
                "secret_scan: {scanned} source(s) scanned, {} hit(s).",
                hits.len()
            );
            for hit in hits.iter().take(HITS_LISTED) {
                text.push_str(&format!(
                    "\n- [{}] {} at {}:{} `{}` (fingerprint {}); fix: {}",
                    hit.severity,
                    hit.title,
                    hit.location,
                    hit.line,
                    hit.masked_preview,
                    hit.fingerprint_blake3.chars().take(12).collect::<String>(),
                    hit.remediation,
                ));
            }
            Ok(ToolOutput::text(clip(text)))
        })
    }
}
