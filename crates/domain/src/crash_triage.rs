//! Crash trace parsing, CWE/severity classification, deterministic BLAKE3 deduplication,
//! and finding promotion for ASan, UBSan, Frida native backtraces, and GDB/LLDB traces.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::store::{FindingRecord, StoreError, WorkspaceStore};

/// Maximum accepted crash trace input size (2 MiB).
pub const MAX_CRASH_TRACE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of stack frames retained per crash trace.
pub const MAX_CRASH_FRAMES: usize = 128;

const FINGERPRINT_FRAME_DEPTH: usize = 5;

/// Errors returned by [`parse_crash_trace`].
#[derive(Debug, Error)]
pub enum CrashTriageError {
    #[error("crash trace input too large: {size} bytes exceeds maximum {max} bytes")]
    InputTooLarge { size: usize, max: usize },
    #[error("crash trace is empty")]
    EmptyTrace,
    #[error("unrecognized crash trace format: {0}")]
    UnrecognizedFormat(String),
}

/// A single parsed stack frame in a crash trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashFrame {
    pub index: usize,
    pub function: String,
    pub location: String,
    /// The program counter the trace prints for the frame, when it prints one. For frame 0 it
    /// is the faulting instruction; for the others, the address the call returns to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc: Option<u64>,
}

/// Structured triage report produced by [`parse_crash_trace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashTriageReport {
    pub sanitizer: String,
    pub bug_class: String,
    pub cwe: String,
    pub severity: String,
    pub fingerprint: String,
    pub frames: Vec<CrashFrame>,
    pub summary: String,
}

/// Parse an ASan, UBSan, Frida native exception, or GDB/LLDB backtrace into a
/// classified, deterministically fingerprinted [`CrashTriageReport`].
pub fn parse_crash_trace(raw: &str) -> Result<CrashTriageReport, CrashTriageError> {
    if raw.len() > MAX_CRASH_TRACE_BYTES {
        return Err(CrashTriageError::InputTooLarge {
            size: raw.len(),
            max: MAX_CRASH_TRACE_BYTES,
        });
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CrashTriageError::EmptyTrace);
    }

    let (sanitizer, bug_class, frames, raw_summary) = if looks_like_frida_json(trimmed) {
        parse_frida_json(trimmed)?
    } else if is_asan_trace(trimmed) {
        parse_asan(trimmed)
    } else if is_ubsan_trace(trimmed) {
        parse_ubsan(trimmed)
    } else if is_lldb_trace(trimmed) {
        parse_lldb(trimmed)
    } else if is_frida_text_trace(trimmed) {
        parse_frida_text(trimmed)
    } else if is_gdb_trace(trimmed) {
        parse_gdb(trimmed)
    } else {
        return Err(CrashTriageError::UnrecognizedFormat(
            "expected ASan, UBSan, Frida native exception, or GDB/LLDB backtrace".to_string(),
        ));
    };

    if frames.is_empty() && raw_summary.is_empty() {
        return Err(CrashTriageError::UnrecognizedFormat(
            "trace contained neither recognizable stack frames nor crash summary".to_string(),
        ));
    }

    let canonical_bug = canonicalize_bug_class(&bug_class);
    let (cwe, severity) = classify_bug_class(&canonical_bug);
    let fingerprint = compute_crash_fingerprint(&canonical_bug, &frames);

    let summary = if !raw_summary.is_empty() {
        raw_summary
    } else if let Some(top) = frames.first() {
        format!(
            "{sanitizer} detected {canonical_bug} ({cwe}) at {} ({})",
            top.function, top.location
        )
    } else {
        format!("{sanitizer} detected {canonical_bug} ({cwe})")
    };

    Ok(CrashTriageReport {
        sanitizer,
        bug_class: canonical_bug,
        cwe: cwe.to_string(),
        severity: severity.to_string(),
        fingerprint,
        frames,
        summary,
    })
}

/// Persist or deduplicate a triaged crash into the workspace findings ledger.
///
/// Deduplicates deterministically via `report.fingerprint` using
/// [`WorkspaceStore::upsert_finding_dedup_with_fingerprint`] and deterministic ID
/// `crash-<first 16 hex chars of fingerprint>`.
pub fn promote_crash_to_finding(
    store: &WorkspaceStore,
    report: &CrashTriageReport,
    target_label: &str,
) -> Result<FindingRecord, StoreError> {
    let target_clean = target_label.trim();
    let effective_fp = if report.fingerprint.trim().is_empty() {
        compute_crash_fingerprint(&report.bug_class, &report.frames)
    } else {
        report.fingerprint.trim().to_string()
    };

    let fp_prefix: String = effective_fp.chars().take(16).collect();
    let finding_id = if fp_prefix.is_empty() {
        "crash-unknown".to_string()
    } else {
        format!("crash-{fp_prefix}")
    };

    let subject = if !target_clean.is_empty() {
        target_clean.to_string()
    } else if let Some(top) = report.frames.first() {
        top.function.clone()
    } else {
        "target".to_string()
    };

    let title = format!("{} ({}) in {subject}", report.bug_class, report.sanitizer);

    let mut summary_lines = vec![
        report.summary.clone(),
        format!("Fingerprint: {effective_fp}"),
    ];
    if !report.frames.is_empty() {
        summary_lines.push("Top frames:".to_string());
        for frame in report.frames.iter().take(FINGERPRINT_FRAME_DEPTH) {
            summary_lines.push(format!(
                "  #{} {} ({})",
                frame.index, frame.function, frame.location
            ));
        }
    }

    let finding = FindingRecord {
        id: finding_id,
        title,
        severity: report.severity.clone(),
        vuln_class: report.cwe.clone(),
        status: "candidate".to_string(),
        asset_id: if target_clean.is_empty() {
            None
        } else {
            Some(format!("target:{target_clean}"))
        },
        traffic_id: None,
        summary: summary_lines.join("\n"),
        poc_script: None,
        created_at_ms: current_epoch_ms(),
    };

    let (persisted_id, _deduped) =
        store.upsert_finding_dedup_with_fingerprint(&finding, &effective_fp)?;

    match store.get_finding(&persisted_id)? {
        Some(record) => Ok(record),
        None => Ok(finding),
    }
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Format detectors
// ---------------------------------------------------------------------------

fn is_asan_trace(text: &str) -> bool {
    text.contains("AddressSanitizer") || text.contains("ERROR: LeakSanitizer")
}

fn is_ubsan_trace(text: &str) -> bool {
    text.contains("UndefinedBehaviorSanitizer") || text.contains("runtime error:")
}

fn is_lldb_trace(text: &str) -> bool {
    text.contains("frame #0:")
        || text.contains("stop reason =")
        || text.contains("EXC_BAD_ACCESS")
        || text.contains("EXC_BAD_INSTRUCTION")
}

fn looks_like_frida_json(text: &str) -> bool {
    text.starts_with('{')
        && (text.contains("\"backtrace\"")
            || text.contains("\"access-violation\"")
            || text.contains("\"illegal-instruction\"")
            || text.contains("\"memory\""))
}

fn is_frida_text_trace(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("frida")
        || lower.contains("access-violation")
        || lower.contains("thread.backtrace")
    {
        return true;
    }
    text.lines().any(looks_like_frida_frame_line)
}

fn looks_like_frida_frame_line(line: &str) -> bool {
    let trimmed = line.trim();
    let rest = strip_frame_prefix(trimmed);
    let mut parts = rest.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    is_hex_address(first) && second.contains('!')
}

fn is_gdb_trace(text: &str) -> bool {
    if text.contains("Program received signal")
        || text.contains("received signal SIG")
        || text.contains("Segmentation fault")
    {
        return true;
    }
    text.lines().any(|l| parse_hash_frame(l.trim()).is_some())
}

// ---------------------------------------------------------------------------
// ASan parser
// ---------------------------------------------------------------------------

fn parse_asan(text: &str) -> (String, String, Vec<CrashFrame>, String) {
    let mut bug_class = String::new();
    let mut summary = String::new();
    let mut frames = Vec::new();
    let mut collecting_primary_stack = true;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            if !frames.is_empty() {
                collecting_primary_stack = false;
            }
            continue;
        }

        if let Some(after) = find_after(line, "ERROR: LeakSanitizer:") {
            let clean = after.trim();
            if summary.is_empty() {
                summary = format!("LeakSanitizer: {clean}");
            }
            if bug_class.is_empty() {
                bug_class = "memory-leak".to_string();
            }
            continue;
        }

        if let Some(after) = find_after(line, "SUMMARY: LeakSanitizer:") {
            let clean = after.trim();
            if bug_class.is_empty() {
                bug_class = "memory-leak".to_string();
            }
            if summary.is_empty() {
                summary = format!("LeakSanitizer: {clean}");
            }
            collecting_primary_stack = false;
            continue;
        }

        if let Some(after) = find_after(line, "ERROR: AddressSanitizer:") {
            let clean = after.trim();
            if summary.is_empty() {
                summary = format!("AddressSanitizer: {clean}");
            }
            if bug_class.is_empty() {
                bug_class = extract_asan_bug_class(clean);
            }
            continue;
        }

        if let Some(after) = find_after(line, "SUMMARY: AddressSanitizer:") {
            let clean = after.trim();
            if bug_class.is_empty() {
                bug_class = extract_asan_bug_class(clean);
            }
            if summary.is_empty() {
                summary = format!("AddressSanitizer: {clean}");
            }
            collecting_primary_stack = false;
            continue;
        }

        let lower = line.to_ascii_lowercase();
        if !frames.is_empty()
            && (lower.starts_with("freed by ")
                || lower.starts_with("previously allocated by ")
                || lower.starts_with("allocated by ")
                || lower.starts_with("shadow bytes"))
        {
            collecting_primary_stack = false;
            continue;
        }

        if collecting_primary_stack
            && frames.len() < MAX_CRASH_FRAMES
            && let Some(mut frame) = parse_hash_frame(line)
        {
            frame.index = frames.len();
            frames.push(frame);
        }
    }

    if bug_class.is_empty() {
        bug_class = infer_bug_class_from_text(text);
    }

    ("asan".to_string(), bug_class, frames, summary)
}

fn extract_asan_bug_class(detail: &str) -> String {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("double-free") || lower.contains("double free") {
        return "double-free".to_string();
    }
    if lower.contains("heap-use-after-free") {
        return "heap-use-after-free".to_string();
    }
    if lower.contains("heap-buffer-overflow") {
        return "heap-buffer-overflow".to_string();
    }
    if lower.contains("stack-buffer-overflow") {
        return "stack-buffer-overflow".to_string();
    }
    if lower.contains("global-buffer-overflow") {
        return "global-buffer-overflow".to_string();
    }
    if lower.contains("stack-use-after-return") {
        return "stack-use-after-return".to_string();
    }
    if lower.contains("stack-use-after-scope") {
        return "stack-use-after-scope".to_string();
    }
    if lower.contains("stack-overflow") {
        return "stack-overflow".to_string();
    }
    if lower.contains("segv") {
        return "SEGV".to_string();
    }
    detail
        .split_whitespace()
        .next()
        .unwrap_or("unknown")
        .trim_end_matches(':')
        .to_string()
}

// ---------------------------------------------------------------------------
// UBSan parser
// ---------------------------------------------------------------------------

fn parse_ubsan(text: &str) -> (String, String, Vec<CrashFrame>, String) {
    let mut bug_class = String::new();
    let mut summary = String::new();
    let mut runtime_loc = String::new();
    let mut frames = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(idx) = line.find("runtime error:") {
            let prefix = line
                .get(..idx)
                .unwrap_or("")
                .trim()
                .trim_end_matches(':')
                .trim();
            if runtime_loc.is_empty() && !prefix.is_empty() {
                runtime_loc = prefix.to_string();
            }
            let detail = line
                .get(idx + "runtime error:".len()..)
                .unwrap_or("")
                .trim();
            if summary.is_empty() {
                summary = format!("UBSan runtime error: {detail}");
            }
            if bug_class.is_empty() {
                bug_class = extract_ubsan_bug_class(detail);
            }
            continue;
        }

        if let Some(after) = find_after(line, "SUMMARY: UndefinedBehaviorSanitizer:") {
            let clean = after.trim();
            if bug_class.is_empty() {
                bug_class = extract_ubsan_bug_class(clean);
            }
            if summary.is_empty() {
                summary = format!("UndefinedBehaviorSanitizer: {clean}");
            }
            continue;
        }

        if frames.len() < MAX_CRASH_FRAMES
            && let Some(mut frame) = parse_hash_frame(line)
        {
            frame.index = frames.len();
            frames.push(frame);
        }
    }

    if frames.is_empty() && !runtime_loc.is_empty() {
        frames.push(CrashFrame {
            index: 0,
            pc: None,
            function: "<ubsan>".to_string(),
            location: runtime_loc,
        });
    }

    if bug_class.is_empty() {
        bug_class = infer_bug_class_from_text(text);
    }

    ("ubsan".to_string(), bug_class, frames, summary)
}

fn extract_ubsan_bug_class(detail: &str) -> String {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("signed integer overflow") || lower.contains("signed-integer-overflow") {
        return "signed-integer-overflow".to_string();
    }
    if lower.contains("unsigned integer overflow") || lower.contains("unsigned-integer-overflow") {
        return "unsigned-integer-overflow".to_string();
    }
    if lower.contains("out of bounds") || lower.contains("out-of-bounds") {
        return "out-of-bounds".to_string();
    }
    if lower.contains("null pointer") || lower.contains("null-pointer") {
        return "null-deref".to_string();
    }
    if lower.contains("division by zero") || lower.contains("divide-by-zero") {
        return "division-by-zero".to_string();
    }
    if lower.contains("shift exponent") || lower.contains("shift-out-of-bounds") {
        return "out-of-bounds".to_string();
    }
    detail
        .split(':')
        .next()
        .unwrap_or("undefined-behavior")
        .trim()
        .replace(' ', "-")
}

// ---------------------------------------------------------------------------
// Frida native exception / backtrace parser
// ---------------------------------------------------------------------------

fn parse_frida_json(
    text: &str,
) -> Result<(String, String, Vec<CrashFrame>, String), CrashTriageError> {
    let val: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| CrashTriageError::UnrecognizedFormat(format!("invalid Frida JSON: {e}")))?;

    let Some(obj) = val.as_object() else {
        return Err(CrashTriageError::UnrecognizedFormat(
            "Frida crash JSON must be an object".to_string(),
        ));
    };

    let exc_type = obj
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("access-violation");
    let mem_addr = obj
        .get("memory")
        .and_then(serde_json::Value::as_object)
        .and_then(|m| m.get("address"))
        .and_then(serde_json::Value::as_str);

    let bug_class = map_frida_exception_type(exc_type, mem_addr);
    let summary = format!("Frida native exception: {exc_type}");

    let mut frames = Vec::new();
    if let Some(bt) = obj.get("backtrace").and_then(serde_json::Value::as_array) {
        for item in bt.iter().take(MAX_CRASH_FRAMES) {
            if let Some(line) = item.as_str() {
                if let Some(mut frame) = parse_frida_frame(line) {
                    frame.index = frames.len();
                    frames.push(frame);
                }
            } else if let Some(fobj) = item.as_object() {
                let module = fobj
                    .get("moduleName")
                    .or_else(|| fobj.get("module"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let func = fobj
                    .get("name")
                    .or_else(|| fobj.get("symbol"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("<unknown>");
                let loc = match (
                    fobj.get("fileName").and_then(serde_json::Value::as_str),
                    fobj.get("lineNumber").and_then(serde_json::Value::as_u64),
                ) {
                    (Some(file), Some(line)) => format!("{file}:{line}"),
                    (Some(file), None) => file.to_string(),
                    _ => module.to_string(),
                };
                frames.push(CrashFrame {
                    index: frames.len(),
                    pc: fobj
                        .get("address")
                        .and_then(serde_json::Value::as_str)
                        .and_then(parse_hex_address),
                    function: strip_plus_offset(func),
                    location: loc,
                });
            }
        }
    }

    Ok(("frida".to_string(), bug_class, frames, summary))
}

fn parse_frida_text(text: &str) -> (String, String, Vec<CrashFrame>, String) {
    let mut bug_class = String::new();
    let mut summary = String::new();
    let mut frames = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if bug_class.is_empty()
            && (lower.contains("access-violation")
                || lower.contains("illegal-instruction")
                || lower.contains("abort")
                || lower.contains("arithmetic")
                || lower.contains("stack-overflow"))
        {
            summary = line.to_string();
            let exc = if lower.contains("access-violation") {
                "access-violation"
            } else if lower.contains("illegal-instruction") {
                "illegal-instruction"
            } else if lower.contains("stack-overflow") {
                "stack-overflow"
            } else if lower.contains("arithmetic") {
                "arithmetic"
            } else {
                "abort"
            };
            let null_hint =
                if lower.contains("0x0)") || lower.contains(" 0x0 ") || lower.ends_with("0x0") {
                    Some("0x0")
                } else {
                    None
                };
            bug_class = map_frida_exception_type(exc, null_hint);
            continue;
        }

        if frames.len() < MAX_CRASH_FRAMES
            && let Some(mut frame) = parse_frida_frame(line).or_else(|| parse_hash_frame(line))
        {
            frame.index = frames.len();
            frames.push(frame);
        }
    }

    if bug_class.is_empty() {
        bug_class = infer_bug_class_from_text(text);
    }

    ("frida".to_string(), bug_class, frames, summary)
}

fn map_frida_exception_type(exc_type: &str, mem_addr: Option<&str>) -> String {
    match exc_type.trim().to_ascii_lowercase().as_str() {
        "access-violation" => {
            if mem_addr.is_some_and(is_null_page_hex) {
                "null-deref".to_string()
            } else {
                "SEGV".to_string()
            }
        }
        "illegal-instruction" => "illegal-instruction".to_string(),
        "arithmetic" => "arithmetic-exception".to_string(),
        "stack-overflow" => "stack-overflow".to_string(),
        "abort" => "abort".to_string(),
        other => other.to_string(),
    }
}

fn is_null_page_hex(raw: &str) -> bool {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u64::from_str_radix(trimmed, 16).is_ok_and(|addr| addr < 0x1000)
}

fn parse_frida_frame(line: &str) -> Option<CrashFrame> {
    let rest = strip_frame_prefix(line.trim());
    let mut parts = rest.split_whitespace();
    let first = parts.next()?;
    let pc = parse_hex_address(first);
    let target = if is_hex_address(first) {
        parts.next()?
    } else {
        first
    };
    let (module, sym_with_off) = target.split_once('!')?;
    let func = strip_plus_offset(sym_with_off);
    let trailing: Vec<&str> = parts.collect();
    let location = if let Some(extra) = trailing.first() {
        extra.trim_matches(|c| c == '(' || c == ')').to_string()
    } else {
        module.to_string()
    };
    Some(CrashFrame {
        index: 0,
        pc,
        function: if func.is_empty() {
            "<unknown>".to_string()
        } else {
            func
        },
        location,
    })
}

// ---------------------------------------------------------------------------
// GDB / LLDB parsers
// ---------------------------------------------------------------------------

fn parse_gdb(text: &str) -> (String, String, Vec<CrashFrame>, String) {
    let mut bug_class = String::new();
    let mut summary = String::new();
    let mut frames = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if (line.contains("Program received signal") || line.contains("received signal SIG"))
            && summary.is_empty()
        {
            summary = line.to_string();
            bug_class = extract_signal_bug_class(line, text);
            continue;
        }
        if frames.len() < MAX_CRASH_FRAMES
            && let Some(mut frame) = parse_hash_frame(line)
        {
            frame.index = frames.len();
            frames.push(frame);
        }
    }

    if bug_class.is_empty() {
        bug_class = infer_bug_class_from_text(text);
    }

    ("gdb".to_string(), bug_class, frames, summary)
}

fn parse_lldb(text: &str) -> (String, String, Vec<CrashFrame>, String) {
    let mut bug_class = String::new();
    let mut summary = String::new();
    let mut frames = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.contains("stop reason =") && summary.is_empty() {
            summary = line.to_string();
            bug_class = extract_signal_bug_class(line, text);
            continue;
        }
        if frames.len() < MAX_CRASH_FRAMES
            && let Some(mut frame) = parse_lldb_frame(line)
        {
            frame.index = frames.len();
            frames.push(frame);
        }
    }

    if bug_class.is_empty() {
        bug_class = infer_bug_class_from_text(text);
    }

    ("lldb".to_string(), bug_class, frames, summary)
}

fn parse_lldb_frame(line: &str) -> Option<CrashFrame> {
    let trimmed = line.trim_start_matches('*').trim();
    let rest = trimmed.strip_prefix("frame #")?;
    let (_, after_colon) = rest.split_once(':')?;
    let after_colon = after_colon.trim();

    let mut parts = after_colon.splitn(2, char::is_whitespace);
    let first = parts.next()?;
    let pc = parse_hex_address(first);
    let remainder = if is_hex_address(first) {
        parts.next()?.trim()
    } else {
        after_colon
    };

    let (symbol_part, loc_part) = if let Some((left, right)) = remainder.rsplit_once(" at ") {
        (left.trim(), right.trim().to_string())
    } else {
        (remainder, String::new())
    };

    let (module, raw_func) = if let Some((m, f)) = symbol_part.split_once('`') {
        (m.trim(), f.trim())
    } else {
        ("", symbol_part)
    };

    let clean_func = clean_symbol_name(raw_func);
    let location = if !loc_part.is_empty() {
        loc_part
    } else if !module.is_empty() {
        module.to_string()
    } else {
        "<unknown>".to_string()
    };

    Some(CrashFrame {
        index: 0,
        pc,
        function: if clean_func.is_empty() {
            "<unknown>".to_string()
        } else {
            clean_func
        },
        location,
    })
}

fn parse_hash_frame(line: &str) -> Option<CrashFrame> {
    let after_hash = line.strip_prefix('#')?;
    let digit_count = after_hash.bytes().take_while(u8::is_ascii_digit).count();
    if digit_count == 0 {
        return None;
    }
    let rest = after_hash.get(digit_count..)?.trim_start();
    if rest.is_empty() {
        return None;
    }

    // Strip optional leading hex address: `#0 0x5555... in func ...`
    let pc = split_first_ws(rest).and_then(|(first, _)| parse_hex_address(first));
    let after_addr = if let Some((first, tail)) = split_first_ws(rest) {
        if is_hex_address(first) {
            tail.trim_start()
        } else {
            rest
        }
    } else {
        rest
    };

    // Optional `in ` keyword used by ASan, UBSan, and GDB
    let body = after_addr.strip_prefix("in ").unwrap_or(after_addr).trim();
    if body.is_empty() {
        return None;
    }

    // GDB style: `func (args...) at file.c:42` or `func () from /lib/libc.so.6`
    if let Some((left, loc)) = body.rsplit_once(" at ") {
        let func = clean_symbol_name(left);
        return Some(CrashFrame {
            index: 0,
            pc,
            function: if func.is_empty() {
                "<unknown>".to_string()
            } else {
                func
            },
            location: loc.trim().to_string(),
        });
    }
    if let Some((left, loc)) = body.rsplit_once(" from ") {
        let func = clean_symbol_name(left);
        return Some(CrashFrame {
            index: 0,
            pc,
            function: if func.is_empty() {
                "<unknown>".to_string()
            } else {
                func
            },
            location: loc.trim().to_string(),
        });
    }

    // ASan/UBSan style: `func /path/to/file.c:42:13` or `func (/usr/lib/libfoo.so+0x1234)`
    if let Some((left, right)) = body.rsplit_once(' ') {
        let right_trim = right.trim();
        if right_trim.contains(':')
            || right_trim.contains('/')
            || right_trim.contains('\\')
            || right_trim.starts_with('(')
        {
            let func = clean_symbol_name(left);
            return Some(CrashFrame {
                index: 0,
                pc,
                function: if func.is_empty() {
                    "<unknown>".to_string()
                } else {
                    func
                },
                location: right_trim
                    .trim_matches(|c| c == '(' || c == ')')
                    .to_string(),
            });
        }
    }

    Some(CrashFrame {
        index: 0,
        pc,
        function: clean_symbol_name(body),
        location: "<unknown>".to_string(),
    })
}

fn extract_signal_bug_class(line: &str, full_text: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let full_lower = full_text.to_ascii_lowercase();
    if full_lower.contains("double free") || full_lower.contains("double-free") {
        return "double-free".to_string();
    }
    if full_lower.contains("stack smashing") || full_lower.contains("stack-buffer-overflow") {
        return "stack-buffer-overflow".to_string();
    }
    if full_lower.contains("heap-buffer-overflow") {
        return "heap-buffer-overflow".to_string();
    }
    if lower.contains("sigsegv")
        || lower.contains("exc_bad_access")
        || lower.contains("segmentation fault")
    {
        return "SEGV".to_string();
    }
    if lower.contains("sigfpe") {
        return "arithmetic-exception".to_string();
    }
    if lower.contains("sigill") || lower.contains("exc_bad_instruction") {
        return "illegal-instruction".to_string();
    }
    if lower.contains("sigabrt") {
        return "abort".to_string();
    }
    "SEGV".to_string()
}

fn infer_bug_class_from_text(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    if lower.contains("heap-use-after-free") {
        "heap-use-after-free".to_string()
    } else if lower.contains("heap-buffer-overflow") {
        "heap-buffer-overflow".to_string()
    } else if lower.contains("stack-buffer-overflow") || lower.contains("stack smashing") {
        "stack-buffer-overflow".to_string()
    } else if lower.contains("double-free") || lower.contains("double free") {
        "double-free".to_string()
    } else if lower.contains("signed integer overflow") || lower.contains("signed-integer-overflow")
    {
        "signed-integer-overflow".to_string()
    } else if lower.contains("out of bounds") || lower.contains("out-of-bounds") {
        "out-of-bounds".to_string()
    } else if lower.contains("null pointer") || lower.contains("null-deref") {
        "null-deref".to_string()
    } else {
        "SEGV".to_string()
    }
}

// ---------------------------------------------------------------------------
// Classification & deterministic normalization / fingerprinting
// ---------------------------------------------------------------------------

fn canonicalize_bug_class(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "segv" | "sigsegv" | "segmentation-fault" => "SEGV".to_string(),
        "null-deref" | "null-pointer-dereference" => "null-deref".to_string(),
        "heap-buffer-overflow" => "heap-buffer-overflow".to_string(),
        "heap-use-after-free" => "heap-use-after-free".to_string(),
        "stack-buffer-overflow" => "stack-buffer-overflow".to_string(),
        "double-free" | "attempting-double-free" => "double-free".to_string(),
        "signed-integer-overflow" => "signed-integer-overflow".to_string(),
        "out-of-bounds" | "index-out-of-bounds" => "out-of-bounds".to_string(),
        _ => lower,
    }
}

fn classify_bug_class(bug_class: &str) -> (&'static str, &'static str) {
    match bug_class.to_ascii_lowercase().as_str() {
        "heap-buffer-overflow" => ("CWE-122", "high"),
        "heap-use-after-free"
        | "use-after-free"
        | "stack-use-after-return"
        | "stack-use-after-scope" => ("CWE-416", "critical"),
        "stack-buffer-overflow" => ("CWE-121", "critical"),
        "double-free" => ("CWE-415", "high"),
        "segv" | "null-deref" => ("CWE-476", "medium"),
        "signed-integer-overflow" | "unsigned-integer-overflow" | "integer-overflow" => {
            ("CWE-190", "medium")
        }
        "out-of-bounds" | "global-buffer-overflow" | "use-after-poison" | "container-overflow" => {
            ("CWE-787", "high")
        }
        "division-by-zero" | "arithmetic-exception" => ("CWE-369", "medium"),
        "stack-overflow" => ("CWE-674", "medium"),
        "alloc-dealloc-mismatch" => ("CWE-762", "medium"),
        "illegal-instruction" => ("CWE-119", "high"),
        _ => ("CWE-119", "medium"),
    }
}

fn compute_crash_fingerprint(bug_class: &str, frames: &[CrashFrame]) -> String {
    let mut parts = Vec::with_capacity(1 + FINGERPRINT_FRAME_DEPTH);
    parts.push(bug_class.trim().to_ascii_lowercase());

    for frame in frames.iter().take(FINGERPRINT_FRAME_DEPTH) {
        let norm_func = normalize_function_for_fp(&frame.function);
        let norm_loc = normalize_location_for_fp(&frame.location);
        parts.push(format!("{norm_func}@{norm_loc}"));
    }

    let canonical = parts.join("|");
    blake3::hash(canonical.as_bytes()).to_hex().to_string()
}

fn normalize_function_for_fp(raw: &str) -> String {
    let cleaned = clean_symbol_name(raw);
    scrub_volatile_tokens(&cleaned).to_ascii_lowercase()
}

fn normalize_location_for_fp(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(|c| c == '(' || c == ')');
    if trimmed.is_empty() || trimmed == "<unknown>" {
        return "<unknown>".to_string();
    }

    // Handle `module+0x1234` or `/usr/lib/libfoo.so+0x1234`
    if let Some((path_part, offset_part)) = trimmed.rsplit_once('+')
        && is_hex_address(offset_part.trim())
    {
        let normalized_mod = extract_stable_path(path_part.trim());
        return format!("{normalized_mod}+<off>");
    }

    // Separate optional `:line` or `:line:col` suffix while dropping column numbers
    let normalized = trimmed.replace('\\', "/");
    let (path_only, line_suffix) = split_path_and_line(&normalized);
    let stable_path = extract_stable_path(path_only);
    let scrubbed = scrub_volatile_tokens(&stable_path);

    match line_suffix {
        Some(line) => format!("{scrubbed}:{line}"),
        None => scrubbed,
    }
}

fn split_path_and_line(path: &str) -> (&str, Option<&str>) {
    // Handles `path/file.c:42:13` -> (`path/file.c`, Some("42"))
    // and `path/file.c:42` -> (`path/file.c`, Some("42"))
    if let Some((head, tail)) = path.rsplit_once(':')
        && !tail.is_empty()
        && tail.bytes().all(|b| b.is_ascii_digit())
    {
        if let Some((head2, line_num)) = head.rsplit_once(':')
            && !line_num.is_empty()
            && line_num.bytes().all(|b| b.is_ascii_digit())
        {
            return (head2, Some(line_num));
        }
        return (head, Some(tail));
    }
    (path, None)
}

fn extract_stable_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return "<unknown>".to_string();
    }

    // Prefer slicing from well-known source-tree anchor directories so `/tmp/run-1/src/foo.c`
    // and `/var/tmp/build-99/src/foo.c` normalize identically to `src/foo.c`.
    const ANCHORS: &[&str] = &["src", "crates", "include", "lib", "libs", "app", "tests"];
    for (idx, &seg) in segments.iter().enumerate() {
        if ANCHORS.contains(&seg) && idx + 1 < segments.len() {
            return segments[idx..].join("/");
        }
    }

    // Strip volatile temp / home / build prefixes down to basename.
    let is_volatile_root = segments.first().is_some_and(|&first| {
        matches!(
            first,
            "tmp" | "var" | "private" | "home" | "Users" | "build"
        )
    });
    if is_volatile_root {
        return segments.last().copied().unwrap_or("<unknown>").to_string();
    }

    if segments.len() >= 2 {
        segments[segments.len() - 2..].join("/")
    } else {
        segments[0].to_string()
    }
}

fn scrub_volatile_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        // Normalize `==12345==` sanitizer PID markers
        if input.get(i..).is_some_and(|s| s.starts_with("=="))
            && let Some(rest) = input.get(i + 2..)
        {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 && rest.get(digits..).is_some_and(|s| s.starts_with("==")) {
                out.push_str("==<pid>==");
                i += 2 + digits + 2;
                continue;
            }
        }

        // Normalize `0x[0-9a-fA-F]+` hex addresses
        if input
            .get(i..)
            .is_some_and(|s| s.starts_with("0x") || s.starts_with("0X"))
            && let Some(rest) = input.get(i + 2..)
        {
            let hex_len = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
            if hex_len > 0 {
                out.push_str("<addr>");
                i += 2 + hex_len;
                continue;
            }
        }

        if let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn clean_symbol_name(raw: &str) -> String {
    let trimmed = raw.trim();
    // Strip GDB runtime argument values `foo (buf=0x..., len=16)` -> `foo`
    let without_args = if let Some((before_paren, _)) = trimmed.split_once(" (") {
        before_paren.trim()
    } else if let Some((before_paren, inside)) = trimmed.split_once('(') {
        if inside.contains('=') || inside.contains("0x") || inside == ")" {
            before_paren.trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    // Strip LLDB/Frida `+ 32` or `+0x1c` instruction offsets
    let without_spaced_plus = if let Some((left, right)) = without_args.rsplit_once(" + ") {
        if right.trim().bytes().all(|b| b.is_ascii_digit()) || is_hex_address(right.trim()) {
            left.trim()
        } else {
            without_args
        }
    } else {
        without_args
    };

    strip_plus_offset(without_spaced_plus)
}

fn strip_plus_offset(raw: &str) -> String {
    if let Some((left, right)) = raw.rsplit_once('+')
        && (is_hex_address(right.trim()) || right.trim().bytes().all(|b| b.is_ascii_digit()))
    {
        return left.trim().to_string();
    }
    raw.trim().to_string()
}

fn strip_frame_prefix(line: &str) -> &str {
    if let Some(after_hash) = line.strip_prefix('#') {
        let digits = after_hash.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 {
            return after_hash.get(digits..).unwrap_or("").trim_start();
        }
    }
    line
}

fn parse_hex_address(token: &str) -> Option<u64> {
    if !is_hex_address(token) {
        return None;
    }
    u64::from_str_radix(token.get(2..)?, 16).ok()
}

fn is_hex_address(token: &str) -> bool {
    let Some(hex) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    else {
        return false;
    };
    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn find_after<'a>(haystack: &'a str, needle: &str) -> Option<&'a str> {
    let idx = haystack.find(needle)?;
    haystack.get(idx + needle.len()..)
}

fn split_first_ws(input: &str) -> Option<(&str, &str)> {
    let idx = input.find(char::is_whitespace)?;
    Some((input.get(..idx)?, input.get(idx..)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_asan_heap_buffer_overflow_and_dedups_across_aslr_and_temp_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let trace_a = "\
=================================================================
==11223==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000030 at pc 0x555555555269 bp 0x7fffffffdc10 sp 0x7fffffffdc08
WRITE of size 8 at 0x602000000030 thread T0
    #0 0x555555555269 in parse_packet /tmp/fuzz-run-111/src/parser.c:42:13
    #1 0x555555555410 in dispatch_frame /tmp/fuzz-run-111/src/dispatch.c:105:5
    #2 0x555555555520 in main /tmp/fuzz-run-111/src/main.c:19:9

0x602000000030 is located 0 bytes to the right of 16-byte region
allocated by thread T0 here:
    #0 0x7ffff7a11234 in malloc (/usr/lib/libasan.so+0x1234)
SUMMARY: AddressSanitizer: heap-buffer-overflow /tmp/fuzz-run-111/src/parser.c:42:13 in parse_packet
";

        let trace_b = "\
=================================================================
==99887==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000009910 at pc 0x55a8bc111269 bp 0x7ffeaabbcc10 sp 0x7ffeaabbcc08
WRITE of size 8 at 0x602000009910 thread T0
    #0 0x55a8bc111269 in parse_packet /var/tmp/build-999/src/parser.c:42:9
    #1 0x55a8bc111410 in dispatch_frame /var/tmp/build-999/src/dispatch.c:105:5
    #2 0x55a8bc111520 in main /var/tmp/build-999/src/main.c:19:9
SUMMARY: AddressSanitizer: heap-buffer-overflow /var/tmp/build-999/src/parser.c:42:9 in parse_packet
";

        let r1 = parse_crash_trace(trace_a)?;
        let r2 = parse_crash_trace(trace_b)?;

        assert_eq!(r1.sanitizer, "asan");
        assert_eq!(r1.bug_class, "heap-buffer-overflow");
        assert_eq!(r1.cwe, "CWE-122");
        assert_eq!(r1.severity, "high");
        assert_eq!(r1.frames.len(), 3);
        assert_eq!(r1.frames[0].function, "parse_packet");
        assert_eq!(r1.fingerprint.len(), 64);
        assert_eq!(r1.fingerprint, r2.fingerprint);
        Ok(())
    }

    #[test]
    fn parses_asan_uaf_stack_overflow_and_double_free_classifications()
    -> Result<(), Box<dyn std::error::Error>> {
        let uaf = "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020\n    #0 0x100 in use_obj src/obj.c:10\n";
        let r_uaf = parse_crash_trace(uaf)?;
        assert_eq!(r_uaf.bug_class, "heap-use-after-free");
        assert_eq!(r_uaf.cwe, "CWE-416");
        assert_eq!(r_uaf.severity, "critical");

        let stack = "==2==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff\n    #0 0x100 in copy_hdr src/hdr.c:22\n";
        let r_stack = parse_crash_trace(stack)?;
        assert_eq!(r_stack.bug_class, "stack-buffer-overflow");
        assert_eq!(r_stack.cwe, "CWE-121");
        assert_eq!(r_stack.severity, "critical");

        let df = "==3==ERROR: AddressSanitizer: attempting double-free on 0x6020\n    #0 0x100 in free_ctx src/ctx.c:55\n";
        let r_df = parse_crash_trace(df)?;
        assert_eq!(r_df.bug_class, "double-free");
        assert_eq!(r_df.cwe, "CWE-415");
        assert_eq!(r_df.severity, "high");
        Ok(())
    }

    #[test]
    fn parses_ubsan_signed_overflow_and_out_of_bounds() -> Result<(), Box<dyn std::error::Error>> {
        let overflow = "\
/tmp/run1/src/math.c:18:15: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
    #0 0x5555555551a0 in calc_offset /tmp/run1/src/math.c:18:15
";
        let r1 = parse_crash_trace(overflow)?;
        assert_eq!(r1.sanitizer, "ubsan");
        assert_eq!(r1.bug_class, "signed-integer-overflow");
        assert_eq!(r1.cwe, "CWE-190");
        assert_eq!(r1.severity, "medium");
        assert_eq!(r1.frames.len(), 1);

        let oob = "src/buf.c:42:10: runtime error: index 16 out of bounds for type 'uint8_t[16]'";
        let r2 = parse_crash_trace(oob)?;
        assert_eq!(r2.sanitizer, "ubsan");
        assert_eq!(r2.bug_class, "out-of-bounds");
        assert_eq!(r2.cwe, "CWE-787");
        assert_eq!(r2.severity, "high");
        assert_eq!(r2.frames.len(), 1);
        Ok(())
    }

    #[test]
    fn parses_frida_json_and_text_backtraces_with_stable_fingerprint()
    -> Result<(), Box<dyn std::error::Error>> {
        let frida_json_1 = r#"{
            "type": "access-violation",
            "address": "0x7f1100112233",
            "memory": { "operation": "read", "address": "0x0" },
            "backtrace": [
                "0x7f1100112233 libparser.so!parse_header+0x1c",
                "0x7f1100114400 libparser.so!handle_msg+0x44"
            ]
        }"#;
        let frida_text_2 = "\
Frida native exception: access-violation at 0x7f9988776655 (read 0x0)
  0x7f9988776655 libparser.so!parse_header+0x1c
  0x7f9988778800 libparser.so!handle_msg+0x44
";

        let r1 = parse_crash_trace(frida_json_1)?;
        let r2 = parse_crash_trace(frida_text_2)?;

        assert_eq!(r1.sanitizer, "frida");
        assert_eq!(r1.bug_class, "null-deref");
        assert_eq!(r1.cwe, "CWE-476");
        assert_eq!(r1.severity, "medium");
        assert_eq!(r1.frames.len(), 2);
        assert_eq!(r1.frames[0].function, "parse_header");
        assert_eq!(r1.fingerprint, r2.fingerprint);
        Ok(())
    }

    #[test]
    fn parses_gdb_and_lldb_backtraces_with_consistent_dedup()
    -> Result<(), Box<dyn std::error::Error>> {
        let gdb_1 = "\
Program received signal SIGSEGV, Segmentation fault.
#0  0x00005555555551a9 in parse_pkt (buf=0x7fffffffe120, len=16) at /tmp/run-a/src/parser.c:88
#1  0x00005555555552b0 in main (argc=2, argv=0x7fffffffe308) at /tmp/run-a/src/main.c:12
";
        let gdb_2 = "\
Program received signal SIGSEGV, Segmentation fault.
#0  0x00005588aabb51a9 in parse_pkt (buf=0x7fff12340000, len=16) at /var/tmp/run-b/src/parser.c:88
#1  0x00005588aabb52b0 in main (argc=2, argv=0x7fff12340110) at /var/tmp/run-b/src/main.c:12
";

        let r1 = parse_crash_trace(gdb_1)?;
        let r2 = parse_crash_trace(gdb_2)?;
        assert_eq!(r1.sanitizer, "gdb");
        assert_eq!(r1.bug_class, "SEGV");
        assert_eq!(r1.cwe, "CWE-476");
        assert_eq!(r1.severity, "medium");
        assert_eq!(r1.fingerprint, r2.fingerprint);

        let lldb = "\
* thread #1, queue = 'com.apple.main-thread', stop reason = EXC_BAD_ACCESS (code=1, address=0x0)
  * frame #0: 0x0000000100003f20 target`parse_pkt + 32 at src/parser.c:88:5
    frame #1: 0x0000000100004010 target`main + 16 at src/main.c:12:3
";
        let r_lldb = parse_crash_trace(lldb)?;
        assert_eq!(r_lldb.sanitizer, "lldb");
        assert_eq!(r_lldb.bug_class, "SEGV");
        assert_eq!(r_lldb.cwe, "CWE-476");
        assert_eq!(r_lldb.frames.len(), 2);
        assert_eq!(r_lldb.fingerprint, r1.fingerprint);
        Ok(())
    }

    #[test]
    fn rejects_empty_oversized_and_unrecognized_inputs() {
        assert!(matches!(
            parse_crash_trace("   \n\t  "),
            Err(CrashTriageError::EmptyTrace)
        ));
        let oversized = "A".repeat(MAX_CRASH_TRACE_BYTES + 1);
        assert!(matches!(
            parse_crash_trace(&oversized),
            Err(CrashTriageError::InputTooLarge { .. })
        ));
        assert!(matches!(
            parse_crash_trace("just some ordinary log output without stack trace"),
            Err(CrashTriageError::UnrecognizedFormat(_))
        ));
    }

    #[test]
    fn promotes_and_deduplicates_crash_in_live_workspace_store()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let trace_1 = "==100==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020\n    #0 0x55551000 in decode_msg /tmp/a/src/msg.c:77:4\n";
        let trace_2 = "==200==ERROR: AddressSanitizer: heap-use-after-free on address 0x6080\n    #0 0x55992000 in decode_msg /tmp/b/src/msg.c:77:4\n";

        let report_1 = parse_crash_trace(trace_1)?;
        let report_2 = parse_crash_trace(trace_2)?;
        assert_eq!(report_1.fingerprint, report_2.fingerprint);

        let f1 = promote_crash_to_finding(&store, &report_1, "firmware-parser")?;
        let f2 = promote_crash_to_finding(&store, &report_2, "firmware-parser")?;

        assert_eq!(f1.id, f2.id);
        assert!(f1.id.starts_with("crash-"));
        assert_eq!(f1.vuln_class, "CWE-416");
        assert_eq!(f1.severity, "critical");
        assert_eq!(f1.asset_id.as_deref(), Some("target:firmware-parser"));
        assert_eq!(store.list_findings()?.len(), 1);
        Ok(())
    }
}
