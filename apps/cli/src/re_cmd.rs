//! `penta-cli re`: what a file on disk says, and what differs between two versions of one. The
//! files are read, never run.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use domain::re::{Control, MAX_RE_BINARY_BYTES};
use plugins::re_files::{compare, inspect};
use serde_json::{Value, to_value};

use crate::printable;

#[derive(Debug, Subcommand)]
pub(crate) enum ReCommands {
    /// Read a file by its content: a WebAssembly module, an Android app (.apk) or its binary
    /// manifest, an ELF, PE or Mach-O executable, or JavaScript with its obfuscation undone.
    Inspect {
        file: PathBuf,
        /// Print the whole report as JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Compare two versions of an executable or library: imports, strings, sections and
    /// mitigations that were added, removed or changed.
    Compare {
        old: PathBuf,
        new: PathBuf,
        /// Print the whole comparison as JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

pub(crate) fn run(command: &ReCommands) -> Result<(), String> {
    let (report, as_json) = match command {
        ReCommands::Inspect { file, json } => {
            let report = inspect(read(file)?).map_err(|e| format!("{}: {e}", file.display()))?;
            (to_value(report), *json)
        }
        ReCommands::Compare { old, new, json } => (
            to_value(compare(
                &read(old)?,
                &read(new)?,
                &Control::default(),
                &str::to_string,
            )?),
            *json,
        ),
    };
    let report = report.map_err(|e| e.to_string())?;
    if as_json {
        println!("{report:#}");
    } else {
        print!("{}", text(&report));
    }
    Ok(())
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    let real = std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    policy::read_picked_file(&real, MAX_RE_BINARY_BYTES as u64).map_err(|e| e.to_string())
}

/// The report in words: its facts, then each list under its name and length.
fn text(report: &Value) -> String {
    let mut out = String::new();
    // An inspection says what the file is beside what it holds.
    let fields = match (report.get("kind"), report.get("report")) {
        (Some(kind), Some(inner)) => {
            let _ = writeln!(out, "kind: {}", inline(kind));
            inner
        }
        _ => report,
    };
    let (mut lists, mut source) = (String::new(), None);
    for (name, value) in fields.as_object().into_iter().flatten() {
        let label = name.replace('_', " ");
        match value {
            Value::Null => {}
            Value::Number(at) if matches!(name.as_str(), "base" | "entry") => {
                let _ = writeln!(out, "{label}: {:#x}", at.as_u64().unwrap_or_default());
            }
            Value::String(script) if name == "deobfuscated_source" => source = Some(script),
            Value::Array(items) => {
                let _ = writeln!(lists, "\n{label}: {}", items.len());
                for item in items {
                    let _ = writeln!(lists, "  {}", inline(item));
                }
            }
            _ => {
                let _ = writeln!(out, "{label}: {}", inline(value));
            }
        }
    }
    out.push_str(&lists);
    if let Some(script) = source {
        out.push_str("\nsource:\n");
        for line in script.lines() {
            let _ = writeln!(out, "{}", printable(&line.replace('\t', "  ")));
        }
    }
    out
}

/// A value on one line, safe to print: the words in it are the file's.
fn inline(value: &Value) -> String {
    match value {
        Value::String(text) => printable(text),
        Value::Array(items) => items.iter().map(inline).collect::<Vec<_>>().join(", "),
        Value::Object(fields) => fields
            .iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(name, v)| format!("{} {}", name.replace('_', " "), inline(v)))
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    }
}
