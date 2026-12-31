//! `penta-cli js`: what one host's recorded JavaScript says.

use std::fmt::Write as _;

use domain::{BlobStore, WorkspaceLayout, WorkspaceStore};
use proxy::js_report::{Found, JsCache, JsPackage, JsReport, MapState, VersionFrom, js_report};

fn at(found: &Found) -> String {
    let mut at = format!("#{}", found.exchange);
    if let Some(source) = &found.source {
        let _ = write!(at, " {source}");
    }
    if let Some(line) = found.line {
        let _ = write!(at, ":{line}");
    }
    if let Some(from) = &found.from {
        let _ = write!(at, " in a script from {from}");
    }
    at
}

fn package(p: &JsPackage) -> String {
    let mut words = p.name.clone();
    if let Some(version) = &p.version {
        let from = match p.version_from {
            Some(VersionFrom::Comment) => "a comment",
            _ => "a file name",
        };
        let _ = write!(words, " {version} (version from {from})");
    }
    if !p.vulnerabilities.is_empty() {
        let known: Vec<&str> = p.vulnerabilities.iter().map(|v| v.id).collect();
        let _ = write!(words, "  if that version is right: {}", known.join(", "));
    }
    words
}

// The report's text is the target's, already made safe to print.
fn text(report: &JsReport) -> String {
    let uncalled = report.endpoints.iter().filter(|e| !e.called).count();
    let mut out = format!(
        "{}: {} scripts, {} source maps read\n",
        report.host, report.scripts, report.maps
    );
    let mut line = |words: String| {
        let _ = writeln!(out, "{words}");
    };
    line(format!(
        "\nEndpoints named: {}, not called: {uncalled}",
        report.endpoints.len()
    ));
    for e in &report.endpoints {
        let state = if e.called { "called    " } else { "not called" };
        line(format!(
            "  {state} {}{}  ({})",
            e.origin,
            e.shown,
            at(&e.found)
        ));
    }
    line(format!("\nSecrets: {}", report.secrets.len()));
    for s in &report.secrets {
        line(format!(
            "  {} {} {}  ({})",
            s.severity,
            s.title,
            s.masked,
            at(&s.found)
        ));
    }
    line(format!("\nPackages: {}", report.packages.len()));
    for p in &report.packages {
        line(format!("  {}  ({})", package(p), at(&p.found)));
    }
    if !report.external_maps.is_empty() {
        line(format!("\nSource maps: {}", report.external_maps.len()));
        for map in &report.external_maps {
            let state = match map.state {
                MapState::NotFetched => "not fetched".to_string(),
                MapState::Read { exchange } => format!("read from #{exchange}"),
                MapState::Answered { exchange, status } => {
                    format!("answered {status} in #{exchange}")
                }
                MapState::Unread { exchange } => format!("not readable in #{exchange}"),
            };
            line(format!(
                "  {}  {state}  (named by #{})",
                map.shown, map.script
            ));
        }
    }
    if !report.left.is_empty() {
        line("\nNot covered:".to_string());
        for left in &report.left {
            line(format!("  {}", left.words()));
        }
    }
    out
}

pub(crate) fn run(
    store: &WorkspaceStore,
    layout: &WorkspaceLayout,
    host: &str,
    as_json: bool,
) -> Result<(), String> {
    let blobs = BlobStore::open(&layout.blobs_dir).map_err(|e| e.to_string())?;
    let report = js_report(store, &blobs, host, &mut JsCache::default())?;
    if as_json {
        let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{out}");
    } else {
        print!("{}", text(&report));
    }
    Ok(())
}
