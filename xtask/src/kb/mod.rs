//! `cargo xtask kb-gen`: regenerates the offline security knowledge index bundled with the agent
//! crate from the official upstream feeds. Nothing in the index is typed by hand.
//!
//! The upstream downloads live in a cache directory outside the repository (default
//! `target/kb-cache`). `--check` rebuilds the index from that cache and fails when the committed
//! files differ; `--offline` refuses to download anything.

mod csv;
mod fetch;
mod mitre;
mod owasp;
mod text;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

/// Directory (relative to the workspace root) that holds the committed index.
const DATA_DIR: &str = "crates/agent/data/kb";
const MITRE_FILE: &str = "mitre.json.gz";
const OWASP_FILE: &str = "owasp.json.gz";

/// Set identifiers in the order they appear in the index.
pub(crate) const SET_ORDER: &[&str] = &[
    "cwe",
    "capec",
    "attack_enterprise",
    "attack_mobile",
    "attack_ics",
    "attack_cloud",
    "d3fend",
    "atlas",
    "wstg",
    "asvs",
    "api_top10",
    "mastg",
    "llm_top10",
];

/// One relation of a record. The set `"attack"` is a placeholder resolved to whichever ATT&CK
/// domain holds the identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Rel {
    pub kind: &'static str,
    pub set: &'static str,
    pub id: String,
}

#[derive(Debug, Clone)]
pub(crate) struct Record {
    pub set: &'static str,
    pub id: String,
    pub title: String,
    pub summary: String,
    pub rel: Vec<Rel>,
    /// Enterprise technique that also belongs to the Cloud matrix.
    pub cloud: bool,
}

impl Record {
    pub(crate) fn new(set: &'static str, id: String, title: &str, summary: &str) -> Self {
        Self {
            set,
            id,
            title: text::clean_inline(title),
            summary: text::summarize(summary),
            rel: Vec::new(),
            cloud: false,
        }
    }

    pub(crate) fn link(&mut self, kind: &'static str, set: &'static str, id: String) {
        self.rel.push(Rel { kind, set, id });
    }
}

/// Provenance of one set; becomes an entry of `MANIFEST.json`.
#[derive(Debug, Clone)]
pub(crate) struct SetInfo {
    pub set: &'static str,
    pub name: &'static str,
    pub source: &'static str,
    pub feeds: Vec<String>,
    pub version: String,
    pub pin: Option<String>,
    pub license: &'static str,
    pub license_file: &'static str,
    pub attribution: &'static str,
}

/// Everything parsed from the upstream feeds, before linking.
pub(crate) struct Parsed {
    pub records: Vec<Record>,
    pub sets: Vec<SetInfo>,
}

fn file_of(set: &str) -> &'static str {
    match set {
        "wstg" | "asvs" | "api_top10" | "mastg" | "llm_top10" => OWASP_FILE,
        _ => MITRE_FILE,
    }
}

fn inverse_kind(kind: &'static str, src_set: &str) -> &'static str {
    match kind {
        "child_of" => "parent_of",
        "parent_of" => "child_of",
        "counters" => "countered_by",
        "countered_by" => "counters",
        "mitigates" => "mitigated_by",
        "mitigated_by" => "mitigates",
        // Cross-taxonomy kinds name the type of their target, so the way back is named by the
        // set the edge started in.
        _ => match src_set {
            "cwe" => "related_weakness",
            "capec" => "attack_pattern",
            _ => "technique",
        },
    }
}

/// Resolve placeholders, drop dangling edges, add the inverse of every edge, and derive the
/// Cloud ATT&CK set from the Enterprise records.
pub(crate) fn link(mut records: Vec<Record>) -> Vec<Record> {
    let present: BTreeSet<(&str, String)> = records.iter().map(|r| (r.set, r.id.clone())).collect();
    let attack_home = |id: &str| -> Option<&'static str> {
        ["attack_enterprise", "attack_mobile", "attack_ics"]
            .into_iter()
            .find(|s| present.contains(&(*s, id.to_string())))
    };

    let mut edges: BTreeSet<(&'static str, String, Rel)> = BTreeSet::new();
    for r in &records {
        for rel in &r.rel {
            let target_set = if rel.set == "attack" {
                match attack_home(&rel.id) {
                    Some(s) => s,
                    None => continue,
                }
            } else {
                rel.set
            };
            if !present.contains(&(target_set, rel.id.clone())) {
                continue;
            }
            edges.insert((
                r.set,
                r.id.clone(),
                Rel {
                    kind: rel.kind,
                    set: target_set,
                    id: rel.id.clone(),
                },
            ));
            edges.insert((
                target_set,
                rel.id.clone(),
                Rel {
                    kind: inverse_kind(rel.kind, r.set),
                    set: r.set,
                    id: r.id.clone(),
                },
            ));
        }
    }

    let mut by_key: BTreeMap<(&'static str, String), Vec<Rel>> = BTreeMap::new();
    for (set, id, rel) in edges {
        by_key.entry((set, id)).or_default().push(rel);
    }
    for r in &mut records {
        r.rel = by_key.remove(&(r.set, r.id.clone())).unwrap_or_default();
        r.rel.sort();
        r.rel.dedup();
    }

    let cloud = mitre::cloud_records(&records);
    records.extend(cloud);
    records.sort_by(|a, b| {
        let ia = SET_ORDER.iter().position(|s| *s == a.set);
        let ib = SET_ORDER.iter().position(|s| *s == b.set);
        ia.cmp(&ib).then_with(|| a.id.cmp(&b.id))
    });
    records.dedup_by(|b, a| a.set == b.set && a.id == b.id);
    records
}

fn records_json(records: &[&Record]) -> Value {
    let rows: Vec<Value> = records
        .iter()
        .map(|r| {
            let rel: Vec<Value> = r.rel.iter().map(|x| json!([x.kind, x.set, x.id])).collect();
            let mut row = json!({"s": r.set, "i": r.id, "t": r.title});
            if !r.summary.is_empty() {
                row["d"] = json!(r.summary);
            }
            if !rel.is_empty() {
                row["r"] = Value::Array(rel);
            }
            row
        })
        .collect();
    json!({ "version": 1, "records": rows })
}

fn gzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut enc = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::best());
    enc.write_all(data).map_err(|e| e.to_string())?;
    enc.finish().map_err(|e| e.to_string())
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// The files that make up the index: (file name, uncompressed JSON bytes).
pub(crate) struct Built {
    pub files: Vec<(&'static str, Vec<u8>)>,
    pub manifest: Value,
}

/// Build the index files and manifest from parsed feeds. `retrieved` maps a set to the date its
/// feed was downloaded.
pub(crate) fn build(
    parsed: Parsed,
    retrieved: &dyn Fn(&str) -> String,
    feeds_sha256: &BTreeMap<String, String>,
) -> Result<Built, String> {
    let records = link(parsed.records);
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &records {
        *counts.entry(r.set).or_default() += 1;
    }
    let mut files = Vec::new();
    for name in [MITRE_FILE, OWASP_FILE] {
        let part: Vec<&Record> = records.iter().filter(|r| file_of(r.set) == name).collect();
        let bytes = serde_json::to_vec(&records_json(&part)).map_err(|e| e.to_string())?;
        files.push((name, bytes));
    }
    let mut sets = parsed.sets;
    sets.sort_by_key(|s| SET_ORDER.iter().position(|o| *o == s.set));
    let entries: Vec<Value> = sets
        .iter()
        .map(|s| {
            json!({
                "set": s.set,
                "name": s.name,
                "source": s.source,
                "feeds": s.feeds,
                "version": s.version,
                "pin": s.pin,
                "retrieved": retrieved(s.set),
                "records": counts.get(s.set).copied().unwrap_or(0),
                "file": file_of(s.set),
                "license": s.license,
                "license_file": s.license_file,
                "attribution": s.attribution,
            })
        })
        .collect();
    Ok(Built {
        files,
        manifest: json!({ "schema": 1, "feeds_sha256": feeds_sha256, "sets": entries }),
    })
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn today() -> Result<String, String> {
    let out = std::process::Command::new("date")
        .arg("+%Y-%m-%d")
        .output()
        .map_err(|e| format!("failed to run `date`: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

struct Options {
    check: bool,
    offline: bool,
    cache: PathBuf,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        check: false,
        offline: false,
        cache: workspace_root().join("target/kb-cache"),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--check" => opts.check = true,
            "--offline" => opts.offline = true,
            "--cache" => {
                opts.cache = PathBuf::from(it.next().ok_or("--cache needs a directory")?);
            }
            other => return Err(format!("unknown kb-gen option `{other}`")),
        }
    }
    Ok(opts)
}

pub(crate) fn run(args: &[String]) -> Result<(), String> {
    let opts = parse_args(args)?;
    let data_dir = workspace_root().join(DATA_DIR);
    let manifest_path = data_dir.join("MANIFEST.json");
    let committed: Option<Value> = std::fs::read(&manifest_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let committed_date = |set: &str| -> Option<String> {
        committed
            .as_ref()?
            .get("sets")?
            .as_array()?
            .iter()
            .find(|s| s["set"] == set)?
            .get("retrieved")?
            .as_str()
            .map(str::to_string)
    };

    let feeds = fetch::Feeds::new(&opts.cache, opts.offline);
    let parsed = Parsed::from_feeds(&feeds)?;
    let now = today()?;
    // `--check` keeps the committed retrieval dates so that only data changes show as a diff.
    let built = build(
        parsed,
        &|set| {
            if opts.check {
                committed_date(set).unwrap_or_else(|| now.clone())
            } else {
                now.clone()
            }
        },
        &feeds.digests(),
    )?;
    let manifest_bytes = manifest_bytes(&built.manifest)?;

    if opts.check {
        let mut stale = Vec::new();
        for (name, bytes) in &built.files {
            let on_disk = std::fs::read(data_dir.join(name))
                .map_err(|e| format!("cannot read {name}: {e}"))
                .and_then(|b| gunzip(&b))?;
            if &on_disk != bytes {
                stale.push((*name).to_string());
            }
        }
        let on_disk = std::fs::read(&manifest_path).unwrap_or_default();
        let drifted = drifted_feeds(committed.as_ref(), &built.manifest);
        if !drifted.is_empty() {
            return Err(format!(
                "the cache in {} is not the data the committed index was built from \
                 (changed or new feeds: {}); delete it and run `cargo xtask kb-gen` to refresh",
                opts.cache.display(),
                drifted.join(", ")
            ));
        }
        if on_disk != manifest_bytes {
            stale.push("MANIFEST.json".to_string());
        }
        if stale.is_empty() {
            println!("kb-gen: committed index matches the upstream feeds in the cache");
            return Ok(());
        }
        return Err(format!(
            "committed knowledge index is stale: {}; run `cargo xtask kb-gen`",
            stale.join(", ")
        ));
    }

    std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
    for (name, bytes) in &built.files {
        let gz = gzip(bytes)?;
        println!("kb-gen: {name} {} bytes compressed", gz.len());
        std::fs::write(data_dir.join(name), gz).map_err(|e| e.to_string())?;
    }
    std::fs::write(&manifest_path, manifest_bytes).map_err(|e| e.to_string())?;
    println!("kb-gen: wrote {}", data_dir.display());
    Ok(())
}

/// Feed names whose recorded SHA-256 differs between the committed and the rebuilt manifest.
fn drifted_feeds(committed: Option<&Value>, rebuilt: &Value) -> Vec<String> {
    let old = committed.and_then(|c| c.get("feeds_sha256")?.as_object());
    let Some(new) = rebuilt.get("feeds_sha256").and_then(Value::as_object) else {
        return Vec::new();
    };
    new.iter()
        .filter(|(name, digest)| old.and_then(|o| o.get(*name)) != Some(*digest))
        .map(|(name, _)| name.clone())
        .collect()
}

fn manifest_bytes(manifest: &Value) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec_pretty(manifest).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

impl Parsed {
    fn from_feeds(feeds: &fetch::Feeds) -> Result<Self, String> {
        let mut records = Vec::new();
        let mut sets = Vec::new();
        mitre::parse_all(feeds, &mut records, &mut sets)?;
        owasp::parse_all(feeds, &mut records, &mut sets)?;
        Ok(Self { records, sets })
    }
}

#[cfg(test)]
mod tests;
