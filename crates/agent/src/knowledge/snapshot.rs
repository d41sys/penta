//! The offline intel snapshot: NVD records with CPE version ranges, the KEV catalogue, EPSS
//! scores, and exploit-database, nuclei-template, Metasploit and lab-image indexes, joined per
//! CVE in one SQLite file next to a `MANIFEST.json` that holds the SHA-256 and size of that file
//! and of every feed it was built from.
//!
//! A snapshot is built into a sibling directory and swapped in only when complete, so a sync
//! that fails half way leaves the previous snapshot loadable. Loading verifies the data file
//! against the manifest and refuses a snapshot with a changed, missing or extra file. Network
//! feeds are read through [`IntelClient`], so they pass the fixed host allowlist, pacing and size
//! caps of [`policy::IntelEgress`]; a directory of already downloaded feed files builds the
//! same snapshot without any network.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::intel::{
    CveIntel, CveRecord, CvssSummary, Epss, ExploitRef, IntelClient, IntelError, KevCatalog,
    SourceStatus, parse_epss_rows, parse_kev, record_from_cve, validate_cve_id,
};
use crate::lab_catalog::CatalogEntry;

/// IntelSnapshot layout version.
pub const FORMAT: u32 = 1;
const DATA_FILE: &str = "intel.sqlite";
const MANIFEST_FILE: &str = "MANIFEST.json";
const NVD_PAGE: usize = 2000;
const EPSS_BATCH: usize = 100;
const MAX_RANGES_PER_CVE: usize = 400;
/// Where a workspace keeps its snapshot, below the workspace folder.
pub const WORKSPACE_SUBDIR: &str = "intel/snapshot";

const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL: &str = "https://api.first.org/data/v1/epss";
const EXPLOITDB_URL: &str =
    "https://raw.githubusercontent.com/offensive-security/exploitdb/master/files_exploits.csv";
const NUCLEI_URL: &str =
    "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json";
const METASPLOIT_URL: &str = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json";

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("{0}")]
    Io(String),
    #[error("there is no intel snapshot at {0}; build one with `penta intel sync`")]
    Missing(PathBuf),
    #[error("the intel snapshot is not intact: {0}")]
    Tampered(String),
    #[error("intel snapshot database: {0}")]
    Db(String),
    #[error("feed {name} could not be read: {detail}")]
    Feed { name: String, detail: String },
    #[error(transparent)]
    Fetch(#[from] IntelError),
}

impl From<rusqlite::Error> for SnapshotError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e.to_string())
    }
}

fn io(path: &Path, e: &std::io::Error) -> SnapshotError {
    SnapshotError::Io(format!("{}: {e}", path.display()))
}

/// The feeds a snapshot is built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedKind {
    Nvd,
    Kev,
    Epss,
    ExploitDb,
    Nuclei,
    Metasploit,
}

impl FeedKind {
    fn name(self) -> &'static str {
        match self {
            Self::Nvd => "nvd",
            Self::Kev => "kev",
            Self::Epss => "epss",
            Self::ExploitDb => "exploitdb",
            Self::Nuclei => "nuclei",
            Self::Metasploit => "metasploit",
        }
    }
}

/// One downloaded or supplied feed file.
#[derive(Debug, Clone)]
pub struct RawFeed {
    pub kind: FeedKind,
    /// Where it came from (a URL or `file:<name>`), recorded in the manifest.
    pub origin: String,
    pub body: String,
}

/// SHA-256 and size of one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHash {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

/// Provenance of one feed that went into the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceHash {
    pub feed: String,
    pub origin: String,
    pub sha256: String,
    pub bytes: u64,
    pub records: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub cves: u64,
    pub ranges: u64,
    pub kev: u64,
    pub epss: u64,
    pub exploit_refs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub created_ms: i64,
    pub data: FileHash,
    pub sources: Vec<SourceHash>,
    pub counts: Counts,
    /// Set when the NVD feed was cut short: a lookup that finds nothing proves nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvd_truncated: Option<NvdTruncation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvdTruncation {
    pub pages_read: usize,
    pub pages_total: usize,
}

fn sha256_file(path: &Path) -> Result<(String, u64), SnapshotError> {
    let mut file = std::fs::File::open(path).map_err(|e| io(path, &e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| io(path, &e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn sha256_text(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

// ----- building -----------------------------------------------------------------------------

const SCHEMA: &str = "
CREATE TABLE cve(id TEXT PRIMARY KEY, published TEXT, description TEXT,
  cvss_version TEXT, cvss_score REAL, cvss_severity TEXT, cvss_vector TEXT, cwes TEXT) WITHOUT ROWID;
CREATE TABLE cpe_range(cve TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL,
  exact TEXT, introduced TEXT, after TEXT, fixed TEXT, last_affected TEXT);
CREATE INDEX cpe_range_product ON cpe_range(product);
CREATE INDEX cpe_range_cve ON cpe_range(cve);
CREATE TABLE kev(cve TEXT PRIMARY KEY, date_added TEXT, required_action TEXT,
  ransomware INTEGER, catalog_version TEXT) WITHOUT ROWID;
CREATE TABLE epss(cve TEXT PRIMARY KEY, score REAL, percentile REAL, date TEXT) WITHOUT ROWID;
CREATE TABLE exploit_ref(cve TEXT NOT NULL, kind TEXT NOT NULL, ref_id TEXT NOT NULL,
  title TEXT NOT NULL, url TEXT NOT NULL, PRIMARY KEY(cve, kind, ref_id)) WITHOUT ROWID;
CREATE INDEX exploit_ref_title ON exploit_ref(title);
";

/// Writes feeds into a new snapshot directory.
struct Builder {
    conn: Connection,
    stage: PathBuf,
    sources: Vec<SourceHash>,
    nvd_truncated: Option<NvdTruncation>,
}

impl Builder {
    fn create(stage: &Path) -> Result<Self, SnapshotError> {
        if stage.exists() {
            std::fs::remove_dir_all(stage).map_err(|e| io(stage, &e))?;
        }
        std::fs::create_dir_all(stage).map_err(|e| io(stage, &e))?;
        let conn = Connection::open(stage.join(DATA_FILE))?;
        conn.execute_batch("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn,
            stage: stage.to_path_buf(),
            sources: Vec::new(),
            nvd_truncated: None,
        })
    }

    /// Read one feed into the snapshot.
    fn add(&mut self, feed: &RawFeed) -> Result<(), SnapshotError> {
        let name = feed.kind.name();
        let bad = |detail: String| SnapshotError::Feed {
            name: name.to_string(),
            detail,
        };
        let tx = self.conn.transaction()?;
        let records = match feed.kind {
            FeedKind::Nvd => add_nvd(&tx, &feed.body).map_err(bad)?,
            FeedKind::Kev => add_kev(&tx, &feed.body).map_err(bad)?,
            FeedKind::Epss => add_epss(&tx, &feed.body).map_err(bad)?,
            FeedKind::ExploitDb => add_exploitdb(&tx, &feed.body).map_err(bad)?,
            FeedKind::Nuclei => add_nuclei(&tx, &feed.body).map_err(bad)?,
            FeedKind::Metasploit => add_metasploit(&tx, &feed.body).map_err(bad)?,
        };
        tx.commit()?;
        self.sources.push(SourceHash {
            feed: name.to_string(),
            origin: feed.origin.clone(),
            sha256: sha256_text(&feed.body),
            bytes: feed.body.len() as u64,
            records,
        });
        Ok(())
    }

    /// The lab images that reproduce a CVE.
    fn add_labs(&mut self, labs: &[CatalogEntry]) -> Result<(), SnapshotError> {
        let tx = self.conn.transaction()?;
        let mut rows = 0u64;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO exploit_ref(cve, kind, ref_id, title, url) VALUES(?1,'lab',?2,?3,?4)",
            )?;
            for lab in labs {
                for cve in &lab.cves {
                    let title = format!(
                        "{} {} lab image ({}, {})",
                        lab.names.first().map_or("", String::as_str),
                        lab.version,
                        lab.category.as_str(),
                        if lab.verified_on.is_some() {
                            "boot and banner verified"
                        } else {
                            "not yet verified"
                        }
                    );
                    stmt.execute(params![
                        cve,
                        lab.image,
                        title,
                        format!("penta poc up --cve {cve}")
                    ])?;
                    rows += 1;
                }
            }
        }
        tx.commit()?;
        let body = serde_json::to_string(labs).unwrap_or_default();
        self.sources.push(SourceHash {
            feed: "lab-catalog".to_string(),
            origin: "built in".to_string(),
            sha256: sha256_text(&body),
            bytes: body.len() as u64,
            records: rows,
        });
        Ok(())
    }

    /// CVEs that are in KEV or have a public exploit: the ones worth an EPSS score.
    fn linked_cves(&self) -> Result<Vec<String>, SnapshotError> {
        let mut stmt = self.conn.prepare(
            "SELECT cve FROM kev UNION SELECT cve FROM exploit_ref WHERE kind != 'lab' ORDER BY 1",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    fn finish(self, final_dir: &Path, now_ms: i64) -> Result<Manifest, SnapshotError> {
        let count = |sql: &str| -> Result<u64, SnapshotError> {
            Ok(self
                .conn
                .query_row(sql, [], |r| r.get::<_, i64>(0))
                .map(|n| u64::try_from(n).unwrap_or(0))?)
        };
        let counts = Counts {
            cves: count("SELECT COUNT(*) FROM cve")?,
            ranges: count("SELECT COUNT(*) FROM cpe_range")?,
            kev: count("SELECT COUNT(*) FROM kev")?,
            epss: count("SELECT COUNT(*) FROM epss")?,
            exploit_refs: count("SELECT COUNT(*) FROM exploit_ref")?,
        };
        let Self {
            conn,
            stage,
            sources,
            nvd_truncated,
        } = self;
        conn.close().map_err(|(_, e)| SnapshotError::from(e))?;
        let data_path = stage.join(DATA_FILE);
        let (sha256, bytes) = sha256_file(&data_path)?;
        let manifest = Manifest {
            format: FORMAT,
            created_ms: now_ms,
            data: FileHash {
                name: DATA_FILE.to_string(),
                sha256,
                bytes,
            },
            sources,
            counts,
            nvd_truncated,
        };
        let text = serde_json::to_string_pretty(&manifest)
            .map_err(|e| SnapshotError::Io(e.to_string()))?;
        let manifest_path = stage.join(MANIFEST_FILE);
        std::fs::write(&manifest_path, text).map_err(|e| io(&manifest_path, &e))?;
        publish(&stage, final_dir)?;
        Ok(manifest)
    }
}

/// Replace `final_dir` with `stage`, keeping the old snapshot until the new one is in place.
fn publish(stage: &Path, final_dir: &Path) -> Result<(), SnapshotError> {
    let old = sibling(final_dir, "old");
    if old.exists() {
        std::fs::remove_dir_all(&old).map_err(|e| io(&old, &e))?;
    }
    if final_dir.exists() {
        std::fs::rename(final_dir, &old).map_err(|e| io(final_dir, &e))?;
    }
    if let Err(e) = std::fs::rename(stage, final_dir) {
        if old.exists() {
            let _ = std::fs::rename(&old, final_dir);
        }
        return Err(io(final_dir, &e));
    }
    if old.exists() {
        let _ = std::fs::remove_dir_all(&old);
    }
    Ok(())
}

fn sibling(dir: &Path, suffix: &str) -> PathBuf {
    let mut name = dir
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(format!(".{suffix}"));
    dir.with_file_name(name)
}

fn upsert_ref(
    tx: &rusqlite::Transaction<'_>,
    cve: &str,
    kind: &str,
    id: &str,
    title: &str,
    url: &str,
) -> Result<(), rusqlite::Error> {
    tx.prepare_cached(
        "INSERT OR REPLACE INTO exploit_ref(cve, kind, ref_id, title, url) VALUES(?1,?2,?3,?4,?5)",
    )?
    .execute(params![cve, kind, id, title, url])?;
    Ok(())
}

fn cves_in(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter_map(|t| validate_cve_id(t).ok())
        .collect()
}

fn add_nvd(tx: &rusqlite::Transaction<'_>, body: &str) -> Result<u64, String> {
    let doc: Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    let items = doc["vulnerabilities"]
        .as_array()
        .ok_or("no vulnerabilities array")?;
    let mut n = 0u64;
    for item in items {
        let cve = &item["cve"];
        let Some(id) = cve["id"].as_str().and_then(|i| validate_cve_id(i).ok()) else {
            continue;
        };
        let CveRecord {
            description,
            cvss,
            cwes,
        } = record_from_cve(cve);
        tx.prepare_cached(
            "INSERT OR REPLACE INTO cve(id, published, description, cvss_version, cvss_score, cvss_severity, cvss_vector, cwes) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        )
        .and_then(|mut s| {
            s.execute(params![
                id,
                cve["published"].as_str(),
                description,
                cvss.as_ref().map(|c| c.version.clone()),
                cvss.as_ref().map(|c| c.score),
                cvss.as_ref().and_then(|c| c.severity.clone()),
                cvss.as_ref().and_then(|c| c.vector.clone()),
                cwes.join(",")
            ])
        })
        .map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM cpe_range WHERE cve = ?1", [&id])
            .map_err(|e| e.to_string())?;
        let mut ranges = 0usize;
        for conf in cve["configurations"].as_array().into_iter().flatten() {
            for node in conf["nodes"].as_array().into_iter().flatten() {
                for m in node["cpeMatch"].as_array().into_iter().flatten() {
                    if m["vulnerable"].as_bool() != Some(true) || ranges >= MAX_RANGES_PER_CVE {
                        continue;
                    }
                    let Some(range) = cpe_range(m) else {
                        continue;
                    };
                    tx.prepare_cached(
                        "INSERT INTO cpe_range(cve, vendor, product, exact, introduced, after, fixed, last_affected) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                    )
                    .and_then(|mut s| {
                        s.execute(params![
                            id,
                            range.vendor,
                            range.product,
                            range.exact,
                            range.introduced,
                            range.after,
                            range.fixed,
                            range.last_affected
                        ])
                    })
                    .map_err(|e| e.to_string())?;
                    ranges += 1;
                }
            }
        }
        n += 1;
    }
    Ok(n)
}

struct CpeRange {
    vendor: String,
    product: String,
    exact: Option<String>,
    introduced: Option<String>,
    after: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
}

/// Vendors NVD has spelled more than one way for the same product.
const VENDOR_ALIASES: &[&[&str]] = &[
    &["f5", "nginx"],
    &["eclipse", "mortbay"],
    &["redis", "redislabs"],
    &["openbsd", "openssh"],
    &["vsftpd_project", "beasts"],
    &["getbootstrap", "twitter"],
    &["momentjs", "moment"],
];

fn same_vendor(wanted: &str, row: &str) -> bool {
    wanted == row
        || VENDOR_ALIASES
            .iter()
            .any(|group| group.contains(&wanted) && group.contains(&row))
}

/// One NVD `cpeMatch`: `cpe:2.3:<part>:<vendor>:<product>:<version>:<update>:...` plus the
/// optional version bounds.
fn cpe_range(m: &Value) -> Option<CpeRange> {
    let criteria = m["criteria"].as_str()?;
    let mut f = criteria.split(':');
    let (vendor, product, version, update) = (f.nth(3)?, f.next()?, f.next()?, f.next()?);
    // `-` is "not applicable" in a CPE name, not "any version": nothing to match against.
    if vendor.is_empty() || product.is_empty() || version == "-" {
        return None;
    }
    let pick = |k: &str| m[k].as_str().map(str::to_string);
    let wildcard = |v: &str| v == "*" || v == "-"; // an update of `-` is no update
    let exact = (version != "*").then(|| {
        if wildcard(update) {
            version.replace("\\", "")
        } else if update.starts_with(|c: char| c.is_ascii_digit() || c == 'p') {
            format!("{}{update}", version.replace("\\", ""))
        } else {
            format!("{}-{update}", version.replace("\\", ""))
        }
    });
    Some(CpeRange {
        vendor: vendor.replace('\\', "").to_ascii_lowercase(),
        product: product.replace('\\', "").to_ascii_lowercase(),
        exact,
        introduced: pick("versionStartIncluding"),
        after: pick("versionStartExcluding"),
        fixed: pick("versionEndExcluding"),
        last_affected: pick("versionEndIncluding"),
    })
}

fn add_kev(tx: &rusqlite::Transaction<'_>, body: &str) -> Result<u64, String> {
    let cat: KevCatalog = parse_kev(body).map_err(|e| e.to_string())?;
    let mut n = 0;
    for (id, e) in cat.iter() {
        tx.prepare_cached(
            "INSERT OR REPLACE INTO kev(cve, date_added, required_action, ransomware, catalog_version) VALUES(?1,?2,?3,?4,?5)",
        )
        .and_then(|mut s| {
            s.execute(params![
                id,
                e.date_added,
                e.required_action,
                e.known_ransomware,
                e.catalog_version
            ])
        })
        .map_err(|e| e.to_string())?;
        n += 1;
    }
    Ok(n)
}

fn add_epss(tx: &rusqlite::Transaction<'_>, body: &str) -> Result<u64, String> {
    let rows = parse_epss_rows(body).map_err(|e| e.to_string())?;
    for (id, e) in &rows {
        tx.prepare_cached(
            "INSERT OR REPLACE INTO epss(cve, score, percentile, date) VALUES(?1,?2,?3,?4)",
        )
        .and_then(|mut s| s.execute(params![id, e.score, e.percentile, e.date]))
        .map_err(|e| e.to_string())?;
    }
    Ok(rows.len() as u64)
}

/// RFC 4180 records: quoted fields may hold commas, quotes (doubled) and line breaks.
fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            ('"', true) => quoted = false,
            ('"', false) if field.is_empty() => quoted = true,
            (',', false) => row.push(std::mem::take(&mut field)),
            ('\r', false) => {}
            ('\n', false) => {
                row.push(std::mem::take(&mut field));
                if row.iter().any(|f| !f.is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            (c, _) => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

fn add_exploitdb(tx: &rusqlite::Transaction<'_>, body: &str) -> Result<u64, String> {
    let rows = csv_records(body);
    let header = rows.first().ok_or("empty CSV")?;
    let col = |name: &str| header.iter().position(|h| h == name);
    let (Some(id), Some(desc), Some(codes)) = (col("id"), col("description"), col("codes")) else {
        return Err("the CSV has no id, description and codes columns".to_string());
    };
    let mut n = 0;
    for r in rows.iter().skip(1) {
        let (Some(eid), Some(title), Some(codes)) = (r.get(id), r.get(desc), r.get(codes)) else {
            continue;
        };
        if !eid.bytes().all(|b| b.is_ascii_digit()) || eid.is_empty() {
            continue;
        }
        for cve in cves_in(codes) {
            upsert_ref(
                tx,
                &cve,
                "exploit-db",
                eid,
                title,
                &format!("https://www.exploit-db.com/exploits/{eid}"),
            )
            .map_err(|e| e.to_string())?;
            n += 1;
        }
    }
    Ok(n)
}

fn add_nuclei(tx: &rusqlite::Transaction<'_>, body: &str) -> Result<u64, String> {
    let trimmed = body.trim_start();
    let items: Vec<Value> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| e.to_string())?
    } else {
        trimmed
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()
            .map_err(|e: serde_json::Error| e.to_string())?
    };
    let mut n = 0;
    for item in &items {
        let Some(id) = item["ID"].as_str() else {
            continue;
        };
        let Some(cve) = validate_cve_id(id).ok() else {
            continue;
        };
        let name = item["Info"]["Name"].as_str().unwrap_or(id);
        let url = item["file_path"].as_str().map_or(String::new(), |p| {
            format!("https://github.com/projectdiscovery/nuclei-templates/blob/main/{p}")
        });
        upsert_ref(tx, &cve, "nuclei", id, name, &url).map_err(|e| e.to_string())?;
        n += 1;
    }
    Ok(n)
}

fn add_metasploit(tx: &rusqlite::Transaction<'_>, body: &str) -> Result<u64, String> {
    let doc: Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    let modules = doc.as_object().ok_or("not a JSON object of modules")?;
    let mut n = 0;
    for (key, m) in modules {
        let full = m["fullname"].as_str().unwrap_or(key);
        let title = m["name"].as_str().unwrap_or(full);
        for r in m["references"].as_array().into_iter().flatten() {
            let Some(r) = r.as_str() else { continue };
            if let Ok(cve) = validate_cve_id(r) {
                upsert_ref(tx, &cve, "metasploit", full, title, "").map_err(|e| e.to_string())?;
                n += 1;
            }
        }
    }
    Ok(n)
}

// ----- feeds on disk and on the network -----------------------------------------------------

/// The feed files of a directory, recognised by file name prefix: `nvd*`, `kev*`, `epss*`,
/// `exploitdb*` / `files_exploits*`, `nuclei*`, `metasploit*` / `modules_metadata*`.
pub fn read_feed_dir(dir: &Path) -> Result<Vec<RawFeed>, SnapshotError> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| io(dir, &e))?
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut feeds = Vec::new();
    for name in names {
        let lower = name.to_ascii_lowercase();
        let kind = if lower.starts_with("nvd") {
            FeedKind::Nvd
        } else if lower.starts_with("kev") {
            FeedKind::Kev
        } else if lower.starts_with("epss") {
            FeedKind::Epss
        } else if lower.starts_with("exploitdb") || lower.starts_with("files_exploits") {
            FeedKind::ExploitDb
        } else if lower.starts_with("nuclei") {
            FeedKind::Nuclei
        } else if lower.starts_with("metasploit") || lower.starts_with("modules_metadata") {
            FeedKind::Metasploit
        } else {
            continue;
        };
        let path = dir.join(&name);
        let body = std::fs::read_to_string(&path).map_err(|e| io(&path, &e))?;
        feeds.push(RawFeed {
            kind,
            origin: format!("file:{name}"),
            body,
        });
    }
    Ok(feeds)
}

/// Build a snapshot in `dir` from feed files already on disk.
pub fn build_from_feeds(
    dir: &Path,
    feeds: &[RawFeed],
    labs: &[CatalogEntry],
    now_ms: i64,
) -> Result<Manifest, SnapshotError> {
    let mut b = Builder::create(&sibling(dir, "partial"))?;
    for feed in feeds {
        b.add(feed)?;
    }
    b.add_labs(labs)?;
    b.finish(dir, now_ms)
}

/// What a network sync reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct SyncOptions {
    /// Stop after this many NVD pages of 2000 records (`None` reads all of them).
    pub max_nvd_pages: Option<usize>,
}

/// Build a snapshot in `dir` from the public feeds. EPSS is fetched only for CVEs that are in
/// KEV or have a public exploit, so a full sync is bounded by the number of exploited CVEs.
/// Any failed feed aborts the sync and leaves the previous snapshot in place.
pub async fn sync(
    client: &IntelClient,
    dir: &Path,
    options: SyncOptions,
    labs: &[CatalogEntry],
    now_ms: i64,
) -> Result<Manifest, SnapshotError> {
    let mut b = Builder::create(&sibling(dir, "partial"))?;
    let fetch = |kind: FeedKind, url: String, body: String| RawFeed {
        kind,
        origin: url,
        body,
    };
    let first_url = format!("{NVD_URL}?resultsPerPage={NVD_PAGE}&startIndex=0");
    let first = client.bulk_text(&first_url).await?;
    let total = serde_json::from_str::<Value>(&first).map_err(|e| SnapshotError::Feed {
        name: "nvd".to_string(),
        detail: e.to_string(),
    })?["totalResults"]
        .as_u64()
        .unwrap_or(0) as usize;
    let pages_total = total.div_ceil(NVD_PAGE);
    let pages = pages_total.min(options.max_nvd_pages.unwrap_or(usize::MAX));
    if pages < pages_total {
        b.nvd_truncated = Some(NvdTruncation {
            pages_read: pages,
            pages_total,
        });
    }
    b.add(&fetch(FeedKind::Nvd, first_url, first))?;
    for page in 1..pages {
        let url = format!(
            "{NVD_URL}?resultsPerPage={NVD_PAGE}&startIndex={}",
            page * NVD_PAGE
        );
        let body = client.bulk_text(&url).await?;
        b.add(&fetch(FeedKind::Nvd, url, body))?;
    }
    for (kind, url) in [
        (FeedKind::Kev, KEV_URL),
        (FeedKind::ExploitDb, EXPLOITDB_URL),
        (FeedKind::Nuclei, NUCLEI_URL),
        (FeedKind::Metasploit, METASPLOIT_URL),
    ] {
        let body = client.bulk_text(url).await?;
        b.add(&fetch(kind, url.to_string(), body))?;
    }
    b.add_labs(labs)?;
    for ids in b.linked_cves()?.chunks(EPSS_BATCH) {
        let url = format!("{EPSS_URL}?cve={}&limit={EPSS_BATCH}", ids.join(","));
        let body = client.bulk_text(&url).await?;
        b.add(&fetch(FeedKind::Epss, url, body))?;
    }
    b.finish(dir, now_ms)
}

// ----- reading ------------------------------------------------------------------------------

/// What the snapshot knows about one CVE beyond the live lookup, for ranking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Affected {
    pub cve: String,
    pub cvss: Option<f64>,
    pub severity: Option<String>,
    pub kev: bool,
    pub ransomware: bool,
    pub epss: Option<f64>,
    /// Kinds of public exploit material: `exploit-db`, `nuclei`, `metasploit`, `lab`.
    pub exploit_kinds: Vec<String>,
    pub summary: String,
    /// Which stated range or exact version matched.
    pub matched: String,
}

/// A snapshot that passed verification.
pub struct IntelSnapshot {
    conn: Mutex<Connection>,
    pub manifest: Manifest,
    /// SHA-256 of `MANIFEST.json`, the identity of the snapshot.
    pub manifest_sha256: String,
    pub dir: PathBuf,
}

impl std::fmt::Debug for IntelSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntelSnapshot")
            .field("dir", &self.dir)
            .field("manifest_sha256", &self.manifest_sha256)
            .finish_non_exhaustive()
    }
}

/// Words that mark a pre-release: they sort before the same version without them.
const PRERELEASE: &[&str] = &[
    "alpha",
    "beta",
    "rc",
    "pre",
    "preview",
    "dev",
    "snapshot",
    "milestone",
    "m",
    "a",
    "b",
];

fn tokens(v: &str) -> Vec<String> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut digit: Option<bool> = None;
    for c in v.chars() {
        if c.is_ascii_alphanumeric() {
            let d = c.is_ascii_digit();
            if digit.is_some_and(|prev| prev != d) {
                out.push(std::mem::take(&mut cur));
            }
            digit = Some(d);
            cur.push(c.to_ascii_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
            digit = None;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Natural version order: numeric parts compare as numbers, `2.4.9 < 2.4.10`, `1.0 == 1.0.0`,
/// `1.0rc1 < 1.0 < 1.0p1`.
fn compare_versions(a: &str, b: &str) -> Ordering {
    let (ta, tb) = (tokens(a), tokens(b));
    for i in 0..ta.len().max(tb.len()) {
        let (x, y) = (ta.get(i), tb.get(i));
        let ord = match (x, y) {
            (Some(x), Some(y)) => match (x.parse::<u64>(), y.parse::<u64>()) {
                (Ok(x), Ok(y)) => x.cmp(&y),
                (Ok(_), Err(_)) => Ordering::Greater,
                (Err(_), Ok(_)) => Ordering::Less,
                (Err(_), Err(_)) => x.cmp(y),
            },
            (Some(x), None) => missing(x),
            (None, Some(y)) => missing(y).reverse(),
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// How a token compares with the absence of one: zero is equal, a pre-release word is less,
/// anything else is greater.
fn missing(token: &str) -> Ordering {
    match token.parse::<u64>() {
        Ok(0) => Ordering::Equal,
        Ok(_) => Ordering::Greater,
        Err(_) if PRERELEASE.contains(&token) => Ordering::Less,
        Err(_) => Ordering::Greater,
    }
}

struct RangeRow {
    exact: Option<String>,
    introduced: Option<String>,
    after: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
}

impl RangeRow {
    /// A description of the span when `version` is inside it.
    fn matches(&self, version: &str) -> Option<String> {
        if let Some(exact) = &self.exact {
            return (compare_versions(exact, version) == Ordering::Equal)
                .then(|| format!("exactly {exact}"));
        }
        let (i, a, f, l) = (
            self.introduced.as_deref().filter(|v| *v != "0"),
            self.after.as_deref(),
            self.fixed.as_deref(),
            self.last_affected.as_deref(),
        );
        let inside = i.is_none_or(|i| compare_versions(version, i) != Ordering::Less)
            && a.is_none_or(|a| compare_versions(version, a) == Ordering::Greater)
            && f.is_none_or(|f| compare_versions(version, f) == Ordering::Less)
            && l.is_none_or(|l| compare_versions(version, l) != Ordering::Greater);
        inside.then(|| {
            let mut parts = Vec::new();
            if let Some(i) = i {
                parts.push(format!(">= {i}"));
            }
            if let Some(a) = a {
                parts.push(format!("> {a}"));
            }
            if let Some(f) = f {
                parts.push(format!("< {f}"));
            }
            if let Some(l) = l {
                parts.push(format!("<= {l}"));
            }
            if parts.is_empty() {
                "all versions".to_string()
            } else {
                parts.join(", ")
            }
        })
    }
}

fn normalize_product(p: &str) -> String {
    p.trim().to_ascii_lowercase().replace([' ', '-'], "_")
}

impl IntelSnapshot {
    /// Open `dir`, verifying the data file against `MANIFEST.json` first.
    pub fn open(dir: &Path) -> Result<Self, SnapshotError> {
        let manifest_path = dir.join(MANIFEST_FILE);
        let text = match std::fs::read_to_string(&manifest_path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SnapshotError::Missing(dir.to_path_buf()));
            }
            Err(e) => return Err(io(&manifest_path, &e)),
        };
        let manifest: Manifest = serde_json::from_str(&text)
            .map_err(|e| SnapshotError::Tampered(format!("{MANIFEST_FILE}: {e}")))?;
        if manifest.format != FORMAT {
            return Err(SnapshotError::Tampered(format!(
                "format {} is not the supported format {FORMAT}; run `penta intel sync` again",
                manifest.format
            )));
        }
        for entry in std::fs::read_dir(dir).map_err(|e| io(dir, &e))? {
            let name = entry
                .map_err(|e| io(dir, &e))?
                .file_name()
                .to_string_lossy()
                .into_owned();
            if name != MANIFEST_FILE && name != manifest.data.name {
                return Err(SnapshotError::Tampered(format!(
                    "{name} is not part of the snapshot"
                )));
            }
        }
        let data_path = dir.join(&manifest.data.name);
        if manifest.data.name != DATA_FILE || !data_path.is_file() {
            return Err(SnapshotError::Tampered(format!(
                "{} is missing",
                manifest.data.name
            )));
        }
        let (sha256, bytes) = sha256_file(&data_path)?;
        if bytes != manifest.data.bytes || sha256 != manifest.data.sha256 {
            return Err(SnapshotError::Tampered(format!(
                "{} does not match its hash in {MANIFEST_FILE}",
                manifest.data.name
            )));
        }
        let conn = Connection::open_with_flags(
            &data_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            manifest,
            manifest_sha256: sha256_text(&text),
            dir: dir.to_path_buf(),
        })
    }

    /// [`IntelSnapshot::open`], verified once and reused until the files change.
    pub fn cached(dir: &Path) -> Result<Arc<Self>, SnapshotError> {
        type Cache = Mutex<HashMap<PathBuf, ((u64, i64, u64), Arc<IntelSnapshot>)>>;
        static CACHE: OnceLock<Cache> = OnceLock::new();
        let stamp = |name: &str| -> Result<(u64, i64), SnapshotError> {
            let p = dir.join(name);
            let m = std::fs::metadata(&p).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    SnapshotError::Missing(dir.to_path_buf())
                } else {
                    io(&p, &e)
                }
            })?;
            let t = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(0));
            Ok((m.len(), t))
        };
        let (data_len, data_time) = stamp(DATA_FILE)?;
        let (man_len, _) = stamp(MANIFEST_FILE)?;
        let key = (data_len, data_time, man_len);
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some((k, s)) = cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(dir)
            && *k == key
        {
            return Ok(Arc::clone(s));
        }
        let snap = Arc::new(Self::open(dir)?);
        cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir.to_path_buf(), (key, Arc::clone(&snap)));
        Ok(snap)
    }

    /// The snapshot of a workspace: `None` when none has been built, an error when there is one
    /// that fails verification (that is not the same as having none).
    pub fn of_workspace(workspace: &Path) -> Result<Option<Arc<Self>>, SnapshotError> {
        match Self::cached(&workspace.join(WORKSPACE_SUBDIR)) {
            Ok(snap) => Ok(Some(snap)),
            Err(SnapshotError::Missing(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One line saying which snapshot answered.
    #[must_use]
    pub fn identity(&self) -> String {
        let partial = self
            .manifest
            .nvd_truncated
            .as_ref()
            .map_or_else(String::new, |t| {
                format!(
                    "; PARTIAL: only {} of {} NVD pages, so a CVE missing here may still exist",
                    t.pages_read, t.pages_total
                )
            });
        format!(
            "offline snapshot {} (manifest {}), {} CVEs{partial}",
            self.manifest.created_ms,
            &self.manifest_sha256[..12],
            self.manifest.counts.cves
        )
    }

    /// The exploit, template, module and lab links of a CVE.
    pub fn exploit_refs(&self, cve: &str) -> Result<Vec<ExploitRef>, SnapshotError> {
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(
            "SELECT kind, ref_id, title, url FROM exploit_ref WHERE cve = ?1 ORDER BY kind, ref_id",
        )?;
        let rows = stmt.query_map([cve], |r| {
            Ok(ExploitRef {
                kind: r.get(0)?,
                id: r.get(1)?,
                title: r.get(2)?,
                url: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Everything the snapshot holds about `id`, or `None` when it holds nothing.
    pub fn cve_intel(&self, id: &str) -> Result<Option<CveIntel>, SnapshotError> {
        let id = validate_cve_id(id)?;
        let exploits = self.exploit_refs(&id)?;
        let conn = self.conn();
        let record = conn
            .query_row(
                "SELECT description, cvss_version, cvss_score, cvss_severity, cvss_vector, cwes FROM cve WHERE id = ?1",
                [&id],
                |r| {
                    let score: Option<f64> = r.get(2)?;
                    let version: Option<String> = r.get(1)?;
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        version.zip(score).map(|(version, score)| CvssSummary {
                            version,
                            score,
                            severity: r.get(3).ok().flatten(),
                            vector: r.get(4).ok().flatten(),
                        }),
                        r.get::<_, Option<String>>(5)?,
                    ))
                },
            )
            .optional()?;
        let kev = conn
            .query_row(
                "SELECT date_added, required_action, ransomware, catalog_version FROM kev WHERE cve = ?1",
                [&id],
                |r| {
                    Ok(super::intel::KevEntry {
                        date_added: r.get(0)?,
                        required_action: r.get(1)?,
                        known_ransomware: r.get(2)?,
                        catalog_version: r.get(3)?,
                    })
                },
            )
            .optional()?;
        let epss = conn
            .query_row(
                "SELECT score, percentile, date FROM epss WHERE cve = ?1",
                [&id],
                |r| {
                    Ok(Epss {
                        score: r.get(0)?,
                        percentile: r.get(1)?,
                        date: r.get(2)?,
                    })
                },
            )
            .optional()?;
        if record.is_none() && kev.is_none() && epss.is_none() && exploits.is_empty() {
            return Ok(None);
        }
        let (description, cvss, cwes) = record.unwrap_or((None, None, None));
        let source = |name: &str, present: bool, missing: &str| SourceStatus {
            source: name.to_string(),
            available: true,
            detail: (!present).then(|| missing.to_string()),
        };
        Ok(Some(CveIntel {
            description,
            cvss,
            cwes: cwes
                .unwrap_or_default()
                .split(',')
                .filter(|c| !c.is_empty())
                .map(str::to_string)
                .collect(),
            sources: vec![
                SourceStatus {
                    source: "snapshot".to_string(),
                    available: true,
                    detail: Some(self.identity()),
                },
                source("snapshot_kev", kev.is_some(), "not in the KEV catalogue"),
                source("snapshot_epss", epss.is_some(), "no score in the snapshot"),
            ],
            kev,
            epss,
            exploits,
            id,
        }))
    }

    /// CVEs whose stated versions cover `version` of `product` (and `vendor`, when given),
    /// the most dangerous first: known exploited, public exploit material, EPSS, CVSS.
    pub fn affected(
        &self,
        vendor: Option<&str>,
        product: &str,
        version: &str,
        limit: usize,
    ) -> Result<Vec<Affected>, SnapshotError> {
        let product = normalize_product(product);
        let vendor = vendor.map(normalize_product);
        let mut hits: HashMap<String, String> = HashMap::new();
        {
            let conn = self.conn();
            let mut stmt = conn.prepare_cached(
                "SELECT cve, vendor, exact, introduced, after, fixed, last_affected FROM cpe_range WHERE product = ?1",
            )?;
            let rows = stmt.query_map([&product], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    RangeRow {
                        exact: r.get(2)?,
                        introduced: r.get(3)?,
                        after: r.get(4)?,
                        fixed: r.get(5)?,
                        last_affected: r.get(6)?,
                    },
                ))
            })?;
            for row in rows {
                let (cve, row_vendor, range) = row?;
                if vendor
                    .as_ref()
                    .is_some_and(|v| !same_vendor(v, &row_vendor))
                {
                    continue;
                }
                if let Some(how) = range.matches(version) {
                    hits.entry(cve).or_insert(how);
                }
            }
        }
        let mut out = Vec::with_capacity(hits.len());
        let conn = self.conn();
        for (cve, matched) in hits {
            let (cvss, severity, summary) = conn
                .query_row(
                    "SELECT cvss_score, cvss_severity, description FROM cve WHERE id = ?1",
                    [&cve],
                    |r| {
                        Ok((
                            r.get::<_, Option<f64>>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .optional()?
                .unwrap_or((None, None, None));
            let kev: Option<bool> = conn
                .query_row("SELECT ransomware FROM kev WHERE cve = ?1", [&cve], |r| {
                    r.get(0)
                })
                .optional()?;
            let epss: Option<f64> = conn
                .query_row("SELECT score FROM epss WHERE cve = ?1", [&cve], |r| {
                    r.get(0)
                })
                .optional()?;
            let mut stmt = conn.prepare_cached(
                "SELECT DISTINCT kind FROM exploit_ref WHERE cve = ?1 ORDER BY 1",
            )?;
            let kinds = stmt
                .query_map([&cve], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            out.push(Affected {
                cve,
                cvss,
                severity,
                kev: kev.is_some(),
                ransomware: kev.unwrap_or(false),
                epss,
                exploit_kinds: kinds,
                summary: summary.unwrap_or_default().chars().take(240).collect(),
                matched,
            });
        }
        let weight = |a: &Affected| {
            (
                a.kev,
                a.exploit_kinds.iter().any(|k| k != "lab"),
                a.epss.unwrap_or(0.0),
                a.cvss.unwrap_or(0.0),
            )
        };
        out.sort_by(|a, b| {
            let (wa, wb) = (weight(a), weight(b));
            wb.0.cmp(&wa.0)
                .then(wb.1.cmp(&wa.1))
                .then(wb.2.total_cmp(&wa.2))
                .then(wb.3.total_cmp(&wa.3))
                .then(a.cve.cmp(&b.cve))
        });
        out.truncate(limit);
        Ok(out)
    }

    /// Exploit material whose title contains `query`.
    pub fn search_exploits(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<(String, ExploitRef)>, SnapshotError> {
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(
            "SELECT cve, kind, ref_id, title, url FROM exploit_ref WHERE kind != 'lab' AND title LIKE ?1 ESCAPE '\\' ORDER BY cve DESC LIMIT ?2",
        )?;
        let like = format!(
            "%{}%",
            query
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let rows = stmt.query_map(params![like, i64::try_from(limit).unwrap_or(20)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                ExploitRef {
                    kind: r.get(1)?,
                    id: r.get(2)?,
                    title: r.get(3)?,
                    url: r.get(4)?,
                },
            ))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    pub(crate) const NVD: &str = include_str!("../../tests/fixtures/snapshot/nvd-apache.json");
    const KEV: &str = include_str!("../../tests/fixtures/snapshot/kev.json");
    const EPSS: &str = include_str!("../../tests/fixtures/snapshot/epss.json");
    const EDB: &str = include_str!("../../tests/fixtures/snapshot/exploitdb.csv");
    const NUCLEI: &str = include_str!("../../tests/fixtures/snapshot/nuclei-cves.json");
    const MSF: &str = include_str!("../../tests/fixtures/snapshot/metasploit.json");

    pub(crate) fn feeds() -> Vec<RawFeed> {
        [
            (FeedKind::Nvd, NVD),
            (FeedKind::Kev, KEV),
            (FeedKind::Epss, EPSS),
            (FeedKind::ExploitDb, EDB),
            (FeedKind::Nuclei, NUCLEI),
            (FeedKind::Metasploit, MSF),
        ]
        .into_iter()
        .map(|(kind, body)| RawFeed {
            kind,
            origin: format!("file:{}", kind.name()),
            body: body.to_string(),
        })
        .collect()
    }

    pub(crate) fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("penta-snapshot-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    pub(crate) fn built(name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let dir = temp(name).join("snapshot");
        std::fs::create_dir_all(dir.parent().ok_or("no parent")?)?;
        build_from_feeds(
            &dir,
            &feeds(),
            &crate::lab_catalog::builtin(),
            1_700_000_000_000,
        )?;
        Ok(dir)
    }

    #[test]
    fn a_built_snapshot_answers_a_cve_with_everything_linked_to_it_and_no_network() -> TestResult {
        let dir = built("lookup")?;
        let snap = IntelSnapshot::open(&dir)?;
        let intel = snap.cve_intel("cve-2021-41773")?.ok_or("no record")?;
        assert!(
            intel
                .description
                .as_deref()
                .is_some_and(|d| d.contains("Apache HTTP Server 2.4.49"))
        );
        assert_eq!(intel.cvss.as_ref().map(|c| c.score), Some(7.5));
        assert!(intel.cwes.contains(&"CWE-22".to_string()));
        let kev = intel.kev.ok_or("kev")?;
        assert!(kev.known_ransomware);
        assert_eq!(intel.epss.as_ref().map(|e| e.score > 0.9), Some(true));
        let kinds: Vec<&str> = intel.exploits.iter().map(|e| e.kind.as_str()).collect();
        for want in ["exploit-db", "lab", "metasploit", "nuclei"] {
            assert!(kinds.contains(&want), "missing {want} in {kinds:?}");
        }
        let edb = intel
            .exploits
            .iter()
            .find(|e| e.kind == "exploit-db")
            .ok_or("edb")?;
        assert_eq!(edb.id, "50383");
        assert!(
            edb.title.contains("Path Traversal"),
            "quoted comma and quote survived: {}",
            edb.title
        );
        assert!(snap.cve_intel("CVE-1999-0001")?.is_none());
        assert!(snap.cve_intel("not-a-cve").is_err());
        std::fs::remove_dir_all(dir.parent().ok_or("no parent")?)?;
        Ok(())
    }

    #[test]
    fn product_and_version_list_the_cves_whose_ranges_cover_it_most_exploited_first() -> TestResult
    {
        let dir = built("affected")?;
        let snap = IntelSnapshot::open(&dir)?;
        let hits = snap.affected(Some("apache"), "http_server", "2.4.49", 10)?;
        let ids: Vec<&str> = hits.iter().map(|h| h.cve.as_str()).collect();
        assert_eq!(
            ids.first(),
            Some(&"CVE-2021-41773"),
            "KEV and exploited first: {ids:?}"
        );
        assert!(ids.contains(&"CVE-2021-42013"), "{ids:?}");
        assert!(!ids.contains(&"CVE-2022-0001"), "other product: {ids:?}");
        assert!(!ids.contains(&"CVE-2017-9798"), "fixed in 2.4.28: {ids:?}");
        assert!(hits[0].kev && hits[0].exploit_kinds.contains(&"metasploit".to_string()));
        assert!(hits[0].matched.contains(">= 2.4.49") || hits[0].matched.contains("exactly"));
        let newer = snap.affected(None, "HTTP Server", "2.4.51", 10)?;
        assert!(newer.iter().all(|h| h.cve != "CVE-2021-41773"));
        let exact = snap.affected(None, "openssh", "8.2p1", 10)?;
        let exact_ids: Vec<&str> = exact.iter().map(|h| h.cve.as_str()).collect();
        assert!(
            exact_ids.contains(&"CVE-2020-15778"),
            "range through 8.3: {exact_ids:?}"
        );
        assert!(
            exact_ids.contains(&"CVE-2020-14145"),
            "exact 8.2 p1: {exact_ids:?}"
        );
        assert!(snap.affected(None, "openssh", "9.9", 10)?.is_empty());
        std::fs::remove_dir_all(dir.parent().ok_or("no parent")?)?;
        Ok(())
    }

    #[test]
    fn version_order_is_natural_and_knows_pre_releases_and_patch_levels() {
        let lt = |a: &str, b: &str| compare_versions(a, b) == Ordering::Less;
        assert!(lt("2.4.9", "2.4.10"));
        assert!(lt("2.4.49", "2.4.50"));
        assert!(lt("1.0rc1", "1.0"));
        assert!(lt("1.0", "1.0p1"));
        assert!(lt("8.2p1", "8.5"));
        assert_eq!(compare_versions("1.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("v3.4.1", "3.4.1"), Ordering::Equal);
        assert!(lt("1.2.3", "1.2.3.4"));
    }

    #[test]
    fn a_changed_missing_or_extra_file_is_refused_and_names_the_file() -> TestResult {
        let dir = built("tamper")?;
        IntelSnapshot::open(&dir)?;
        let data = dir.join(DATA_FILE);
        let original = std::fs::read(&data)?;
        let mut flipped = original.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        std::fs::write(&data, &flipped)?;
        let err = IntelSnapshot::open(&dir)
            .err()
            .ok_or("flipped byte accepted")?
            .to_string();
        assert!(err.contains(DATA_FILE) && err.contains("hash"), "{err}");
        std::fs::write(&data, &original)?;
        IntelSnapshot::open(&dir)?;
        std::fs::write(dir.join("extra.json"), "{}")?;
        let err = IntelSnapshot::open(&dir)
            .err()
            .ok_or("extra file accepted")?
            .to_string();
        assert!(err.contains("extra.json"), "{err}");
        std::fs::remove_file(dir.join("extra.json"))?;
        std::fs::remove_file(&data)?;
        let err = IntelSnapshot::open(&dir)
            .err()
            .ok_or("missing file accepted")?
            .to_string();
        assert!(err.contains(DATA_FILE) && err.contains("missing"), "{err}");
        assert!(matches!(
            IntelSnapshot::open(&temp("none")),
            Err(SnapshotError::Missing(_))
        ));
        std::fs::remove_dir_all(dir.parent().ok_or("no parent")?)?;
        Ok(())
    }

    #[test]
    fn a_failed_build_leaves_the_previous_snapshot_loadable() -> TestResult {
        let dir = built("atomic")?;
        let before = IntelSnapshot::open(&dir)?.manifest_sha256.clone();
        let mut broken = feeds();
        broken.push(RawFeed {
            kind: FeedKind::Kev,
            origin: "file:kev".into(),
            body: "{not json".into(),
        });
        let err = build_from_feeds(&dir, &broken, &[], 2)
            .err()
            .ok_or("built from junk")?;
        assert!(err.to_string().contains("kev"), "{err}");
        assert_eq!(IntelSnapshot::open(&dir)?.manifest_sha256, before);
        // A rebuild replaces it, with provenance hashes for every feed.
        let m = build_from_feeds(&dir, &feeds(), &[], 3)?;
        assert_eq!(m.created_ms, 3);
        assert!(
            m.sources
                .iter()
                .any(|s| s.feed == "metasploit" && s.records >= 1 && s.sha256.len() == 64)
        );
        assert_eq!(IntelSnapshot::open(&dir)?.manifest.created_ms, 3);
        std::fs::remove_dir_all(dir.parent().ok_or("no parent")?)?;
        Ok(())
    }

    #[tokio::test]
    async fn sync_reads_every_feed_once_asks_epss_only_for_linked_cves_and_a_failed_feed_publishes_nothing()
    -> TestResult {
        use crate::knowledge::intel::testing::client;
        let routes = || {
            vec![
                ("nvd.nist.gov", 200, NVD),
                ("known_exploited_vulnerabilities", 200, KEV),
                ("files_exploits.csv", 200, EDB),
                ("nuclei-templates/main/cves.json", 200, NUCLEI),
                ("modules_metadata_base.json", 200, MSF),
                ("api.first.org", 200, EPSS),
            ]
        };
        let dir = temp("sync").join("snapshot");
        std::fs::create_dir_all(dir.parent().ok_or("no parent")?)?;
        let (c, calls) = client(routes());
        let m = sync(
            &c,
            &dir,
            SyncOptions::default(),
            &crate::lab_catalog::builtin(),
            5,
        )
        .await?;
        // One NVD page, four index feeds and one EPSS batch: KEV and exploit-linked CVEs only.
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 6);
        assert_eq!(m.counts.cves, 6);
        let snap = IntelSnapshot::open(&dir)?;
        assert!(
            snap.cve_intel("CVE-2021-41773")?
                .is_some_and(|i| i.epss.is_some() && i.kev.is_some())
        );
        assert!(
            snap.cve_intel("CVE-2022-0001")?
                .is_some_and(|i| i.epss.is_none())
        );
        let before = snap.manifest_sha256.clone();

        let mut broken = routes();
        broken.insert(0, ("modules_metadata_base.json", 503, "down"));
        let (c, _) = client(broken);
        let err = sync(&c, &dir, SyncOptions::default(), &[], 6)
            .await
            .err()
            .ok_or("synced from a failing feed")?;
        assert!(err.to_string().contains("503"), "{err}");
        assert_eq!(
            IntelSnapshot::open(&dir)?.manifest_sha256,
            before,
            "the old snapshot stays"
        );
        std::fs::remove_dir_all(dir.parent().ok_or("no parent")?)?;
        Ok(())
    }

    type Matches<'a> = &'a [(&'a str, serde_json::Value)];

    fn nvd_of(entries: &[(&str, &str, Matches<'_>)], total: usize) -> RawFeed {
        let vulns: Vec<serde_json::Value> = entries
            .iter()
            .map(|(id, desc, matches)| {
                let ms: Vec<serde_json::Value> = matches
                    .iter()
                    .map(|(criteria, bounds)| {
                        let mut m = serde_json::json!({"vulnerable": true, "criteria": criteria});
                        if let (Some(m), Some(b)) = (m.as_object_mut(), bounds.as_object()) {
                            m.extend(b.clone());
                        }
                        m
                    })
                    .collect();
                serde_json::json!({"cve": {"id": id, "published": "2021-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": desc}],
                    "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": ms}]}]}})
            })
            .collect();
        RawFeed {
            kind: FeedKind::Nvd,
            origin: "file:nvd".into(),
            body: serde_json::json!({"totalResults": total, "vulnerabilities": vulns}).to_string(),
        }
    }

    #[test]
    fn a_cve_is_found_by_index_and_ranges_follow_vendor_aliases_and_never_a_dash() -> TestResult {
        let none = serde_json::json!({});
        let upto = serde_json::json!({"versionEndIncluding": "9.0"});
        let feed = nvd_of(
            &[
                (
                    "CVE-2030-0001",
                    "ibm",
                    &[("cpe:2.3:a:ibm:http_server:*:*:*:*:*:*:*:*", upto.clone())],
                ),
                (
                    "CVE-2030-0002",
                    "apache",
                    &[(
                        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
                        none.clone(),
                    )],
                ),
                (
                    "CVE-2030-0003",
                    "old jetty",
                    &[(
                        "cpe:2.3:a:mortbay:jetty:*:*:*:*:*:*:*:*",
                        serde_json::json!({"versionEndIncluding": "9.5"}),
                    )],
                ),
                (
                    "CVE-2030-0004",
                    "na version",
                    &[("cpe:2.3:a:apache:http_server:-:*:*:*:*:*:*:*", none)],
                ),
            ],
            4,
        );
        let dir = temp("vendor").join("snapshot");
        std::fs::create_dir_all(dir.parent().ok_or("no parent")?)?;
        build_from_feeds(&dir, &[feed], &[], 1)?;

        let db = rusqlite::Connection::open_with_flags(
            dir.join(DATA_FILE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let plan: String = db.query_row(
            "EXPLAIN QUERY PLAN SELECT 1 FROM cpe_range WHERE cve = 'CVE-2030-0001'",
            [],
            |r| r.get(3),
        )?;
        assert!(
            plan.contains("cpe_range_cve"),
            "per-CVE lookups scan the table: {plan}"
        );

        let snap = IntelSnapshot::open(&dir)?;
        let ids = |v: Vec<Affected>| -> Vec<String> {
            let mut ids: Vec<String> = v.into_iter().map(|a| a.cve).collect();
            ids.sort();
            ids
        };
        assert_eq!(
            ids(snap.affected(Some("apache"), "http_server", "2.4.49", 10)?),
            ["CVE-2030-0002"],
            "another vendor's http_server is not Apache's"
        );
        assert_eq!(
            ids(snap.affected(None, "http_server", "2.4.49", 10)?),
            ["CVE-2030-0001", "CVE-2030-0002"],
            "`-` (not applicable) is not 'any version'"
        );
        assert_eq!(
            ids(snap.affected(Some("eclipse"), "jetty", "9.4.37", 10)?),
            ["CVE-2030-0003"],
            "the renamed vendor is an alias"
        );
        assert!(
            snap.affected(Some("ibm"), "jetty", "9.4.37", 10)?
                .is_empty()
        );
        std::fs::remove_dir_all(dir.parent().ok_or("no parent")?)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_truncated_nvd_sync_says_so_in_the_manifest_and_the_identity() -> TestResult {
        use crate::knowledge::intel::testing::client;
        let body = Box::leak(
            nvd_of(&[("CVE-2030-0001", "x", &[])], 4001)
                .body
                .into_boxed_str(),
        );
        let routes = || {
            vec![
                ("nvd.nist.gov", 200, &*body),
                ("known_exploited_vulnerabilities", 200, KEV),
                ("files_exploits.csv", 200, EDB),
                ("nuclei-templates/main/cves.json", 200, NUCLEI),
                ("modules_metadata_base.json", 200, MSF),
                ("api.first.org", 200, EPSS),
            ]
        };
        let dir = temp("trunc").join("snapshot");
        std::fs::create_dir_all(dir.parent().ok_or("no parent")?)?;
        let (c, _) = client(routes());
        let m = sync(
            &c,
            &dir,
            SyncOptions {
                max_nvd_pages: Some(1),
            },
            &[],
            1,
        )
        .await?;
        assert_eq!(
            m.nvd_truncated,
            Some(NvdTruncation {
                pages_read: 1,
                pages_total: 3
            })
        );
        let snap = IntelSnapshot::open(&dir)?;
        assert!(
            snap.identity().contains("PARTIAL: only 1 of 3 NVD pages"),
            "{}",
            snap.identity()
        );
        let (c, _) = client(routes());
        let full = sync(&c, &dir, SyncOptions::default(), &[], 2).await?;
        assert_eq!(full.nvd_truncated, None);
        assert!(!IntelSnapshot::open(&dir)?.identity().contains("PARTIAL"));
        std::fs::remove_dir_all(dir.parent().ok_or("no parent")?)?;
        Ok(())
    }

    #[test]
    fn a_snapshot_that_fails_verification_is_an_error_not_a_missing_snapshot() -> TestResult {
        let ws = temp("ws");
        std::fs::create_dir_all(&ws)?;
        assert!(
            IntelSnapshot::of_workspace(&ws)?.is_none(),
            "nothing built yet"
        );
        let dir = ws.join(WORKSPACE_SUBDIR);
        std::fs::create_dir_all(dir.parent().ok_or("no parent")?)?;
        build_from_feeds(&dir, &feeds(), &[], 1)?;
        assert!(IntelSnapshot::of_workspace(&ws)?.is_some());
        let mut data = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join(DATA_FILE))?;
        std::io::Write::write_all(&mut data, b"x")?;
        let err = IntelSnapshot::of_workspace(&ws)
            .err()
            .ok_or("tampered data was accepted")?;
        assert!(matches!(err, SnapshotError::Tampered(_)), "{err}");
        std::fs::remove_dir_all(ws)?;
        Ok(())
    }

    #[test]
    fn the_cached_snapshot_is_reloaded_after_a_rebuild() -> TestResult {
        let dir = built("cached")?;
        let first = IntelSnapshot::cached(&dir)?;
        assert!(Arc::ptr_eq(&first, &IntelSnapshot::cached(&dir)?));
        build_from_feeds(&dir, &feeds(), &[], 9)?;
        assert_eq!(IntelSnapshot::cached(&dir)?.manifest.created_ms, 9);
        std::fs::remove_dir_all(dir.parent().ok_or("no parent")?)?;
        Ok(())
    }

    #[test]
    fn exploit_titles_are_searchable_without_wildcard_injection() -> TestResult {
        let dir = built("search")?;
        let snap = IntelSnapshot::open(&dir)?;
        let hits = snap.search_exploits("path traversal", 5)?;
        assert!(
            hits.iter()
                .any(|(cve, r)| cve == "CVE-2021-41773" && r.kind == "exploit-db")
        );
        assert!(snap.search_exploits("%", 5)?.is_empty(), "% is a literal");
        std::fs::remove_dir_all(dir.parent().ok_or("no parent")?)?;
        Ok(())
    }

    #[test]
    fn the_csv_reader_keeps_quoted_commas_quotes_and_line_breaks() {
        let rows = csv_records("a,b\r\n\"x, \"\"y\"\"\",\"l1\nl2\"\n1,2");
        assert_eq!(rows[1], ["x, \"y\"", "l1\nl2"]);
        assert_eq!(rows[2], ["1", "2"]);
    }
}
