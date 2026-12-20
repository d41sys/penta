//! An offline advisory database in the OSV schema, and the match of pinned packages against it.
//!
//! The database is a folder of advisory files (`GHSA-xxxx.json`) or a zip of them, such as the
//! per-ecosystem dumps the OSV project publishes, put on disk by the operator. Nothing here
//! reaches the network. An advisory affects a version when the version is listed in
//! `affected[].versions` or falls in an `affected[].ranges[]` interval, evaluated with the
//! ordering of the package's own ecosystem ([`VersionScheme`]), as the OSV specification
//! describes.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::SystemTime;

use serde_json::Value;
use thiserror::Error;

use super::lockfile::{Package, PackageEcosystem};
use super::version::{VersionScheme, compare_versions};

/// Most advisories one database holds.
pub const MAX_ADVISORIES: usize = 1_000_000;
/// Largest advisory file read, in bytes.
pub const MAX_ADVISORY_BYTES: u64 = 4 * 1024 * 1024;
/// Most bytes of advisory text one database may add up to, whatever the archives declare.
pub const MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Most entries read from one archive.
const MAX_ZIP_ENTRIES: usize = 2_000_000;
/// Most nested folders and archives walked.
const MAX_DEPTH: usize = 8;
/// A database older than this many days is reported as stale.
pub const STALE_AFTER_DAYS: u64 = 30;

#[derive(Debug, Error)]
pub enum OsvDbError {
    #[error("{path}: {reason}")]
    Read { path: String, reason: String },
    #[error("the advisory database holds more than {MAX_ADVISORIES} advisories")]
    TooMany,
    #[error("the advisory database is larger than {MAX_TOTAL_BYTES} bytes once read")]
    TooLarge,
}

fn read_err(path: &Path, reason: impl std::fmt::Display) -> OsvDbError {
    OsvDbError::Read {
        path: path.display().to_string(),
        reason: reason.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
    Limit(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeKind {
    Semver,
    Ecosystem,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Range {
    kind: RangeKind,
    events: Vec<Event>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Affected {
    ecosystem: PackageEcosystem,
    /// Name as the index keys it.
    name: String,
    versions: Vec<String>,
    ranges: Vec<Range>,
}

/// One advisory.
#[derive(Debug, Clone, PartialEq)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    /// `critical`, `high`, `medium`, `low` or `info`.
    pub severity: &'static str,
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    pub references: Vec<String>,
    affected: Vec<Affected>,
}

impl Advisory {
    /// The id a finding is filed under: the CVE alias when there is one, else the advisory id.
    #[must_use]
    pub fn primary_id(&self) -> &str {
        self.aliases
            .iter()
            .find(|a| a.starts_with("CVE-"))
            .map_or(self.id.as_str(), String::as_str)
    }

    /// Every id the advisory is known by, the primary one first.
    #[must_use]
    pub fn all_ids(&self) -> Vec<&str> {
        let primary = self.primary_id();
        let mut ids = vec![primary];
        for id in std::iter::once(self.id.as_str()).chain(self.aliases.iter().map(String::as_str)) {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        ids
    }
}

/// A package an advisory affects.
#[derive(Debug, Clone)]
pub struct VulnMatch {
    pub advisory: Arc<Advisory>,
    /// The lowest version that fixes it, from the range that matched.
    pub fixed: Option<String>,
}

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn severity_of_score(score: f64) -> &'static str {
    match score {
        s if s >= 9.0 => "critical",
        s if s >= 7.0 => "high",
        s if s >= 4.0 => "medium",
        s if s > 0.0 => "low",
        _ => "info",
    }
}

fn score_vector(vector: &str) -> Option<f64> {
    if vector.starts_with("CVSS:4") {
        cvss::v4::Vector::from_str(vector)
            .ok()
            .map(|v| v.score().value())
    } else if vector.starts_with("CVSS:3") {
        cvss::v3::Vector::from_str(vector)
            .ok()
            .map(|v| v.score().value())
    } else {
        None
    }
}

/// Parse one advisory file. `Ok(None)` for a withdrawn advisory or one without an id.
pub fn parse_advisory(raw: &str) -> Result<Option<Advisory>, serde_json::Error> {
    let v: Value = serde_json::from_str(raw)?;
    let Some(id) = str_of(&v, "id") else {
        return Ok(None);
    };
    if v.get("withdrawn").is_some() {
        return Ok(None);
    }
    let strings = |key: &str| -> Vec<String> {
        v.get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    };
    let (mut cvss_vector, mut cvss_score) = (None, None);
    for entry in v
        .get("severity")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(vector) = str_of(entry, "score") else {
            continue;
        };
        if let Some(score) = score_vector(vector)
            && cvss_score.is_none_or(|best| score > best)
        {
            cvss_score = Some(score);
            cvss_vector = Some(vector.to_string());
        }
    }
    let label = v
        .get("database_specific")
        .and_then(|d| str_of(d, "severity"))
        .map(str::to_ascii_lowercase);
    let severity = match (cvss_score, label.as_deref()) {
        (Some(score), _) => severity_of_score(score),
        (None, Some("critical")) => "critical",
        (None, Some("high")) => "high",
        (None, Some("moderate" | "medium")) => "medium",
        (None, Some("low")) => "low",
        _ => "medium",
    };
    let mut affected = Vec::new();
    for a in v
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(pkg) = a.get("package") else {
            continue;
        };
        let (Some(eco), Some(name)) = (
            str_of(pkg, "ecosystem").and_then(PackageEcosystem::from_osv_name),
            str_of(pkg, "name"),
        ) else {
            continue;
        };
        let ranges = a
            .get("ranges")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|r| {
                let kind = match str_of(r, "type")? {
                    "SEMVER" => RangeKind::Semver,
                    "ECOSYSTEM" => RangeKind::Ecosystem,
                    _ => return None,
                };
                let events = r
                    .get("events")
                    .and_then(Value::as_array)?
                    .iter()
                    .filter_map(|e| {
                        if let Some(x) = str_of(e, "introduced") {
                            Some(Event::Introduced(x.to_string()))
                        } else if let Some(x) = str_of(e, "fixed") {
                            Some(Event::Fixed(x.to_string()))
                        } else if let Some(x) = str_of(e, "last_affected") {
                            Some(Event::LastAffected(x.to_string()))
                        } else {
                            str_of(e, "limit").map(|x| Event::Limit(x.to_string()))
                        }
                    })
                    .collect();
                Some(Range { kind, events })
            })
            .collect();
        affected.push(Affected {
            ecosystem: eco,
            name: eco.normalize_name(name),
            versions: a
                .get("versions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            ranges,
        });
    }
    Ok(Some(Advisory {
        id: id.to_string(),
        aliases: strings("aliases"),
        summary: str_of(&v, "summary")
            .or_else(|| str_of(&v, "details").map(|d| d.lines().next().unwrap_or("")))
            .unwrap_or("")
            .chars()
            .take(300)
            .collect(),
        severity,
        cvss_score,
        cvss_vector,
        references: v
            .get("references")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|r| str_of(r, "url"))
            .take(8)
            .map(str::to_string)
            .collect(),
        affected,
    }))
}

/// Whether `version` falls in `range`, and the version that ends the interval it is in.
fn in_range(scheme: VersionScheme, version: &str, range: &Range) -> Option<Option<String>> {
    let cmp = |a: &str, b: &str| compare_versions(scheme, a, b).ok();
    // Events are evaluated in ascending version order; `introduced: 0` is below everything.
    let mut events: Vec<&Event> = range.events.iter().collect();
    let key = |e: &Event| match e {
        Event::Introduced(v) | Event::Fixed(v) | Event::LastAffected(v) | Event::Limit(v) => {
            v.clone()
        }
    };
    let mut ok = true;
    events.sort_by(|a, b| {
        let (ka, kb) = (key(a), key(b));
        let ord = match (ka == "0", kb == "0") {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => cmp(&ka, &kb).unwrap_or_else(|| {
                ok = false;
                Ordering::Equal
            }),
        };
        // At the same version a fix ends what an introduction there would start.
        ord.then_with(|| {
            let rank = |e: &Event| u8::from(!matches!(e, Event::Introduced(_)));
            rank(a).cmp(&rank(b))
        })
    });
    if !ok {
        return None;
    }
    let mut affected = false;
    let mut fixed = None;
    for e in events {
        match e {
            Event::Introduced(v) => {
                if v == "0" || cmp(version, v)?.is_ge() {
                    affected = true;
                    fixed = None;
                }
            }
            Event::Fixed(v) => {
                if cmp(version, v)?.is_ge() {
                    affected = false;
                } else if affected && fixed.is_none() {
                    fixed = Some(v.clone());
                }
            }
            Event::LastAffected(v) => {
                if cmp(version, v)?.is_gt() {
                    affected = false;
                }
            }
            Event::Limit(_) => {}
        }
    }
    affected.then_some(fixed)
}

/// The advisories of a database, keyed by ecosystem and package name.
#[derive(Debug, Default)]
pub struct OsvDb {
    index: HashMap<(PackageEcosystem, String), Vec<Arc<Advisory>>>,
    advisories: usize,
    /// Files and archive entries that could not be read (not UTF-8, damaged).
    skipped: usize,
    /// Bytes of advisory text read so far.
    bytes: u64,
    /// Newest modification time of what was read.
    modified: Option<SystemTime>,
}

impl OsvDb {
    /// A database of `advisories`.
    #[must_use]
    pub fn from_advisories(advisories: Vec<Advisory>) -> Self {
        let mut db = Self::default();
        for a in advisories {
            db.insert(a);
        }
        db
    }

    fn insert(&mut self, advisory: Advisory) {
        let advisory = Arc::new(advisory);
        let mut keys: Vec<(PackageEcosystem, String)> = advisory
            .affected
            .iter()
            .map(|a| (a.ecosystem, a.name.clone()))
            .collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            self.index
                .entry(key)
                .or_default()
                .push(Arc::clone(&advisory));
        }
        self.advisories += 1;
    }

    /// Read a database from a folder (searched recursively for `*.json` and `*.zip`), a zip,
    /// or one advisory file.
    pub fn load(path: &Path) -> Result<Self, OsvDbError> {
        let mut db = Self::default();
        db.load_path(path, 0)?;
        Ok(db)
    }

    fn note_modified(&mut self, path: &Path) {
        if let Ok(m) = std::fs::metadata(path).and_then(|m| m.modified())
            && self.modified.is_none_or(|cur| m > cur)
        {
            self.modified = Some(m);
        }
    }

    fn load_path(&mut self, path: &Path, depth: usize) -> Result<(), OsvDbError> {
        if depth > MAX_DEPTH {
            return Ok(());
        }
        let meta = std::fs::symlink_metadata(path).map_err(|e| read_err(path, e))?;
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        if meta.is_dir() {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
                .map_err(|e| read_err(path, e))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .collect();
            entries.sort();
            for entry in entries {
                self.load_path(&entry, depth + 1)?;
            }
            return Ok(());
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("json") => {
                self.note_modified(path);
                if meta.len() > MAX_ADVISORY_BYTES {
                    return Ok(());
                }
                // One damaged file does not make the rest of the dump unusable.
                let Ok(raw) = std::fs::read_to_string(path) else {
                    self.skipped += 1;
                    return Ok(());
                };
                self.add_raw(&raw)?;
            }
            Some("zip") => {
                self.note_modified(path);
                let file = std::fs::File::open(path).map_err(|e| read_err(path, e))?;
                self.load_zip(file, path)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn load_zip(
        &mut self,
        reader: impl Read + std::io::Seek,
        path: &Path,
    ) -> Result<(), OsvDbError> {
        let mut archive = zip::ZipArchive::new(reader).map_err(|e| read_err(path, e))?;
        for i in 0..archive.len().min(MAX_ZIP_ENTRIES) {
            let Ok(entry) = archive.by_index(i) else {
                self.skipped += 1;
                continue;
            };
            if !entry.is_file() || !entry.name().to_ascii_lowercase().ends_with(".json") {
                continue;
            }
            if entry.size() > MAX_ADVISORY_BYTES {
                continue;
            }
            let mut raw = String::new();
            // The declared size can lie; the reader enforces the cap itself.
            if entry
                .take(MAX_ADVISORY_BYTES)
                .read_to_string(&mut raw)
                .is_err()
            {
                self.skipped += 1;
                continue;
            }
            self.add_raw(&raw)?;
        }
        Ok(())
    }

    fn add_raw(&mut self, raw: &str) -> Result<(), OsvDbError> {
        self.bytes = self.bytes.saturating_add(raw.len() as u64);
        if self.bytes > MAX_TOTAL_BYTES {
            return Err(OsvDbError::TooLarge);
        }
        // A file that is not an advisory (a manifest, an index) is not an error.
        let Ok(Some(advisory)) = parse_advisory(raw) else {
            return Ok(());
        };
        if self.advisories >= MAX_ADVISORIES {
            return Err(OsvDbError::TooMany);
        }
        self.insert(advisory);
        Ok(())
    }

    /// Files and archive entries that could not be read and were left out.
    #[must_use]
    pub const fn skipped(&self) -> usize {
        self.skipped
    }

    /// How many advisories were read.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.advisories
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.advisories == 0
    }

    /// Days since the newest file of the database was written, at `now`.
    #[must_use]
    pub fn age_days(&self, now: SystemTime) -> Option<u64> {
        let modified = self.modified?;
        Some(now.duration_since(modified).unwrap_or_default().as_secs() / 86_400)
    }

    /// The advisories that affect `package`. A local package matches nothing.
    #[must_use]
    pub fn matches(&self, package: &Package) -> Vec<VulnMatch> {
        if package.local {
            return Vec::new();
        }
        let key = (
            package.ecosystem,
            package.ecosystem.normalize_name(&package.name),
        );
        let Some(advisories) = self.index.get(&key) else {
            return Vec::new();
        };
        let version = package
            .version
            .strip_prefix('v')
            .filter(|_| package.ecosystem != PackageEcosystem::Go)
            .unwrap_or(&package.version);
        let mut out = Vec::new();
        for advisory in advisories {
            let mut hit: Option<Option<String>> = None;
            for a in advisory
                .affected
                .iter()
                .filter(|a| a.ecosystem == key.0 && a.name == key.1)
            {
                if a.versions
                    .iter()
                    .any(|v| same_version(package.ecosystem, v, version))
                {
                    hit.get_or_insert(None);
                }
                for range in &a.ranges {
                    let scheme = match range.kind {
                        RangeKind::Semver => VersionScheme::Semver,
                        RangeKind::Ecosystem => package.ecosystem.scheme(),
                    };
                    if let Some(fixed) = in_range(scheme, version, range) {
                        let earlier = hit.take().flatten();
                        hit = Some(fixed.or(earlier));
                    }
                }
            }
            if let Some(fixed) = hit {
                out.push(VulnMatch {
                    advisory: Arc::clone(advisory),
                    fixed,
                });
            }
        }
        out.sort_by(|a, b| a.advisory.id.cmp(&b.advisory.id));
        out
    }
}

fn same_version(eco: PackageEcosystem, a: &str, b: &str) -> bool {
    a == b
        || compare_versions(eco.scheme(), a, b)
            .map(Ordering::is_eq)
            .unwrap_or(false)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn advisory(json: &str) -> Advisory {
        parse_advisory(json).unwrap().unwrap()
    }

    fn pkg(eco: PackageEcosystem, name: &str, version: &str) -> Package {
        Package {
            ecosystem: eco,
            name: name.to_string(),
            version: version.to_string(),
            file: "lock".to_string(),
            dev: false,
            local: false,
            hash: None,
            depends_on: Vec::new(),
        }
    }

    const LODASH: &str = r#"{"id":"GHSA-p6mc-m468-83gw","aliases":["CVE-2020-8203"],
      "summary":"Prototype pollution in lodash","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"}],
      "affected":[{"package":{"ecosystem":"npm","name":"lodash"},
        "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.19"}]}]}]}"#;

    #[test]
    fn semver_range_matches_below_the_fix_only() {
        let db = OsvDb::from_advisories(vec![advisory(LODASH)]);
        let hit = db.matches(&pkg(PackageEcosystem::Npm, "lodash", "4.17.15"));
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].fixed.as_deref(), Some("4.17.19"));
        assert_eq!(hit[0].advisory.primary_id(), "CVE-2020-8203");
        // I:H/A:H with no privileges or interaction needed scores 9.1.
        assert_eq!(hit[0].advisory.severity, "critical");
        assert_eq!(hit[0].advisory.cvss_score, Some(9.1));
        assert!(
            db.matches(&pkg(PackageEcosystem::Npm, "lodash", "4.17.19"))
                .is_empty()
        );
        assert!(
            db.matches(&pkg(PackageEcosystem::Npm, "lodash", "4.17.21"))
                .is_empty()
        );
        assert!(
            db.matches(&pkg(PackageEcosystem::Npm, "left-pad", "1.0.0"))
                .is_empty()
        );
    }

    #[test]
    fn pypi_ranges_use_pep440_not_semver() {
        // `1.0.post1` is after `1.0`: a semver comparison would call it a pre-release.
        let a = advisory(
            r#"{"id":"PYSEC-1","affected":[{"package":{"ecosystem":"PyPI","name":"Django"},
              "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"1.0.post2"}]}]}]}"#,
        );
        let db = OsvDb::from_advisories(vec![a]);
        assert_eq!(
            db.matches(&pkg(PackageEcosystem::PyPi, "django", "1.0.post1"))
                .len(),
            1
        );
        assert_eq!(
            db.matches(&pkg(PackageEcosystem::PyPi, "Django", "1.0rc1"))
                .len(),
            0
        );
        assert!(
            db.matches(&pkg(PackageEcosystem::PyPi, "django", "1.0.post2"))
                .is_empty()
        );
    }

    #[test]
    fn maven_ranges_and_last_affected_and_listed_versions() {
        let a = advisory(
            r#"{"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],"database_specific":{"severity":"CRITICAL"},
              "affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},
                "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0-beta9"},{"fixed":"2.15.0"}]}]},
               {"package":{"ecosystem":"Maven","name":"x:y"},"versions":["1.0"],
                "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"2.0"}]}]}]}"#,
        );
        let db = OsvDb::from_advisories(vec![a]);
        let log4j = "org.apache.logging.log4j:log4j-core";
        assert_eq!(
            db.matches(&pkg(PackageEcosystem::Maven, log4j, "2.14.1"))
                .len(),
            1
        );
        assert!(
            db.matches(&pkg(PackageEcosystem::Maven, log4j, "2.15.0"))
                .is_empty()
        );
        assert!(
            db.matches(&pkg(PackageEcosystem::Maven, log4j, "2.0-alpha1"))
                .is_empty()
        );
        assert_eq!(
            db.matches(&pkg(PackageEcosystem::Maven, "x:y", "2.0"))
                .len(),
            1
        );
        assert!(
            db.matches(&pkg(PackageEcosystem::Maven, "x:y", "2.1"))
                .is_empty()
        );
        let critical = db.matches(&pkg(PackageEcosystem::Maven, log4j, "2.14.1"));
        assert_eq!(critical[0].advisory.severity, "critical");
    }

    #[test]
    fn several_intervals_report_the_fix_of_the_interval_the_version_is_in() {
        let a = advisory(
            r#"{"id":"X-1","affected":[{"package":{"ecosystem":"crates.io","name":"time"},
              "ranges":[{"type":"SEMVER","events":[{"introduced":"0.2.0"},{"fixed":"0.2.23"},{"introduced":"0.3.0"},{"fixed":"0.3.2"}]}]}]}"#,
        );
        let db = OsvDb::from_advisories(vec![a]);
        let m = db.matches(&pkg(PackageEcosystem::Cargo, "time", "0.3.1"));
        assert_eq!(m[0].fixed.as_deref(), Some("0.3.2"));
        assert!(
            db.matches(&pkg(PackageEcosystem::Cargo, "time", "0.2.25"))
                .is_empty()
        );
        assert_eq!(
            db.matches(&pkg(PackageEcosystem::Cargo, "time", "0.2.1"))[0]
                .fixed
                .as_deref(),
            Some("0.2.23")
        );
    }

    #[test]
    fn withdrawn_and_local_are_not_matched() {
        assert!(
            parse_advisory(r#"{"id":"X","withdrawn":"2020-01-01T00:00:00Z"}"#)
                .unwrap()
                .is_none()
        );
        let db = OsvDb::from_advisories(vec![advisory(LODASH)]);
        let mut local = pkg(PackageEcosystem::Npm, "lodash", "4.17.15");
        local.local = true;
        assert!(db.matches(&local).is_empty());
    }

    #[test]
    fn loads_a_folder_and_a_zip_and_reports_age() {
        let dir = std::env::temp_dir().join(format!("penta-osv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("npm")).unwrap();
        std::fs::write(dir.join("npm/GHSA-1.json"), LODASH).unwrap();
        std::fs::write(dir.join("npm/notes.txt"), "ignored").unwrap();
        std::fs::write(dir.join("npm/index.json"), r#"{"not":"an advisory"}"#).unwrap();
        let db = OsvDb::load(&dir).unwrap();
        assert_eq!(db.len(), 1);
        assert_eq!(db.age_days(SystemTime::now()), Some(0));
        assert_eq!(
            db.age_days(SystemTime::now() + std::time::Duration::from_secs(40 * 86_400)),
            Some(40)
        );

        let zip_path = dir.join("all.zip");
        {
            use std::io::Write;
            let mut w = zip::ZipWriter::new(std::fs::File::create(&zip_path).unwrap());
            w.start_file("GHSA-2.json", zip::write::SimpleFileOptions::default())
                .unwrap();
            w.write_all(LODASH.replace("GHSA-p6mc", "GHSA-zzzz").as_bytes())
                .unwrap();
            w.finish().unwrap();
        }
        let from_zip = OsvDb::load(&zip_path).unwrap();
        assert_eq!(from_zip.len(), 1);
        assert_eq!(
            from_zip
                .matches(&pkg(PackageEcosystem::Npm, "lodash", "4.17.0"))
                .len(),
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_file_or_archive_entry_is_skipped_and_counted_not_fatal() {
        let dir = std::env::temp_dir().join(format!("penta-osv-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("GHSA-1.json"), LODASH).unwrap();
        std::fs::write(dir.join("GHSA-bad.json"), [0xff_u8, 0xfe, 0x9f]).unwrap();
        {
            use std::io::Write;
            let mut w = zip::ZipWriter::new(std::fs::File::create(dir.join("more.zip")).unwrap());
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("bad.json", opts).unwrap();
            w.write_all(&[0xff, 0xfe, 0x9f]).unwrap();
            w.start_file("GHSA-2.json", opts).unwrap();
            w.write_all(LODASH.replace("GHSA-p6mc", "GHSA-yyyy").as_bytes())
                .unwrap();
            w.finish().unwrap();
        }
        let db = OsvDb::load(&dir).unwrap();
        assert_eq!(db.len(), 2);
        assert_eq!(db.skipped(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
