//! Dependency inventory from lockfiles and manifests: the packages a project pins, with the
//! ecosystem, version, package URL and, where the file has them, the content hash and the
//! packages each one depends on.
//!
//! Parsers read text only; nothing is run, resolved or fetched. A file that does not parse as
//! its format is an error for that file, not for the scan.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use regex::Regex;
use serde_json::Value;
use thiserror::Error;

use super::version::VersionScheme;

/// Most packages one file contributes.
pub const MAX_PACKAGES_PER_FILE: usize = 100_000;

/// A package registry whose advisories Penta matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PackageEcosystem {
    Cargo,
    Npm,
    PyPi,
    Go,
    RubyGems,
    Packagist,
    Maven,
}

impl PackageEcosystem {
    pub const ALL: [Self; 7] = [
        Self::Cargo,
        Self::Npm,
        Self::PyPi,
        Self::Go,
        Self::RubyGems,
        Self::Packagist,
        Self::Maven,
    ];

    /// The ecosystem name OSV advisories use.
    #[must_use]
    pub const fn osv_name(self) -> &'static str {
        match self {
            Self::Cargo => "crates.io",
            Self::Npm => "npm",
            Self::PyPi => "PyPI",
            Self::Go => "Go",
            Self::RubyGems => "RubyGems",
            Self::Packagist => "Packagist",
            Self::Maven => "Maven",
        }
    }

    /// The `type` of a package URL (`pkg:<type>/...`).
    #[must_use]
    pub const fn purl_type(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Npm => "npm",
            Self::PyPi => "pypi",
            Self::Go => "golang",
            Self::RubyGems => "gem",
            Self::Packagist => "composer",
            Self::Maven => "maven",
        }
    }

    #[must_use]
    pub const fn scheme(self) -> VersionScheme {
        match self {
            Self::Cargo | Self::Npm | Self::Go => VersionScheme::Semver,
            Self::PyPi => VersionScheme::Pep440,
            Self::RubyGems => VersionScheme::RubyGems,
            Self::Packagist => VersionScheme::Composer,
            Self::Maven => VersionScheme::Maven,
        }
    }

    #[must_use]
    pub fn from_osv_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.osv_name() == name)
    }

    #[must_use]
    pub fn from_purl_type(kind: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|e| e.purl_type() == kind.to_ascii_lowercase())
    }

    /// The name as advisories key it: PyPI names are case and separator insensitive.
    #[must_use]
    pub fn normalize_name(self, name: &str) -> String {
        match self {
            Self::PyPi => {
                let mut out = String::with_capacity(name.len());
                let mut dash = false;
                for ch in name.chars() {
                    if matches!(ch, '-' | '_' | '.') {
                        dash = true;
                        continue;
                    }
                    if dash && !out.is_empty() {
                        out.push('-');
                    }
                    dash = false;
                    out.push(ch.to_ascii_lowercase());
                }
                out
            }
            Self::Npm | Self::Packagist => name.to_ascii_lowercase(),
            _ => name.to_string(),
        }
    }
}

/// One package a file pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub ecosystem: PackageEcosystem,
    pub name: String,
    pub version: String,
    /// The lockfile (relative path) that pins it.
    pub file: String,
    /// A development-only dependency, where the file says so.
    pub dev: bool,
    /// A workspace member or path dependency: not a registry package, never matched.
    pub local: bool,
    /// `(algorithm, lowercase hex)` of the package archive, where the file records one.
    pub hash: Option<(String, String)>,
    /// Names of the packages this one depends on.
    pub depends_on: Vec<String>,
}

impl Package {
    /// The package URL, `pkg:<type>/<namespace>/<name>@<version>`, without qualifiers.
    #[must_use]
    pub fn purl(&self) -> String {
        package_url(self.ecosystem, &self.name, &self.version)
    }
}

/// The package URL of `name` at `version` in `ecosystem`.
#[must_use]
pub fn package_url(ecosystem: PackageEcosystem, name: &str, version: &str) -> String {
    let name = match ecosystem {
        PackageEcosystem::PyPi => ecosystem.normalize_name(name),
        _ => name.to_string(),
    };
    let path = match ecosystem {
        // `group:artifact` is `group/artifact`.
        PackageEcosystem::Maven => name
            .split(':')
            .map(encode_segment)
            .collect::<Vec<_>>()
            .join("/"),
        _ => name
            .split('/')
            .map(encode_segment)
            .collect::<Vec<_>>()
            .join("/"),
    };
    format!(
        "pkg:{}/{path}@{}",
        ecosystem.purl_type(),
        encode_segment(version)
    )
}

/// The package a package URL names, for the ecosystems Penta matches; `None` for any other
/// type or a URL without a version. `file` is recorded as where it came from.
#[must_use]
pub fn package_from_purl(purl: &str, file: &str) -> Option<Package> {
    let rest = purl.strip_prefix("pkg:")?;
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let (kind, rest) = rest.split_once('/')?;
    let ecosystem = PackageEcosystem::from_purl_type(kind)?;
    let (path, version) = rest.rsplit_once('@')?;
    let decode = |s: &str| -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            match (bytes[i], hex) {
                (b'%', Some(b)) => {
                    out.push(b);
                    i += 3;
                }
                (b, _) => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let name = decode(path);
    let name = match ecosystem {
        PackageEcosystem::Maven => name.replacen('/', ":", 1),
        _ => name,
    };
    let version = decode(version);
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some(Package {
        ecosystem,
        name,
        version,
        file: file.to_string(),
        dev: false,
        local: false,
        hash: None,
        depends_on: Vec::new(),
    })
}

fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b'+') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Debug, Error)]
pub enum LockfileError {
    #[error("{file}: {reason}")]
    Parse { file: String, reason: String },
    #[error("{0} is not a lockfile or manifest Penta reads")]
    Unsupported(String),
}

fn parse_err(file: &str, reason: impl std::fmt::Display) -> LockfileError {
    LockfileError::Parse {
        file: file.to_string(),
        reason: reason.to_string(),
    }
}

/// The file names [`parse_lockfile`] reads.
pub const LOCKFILE_NAMES: [&str; 11] = [
    "Cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "requirements.txt",
    "go.sum",
    "Gemfile.lock",
    "composer.lock",
    "pom.xml",
];

#[must_use]
pub fn is_lockfile(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    LOCKFILE_NAMES.contains(&name)
}

/// The packages `text` pins. `path` is the file's path (relative to the scanned folder); its
/// last component picks the format.
pub fn parse_lockfile(path: &str, text: &str) -> Result<Vec<Package>, LockfileError> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let mut packages = match name {
        "Cargo.lock" => parse_toml_packages(path, text, PackageEcosystem::Cargo)?,
        "poetry.lock" | "uv.lock" => parse_toml_packages(path, text, PackageEcosystem::PyPi)?,
        "package-lock.json" => parse_package_lock(path, text)?,
        "yarn.lock" => parse_yarn_lock(path, text),
        "pnpm-lock.yaml" => parse_pnpm_lock(path, text)?,
        "requirements.txt" => parse_requirements(path, text),
        "go.sum" => parse_go_sum(path, text),
        "Gemfile.lock" => parse_gemfile_lock(path, text),
        "composer.lock" => parse_composer_lock(path, text)?,
        "pom.xml" => parse_pom(path, text),
        _ => return Err(LockfileError::Unsupported(path.to_string())),
    };
    packages.truncate(MAX_PACKAGES_PER_FILE);
    Ok(packages)
}

fn package(eco: PackageEcosystem, name: &str, version: &str, file: &str) -> Package {
    Package {
        ecosystem: eco,
        name: name.to_string(),
        version: version.to_string(),
        file: file.to_string(),
        dev: false,
        local: false,
        hash: None,
        depends_on: Vec::new(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---- TOML lockfiles (Cargo.lock, poetry.lock, uv.lock) ---------------------------------------

/// The `[[package]]` tables of a lockfile. Only the keys inventory needs are read: `name`,
/// `version`, `source`, `checksum` and the `dependencies` list of Cargo.
fn parse_toml_packages(
    file: &str,
    text: &str,
    eco: PackageEcosystem,
) -> Result<Vec<Package>, LockfileError> {
    let mut out = Vec::new();
    let mut cur: Option<TomlPackage> = None;
    let mut in_deps_array = false;
    let mut in_root = false;
    let mut saw_table = false;
    for raw in text.lines() {
        let line = raw.trim();
        if in_deps_array {
            for dep in quoted_strings(line) {
                if let Some(p) = cur.as_mut() {
                    p.deps
                        .push(dep.split_whitespace().next().unwrap_or("").to_string());
                }
            }
            if line.contains(']') {
                in_deps_array = false;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            if let Some(done) = cur.take() {
                out.extend(done.finish(file, eco));
            }
            in_root = line == "[[package]]";
            saw_table |= in_root;
            if in_root {
                cur = Some(TomlPackage::default());
            }
            continue;
        }
        if !in_root {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let Some(p) = cur.as_mut() else { continue };
        match key {
            "name" => p.name = quoted_strings(value).into_iter().next().unwrap_or_default(),
            "version" => p.version = quoted_strings(value).into_iter().next().unwrap_or_default(),
            "source" => {
                p.source = if value.starts_with('{') {
                    // uv: `{ registry = "..." }` is a registry, `{ virtual = "." }` is the project.
                    Some(value.to_string())
                } else {
                    quoted_strings(value).into_iter().next()
                };
            }
            "checksum" => p.checksum = quoted_strings(value).into_iter().next(),
            "dependencies" if value.starts_with('[') => {
                for dep in quoted_strings(value) {
                    p.deps
                        .push(dep.split_whitespace().next().unwrap_or("").to_string());
                }
                in_deps_array = !value.contains(']');
            }
            _ => {}
        }
    }
    if let Some(done) = cur.take() {
        out.extend(done.finish(file, eco));
    }
    if !saw_table && !text.trim().is_empty() {
        return Err(parse_err(file, "no [[package]] table"));
    }
    Ok(out)
}

#[derive(Default)]
struct TomlPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    deps: Vec<String>,
}

impl TomlPackage {
    fn finish(self, file: &str, eco: PackageEcosystem) -> Option<Package> {
        if self.name.is_empty() || self.version.is_empty() {
            return None;
        }
        let mut p = package(eco, &self.name, &self.version, file);
        // Cargo: a package without a `source` is a workspace member or a path dependency.
        // Python lockfiles: `virtual`, `editable` and `path` sources are the project itself.
        p.local = match &self.source {
            None => eco == PackageEcosystem::Cargo,
            // The source kind is the key of uv's inline table (`{ virtual = "." }`), never a word
            // inside a registry URL; a git dependency is a real package and is matched.
            Some(s) => match s.trim_start().strip_prefix('{') {
                Some(table) => {
                    let kind = table
                        .trim_start()
                        .split(|c: char| c == '=' || c.is_whitespace())
                        .next()
                        .unwrap_or("");
                    matches!(kind, "virtual" | "editable" | "directory" | "path")
                }
                None => s.starts_with("path+"),
            },
        };
        if eco == PackageEcosystem::Cargo
            && let Some(sum) = self.checksum
        {
            p.hash = Some(("SHA-256".to_string(), sum));
        }
        p.depends_on = self.deps.into_iter().filter(|d| !d.is_empty()).collect();
        Some(p)
    }
}

fn quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    let mut escaped = false;
    for ch in s.chars() {
        match &mut cur {
            None => {
                if ch == '"' {
                    cur = Some(String::new());
                }
            }
            Some(buf) => {
                if escaped {
                    buf.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    out.push(std::mem::take(buf));
                    cur = None;
                } else {
                    buf.push(ch);
                }
            }
        }
    }
    out
}

// ---- npm ------------------------------------------------------------------------------------

fn npm_hash(integrity: &str) -> Option<(String, String)> {
    let (alg, b64) = integrity.split_once('-')?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let alg = match alg {
        "sha512" => "SHA-512",
        "sha384" => "SHA-384",
        "sha256" => "SHA-256",
        "sha1" => "SHA-1",
        _ => return None,
    };
    Some((alg.to_string(), hex(&bytes)))
}

fn parse_package_lock(file: &str, text: &str) -> Result<Vec<Package>, LockfileError> {
    let root: Value = serde_json::from_str(text).map_err(|e| parse_err(file, e))?;
    let mut out = Vec::new();
    if let Some(packages) = root.get("packages").and_then(Value::as_object) {
        // Lockfile v2 and v3: keys are install paths (`node_modules/a/node_modules/@s/b`).
        for (path, entry) in packages {
            let Some((_, name)) = path.rsplit_once("node_modules/") else {
                continue;
            };
            let name = entry.get("name").and_then(Value::as_str).unwrap_or(name);
            let Some(version) = entry.get("version").and_then(Value::as_str) else {
                continue;
            };
            let mut p = package(PackageEcosystem::Npm, name, version, file);
            p.dev = entry.get("dev").and_then(Value::as_bool).unwrap_or(false);
            p.local = entry.get("link").and_then(Value::as_bool).unwrap_or(false)
                || entry
                    .get("resolved")
                    .and_then(Value::as_str)
                    .is_some_and(|r| r.starts_with("file:"));
            p.hash = entry
                .get("integrity")
                .and_then(Value::as_str)
                .and_then(npm_hash);
            p.depends_on = entry
                .get("dependencies")
                .and_then(Value::as_object)
                .map(|d| d.keys().cloned().collect())
                .unwrap_or_default();
            out.push(p);
        }
    } else if let Some(deps) = root.get("dependencies").and_then(Value::as_object) {
        // Lockfile v1: nested `dependencies`.
        fn walk(file: &str, deps: &serde_json::Map<String, Value>, out: &mut Vec<Package>) {
            for (name, entry) in deps {
                if let Some(version) = entry.get("version").and_then(Value::as_str) {
                    let mut p = package(PackageEcosystem::Npm, name, version, file);
                    p.dev = entry.get("dev").and_then(Value::as_bool).unwrap_or(false);
                    p.local = version.starts_with("file:");
                    p.hash = entry
                        .get("integrity")
                        .and_then(Value::as_str)
                        .and_then(npm_hash);
                    p.depends_on = entry
                        .get("requires")
                        .and_then(Value::as_object)
                        .map(|d| d.keys().cloned().collect())
                        .unwrap_or_default();
                    out.push(p);
                }
                if let Some(nested) = entry.get("dependencies").and_then(Value::as_object) {
                    walk(file, nested, out);
                }
            }
        }
        walk(file, deps, &mut out);
    } else if root.get("lockfileVersion").is_none() {
        return Err(parse_err(file, "no `packages` or `dependencies`"));
    }
    dedupe(&mut out);
    Ok(out)
}

fn dedupe(packages: &mut Vec<Package>) {
    let mut seen = BTreeSet::new();
    packages.retain(|p| seen.insert((p.ecosystem, p.name.clone(), p.version.clone())));
}

fn parse_yarn_lock(file: &str, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for raw in text.lines() {
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        if !raw.starts_with(' ') && raw.ends_with(':') {
            // `"@scope/pkg@^1.0.0", "@scope/pkg@^1.1.0":` or `pkg@npm:^1.0.0:`.
            let first = raw.trim_end_matches(':').split(',').next().unwrap_or("");
            let spec = first.trim().trim_matches('"');
            name = spec
                .rfind('@')
                .filter(|&i| i > 0)
                .map(|i| spec[..i].to_string());
            continue;
        }
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("version") {
            let version = rest.trim_start_matches(':').trim().trim_matches('"');
            if let (Some(n), false) = (name.take(), version.is_empty()) {
                out.push(package(PackageEcosystem::Npm, &n, version, file));
            }
        }
    }
    dedupe(&mut out);
    out
}

fn parse_pnpm_lock(file: &str, text: &str) -> Result<Vec<Package>, LockfileError> {
    let root: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).map_err(|e| parse_err(file, e))?;
    let mut out = Vec::new();
    let Some(packages) = root.get("packages").and_then(|p| p.as_mapping()) else {
        return Ok(out);
    };
    // Before lockfile version 6 a key is `/name/version_peers`; after, `name@version(peers)`.
    let v5 = match root.get("lockfileVersion") {
        Some(serde_yaml_ng::Value::String(v)) => v.starts_with('5'),
        Some(serde_yaml_ng::Value::Number(n)) => n.as_f64().is_some_and(|v| v < 6.0),
        _ => false,
    };
    for (key, entry) in packages {
        let Some(key) = key.as_str() else { continue };
        let key = key.strip_prefix('/').unwrap_or(key);
        let (name, version) = if v5 {
            // `name/1.2.3` or `name/1.2.3_peer@4.5.6`: the peers follow the first `_`.
            let key = key.split('_').next().unwrap_or(key);
            match key.rsplit_once('/') {
                Some(pair) => pair,
                None => continue,
            }
        } else {
            // `name@1.2.3` or `name@1.2.3(peer@4)`.
            let key = key.split('(').next().unwrap_or(key);
            match key.rfind('@').filter(|&i| i > 0) {
                Some(i) => (&key[..i], &key[i + 1..]),
                None => continue,
            }
        };
        let mut p = package(PackageEcosystem::Npm, name, version, file);
        p.dev = entry.get("dev").and_then(serde_yaml_ng::Value::as_bool) == Some(true);
        if let Some(integrity) = entry
            .get("resolution")
            .and_then(|r| r.get("integrity"))
            .and_then(serde_yaml_ng::Value::as_str)
        {
            p.hash = npm_hash(integrity);
        }
        out.push(p);
    }
    dedupe(&mut out);
    Ok(out)
}

// ---- Python ---------------------------------------------------------------------------------

/// Pinned requirements only: `name==1.2.3` (with extras, markers and hashes tolerated).
/// A range or an unpinned name says nothing about the version that is installed.
fn parse_requirements(file: &str, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut joined = String::new();
    for raw in text.lines() {
        // A trailing backslash continues the requirement on the next line (hash lists).
        let line = raw.trim_end();
        if let Some(stripped) = line.strip_suffix('\\') {
            joined.push_str(stripped);
            joined.push(' ');
            continue;
        }
        joined.push_str(line);
        let spec = std::mem::take(&mut joined);
        let spec = spec.split(" #").next().unwrap_or("").trim();
        if spec.is_empty() || spec.starts_with(['#', '-']) {
            continue;
        }
        let spec = spec.split(';').next().unwrap_or(spec);
        let spec = spec.split(" --").next().unwrap_or(spec).trim();
        let Some((name, version)) = spec.split_once("==") else {
            continue;
        };
        let name = name.split('[').next().unwrap_or(name).trim();
        let version = version.trim().trim_start_matches('=');
        if name.is_empty()
            || version.is_empty()
            || version.contains(['*', ',', ' '])
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            continue;
        }
        out.push(package(PackageEcosystem::PyPi, name, version, file));
    }
    dedupe(&mut out);
    out
}

// ---- Go -------------------------------------------------------------------------------------

fn parse_go_sum(file: &str, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(module), Some(version), Some(sum)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        // The `/go.mod` line hashes only the module file; the other one is the module itself.
        if version.ends_with("/go.mod") {
            continue;
        }
        let mut p = package(PackageEcosystem::Go, module, version, file);
        if let Some(b64) = sum.strip_prefix("h1:")
            && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64)
        {
            p.hash = Some(("SHA-256".to_string(), hex(&bytes)));
        }
        out.push(p);
    }
    dedupe(&mut out);
    out
}

// ---- Ruby -----------------------------------------------------------------------------------

fn parse_gemfile_lock(file: &str, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut in_specs = false;
    for line in text.lines() {
        if !line.starts_with(' ') {
            in_specs = false;
            continue;
        }
        let trimmed = line.trim();
        if trimmed == "specs:" {
            in_specs = true;
            continue;
        }
        // Gems sit at four spaces; their own dependencies, with ranges, at six.
        if !in_specs || !line.starts_with("    ") || line.starts_with("     ") {
            continue;
        }
        if let Some((name, rest)) = trimmed.split_once(" (") {
            let version = rest.trim_end_matches(')');
            // `1.2.3-x86_64-linux`: the platform is not part of the version.
            let version = version.split('-').next().unwrap_or(version);
            let mut p = package(PackageEcosystem::RubyGems, name, version, file);
            p.local = false;
            out.push(p);
        }
    }
    dedupe(&mut out);
    out
}

// ---- PHP ------------------------------------------------------------------------------------

fn parse_composer_lock(file: &str, text: &str) -> Result<Vec<Package>, LockfileError> {
    let root: Value = serde_json::from_str(text).map_err(|e| parse_err(file, e))?;
    if root.get("packages").is_none() && root.get("packages-dev").is_none() {
        return Err(parse_err(file, "no `packages`"));
    }
    let mut out = Vec::new();
    for (key, dev) in [("packages", false), ("packages-dev", true)] {
        for entry in root
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(name), Some(version)) = (
                entry.get("name").and_then(Value::as_str),
                entry.get("version").and_then(Value::as_str),
            ) else {
                continue;
            };
            let version = version.strip_prefix('v').unwrap_or(version);
            let mut p = package(PackageEcosystem::Packagist, name, version, file);
            p.dev = dev;
            p.depends_on = entry
                .get("require")
                .and_then(Value::as_object)
                .map(|r| {
                    r.keys()
                        .filter(|k| k.contains('/'))
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            out.push(p);
        }
    }
    dedupe(&mut out);
    Ok(out)
}

// ---- Maven ----------------------------------------------------------------------------------

/// Declared dependency versions of a `pom.xml`: `${property}` versions are resolved from the
/// file's own `<properties>`; a dependency whose version is inherited, a range or unresolved
/// is left out, because the file does not say which version is used.
fn parse_pom(file: &str, text: &str) -> Vec<Package> {
    let no_comments = Regex::new(r"(?s)<!--.*?-->")
        .map(|re| re.replace_all(text, "").into_owned())
        .unwrap_or_else(|_| text.to_string());
    let mut props: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(block) = Regex::new(r"(?s)<properties>(.*?)</properties>")
        && let Ok(item) = Regex::new(r"<([A-Za-z0-9_.\-]+)>\s*([^<]*?)\s*</[A-Za-z0-9_.\-]+>")
    {
        for b in block.captures_iter(&no_comments) {
            for kv in item.captures_iter(&b[1]) {
                props.insert(kv[1].to_string(), kv[2].to_string());
            }
        }
    }
    let resolve = |raw: &str| -> Option<String> {
        let mut v = raw.trim().to_string();
        for _ in 0..5 {
            let Some(start) = v.find("${") else { break };
            let end = v[start..].find('}')? + start;
            let key = v[start + 2..end].to_string();
            let val = props.get(&key)?;
            v.replace_range(start..=end, val);
        }
        (!v.contains("${") && !v.is_empty()).then_some(v)
    };
    let mut out = Vec::new();
    let Ok(dep_re) = Regex::new(r"(?s)<dependency>(.*?)</dependency>") else {
        return out;
    };
    let tag = |body: &str, name: &str| -> Option<String> {
        let re = Regex::new(&format!(r"<{name}>\s*([^<]+?)\s*</{name}>")).ok()?;
        re.captures(body).map(|c| c[1].to_string())
    };
    // Dependencies under `<dependencyManagement>` and `<plugins>` still pin versions.
    for dep in dep_re.captures_iter(&no_comments) {
        let body = &dep[1];
        let (Some(group), Some(artifact), Some(version)) = (
            tag(body, "groupId"),
            tag(body, "artifactId"),
            tag(body, "version"),
        ) else {
            continue;
        };
        let (Some(group), Some(artifact), Some(version)) =
            (resolve(&group), resolve(&artifact), resolve(&version))
        else {
            continue;
        };
        if version.starts_with(['[', '(']) {
            continue;
        }
        let mut p = package(
            PackageEcosystem::Maven,
            &format!("{group}:{artifact}"),
            &version,
            file,
        );
        p.dev = tag(body, "scope").as_deref() == Some("test");
        out.push(p);
    }
    dedupe(&mut out);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn names(p: &[Package]) -> Vec<String> {
        p.iter()
            .map(|p| format!("{}@{}", p.name, p.version))
            .collect()
    }

    #[test]
    fn cargo_lock_lists_registry_packages_with_checksums_and_edges() {
        let text = r#"
version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "serde",
 "time 0.1.43",
]

[[package]]
name = "time"
version = "0.1.43"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ca8a50ef2360fbd1eeb0ecd46795a87a19024eb4b53c5dc916ca1fd95fe62438"
"#;
        let p = parse_lockfile("Cargo.lock", text).unwrap();
        assert_eq!(names(&p), ["app@0.1.0", "time@0.1.43"]);
        assert!(p[0].local && !p[1].local);
        assert_eq!(p[0].depends_on, ["serde", "time"]);
        assert_eq!(p[1].hash.as_ref().map(|h| h.0.as_str()), Some("SHA-256"));
        assert_eq!(p[1].purl(), "pkg:cargo/time@0.1.43");
    }

    #[test]
    fn package_lock_v3_reads_nested_and_scoped_packages() {
        let text = r#"{"lockfileVersion":3,"packages":{
          "":{"name":"app","version":"1.0.0"},
          "node_modules/lodash":{"version":"4.17.15","integrity":"sha512-AAAA"},
          "node_modules/a/node_modules/@scope/b":{"version":"2.0.0","dev":true},
          "packages/local":{"version":"1.0.0"},
          "node_modules/linked":{"version":"1.0.0","link":true}}}"#;
        let p = parse_lockfile("web/package-lock.json", text).unwrap();
        // serde_json orders object keys, so the order is by install path.
        assert_eq!(
            names(&p),
            ["@scope/b@2.0.0", "linked@1.0.0", "lodash@4.17.15"]
        );
        assert!(p[0].dev && p[1].local);
        assert_eq!(p[0].purl(), "pkg:npm/%40scope/b@2.0.0");
        assert_eq!(p[2].hash.as_ref().map(|h| h.0.as_str()), Some("SHA-512"));
    }

    #[test]
    fn package_lock_v1_walks_nested_dependencies() {
        let text = r#"{"lockfileVersion":1,"dependencies":{
          "a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}"#;
        let p = parse_lockfile("package-lock.json", text).unwrap();
        assert_eq!(names(&p), ["a@1.0.0", "b@2.0.0"]);
    }

    #[test]
    fn yarn_lock_reads_classic_and_berry() {
        let text = "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.1.2\"\n  resolved \"x\"\n\nminimist@^1.2.0:\n  version \"1.2.0\"\n\n\"lodash@npm:^4.17.0\":\n  version: 4.17.21\n";
        let p = parse_lockfile("yarn.lock", text).unwrap();
        assert_eq!(
            names(&p),
            ["@babel/core@7.1.2", "minimist@1.2.0", "lodash@4.17.21"]
        );
    }

    #[test]
    fn pnpm_lock_reads_scoped_keys_and_drops_peer_suffixes() {
        let text = "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.15:\n    resolution: {integrity: sha512-AAAA}\n  '@scope/x@1.0.0(peer@2.0.0)':\n    dev: true\n";
        let p = parse_lockfile("pnpm-lock.yaml", text).unwrap();
        assert_eq!(names(&p), ["lodash@4.17.15", "@scope/x@1.0.0"]);
    }

    #[test]
    fn a_registry_url_with_a_telling_word_is_still_a_registry_and_git_deps_are_matched() {
        let uv = "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n\n[[package]]\nname = \"requests\"\nversion = \"2.0.0\"\nsource = { registry = \"https://artifactory.example/api/pypi/pypi-virtual/simple\" }\n\n[[package]]\nname = \"mylib\"\nversion = \"1.0.0\"\nsource = { editable = \"libs/mylib\" }\n\n[[package]]\nname = \"vendored\"\nversion = \"1.0.0\"\nsource = { directory = \"vendor/x\" }\n";
        let p = parse_lockfile("uv.lock", uv).unwrap();
        let local: Vec<(&str, bool)> = p.iter().map(|x| (x.name.as_str(), x.local)).collect();
        assert_eq!(
            local,
            [
                ("app", true),
                ("requests", false),
                ("mylib", true),
                ("vendored", true)
            ]
        );

        let cargo = "version = 3\n\n[[package]]\nname = \"member\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"forked\"\nversion = \"1.2.3\"\nsource = \"git+https://github.com/x/forked?rev=abc#abc\"\n";
        let p = parse_lockfile("Cargo.lock", cargo).unwrap();
        assert!(p[0].local, "a workspace member has no source");
        assert!(!p[1].local, "a git dependency is a package to match");
    }

    #[test]
    fn pnpm_v5_keys_drop_the_peer_suffix_and_keep_scoped_names() {
        let v5 = "lockfileVersion: 5.4\npackages:\n  /react-dom/17.0.2_react@17.0.2:\n    resolution: {integrity: sha512-AAAA}\n  /@babel/core/7.20.0_@babel+types@7.0.0:\n    dev: true\n  /lodash/4.17.21:\n    resolution: {integrity: sha512-BBBB}\n";
        let p = parse_lockfile("pnpm-lock.yaml", v5).unwrap();
        let got: Vec<(&str, &str)> = p
            .iter()
            .map(|x| (x.name.as_str(), x.version.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("react-dom", "17.0.2"),
                ("@babel/core", "7.20.0"),
                ("lodash", "4.17.21")
            ]
        );
        let v9 = "lockfileVersion: '9.0'\npackages:\n  react-dom@17.0.2(react@17.0.2):\n    resolution: {integrity: sha512-AAAA}\n  '@babel/core@7.20.0':\n    resolution: {integrity: sha512-BBBB}\n";
        let p = parse_lockfile("pnpm-lock.yaml", v9).unwrap();
        let got: Vec<(&str, &str)> = p
            .iter()
            .map(|x| (x.name.as_str(), x.version.as_str()))
            .collect();
        assert_eq!(got, [("react-dom", "17.0.2"), ("@babel/core", "7.20.0")]);
    }

    #[test]
    fn poetry_lock_and_requirements_pin_python_packages() {
        let poetry = "[[package]]\nname = \"Django\"\nversion = \"3.2.0\"\n\n[package.dependencies]\nasgiref = \">=3.3\"\n\n[[package]]\nname = \"asgiref\"\nversion = \"3.3.1\"\n\n[metadata]\nlock-version = \"2.0\"\n";
        let p = parse_lockfile("poetry.lock", poetry).unwrap();
        assert_eq!(names(&p), ["Django@3.2.0", "asgiref@3.3.1"]);
        assert_eq!(p[0].purl(), "pkg:pypi/django@3.2.0");
        let req = "# comment\nflask[async]==1.0.2 ; python_version>'3' \\\n   --hash=sha256:abc\nrequests>=2.0\nnumpy==1.*\n-r other.txt\npyyaml == 5.3 # pinned\n";
        let p = parse_lockfile("requirements.txt", req).unwrap();
        assert_eq!(names(&p), ["flask@1.0.2", "pyyaml@5.3"]);
    }

    #[test]
    fn go_sum_skips_the_go_mod_hash_lines() {
        let text = "golang.org/x/text v0.3.0 h1:AAAA\ngolang.org/x/text v0.3.0/go.mod h1:BBBB\n";
        let p = parse_lockfile("go.sum", text).unwrap();
        assert_eq!(names(&p), ["golang.org/x/text@v0.3.0"]);
        assert_eq!(p[0].purl(), "pkg:golang/golang.org/x/text@v0.3.0");
    }

    #[test]
    fn gemfile_lock_reads_specs_only() {
        let text = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (5.2.0)\n      actionpack (= 5.2.0)\n    nokogiri (1.10.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails\n";
        let p = parse_lockfile("Gemfile.lock", text).unwrap();
        assert_eq!(names(&p), ["rails@5.2.0", "nokogiri@1.10.0"]);
    }

    #[test]
    fn composer_lock_reads_packages_and_dev_packages() {
        let text = r#"{"packages":[{"name":"monolog/monolog","version":"v1.0.0","require":{"php":">=5","psr/log":"~1.0"}}],"packages-dev":[{"name":"phpunit/phpunit","version":"9.0.0"}]}"#;
        let p = parse_lockfile("composer.lock", text).unwrap();
        assert_eq!(
            names(&p),
            ["monolog/monolog@1.0.0", "phpunit/phpunit@9.0.0"]
        );
        assert_eq!(p[0].depends_on, ["psr/log"]);
        assert!(p[1].dev);
    }

    #[test]
    fn pom_resolves_properties_and_drops_unresolvable_versions() {
        let text = r#"<project><properties><log4j.version>2.14.1</log4j.version></properties>
          <dependencies>
            <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>
            <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency>
            <dependency><groupId>a</groupId><artifactId>inherited</artifactId></dependency>
            <dependency><groupId>a</groupId><artifactId>unset</artifactId><version>${nope}</version></dependency>
            <!-- <dependency><groupId>c</groupId><artifactId>d</artifactId><version>1</version></dependency> -->
          </dependencies></project>"#;
        let p = parse_lockfile("pom.xml", text).unwrap();
        assert_eq!(
            names(&p),
            [
                "org.apache.logging.log4j:log4j-core@2.14.1",
                "junit:junit@4.12"
            ]
        );
        assert!(p[1].dev);
        assert_eq!(
            p[0].purl(),
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        );
    }

    #[test]
    fn malformed_and_unknown_files_are_errors() {
        assert!(parse_lockfile("package-lock.json", "{not json").is_err());
        assert!(parse_lockfile("Cargo.lock", "nothing here\n").is_err());
        assert!(parse_lockfile("README.md", "").is_err());
    }
}
