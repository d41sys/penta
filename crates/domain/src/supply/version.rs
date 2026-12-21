//! Version orderings of the package ecosystems Penta matches advisories in.
//!
//! Each ecosystem orders versions its own way: `1.0.0-rc1 < 1.0.0` in semver, `1.0.dev1 <
//! 1.0a1 < 1.0 < 1.0.post1` in PEP 440, `1.0-alpha < 1.0 < 1.0-sp1` in Maven. Comparing with the
//! wrong one reports a fixed package as vulnerable or the reverse, so a version is always
//! compared through the [`VersionScheme`] of the ecosystem it came from. The dpkg, rpm and
//! semver orderings are the ones in [`crate::cve_patch_check`]; the others are here.

use std::cmp::Ordering;

use crate::cve_patch_check::{
    MAX_VERSION_LEN, VersionParseError, compare_dpkg_versions, compare_rpm_versions,
    compare_semver_versions,
};

/// How versions of one ecosystem are ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionScheme {
    /// Semantic Versioning 2.0.0 (crates.io, npm, Go modules).
    Semver,
    /// PEP 440 (PyPI).
    Pep440,
    /// Maven's `ComparableVersion`.
    Maven,
    /// `Gem::Version` (RubyGems).
    RubyGems,
    /// Composer / PHP `version_compare` (Packagist).
    Composer,
    /// Alpine `apk`.
    Apk,
    /// Debian `dpkg`.
    Dpkg,
    /// RPM `evr`.
    Rpm,
}

/// Compare `a` with `b` under `scheme`.
pub fn compare_versions(
    scheme: VersionScheme,
    a: &str,
    b: &str,
) -> Result<Ordering, VersionParseError> {
    match scheme {
        VersionScheme::Semver => compare_semver_loose(a, b),
        VersionScheme::Pep440 => compare_pep440(a, b),
        VersionScheme::Maven => compare_maven(a, b),
        VersionScheme::RubyGems => compare_rubygems(a, b),
        VersionScheme::Composer => compare_composer(a, b),
        VersionScheme::Apk => compare_apk(a, b),
        VersionScheme::Dpkg => compare_dpkg_versions(a, b),
        VersionScheme::Rpm => compare_rpm_versions(a, b),
    }
}

fn checked(raw: &str) -> Result<&str, VersionParseError> {
    let v = raw.trim();
    if v.is_empty() {
        return Err(VersionParseError::Empty);
    }
    if v.len() > MAX_VERSION_LEN {
        return Err(VersionParseError::TooLong {
            actual: v.len(),
            max: MAX_VERSION_LEN,
        });
    }
    Ok(v)
}

/// Semver as the registries spell it: a leading `v`, a missing minor or patch (`1.2`), and
/// Go's `+incompatible` suffix are all accepted.
fn semver_normal(raw: &str) -> Result<String, VersionParseError> {
    let v = checked(raw)?;
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    let (core_pre, build) = v.split_once('+').map_or((v, None), |(a, b)| (a, Some(b)));
    let (core, pre) = core_pre
        .split_once('-')
        .map_or((core_pre, None), |(a, b)| (a, Some(b)));
    let mut parts: Vec<&str> = core.split('.').collect();
    if parts.len() > 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(VersionParseError::InvalidVersion(raw.to_string()));
    }
    while parts.len() < 3 {
        parts.push("0");
    }
    let mut out = parts.join(".");
    if let Some(pre) = pre {
        out.push('-');
        out.push_str(pre);
    }
    if let Some(build) = build {
        out.push('+');
        out.push_str(build);
    }
    Ok(out)
}

fn compare_semver_loose(a: &str, b: &str) -> Result<Ordering, VersionParseError> {
    compare_semver_versions(&semver_normal(a)?, &semver_normal(b)?)
}

// ---- PEP 440 --------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct Pep440 {
    epoch: u64,
    release: Vec<u64>,
    pre: Option<(u8, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
    local: Vec<LocalPart>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LocalPart {
    Text(String),
    Number(u64),
}

struct Cursor<'a> {
    s: &'a [u8],
    i: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn number(&mut self) -> Option<u64> {
        let start = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        if start == self.i {
            return None;
        }
        std::str::from_utf8(&self.s[start..self.i])
            .ok()?
            .parse::<u64>()
            .ok()
    }
    fn skip_separator(&mut self) {
        if matches!(self.peek(), Some(b'.' | b'-' | b'_')) {
            self.i += 1;
        }
    }
    fn word(&mut self) -> &str {
        let start = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
            self.i += 1;
        }
        std::str::from_utf8(&self.s[start..self.i]).unwrap_or("")
    }
}

fn parse_pep440(raw: &str) -> Result<Pep440, VersionParseError> {
    let bad = || VersionParseError::InvalidVersion(raw.to_string());
    let lower = checked(raw)?.to_ascii_lowercase();
    let v = lower.strip_prefix('v').unwrap_or(&lower);
    let (public, local) = v.split_once('+').map_or((v, ""), |(a, b)| (a, b));
    let mut c = Cursor {
        s: public.as_bytes(),
        i: 0,
    };
    let mut epoch = 0;
    let first = c.number().ok_or_else(bad)?;
    let mut release = Vec::new();
    if c.peek() == Some(b'!') {
        c.i += 1;
        epoch = first;
        release.push(c.number().ok_or_else(bad)?);
    } else {
        release.push(first);
    }
    while c.peek() == Some(b'.') && c.s.get(c.i + 1).is_some_and(u8::is_ascii_digit) {
        c.i += 1;
        release.push(c.number().ok_or_else(bad)?);
    }
    let (mut pre, mut post, mut dev) = (None, None, None);
    loop {
        let before = c.i;
        c.skip_separator();
        match c.peek() {
            None => break,
            Some(ch) if ch.is_ascii_alphabetic() => {
                let word = c.word().to_string();
                c.skip_separator();
                let n = c.number().unwrap_or(0);
                match word.as_str() {
                    "a" | "alpha" if pre.is_none() => pre = Some((1, n)),
                    "b" | "beta" if pre.is_none() => pre = Some((2, n)),
                    "c" | "rc" | "pre" | "preview" if pre.is_none() => pre = Some((3, n)),
                    "post" | "rev" | "r" if post.is_none() => post = Some(n),
                    "dev" if dev.is_none() => dev = Some(n),
                    _ => return Err(bad()),
                }
            }
            // `1.0-1` is the implicit post release.
            Some(ch) if ch.is_ascii_digit() && c.s.get(before) == Some(&b'-') => {
                post = Some(c.number().ok_or_else(bad)?);
            }
            _ => return Err(bad()),
        }
        if c.i == before {
            return Err(bad());
        }
    }
    let local = local
        .split(['.', '-', '_'])
        .filter(|p| !p.is_empty())
        .map(|p| {
            p.parse::<u64>()
                .map_or_else(|_| LocalPart::Text(p.to_string()), LocalPart::Number)
        })
        .collect();
    Ok(Pep440 {
        epoch,
        release,
        pre,
        post,
        dev,
        local,
    })
}

fn pep440_key(v: &Pep440) -> ((u8, u64), (u8, u64), (u8, u64)) {
    let pre = match (v.pre, v.post, v.dev) {
        (Some(p), _, _) => p,
        // A bare `.devN` sorts before every pre-release of the same release.
        (None, None, Some(_)) => (0, 0),
        (None, _, _) => (u8::MAX, 0),
    };
    let post = v.post.map_or((0, 0), |n| (1, n));
    let dev = v.dev.map_or((1, 0), |n| (0, n));
    (pre, post, dev)
}

fn compare_pep440(a: &str, b: &str) -> Result<Ordering, VersionParseError> {
    let (va, vb) = (parse_pep440(a)?, parse_pep440(b)?);
    let len = va.release.len().max(vb.release.len());
    let pad = |r: &[u64]| {
        let mut r = r.to_vec();
        r.resize(len, 0);
        r
    };
    Ok(va
        .epoch
        .cmp(&vb.epoch)
        .then_with(|| pad(&va.release).cmp(&pad(&vb.release)))
        .then_with(|| pep440_key(&va).cmp(&pep440_key(&vb)))
        .then_with(|| match (va.local.is_empty(), vb.local.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => va.local.cmp(&vb.local),
        }))
}

// ---- Maven ----------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum MavenItem {
    Int(u64),
    Text(String),
}

/// Rank of a Maven qualifier; the empty qualifier is the release itself.
fn maven_rank(q: &str) -> (u8, &str) {
    match q {
        "alpha" => (0, ""),
        "beta" => (1, ""),
        "milestone" => (2, ""),
        "rc" | "cr" => (3, ""),
        "snapshot" => (4, ""),
        "" | "ga" | "final" | "release" => (5, ""),
        "sp" => (6, ""),
        other => (7, other),
    }
}

fn maven_items(raw: &str) -> Result<Vec<MavenItem>, VersionParseError> {
    let lower = checked(raw)?.to_ascii_lowercase();
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut digits = false;
    let flush = |cur: &mut String, digits: bool, items: &mut Vec<MavenItem>| {
        if cur.is_empty() {
            return;
        }
        if digits {
            items.push(MavenItem::Int(cur.parse().unwrap_or(u64::MAX)));
        } else {
            items.push(MavenItem::Text(std::mem::take(cur)));
        }
        cur.clear();
    };
    for ch in lower.chars() {
        if ch == '.' || ch == '-' || ch == '_' {
            flush(&mut cur, digits, &mut items);
            continue;
        }
        let is_digit = ch.is_ascii_digit();
        if !cur.is_empty() && is_digit != digits {
            flush(&mut cur, digits, &mut items);
        }
        digits = is_digit;
        cur.push(ch);
    }
    flush(&mut cur, digits, &mut items);
    // `1a1` is `1-alpha-1`, `1b2` is `1-beta-2`, `1m3` is `1-milestone-3`.
    for i in 1..items.len() {
        if let (MavenItem::Text(t), Some(MavenItem::Int(_))) = (&items[i], items.get(i + 1)) {
            let long = match t.as_str() {
                "a" => "alpha",
                "b" => "beta",
                "m" => "milestone",
                _ => continue,
            };
            items[i] = MavenItem::Text(long.to_string());
        }
    }
    while matches!(items.last(), Some(MavenItem::Text(t)) if maven_rank(t).0 == 5) {
        items.pop();
    }
    // Zeros end a version (`1.0` is `1`) and end the part before a qualifier
    // (`1.0.0-beta1` is `1-beta1`), as in Maven's `ComparableVersion`.
    for i in (0..items.len()).rev() {
        if matches!(items[i], MavenItem::Int(0))
            && !matches!(items.get(i + 1), Some(MavenItem::Int(_)))
        {
            items.remove(i);
        }
    }
    if items.is_empty() {
        items.push(MavenItem::Int(0));
    }
    Ok(items)
}

fn maven_cmp_item(a: Option<&MavenItem>, b: Option<&MavenItem>) -> Ordering {
    use MavenItem::{Int, Text};
    match (a, b) {
        (None, None) => Ordering::Equal,
        (Some(Int(x)), Some(Int(y))) => x.cmp(y),
        (Some(Int(_)), Some(Text(_))) => Ordering::Greater,
        (Some(Text(_)), Some(Int(_))) => Ordering::Less,
        (Some(Text(x)), Some(Text(y))) => maven_rank(x).cmp(&maven_rank(y)),
        (Some(Int(x)), None) => x.cmp(&0),
        (None, Some(Int(y))) => 0.cmp(y),
        (Some(Text(x)), None) => maven_rank(x).cmp(&maven_rank("")),
        (None, Some(Text(y))) => maven_rank("").cmp(&maven_rank(y)),
    }
}

fn compare_maven(a: &str, b: &str) -> Result<Ordering, VersionParseError> {
    let (ia, ib) = (maven_items(a)?, maven_items(b)?);
    for i in 0..ia.len().max(ib.len()) {
        let ord = maven_cmp_item(ia.get(i), ib.get(i));
        if ord != Ordering::Equal {
            return Ok(ord);
        }
    }
    Ok(Ordering::Equal)
}

// ---- RubyGems -------------------------------------------------------------------------------

fn gem_segments(raw: &str) -> Result<Vec<MavenItem>, VersionParseError> {
    let v = checked(raw)?.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut digits = false;
    for ch in v.chars().chain(std::iter::once('.')) {
        if ch == '.' || ch == '-' {
            if !cur.is_empty() {
                out.push(if digits {
                    MavenItem::Int(cur.parse().unwrap_or(u64::MAX))
                } else {
                    MavenItem::Text(cur.clone())
                });
                cur.clear();
            }
            // `1.0-1` is `1.0.pre.1` to RubyGems.
            if ch == '-' {
                out.push(MavenItem::Text("pre".to_string()));
            }
            continue;
        }
        if !ch.is_ascii_alphanumeric() {
            return Err(VersionParseError::InvalidVersion(raw.to_string()));
        }
        let d = ch.is_ascii_digit();
        if !cur.is_empty() && d != digits {
            out.push(if digits {
                MavenItem::Int(cur.parse().unwrap_or(u64::MAX))
            } else {
                MavenItem::Text(cur.clone())
            });
            cur.clear();
        }
        digits = d;
        cur.push(ch);
    }
    // Canonical form: zeros end the release part and the pre-release part alike.
    let split = out
        .iter()
        .position(|i| matches!(i, MavenItem::Text(_)))
        .unwrap_or(out.len());
    let mut pre = out.split_off(split);
    while matches!(out.last(), Some(MavenItem::Int(0))) {
        out.pop();
    }
    while matches!(pre.last(), Some(MavenItem::Int(0))) {
        pre.pop();
    }
    out.extend(pre);
    Ok(out)
}

fn compare_rubygems(a: &str, b: &str) -> Result<Ordering, VersionParseError> {
    use MavenItem::{Int, Text};
    let (sa, sb) = (gem_segments(a)?, gem_segments(b)?);
    for i in 0..sa.len().max(sb.len()) {
        let zero = Int(0);
        let (x, y) = (sa.get(i).unwrap_or(&zero), sb.get(i).unwrap_or(&zero));
        let ord = match (x, y) {
            (Int(p), Int(q)) => p.cmp(q),
            (Text(p), Text(q)) => p.cmp(q),
            // A letter segment marks a pre-release: it sorts before any number.
            (Text(_), Int(_)) => Ordering::Less,
            (Int(_), Text(_)) => Ordering::Greater,
        };
        if ord != Ordering::Equal {
            return Ok(ord);
        }
    }
    Ok(Ordering::Equal)
}

// ---- Composer -------------------------------------------------------------------------------

fn composer_rank(s: &str) -> i32 {
    match s {
        s if s.starts_with("dev") => 0,
        s if s.starts_with("alpha") || s == "a" => 1,
        s if s.starts_with("beta") || s == "b" => 2,
        s if s.starts_with("rc") || s == "c" => 3,
        "#" => 4,
        s if s.starts_with("pl") || s == "p" => 5,
        _ => -1,
    }
}

fn composer_parts(raw: &str) -> Result<Vec<String>, VersionParseError> {
    let v = checked(raw)?.to_ascii_lowercase();
    let v = v.strip_prefix('v').unwrap_or(&v);
    let v = v.split('+').next().unwrap_or(v);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut digits = false;
    for ch in v.chars() {
        if matches!(ch, '.' | '-' | '_' | '+') {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let d = ch.is_ascii_digit();
        if !cur.is_empty() && d != digits {
            out.push(std::mem::take(&mut cur));
        }
        digits = d;
        cur.push(ch);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    if out.is_empty() {
        return Err(VersionParseError::InvalidVersion(raw.to_string()));
    }
    Ok(out)
}

fn compare_composer(a: &str, b: &str) -> Result<Ordering, VersionParseError> {
    let (pa, pb) = (composer_parts(a)?, composer_parts(b)?);
    for i in 0..pa.len().max(pb.len()) {
        let ord = match (pa.get(i), pb.get(i)) {
            (Some(x), Some(y)) => match (x.parse::<u64>(), y.parse::<u64>()) {
                (Ok(p), Ok(q)) => p.cmp(&q),
                (Ok(_), Err(_)) => composer_rank("#").cmp(&composer_rank(y)),
                (Err(_), Ok(_)) => composer_rank(x).cmp(&composer_rank("#")),
                (Err(_), Err(_)) => composer_rank(x).cmp(&composer_rank(y)),
            },
            // PHP: a missing part against a number is the smaller; against a tag it counts as `#`.
            (Some(x), None) => match x.parse::<u64>() {
                Ok(_) => Ordering::Greater,
                Err(_) => composer_rank(x).cmp(&composer_rank("#")),
            },
            (None, Some(y)) => match y.parse::<u64>() {
                Ok(_) => Ordering::Less,
                Err(_) => composer_rank("#").cmp(&composer_rank(y)),
            },
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return Ok(ord);
        }
    }
    Ok(Ordering::Equal)
}

// ---- Alpine apk -----------------------------------------------------------------------------

#[derive(Debug)]
struct ApkVersion {
    numbers: Vec<String>,
    letter: Option<char>,
    /// `(rank, number)`; `_alpha < _beta < _pre < _rc < (none) < _cvs < _svn < _git < _hg < _p`.
    suffixes: Vec<(i32, u64)>,
    revision: u64,
}

fn parse_apk(raw: &str) -> Result<ApkVersion, VersionParseError> {
    let bad = || VersionParseError::InvalidVersion(raw.to_string());
    let v = checked(raw)?;
    let (rest, revision) = match v.rsplit_once("-r") {
        Some((r, n)) => (r, n.parse::<u64>().map_err(|_| bad())?),
        None => (v, 0),
    };
    let mut pieces = rest.split('_');
    let main = pieces.next().ok_or_else(bad)?;
    let (digits, letter) = match main.chars().last() {
        Some(c) if c.is_ascii_lowercase() => (&main[..main.len() - 1], Some(c)),
        _ => (main, None),
    };
    let numbers: Vec<String> = digits.split('.').map(str::to_string).collect();
    if numbers
        .iter()
        .any(|n| n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(bad());
    }
    let mut suffixes = Vec::new();
    for s in pieces {
        let split = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
        let (name, num) = s.split_at(split);
        let rank = match name {
            "alpha" => -4,
            "beta" => -3,
            "pre" => -2,
            "rc" => -1,
            "cvs" => 1,
            "svn" => 2,
            "git" => 3,
            "hg" => 4,
            "p" => 5,
            _ => return Err(bad()),
        };
        suffixes.push((rank, num.parse::<u64>().unwrap_or(0)));
    }
    Ok(ApkVersion {
        numbers,
        letter,
        suffixes,
        revision,
    })
}

fn compare_apk(a: &str, b: &str) -> Result<Ordering, VersionParseError> {
    let (va, vb) = (parse_apk(a)?, parse_apk(b)?);
    for i in 0..va.numbers.len().max(vb.numbers.len()) {
        let ord = match (va.numbers.get(i), vb.numbers.get(i)) {
            (Some(x), Some(y)) => {
                // A part with a leading zero compares as text (`1.01 < 1.1`), as apk does.
                let zero_led = |p: &String| p.starts_with('0') && p.len() > 1;
                if i > 0 && (zero_led(x) || zero_led(y)) {
                    x.cmp(y)
                } else {
                    x.trim_start_matches('0')
                        .len()
                        .cmp(&y.trim_start_matches('0').len())
                        .then_with(|| x.trim_start_matches('0').cmp(y.trim_start_matches('0')))
                }
            }
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return Ok(ord);
        }
    }
    let ord = va.letter.cmp(&vb.letter);
    if ord != Ordering::Equal {
        return Ok(ord);
    }
    for i in 0..va.suffixes.len().max(vb.suffixes.len()) {
        let none = (0, 0);
        let ord = va
            .suffixes
            .get(i)
            .unwrap_or(&none)
            .cmp(vb.suffixes.get(i).unwrap_or(&none));
        if ord != Ordering::Equal {
            return Ok(ord);
        }
    }
    Ok(va.revision.cmp(&vb.revision))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use Ordering::{Equal, Greater, Less};

    fn cmp(s: VersionScheme, a: &str, b: &str) -> Ordering {
        compare_versions(s, a, b).unwrap_or_else(|e| panic!("{a} vs {b}: {e}"))
    }

    fn ascending(s: VersionScheme, versions: &[&str]) {
        for pair in versions.windows(2) {
            assert_eq!(cmp(s, pair[0], pair[1]), Less, "{} < {}", pair[0], pair[1]);
            assert_eq!(cmp(s, pair[1], pair[0]), Greater);
        }
    }

    #[test]
    fn semver_orders_prereleases_and_tolerates_registry_spellings() {
        ascending(
            VersionScheme::Semver,
            &[
                "1.0.0-alpha",
                "1.0.0-alpha.1",
                "1.0.0-rc.1",
                "1.0.0",
                "1.0.1",
                "1.10.0",
            ],
        );
        assert_eq!(cmp(VersionScheme::Semver, "v1.2", "1.2.0"), Equal);
        assert_eq!(
            cmp(VersionScheme::Semver, "v2.0.0+incompatible", "2.0.0"),
            Equal
        );
        assert_eq!(
            cmp(
                VersionScheme::Semver,
                "0.0.0-20210101000000-abcdef123456",
                "0.0.1"
            ),
            Less
        );
    }

    #[test]
    fn pep440_orders_dev_pre_release_post_and_epoch() {
        ascending(
            VersionScheme::Pep440,
            &[
                "1.0.dev1",
                "1.0a1",
                "1.0a2",
                "1.0b1",
                "1.0rc1",
                "1.0",
                "1.0.post1",
                "1.0.1",
                "1.1",
                "2!0.1",
            ],
        );
        assert_eq!(cmp(VersionScheme::Pep440, "1.0", "1.0.0"), Equal);
        assert_eq!(cmp(VersionScheme::Pep440, "1.0-1", "1.0.post1"), Equal);
        assert_eq!(cmp(VersionScheme::Pep440, "1.0c1", "1.0rc1"), Equal);
        assert_eq!(cmp(VersionScheme::Pep440, "1.0+local", "1.0"), Greater);
        assert_eq!(cmp(VersionScheme::Pep440, "1.9", "1.10"), Less);
        assert!(compare_versions(VersionScheme::Pep440, "not a version", "1.0").is_err());
    }

    #[test]
    fn maven_orders_qualifiers() {
        ascending(
            VersionScheme::Maven,
            &[
                "1.0-alpha-1",
                "1.0-beta-1",
                "1.0-milestone-1",
                "1.0-rc-1",
                "1.0-SNAPSHOT",
                "1.0",
                "1.0-sp-1",
                "1.0.1",
                "1.1",
            ],
        );
        assert_eq!(cmp(VersionScheme::Maven, "1.0", "1.0.0"), Equal);
        assert_eq!(cmp(VersionScheme::Maven, "1.0-ga", "1.0"), Equal);
        assert_eq!(cmp(VersionScheme::Maven, "1.0.0-RELEASE", "1"), Equal);
        assert_eq!(cmp(VersionScheme::Maven, "2.9.10.1", "2.9.10"), Greater);
        // Zeros before a qualifier do not count.
        assert_eq!(cmp(VersionScheme::Maven, "1.0.0-beta1", "1.0-beta1"), Equal);
        assert_eq!(cmp(VersionScheme::Maven, "1.0.0-beta1", "1-beta1"), Equal);
        assert_eq!(cmp(VersionScheme::Maven, "1.0.0-beta1", "1.0.1"), Less);
    }

    #[test]
    fn rubygems_marks_letter_segments_as_prereleases() {
        ascending(
            VersionScheme::RubyGems,
            &["1.0.a", "1.0.rc1", "1.0", "1.0.1", "1.10"],
        );
        assert_eq!(cmp(VersionScheme::RubyGems, "1.0", "1.0.0"), Equal);
        assert_eq!(cmp(VersionScheme::RubyGems, "1.0.pre", "1.0.0.pre"), Equal);
        assert_eq!(
            cmp(VersionScheme::RubyGems, "1.0.0-pre1", "1.0.0.pre.pre1"),
            Equal
        );
        assert_eq!(cmp(VersionScheme::RubyGems, "1.0-1", "1.0.pre.1"), Equal);
        assert_eq!(cmp(VersionScheme::RubyGems, "1.0-1", "1.0"), Less);
    }

    #[test]
    fn composer_follows_php_version_compare() {
        ascending(
            VersionScheme::Composer,
            &[
                "1.0.0-dev",
                "1.0.0-alpha1",
                "1.0.0-beta2",
                "1.0.0-RC1",
                "1.0.0",
                "1.0.0-p1",
                "1.0.1",
            ],
        );
        assert_eq!(cmp(VersionScheme::Composer, "v2.1.0", "2.1.0"), Equal);
    }

    #[test]
    fn apk_orders_suffixes_letters_and_revisions() {
        ascending(
            VersionScheme::Apk,
            &[
                "1.2.3_alpha1",
                "1.2.3_rc1",
                "1.2.3",
                "1.2.3-r1",
                "1.2.3-r2",
                "1.2.3_p1",
                "1.2.3a",
                "1.2.4",
                "1.10.0",
            ],
        );
        assert_eq!(cmp(VersionScheme::Apk, "3.1.4-r0", "3.1.4"), Equal);
    }

    #[test]
    fn distro_schemes_delegate() {
        assert_eq!(cmp(VersionScheme::Dpkg, "1:1.0-1", "2.0-1"), Greater);
        assert_eq!(cmp(VersionScheme::Rpm, "1.0~rc1", "1.0"), Less);
    }

    #[test]
    fn empty_and_oversized_versions_are_refused() {
        for scheme in [
            VersionScheme::Semver,
            VersionScheme::Pep440,
            VersionScheme::Maven,
            VersionScheme::RubyGems,
            VersionScheme::Composer,
            VersionScheme::Apk,
        ] {
            assert!(compare_versions(scheme, "", "1.0").is_err());
            assert!(compare_versions(scheme, &"1".repeat(MAX_VERSION_LEN + 1), "1.0").is_err());
        }
    }
}
