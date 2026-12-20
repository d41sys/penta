//! Software supply chain: what a project depends on and which of it is vulnerable.
//!
//! - [`lockfile`]: the packages a project pins, read from its lockfiles and manifests.
//! - [`version`]: each ecosystem's own version ordering.
//! - [`osv_db`]: an offline advisory database and the match of packages against it.
//! - [`sbom`]: SPDX 2.3 and CycloneDX 1.5 documents, read and written.
//! - [`vex`]: OpenVEX statements, written from what Penta proved or refuted and read back.

pub mod lockfile;
pub mod osv_db;
pub mod sbom;
pub mod version;
pub mod vex;

/// Marks the fix version in a finding's summary so a gate can tell a fixable finding from one
/// without a fix: `[fix: 1.2.3]` or `[fix: none]`.
#[must_use]
pub fn fix_marker(fixed: Option<&str>) -> String {
    let fixed = fixed
        .map(str::trim)
        .filter(|f| !f.is_empty() && *f != "none");
    format!("[fix: {}]", fixed.unwrap_or("none"))
}

/// The fix version a finding's summary records: `Some(Some(v))` when a fix exists,
/// `Some(None)` when the summary says there is none, `None` when it says nothing.
#[must_use]
pub fn fix_version(summary: &str) -> Option<Option<&str>> {
    let start = summary.rfind("[fix: ")? + "[fix: ".len();
    let end = summary[start..].find(']')? + start;
    let value = summary[start..end].trim();
    Some((!value.is_empty() && value != "none").then_some(value))
}

/// Days since 1970-01-01 to `(year, month, day)` in the proleptic Gregorian calendar.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `2026-12-20` for a Unix time in seconds.
#[must_use]
pub fn date_utc(unix_secs: i64) -> String {
    let (y, m, d) = civil_from_days(unix_secs.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// `2026-12-20T08:30:00Z` for a Unix time in seconds.
#[must_use]
pub fn rfc3339_utc(unix_secs: i64) -> String {
    let rem = unix_secs.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        date_utc(unix_secs),
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// A UUID derived from `seed`, so the same content always gets the same document id.
pub(crate) fn uuid_from(seed: &[u8]) -> String {
    let h = blake3::hash(seed);
    let b = h.as_bytes();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        (b[6] & 0x0f) | 0x40,
        b[7],
        (b[8] & 0x3f) | 0x80,
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn fix_marker_round_trips() {
        let s = format!("Advisory. {}", fix_marker(Some("1.2.3")));
        assert_eq!(fix_version(&s), Some(Some("1.2.3")));
        assert_eq!(fix_version(&fix_marker(None)), Some(None));
        assert_eq!(fix_version(&fix_marker(Some("none"))), Some(None));
        assert_eq!(fix_version("fixed in 1.2.3"), None);
    }

    #[test]
    fn dates_are_rfc3339_utc() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(date_utc(951_782_400), "2000-02-29");
        assert_eq!(date_utc(-86_400), "1969-12-31");
    }
}
