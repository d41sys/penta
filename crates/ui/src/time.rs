//! Times as words: every pane writes a Unix time in milliseconds the same way, in UTC.

/// `ms` as a UTC date and time to the minute: `2026-12-14 09:05`.
pub fn utc_stamp(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// `ms` as the UTC time of day, `09:05:03`.
pub fn clock(ms: i64) -> String {
    let secs = ms.div_euclid(1000).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

/// [`clock`], or `none` for a time never set (zero or less).
pub fn clock_or(ms: i64, none: &str) -> String {
    if ms <= 0 { none.to_string() } else { clock(ms) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_read_as_utc_dates() {
        assert_eq!(utc_stamp(0), "1970-01-01 00:00");
        assert_eq!(utc_stamp(1_709_993_100_000), "2024-03-09 14:05");
        assert_eq!(utc_stamp(951_782_400_000), "2000-02-29 00:00");
    }

    #[test]
    fn a_clock_reads_the_time_of_day_to_the_second() {
        assert_eq!(clock(0), "00:00:00");
        assert_eq!(clock(1_709_993_103_999), "14:05:03");
        assert_eq!(clock(86_400_000 + 1000), "00:00:01");
        assert_eq!(clock_or(0, "—"), "—");
        assert_eq!(clock_or(1000, "—"), "00:00:01");
    }
}
