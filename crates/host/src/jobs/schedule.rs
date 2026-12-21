//! When a watch fires: a fixed interval with jitter, or a five-field cron expression in UTC.

use std::collections::BTreeSet;

use protocol::ScheduleWire;

const DAY_MS: i64 = 86_400_000;
const MINUTE_MS: i64 = 60_000;
/// A run is never delayed by more than a day, whatever the schedule says.
const MAX_JITTER_SECS: u64 = 86_400;

/// Shortest interval a watch may use.
pub const MIN_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: BTreeSet<u32>,
    hours: BTreeSet<u32>,
    days: BTreeSet<u32>,
    months: BTreeSet<u32>,
    weekdays: BTreeSet<u32>,
    any_day: bool,
    any_weekday: bool,
}

fn parse_field(raw: &str, min: u32, max: u32, name: &str) -> Result<(BTreeSet<u32>, bool), String> {
    let mut out = BTreeSet::new();
    let number = |s: &str| -> Result<u32, String> {
        s.parse::<u32>()
            .map_err(|_| format!("cron {name}: '{s}' is not a number"))
    };
    for part in raw.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => {
                let step = number(step)?;
                if step == 0 {
                    return Err(format!("cron {name}: a step of 0"));
                }
                (range, step)
            }
            None => (part, 1),
        };
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((lo, hi)) = range.split_once('-') {
            (number(lo)?, number(hi)?)
        } else {
            let n = number(range)?;
            if part.contains('/') { (n, max) } else { (n, n) }
        };
        if lo < min || hi > max || lo > hi {
            return Err(format!("cron {name}: '{part}' is outside {min}-{max}"));
        }
        out.extend((lo..=hi).step_by(step as usize));
    }
    Ok((out, raw == "*"))
}

impl Cron {
    /// # Errors
    /// The expression does not have five valid fields.
    pub fn parse(expr: &str) -> Result<Self, String> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = fields.as_slice() else {
            return Err("a cron expression has five fields: minute hour day month weekday".into());
        };
        let (minutes, _) = parse_field(minute, 0, 59, "minute")?;
        let (hours, _) = parse_field(hour, 0, 23, "hour")?;
        let (days, any_day) = parse_field(day, 1, 31, "day")?;
        let (months, _) = parse_field(month, 1, 12, "month")?;
        let (mut weekdays, any_weekday) = parse_field(weekday, 0, 7, "weekday")?;
        if weekdays.remove(&7) {
            weekdays.insert(0);
        }
        Ok(Self {
            minutes,
            hours,
            days,
            months,
            weekdays,
            any_day,
            any_weekday,
        })
    }

    fn day_matches(&self, month: u32, day: u32, weekday: u32) -> bool {
        if !self.months.contains(&month) {
            return false;
        }
        let dom = self.days.contains(&day);
        let dow = self.weekdays.contains(&weekday);
        match (self.any_day, self.any_weekday) {
            (true, true) => true,
            (false, true) => dom,
            (true, false) => dow,
            (false, false) => dom || dow,
        }
    }

    /// The first matching minute strictly after `after_ms`.
    #[must_use]
    pub fn next_after(&self, after_ms: i64) -> Option<i64> {
        let start = (after_ms.div_euclid(MINUTE_MS) + 1) * MINUTE_MS;
        let first_day = start.div_euclid(DAY_MS);
        for offset in 0..(366 * 5) {
            let day = first_day + offset;
            let (_, month, dom) = civil_from_days(day);
            // 1970-01-01 was a Thursday.
            let weekday = u32::try_from((day + 4).rem_euclid(7)).unwrap_or(0);
            if !self.day_matches(month, dom, weekday) {
                continue;
            }
            let day_start = day * DAY_MS;
            for &hour in &self.hours {
                for &minute in &self.minutes {
                    let at =
                        day_start + i64::from(hour) * 3_600_000 + i64::from(minute) * MINUTE_MS;
                    if at >= start {
                        return Some(at);
                    }
                }
            }
        }
        None
    }
}

/// Year, month (1-12) and day (1-31) of a day count since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Schedule {
    Interval { secs: u64, jitter_secs: u64 },
    Cron(Cron),
}

impl Schedule {
    /// # Errors
    /// The interval is shorter than a minute or the cron expression is invalid.
    pub fn from_wire(wire: &ScheduleWire) -> Result<Self, String> {
        match wire {
            ScheduleWire::Interval { secs, jitter_secs } => {
                if *secs < MIN_INTERVAL_SECS {
                    return Err(format!(
                        "an interval must be at least {MIN_INTERVAL_SECS} s"
                    ));
                }
                Ok(Self::Interval {
                    secs: *secs,
                    jitter_secs: *jitter_secs,
                })
            }
            ScheduleWire::Cron { expr } => Cron::parse(expr).map(Self::Cron),
        }
    }

    /// The next run after `now_ms`. Computed from `now_ms`, not from the missed run, so
    /// downtime that skipped several runs costs one run.
    #[must_use]
    pub fn next_after(&self, now_ms: i64, seed: &str) -> i64 {
        match self {
            Self::Interval { secs, jitter_secs } => {
                let base = i64::try_from(*secs).unwrap_or(i64::MAX / 2_000);
                let jitter_secs = (*jitter_secs).min(MAX_JITTER_SECS);
                let jitter = if jitter_secs == 0 {
                    0
                } else {
                    let h = blake3::hash(format!("{seed}:{now_ms}").as_bytes());
                    let n = u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap_or([0; 8]));
                    i64::try_from(n % (jitter_secs + 1)).unwrap_or(0)
                };
                now_ms.saturating_add(base.saturating_add(jitter).saturating_mul(1_000))
            }
            Self::Cron(cron) => cron
                .next_after(now_ms)
                .unwrap_or_else(|| now_ms.saturating_add(DAY_MS)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // 2024-03-10 00:00:00 UTC (a Sunday).
    const SUNDAY: i64 = 1_710_028_800_000;

    #[test]
    fn cron_finds_the_next_matching_minute() {
        let every_15 = Cron::parse("*/15 * * * *").unwrap();
        assert_eq!(every_15.next_after(SUNDAY), Some(SUNDAY + 15 * MINUTE_MS));
        let daily = Cron::parse("30 2 * * *").unwrap();
        assert_eq!(
            daily.next_after(SUNDAY + 3 * 3_600_000),
            Some(SUNDAY + DAY_MS + 2 * 3_600_000 + 30 * MINUTE_MS)
        );
    }

    #[test]
    fn cron_weekdays_and_ranges() {
        // Monday to Friday at 09:00.
        let weekdays = Cron::parse("0 9 * * 1-5").unwrap();
        assert_eq!(
            weekdays.next_after(SUNDAY),
            Some(SUNDAY + DAY_MS + 9 * 3_600_000)
        );
        // Sunday written as 7.
        let sunday = Cron::parse("0 0 * * 7").unwrap();
        assert_eq!(sunday.next_after(SUNDAY), Some(SUNDAY + 7 * DAY_MS));
    }

    #[test]
    fn bad_expressions_are_refused() {
        for bad in [
            "* * * *",
            "61 * * * *",
            "*/0 * * * *",
            "a * * * *",
            "5-1 * * * *",
        ] {
            assert!(Cron::parse(bad).is_err(), "{bad}");
        }
        assert!(
            Schedule::from_wire(&ScheduleWire::Interval {
                secs: 5,
                jitter_secs: 0
            })
            .is_err()
        );
    }

    #[test]
    fn an_interval_is_counted_from_now_with_bounded_jitter() {
        let s = Schedule::from_wire(&ScheduleWire::Interval {
            secs: 3600,
            jitter_secs: 60,
        })
        .unwrap();
        let next = s.next_after(1_000_000, "w1");
        assert!((1_000_000 + 3_600_000..=1_000_000 + 3_660_000).contains(&next));
        assert_eq!(next, s.next_after(1_000_000, "w1"));
    }

    #[test]
    fn an_enormous_interval_or_jitter_cannot_overflow() {
        let s = Schedule::from_wire(&ScheduleWire::Interval {
            secs: u64::MAX,
            jitter_secs: u64::MAX,
        })
        .unwrap();
        assert_eq!(s.next_after(i64::MAX - 5, "w"), i64::MAX);
        let s = Schedule::from_wire(&ScheduleWire::Interval {
            secs: 3600,
            jitter_secs: u64::MAX,
        })
        .unwrap();
        let next = s.next_after(0, "w");
        assert!(
            next <= (3600 + 86_400) * 1_000,
            "jitter is capped at a day: {next}"
        );
    }
}
