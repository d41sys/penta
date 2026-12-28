//! What the gate puts into a proof's requests itself, and what it takes for an answer to show
//! that the server worked with it: a product it computed, or a delay it took.

use std::time::Duration;

use rand::Rng;

use super::{Observation, PocRequest, echo, texts};

/// Where a `computed` proof takes its two numbers.
pub(super) const CALC_A: &str = "{{calc_a}}";
pub(super) const CALC_B: &str = "{{calc_b}}";
/// Where a `timed` proof takes its delay in whole seconds.
pub(super) const DELAY_S: &str = "{{delay_s}}";

/// Both factors are at least 10000, so their product has nine or ten digits, and at most 46340,
/// so it fits a signed 32-bit number.
const FACTORS: std::ops::RangeInclusive<u32> = 10_000..=46_340;
/// The delays of one run: two, at least 2 s apart, out of 2 to 5 s.
const DELAY_PAIRS: [[u32; 2]; 3] = [[2, 4], [2, 5], [3, 5]];
/// How much less than its delay an answer may take longer than the undelayed one, which was
/// itself not instant.
const TIMING_UNDER: Duration = Duration::from_millis(200);
/// How much more than its delay it may take.
const TIMING_OVER: Duration = Duration::from_secs(1);
/// A control this much slower than the undelayed attack is slow: the shortest delay, less what
/// an answer may fall short of it.
const SLOW_CONTROL: Duration = Duration::from_millis(1_800);

/// What the gate put into one sampled request, and the times a `timed` proof judges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filled {
    /// The numbers put in place of `{{calc_a}}` and `{{calc_b}}`.
    pub calc: Option<(u32, u32)>,
    /// The delay put in place of `{{delay_s}}` in the request whose answer was kept.
    pub delay_s: Option<u32>,
    /// How long the attack took with a delay of 0.
    pub undelayed: Option<Duration>,
    /// Each other delay asked for, and how long its answer took.
    pub delayed: Vec<(u32, Duration)>,
}

impl Filled {
    /// `req` as it was sent: with these numbers in place of the placeholders.
    #[must_use]
    pub fn apply(&self, req: &PocRequest) -> PocRequest {
        let calc = self
            .calc
            .map(|(a, b)| [(CALC_A, a.to_string()), (CALC_B, b.to_string())]);
        let delay = self.delay_s.map(|s| (DELAY_S, s.to_string()));
        let values: Vec<(&str, &str)> = calc
            .iter()
            .flatten()
            .chain(&delay)
            .map(|(marker, value)| (*marker, value.as_str()))
            .collect();
        with(req, &values)
    }

    /// Whether the server took each delay it was asked for, neither less nor much more.
    pub(super) fn followed_delays(&self) -> bool {
        let Some(base) = self.undelayed else {
            return false;
        };
        !self.delayed.is_empty()
            && self.delayed.iter().all(|(delay, took)| {
                let want = base + Duration::from_secs(u64::from(*delay));
                *took + TIMING_UNDER >= want && *took <= want + TIMING_OVER
            })
    }

    /// Whether every delayed answer took at least its delay, however long the undelayed one
    /// took: a server that sleeps never answers sooner than asked, so nothing shows that it has
    /// stopped.
    pub(super) fn waited_as_asked(&self) -> bool {
        !self.delayed.is_empty()
            && self
                .delayed
                .iter()
                .all(|(delay, took)| *took + TIMING_UNDER >= Duration::from_secs(u64::from(*delay)))
    }

    /// Whether an answer was as slow as its delay, so the server may have waited.
    pub(super) fn may_have_waited(&self) -> bool {
        self.delayed
            .iter()
            .any(|(delay, took)| *took >= Duration::from_secs(u64::from(*delay)))
    }
}

/// Whether `control` took as long as a delayed answer of `attack` would.
pub(super) fn slow_control(attack: &Observation, control: &Observation) -> bool {
    attack
        .filled
        .undelayed
        .is_some_and(|base| control.elapsed >= base + SLOW_CONTROL)
}

/// Two fresh factors.
pub(super) fn factors() -> (u32, u32) {
    let mut rng = rand::rng();
    (rng.random_range(FACTORS), rng.random_range(FACTORS))
}

/// The delays of the attack and of its replay, each in the order sent, before and after the
/// undelayed request. The replay's are another pair, and go up where the attack's go down, so a
/// server whose times repeat by themselves cannot follow both.
pub(super) fn delays() -> ([u32; 2], [u32; 2]) {
    let mut rng = rand::rng();
    let first = rng.random_range(0..DELAY_PAIRS.len());
    let second = (first + rng.random_range(1..DELAY_PAIRS.len())) % DELAY_PAIRS.len();
    let rising: bool = rng.random();
    let ordered = |[low, high]: [u32; 2], rising: bool| {
        if rising { [low, high] } else { [high, low] }
    };
    (
        ordered(DELAY_PAIRS[first], rising),
        ordered(DELAY_PAIRS[second], !rising),
    )
}

/// What stands between the thousands of a number printed in groups.
const GROUP_MARKS: [&str; 5] = [",", ".", "'", "\u{a0}", "\u{202f}"];
/// Stands for the delay while asking which fields hold nothing else.
const ALONE: &str = "7777777777";
/// What can stand after a number and leave it the length of a wait: a unit or a decimal.
const AFTER_A_DELAY: [&[u8]; 5] = [b"ms", b"sec", b"s", b".0", b"000"];

/// Whether `{{calc_a}}` and `{{calc_b}}` are only ever written as one product, `a*b` in either
/// order. A server that multiplies two of its own fields computes too, with nothing injected.
pub(super) fn written_as_one_product(req: &PocRequest) -> bool {
    texts(req).all(|text| {
        let text = String::from_utf8_lossy(&echo::decoded(text)).into_owned();
        // A backslash and spaces may stand by the `*`, for the languages that need them.
        let squeezed: String = text
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '\\')
            .collect();
        let rest = squeezed
            .replace(&format!("{CALC_A}*{CALC_B}"), "")
            .replace(&format!("{CALC_B}*{CALC_A}"), "");
        !rest.contains(CALC_A) && !rest.contains(CALC_B)
    })
}

/// Whether a field of `req` is the delay and nothing else, quotes, spaces, a unit and a decimal
/// aside. A server that
/// waits as long as such a field says does what it was asked, with nothing injected.
pub(super) fn delay_stands_alone(req: &PocRequest) -> bool {
    echo::fields(&with(req, &[(DELAY_S, ALONE)]))
        .iter()
        .any(|(_, value)| {
            let value: Vec<u8> = echo::decoded(value)
                .into_iter()
                .filter(|b| !matches!(b, b'"' | b'\'' | b' '))
                .collect();
            let Some(mut rest) = value.strip_prefix(ALONE.as_bytes()) else {
                return false;
            };
            while let Some(shorter) = AFTER_A_DELAY
                .iter()
                .find_map(|after| rest.strip_prefix(*after))
            {
                rest = shorter;
            }
            rest.is_empty()
        })
}

/// Whether `text` holds `product` as a number of its own, plain or grouped in threes.
pub(super) fn holds_number(text: &[u8], product: u64) -> bool {
    let plain = product.to_string();
    let grouped = |mark: &str| {
        let mut out = String::with_capacity(plain.len() * 2);
        for (at, digit) in plain.chars().enumerate() {
            if at > 0 && (plain.len() - at).is_multiple_of(3) {
                out.push_str(mark);
            }
            out.push(digit);
        }
        out
    };
    stands_alone(text, plain.as_bytes(), b"")
        || GROUP_MARKS
            .iter()
            .any(|mark| stands_alone(text, grouped(mark).as_bytes(), mark.as_bytes()))
}

/// Whether `text` holds `number` with no digit next to it, nor, when it is grouped by `mark`,
/// another group.
fn stands_alone(text: &[u8], number: &[u8], mark: &[u8]) -> bool {
    let digit = |byte: Option<&u8>| byte.is_some_and(u8::is_ascii_digit);
    text.windows(number.len()).enumerate().any(|(at, window)| {
        if window != number {
            return false;
        }
        let (before, after) = (&text[..at], &text[at + number.len()..]);
        let grouped_on = !mark.is_empty()
            && (before
                .strip_suffix(mark)
                .is_some_and(|rest| digit(rest.last()))
                || after
                    .strip_prefix(mark)
                    .is_some_and(|rest| digit(rest.first())));
        !digit(before.last()) && !digit(after.first()) && !grouped_on
    })
}

/// `text` with every `marker`, raw or with its braces percent-encoded, replaced by `value`.
pub(super) fn fill(text: &str, marker: &str, value: &str) -> String {
    let text = text.replace(marker, value);
    // Upper-cased, so `%7b` and `%7B` both count.
    let encoded = marker
        .replace('{', "%7B")
        .replace('}', "%7D")
        .to_ascii_uppercase();
    let upper = text.to_ascii_uppercase();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for (at, _) in upper.match_indices(&encoded) {
        out.push_str(&text[copied..at]);
        out.push_str(value);
        copied = at + encoded.len();
    }
    out.push_str(&text[copied..]);
    out
}

/// `req` with each marker replaced by its value.
pub(super) fn with(req: &PocRequest, values: &[(&str, &str)]) -> PocRequest {
    let filled = |text: &str| {
        values
            .iter()
            .fold(text.to_string(), |text, (marker, value)| {
                fill(&text, marker, value)
            })
    };
    PocRequest {
        method: req.method.clone(),
        url: filled(&req.url),
        headers: req
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), filled(v)))
            .collect(),
        body: req.body.as_deref().map(filled),
        account: req.account.clone(),
    }
}

/// A stand-in for a marker that no request text holds.
pub(super) const SEEN: &str = "\u{0}marker\u{0}";

/// Whether the URL, a header value or the body of `req` holds `marker`.
pub(super) fn holds(req: &PocRequest, marker: &str) -> bool {
    texts(req).any(|text| fill(text, marker, SEEN).contains(SEEN))
}
