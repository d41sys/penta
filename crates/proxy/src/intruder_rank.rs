//! Which answers of an Intruder attack are unlike the others, and why.
//!
//! Each answer is reduced to a [`Sample`] as it arrives; [`Ranker::finish`] compares them once
//! the attack has ended. Statuses are compared over the whole attack, everything else among the
//! answers with the same status: content type, redirect target, cookie names, size, time and the
//! parts of the body.
//!
//! A value weighs the inverse of how many answers have a value that rare, times the share of the
//! answers that agree with each other. Where no more than half agree (a token, a date, a name)
//! there is no norm to be unlike, and the feature counts for nothing.
//!
//! A body is cut at line ends and at `<`, `>`, `,` and `;`, so that JSON and HTML on one line
//! have parts too. A part is known by its label (a JSON key, a tag and its first attribute, the
//! tag a text stands in) and by how many parts before it had that label. A payload that comes
//! back is taken out first ([`strip`]).
//!
//! What is kept of an answer is its difference from the first one with its status, so memory
//! follows how much the answers differ and not how long they are; [`MAX_DIFFERENCES`] and
//! [`MAX_SLOTS`] bound it.

use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hasher as _};

use domain::HeaderList;
use serde::{Deserialize, Serialize};

use crate::replay::ReplayResponse;

/// With fewer answers than this there is no telling what is usual: an answer is flagged when its
/// status is not the baseline's, or not the one that more than half of the answers have.
const MIN_ANSWERS: usize = 20;
/// Payloads shorter than this are left where they come back: `1` is in every page.
const MIN_ECHO_CHARS: usize = 3;
/// Parts of a body told apart; what comes after them is one part.
const MAX_PARTS: usize = 4096;
/// Echoed parts of a body that may turn out to be the page's own words (see [`Echo`]).
const MAX_ECHOES: usize = 64;
/// Differences kept over all answers, 8 bytes each.
const MAX_DIFFERENCES: usize = 3_000_000;
/// Labels known over all answers.
const MAX_SLOTS: usize = 200_000;
const MAX_NAME_CHARS: usize = 40;
const MAX_LABEL_BYTES: usize = 64;
const MAX_VALUE_CHARS: usize = 80;
/// Stands where a payload was.
const ECHO: char = '\u{1}';
/// The value of a part an answer does not have.
const ABSENT: u32 = 0;

const STATUS_WEIGHT: f64 = 4.0;
/// Content type, redirect target, cookie names, the most unusual part, and parts only it has.
const WEIGHT: f64 = 2.0;
/// The second and third most unusual parts.
const MORE_PARTS_WEIGHT: f64 = 0.5;

/// How unlike the rest of its attack an answer is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Oddity {
    /// 0 (like most) to 1000.
    pub score: u16,
    /// What makes it so, the heaviest first: at most three, none when the score is 0.
    pub reasons: Vec<OddReason>,
}

/// One way an answer differs, and what most answers have there. A status of `None` is a request
/// that got no answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OddReason {
    Status {
        got: Option<u16>,
        usual: Option<u16>,
    },
    ContentType {
        got: String,
        usual: String,
    },
    Location {
        got: String,
        usual: String,
    },
    Cookies {
        got: String,
        usual: String,
    },
    Length {
        got: usize,
        usual: usize,
    },
    Time {
        got_ms: u64,
        usual_ms: u64,
    },
    /// A part of the body is not what it is in most answers, or is missing. The label of the
    /// part; empty when it has none.
    Part {
        name: String,
    },
    /// The body has parts that few other answers have; the label of the rarest.
    Extra {
        name: String,
    },
}

/// The verdict on one answer: its place in the attack, and whether it is flagged.
pub(crate) struct Verdict {
    /// What the answer was added as.
    pub id: usize,
    pub odd: Oddity,
    pub flagged: bool,
}

pub(crate) fn hash64(parts: impl std::hash::Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    parts.hash(&mut hasher);
    hasher.finish()
}

/// Never [`ABSENT`].
fn hash32(text: &str) -> u32 {
    (hash64(text) as u32).max(1)
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Where `needle` stands as a whole word in `text`, in order, also where two overlap. It reads
/// `text` once (Knuth-Morris-Pratt): both come from outside, and a search begun again after each
/// near miss takes minutes on a long run of one letter.
struct Words<'a> {
    text: &'a str,
    needle: &'a str,
    /// For each byte of `needle`: how much of its start also ends there.
    back: Vec<usize>,
    /// How much of `text` is read, and how much of `needle` its end matches.
    read: usize,
    matched: usize,
}

impl<'a> Words<'a> {
    fn new(text: &'a str, needle: &'a str) -> Self {
        let bytes = needle.as_bytes();
        let mut back = vec![0; bytes.len()];
        let mut matched = 0;
        for at in 1..bytes.len() {
            while matched > 0 && bytes[at] != bytes[matched] {
                matched = back[matched - 1];
            }
            matched += usize::from(bytes[at] == bytes[matched]);
            back[at] = matched;
        }
        Self {
            text,
            needle,
            back,
            read: 0,
            matched: 0,
        }
    }

    fn is_whole(&self, at: usize) -> bool {
        let joined = |inside: Option<char>, outside: Option<char>| {
            inside.is_some_and(is_word) && outside.is_some_and(is_word)
        };
        let end = at + self.needle.len();
        !joined(
            self.needle.chars().next(),
            self.text[..at].chars().next_back(),
        ) && !joined(
            self.needle.chars().next_back(),
            self.text[end..].chars().next(),
        )
    }
}

impl Iterator for Words<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        let needle = self.needle.as_bytes();
        let last = *self.back.last()?;
        while let Some(&byte) = self.text.as_bytes().get(self.read) {
            self.read += 1;
            while self.matched > 0 && byte != needle[self.matched] {
                self.matched = self.back[self.matched - 1];
            }
            self.matched += usize::from(byte == needle[self.matched]);
            if self.matched == needle.len() {
                self.matched = last;
                let at = self.read - needle.len();
                if self.is_whole(at) {
                    return Some(at);
                }
            }
        }
        None
    }
}

/// The forms a payload may come back in: as sent, and URL-decoded.
pub(crate) fn echo_forms(payloads: &[String]) -> Vec<String> {
    let mut forms: Vec<String> = Vec::new();
    for payload in payloads {
        let decoded = url::form_urlencoded::parse(format!("v={payload}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        for form in [payload.clone(), decoded] {
            if form.chars().count() >= MIN_ECHO_CHARS && !forms.contains(&form) {
                forms.push(form);
            }
        }
    }
    forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
    forms
}

/// `body` with [`ECHO`] in place of each of `forms` that stands there as a whole word, and what
/// was taken out, in order.
pub(crate) fn strip<'a>(body: &str, forms: &'a [String]) -> (String, Vec<&'a str>) {
    let mut found: Vec<Words> = forms.iter().map(|form| Words::new(body, form)).collect();
    let mut next: Vec<Option<usize>> = found.iter_mut().map(Iterator::next).collect();
    let mut out = String::with_capacity(body.len());
    let mut taken = Vec::new();
    let mut done = 0;
    while let Some((at, form)) = next
        .iter()
        .zip(forms)
        .filter_map(|(at, form)| at.map(|at| (at, form.as_str())))
        .min_by_key(|&(at, _)| at)
    {
        out.push_str(&body[done..at]);
        out.push(ECHO);
        taken.push(form);
        done = at + form.len();
        for (at, found) in next.iter_mut().zip(&mut found) {
            while at.is_some_and(|at| at < done) {
                *at = found.next();
            }
        }
    }
    out.push_str(&body[done..]);
    (out, taken)
}

fn count_words(text: &str) -> usize {
    let mut inside = false;
    text.chars()
        .filter(|&c| {
            let was = std::mem::replace(&mut inside, is_word(c) || c == ECHO);
            inside && !was
        })
        .count()
}

/// A header value, compared whole and shown short.
#[derive(Default, Clone)]
struct Text {
    hash: u64,
    shown: Box<str>,
}

impl Text {
    fn of(value: &str, forms: &[String]) -> Self {
        let shown: String = value.chars().take(MAX_VALUE_CHARS).collect();
        Self {
            hash: hash64(strip(value, forms).0),
            shown: shown.into(),
        }
    }
}

/// The names of the cookies an answer sets, sorted.
fn cookie_names(headers: &HeaderList) -> String {
    let mut names: Vec<&str> = headers
        .get_all("set-cookie")
        .filter_map(|cookie| cookie.split(['=', ';']).next())
        .map(str::trim)
        .collect();
    names.sort_unstable();
    names.dedup();
    names.join(", ")
}

struct Part {
    slot: u64,
    value: u32,
    /// Where the label is in the sample's text.
    label: (usize, usize),
}

/// A part a payload was taken out of. The payload may also be a word of the page (`search` on a
/// page with a search link), and then the part as it came is the one the other answers have:
/// [`Group::settle_echoes`] picks whichever is more common.
#[derive(Clone)]
struct Echo {
    slot: u64,
    value: u32,
    /// The part with its label as it came, and with all of it as it came.
    as_it_came: [(u64, u32); 2],
    /// Bytes and words the payloads have more than the marks that replaced them.
    bytes: usize,
    words: usize,
}

/// What the ranking needs of one answer.
pub(crate) struct Sample {
    status: Option<u16>,
    /// The body's size as the results show it.
    bytes: usize,
    ms: u64,
    /// Size and words of the decoded body without the payloads that came back.
    length: usize,
    words: usize,
    /// Content type, redirect target, cookie names.
    headers: [Text; 3],
    text: String,
    parts: Vec<Part>,
    echoes: Vec<Echo>,
}

/// The kinds of label: a tag, a named value, a text or line without a name of its own.
fn label_of(part: &str, tag: bool) -> Option<&str> {
    let end = if tag {
        part.find('=').unwrap_or(part.len())
    } else {
        part.find([':', '=']).filter(|&at| at > 0)?
    };
    (end <= MAX_LABEL_BYTES).then(|| part[..end].trim_end())
}

impl Sample {
    /// A request that went out and got no answer.
    pub(crate) fn unanswered() -> Self {
        Self {
            status: None,
            bytes: 0,
            ms: 0,
            length: 0,
            words: 0,
            headers: Default::default(),
            text: String::new(),
            parts: Vec::new(),
            echoes: Vec::new(),
        }
    }

    pub(crate) fn of(resp: &ReplayResponse, payloads: &[String]) -> Self {
        let forms = echo_forms(payloads);
        let (text, taken) = strip(&resp.body_utf8, &forms);
        let mut sample = Self {
            status: Some(resp.status_code),
            bytes: resp.body.len(),
            ms: resp.duration_ms,
            // A body that is not text has a size only.
            length: if text.is_empty() {
                resp.body.len()
            } else {
                text.len()
            },
            words: count_words(&text),
            headers: [
                Text::of(resp.headers.get("content-type").unwrap_or_default(), &[]),
                Text::of(resp.headers.get("location").unwrap_or_default(), &forms),
                Text::of(&cookie_names(&resp.headers), &[]),
            ],
            text: String::new(),
            parts: Vec::new(),
            echoes: Vec::new(),
        };
        sample.cut(&text, &taken);
        sample.text = text;
        sample
    }

    /// Cut `text` into its parts; `taken` are the payloads that were at its marks.
    fn cut(&mut self, text: &str, taken: &[&str]) {
        let mut taken = taken.iter();
        // How many parts had a label so far, by the label.
        let mut before: HashMap<u64, u32> = HashMap::new();
        let mut around = (0, 0);
        let (mut start, mut tag) = (0, false);
        let ends = text
            .bytes()
            .enumerate()
            .filter(|(_, b)| matches!(b, b'\n' | b'<' | b'>' | b',' | b';'))
            .chain(std::iter::once((text.len(), b'\n')));
        for (end, by) in ends {
            let from = start;
            let is_tag = std::mem::replace(&mut tag, by == b'<');
            start = end + 1;
            let part = text[from..end].trim();
            if part.is_empty() {
                continue;
            }
            if self.parts.len() == MAX_PARTS {
                self.parts.push(Part {
                    slot: hash64("rest"),
                    value: hash32(&text[from..]),
                    label: (0, 0),
                });
                return;
            }
            let at = from + (text[from..end].len() - text[from..end].trim_start().len());
            let named = label_of(part, is_tag);
            let label = named.map_or(around, |name| (at, at + name.len()));
            if is_tag {
                around = label;
            }
            let kind = (is_tag, named.is_some());
            let shown = &text[label.0..label.1];
            let marks = part.matches(ECHO).count();
            if marks == 0 {
                let nth = before.entry(hash64((kind, shown))).or_insert(0);
                self.parts.push(Part {
                    slot: hash64((kind, shown, *nth)),
                    value: hash32(part),
                    label,
                });
                *nth += 1;
                continue;
            }
            let mut came = String::with_capacity(part.len());
            let (mut bytes, mut words) = (0, 0);
            for piece in part.split_inclusive(ECHO) {
                // Only a piece with a mark has a payload: `zip` would use one up for any other.
                match piece
                    .strip_suffix(ECHO)
                    .and_then(|piece| Some((piece, taken.next()?)))
                {
                    Some((piece, payload)) => {
                        came.push_str(piece);
                        came.push_str(payload);
                        bytes += payload.len() - 1;
                        words += count_words(payload).saturating_sub(1);
                    }
                    None => came.push_str(piece),
                }
            }
            let label_came = named.map_or(shown, |_| label_of(&came, is_tag).unwrap_or(shown));
            // Two labels that came can be one label without their payloads, so each is counted
            // by itself: no two parts of an answer may have one slot.
            let mut numbered = |label: &str| {
                let nth = before.entry(hash64((kind, label))).or_insert(0);
                *nth += 1;
                hash64((kind, label, *nth - 1))
            };
            let slot = numbered(shown);
            let slot_came = if label_came == shown {
                slot
            } else {
                numbered(label_came)
            };
            let value = hash32(part);
            self.parts.push(Part { slot, value, label });
            if self.echoes.len() < MAX_ECHOES {
                self.echoes.push(Echo {
                    slot,
                    value,
                    as_it_came: [
                        (
                            slot_came,
                            hash32(&part.replacen(shown, label_came, usize::from(named.is_some()))),
                        ),
                        (slot_came, hash32(&came)),
                    ],
                    bytes,
                    words,
                });
            }
        }
    }
}

/// An answer in its [`Group`].
struct Answer {
    id: usize,
    bytes: usize,
    ms: u64,
    length: usize,
    words: usize,
    headers: [Text; 3],
    /// Its parts that are not what `Group::usual` says: (slot, value), by slot.
    differs: Vec<(u32, u32)>,
    echoes: Vec<Echo>,
}

impl Answer {
    /// Make `slot` hold `value`, where `usual` is what an answer has there unless it says so.
    fn set(&mut self, slot: u32, value: u32, usual: u32) {
        match self.differs.binary_search_by_key(&slot, |&(s, _)| s) {
            Ok(at) if value == usual => {
                self.differs.remove(at);
            }
            Ok(at) => self.differs[at].1 = value,
            Err(at) if value != usual => self.differs.insert(at, (slot, value)),
            Err(_) => {}
        }
    }
}

/// The answers with one status, and the parts their bodies have.
#[derive(Default)]
struct Group {
    slots: HashMap<u64, u32>,
    names: Vec<Box<str>>,
    /// The value an answer has in each slot unless its `differs` says otherwise: the first
    /// answer's, [`ABSENT`] for slots that came later.
    usual: Vec<u32>,
    /// Slots no longer followed, because their values take too much room.
    closed: Vec<bool>,
    /// The last answer that had each slot of the first answer.
    seen_by: Vec<usize>,
    answers: Vec<Answer>,
}

/// What a feature says of each answer: 0 for the usual value, and which answer has that.
struct Weighed {
    of: Vec<f64>,
    usual: usize,
}

/// For how many answers each value has, how many answers have a value that rare or rarer; the
/// most common count is left out.
fn as_rare(mut counts: Vec<usize>) -> BTreeMap<usize, usize> {
    counts.sort_unstable();
    counts.pop();
    let mut sum = 0;
    let mut out = BTreeMap::new();
    for count in counts {
        sum += count;
        out.insert(count, sum);
    }
    out
}

/// Weigh one value per answer; `None` unless more than half of the answers agree.
fn weigh(values: &[u64]) -> Option<Weighed> {
    let mut counts: HashMap<u64, usize> = HashMap::new();
    for &value in values {
        *counts.entry(value).or_insert(0) += 1;
    }
    let (&common, &most) = counts.iter().max_by_key(|&(_, &count)| count)?;
    if most * 2 <= values.len() || counts.len() == 1 {
        return None;
    }
    let rare = as_rare(counts.values().copied().collect());
    let share = most as f64 / values.len() as f64;
    let of = values
        .iter()
        .map(|value| {
            if *value == common {
                0.0
            } else {
                share / rare[&counts[value]] as f64
            }
        })
        .collect();
    let usual = values.iter().position(|&value| value == common)?;
    Some(Weighed { of, usual })
}

/// Number the runs of values that lie closer together than the answers usually do: a value apart
/// from all others by more than the middle eight tenths of them spread is a run of its own.
fn runs(values: &[usize]) -> Vec<u64> {
    let mut order: Vec<usize> = (0..values.len()).collect();
    order.sort_unstable_by_key(|&at| values[at]);
    let nth = |tenths: usize| values[order[(values.len() - 1) * tenths / 10]];
    let spread = if values.is_empty() {
        0
    } else {
        nth(9) - nth(1)
    };
    let mut out = vec![0; values.len()];
    let mut run = 0;
    for pair in order.windows(2) {
        if values[pair[1]] - values[pair[0]] > spread {
            run += 1;
        }
        out[pair[1]] = run;
    }
    out
}

/// What was found of one answer, on the way to its [`Oddity`].
#[derive(Clone, Default)]
struct Found {
    total: f64,
    reasons: Vec<(f64, OddReason)>,
    /// The heaviest parts: (weight, slot).
    parts: [(f64, u32); 3],
    /// The weight of the parts few others have, and the rarest of them.
    extra: f64,
    rarest: (f64, u32),
}

impl Found {
    fn add(&mut self, weight: f64, reason: impl FnOnce() -> OddReason) {
        if weight > 0.0 {
            self.total += weight;
            self.reasons.push((weight, reason()));
        }
    }

    fn part(&mut self, weight: f64, slot: u32) {
        if let Some(at) = self.parts.iter().position(|&(w, _)| w < weight) {
            self.parts[at..].rotate_right(1);
            self.parts[at] = (weight, slot);
        }
    }

    fn score(&self) -> u16 {
        // Grows with every reason and never passes 1000.
        ((1.0 - (-self.total / 2.0).exp()) * 1000.0).round() as u16
    }

    fn oddity(mut self) -> Oddity {
        let score = self.score();
        self.reasons.sort_by(|a, b| b.0.total_cmp(&a.0));
        let least = self.reasons.first().map_or(0.0, |&(w, _)| w / 5.0);
        Oddity {
            score,
            reasons: self
                .reasons
                .into_iter()
                .filter(|&(w, _)| score > 0 && w >= least)
                .take(3)
                .map(|(_, reason)| reason)
                .collect(),
        }
    }
}

impl Group {
    /// The number of `key`, given to it now if it is new and `room` for one is left.
    fn slot(&mut self, key: u64, label: &str, room: bool) -> Option<u32> {
        if let Some(&slot) = self.slots.get(&key) {
            return Some(slot);
        }
        if !room {
            return None;
        }
        let slot = u32::try_from(self.names.len()).ok()?;
        self.slots.insert(key, slot);
        self.names.push(
            label
                .chars()
                .filter(|&c| c != ECHO)
                .take(MAX_NAME_CHARS)
                .collect::<String>()
                .into(),
        );
        self.usual.push(ABSENT);
        self.closed.push(false);
        Some(slot)
    }

    /// Take in `sample`; `false` when it has labels there is no room for (`room` are left).
    fn add(&mut self, id: usize, sample: Sample, room: usize) -> bool {
        let first = self.answers.is_empty();
        let now = self.answers.len();
        let limit = self.names.len() + room;
        let mut fits = true;
        let mut differs = Vec::new();
        for part in &sample.parts {
            let label = &sample.text[part.label.0..part.label.1];
            let Some(slot) = self.slot(part.slot, label, self.names.len() < limit) else {
                fits = false;
                continue;
            };
            let at = slot as usize;
            if first {
                self.usual[at] = part.value;
                self.seen_by.push(now);
            } else if let Some(seen) = self.seen_by.get_mut(at) {
                *seen = now;
            }
            if self.usual[at] != part.value && !self.closed[at] {
                differs.push((slot, part.value));
            }
        }
        for (at, &seen) in self.seen_by.iter().enumerate() {
            if seen != now && !self.closed[at] {
                differs.push((at as u32, ABSENT));
            }
        }
        differs.sort_unstable();
        differs.shrink_to_fit();
        self.answers.push(Answer {
            id,
            bytes: sample.bytes,
            ms: sample.ms,
            length: sample.length,
            words: sample.words,
            headers: sample.headers,
            differs,
            echoes: sample.echoes,
        });
        fits
    }

    fn differences(&self) -> usize {
        self.answers.iter().map(|a| a.differs.len()).sum()
    }

    /// How many answers differ in each slot.
    fn differing(&self) -> Vec<usize> {
        let mut out = vec![0; self.names.len()];
        for &(slot, _) in self.answers.iter().flat_map(|a| &a.differs) {
            out[slot as usize] += 1;
        }
        out
    }

    /// Stop following the slots in which more than one answer in `one_in` differs.
    fn close(&mut self, one_in: usize) {
        let differing = self.differing();
        for (closed, differing) in self.closed.iter_mut().zip(differing) {
            *closed |= differing * one_in > self.answers.len();
        }
        for answer in &mut self.answers {
            answer
                .differs
                .retain(|&(slot, _)| !self.closed[slot as usize]);
            answer.differs.shrink_to_fit();
        }
    }

    /// Put back the payloads that turn out to be the page's own words.
    fn settle_echoes(&mut self) {
        let known = |(key, value): (u64, u32)| {
            let slot = *self.slots.get(&key)?;
            (!self.closed[slot as usize]).then_some((slot, value))
        };
        let mut counts: HashMap<(u32, u32), usize> = HashMap::new();
        for echo in self.answers.iter().flat_map(|a| &a.echoes) {
            for form in echo.as_it_came.into_iter().chain([(echo.slot, echo.value)]) {
                counts.extend(known(form).map(|form| (form, 0)));
            }
        }
        if counts.is_empty() {
            return;
        }
        let differing = self.differing();
        for (&(slot, value), count) in &mut counts {
            if self.usual[slot as usize] == value {
                *count = self.answers.len() - differing[slot as usize];
            }
        }
        for difference in self.answers.iter().flat_map(|a| &a.differs) {
            if let Some(count) = counts.get_mut(difference) {
                *count += 1;
            }
        }
        let count_of = |form| known(form).and_then(|form| counts.get(&form)).copied();
        let mut settled = Vec::new();
        for (at, answer) in self.answers.iter().enumerate() {
            for echo in &answer.echoes {
                let taken_out = count_of((echo.slot, echo.value)).unwrap_or(0);
                let whole = echo.as_it_came[1];
                let best = echo
                    .as_it_came
                    .into_iter()
                    .max_by_key(|&form| count_of(form).unwrap_or(0))
                    .filter(|&form| count_of(form).unwrap_or(0) > taken_out);
                if let Some(form) = best {
                    let back = if form == whole {
                        (echo.bytes, echo.words)
                    } else {
                        (0, 0)
                    };
                    settled.push((at, known((echo.slot, echo.value)), known(form), back));
                }
            }
        }
        for (at, was, is, (bytes, words)) in settled {
            let answer = &mut self.answers[at];
            answer.length += bytes;
            answer.words += words;
            if let Some((slot, _)) = was {
                answer.set(slot, ABSENT, self.usual[slot as usize]);
            }
            if let Some((slot, value)) = is {
                answer.set(slot, value, self.usual[slot as usize]);
            }
        }
    }

    fn name(&self, slot: u32) -> String {
        self.names[slot as usize].to_string()
    }

    /// Compare the parts of the bodies, slot by slot.
    fn weigh_parts(&self, found: &mut [Found]) {
        let total = self.answers.len();
        let mut all: Vec<(u32, u32, u32)> = Vec::with_capacity(self.differences());
        for (at, answer) in self.answers.iter().enumerate() {
            all.extend(answer.differs.iter().map(|&(s, v)| (s, v, at as u32)));
        }
        all.sort_unstable();
        for slot in all.chunk_by(|a, b| a.0 == b.0) {
            let id = slot[0].0;
            let usual = self.usual[id as usize];
            let as_usual = total - slot.len();
            let values: Vec<&[(u32, u32, u32)]> = slot.chunk_by(|a, b| a.1 == b.1).collect();
            let (common, most) = values
                .iter()
                .map(|rows| (rows[0].1, rows.len()))
                .chain([(usual, as_usual)])
                .max_by_key(|&(_, count)| count)
                .unwrap_or((usual, as_usual));
            if most * 2 <= total {
                continue;
            }
            let rare = as_rare(
                values
                    .iter()
                    .map(|rows| rows.len())
                    .chain((as_usual > 0).then_some(as_usual))
                    .collect(),
            );
            let share = most as f64 / total as f64;
            let mut put = |at: usize, count: usize| {
                if common == ABSENT {
                    let weight = 1.0 / (total - most) as f64;
                    found[at].extra += weight;
                    if weight > found[at].rarest.0 {
                        found[at].rarest = (weight, id);
                    }
                } else {
                    found[at].part(share / rare[&count] as f64, id);
                }
            };
            for rows in values.iter().filter(|rows| rows[0].1 != common) {
                for &(_, _, at) in *rows {
                    put(at as usize, rows.len());
                }
            }
            if common != usual && as_usual > 0 {
                let mut differs = vec![false; total];
                for &(_, _, at) in slot {
                    differs[at as usize] = true;
                }
                for at in (0..total).filter(|&at| !differs[at]) {
                    put(at, as_usual);
                }
            }
        }
    }

    /// Weigh everything but the status. `crowded`: some labels were not taken in, so the answers
    /// cannot be compared by the parts only they have.
    fn weigh(&mut self, crowded: bool) -> Vec<Found> {
        self.settle_echoes();
        let answers = &self.answers;
        let mut found = vec![Found::default(); answers.len()];

        let headers: [fn(String, String) -> OddReason; 3] = [
            |got, usual| OddReason::ContentType { got, usual },
            |got, usual| OddReason::Location { got, usual },
            |got, usual| OddReason::Cookies { got, usual },
        ];
        for (nth, reason) in headers.into_iter().enumerate() {
            let values: Vec<u64> = answers.iter().map(|a| a.headers[nth].hash).collect();
            if let Some(w) = weigh(&values) {
                let shown = |at: usize| answers[at].headers[nth].shown.to_string();
                for (at, found) in found.iter_mut().enumerate() {
                    found.add(WEIGHT * w.of[at], || reason(shown(at), shown(w.usual)));
                }
            }
        }

        let lengths: Vec<usize> = answers.iter().map(|a| a.length).collect();
        let words: Vec<usize> = answers.iter().map(|a| a.words).collect();
        let (lengths, words) = (weigh(&runs(&lengths)), weigh(&runs(&words)));
        for (at, found) in found.iter_mut().enumerate() {
            let of = |w: &Option<Weighed>| w.as_ref().map_or((0.0, 0), |w| (w.of[at], w.usual));
            let (weight, usual) = [of(&lengths), of(&words)]
                .into_iter()
                .fold((0.0, 0), |a, b| if b.0 > a.0 { b } else { a });
            let (got, usual) = (answers[at].bytes, answers[usual].bytes);
            found.add(weight, || {
                if got == usual {
                    // Only the payload that came back makes it as long as the others.
                    let name = String::new();
                    OddReason::Part { name }
                } else {
                    OddReason::Length { got, usual }
                }
            });
        }

        let mut times: Vec<u64> = answers.iter().map(|a| a.ms).collect();
        times.sort_unstable();
        let usual_ms = times.get(times.len() / 2).copied().unwrap_or(0);
        let slow = (usual_ms * 4).max(usual_ms + 500);
        let times: Vec<u64> = answers.iter().map(|a| u64::from(a.ms >= slow)).collect();
        if let Some(w) = weigh(&times) {
            for (at, found) in found.iter_mut().enumerate() {
                let got_ms = answers[at].ms;
                found.add(w.of[at], || OddReason::Time { got_ms, usual_ms });
            }
        }

        self.weigh_parts(&mut found);
        let extras: Vec<usize> = found.iter().map(|f| f.extra.round() as usize).collect();
        let weighed = weigh(&runs(&extras)).filter(|_| !crowded);
        for (at, found) in found.iter_mut().enumerate() {
            let heaviest = [WEIGHT, MORE_PARTS_WEIGHT, MORE_PARTS_WEIGHT];
            for ((weight, slot), by) in found.parts.into_iter().zip(heaviest) {
                found.add(weight * by, || OddReason::Part {
                    name: self.name(slot),
                });
            }
            if let Some(w) = weighed.as_ref().filter(|w| extras[at] > extras[w.usual]) {
                let slot = found.rarest.1;
                found.add(WEIGHT * w.of[at], || OddReason::Extra {
                    name: self.name(slot),
                });
            }
        }
        found
    }
}

/// Collects the answers of one attack and ranks them when it has ended.
#[derive(Default)]
pub(crate) struct Ranker {
    groups: BTreeMap<Option<u16>, Group>,
    differences: usize,
    slots: usize,
    /// Labels came that there was no room for.
    crowded: bool,
}

impl Ranker {
    /// Take in the answer to request `id`.
    pub(crate) fn add(&mut self, id: usize, sample: Sample) {
        let group = self.groups.entry(sample.status).or_default();
        let known = group.names.len();
        self.crowded |= !group.add(id, sample, MAX_SLOTS - self.slots);
        self.slots += group.names.len() - known;
        self.differences += group.answers.last().map_or(0, |a| a.differs.len());
        let mut one_in = 2;
        while self.differences > MAX_DIFFERENCES {
            // The parts that vary the most say the least.
            for group in self.groups.values_mut() {
                group.close(one_in);
            }
            one_in *= 2;
            self.differences = self.groups.values().map(Group::differences).sum();
            if self.differences > MAX_DIFFERENCES / 2 {
                self.differences = self.differences.max(MAX_DIFFERENCES + 1);
            }
        }
    }

    /// Rank the answers. One is flagged when its status is on at most one answer in twenty, or
    /// when at most one in a hundred (or two, in a small attack) scores as high and the score is
    /// worth at least one unusual part or header shared by that many. With fewer than
    /// [`MIN_ANSWERS`] answers the status decides alone, against `baseline` and the majority.
    pub(crate) fn finish(mut self, baseline: Option<u16>) -> Vec<Verdict> {
        let total: usize = self.groups.values().map(|g| g.answers.len()).sum();
        let sizes: Vec<usize> = self.groups.values().map(|g| g.answers.len()).collect();
        let most = sizes.iter().copied().max().unwrap_or(0);
        let usual = self
            .groups
            .iter()
            .find(|(_, g)| g.answers.len() == most)
            .and_then(|(&status, _)| status);
        let rare = as_rare(sizes);
        let few = (total / 100).max(2);

        let mut ranked = Vec::with_capacity(total);
        for (&status, group) in &mut self.groups {
            let size = group.answers.len();
            let alike = rare.get(&size).copied().filter(|_| size < most);
            for (mut found, answer) in group.weigh(self.crowded).into_iter().zip(&group.answers) {
                let weight = alike.map_or(0.0, |rows| STATUS_WEIGHT / rows as f64);
                found.add(weight, || OddReason::Status { got: status, usual });
                let by_status = if total < MIN_ANSWERS {
                    status != baseline || (most * 2 > total && size < most)
                } else {
                    alike.is_some_and(|rows| rows <= (total / 20).max(1))
                };
                ranked.push((answer.id, found, by_status));
            }
        }

        let mut totals: Vec<f64> = ranked.iter().map(|(_, found, _)| found.total).collect();
        totals.sort_by(|a, b| b.total_cmp(a));
        // The least total that at most `few` answers reach.
        let floor = totals.get(few).copied().unwrap_or(0.0) + 1e-9;
        let worth = 0.9 * WEIGHT / few as f64;
        ranked
            .into_iter()
            .map(|(id, found, by_status)| {
                let by_score = total >= MIN_ANSWERS && found.total > floor && found.total >= worth;
                Verdict {
                    id,
                    flagged: by_status || by_score,
                    odd: found.oddity(),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intruder::MAX_INTRUDER_REQUESTS;
    use std::mem::size_of;
    use std::time::{Duration, Instant};

    /// The most the ranking of one attack may hold, and take: in a test build, which is many
    /// times slower than the app.
    const MOST_BYTES: usize = 120 << 20;
    const MOST_TIME: Duration = Duration::from_secs(60);

    impl Ranker {
        /// What the ranker holds, from the room its lists have.
        fn held(&self) -> usize {
            self.groups
                .values()
                .map(|g| {
                    let answers: usize = g
                        .answers
                        .iter()
                        .map(|a| {
                            a.differs.capacity() * size_of::<(u32, u32)>()
                                + a.echoes.capacity() * size_of::<Echo>()
                                + a.headers.iter().map(|h| h.shown.len()).sum::<usize>()
                        })
                        .sum();
                    answers
                        + g.answers.capacity() * size_of::<Answer>()
                        + g.slots.capacity() * (size_of::<(u64, u32)>() + 1)
                        + g.names.iter().map(|n| n.len()).sum::<usize>()
                        + g.names.capacity() * size_of::<Box<str>>()
                        + g.usual.capacity() * size_of::<u32>()
                        + g.closed.capacity()
                        + g.seen_by.capacity() * size_of::<usize>()
                })
                .sum()
        }
    }

    fn sample(n: usize, parts: Vec<Part>) -> Sample {
        Sample {
            status: Some(200),
            bytes: 1000 + n % 7,
            ms: 5,
            length: 1000 + n % 7,
            words: 90,
            headers: Default::default(),
            text: "label of a part that is as long as they are kept".to_string(),
            parts,
            echoes: Vec::new(),
        }
    }

    /// The largest attack, against `parts_of` each request; the most it held and its verdicts.
    fn largest(parts_of: impl Fn(usize) -> Vec<Part>) -> (usize, Vec<Verdict>) {
        let started = Instant::now();
        let mut ranker = Ranker::default();
        let mut most = 0;
        for n in 0..MAX_INTRUDER_REQUESTS {
            ranker.add(n, sample(n, parts_of(n)));
            if n % 250 == 0 || n + 1 == MAX_INTRUDER_REQUESTS {
                most = most.max(ranker.held());
            }
        }
        let verdicts = ranker.finish(Some(200));
        let took = started.elapsed();
        println!("held {} MiB, took {took:?}", most >> 20);
        assert!(most <= MOST_BYTES, "held {most} bytes");
        assert!(took <= MOST_TIME, "took {took:?}");
        assert_eq!(verdicts.len(), MAX_INTRUDER_REQUESTS);
        (most, verdicts)
    }

    fn part(slot: impl std::hash::Hash, value: impl std::hash::Hash) -> Part {
        Part {
            slot: hash64(slot),
            value: (hash64(value) as u32).max(1),
            label: (0, 40),
        }
    }

    fn answer(body: &str, payloads: &[&str]) -> Sample {
        let forms = echo_forms(&payloads.iter().map(|p| p.to_string()).collect::<Vec<_>>());
        let (text, taken) = strip(body, &forms);
        let mut out = sample(0, Vec::new());
        out.cut(&text, &taken);
        out.text = text;
        out
    }

    #[test]
    fn two_labels_that_are_payloads_are_two_parts() {
        let bodies = [
            ("admin: no\nguest: no\n", &["admin", "guest"][..]),
            // One payload, as sent and decoded.
            ("a%62cd: no\nabcd: no\n", &["a%62cd"]),
        ];
        for (body, payloads) in bodies {
            let mut slots: Vec<u64> = answer(body, payloads)
                .parts
                .iter()
                .map(|p| p.slot)
                .collect();
            assert_eq!(slots.len(), 2, "{body}");
            slots.dedup();
            assert_eq!(slots.len(), 2, "{body}");
            let mut ranker = Ranker::default();
            for id in 0..6 {
                ranker.add(id, answer(body, payloads));
            }
            let verdicts = ranker.finish(Some(200));
            assert_eq!(verdicts.len(), 6);
            assert!(verdicts.iter().all(|v| v.odd.score == 0), "{body}");
        }
    }

    #[test]
    fn payloads_are_found_as_whole_words_also_where_they_overlap() {
        let at = |text, needle| Words::new(text, needle).collect::<Vec<_>>();
        assert_eq!(at("id idx id", "id"), [0, 7]);
        assert_eq!(at("a-a-a-a", "a-a"), [0, 2, 4]);
        assert_eq!(at("aab aaab aab", "aab"), [0, 9]);
        assert_eq!(at("xé é, éx", "é"), [4]);
        assert_eq!(at("x../../..y", "../.."), [1, 4]);
        assert_eq!(at("", "id"), [0; 0]);
        assert_eq!(at("id", ""), [0; 0]);
    }

    #[test]
    fn a_long_payload_against_a_body_that_nearly_has_it_everywhere_is_quick() {
        let started = Instant::now();
        for (payload, body) in [
            ("a".repeat(5000), "a".repeat(4 << 20)),
            ("ab ".repeat(2000) + "a", "ab ".repeat(1 << 20)),
        ] {
            let forms = [payload];
            let (left, taken) = strip(&body, &forms);
            assert!(taken.is_empty());
            assert_eq!(left.len(), body.len());
        }
        // Begun again after each near miss, this takes minutes.
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn the_largest_attack_stays_within_its_time_and_memory() {
        // Pages of 600 parts of which 30 differ each time; one lacks a part, one has another.
        let (_, verdicts) = largest(|n| {
            (0..600)
                .filter(|&p| (n, p) != (7000, 407))
                .map(|p| {
                    let changes = p % 20 == 0 || (n, p) == (3000, 401);
                    part(p, (p, if changes { n } else { 0 }))
                })
                .collect()
        });
        let flagged: Vec<usize> = verdicts
            .iter()
            .filter(|v| v.flagged)
            .map(|v| v.id)
            .collect();
        assert_eq!(flagged, [3000, 7000]);

        // A server that answers each time with new values under half new labels.
        largest(|n| {
            (0..1200)
                .map(|p| match p % 2 {
                    0 => part((p, 0), (n, p)),
                    _ => part((p, n), 0),
                })
                .collect()
        });
    }
}
