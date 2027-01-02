//! What a server answers for things that do not exist, learned from names that cannot, and the
//! filters a person sets on answers. Content discovery and parameter mining share both.

use std::collections::HashSet;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::intruder_rank::{echo_forms, hash64, strip};

/// How much of a body is compared; its length counts whole.
const COMPARED: usize = 256 * 1024;
/// The most words kept of what a server answers for nothing.
const MAX_WORDS: usize = 20_000;
/// Stands for a name that was sent, in an answer that repeats it.
const ECHO: &str = "\u{2026}";

/// The size and time of an answer, which filters go by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shape {
    pub status: u16,
    pub length: usize,
    pub words: usize,
    pub lines: usize,
    pub time_ms: u64,
}

impl Shape {
    pub(crate) fn of(status: u16, body: &str, length: usize, time_ms: u64) -> Self {
        Self {
            status,
            length,
            words: body.split_whitespace().count(),
            lines: body.lines().count(),
            time_ms,
        }
    }
}

/// Numbers as a person lists them: `200, 301-399, 5xx, <50, >1000`. Empty holds every number.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ranges {
    typed: String,
    ranges: Vec<(u64, u64)>,
}

impl Ranges {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    #[must_use]
    pub fn contains(&self, number: u64) -> bool {
        self.ranges
            .iter()
            .any(|&(from, to)| (from..=to).contains(&number))
    }

    fn part(part: &str) -> Option<(u64, u64)> {
        if let Some(above) = part.strip_prefix('>') {
            return match above.strip_prefix('=') {
                Some(from) => Some((from.parse().ok()?, u64::MAX)),
                None => Some((above.parse::<u64>().ok()?.checked_add(1)?, u64::MAX)),
            };
        }
        if let Some(below) = part.strip_prefix('<') {
            return match below.strip_prefix('=') {
                Some(to) => Some((0, to.parse().ok()?)),
                None => Some((0, below.parse::<u64>().ok()?.checked_sub(1)?)),
            };
        }
        if let Some(class) = part
            .strip_suffix("xx")
            .or_else(|| part.strip_suffix("XX"))
            .filter(|class| class.len() == 1)
        {
            let from = class.parse::<u64>().ok()? * 100;
            return Some((from, from + 99));
        }
        if let Some((from, to)) = part.split_once('-') {
            let (from, to) = (from.parse().ok()?, to.parse().ok()?);
            return (from <= to).then_some((from, to));
        }
        let one = part.parse().ok()?;
        Some((one, one))
    }
}

impl std::str::FromStr for Ranges {
    type Err = String;

    fn from_str(typed: &str) -> Result<Self, String> {
        let ranges = typed
            .split([',', ' ', '\n', '\t'])
            .filter(|part| !part.is_empty())
            .map(|part| Self::part(part).ok_or_else(|| part.to_string()))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            typed: typed.trim().to_string(),
            ranges,
        })
    }
}

impl TryFrom<String> for Ranges {
    type Error = String;

    fn try_from(typed: String) -> Result<Self, String> {
        typed.parse()
    }
}

impl From<Ranges> for String {
    fn from(ranges: Ranges) -> Self {
        ranges.typed
    }
}

/// What an answer is asked for; an empty field asks nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Conditions {
    pub status: Ranges,
    pub length: Ranges,
    pub words: Ranges,
    pub lines: Ranges,
    pub time_ms: Ranges,
    /// A regular expression looked for in the body.
    pub regex: String,
}

/// Which answers a person wants to see: those that meet every condition of `only`, and none of
/// `hide`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AnswerFilter {
    pub only: Conditions,
    pub hide: Conditions,
}

impl AnswerFilter {
    /// # Errors
    /// A regular expression does not parse.
    pub fn compile(&self) -> Result<CompiledFilter, String> {
        let side = |conditions: &Conditions| -> Result<Side, String> {
            let regex = conditions.regex.trim();
            Ok(Side {
                conditions: conditions.clone(),
                regex: (!regex.is_empty())
                    .then(|| RegexBuilder::new(regex).size_limit(1 << 20).build())
                    .transpose()
                    .map_err(|e| e.to_string())?,
            })
        };
        Ok(CompiledFilter {
            only: side(&self.only)?,
            hide: side(&self.hide)?,
        })
    }
}

#[derive(Debug)]
struct Side {
    conditions: Conditions,
    regex: Option<Regex>,
}

impl Side {
    /// For each condition that is set, whether the answer meets it.
    fn met<'a>(&'a self, shape: &Shape, body: &'a str) -> impl Iterator<Item = bool> + 'a {
        let c = &self.conditions;
        [
            (&c.status, u64::from(shape.status)),
            (&c.length, shape.length as u64),
            (&c.words, shape.words as u64),
            (&c.lines, shape.lines as u64),
            (&c.time_ms, shape.time_ms),
        ]
        .into_iter()
        .filter(|(ranges, _)| !ranges.is_empty())
        .map(|(ranges, number)| ranges.contains(number))
        .chain(self.regex.iter().map(move |regex| regex.is_match(body)))
    }
}

/// An [`AnswerFilter`] ready to judge answers.
#[derive(Debug)]
pub struct CompiledFilter {
    only: Side,
    hide: Side,
}

impl CompiledFilter {
    /// Whether judging an answer takes its body.
    #[must_use]
    pub const fn reads_body(&self) -> bool {
        self.only.regex.is_some() || self.hide.regex.is_some()
    }

    #[must_use]
    pub fn shows(&self, shape: &Shape, body: &str) -> bool {
        self.only.met(shape, body).all(|met| met) && !self.hide.met(shape, body).any(|met| met)
    }
}

/// An answer as it is compared: what it repeats of the request set apart.
#[derive(Debug, Clone)]
pub(crate) struct Look {
    status: u16,
    location: Option<String>,
    /// Its length without, and with, what it repeats. A name can also be a word of the page, so
    /// the true length lies between.
    lengths: (usize, usize),
    words: HashSet<u64>,
    /// `words` without those of the names sent.
    own_words: HashSet<u64>,
}

/// The words of `text` that do not change with the time or a counter: those without a digit.
fn words(text: &str) -> impl Iterator<Item = u64> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty() && !word.bytes().any(|b| b.is_ascii_digit()))
        .map(hash64)
}

/// `names` in each form an answer may repeat them in.
fn repeated_forms(names: &[String]) -> Vec<String> {
    let escaped = names.iter().filter_map(|name| {
        let html = name
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;");
        (html != *name).then_some(html)
    });
    let all: Vec<String> = names.iter().cloned().chain(escaped).collect();
    echo_forms(&all)
}

/// Where a redirect goes, with the names sent taken out, and the values of its query that are
/// made anew for each answer.
fn redirect_place(location: &str, forms: &[String]) -> String {
    let mut place = location.trim().to_string();
    for form in forms {
        place = place.replace(form.as_str(), ECHO);
    }
    let place = place.split('#').next().unwrap_or_default();
    let Some((path, query)) = place.split_once('?') else {
        return place.to_string();
    };
    let pairs: Vec<&str> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, value))
                if value.len() > 32 || value.bytes().any(|b| b.is_ascii_digit()) =>
            {
                name
            }
            _ => pair,
        })
        .collect();
    format!("{path}?{}", pairs.join("&"))
}

impl Look {
    /// The answer to a request that carried `names`; `length` is that of the body, or what the
    /// server said it would be.
    pub(crate) fn of(
        status: u16,
        location: Option<&str>,
        body: &str,
        length: usize,
        names: &[String],
    ) -> Self {
        let forms = repeated_forms(names);
        let body = &body[..body.floor_char_boundary(COMPARED)];
        let (rest, taken) = strip(body, &forms);
        let repeated: usize = taken.iter().map(|form| form.len()).sum();
        let sent: HashSet<u64> = names.iter().flat_map(|name| words(name)).collect();
        let all: HashSet<u64> = words(body).chain(words(&rest)).collect();
        Self {
            status,
            location: location
                .filter(|_| (300..400).contains(&status))
                .map(|to| redirect_place(to, &forms)),
            lengths: (length.saturating_sub(repeated), length),
            own_words: all.difference(&sent).copied().collect(),
            words: all,
        }
    }

    pub(crate) const fn status(&self) -> u16 {
        self.status
    }

    /// Whether `other` is another page, and not this one of another size or with another name,
    /// time or token in it: less than half of their words are the same.
    pub(crate) fn is_another_page(&self, other: &Self) -> bool {
        let same = self.own_words.intersection(&other.own_words).count();
        self.status != other.status
            || self.location != other.location
            || 2 * same < self.own_words.len().max(other.own_words.len())
    }
}

/// What a server answers for one kind of name that does not exist.
#[derive(Debug, Clone)]
pub(crate) struct Nothing {
    status: u16,
    location: Option<String>,
    min: usize,
    max: usize,
    /// Words of every such answer.
    always: HashSet<u64>,
    /// Words of any such answer, and the most one had that the others did not.
    ever: HashSet<u64>,
    extra: usize,
    repeats: bool,
}

impl Nothing {
    /// The patterns behind `looks`, which are all answers to names that cannot exist.
    pub(crate) fn of(looks: &[Look]) -> Vec<Self> {
        let mut kinds: Vec<Self> = Vec::new();
        for (at, look) in looks.iter().enumerate() {
            let same =
                |other: &Look| other.status == look.status && other.location == look.location;
            if looks[..at].iter().any(same) {
                continue;
            }
            let group: Vec<&Look> = looks.iter().filter(|other| same(other)).collect();
            let mut kind = Self {
                status: look.status,
                location: look.location.clone(),
                min: look.lengths.0,
                max: look.lengths.0,
                always: look.words.clone(),
                ever: HashSet::new(),
                extra: 0,
                repeats: false,
            };
            for one in &group {
                kind.min = kind.min.min(one.lengths.0);
                kind.max = kind.max.max(one.lengths.0);
                kind.repeats |= one.lengths.0 != one.lengths.1;
                kind.always.retain(|word| one.words.contains(word));
                kind.ever.extend(&one.own_words);
                if group.len() > 1 {
                    let alone = one.own_words.iter().filter(|word| {
                        !group
                            .iter()
                            .any(|o| !std::ptr::eq(*o, *one) && o.own_words.contains(word))
                    });
                    kind.extra = kind.extra.max(alone.count());
                }
            }
            kinds.push(kind);
        }
        kinds
    }

    /// Its answers differ in length by more than a name or a counter explains.
    fn varies(&self) -> bool {
        self.max - self.min > 32.max(self.max / 20)
    }

    /// How `look` differs from nothing being there: a word for it, and how.
    pub(crate) fn difference(&self, look: &Look) -> Option<(&'static str, String)> {
        if look.status != self.status {
            return Some((
                "status",
                format!("status {} instead of {}", look.status, self.status),
            ));
        }
        if look.location != self.location {
            return Some((
                "redirect",
                format!(
                    "it redirects to {} instead of {}",
                    look.location.as_deref().unwrap_or("nowhere"),
                    self.location.as_deref().unwrap_or("nowhere")
                ),
            ));
        }
        if self.location.is_some() {
            return None;
        }
        let spread = self.max - self.min;
        let slack = spread.max(self.max / 50).max(self.max.min(8));
        if !self.varies()
            && (look.lengths.1 + slack < self.min || look.lengths.0 > self.max + slack)
        {
            return Some((
                "length",
                format!(
                    "body length {} outside the baseline {}..{}",
                    look.lengths.0, self.min, self.max
                ),
            ));
        }
        let missing = self.always.iter().any(|word| !look.words.contains(word));
        let added = look
            .own_words
            .iter()
            .filter(|word| !self.ever.contains(word))
            .count();
        let allowed = if self.max == 0 { 0 } else { 2 * self.extra + 2 };
        if missing || added > allowed || (self.max == 0) != (look.lengths.0 == 0) {
            return Some(("content", "the page says something else".to_string()));
        }
        None
    }

    pub(crate) fn matches(&self, look: &Look) -> bool {
        self.difference(look).is_none()
    }

    /// Takes in one more answer to a name that cannot exist.
    pub(crate) fn absorb(&mut self, look: &Look) {
        let added = look
            .own_words
            .iter()
            .filter(|word| !self.ever.contains(word))
            .count();
        self.extra = self.extra.max(added);
        self.min = self.min.min(look.lengths.0);
        self.max = self.max.max(look.lengths.0);
        self.repeats |= look.lengths.0 != look.lengths.1;
        self.always.retain(|word| look.words.contains(word));
        if self.ever.len() < MAX_WORDS {
            self.ever.extend(&look.own_words);
        }
    }

    pub(crate) const fn status(&self) -> u16 {
        self.status
    }

    /// For a person: what was learned about `names` in `place`.
    pub(crate) fn learned(&self, place: String, names: String) -> Learned {
        Learned {
            place,
            names,
            status: self.status,
            min_length: self.min,
            max_length: self.max,
            varies: self.varies(),
            repeats: self.repeats,
            location: self.location.clone(),
            hidden: 0,
        }
    }
}

/// What the server answers for a kind of name that does not exist, and how many answers were
/// hidden for looking like it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Learned {
    /// The folder, the host pattern or the request.
    pub place: String,
    /// Which names: empty for plain ones, `.php` for those that end so, `.ht` and a star for
    /// those that begin so, or where a parameter goes.
    pub names: String,
    pub status: u16,
    pub min_length: usize,
    pub max_length: usize,
    /// The length follows no pattern, so the words of the page are compared instead.
    pub varies: bool,
    /// The page repeats the name that was asked for.
    pub repeats: bool,
    /// Where it redirects, the name that was asked for shown as an ellipsis.
    pub location: Option<String>,
    pub hidden: usize,
}

/// Whether a server that begins to give `status` for names that cannot exist is turning
/// requests away.
pub(crate) const fn turns_away(status: u16) -> bool {
    matches!(status, 401 | 403 | 406 | 418 | 429 | 444 | 451 | 500..=599)
}

/// Whether the server says it gets too many requests.
pub(crate) fn is_throttled(status: u16, retry_after: Option<&str>) -> bool {
    status == 429 || (status == 503 && retry_after.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn look(body: &str, name: &str) -> Look {
        Look::of(200, None, body, body.len(), &[name.to_string()])
    }

    fn learned(page: impl Fn(&str) -> String) -> Result<Nothing, &'static str> {
        let looks: Vec<Look> = ["x1a2b3", "x1a2b3c4d5e", "x1a2b3c4d5ex6f7a8b9c0d"]
            .iter()
            .map(|name| look(&page(name), name))
            .collect();
        Nothing::of(&looks).pop().ok_or("nothing learned")
    }

    #[test]
    fn a_page_that_repeats_the_name_is_known_again_whatever_the_name()
    -> Result<(), Box<dyn std::error::Error>> {
        let page = |name: &str| {
            format!("<h1>Page not found</h1><p>No <b>{name}</b> here, page {name}</p>")
        };
        let nothing = learned(page)?;
        assert!(nothing.learned(String::new(), String::new()).repeats);
        // One name is a word of the page itself, one is far longer than what was learned from.
        for name in ["admin", "page", "a", &"long".repeat(60)] {
            assert!(nothing.matches(&look(&page(name), name)), "{name}");
        }
        assert!(!nothing.matches(&look(
            "<h1>Admin</h1><p>Sign in to go on with it</p>",
            "admin"
        )));
        Ok(())
    }

    #[test]
    fn a_small_page_is_not_lost_beside_another_small_page() -> Result<(), Box<dyn std::error::Error>>
    {
        let nothing = learned(|_| "nothing here".to_string())?;
        assert!(!nothing.matches(&look("-- db dump", "db")));
        let empty = learned(|_| String::new())?;
        assert!(empty.matches(&look("", "db")));
        assert!(!empty.matches(&look("ok", "db")));
        Ok(())
    }

    #[test]
    fn a_length_without_a_pattern_is_told_by_the_words() -> Result<(), Box<dyn std::error::Error>> {
        let page = |name: &str| format!("<p>not here</p>{}", "z".repeat(name.len() * 90));
        let nothing = learned(page)?;
        assert!(nothing.learned(String::new(), String::new()).varies);
        assert!(nothing.matches(&look(&page(&"n".repeat(50)), "admin")));
        let real = format!("<p>admin console</p>{}", "z".repeat(900));
        assert!(!nothing.matches(&look(&real, "admin")));
        Ok(())
    }

    #[test]
    fn a_redirect_for_everything_is_known_by_where_it_goes() {
        let to = |name: &str, state: &str| {
            let location = format!("/login?next=%2F{name}&state={state}");
            Look::of(302, Some(&location), "", 0, &[name.to_string()])
        };
        let kinds = Nothing::of(&[to("x1a2b3", "a1"), to("x1a2b3c4d5e", "b2")]);
        assert_eq!(kinds.len(), 1);
        assert!(kinds[0].matches(&to("admin", "c3")));
        let own = Look::of(302, Some("/admin/"), "", 0, &["admin".to_string()]);
        assert!(!kinds[0].matches(&own));
    }

    #[test]
    fn ranges_read_what_people_type() {
        let ranges = |typed: &str| typed.parse::<Ranges>();
        let all = ranges("200, 301-399 5xx,<50,>1000").unwrap_or_default();
        for yes in [200, 301, 399, 500, 599, 0, 49, 1001] {
            assert!(all.contains(yes), "{yes}");
        }
        for no in [50, 201, 300, 400, 1000] {
            assert!(!all.contains(no), "{no}");
        }
        for wrong in ["abc", "9-1", "-", ">", "<0", "20x"] {
            assert!(ranges(wrong).is_err(), "{wrong}");
        }
        assert!(ranges(" , ").is_ok_and(|r| r.is_empty()));
    }

    #[test]
    fn a_filter_shows_what_meets_every_only_and_no_hide() -> Result<(), Box<dyn std::error::Error>>
    {
        let filter = AnswerFilter {
            only: Conditions {
                status: "2xx".parse()?,
                length: ">3".parse()?,
                ..Conditions::default()
            },
            hide: Conditions {
                words: "1".parse()?,
                regex: "(?i)sorry".into(),
                ..Conditions::default()
            },
        }
        .compile()?;
        let shows =
            |status, body: &str| filter.shows(&Shape::of(status, body, body.len(), 1), body);
        assert!(shows(200, "two words"));
        assert!(!shows(404, "two words"));
        assert!(!shows(200, "a b"));
        assert!(!shows(200, "single"));
        assert!(!shows(200, "so SORRY about it"));
        let wrong = AnswerFilter {
            only: Conditions {
                regex: "(".into(),
                ..Conditions::default()
            },
            ..AnswerFilter::default()
        };
        assert!(wrong.compile().is_err());
        Ok(())
    }
}
