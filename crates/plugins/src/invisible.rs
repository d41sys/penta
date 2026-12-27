//! Characters that are not drawn (`policy::is_invisible_format_char`) and control characters
//! hide text from the operator and can carry it, so each one blocks unless it is one of the few
//! single uses below. Those are judged one character at a time, by the visible characters beside
//! it, and only so many of each kind: beyond what writing needs they are a channel.

use std::sync::LazyLock;

use policy::{is_invisible_format_char as invisible, is_presentation_selector};
use regex::Regex;

use crate::admission::{ScreenFinding, Severity};

/// A predicate over one Unicode class. A pattern that did not build spares nothing.
macro_rules! class {
    ($name:ident, $pattern:literal) => {
        fn $name(c: char) -> bool {
            static CLASS: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new($pattern).ok());
            CLASS
                .as_ref()
                .is_some_and(|re| re.is_match(c.encode_utf8(&mut [0; 4])))
        }
    };
}

class!(letter, r"[\p{L}\p{M}]");
class!(mark, r"\p{M}");
// Letters and marks of the scripts written with ZWJ and ZWNJ.
class!(
    joining,
    r"[[\p{L}\p{M}]&&[\p{scx=Arabic}\p{scx=Syriac}\p{scx=Nko}\p{scx=Mandaic}\p{scx=Adlam}\p{scx=Hanifi_Rohingya}\p{scx=Manichaean}\p{scx=Psalter_Pahlavi}\p{scx=Sogdian}\p{scx=Mongolian}\p{scx=Phags_Pa}\p{scx=Devanagari}\p{scx=Bengali}\p{scx=Gurmukhi}\p{scx=Gujarati}\p{scx=Oriya}\p{scx=Tamil}\p{scx=Telugu}\p{scx=Kannada}\p{scx=Malayalam}\p{scx=Sinhala}\p{scx=Myanmar}\p{scx=Khmer}\p{scx=Tibetan}]]"
);
class!(arabic, r"[[\p{L}\p{M}]&&\p{scx=Arabic}]");
class!(arabic_digit, r"[\p{Nd}&&\p{scx=Arabic}]");
// What closes a quotation, a bracket or a code span.
class!(closing, r#"[\p{Pe}\p{Pf}"'`]"#);
class!(punctuation, r"\p{P}");
// Writing that runs words together and may mark where a line can break.
class!(
    unspaced,
    r"[\x{30FC}[[\p{L}\p{M}\p{N}]&&[\p{Thai}\p{Lao}\p{Khmer}\p{Myanmar}\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}\p{Bopomofo}]]]"
);
class!(hangul, r"[\p{L}&&\p{Hangul}]");
class!(mongolian, r"[[\p{L}\p{M}]&&\p{Mongolian}]");
class!(ideograph, r"[\p{Ideographic}&&\p{Han}]");
class!(math, r"\p{Math}");
class!(pictograph, r"\p{Extended_Pictographic}");

/// Embeddings, overrides and isolates: they change the order text is shown in.
const fn reorders(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

const fn is_rtl(c: char) -> bool {
    matches!(
        c,
        '\u{0590}'..='\u{08ff}'
            | '\u{fb1d}'..='\u{fdff}'
            | '\u{fe70}'..='\u{fefc}'
            | '\u{10800}'..='\u{10fff}'
            | '\u{1e800}'..='\u{1efff}'
    )
}

fn rtl_letter(c: char) -> bool {
    is_rtl(c) && c.is_alphabetic()
}

/// The viramas of the Indic scripts, after which a joiner may end a word.
const fn is_virama(c: char) -> bool {
    matches!(
        c,
        '\u{94d}'
            | '\u{9cd}'
            | '\u{a4d}'
            | '\u{acd}'
            | '\u{b4d}'
            | '\u{bcd}'
            | '\u{c4d}'
            | '\u{ccd}'
            | '\u{d4d}'
            | '\u{dca}'
    )
}

/// A control character no text needs. It is drawn as nothing, like the rest.
fn stray_control(c: char) -> bool {
    c.is_control() && !matches!(c, '\t' | '\n' | '\r')
}

/// Drawn, and not a space.
fn inked(c: char) -> bool {
    !c.is_whitespace() && !c.is_control()
}

/// `text` as it is read by eye: without anything that is not drawn.
pub(crate) fn visible(text: &str) -> String {
    text.chars()
        .filter(|c| !invisible(*c) && !stray_control(*c))
        .collect()
}

/// The legitimate single uses, each with its own allowance.
#[derive(Clone, Copy)]
enum Use {
    /// An emoji's or keycap's presentation selector, or the joiner inside an emoji sequence.
    Emoji,
    Joiner,
    BreakOpportunity,
    DirectionMark,
    SoftHyphen,
    /// A variation selector after an ideograph: one of 240, so eight bits each.
    Ideograph,
    Variation,
    Mongolian,
    /// Hangul fillers, Khmer inherent vowels and the combining grapheme joiner.
    Filler,
}

const USES: [Use; 9] = [
    Use::Emoji,
    Use::Joiner,
    Use::BreakOpportunity,
    Use::DirectionMark,
    Use::SoftHyphen,
    Use::Ideograph,
    Use::Variation,
    Use::Mongolian,
    Use::Filler,
];

impl Use {
    /// How many of this use a text may hold: a floor for a short text, and more only in step
    /// with the writing that calls for it.
    fn allowance(self, text: &[char]) -> usize {
        let count =
            |of: fn(char) -> bool| text.iter().filter(|c| !invisible(**c) && of(**c)).count();
        match self {
            Self::Emoji => 32 + count(|_| true) / 2,
            Self::Joiner => 16 + count(joining) / 6,
            Self::BreakOpportunity => 16 + count(unspaced) / 3,
            Self::DirectionMark => 16 + count(rtl_letter) / 4,
            Self::SoftHyphen => 8 + count(char::is_alphabetic) / 16,
            Self::Ideograph | Self::Variation => 8,
            Self::Mongolian => 16 + count(mongolian) / 4,
            Self::Filler => 16,
        }
    }
}

/// What the invisible character at `at` is doing there, if it is one of the legitimate uses.
/// `rtl_line` says its line has right-to-left letters.
fn spared(text: &[char], at: usize, rtl_line: bool) -> Option<Use> {
    let c = text[at];
    let prev = at.checked_sub(1).map(|i| text[i]);
    let next = text.get(at + 1).copied();
    // A run hides something. Only an emoji sequence puts two together: a selector, then ZWJ.
    let selector_then_joiner = c == '\u{fe0f}' && next == Some('\u{200d}');
    let joiner_after_selector = c == '\u{200d}' && prev == Some('\u{fe0f}');
    if next.is_some_and(invisible) && !selector_then_joiner
        || prev.is_some_and(invisible) && !joiner_after_selector
    {
        return None;
    }
    let before = |is: fn(char) -> bool| prev.is_some_and(is);
    let after = |is: fn(char) -> bool| next.is_some_and(is);
    let between = |is: fn(char) -> bool| before(is) && after(is);
    let (used, ok) = match c {
        '\u{fe0e}' | '\u{fe0f}' => (
            // After a symbol no emoji font draws, such as a box line, it is a plain variation.
            if before(|p| p.is_ascii() || pictograph(p)) {
                Use::Emoji
            } else {
                Use::Variation
            },
            is_presentation_selector(prev, c, next),
        ),
        '\u{200d}' if after(pictograph) => {
            let base = if joiner_after_selector {
                at.checked_sub(2).map(|i| text[i])
            } else {
                prev
            };
            let part =
                base.is_some_and(|b| pictograph(b) || matches!(b, '\u{1f3fb}'..='\u{1f3ff}'));
            (Use::Emoji, part)
        }
        '\u{200c}' | '\u{200d}' => {
            let beside = if c == '\u{200c}' {
                // Persian and Urdu join a suffix to a number, a Latin abbreviation or a
                // quoted or bracketed word with ZWNJ.
                before(|p| p.is_ascii_alphanumeric() || arabic_digit(p) || closing(p))
                    && after(arabic)
            } else {
                // A letter keeps its joined form before punctuation: the Persian "ه‍.ش".
                before(arabic) && after(punctuation)
            };
            (Use::Joiner, between(joining) || before(is_virama) || beside)
        }
        // Also where unspaced writing meets punctuation or a Latin word.
        '\u{200b}' => (
            Use::BreakOpportunity,
            before(unspaced) && after(inked) || before(inked) && after(unspaced),
        ),
        '\u{200e}' | '\u{200f}' | '\u{061c}' => (
            Use::DirectionMark,
            // Never inside a Latin word.
            rtl_line && !between(|n| n.is_ascii_alphanumeric()),
        ),
        '\u{ad}' => (Use::SoftHyphen, between(letter)),
        '\u{e0100}'..='\u{e01ef}' => (Use::Ideograph, before(ideograph)),
        '\u{fe00}'..='\u{fe02}' => (
            Use::Variation,
            before(|p| {
                ideograph(p)
                    || !p.is_ascii() && math(p)
                    // The CJK punctuation with standardised variants.
                    || matches!(p, '\u{3001}' | '\u{3002}' | '\u{ff01}' | '\u{ff0c}' | '\u{ff0e}')
                    || matches!(p, '\u{ff1a}' | '\u{ff1b}' | '\u{ff1f}')
            }),
        ),
        '\u{180b}'..='\u{180d}' | '\u{180f}' => (Use::Mongolian, before(mongolian)),
        '\u{180e}' => (Use::Mongolian, between(mongolian)),
        // Choseong filler before a vowel, jungseong filler after a consonant.
        '\u{115f}' => (
            Use::Filler,
            after(|n| matches!(n, '\u{1161}'..='\u{11a7}' | '\u{d7b0}'..='\u{d7c6}')),
        ),
        '\u{1160}' => (
            Use::Filler,
            before(|p| matches!(p, '\u{1100}'..='\u{115e}' | '\u{a960}'..='\u{a97c}')),
        ),
        '\u{3164}' | '\u{ffa0}' => (Use::Filler, between(hangul)),
        '\u{17b4}' | '\u{17b5}' => (
            Use::Filler,
            before(|p| matches!(p, '\u{1780}'..='\u{17a2}')),
        ),
        '\u{34f}' => (Use::Filler, between(mark)),
        _ => return None,
    };
    ok.then_some(used)
}

/// Add what the characters of `text` that are not drawn amount to.
pub(crate) fn screen(field: &str, text: &str, out: &mut Vec<ScreenFinding>) {
    if !text.chars().any(|c| invisible(c) || stray_control(c)) {
        return;
    }
    // A byte-order mark opening the text is how some editors save it.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let chars: Vec<char> = text.chars().collect();
    let (mut reorder, mut hidden) = (false, false);
    let mut used = [0_usize; USES.len()];
    let mut start = 0;
    for line in chars.split_inclusive(|c| *c == '\n') {
        let rtl_line = line.iter().copied().any(rtl_letter);
        for (at, &c) in (start..).zip(line) {
            if stray_control(c) {
                hidden = true;
            } else if reorders(c) {
                reorder = true;
            } else if invisible(c) {
                match spared(&chars, at, rtl_line) {
                    Some(kind) => used[kind as usize] += 1,
                    None => hidden = true,
                }
            }
        }
        start += line.len();
    }
    let excessive = USES
        .iter()
        .any(|u| used[*u as usize] > 0 && used[*u as usize] > u.allowance(&chars));
    let spared_in_script = used
        .iter()
        .enumerate()
        .any(|(kind, n)| kind != Use::Emoji as usize && *n > 0);

    let mut push = |severity, message: &str| {
        out.push(ScreenFinding {
            severity,
            message: format!("{field}: {message}"),
        });
    };
    if reorder {
        push(
            Severity::Critical,
            "Unicode bidirectional override/isolate character",
        );
    }
    if hidden {
        push(Severity::Critical, "invisible zero-width or tag character");
    }
    if excessive {
        push(
            Severity::Critical,
            "more invisible characters than the writing needs",
        );
    }
    if !hidden && !excessive && spared_in_script {
        push(Severity::Warning, "invisible zero-width or tag character");
    }
}
