//! A message too long to edit whole: the editor holds its head, the rest stays an untouched
//! tail that the app's text keeps, so send, save, copy and Content-Length act on the whole.
//!
//! Weft lays a text field out whole at every key, so a field holding 1 MiB costs 100+ ms a key.
//! The head is the first [`CAP`] bytes, cut at a line end; an edit of it is the new text with
//! the tail put back. The tail is remembered per editor (`key`, `scope`: which message),
//! and valid while the app's text still ends with it. "Edit all" lifts the cap for that
//! message.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use weft::kit::Tone;
use weft::{Align, Cx, El, row};

use super::tokens::{Tokens, space};
use super::{Kind, button, text};

/// The longest text an editor holds whole.
pub const CAP: usize = 64 * 1024;

/// How far past the cap the head runs to end on a line.
const LINE_SLACK: usize = 4096;

#[derive(Default)]
struct Store {
    tails: HashMap<String, Rc<str>>,
    whole: HashSet<String>,
}

thread_local! {
    static STORE: RefCell<Store> = RefCell::new(Store::default());
}

/// What the editor shows of a message.
pub struct Shown<'a> {
    /// The text in the editor.
    pub head: &'a str,
    /// The message's length when the editor holds only its head.
    pub capped: Option<usize>,
}

fn id(key: &str, scope: &str) -> String {
    format!("{key}\u{1f}{scope}")
}

/// The head of `full` for the editor `key` of message `scope`.
pub fn shown<'a>(key: &str, scope: &str, full: &'a str) -> Shown<'a> {
    let id = id(key, scope);
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        if full.len() <= CAP || s.whole.contains(&id) {
            if full.len() <= CAP {
                s.whole.remove(&id);
            }
            s.tails.remove(&id);
            return Shown {
                head: full,
                capped: None,
            };
        }
        let kept = s
            .tails
            .get(&id)
            // A head that grew past twice the cap is a different message, or a paste: cut again.
            .is_some_and(|t| {
                full.len() > t.len() && full.len() - t.len() <= 2 * CAP && full.ends_with(&**t)
            });
        if !kept {
            let cut = cut(full);
            s.tails.insert(id, Rc::from(&full[cut..]));
            return Shown {
                head: &full[..cut],
                capped: Some(full.len()),
            };
        }
        let at = full.len() - s.tails[&id].len();
        Shown {
            head: &full[..at],
            capped: Some(full.len()),
        }
    })
}

/// Where the head of `full` ends: the first line end past the cap, or the cap itself on a
/// character boundary when no line ends soon.
fn cut(full: &str) -> usize {
    let mut at = CAP;
    while !full.is_char_boundary(at) {
        at -= 1;
    }
    let end = (at + LINE_SLACK).min(full.len());
    match full.as_bytes()[at..end].iter().position(|&b| b == b'\n') {
        Some(n) => at + n + 1,
        None => at,
    }
}

/// The whole message after an edit of its head: `edited` and the tail put back.
///
/// A text field hands its text back with every line break as LF. When it did so to the head
/// (there is no CR in `edited`) the tail gets the same, as it would have in an editor that
/// held the whole text: a body held beside the text is told from an edited one by that.
pub fn merged(key: &str, scope: &str, edited: String) -> String {
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        let Some(tail) = s.tails.get_mut(&id(key, scope)) else {
            return edited;
        };
        if !edited.contains('\r') && tail.contains('\r') {
            *tail = Rc::from(tail.replace("\r\n", "\n").replace('\r', "\n"));
        }
        let mut full = edited;
        full.push_str(tail);
        full
    })
}

/// Lets the editor of message `scope` hold the whole of it.
pub fn show_all(key: &str, scope: &str) {
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        let id = id(key, scope);
        s.tails.remove(&id);
        s.whole.insert(id);
    });
}

/// The editor `field` (its own key or `<key>:input`) is to show a text of `total` bytes up to
/// `end`: where that is past its head, it holds the whole text.
pub fn reveal(field: &str, total: usize, end: usize) {
    let key = field.strip_suffix(":input").unwrap_or(field);
    let prefix = format!("{key}\u{1f}");
    STORE.with(|s| {
        let mut s = s.borrow_mut();
        let ids: Vec<String> = s
            .tails
            .iter()
            .filter(|(id, tail)| {
                id.starts_with(&prefix) && tail.len() <= total && total - tail.len() < end
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            s.tails.remove(&id);
            s.whole.insert(id);
        }
    });
}

fn size(n: usize) -> String {
    if n >= 1 << 20 {
        format!("{:.1} MB", n as f64 / f64::from(1 << 20))
    } else {
        format!("{} KB", n.div_ceil(1024))
    }
}

/// The line over a capped editor: how much of the message it holds, and Edit all. An editor
/// whose own Copy takes what it shows passes `copy`, which reads the whole message, for a
/// Copy all beside it.
pub fn strip<S: crate::UiState>(
    cx: &Cx,
    key: &str,
    scope: &str,
    total: usize,
    copy: Option<fn(&S) -> Option<String>>,
) -> El<S> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (k, sc) = (key.to_string(), scope.to_string());
    let said = if copy.is_some() {
        "ui.capped_copies_shown"
    } else {
        "ui.capped"
    };
    let mut strip = row()
        .key(format!("{key}-capped"))
        .w_full()
        .shrink(0.0)
        .min_h(tk.control_h)
        .pad_xy(tk.inset, space::XS)
        .gap(tk.gap)
        .align(Align::Center)
        .child(text::label(
            t,
            cx.format(said, &[("size", &size(total)), ("shown", &size(CAP))]),
        ))
        .child(
            button(
                cx,
                &format!("{key}-edit-all"),
                cx.text("ui.edit_all"),
                Kind::Quiet,
            )
            .on_press(move |_: &mut S, _| show_all(&k, &sc))
            .build(cx),
        );
    if let Some(whole) = copy {
        let copied = cx.text("ui.copied_whole").to_string();
        strip = strip.child(
            button(
                cx,
                &format!("{key}-copy-all"),
                cx.text("ui.copy_all"),
                Kind::Quiet,
            )
            .on_press(move |app: &mut S, act| {
                if let Some(text) = whole(app) {
                    act.copy(text);
                    app.toast(Tone::Neutral, copied.clone());
                }
            })
            .build(cx),
        );
    }
    strip
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long() -> String {
        "x".repeat(CAP + 10_000) + "\nTAIL\n"
    }

    #[test]
    fn a_short_text_is_shown_whole() {
        let s = shown("k", "m", "GET / HTTP/1.1\n\n");
        assert_eq!((s.head, s.capped), ("GET / HTTP/1.1\n\n", None));
    }

    #[test]
    fn a_long_text_is_cut_at_a_line_end_and_an_edit_gets_the_tail_back() {
        let full = format!("{}\n{}", "a".repeat(CAP + 5), "b".repeat(50_000));
        let s = shown("k", "m1", &full);
        assert_eq!(s.capped, Some(full.len()));
        assert!(s.head.ends_with('\n'));
        let edited = format!("{}ZZ", s.head);
        let merged = merged("k", "m1", edited);
        assert_eq!(merged.len(), full.len() + 2);
        assert!(merged.ends_with(&"b".repeat(50_000)));
        // The same head is shown after the edit: the field is not reset under the caret.
        let again = shown("k", "m1", &merged);
        assert_eq!(again.head.len(), s.head.len() + 2);
    }

    #[test]
    fn a_tail_belongs_to_its_message() {
        let a = long();
        let first = shown("k", "m2", &a).head.len();
        let other = format!("{}\n", "y".repeat(CAP + 99));
        let second = shown("k", "m3", &other);
        assert_ne!(second.head.len(), first);
        assert_eq!(merged("k", "m2", "H".into()).len(), 1 + a.len() - first);
    }

    #[test]
    fn another_text_ending_alike_is_cut_again() {
        let a = format!("{}\nEND\n", "a".repeat(CAP + 10));
        let _ = shown("k", "m6", &a);
        let b = format!("{}\nEND\n", "b".repeat(10 * CAP));
        let s = shown("k", "m6", &b);
        assert!(
            s.head.len() < 2 * CAP,
            "the old tail made the head {}",
            s.head.len()
        );
    }

    #[test]
    fn edit_all_shows_the_whole_text_until_it_is_short() {
        let a = long();
        show_all("k", "m4");
        let s = shown("k", "m4", &a);
        assert_eq!((s.head.len(), s.capped), (a.len(), None));
        assert_eq!(merged("k", "m4", "E".into()), "E");
        let _ = shown("k", "m4", "short");
        assert!(shown("k", "m4", &a).capped.is_some());
    }

    #[test]
    fn the_cut_does_not_split_a_character() {
        let full = "é".repeat(CAP);
        let s = shown("k", "m5", &full);
        assert!(s.head.len() <= CAP + 1 && full.is_char_boundary(s.head.len()));
    }

    /// Every place the cap can fall in lines of CRLF, of LF with multibyte characters, and in
    /// text with no line end at all: the head ends on a character, never between CR and LF.
    #[test]
    fn the_cut_never_lands_inside_a_character_or_between_cr_and_lf() {
        let units = ["ab\r\n", "line é€😀\r\n", "é€😀", "😀\n", "x\r", "\r\n\r\n"];
        for (u, unit) in units.iter().enumerate() {
            for shift in 0..=9 {
                let full = format!(
                    "{}{}",
                    "z".repeat(shift),
                    unit.repeat((CAP + 3 * LINE_SLACK) / unit.len() + 1)
                );
                let scope = format!("cut-{u}-{shift}");
                let head = shown("k", &scope, &full).head;
                assert!(full.is_char_boundary(head.len()), "{unit:?} +{shift}");
                let tail = &full[head.len()..];
                assert!(
                    !(head.ends_with('\r') && tail.starts_with('\n')),
                    "{unit:?} +{shift}: cut between CR and LF"
                );
                assert_eq!(format!("{head}{tail}"), full);
            }
        }
    }

    /// Deleting what the field shows, from the end back to a line or to nothing, leaves the
    /// tail as it was; the text then joins the tail where the head ended.
    #[test]
    fn deleting_up_to_the_boundary_keeps_the_tail_and_joins_there() {
        let full = format!("{}\n{}", "h\n".repeat(CAP), "tail\n".repeat(5000));
        let head = shown("k", "del", &full).head.to_string();
        let tail = full[head.len()..].to_string();
        // The last lines of the head deleted.
        let edited = head[..head.len() - 10].to_string();
        let whole = merged("k", "del", edited.clone());
        assert_eq!(whole, format!("{edited}{tail}"));
        assert_eq!(shown("k", "del", &whole).head, edited);
        // The line break at the end deleted: the last line of the head runs into the tail.
        let edited = head.trim_end_matches('\n').to_string();
        let whole = merged("k", "del", edited.clone());
        assert_eq!(whole, format!("{edited}{tail}"));
        assert_eq!(shown("k", "del", &whole).head, edited);
        // All of it deleted: the tail is the message, and it is cut again from there.
        let whole = merged("k", "del", String::new());
        assert_eq!(whole, tail);
        let again = shown("k", "del", &whole);
        assert_eq!(again.capped, Some(whole.len()));
        assert_eq!(merged("k", "del", again.head.to_string()), whole);
    }

    /// Two long messages in two tabs keep their own tails, "Edit all" is for one of them, and a
    /// message put in the place of another (a revert, history) is cut from its own text.
    #[test]
    fn a_tail_never_goes_to_another_message() {
        let a = format!("{}\nA-END\n", "a\n".repeat(CAP));
        let b = format!("{}\nB-END\n", "b\n".repeat(CAP));
        let ha = shown("k", "tab-a", &a).head.len();
        let hb = shown("k", "tab-b", &b).head.len();
        let ma = merged("k", "tab-a", "1".into());
        let mb = merged("k", "tab-b", "2".into());
        assert_eq!(ma, format!("1{}", &a[ha..]));
        assert_eq!(mb, format!("2{}", &b[hb..]));
        show_all("k", "tab-a");
        assert_eq!(shown("k", "tab-a", &a).capped, None);
        assert_eq!(merged("k", "tab-a", "1".into()), "1");
        assert!(shown("k", "tab-b", &b).capped.is_some());
        // Tab B gets another message in its place, then the first one back.
        let c = format!("{}\nC-END\n", "c\n".repeat(CAP));
        let s = shown("k", "tab-b", &c);
        assert!(s.head.starts_with("c\n"));
        let mc = merged("k", "tab-b", s.head.to_string());
        assert_eq!(mc, c);
        let s = shown("k", "tab-b", &b);
        assert_eq!(merged("k", "tab-b", s.head.to_string()), b);
    }

    /// A field hands back LF for every line break. The tail gets the same when the head did,
    /// and the field is shown the same head after.
    #[test]
    fn the_tail_follows_the_fields_line_breaks() {
        let full = format!("{}\r\n{}", "a\r\n".repeat(CAP), "b\r\n".repeat(1000));
        let head = shown("k", "crlf", &full).head.to_string();
        let edited = head.replace("\r\n", "\n") + "x";
        let whole = merged("k", "crlf", edited.clone());
        assert!(!whole.contains('\r'), "the same breaks all through");
        assert_eq!(whole.len(), full.replace("\r\n", "\n").len() + 1);
        assert_eq!(shown("k", "crlf", &whole).head, edited);
        // Text with CR left in the head is not rewritten.
        let kept = merged("k", "crlf", format!("{edited}\r\n"));
        assert!(kept.ends_with("b\n") && kept.contains("x\r\n"));
    }

    /// A find match past the head makes the editor hold the whole text; one inside it does not.
    #[test]
    fn a_match_in_the_tail_lifts_the_cap() {
        let full = long();
        // A text area's field is its editor's key; a code editor's is `<key>:input`.
        for (editor, field) in [("rep:area", "rep:area"), ("ic", "ic:input")] {
            let head = shown(editor, "find", &full).head.len();
            reveal(field, full.len(), head);
            assert!(shown(editor, "find", &full).capped.is_some(), "{editor}");
            reveal(field, full.len(), head + 1);
            let s = shown(editor, "find", &full);
            assert_eq!((s.head.len(), s.capped), (full.len(), None), "{editor}");
        }
    }
}
