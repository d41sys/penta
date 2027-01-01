//! The Tags menu of a request's editor: wraps the selection in a conversion tag
//! ([`proxy::tags`]), switches the tags of the request on and off, and shows the request with its
//! tags run before it is sent.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::Arc;

use proxy::tags::{TAGS, Tag, TagError, TagKind, Why, escape};
use ui::form;
use weft::kit::MenuOption;
use weft::{Act, Cx, El};

use super::view::hex_dump;
use super::{OnText, decoded, field, menu_button, write_and_select};
use crate::App;

/// The request a Tags menu is for.
pub struct Tool {
    /// The key of its field.
    pub field: &'static str,
    pub text: Arc<str>,
    /// Its tags run.
    pub on: bool,
    /// Where a body starts that is sent as other bytes than the editor shows, and so holds no
    /// tag.
    pub exact_from: Option<usize>,
    /// The range to wrap for a selection.
    pub round: fn(&str, Range<usize>) -> Range<usize>,
    pub switch: fn(&mut App, bool),
    /// Opens the [`Preview`].
    pub preview: fn(&mut App),
}

/// The Tags button, its `items` built only while it is open.
pub fn dropdown(
    app: &App,
    cx: &Cx,
    key: &str,
    items: impl FnOnce() -> Vec<MenuOption<App>>,
) -> El<App> {
    let open = app.shell.overflow.as_deref() == Some(key);
    let items = if open { items() } else { Vec::new() };
    menu_button(app, cx, (key, cx.text("tags.menu")), items)
}

/// Encode, Decode, Hash and HMAC of the selection, a value at the caret, then the switch and
/// what is sent.
pub fn menu(
    cx: &Cx,
    tool: Tool,
    (apply, current): (&OnText, &decoded::Current),
) -> Vec<MenuOption<App>> {
    let sel = field::selection(cx, tool.field, &tool.text);
    let at = sel.clone().unwrap_or_else(|| {
        let c = field::caret(cx, tool.field, &tool.text);
        c..c
    });
    let group = |label: &str, holds: fn(TagKind) -> bool| {
        let items = TAGS
            .into_iter()
            .filter(|tag| holds(tag.kind))
            .map(|tag| {
                let range = match tag.kind {
                    TagKind::Value => Some(at.clone()),
                    _ => sel.clone().map(|sel| (tool.round)(&tool.text, sel)),
                };
                wrap_item(&tool, range, tag, (apply, current))
            })
            .collect();
        MenuOption::new(crate::i18n::text(label)).submenu(items)
    };
    let (switch, on) = (tool.switch, tool.on);
    vec![
        group("tags.encode", |k| k == TagKind::Encode),
        group("tags.decode", |k| k == TagKind::Decode),
        group("tags.hash", |k| k == TagKind::Hash),
        group("tags.hmac", |k| matches!(k, TagKind::Hmac(_))),
        group("tags.value", |k| k == TagKind::Value),
        MenuOption::separator(),
        MenuOption::new(crate::i18n::text("tags.run"))
            .checked(on)
            .on_press(move |s: &mut App, _| switch(s, !on)),
        preview_item(tool.preview),
    ]
}

pub fn preview_item(preview: fn(&mut App)) -> MenuOption<App> {
    MenuOption::new(crate::i18n::text("tags.preview")).on_press(move |s: &mut App, _| preview(s))
}

fn wrap_item(
    tool: &Tool,
    range: Option<Range<usize>>,
    tag: Tag,
    (apply, current): (&OnText, &decoded::Current),
) -> MenuOption<App> {
    let item = MenuOption::new(label(tag));
    let Some(range) = range else {
        return item.disabled(true);
    };
    let text = Arc::clone(&tool.text);
    let (apply, current) = (Arc::clone(apply), Arc::clone(current));
    let &Tool {
        field,
        on,
        exact_from,
        switch,
        ..
    } = tool;
    item.on_press(move |s: &mut App, act: &mut Act| {
        let (next, written) = wrapped(&text, range.clone(), tag, (on, exact_from));
        if !on {
            switch(s, true);
        }
        act.focus(field);
        write_and_select(s, act, (&apply, &current), next, written, field);
    })
}

/// `text` with `range` of it in `tag`, and what to select then: the whole tag, so that the next
/// one goes round it, or the room for its key. The text's tags run from then on, so while they
/// do not yet (`on`), what only looks like one is written so that it is sent as it stands.
fn wrapped(
    text: &str,
    range: Range<usize>,
    tag: Tag,
    (on, exact_from): (bool, Option<usize>),
) -> (String, Range<usize>) {
    let kept = |part: Range<usize>| match on {
        true => Cow::Borrowed(&text[part]),
        false => escape(&text[part]),
    };
    let (open, close) = tag.written();
    // A body sent as its exact bytes runs no tag, and any change to its text would drop them.
    let exact = exact_from
        .filter(|&at| range.end <= at)
        .unwrap_or(text.len());
    let mut next = kept(0..range.start).into_owned();
    let start = next.len();
    next.push_str(&open);
    let inside = next.len();
    // A value takes the place of the selection.
    if tag.kind != TagKind::Value {
        next.push_str(&kept(range.clone()));
    }
    next.push_str(&close);
    let end = next.len();
    next.push_str(&kept(range.end..exact));
    next.push_str(&text[exact..]);
    let select = match tag.kind {
        // Between the quotes of `('')>`.
        TagKind::Hmac(_) => inside - 3..inside - 3,
        _ => start..end,
    };
    (next, select)
}

/// What a menu calls `tag`, under the group that says what it does.
fn label(tag: Tag) -> String {
    let name = match tag.name {
        "url_encode" | "url_decode" => "URL",
        "url_encode_all" => return crate::i18n::text("tags.name.url_all"),
        "base64_encode" | "base64_decode" => "Base64",
        "base64_url_encode" | "base64_url_decode" => "Base64URL",
        "hex_encode" | "hex_decode" => "Hex",
        "html_encode" | "html_decode" => "HTML",
        "json_encode" | "json_decode" => return crate::i18n::text("tags.name.json"),
        "gzip_compress" | "gzip_decompress" => "Gzip",
        "md5" => "MD5",
        "sha1" | "hmac_sha1" => "SHA-1",
        "sha256" | "hmac_sha256" => "SHA-256",
        "sha384" | "hmac_sha384" => "SHA-384",
        "sha512" | "hmac_sha512" => "SHA-512",
        "timestamp" => return crate::i18n::text("tags.name.timestamp"),
        "timestamp_ms" => return crate::i18n::text("tags.name.timestamp_ms"),
        "uuid" => "UUID",
        "random" => return crate::i18n::text("tags.name.random"),
        name => name,
    };
    name.to_string()
}

/// Which tag stops the request, where it is, and why.
pub fn say(error: &TagError) -> String {
    crate::i18n::format(
        "tags.error.on_line",
        &[
            ("tag", &error.tag),
            ("line", &error.line),
            ("why", &why(error)),
        ],
    )
}

/// [`say`] for a tag whose line in the editor is not known.
pub fn say_in_part(error: &TagError) -> String {
    crate::i18n::format(
        "tags.error.in_part",
        &[("tag", &error.tag), ("why", &why(error))],
    )
}

fn why(error: &TagError) -> String {
    let t = crate::i18n::text;
    match &error.why {
        Why::Unclosed => t("tags.why.unclosed"),
        Why::Unopened => t("tags.why.unopened"),
        Why::Crossed(inner) => crate::i18n::format("tags.why.crossed", &[("inner", inner)]),
        Why::Unknown => t("tags.why.unknown"),
        Why::Malformed => t("tags.why.malformed"),
        Why::NoKey | Why::EmptyKey => t("tags.why.no_key"),
        Why::Key => t("tags.why.key"),
        Why::Form => t("tags.why.form"),
        Why::TooDeep => t("tags.why.too_deep"),
        Why::TooMany => t("tags.why.too_many"),
        Why::TooLarge => t("tags.why.too_large"),
        Why::Handle => t("tags.why.handle"),
        Why::EmptyLine => t("tags.why.empty_line"),
        Why::LineBreak => t("tags.why.line_break"),
        Why::Space => t("tags.why.space"),
        Why::NotText => t("tags.why.not_text"),
        Why::BaseNotText => t("tags.why.base_not_text"),
        Why::Failed(said) => said.clone(),
    }
}

/// What a request's strip says while its tags run.
pub fn on_note(tags: usize) -> Option<String> {
    (tags > 0).then(|| crate::i18n::plural("tags.note.on", tags as f64, &[("n", &tags)]))
}

/// A request as it is sent, laid out for the dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    text: Arc<str>,
    version: u64,
    notes: Vec<String>,
}

impl Shown {
    /// `head` with no blank line after it, and `body`: as text, or as bytes when it is not text.
    /// `varies`: a tag makes another value the next time.
    pub fn of(head: &str, body: &[u8], varies: bool) -> Self {
        let mut text = head.replace("\r\n", "\n");
        text.push_str("\n\n");
        let mut notes = Vec::new();
        let plain = |c: char| !c.is_control() || matches!(c, '\n' | '\r' | '\t');
        match std::str::from_utf8(body) {
            Ok(body) if body.chars().all(plain) => text.push_str(&body.replace("\r\n", "\n")),
            _ => {
                let (lines, cut) = hex_dump(body);
                text.push_str(&lines.join("\n"));
                notes.extend(cut.map(|(shown, total)| {
                    crate::i18n::format("editor.hex_cut", &[("shown", &shown), ("total", &total)])
                }));
            }
        }
        if varies {
            notes.push(crate::i18n::text("tags.preview.varies"));
        }
        let text = ui::text::sanitize_display(text);
        Self {
            version: ui::text_version(&text),
            text: text.into(),
            notes,
        }
    }
}

/// The open dialog: the request as it is sent, or why it cannot be.
#[derive(Debug, PartialEq, Eq)]
pub struct Preview {
    /// The key of its title.
    pub title: &'static str,
    pub shown: Result<Shown, String>,
}

const WIDTH: f32 = 720.0;

/// The dialog, while it is open.
pub fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(preview) = &app.tag_preview else {
        return Vec::new();
    };
    let t = cx.theme();
    let mut dialog = ui::dialog("tag-preview", cx.text(preview.title)).width(WIDTH);
    match &preview.shown {
        Ok(shown) => {
            let most = (cx.size().1 * 0.6).max(ui::Tokens::of(t).control_h * 4.0);
            dialog = dialog.field(
                ui::code_view("tag-preview-text", Arc::clone(&shown.text), shown.version)
                    .max_height(most)
                    .build(cx),
            );
            let later = cx.text("tags.preview.later").to_string();
            for (i, note) in std::iter::once(&later).chain(&shown.notes).enumerate() {
                dialog = dialog.field(
                    ui::text::caption(t, note.clone())
                        .key(format!("tag-preview-note-{i}"))
                        .w_full()
                        .wrap(true)
                        .max_lines(3),
                );
            }
        }
        Err(why) => {
            dialog = dialog.field(form::error(t, "tag-preview-error", why).w_full());
        }
    }
    dialog
        .close_only(cx.text("ui.close"))
        .on_dismiss(|s: &mut App, _| s.tag_preview = None)
        .build(cx)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn tag(name: &str) -> Tag {
        TAGS.into_iter().find(|t| t.name == name).unwrap()
    }

    /// `text` with `what` of it wrapped while the tags are off, and the part left selected.
    fn wrap(text: &str, what: &str, name: &str, exact: Option<usize>) -> (String, String) {
        let at = text.find(what).unwrap();
        let (next, sel) = wrapped(text, at..at + what.len(), tag(name), (false, exact));
        let sel = next[sel].to_string();
        (next, sel)
    }

    #[test]
    fn the_tag_goes_round_the_selection_and_is_selected_for_the_next_one() {
        let (next, sel) = wrap("a=bob&c", "bob", "base64_encode", None);
        assert_eq!(next, "a=<@base64_encode>bob</@base64_encode>&c");
        assert_eq!(sel, "<@base64_encode>bob</@base64_encode>");
        // Once the tags run, what is there is a tag and stays one.
        let at = next.find(&sel).unwrap();
        let (again, _) = wrapped(&next, at..at + sel.len(), tag("url_encode"), (true, None));
        assert_eq!(
            again,
            "a=<@url_encode><@base64_encode>bob</@base64_encode></@url_encode>&c"
        );
        let (next, sel) = wrap("a=bob&c", "bob", "uuid", None);
        assert_eq!((next.as_str(), sel.as_str()), ("a=<@uuid/>&c", "<@uuid/>"));
    }

    #[test]
    fn a_key_is_typed_where_the_caret_is_left() {
        let (next, at) = wrapped("s=x", 2..3, tag("hmac_sha256"), (true, None));
        assert_eq!(next, "s=<@hmac_sha256('')>x</@hmac_sha256>");
        assert!(at.is_empty());
        assert!(next[..at.start].ends_with("('") && next[at.start..].starts_with("')>"));
    }

    #[test]
    fn what_only_looked_like_a_tag_still_goes_out_as_it_stood() {
        let text = "x=<@uuid/>&y=bob\n\n<@uuid/>";
        let (next, _) = wrap(text, "bob", "hex_encode", None);
        let ran = proxy::tags::expand(&[proxy::tags::Piece::Text(&next)], proxy::tags::Place::Body)
            .unwrap();
        assert_eq!(ran.bytes, b"x=<@uuid/>&y=626f62\n\n<@uuid/>");
        // A body sent as other bytes than these is not touched.
        let body = text.rfind('<').unwrap();
        let (next, _) = wrap(text, "bob", "hex_encode", Some(body));
        assert!(next.ends_with("\n\n<@uuid/>"), "{next}");
    }

    #[test]
    fn a_body_that_is_not_text_is_shown_as_bytes() {
        let shown = Shown::of("POST / HTTP/1.1\r\nHost: a", b"\xff\x00a", false);
        assert!(shown.text.starts_with("POST / HTTP/1.1\nHost: a\n\n"));
        assert!(shown.text.contains("ff 00 61"), "{}", shown.text);
        let shown = Shown::of("POST / HTTP/1.1", "é\r\nb".as_bytes(), true);
        assert_eq!(&*shown.text, "POST / HTTP/1.1\n\né\nb");
        assert_eq!(shown.notes.len(), 1);
    }

    #[test]
    fn every_tag_has_its_name_in_the_menu() {
        let named: Vec<(&str, String)> = TAGS.iter().map(|&t| (t.name, label(t))).collect();
        let want = [
            ("url_encode", "URL"),
            ("url_encode_all", "URL, every character"),
            ("base64_encode", "Base64"),
            ("base64_url_encode", "Base64URL"),
            ("hex_encode", "Hex"),
            ("html_encode", "HTML"),
            ("json_encode", "JSON string"),
            ("gzip_compress", "Gzip"),
            ("url_decode", "URL"),
            ("base64_decode", "Base64"),
            ("base64_url_decode", "Base64URL"),
            ("hex_decode", "Hex"),
            ("html_decode", "HTML"),
            ("json_decode", "JSON string"),
            ("gzip_decompress", "Gzip"),
            ("md5", "MD5"),
            ("sha1", "SHA-1"),
            ("sha256", "SHA-256"),
            ("sha384", "SHA-384"),
            ("sha512", "SHA-512"),
            ("hmac_sha1", "SHA-1"),
            ("hmac_sha256", "SHA-256"),
            ("hmac_sha384", "SHA-384"),
            ("hmac_sha512", "SHA-512"),
            ("timestamp", "Time in seconds"),
            ("timestamp_ms", "Time in milliseconds"),
            ("uuid", "UUID"),
            ("random", "Random value"),
        ]
        .map(|(tag, label)| (tag, label.to_string()));
        assert_eq!(named, want);
    }
}
