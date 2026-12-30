//! Find and replace in the focused pane: a bar under the pane's header that searches the
//! pane's own text (a request, a response, a note), steps through what it finds and, in a text
//! the pane lets a person edit, replaces it through the path typing takes.
//!
//! What a pane offers is its [`Target`]s for the section it shows: [`scopes`] names them and
//! [`target`] reads one. A pane (or a section) with none still opens the bar, which then says
//! there is nothing to search there.
//!
//! The regular expression is compiled once per query and options, and the matches are kept
//! for a text until its print (length and hash) changes; the text itself is built once per
//! use, never to lay out the bar.

pub(crate) mod matching;

use std::borrow::Cow;
use std::cell::RefCell;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Range;
use std::rc::Rc;

use weft::kit::{Button, ButtonVariant, InputShell, InputSize, Tone};
use weft::{Act, Align, Builtin, Color, Cx, El, Family, KeyEvent, Role, col, el, row, text_field};

use self::matching::{Finder, Options};
use crate::App;
use crate::panes::editor::field::InField;
use crate::panes::{
    self, Block, Pane, code_review, comparer, dashboard, decoder, history, intercept, intruder,
    notes, repeater, terminal,
};
use ui::{self, Kind, Tokens};

const QUERY: &str = "find-query:input";
const REPLACEMENT: &str = "find-replace:input";

/// A text's length and hash: what tells that it changed.
type Print = (usize, u64);

fn print(text: &str) -> Print {
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    (text.len(), h.finish())
}

type Compiled = Result<Option<Rc<Finder>>, String>;

/// What find keeps between uses so that a frame does not search again.
#[derive(Debug, Default)]
struct Cache {
    /// The finder for a query and its options.
    finder: Option<((String, Options), Compiled)>,
    /// The matches of a finder in a text of a pane's scope.
    matches: Option<(Searched, Rc<[Range<usize>]>)>,
}

/// What matches were found for: a pane, its scope, the query, its options, the text's print.
type Searched = (Pane, usize, String, Options, Print);

/// Find and replace: the pane it is open for, the query and its options.
#[derive(Debug, Default)]
pub struct State {
    /// The pane the bar is open for; `None` while it is closed.
    open: Option<Pane>,
    /// Which of that kind of pane, where a kind has several open.
    instance: u32,
    /// Which of the pane's texts ([`scopes`]) it searches.
    scope: usize,
    query: String,
    replacement: String,
    show_replace: bool,
    options: Options,
    /// The current match, counted from 0, in the text whose print `anchor` holds.
    current: usize,
    /// Where the current match started and the print of the text it was chosen in: once the
    /// text changes, the current match is the first at or after that place.
    anchor: Option<(usize, Print)>,
    /// How many the last Replace all replaced, until the search changes.
    replaced: Option<usize>,
    cache: RefCell<Cache>,
}

impl State {
    /// The bar is open for this pane, and not for another of its kind.
    fn shown_for(&self, block: Block) -> bool {
        self.open == Some(block.kind) && self.instance == block.instance
    }

    /// The finder for the query, compiled once for it and its options.
    fn finder(&self) -> Compiled {
        let mut cache = self.cache.borrow_mut();
        if let Some((key, compiled)) = &cache.finder
            && key.0 == self.query
            && key.1 == self.options
        {
            return compiled.clone();
        }
        let compiled = Finder::new(&self.query, self.options).map(|f| f.map(Rc::new));
        cache.finder = Some(((self.query.clone(), self.options), compiled.clone()));
        compiled
    }

    /// The matches in `text` (scope `scope` of `pane`), found again only when the text, the
    /// query or the options changed.
    fn matches(&self, pane: Pane, scope: usize, text: &str, print: Print) -> MatchesOr {
        let finder = self.finder()?;
        let mut cache = self.cache.borrow_mut();
        if let Some((key, found)) = &cache.matches
            && key.0 == pane
            && key.1 == scope
            && key.2 == self.query
            && key.3 == self.options
            && key.4 == print
        {
            return Ok(Rc::clone(found));
        }
        let found: Rc<[Range<usize>]> = finder.map_or_else(Vec::new, |f| f.matches(text)).into();
        cache.matches = Some((
            (pane, scope, self.query.clone(), self.options, print),
            Rc::clone(&found),
        ));
        Ok(found)
    }
}

type MatchesOr = Result<Rc<[Range<usize>]>, String>;

/// What a pane's text field does with a new text: its `on_change`.
pub type Apply = fn(&mut App, &str);

/// Brings line `n` (from 0) of a shown text into view.
type Reveal = fn(&App, &mut Act, usize);

/// How find may treat a pane's text.
#[derive(Clone, Copy)]
pub enum Access {
    /// Find only: no replace. `reveal` brings a line into view; without it the bar shows the
    /// count but no Previous and Next, which would move nothing.
    ReadOnly { reveal: Option<Reveal> },
    /// Find and replace. `field` is the key of the Weft text field that shows the text and
    /// `apply` what that field's `on_change` does, so a replacement is an edit the pane sees
    /// as it sees typing (its dirty state, its derived views).
    Editable { field: &'static str, apply: Apply },
}

/// A text of a pane that find searches: how it may be treated, and the text, which a shown
/// text builds only when asked.
pub struct Target<'a> {
    access: Access,
    text: Text<'a>,
}

enum Text<'a> {
    Held(&'a str),
    Built(Box<dyn Fn() -> String + 'a>),
}

impl<'a> Target<'a> {
    fn into_text(self) -> Cow<'a, str> {
        match self.text {
            Text::Held(s) => Cow::Borrowed(s),
            Text::Built(build) => Cow::Owned(build()),
        }
    }
}

fn shown<'a>(build: impl Fn() -> String + 'a, reveal: Option<Reveal>) -> Target<'a> {
    Target {
        access: Access::ReadOnly { reveal },
        text: Text::Built(Box::new(build)),
    }
}

fn edited<'a>(text: &'a str, field: &'static str, apply: Apply) -> Target<'a> {
    Target {
        access: Access::Editable { field, apply },
        text: Text::Held(text),
    }
}

/// The open sub-tab of a pane that has sub-tabs.
fn section(app: &App, pane: Pane) -> usize {
    panes::subtabs(app, pane)
        .iter()
        .position(|t| t.active)
        .unwrap_or(0)
}

/// The names of the texts `pane` offers find in the section it shows, as its scope switch
/// shows them; one name (not shown) for one text, none where there is nothing to search.
fn scopes(app: &App, pane: Pane) -> &'static [&'static str] {
    match pane {
        Pane::Repeater | Pane::History => &["shell.find.request", "shell.find.response"],
        Pane::Dashboard if dashboard::logger_chosen(app) => {
            &["shell.find.request", "shell.find.response"]
        }
        Pane::Comparer => &["shell.find.a", "shell.find.b"],
        Pane::Intercept if app.intercept.tab == intercept::Tab::Queue => &["shell.find.message"],
        Pane::Decoder => &["shell.find.input"],
        // Playbook skills; not the Knowledge Base.
        Pane::Notes if section(app, pane) != 0 => &["shell.find.note"],
        Pane::Intruder => match app.intruder.tab {
            intruder::Tab::Positions => &["shell.find.template"],
            intruder::Tab::Results => &["shell.find.request", "shell.find.response"],
            intruder::Tab::Settings => &[],
        },
        Pane::CodeReview if code_review::find_viewer(app) => &["shell.find.file"],
        Pane::Terminal => &["shell.find.output"],
        _ => &[],
    }
}

/// The scope the bar searches in `pane`: the chosen one, or the first where the section
/// shown has fewer.
fn scope_of(app: &App, pane: Pane) -> usize {
    let n = scopes(app, pane).len();
    if app.shell.find.scope < n {
        app.shell.find.scope
    } else {
        0
    }
}

/// Text `scope` of `pane` as it is now; `None` while the section shown has none (no
/// response yet, no file open, another sub-tab).
fn target(app: &App, pane: Pane, scope: usize) -> Option<Target<'_>> {
    if scope >= scopes(app, pane).len() {
        return None;
    }
    let first = scope == 0;
    match pane {
        Pane::Repeater if first => repeater::find_request(app)
            .map(|t| edited(t, "repeater-request-edit:area", repeater::set_text)),
        Pane::Repeater => repeater::view::find_response(app)
            .map(|b| shown(b, Some(repeater::view::find_reveal_response))),
        Pane::Intercept => intercept::queue::find_held(app).map(|t| {
            edited(
                t,
                intercept::queue::find_field(app),
                intercept::queue::find_set_held,
            )
        }),
        Pane::History => history::detail::find_text(app, history::Log::History, first).map(|b| {
            let reveal: Reveal = if first {
                |_, act, line| act.scroll_center_row("history-request-view-lines", line)
            } else {
                |_, act, line| act.scroll_center_row("history-response-view-lines", line)
            };
            shown(b, Some(reveal))
        }),
        Pane::Dashboard => dashboard::find_text(app, first).map(|b| {
            let reveal: Reveal = if first {
                |_, act, line| act.scroll_center_row("dashboard-logger-request-view-lines", line)
            } else {
                |_, act, line| act.scroll_center_row("dashboard-logger-response-view-lines", line)
            };
            shown(b, Some(reveal))
        }),
        Pane::Decoder => Some(match decoder::find_input(app) {
            (t, false) => edited(t, "decoder-input:area", decoder::set_input),
            (t, true) => edited(t, "decoder-jwt-input:area", decoder::set_jwt_input),
        }),
        // The two compared items are shown as a diff, not in a field: count only.
        Pane::Comparer => Some(Target {
            access: Access::ReadOnly { reveal: None },
            text: Text::Held(comparer::find_side(app, first)),
        }),
        Pane::Notes => notes::find_target(app).map(|(t, field, apply)| edited(t, field, apply)),
        Pane::Intruder if app.intruder.tab == intruder::Tab::Positions => Some(edited(
            app.intruder.raw.as_str(),
            "intruder-template-code:input",
            |app, text| {
                app.intruder.raw = text.to_string();
                intruder::recompute_preview(app);
            },
        )),
        Pane::Intruder => intruder::find_text(app, first).map(|b| {
            let reveal: Reveal = if first {
                |_, act, line| act.scroll_center_row("intruder-request-lines", line)
            } else {
                |_, act, line| act.scroll_center_row("intruder-response-lines", line)
            };
            shown(b, Some(reveal))
        }),
        Pane::CodeReview => code_review::find_file(app).map(|b| {
            let reveal: Reveal = |_, act, line| {
                act.scroll_into_view(format!("code-review-file-editor:line:{line}"));
            };
            shown(b, Some(reveal))
        }),
        // The transcript's lines have no keys and it scrolls by itself: nothing to reveal.
        Pane::Terminal => terminal::find_output(app).map(|b| shown(b, Some(terminal::reveal_row))),
        _ => None,
    }
}

/// What the open bar finds: its text (built once), the matches in it or the query's error,
/// and which match is current in it now.
struct Found<'a> {
    access: Access,
    text: Cow<'a, str>,
    print: Print,
    matches: MatchesOr,
    current: usize,
}

fn found(app: &App) -> Option<Found<'_>> {
    let st = &app.shell.find;
    let pane = st.open?;
    let scope = scope_of(app, pane);
    let target = target(app, pane, scope)?;
    let access = target.access;
    let text = target.into_text();
    let print = print(&text);
    let matches = st.matches(pane, scope, &text, print);
    // Held while the text is the one the current match was chosen in.
    let moved = st.anchor.filter(|(_, p)| *p != print).map(|(at, _)| at);
    let current = matches
        .as_ref()
        .map_or(0, |m| matching::resolve(st.current, moved, m));
    Some(Found {
        access,
        text,
        print,
        matches,
        current,
    })
}

impl Found<'_> {
    fn total(&self) -> usize {
        self.matches.as_ref().map_or(0, |m| m.len())
    }

    fn current_match(&self) -> Option<Range<usize>> {
        self.matches.as_ref().ok()?.get(self.current).cloned()
    }

    /// The text changed since the current match was chosen.
    fn moved(&self, st: &State) -> bool {
        st.anchor.is_some_and(|(_, p)| p != self.print)
    }
}

/// Which pane of its kind the bar is open in, where a kind has several open.
pub fn instance(app: &App) -> u32 {
    app.shell.find.instance
}

/// What the open bar found in text `scope` of `pane` (its [`scopes`] order), for the view
/// that shows that text to mark: `None` unless the bar is open on it with a query.
pub fn marks(app: &App, pane: Pane, scope: usize) -> Option<ui::Marks> {
    let st = &app.shell.find;
    if st.open != Some(pane) || st.query.is_empty() || scope_of(app, pane) != scope {
        return None;
    }
    let f = found(app)?;
    let current = f.current;
    let ranges = f.matches.ok()?;
    let current = (current < ranges.len()).then_some(current);
    Some(ui::Marks { ranges, current })
}

/// Open the bar for the focused pane, or close it when it is open.
pub fn toggle(app: &mut App, act: &mut Act) {
    let Some(block) = app.shell.active_tab().map(|t| t.focus) else {
        return;
    };
    let pane = block.kind;
    if app.shell.find.shown_for(block) {
        close(app, act);
        return;
    }
    let st = &mut app.shell.find;
    if st.open.is_some_and(|p| p != pane) {
        st.scope = 0;
    }
    st.open = Some(pane);
    st.instance = block.instance;
    st.current = 0;
    st.anchor = None;
    st.replaced = None;
    act.focus(QUERY);
    act.set_selection(QUERY, 0, st.query.len());
    show_current(app, act);
}

/// Close the bar; the focus goes back to the text it searched when that is a field.
fn close(app: &mut App, act: &mut Act) {
    let access = app
        .shell
        .find
        .open
        .and_then(|pane| target(app, pane, scope_of(app, pane)))
        .map(|t| t.access);
    app.shell.find.open = None;
    match access {
        Some(Access::Editable { field, .. }) => act.focus(field),
        _ => act.blur(),
    }
}

/// Make the current match the one the text has now, then select it in its field, or bring
/// its line into view in a text that is only shown.
fn show_current(app: &mut App, act: &mut Act) {
    let Some((access, current, at, line, total)) = found(app).map(|f| {
        let at = f.current_match();
        let line = at.as_ref().map(|r| f.text[..r.start].matches('\n').count());
        (
            f.access,
            f.current,
            at.map(|r| (InField::of(&f.text, r.clone()), r, f.print)),
            line,
            f.text.len(),
        )
    }) else {
        return;
    };
    let st = &mut app.shell.find;
    st.current = current;
    st.anchor = at.as_ref().map(|(_, r, p)| (r.start, *p));
    let (Some((in_field, r, _)), Some(line)) = (at, line) else {
        return;
    };
    match access {
        Access::Editable { field, .. } => {
            // A match past what a long message's editor shows: the editor takes all of it.
            ui::bounded::reveal(field, total, r.end);
            in_field.select(act, field)
        }
        Access::ReadOnly {
            reveal: Some(reveal),
        } => reveal(app, act, line),
        Access::ReadOnly { reveal: None } => {}
    }
}

/// The search changed: start again from the first match.
fn restart(app: &mut App, act: &mut Act, change: impl FnOnce(&mut State)) {
    let st = &mut app.shell.find;
    change(st);
    st.current = 0;
    st.anchor = None;
    st.replaced = None;
    show_current(app, act);
}

/// Go `delta` matches on; nothing where the text has no line to bring into view.
fn step(app: &mut App, act: &mut Act, delta: isize) {
    let Some((current, total)) = found(app)
        .filter(|f| !matches!(f.access, Access::ReadOnly { reveal: None }))
        .map(|f| (f.current, f.total()))
    else {
        return;
    };
    let st = &mut app.shell.find;
    st.current = matching::step(current, delta, total);
    st.anchor = None;
    st.replaced = None;
    show_current(app, act);
}

/// The open bar's editable text with its finder; `None` when there is nothing to replace in.
fn editable(app: &App) -> Option<(Found<'_>, Apply, Rc<Finder>)> {
    let f = found(app)?;
    let Access::Editable { apply, .. } = f.access else {
        return None;
    };
    let finder = app.shell.find.finder().ok()??;
    Some((f, apply, finder))
}

/// Replace the current match, then go to the first match after what replaced it. When the
/// text changed since the match was selected, select the match it has now instead: Replace
/// never changes a match that is not the selected one.
fn replace_one(app: &mut App, act: &mut Act) {
    let Some((f, apply, finder)) = editable(app) else {
        return;
    };
    if f.moved(&app.shell.find) {
        drop(f);
        show_current(app, act);
        return;
    }
    let Some(at) = f.current_match() else {
        return;
    };
    let Some(next) = finder.replace_one(&f.text, at.clone(), &app.shell.find.replacement) else {
        return;
    };
    // Where what replaced the match ends in the new text.
    let end = at.start + next.len() - (f.text.len() - at.len());
    drop(f);
    apply(app, &next);
    let after = found(app)
        .and_then(|f| f.matches.ok())
        .map_or(0, |m| matching::first_from(&m, end));
    let st = &mut app.shell.find;
    st.current = after;
    st.anchor = None;
    st.replaced = None;
    show_current(app, act);
}

fn replace_all(app: &mut App, act: &mut Act) {
    let Some((f, apply, finder)) = editable(app) else {
        return;
    };
    let (next, count) = finder.replace_all(&f.text, &app.shell.find.replacement);
    drop(f);
    if count > 0 {
        apply(app, &next);
    }
    let st = &mut app.shell.find;
    st.current = 0;
    st.anchor = None;
    st.replaced = Some(count);
    show_current(app, act);
}

/// The size of the bar's fields: the pane body's field height.
fn input_size(tk: &Tokens) -> InputSize {
    if tk.control_h > 34.0 {
        InputSize::Medium
    } else {
        InputSize::Small
    }
}

/// The widest the find field gets.
const QUERY_MAX_W: f32 = 480.0;

/// The bar's height for `pane` this frame: 0 while it is closed for that pane. It reads no
/// text: whether there is one, and the query's error, are enough.
pub fn bar_height(app: &App, cx: &Cx, block: Block) -> f32 {
    let st = &app.shell.find;
    if !st.shown_for(block) {
        return 0.0;
    }
    let pane = block.kind;
    let tk = Tokens::of(cx.theme());
    let h = input_size(&tk).height();
    let rows = if scopes(app, pane).is_empty() {
        h
    } else {
        let access = target(app, pane, scope_of(app, pane)).map(|t| t.access);
        let replace = st.show_replace && matches!(access, Some(Access::Editable { .. }));
        let message = access.is_none() || st.finder().is_err();
        h + if replace { tk.gap + h } else { 0.0 }
            + if message {
                tk.gap + tk.text.caption.line
            } else {
                0.0
            }
    };
    rows + 2.0 * tk.gap + 1.0
}

/// The bar, drawn under `pane`'s header while it is open for that pane.
pub fn bar(app: &App, cx: &Cx, block: Block) -> Option<El<App>> {
    let st = &app.shell.find;
    if !st.shown_for(block) {
        return None;
    }
    let pane = block.kind;
    let t = cx.theme();
    let tk = Tokens::of(t);
    let size = input_size(&tk);
    let close_button = ui::icon_button(
        cx,
        "find-close",
        cx.text("shell.find.close_find"),
        Builtin::Close,
    )
    .on_press(|s: &mut App, a| close(s, a))
    .build(cx);
    let frame = |body: El<App>| {
        col()
            .key("find-bar")
            .role(Role::Search)
            .label(cx.text("shell.find.find_and_replace"))
            .w_full()
            .shrink(0.0)
            .child(body.pad_xy(tk.inset, tk.gap))
            .child(ui::divider(t))
    };
    let names = scopes(app, pane);
    if names.is_empty() {
        return Some(frame(
            row()
                .w_full()
                .h(size.height())
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::text::label(t, cx.text("shell.find.there_is_nothing_to_search"))
                        .key("find-message")
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(close_button),
        ));
    }

    let f = found(app);
    let access = f.as_ref().map(|f| f.access);
    let editable = matches!(access, Some(Access::Editable { .. }));
    // Previous and Next only where they move something.
    let steps = !matches!(access, Some(Access::ReadOnly { reveal: None }));
    let current = f.as_ref().map_or(0, |f| f.current);
    let (total, error) = match f.as_ref().map(|f| &f.matches) {
        Some(Ok(m)) => (m.len(), None),
        Some(Err(e)) => (0, Some(e.clone())),
        None => (0, None),
    };
    let has_text = f.is_some();

    let flag = |key: &str, label: &str, glyph: &str, on: bool, flip: fn(&mut Options)| {
        Button::new(key, glyph)
            .variant(ButtonVariant::Ghost)
            .size(size.action())
            .tone(Tone::Neutral)
            .selected(on)
            .on_press(move |s: &mut App, a| restart(s, a, |st| flip(&mut st.options)))
            .build(cx)
            .label(label)
            .tooltip(label)
    };
    let query = text_field(QUERY)
        .label(cx.text("shell.find.find"))
        .value(&st.query)
        .placeholder(cx.text("shell.find.find"))
        .spellcheck(false)
        .family(Family::Mono)
        .font_size(ui::text::data_size(t))
        .color(t.colors.text_strong)
        .focus_ring(Color::TRANSPARENT)
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .align(Align::Center)
        .on_change(|s: &mut App, a, q: &str| restart(s, a, |st| st.query = q.to_string()))
        .on_key_with(|s: &mut App, a, ev: &KeyEvent| match ev.key.as_str() {
            "Enter" => {
                step(s, a, if ev.mods.shift { -1 } else { 1 });
                true
            }
            "Escape" => {
                close(s, a);
                true
            }
            _ => false,
        });
    let query = InputShell::new()
        .key("find-query")
        .size(size)
        .focused(cx.is_focused(QUERY))
        .invalid(error.is_some())
        .child(query)
        .trailing(flag(
            "find-query:case",
            cx.text("shell.find.match_case"),
            "Aa",
            st.options.case_sensitive,
            |o| o.case_sensitive = !o.case_sensitive,
        ))
        .trailing(flag(
            "find-query:word",
            cx.text("shell.find.whole_word"),
            "ab",
            st.options.whole_word,
            |o| o.whole_word = !o.whole_word,
        ))
        .trailing(flag(
            "find-query:regex",
            cx.text("shell.find.regular_expression"),
            ".*",
            st.options.regex,
            |o| o.regex = !o.regex,
        ))
        .build(cx)
        .grow(1.0)
        .min_w(0.0)
        // As wide as a long query needs; past that the bar's controls stay by it.
        .max_w(QUERY_MAX_W);

    let count_words = match (st.replaced, total) {
        (Some(n), _) => cx.format("shell.find.replaced", &[("n", &n)]),
        _ if st.query.is_empty() || !has_text || error.is_some() => String::new(),
        (None, 0) => cx.text("shell.find.no_results").to_string(),
        (None, n) => cx.format("shell.find.of", &[("current", &(current + 1)), ("n", &n)]),
    };
    let count_w = [
        cx.text("shell.find.no_results"),
        cx.text("shell.find.999_replaced"),
        cx.text("shell.find.999_of_999"),
    ]
    .iter()
    .map(|w| ui::data_w(ui::text::data_size(t), w))
    .fold(0.0, f32::max);
    let count = ui::text::data_muted(t, count_words)
        .key("find-count")
        .live(weft::Live::Polite)
        .text_align(weft::TextAlign::End)
        .w(count_w)
        .shrink(0.0);

    let stepper = |key: &str, label: &str, glyph: Builtin, delta: isize| {
        ui::icon_button(cx, key, label, glyph)
            .disabled(total == 0)
            .on_press(move |s: &mut App, a| step(s, a, delta))
            .build(cx)
    };

    // The disclosure of the replace row: only where the text can be changed.
    let shown_replace = editable && st.show_replace;
    let disclosure = editable.then(|| {
        let (label, glyph) = if shown_replace {
            (cx.text("shell.find.hide_replace"), Builtin::ChevronDown)
        } else {
            (cx.text("shell.find.show_replace"), Builtin::ChevronRight)
        };
        ui::icon_button(cx, "find-toggle-replace", label, glyph)
            .expanded(shown_replace)
            .on_press(|s: &mut App, _| s.shell.find.show_replace = !s.shell.find.show_replace)
            .build(cx)
    });

    let scope_switch = (names.len() > 1).then(|| {
        ui::segmented(
            "find-scope",
            cx.text("shell.find.search_in"),
            names.iter().map(|name| cx.text(name)),
        )
        .selected(Some(scope_of(app, pane)))
        .on_select(|s: &mut App, a, i| restart(s, a, |st| st.scope = i))
        .build(cx)
        .shrink(0.0)
    });

    let find_row = row()
        .key("find-row")
        .w_full()
        .h(size.height())
        .gap(tk.gap)
        .align(Align::Center)
        .children(disclosure)
        .child(query)
        .child(count)
        .children(steps.then(|| {
            stepper(
                "find-prev",
                cx.text("shell.find.previous_match"),
                Builtin::ArrowUp,
                -1,
            )
        }))
        .children(steps.then(|| {
            stepper(
                "find-next",
                cx.text("shell.find.next_match"),
                Builtin::ArrowDown,
                1,
            )
        }))
        .children(scope_switch)
        .child(close_button);

    // What stands under the disclosure in the rows below it, so their fields line up with
    // the query.
    let lead = || editable.then(|| el().w(tk.control_h).shrink(0.0));

    let replace_row = shown_replace.then(|| {
        let field = text_field(REPLACEMENT)
            .label(cx.text("shell.find.replace"))
            .value(&st.replacement)
            .placeholder(if st.options.regex {
                cx.text("shell.find.replace_1_for_group")
            } else {
                cx.text("shell.find.replace")
            })
            .spellcheck(false)
            .family(Family::Mono)
            .font_size(ui::text::data_size(t))
            .color(t.colors.text_strong)
            .focus_ring(Color::TRANSPARENT)
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .align(Align::Center)
            .on_change(|s: &mut App, _, v: &str| s.shell.find.replacement = v.to_string())
            .on_key_with(|s: &mut App, a, ev: &KeyEvent| match ev.key.as_str() {
                "Enter" => {
                    replace_one(s, a);
                    true
                }
                "Escape" => {
                    close(s, a);
                    true
                }
                _ => false,
            });
        let field = InputShell::new()
            .key("find-replace")
            .size(size)
            .focused(cx.is_focused(REPLACEMENT))
            .child(field)
            .build(cx)
            .grow(1.0)
            .min_w(0.0);
        row()
            .key("find-replace-row")
            .w_full()
            .h(size.height())
            .gap(tk.gap)
            .align(Align::Center)
            .children(lead())
            .child(field)
            .child(
                ui::button_row("find-replace-actions")
                    .button(
                        "find-replace-all",
                        cx.text("shell.find.replace_all"),
                        Kind::Quiet,
                        move |b| {
                            b.disabled(total == 0)
                                .on_press(|s: &mut App, a| replace_all(s, a))
                        },
                    )
                    .button(
                        "find-replace-one",
                        cx.text("shell.find.replace"),
                        Kind::Primary,
                        move |b| {
                            b.disabled(total == 0)
                                .on_press(|s: &mut App, a| replace_one(s, a))
                        },
                    )
                    .build(cx),
            )
    });

    let message = match (&error, has_text) {
        (Some(e), _) => Some((
            cx.format("shell.find.invalid_regular_expression", &[("e", &e)]),
            t.colors.danger,
        )),
        (None, false) => Some((
            cx.text("shell.find.there_is_no_text_to").to_string(),
            t.colors.text_muted,
        )),
        (None, true) => None,
    }
    .map(|(words, ink)| {
        row()
            .key("find-message-row")
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .children(lead())
            .child(
                ui::text::caption(t, words.clone())
                    .key("find-message")
                    .role(Role::Alert)
                    .color(ink)
                    .tooltip(words)
                    .grow(1.0)
                    .min_w(0.0),
            )
    });

    Some(frame(
        col()
            .w_full()
            .gap(tk.gap)
            .child(find_row)
            .children(replace_row)
            .children(message),
    ))
}
