//! What a Settings section is made of: groups of rows. A row is its name, the words that find it
//! (its help and a few more) and its element, so the search filters the rows of every section
//! from the same strings the row shows.

use weft::{Act, Cx, El};

use crate::App;
use crate::ui::{self, Kind, Size, Tokens, form, space, text};

/// One setting: shown as a [`form`] row, found by its name and words.
pub(super) struct Row {
    label: String,
    words: String,
    el: El<App>,
}

impl Row {
    /// A single-line control at the end of the row; stacked under the words in a compact
    /// section ([`form::row`]).
    pub fn auto(
        cx: &Cx,
        size: Size,
        key: &str,
        label: &str,
        help: impl AsRef<str>,
        control: El<App>,
    ) -> Row {
        let help = help.as_ref();
        Row {
            label: label.to_string(),
            words: help.to_string(),
            el: form::row(cx, key, size, label, help, control),
        }
    }

    /// A short control (a switch, a select) that stays beside its words at every width.
    pub fn inline(cx: &Cx, key: &str, label: &str, help: impl AsRef<str>, control: El<App>) -> Row {
        let help = help.as_ref();
        Row {
            label: label.to_string(),
            words: help.to_string(),
            el: form::inline(cx, key, label, help, control),
        }
    }

    /// A wide control under the words ([`form::stacked`]).
    pub fn stacked(
        cx: &Cx,
        key: &str,
        label: &str,
        help: impl AsRef<str>,
        control: El<App>,
    ) -> Row {
        let help = help.as_ref();
        Row {
            label: label.to_string(),
            words: help.to_string(),
            el: form::stacked(cx, key, label, help, control),
        }
    }

    /// More words the search finds this row by.
    pub fn also(mut self, words: &str) -> Row {
        self.words.push(' ');
        self.words.push_str(words);
        self
    }

    fn found_by(&self, terms: &[String]) -> bool {
        let hay = format!("{} {}", self.label, self.words).to_lowercase();
        terms.iter().all(|t| hay.contains(t.as_str()))
    }
}

/// A titled group of rows with notes under it.
pub(super) struct Group {
    title: &'static str,
    rows: Vec<Row>,
    notes: Vec<String>,
}

impl Group {
    pub fn new(title: &'static str, rows: Vec<Row>) -> Group {
        Group {
            title,
            rows,
            notes: Vec::new(),
        }
    }

    pub fn notes<S: Into<String>>(mut self, notes: impl IntoIterator<Item = S>) -> Group {
        self.notes = notes.into_iter().map(Into::into).collect();
        self
    }
}

/// The words of a search query, lower case.
pub(super) fn terms(query: &str) -> Vec<String> {
    query.split_whitespace().map(str::to_lowercase).collect()
}

/// The rows the search finds: each group keeps the rows whose name or words hold every term,
/// or all of them when its title does.
pub(super) fn filtered(groups: Vec<Group>, terms: &[String]) -> Vec<Group> {
    if terms.is_empty() {
        return groups;
    }
    groups
        .into_iter()
        .filter_map(|mut g| {
            let title = g.title.to_lowercase();
            if !terms.iter().all(|t| title.contains(t.as_str())) {
                g.rows.retain(|r| r.found_by(terms));
            }
            (!g.rows.is_empty()).then_some(g)
        })
        .collect()
}

pub(super) fn count(groups: &[Group]) -> usize {
    groups.iter().map(|g| g.rows.len()).sum()
}

/// The groups one under the other, group `i` keyed `<key>-<i>`.
pub(super) fn view(cx: &Cx, key: &str, groups: Vec<Group>) -> El<App> {
    form::sections(
        key,
        groups.into_iter().enumerate().map(|(i, g)| {
            form::section_notes(
                cx,
                &format!("{key}-{i}"),
                g.title,
                None,
                g.rows.into_iter().map(|r| r.el),
                g.notes.iter().map(String::as_str),
            )
        }),
    )
}

/// A setting's key stem, name and help.
#[derive(Clone, Copy)]
pub(super) struct Named<'a> {
    pub base: &'a str,
    pub label: &'a str,
    pub help: &'a str,
}

/// A segmented choice as a row: `choices` as the segments, `now` chosen, `set` called with the
/// pick. Its control is keyed `settings-<base>` and its segments `settings-<base>:<i>`.
pub(super) fn choice<T: Copy + PartialEq + 'static>(
    app: &App,
    cx: &Cx,
    size: Size,
    name: Named,
    choices: &[(T, &'static str)],
    now: T,
    set: impl Fn(&mut App, &mut Act, T) + 'static,
) -> Row {
    let Named { base, label, help } = name;
    let key = format!("settings-{base}");
    let values: Vec<T> = choices.iter().map(|(v, _)| *v).collect();
    let open = app.shell.overflow.as_deref() == Some(key.as_str());
    let menu = key.clone();
    let control = ui::segmented(&key, label, choices.iter().map(|(_, l)| *l))
        .selected(values.iter().position(|v| *v == now))
        .fold(size, open, move |s, o| {
            s.shell.overflow = o.then(|| menu.clone())
        })
        .on_select(move |s: &mut App, a, i| {
            if let Some(&v) = values.get(i) {
                set(s, a, v);
            }
        })
        .build(cx);
    Row::auto(
        cx,
        size,
        &format!("settings-row-{base}"),
        label,
        help,
        control,
    )
}

/// A switch as a row, keyed `settings-<base>` (its row `settings-row-<base>`).
pub(super) fn switch(
    cx: &Cx,
    base: &str,
    label: &str,
    help: &str,
    on: bool,
    set: impl Fn(&mut App, &mut Act, bool) + 'static,
) -> Row {
    let control = ui::switch(format!("settings-{base}"), label)
        .hide_label()
        .on(on)
        .on_change(set)
        .build(cx);
    Row::inline(cx, &format!("settings-row-{base}"), label, help, control)
}

/// What a stepper does: a value shown between a minus and a plus button, and a Default button
/// while the value is not the default. The value is keyed `settings-<base>-value`, the buttons
/// `settings-<base>-down`, `-up` and `-default`.
pub(super) struct Stepper<'a> {
    pub base: &'a str,
    pub shown: String,
    pub can_down: bool,
    pub can_up: bool,
    pub is_default: bool,
}

impl Stepper<'_> {
    pub fn build(
        self,
        cx: &Cx,
        down: impl Fn(&mut App, &mut Act) + 'static,
        up: impl Fn(&mut App, &mut Act) + 'static,
        default: impl Fn(&mut App, &mut Act) + 'static,
    ) -> El<App> {
        let t = cx.theme();
        let b = self.base;
        ui::controls(
            cx,
            [
                ui::button(cx, &format!("settings-{b}-default"), "Default", Kind::Ghost)
                    .disabled(self.is_default)
                    .on_press(default)
                    .build(cx),
                ui::icon_button(
                    cx,
                    &format!("settings-{b}-down"),
                    "Smaller",
                    weft::Builtin::Minus,
                )
                .disabled(!self.can_down)
                .on_press(down)
                .build(cx),
                text::figure(t, self.shown)
                    .key(format!("settings-{b}-value"))
                    .color(t.colors.text_strong)
                    .w(space::XXL * 2.0 + space::LG),
                ui::icon_button(
                    cx,
                    &format!("settings-{b}-up"),
                    "Larger",
                    weft::Builtin::Plus,
                )
                .disabled(!self.can_up)
                .on_press(up)
                .build(cx),
            ],
        )
    }
}

/// A section's action bar, pinned under its rows: a status at the start, the actions at the
/// end, inset like the head. Keyed `settings-actions`.
pub(super) fn footer(cx: &Cx, status: El<App>, actions: Vec<El<App>>) -> El<App> {
    let tk = Tokens::of(cx.theme());
    weft::row()
        .key("settings-actions")
        .w_full()
        .shrink(0.0)
        .pad(tk.inset)
        .gap(tk.gap)
        .align(weft::Align::Center)
        .child(status.min_w(0.0).shrink(1.0))
        .child(weft::el().grow(1.0))
        .children(actions)
}

pub(super) fn status_text(cx: &Cx, key: &str, words: String) -> El<App> {
    text::data_muted(cx.theme(), words.clone())
        .key(key)
        .tooltip(words)
}

/// A row of controls that moves to a second line when the first is full.
pub(super) fn controls(cx: &Cx) -> El<App> {
    weft::wrap_row()
        .w_full()
        .gap(Tokens::of(cx.theme()).gap)
        .align(weft::Align::Center)
}

/// Moves `v` one `by` up or down, staying inside `range`; a `v` outside it is first brought in,
/// and no step can overflow.
pub(super) fn nudge<T>(v: &mut T, up: bool, by: T, range: (T, T))
where
    T: Copy + Ord + std::ops::Add<Output = T> + std::ops::Sub<Output = T>,
{
    let at = (*v).clamp(range.0, range.1);
    *v = if up {
        if range.1 - at <= by { range.1 } else { at + by }
    } else if at - range.0 <= by {
        range.0
    } else {
        at - by
    };
}
