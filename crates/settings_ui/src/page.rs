//! What a Settings section is made of: groups of rows. A row is its name, the words that find it
//! (its help and a few more) and its element, so the search filters the rows of every section
//! from the same strings the row shows.

use weft::{Act, Cx, Edges, El, col};

use ui::{self, Kind, Size, Tokens, UiState, form, space, text};

/// One setting: shown as a [`form`] row, found by its name and words.
pub struct Row<S> {
    label: String,
    words: String,
    el: El<S>,
}

impl<S: 'static> Row<S> {
    /// A single-line control at the end of the row; stacked under the words in a compact
    /// section ([`form::row`]).
    pub fn auto(
        cx: &Cx,
        size: Size,
        key: &str,
        label: &str,
        help: impl AsRef<str>,
        control: El<S>,
    ) -> Row<S> {
        let help = help.as_ref();
        Row {
            label: label.to_string(),
            words: help.to_string(),
            el: form::row(cx, key, size, label, help, control),
        }
    }

    /// A short control (a switch, a select) that stays beside its words at every width.
    pub fn inline(
        cx: &Cx,
        key: &str,
        label: &str,
        help: impl AsRef<str>,
        control: El<S>,
    ) -> Row<S> {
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
        control: El<S>,
    ) -> Row<S> {
        let help = help.as_ref();
        Row {
            label: label.to_string(),
            words: help.to_string(),
            el: form::stacked(cx, key, label, help, control),
        }
    }

    /// Why its setting is refused or does nothing, under the row ([`form::error`]).
    pub fn error(mut self, cx: &Cx, error: Option<El<S>>) -> Row<S> {
        if let Some(error) = error {
            self.el = col()
                .w_full()
                .child(self.el)
                .child(error.w_full())
                .pad_edges(Edges {
                    bottom: Tokens::of(cx.theme()).block,
                    ..Edges::default()
                });
        }
        self
    }

    /// More words the search finds this row by.
    pub fn also(mut self, words: &str) -> Row<S> {
        self.words.push(' ');
        self.words.push_str(words);
        self
    }

    fn found_by(&self, terms: &[String], section_words: &str) -> bool {
        let hay = format!("{} {} {}", self.label, self.words, section_words).to_lowercase();
        terms.iter().all(|t| hay.contains(t.as_str()))
    }
}

/// A titled group of rows with notes under it.
pub struct Group<S> {
    title: String,
    rows: Vec<Row<S>>,
    notes: Vec<String>,
}

impl<S: 'static> Group<S> {
    pub fn new(title: impl Into<String>, rows: Vec<Row<S>>) -> Group<S> {
        Group {
            title: title.into(),
            rows,
            notes: Vec::new(),
        }
    }

    pub fn notes<N: Into<String>>(mut self, notes: impl IntoIterator<Item = N>) -> Group<S> {
        self.notes = notes.into_iter().map(Into::into).collect();
        self
    }
}

/// The words of a search query, lower case.
pub fn terms(query: &str) -> Vec<String> {
    query.split_whitespace().map(str::to_lowercase).collect()
}

/// The rows the search finds: each group keeps the rows whose name or words hold every term,
/// or all of them when its title does. `section_words` are hidden words of the section the
/// groups belong to ("shortcut" for Keyboard): every row is found by them, never shown.
pub fn filtered<S: 'static>(
    groups: Vec<Group<S>>,
    terms: &[String],
    section_words: &str,
) -> Vec<Group<S>> {
    if terms.is_empty() {
        return groups;
    }
    groups
        .into_iter()
        .filter_map(|mut g| {
            let title = g.title.to_lowercase();
            if !terms.iter().all(|t| title.contains(t.as_str())) {
                g.rows.retain(|r| r.found_by(terms, section_words));
            }
            (!g.rows.is_empty()).then_some(g)
        })
        .collect()
}

pub fn count<S: 'static>(groups: &[Group<S>]) -> usize {
    groups.iter().map(|g| g.rows.len()).sum()
}

/// The groups one under the other, group `i` keyed `<key>-<i>`.
pub fn view<S: 'static>(cx: &Cx, key: &str, groups: Vec<Group<S>>) -> El<S> {
    let out = groups.into_iter().enumerate().map(|(i, g)| {
        form::section_notes(
            cx,
            &format!("{key}-{i}"),
            &g.title,
            None,
            g.rows.into_iter().map(|r| r.el),
            g.notes.iter().map(String::as_str),
        )
    });
    form::sections(key, out)
}

/// A setting's key stem, name and help.
#[derive(Clone, Copy)]
pub struct Named<'a> {
    pub base: &'a str,
    pub label: &'a str,
    pub help: &'a str,
}

/// A segmented choice as a row: `choices` as the segments, `now` chosen, `set` called with the
/// pick. Its control is keyed `settings-<base>` and its segments `settings-<base>:<i>`.
pub fn choice<S: UiState, T: Copy + PartialEq + 'static>(
    state: &S,
    cx: &Cx,
    size: Size,
    name: Named,
    choices: &[(T, &str)],
    now: T,
    set: impl Fn(&mut S, &mut Act, T) + 'static,
) -> Row<S> {
    let Named { base, label, help } = name;
    let key = format!("settings-{base}");
    let values: Vec<T> = choices.iter().map(|(v, _)| *v).collect();
    let open = state.open_overflow() == Some(key.as_str());
    let menu = key.clone();
    let control = ui::segmented(&key, label, choices.iter().map(|(_, l)| *l))
        .selected(values.iter().position(|v| *v == now))
        .fold(folds_at(cx, size, choices), open, move |s: &mut S, o| {
            s.set_open_overflow(o.then(|| menu.clone()))
        })
        .on_select(move |s: &mut S, a, i| {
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

/// What the segments of a narrow page have room for.
const NARROW_SEGMENTS_W: f32 = 320.0;

/// The size a choice folds by: `size`, unless its segments fit a narrow page too.
fn folds_at<T>(cx: &Cx, size: Size, choices: &[(T, &str)]) -> Size {
    let text = Tokens::of(cx.theme()).text.label.size;
    let w: f32 = choices
        .iter()
        .map(|(_, l)| ui::text_w(text, l) + 4.0 * ui::space::SM)
        .sum();
    if w <= NARROW_SEGMENTS_W {
        Size::Regular
    } else {
        size
    }
}

/// A switch as a row, keyed `settings-<base>` (its row `settings-row-<base>`).
pub fn switch<S: 'static>(
    cx: &Cx,
    base: &str,
    label: &str,
    help: &str,
    on: bool,
    set: impl Fn(&mut S, &mut Act, bool) + 'static,
) -> Row<S> {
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
pub struct Stepper<'a> {
    pub base: &'a str,
    pub shown: String,
    pub can_down: bool,
    pub can_up: bool,
    pub is_default: bool,
}

impl Stepper<'_> {
    pub fn build<S: 'static>(
        self,
        cx: &Cx,
        down: impl Fn(&mut S, &mut Act) + 'static,
        up: impl Fn(&mut S, &mut Act) + 'static,
        default: impl Fn(&mut S, &mut Act) + 'static,
    ) -> El<S> {
        let t = cx.theme();
        let b = self.base;
        ui::controls(
            cx,
            [
                ui::button(
                    cx,
                    &format!("settings-{b}-default"),
                    cx.text("settings.stepper.default"),
                    Kind::Ghost,
                )
                .disabled(self.is_default)
                .on_press(default)
                .build(cx),
                ui::icon_button(
                    cx,
                    &format!("settings-{b}-down"),
                    cx.text("settings.stepper.smaller"),
                    weft::Builtin::Minus,
                )
                .disabled(!self.can_down)
                .on_press(down)
                .build(cx),
                text::figure(t, self.shown)
                    .key(format!("settings-{b}-value"))
                    .color(t.colors.text_strong)
                    .w(space::XXL * 2.0 + space::LG)
                    .text_align(weft::TextAlign::Center),
                ui::icon_button(
                    cx,
                    &format!("settings-{b}-up"),
                    cx.text("settings.stepper.larger"),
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
/// end. Keyed `settings-actions`.
pub fn footer<S: 'static>(cx: &Cx, status: El<S>, actions: Vec<El<S>>) -> El<S> {
    ui::action_bar(
        cx,
        "settings-actions",
        [status.min_w(0.0).shrink(1.0)],
        actions,
    )
}

pub fn status_text<S: 'static>(cx: &Cx, key: &str, words: String) -> El<S> {
    text::data_muted(cx.theme(), words.clone())
        .key(key)
        .tooltip(words)
}

/// A row of controls that moves to a second line when the first is full.
pub fn controls<S: 'static>(cx: &Cx) -> El<S> {
    weft::wrap_row()
        .w_full()
        .gap(Tokens::of(cx.theme()).gap)
        .align(weft::Align::Center)
}

/// Moves `v` one `by` up or down, staying inside `range`; a `v` outside it is first brought in,
/// and no step can overflow.
pub fn nudge<T>(v: &mut T, up: bool, by: T, range: (T, T))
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
