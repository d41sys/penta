//! Check controls with their words: [`checkbox`], [`switch`] and [`radio_group`].
//!
//! Weft's own `Checkbox`, `Switch` and `RadioButton` set their label in the theme's `md` step,
//! which this app's scale gives to the 15 px title role, so a bare one reads larger than the
//! body text round it. These wrap them: the box is Weft's, the words are [`text::body`] (13 px),
//! and the whole row, box and words, is the target. A pane never builds the Weft ones directly.
//!
//! A row is `control_h` (32 px) high; [`CheckBox::dense`] makes it `chrome_h` (28 px) for a
//! long list of boxes (Table settings).

use std::rc::Rc;

use weft::kit::{Check, Checkbox, RadioGroup, RadioSize, Switch, SwitchSize};
use weft::{Act, Align, Cursor, Cx, El, row};

use super::text;
use super::tokens::Tokens;

type PressFn<S> = Rc<dyn Fn(&mut S, &mut Act)>;
type SwitchFn<S> = Rc<dyn Fn(&mut S, &mut Act, bool)>;

/// The words and hit area round a control that draws only its box.
fn with_words<S: 'static>(
    cx: &Cx,
    key: &str,
    label: &str,
    height: f32,
    disabled: bool,
    control: El<S>,
    press: Option<PressFn<S>>,
) -> El<S> {
    let t = cx.theme();
    let words = text::body(t, label).key(format!("{key}:label")).min_w(0.0);
    let words = if disabled {
        words.color(t.colors.text_muted)
    } else {
        words
    };
    let mut r = row()
        .key(format!("{key}-row"))
        .min_h(height)
        .gap(Tokens::of(t).gap)
        .align(Align::Center)
        .child(control)
        .child(words);
    if !disabled && let Some(press) = press {
        r = r
            .cursor(Cursor::Pointer)
            .on_press_with(move |s: &mut S, a| press(s, a));
    }
    r
}

type CheckFn<S> = Rc<dyn Fn(&mut S, &mut Act, Check)>;

/// A checkbox with its label in the body size, keyed `key` (its row `<key>-row`, its words
/// `<key>:label`).
pub fn checkbox<S: 'static>(key: impl Into<String>, label: impl Into<String>) -> CheckBox<S> {
    CheckBox {
        key: key.into(),
        label: label.into(),
        state: Check::Off,
        disabled: false,
        hidden: false,
        dense: false,
        on_change: None,
    }
}

/// A checkbox being built; see [`checkbox`].
pub struct CheckBox<S> {
    key: String,
    label: String,
    state: Check,
    disabled: bool,
    hidden: bool,
    dense: bool,
    on_change: Option<CheckFn<S>>,
}

impl<S: 'static> CheckBox<S> {
    pub fn state(mut self, state: impl Into<Check>) -> Self {
        self.state = state.into();
        self
    }

    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    /// Only the box shows; the label is its accessible name.
    pub fn hide_label(mut self) -> Self {
        self.hidden = true;
        self
    }

    /// A 28 px row, for a long list of boxes.
    pub fn dense(mut self) -> Self {
        self.dense = true;
        self
    }

    pub fn on_change(mut self, f: impl Fn(&mut S, &mut Act, Check) + 'static) -> Self {
        self.on_change = Some(Rc::new(f));
        self
    }

    pub fn build(self, cx: &Cx) -> El<S> {
        let mut inner = Checkbox::new(self.key.as_str(), self.label.as_str())
            .state(self.state)
            .disabled(self.disabled)
            .hide_label();
        let mut press: Option<PressFn<S>> = None;
        if let Some(f) = self.on_change {
            let next = self.state.toggled();
            let g = Rc::clone(&f);
            inner = inner.on_change(move |s: &mut S, a, c| g(s, a, c));
            press = Some(Rc::new(move |s: &mut S, a: &mut Act| f(s, a, next)));
        }
        let box_el = inner.build(cx);
        if self.hidden {
            return box_el;
        }
        let tk = Tokens::of(cx.theme());
        let height = if self.dense {
            tk.chrome_h
        } else {
            tk.control_h
        };
        with_words(
            cx,
            &self.key,
            &self.label,
            height,
            self.disabled,
            box_el,
            press,
        )
    }
}

/// A switch with its label in the body size, keyed `key`.
pub fn switch<S: 'static>(key: impl Into<String>, label: impl Into<String>) -> SwitchBuilder<S> {
    SwitchBuilder {
        key: key.into(),
        label: label.into(),
        on: false,
        size: SwitchSize::Medium,
        disabled: false,
        hidden: false,
        on_change: None,
    }
}

/// A switch being built; see [`switch`].
pub struct SwitchBuilder<S> {
    key: String,
    label: String,
    on: bool,
    size: SwitchSize,
    disabled: bool,
    hidden: bool,
    on_change: Option<SwitchFn<S>>,
}

impl<S: 'static> SwitchBuilder<S> {
    pub fn on(mut self, on: bool) -> Self {
        self.on = on;
        self
    }

    pub fn size(mut self, size: SwitchSize) -> Self {
        self.size = size;
        self
    }

    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    /// Only the track shows; the label is its accessible name.
    pub fn hide_label(mut self) -> Self {
        self.hidden = true;
        self
    }

    pub fn on_change(mut self, f: impl Fn(&mut S, &mut Act, bool) + 'static) -> Self {
        self.on_change = Some(Rc::new(f));
        self
    }

    pub fn build(self, cx: &Cx) -> El<S> {
        let mut inner = Switch::new(self.key.as_str(), self.label.as_str())
            .on(self.on)
            .size(self.size)
            .disabled(self.disabled)
            .hide_label();
        let mut press: Option<PressFn<S>> = None;
        if let Some(f) = self.on_change {
            let next = !self.on;
            let g = Rc::clone(&f);
            inner = inner.on_change(move |s: &mut S, a, v| g(s, a, v));
            press = Some(Rc::new(move |s: &mut S, a: &mut Act| f(s, a, next)));
        }
        let track = inner.build(cx);
        if self.hidden {
            return track;
        }
        let height = Tokens::of(cx.theme()).control_h;
        with_words(
            cx,
            &self.key,
            &self.label,
            height,
            self.disabled,
            track,
            press,
        )
    }
}

/// A radio group whose words are body size (Weft's small radio: a 14 px dot, the `sm` step).
pub fn radio_group<C: Into<weft::kit::Choice>, S: 'static>(
    key: impl Into<String>,
    label: impl Into<String>,
    choices: impl IntoIterator<Item = C>,
) -> RadioGroup<S> {
    RadioGroup::new(key.into(), label, choices).size(RadioSize::Small)
}
