//! The small dialog: a title, its fields, the primary action at the end and one way out.
//! cURL import, creating or renaming a collection and every prompt are this; there is no
//! second dismiss (no corner close next to Cancel), and Escape or a press outside does what
//! Cancel does.

use std::rc::Rc;

use weft::kit::Dialog;
use weft::{Act, Cx, El, col};

use super::controls::{Kind, button};
use super::layout::dialog_footer;
use super::tokens::Tokens;
use crate::App;

type Press = Rc<dyn Fn(&mut App, &mut Act)>;

/// The width of a small dialog unless told otherwise.
const WIDTH: f32 = 420.0;

/// A small dialog being built: see [`dialog`].
pub struct SmallDialog {
    key: String,
    title: String,
    width: f32,
    fields: Vec<El<App>>,
    focus: Option<String>,
    primary: Option<(String, Press)>,
    primary_enabled: bool,
    danger: bool,
    dismiss: Option<Press>,
}

/// A dialog keyed `key` named `title`; its Cancel is `<key>-dismiss` and its primary action
/// `<key>-primary`.
pub fn dialog(key: impl Into<String>, title: impl Into<String>) -> SmallDialog {
    SmallDialog {
        key: key.into(),
        title: title.into(),
        width: WIDTH,
        fields: Vec::new(),
        focus: None,
        primary: None,
        primary_enabled: true,
        danger: false,
        dismiss: None,
    }
}

impl SmallDialog {
    /// Its width, px ([`WIDTH`] by default).
    pub fn width(mut self, px: f32) -> Self {
        self.width = px;
        self
    }

    /// A field or a block of the dialog's body (see [`super::form::field`]).
    pub fn field(mut self, field: El<App>) -> Self {
        self.fields.push(field);
        self
    }

    /// The key that takes the focus when the dialog opens.
    pub fn focus(mut self, key: impl Into<String>) -> Self {
        self.focus = Some(key.into());
        self
    }

    /// The primary action, at the end: `label` names what it does ("Create", "Import").
    pub fn primary(
        mut self,
        label: impl Into<String>,
        on_press: impl Fn(&mut App, &mut Act) + 'static,
    ) -> Self {
        self.primary = Some((label.into(), Rc::new(on_press)));
        self
    }

    /// Whether the primary action can be pressed (true by default): off, it is drawn disabled
    /// until what the dialog asks for (a parsed cURL, a name) is there.
    pub fn primary_enabled(mut self, on: bool) -> Self {
        self.primary_enabled = on;
        self
    }

    /// The primary action deletes or clears: it is drawn as a danger button (same key).
    pub fn danger(mut self, on: bool) -> Self {
        self.danger = on;
        self
    }

    /// What Cancel, Escape and a press outside do.
    pub fn on_dismiss(mut self, f: impl Fn(&mut App, &mut Act) + 'static) -> Self {
        self.dismiss = Some(Rc::new(f));
        self
    }

    /// The scrim and the dialog: the two elements go together into the window's overlay.
    pub fn build(self, cx: &Cx) -> Vec<El<App>> {
        let tk = Tokens::of(cx.theme());
        let dismiss = self.dismiss.unwrap_or_else(|| Rc::new(|_, _| {}));
        let mut actions = vec![
            button(cx, &format!("{}-dismiss", self.key), "Cancel", Kind::Quiet)
                .on_press({
                    let d = Rc::clone(&dismiss);
                    move |s: &mut App, a| d(s, a)
                })
                .build(cx),
        ];
        let kind = if self.danger {
            Kind::Danger
        } else {
            Kind::Primary
        };
        if let Some((label, press)) = self.primary {
            actions.push(
                button(cx, &format!("{}-primary", self.key), &label, kind)
                    .disabled(!self.primary_enabled)
                    .on_press(move |s: &mut App, a| press(s, a))
                    .build(cx),
            );
        }
        let body = col()
            .key(format!("{}-fields", self.key))
            .w_full()
            .gap(tk.block)
            .children(self.fields)
            .child(dialog_footer(cx, actions));
        let mut d = Dialog::new(self.key.as_str(), self.title)
            .size(self.width)
            .child(body)
            .on_dismiss(move |s: &mut App, a| dismiss(s, a));
        if let Some(key) = self.focus {
            d = d.initial_focus(key);
        }
        d.build(cx).into()
    }
}
