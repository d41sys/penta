//! The small dialog: a title, its fields, the primary action at the end and one way out.
//! cURL import, creating or renaming a collection and every prompt are this; there is no
//! second dismiss (no corner close next to Cancel), and Escape or a press outside does what
//! Cancel does.

use std::rc::Rc;

use weft::kit::Dialog;
use weft::{Act, Cx, El, col};

use super::controls::{Kind, button_row};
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
    close_only: Option<String>,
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
        close_only: None,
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

    /// An information dialog: one button, `label` ("Close"), keyed `<key>-dismiss`, drawn as the
    /// primary; it has no Cancel and no other action. It, Escape and a press outside do what
    /// [`SmallDialog::on_dismiss`] says.
    pub fn close_only(mut self, label: impl Into<String>) -> Self {
        self.close_only = Some(label.into());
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
        let primary_kind = if self.danger {
            Kind::Danger
        } else {
            Kind::Primary
        };
        let d = Rc::clone(&dismiss);
        let (label, kind) = match &self.close_only {
            Some(label) => (label.as_str(), Kind::Primary),
            None => ("Cancel", Kind::Quiet),
        };
        let mut actions = button_row(&format!("{}-actions", self.key))
            .at_end()
            .button(&format!("{}-dismiss", self.key), label, kind, {
                move |b| b.on_press(move |s: &mut App, a| d(s, a))
            });
        let primary = self.primary.filter(|_| self.close_only.is_none());
        if let Some((label, press)) = primary {
            let enabled = self.primary_enabled;
            actions = actions.button(
                &format!("{}-primary", self.key),
                &label,
                primary_kind,
                move |b| {
                    b.disabled(!enabled)
                        .on_press(move |s: &mut App, a| press(s, a))
                },
            );
        }
        let body = col()
            .key(format!("{}-fields", self.key))
            .w_full()
            .gap(tk.block)
            .children(self.fields)
            .child(actions.build(cx));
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use crate::App;
    use crate::ui::Parts;
    use crate::ui::testing::{node, window};
    use weft::{Cx, El, col};

    fn info(_: &App, cx: &Cx) -> El<App> {
        let mut root = col().size(800.0, 600.0);
        for e in super::dialog("info", "What is not supported")
            .field(crate::ui::text::body(cx.theme(), "Words."))
            .close_only("Close")
            .on_dismiss(|_, _| {})
            .build(cx)
        {
            root = root.child(e);
        }
        root
    }

    #[test]
    fn an_information_dialog_has_one_close_button_and_no_cancel() {
        let (_dir, mut rt) = window(info, (800.0, 600.0), true, Parts::Lines);
        rt.advance(0.5);
        let close = node(&mut rt, "info-dismiss").expect("the close button");
        assert!(close.to_string().contains("Close"));
        assert!(node(&mut rt, "info-primary").is_none());
        let buttons = node(&mut rt, "info-actions").expect("the row")["children"]
            .as_array()
            .map_or(0, |k| k.iter().filter(|c| c["role"] == "button").count());
        assert_eq!(buttons, 1);
    }
}
