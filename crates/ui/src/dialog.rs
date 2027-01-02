//! The small dialog: a title, its fields, the primary action at the end and one way out.
//! cURL import, creating or renaming a collection and every prompt are this; there is no
//! second dismiss (no corner close next to Cancel), and Escape or a press outside does what
//! Cancel does.

use std::rc::Rc;

use weft::kit::Dialog;
use weft::{Act, Cx, El, col};

use super::controls::{Kind, button_row};
use super::scroll::{FadeScroll, Surface, probe, probed};
use super::tokens::Tokens;

type Press<S> = Rc<dyn Fn(&mut S, &mut Act)>;

/// The width of a small dialog unless told otherwise.
const WIDTH: f32 = 420.0;

/// The height of the window a dialog's fields leave to its title, buttons and edges.
const CHROME: f32 = 200.0;

/// A small dialog being built: see [`dialog`].
pub struct SmallDialog<S> {
    key: String,
    title: String,
    width: f32,
    fields: Vec<El<S>>,
    focus: Option<String>,
    primary: Option<(String, Press<S>)>,
    primary_enabled: bool,
    secondary: Option<(String, Press<S>)>,
    danger: bool,
    dismiss: Option<Press<S>>,
    close_only: Option<(String, Kind)>,
    dismiss_label: Option<String>,
    notice: Option<El<S>>,
    scroll: bool,
}

/// A dialog keyed `key` named `title`; its Cancel is `<key>-dismiss` and its primary action
/// `<key>-primary`.
pub fn dialog<S: 'static>(key: impl Into<String>, title: impl Into<String>) -> SmallDialog<S> {
    SmallDialog {
        key: key.into(),
        title: title.into(),
        width: WIDTH,
        fields: Vec::new(),
        focus: None,
        primary: None,
        primary_enabled: true,
        secondary: None,
        danger: false,
        dismiss: None,
        close_only: None,
        dismiss_label: None,
        notice: None,
        scroll: false,
    }
}

impl<S: 'static> SmallDialog<S> {
    /// Its width, px ([`WIDTH`] by default).
    pub fn width(mut self, px: f32) -> Self {
        self.width = px;
        self
    }

    /// A field or a block of the dialog's body (see [`super::form::field`]).
    pub fn field(mut self, field: El<S>) -> Self {
        self.fields.push(field);
        self
    }

    /// What the dialog says about its last try, between the fields and the buttons: it does not
    /// scroll with the fields, so it is in view wherever they are.
    pub fn notice(mut self, notice: impl Into<Option<El<S>>>) -> Self {
        self.notice = notice.into();
        self
    }

    /// The fields are a scroll view (key `<key>-list`) from the first frame: for a dialog whose
    /// length is the data's. Any other dialog's fields become one as soon as they are taller
    /// than the window allows, so the buttons are always in view.
    pub fn scroll_fields(mut self) -> Self {
        self.scroll = true;
        self
    }

    /// The key that takes the focus when the dialog opens.
    pub fn focus(mut self, key: impl Into<String>) -> Self {
        self.focus = Some(key.into());
        self
    }

    /// The primary action takes the focus when the dialog opens, so Return does it.
    pub fn focus_primary(mut self) -> Self {
        self.focus = Some(format!("{}-primary", self.key));
        self
    }

    /// The primary action, at the end: `label` names what it does ("Create", "Import").
    pub fn primary(
        mut self,
        label: impl Into<String>,
        on_press: impl Fn(&mut S, &mut Act) + 'static,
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

    /// A second action, between Cancel and the primary, keyed `<key>-secondary`: "Don't save"
    /// beside "Save".
    pub fn secondary(
        mut self,
        label: impl Into<String>,
        on_press: impl Fn(&mut S, &mut Act) + 'static,
    ) -> Self {
        self.secondary = Some((label.into(), Rc::new(on_press)));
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
        self.close_only = Some((label.into(), Kind::Primary));
        self
    }

    /// [`SmallDialog::close_only`] with a plain button, for a dialog whose fields hold its one
    /// primary action.
    pub fn close_plain(mut self, label: impl Into<String>) -> Self {
        self.close_only = Some((label.into(), Kind::Quiet));
        self
    }

    /// What the dismiss button reads in place of "Cancel": "Close", when what the dialog did
    /// is done and nothing is left to call off.
    pub fn dismiss_label(mut self, label: impl Into<String>) -> Self {
        self.dismiss_label = Some(label.into());
        self
    }

    /// What Cancel, Escape and a press outside do.
    pub fn on_dismiss(mut self, f: impl Fn(&mut S, &mut Act) + 'static) -> Self {
        self.dismiss = Some(Rc::new(f));
        self
    }

    /// The scrim and the dialog: the two elements go together into the window's overlay.
    pub fn build(self, cx: &Cx) -> Vec<El<S>> {
        let tk = Tokens::of(cx.theme());
        let dismiss = self.dismiss.unwrap_or_else(|| Rc::new(|_, _| {}));
        let primary_kind = if self.danger {
            Kind::Danger
        } else {
            Kind::Primary
        };
        let d = Rc::clone(&dismiss);
        let (label, kind) = match &self.close_only {
            Some((label, kind)) => (label.as_str(), *kind),
            None => (
                self.dismiss_label
                    .as_deref()
                    .unwrap_or_else(|| cx.text("ui.cancel")),
                Kind::Quiet,
            ),
        };
        let mut actions = button_row(&format!("{}-actions", self.key))
            .at_end()
            .button(&format!("{}-dismiss", self.key), label, kind, {
                move |b| b.on_press(move |s: &mut S, a| d(s, a))
            });
        if let Some((label, press)) = self.secondary {
            actions = actions.button(
                &format!("{}-secondary", self.key),
                &label,
                Kind::Quiet,
                move |b| b.on_press(move |s: &mut S, a| press(s, a)),
            );
        }
        let primary = self.primary.filter(|_| self.close_only.is_none());
        if let Some((label, press)) = primary {
            let enabled = self.primary_enabled;
            actions = actions.button(
                &format!("{}-primary", self.key),
                &label,
                primary_kind,
                move |b| {
                    b.disabled(!enabled)
                        .on_press(move |s: &mut S, a| press(s, a))
                },
            );
        }
        let notice_key = format!("{}-notice-probe", self.key);
        let said = self
            .notice
            .is_some()
            .then(|| probed(cx, &notice_key).map_or(tk.control_h, |(_, height)| height + tk.block));
        let room = (cx.size().1 - CHROME - said.unwrap_or_default()).max(tk.control_h);
        let probe_key = format!("{}-probe", self.key);
        let too_tall = probed(cx, &probe_key).is_some_and(|(_, h)| h > room);
        // The probe is in the content, not in the view that scrolls it: it says how tall the
        // fields are, whether they scroll or not.
        let mut fields = col()
            .w_full()
            .shrink(0.0)
            .gap(tk.block)
            .child(probe(&probe_key))
            .children(self.fields);
        if self.scroll || too_tall {
            fields = col().w_full().max_h(room).child(fields).fade_scroll_y(
                cx,
                &format!("{}-list", self.key),
                Surface::Raised,
            );
        }
        let body = col()
            .key(format!("{}-fields", self.key))
            .w_full()
            .gap(tk.block)
            .child(fields)
            .children(self.notice.map(|notice| {
                col()
                    .w_full()
                    .shrink(0.0)
                    .child(probe(&notice_key))
                    .child(notice)
            }))
            .child(actions.build(cx));
        let mut d = Dialog::new(self.key.as_str(), self.title)
            .size(self.width)
            .child(body)
            .on_dismiss(move |s: &mut S, a| dismiss(s, a));
        if let Some(key) = self.focus {
            d = d.initial_focus(key);
        }
        d.build(cx).into()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use crate::Parts;
    use crate::testing::{Demo, window};
    use weft::{Cx, El, col};

    fn info(_: &Demo, cx: &Cx) -> El<Demo> {
        let mut root = col().size(800.0, 600.0);
        for e in super::dialog("info", "What is not supported")
            .field(crate::text::body(cx.theme(), "Words."))
            .close_only("Close")
            .on_dismiss(|_, _| {})
            .build(cx)
        {
            root = root.child(e);
        }
        root
    }

    fn tall(_: &Demo, cx: &Cx) -> El<Demo> {
        let mut root = col().size(900.0, 600.0);
        let mut dialog = super::dialog("tall", "A long form").primary("Save", |_, _| {});
        for i in 0..30 {
            dialog = dialog.field(crate::text::body(cx.theme(), format!("Field {i}")));
        }
        for e in dialog.build(cx) {
            root = root.child(e);
        }
        root
    }

    #[test]
    fn a_dialog_taller_than_the_window_keeps_its_buttons_in_view() {
        let mut rt = window(tall, (900.0, 600.0), true, Parts::Lines);
        for _ in 0..4 {
            rt.advance(0.3);
        }
        let dialog = rt.rect_of("tall").expect("the dialog");
        assert!(
            dialog.y >= 0.0 && dialog.y + dialog.h <= 600.0,
            "{dialog:?}"
        );
        for key in ["tall-dismiss", "tall-primary"] {
            let b = rt.rect_of(key).expect(key);
            assert!(b.y + b.h <= dialog.y + dialog.h, "{key}: {b:?}");
        }
    }

    fn plain(_: &Demo, cx: &Cx) -> El<Demo> {
        let mut root = col().size(800.0, 600.0);
        for e in super::dialog("info", "What is not supported")
            .field(crate::text::body(cx.theme(), "Words."))
            .close_plain("Close")
            .on_dismiss(|_, _| {})
            .build(cx)
        {
            root = root.child(e);
        }
        root
    }

    #[test]
    fn a_plain_close_button_is_not_drawn_as_the_primary() {
        let fill = |view: fn(&Demo, &Cx) -> El<Demo>| {
            let mut rt = window(view, (800.0, 600.0), true, Parts::Lines);
            rt.advance(0.5);
            let at = format!("rect: {:?}", rt.rect_of("info-dismiss").expect("Close"));
            rt.frame()
                .cmds
                .iter()
                .map(|c| format!("{c:?}"))
                .filter(|c| c.starts_with("Rect {") && c.contains(&at))
                .collect::<Vec<_>>()
        };
        let (primary, quiet) = (fill(info), fill(plain));
        assert!(!primary.is_empty() && !quiet.is_empty());
        assert_ne!(primary, quiet);
    }
}
