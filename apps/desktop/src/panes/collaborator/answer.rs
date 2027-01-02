//! What this computer's HTTP listener answers a payload with: the dialog that sets it. A
//! callback server answers its payloads itself.

use domain::HeaderList;
use proxy::{Answer, AnswerError, MAX_ANSWER_HEADERS, MAX_REDIRECT_STEPS, Redirect};
use weft::kit::Tone;
use weft::{Cx, El, Strings, row};

use super::{CollaboratorIdentifierRow, poll, shown};
use crate::App;
use ui::{self, Kind, Tokens, form, space};

pub(super) struct Form {
    payload: String,
    status: String,
    to: String,
    steps: String,
    headers: String,
    body: String,
    /// An answer is saved for the payload.
    saved: bool,
    error: Option<String>,
}

/// The answer in one line: its status, and where it leads.
pub(super) fn summary(answer: &Answer) -> String {
    match &answer.redirect {
        Some(redirect) => format!("{} → {}", answer.status, shown(&redirect.to)),
        None => answer.status.to_string(),
    }
}

/// The payload part's way to the dialog.
pub(super) fn button(cx: &Cx, payload: &CollaboratorIdentifierRow) -> El<App> {
    let ours = payload.server.is_empty();
    let id = payload.identifier.clone();
    ui::button(
        cx,
        "collaborator-answer",
        cx.text("collaborator.answer.set"),
        Kind::Quiet,
    )
    .disabled(!ours)
    .on_press(move |app: &mut App, _| open(app, &id))
    .build(cx)
    .shrink(0.0)
    .tooltip(cx.text(if ours {
        "collaborator.answer.tip"
    } else {
        "collaborator.answer.not_ours"
    }))
}

pub(super) fn open(app: &mut App, id: &str) {
    let saved = app.collaborator.snapshot.as_ref().and_then(|snapshot| {
        snapshot
            .identifiers
            .iter()
            .find(|payload| payload.identifier == id)?
            .answer
            .clone()
    });
    let answer = saved.clone().unwrap_or(Answer {
        status: 200,
        headers: HeaderList::default(),
        body: String::new(),
        redirect: None,
    });
    let (to, steps) = answer
        .redirect
        .map_or((String::new(), 0), |redirect| (redirect.to, redirect.steps));
    app.collaborator.answer = Some(Form {
        payload: id.to_string(),
        status: answer.status.to_string(),
        to,
        steps: steps.to_string(),
        headers: answer
            .headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}"))
            .collect::<Vec<_>>()
            .join("\n"),
        body: answer.body,
        saved: saved.is_some(),
        error: None,
    });
}

impl Form {
    /// The answer as written, or why it is none.
    fn read(&self, words: &Strings) -> Result<Answer, String> {
        let plain = |key| words.get(key).to_string();
        let not_sendable =
            |name: &str| words.format("collaborator.answer.error.header", &[("name", &name)]);
        let status = self
            .status
            .trim()
            .parse()
            .map_err(|_| plain("collaborator.answer.error.status"))?;
        let mut headers = HeaderList::default();
        for line in self.headers.lines().filter(|line| !line.trim().is_empty()) {
            let (name, value) = line.split_once(':').ok_or_else(|| not_sendable(line))?;
            headers.push(name.trim(), value.trim());
        }
        let steps = || {
            words.format(
                "collaborator.answer.error.steps",
                &[("n", &MAX_REDIRECT_STEPS)],
            )
        };
        let to = self.to.trim();
        let redirect = if to.is_empty() {
            None
        } else {
            Some(Redirect {
                to: to.to_string(),
                steps: match self.steps.trim() {
                    "" => 0,
                    typed => typed.parse().map_err(|_| steps())?,
                },
            })
        };
        let answer = Answer {
            status,
            headers,
            body: self.body.clone(),
            redirect,
        };
        answer.check().map_err(|e| match e {
            AnswerError::Status => plain("collaborator.answer.error.status"),
            AnswerError::RedirectStatus => plain("collaborator.answer.error.redirect_status"),
            AnswerError::Target => plain("collaborator.answer.error.target"),
            AnswerError::Steps => steps(),
            AnswerError::Header(name) => not_sendable(&name),
            AnswerError::TooManyHeaders => words.format(
                "collaborator.answer.error.headers",
                &[("n", &MAX_ANSWER_HEADERS)],
            ),
            AnswerError::Body => plain("collaborator.answer.error.body"),
            AnswerError::Store(why) => why,
        })?;
        Ok(answer)
    }
}

/// Save `answer` for the payload of the dialog; `None` goes back to the plain page.
fn save(app: &mut App, answer: Option<Answer>) {
    let (Some(form), Some(host)) = (&app.collaborator.answer, &app.host) else {
        return;
    };
    let (id, store) = (form.payload.clone(), host.store.clone());
    let set = answer.is_some();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || proxy::set_answer(&store, &id, answer))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())
        },
        move |app, _, saved| match saved {
            Ok(()) => {
                app.collaborator.answer = None;
                app.toast(
                    Tone::Success,
                    app.text(if set {
                        "collaborator.toast.answer_set"
                    } else {
                        "collaborator.toast.answer_reset"
                    }),
                );
                poll(app, false, false);
            }
            Err(e) => {
                if let Some(form) = &mut app.collaborator.answer {
                    form.error = Some(e);
                }
            }
        },
    );
}

fn submit(app: &mut App) {
    let Some(form) = &app.collaborator.answer else {
        return;
    };
    match form.read(&crate::i18n::words()) {
        Ok(answer) => save(app, Some(answer)),
        Err(why) => {
            if let Some(form) = &mut app.collaborator.answer {
                form.error = Some(why);
            }
        }
    }
}

fn edit(app: &mut App, set: impl FnOnce(&mut Form)) {
    if let Some(form) = &mut app.collaborator.answer {
        set(form);
        form.error = None;
    }
}

/// A labelled one-line field of the dialog.
fn line(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    hint: &str,
    set: fn(&mut Form, String),
) -> El<App> {
    form::field(
        cx,
        &format!("{key}-field"),
        label,
        ui::field(cx, key, label, value)
            .placeholder(hint)
            .on_change(move |app: &mut App, _, v| edit(app, |form| set(form, v)))
            .on_submit(|app: &mut App, _| submit(app))
            .build(cx)
            .w_full(),
    )
}

fn area(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    hint: &str,
    set: fn(&mut Form, String),
) -> El<App> {
    form::field(
        cx,
        &format!("{key}-field"),
        label,
        ui::text_area(key, label, value)
            .placeholder(hint)
            .mono()
            .on_change(move |app: &mut App, _, v: String| edit(app, |form| set(form, v)))
            .build(cx),
    )
}

pub(super) fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let Some(f) = &app.collaborator.answer else {
        return Vec::new();
    };
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut dialog = ui::dialog(
        "collaborator-answer-dialog",
        cx.text("collaborator.answer.title"),
    )
    .width(520.0)
    .field(
        row()
            .w_full()
            .gap(tk.gap)
            .child(
                line(
                    cx,
                    "collaborator-answer-status",
                    "Status",
                    &f.status,
                    "200",
                    |form, v| form.status = v,
                )
                .w(space::XXL * 3.0),
            )
            .child(
                line(
                    cx,
                    "collaborator-answer-to",
                    cx.text("collaborator.answer.to"),
                    &f.to,
                    "http://169.254.169.254/",
                    |form, v| {
                        // A redirect with the status of a page would not be one.
                        if !v.trim().is_empty() && form.to.trim().is_empty() && form.status == "200"
                        {
                            form.status = "302".to_string();
                        }
                        form.to = v;
                    },
                )
                .w(0.0)
                .grow(1.0),
            ),
    );
    if !f.to.trim().is_empty() {
        dialog = dialog.field(form::helped(
            cx,
            "collaborator-answer-steps-field",
            cx.text("collaborator.answer.steps"),
            cx.text("collaborator.answer.steps_help"),
            ui::field(
                cx,
                "collaborator-answer-steps",
                cx.text("collaborator.answer.steps"),
                &f.steps,
            )
            .placeholder("0")
            .on_change(|app: &mut App, _, v| edit(app, |form| form.steps = v))
            .on_submit(|app: &mut App, _| submit(app))
            .build(cx)
            .w(space::XXL * 3.0),
        ));
    }
    dialog = dialog
        .field(area(
            cx,
            "collaborator-answer-headers",
            "Headers",
            &f.headers,
            "Content-Type: application/xml",
            |form, v| form.headers = v,
        ))
        .field(area(
            cx,
            "collaborator-answer-body",
            "Body",
            &f.body,
            "",
            |form, v| form.body = v,
        ));
    if f.saved {
        dialog = dialog.field(
            row().w_full().child(
                ui::button(
                    cx,
                    "collaborator-answer-reset",
                    cx.text("collaborator.answer.reset"),
                    Kind::Quiet,
                )
                .on_press(|app: &mut App, _| save(app, None))
                .build(cx),
            ),
        );
    }
    if let Some(error) = &f.error {
        dialog = dialog.notice(form::error(t, "collaborator-answer-error", error).w_full());
    }
    dialog
        .focus("collaborator-answer-status:input")
        .primary(cx.text("ui.save"), |app: &mut App, _| submit(app))
        .on_dismiss(|app: &mut App, _| app.collaborator.answer = None)
        .build(cx)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_form_gives_the_answer_as_written_or_says_what_is_wrong() {
        let form = |status: &str, to: &str, steps: &str, headers: &str| Form {
            payload: "aaaaaaaaaaaaaaaaaaa1".to_string(),
            status: status.to_string(),
            to: to.to_string(),
            steps: steps.to_string(),
            headers: headers.to_string(),
            body: "<x/>".to_string(),
            saved: false,
            error: None,
        };
        let words = crate::i18n::words();
        let inside = "http://169.254.169.254/";
        let answer = form("307", inside, "2", "X-One: a:b\n\nX-Two: 2\n")
            .read(&words)
            .unwrap();
        assert_eq!(answer.status, 307);
        assert_eq!(answer.headers.get("x-one"), Some("a:b"));
        assert_eq!(answer.headers.get("x-two"), Some("2"));
        let redirect = answer.redirect.unwrap();
        assert_eq!((redirect.to.as_str(), redirect.steps), (inside, 2));
        for wrong in [
            form("many", "", "", ""),
            form("200", inside, "", ""),
            form("302", inside, "many", ""),
            form("302", "http://a b/", "", ""),
            form("200", "", "", "no colon"),
        ] {
            assert!(wrong.read(&words).is_err(), "{}", wrong.headers);
        }
    }
}
