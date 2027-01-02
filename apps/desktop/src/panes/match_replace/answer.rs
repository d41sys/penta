//! "Answer with": what the client gets in the server's place. Its part of the rule editor, and the
//! rule made from a recorded response.

use std::path::PathBuf;

use base64::Engine as _;
use domain::HeaderList;
use proxy::{AnswerBody, MAX_RULE_BODY_BYTES, RewriteAction};
use ui::form::Width;
use ui::{self, Kind as Button, Tokens, text as role};
use weft::kit::Tone;
use weft::{Act, Align, Cx, El, FileChoice, OpenOptions, el, row};

use super::Mode;
use super::http::{Draft, draft_input, draft_select, labelled, with_draft};
use crate::App;
use crate::i18n;
use crate::panes::Pane;
use crate::panes::history::format_bytes;
use crate::panes::message::{Message, NotStaged, not_staged_words, recorded_answer};

/// The name of the file choice of an answer's body.
pub const FILE_TAG: &str = "match-replace-answer-file";
const HEADERS_H: f32 = 84.0;
const BODY_H: f32 = 180.0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum From {
    #[default]
    Text,
    File,
    /// The bytes of a recorded body that is not text.
    Recorded,
}

const FROM: &[(From, &str)] = &[
    (From::Text, "match_replace.answer.text"),
    (From::File, "match_replace.answer.file"),
];
const FROM_RECORDED: &[(From, &str)] = &[
    (From::Text, "match_replace.answer.text"),
    (From::File, "match_replace.answer.file"),
    (From::Recorded, "match_replace.answer.recorded"),
];

/// The answer as the editor holds it. What was typed stays while another source is chosen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Form {
    code: String,
    /// One `Name: value` on each line.
    headers: String,
    from: From,
    text: String,
    file: Option<PathBuf>,
    /// In Base64; empty when there is none.
    recorded: String,
}

impl Default for Form {
    fn default() -> Self {
        Form {
            code: "200".to_string(),
            headers: "Content-Type: text/html; charset=utf-8".to_string(),
            from: From::Text,
            text: String::new(),
            file: None,
            recorded: String::new(),
        }
    }
}

impl Form {
    pub(super) fn of(code: u16, headers: &[(String, String)], body: &AnswerBody) -> Self {
        let lines: Vec<String> = headers.iter().map(|(n, v)| format!("{n}: {v}")).collect();
        let mut form = Form {
            code: code.to_string(),
            headers: lines.join("\n"),
            ..Form::default()
        };
        match body {
            AnswerBody::Text { text } => form.text.clone_from(text),
            AnswerBody::File { path } => {
                form.from = From::File;
                form.file = Some(path.clone());
            }
            AnswerBody::Bytes { base64 } => {
                form.from = From::Recorded;
                form.recorded.clone_from(base64);
            }
        }
        form
    }

    /// The action, or the field at fault and what is wrong with it.
    fn read(&self) -> Result<RewriteAction, (&'static str, String)> {
        let code = self
            .code
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|code| (200..=599).contains(code))
            .ok_or_else(|| ("code", i18n::text("match_replace.answer.err.code")))?;
        let mut headers = Vec::new();
        for line in self.headers.lines().filter(|line| !line.trim().is_empty()) {
            let (name, value) = line
                .split_once(':')
                .map(|(name, value)| (name.trim(), value.trim()))
                .filter(|(name, _)| !name.is_empty() && !name.contains(char::is_whitespace))
                .ok_or_else(|| {
                    let said = i18n::format("match_replace.answer.err.header", &[("line", &line)]);
                    ("headers", said)
                })?;
            headers.push((name.to_string(), value.to_string()));
        }
        let body = match self.from {
            From::Text if self.text.len() > MAX_RULE_BODY_BYTES => {
                return Err(("body", i18n::text("match_replace.answer.err.long")));
            }
            From::Text => AnswerBody::Text {
                text: self.text.clone(),
            },
            From::File => AnswerBody::File {
                path: self
                    .file
                    .clone()
                    .ok_or_else(|| ("body", i18n::text("match_replace.answer.err.file")))?,
            },
            From::Recorded => AnswerBody::Bytes {
                base64: self.recorded.clone(),
            },
        };
        Ok(RewriteAction::AnswerWith {
            code,
            headers,
            body,
        })
    }

    pub(super) fn action(&self) -> Result<RewriteAction, String> {
        self.read().map_err(|(_, why)| why)
    }

    pub(super) fn fault(&self) -> Option<&'static str> {
        self.read().err().map(|(field, _)| field)
    }
}

/// An answer in one line.
pub(super) fn describe(code: u16, body: &AnswerBody) -> String {
    match body {
        // The whole path: a rule in a workspace from someone else may name any file, and this is
        // what is read before it is switched on.
        AnswerBody::File { path } => i18n::format(
            "match_replace.answer.with_file",
            &[("code", &code), ("file", &path.to_string_lossy())],
        ),
        AnswerBody::Text { .. } | AnswerBody::Bytes { .. } => {
            i18n::format("match_replace.answer.with", &[("code", &code)])
        }
    }
}

/// The fields of the answer: its status code and where its body is from on one line, then the
/// headers and the body.
pub(super) fn fields<'e>(
    app: &App,
    cx: &Cx,
    d: &Draft,
    placeholders: &str,
    error: impl Fn(&str) -> Option<&'e str>,
) -> Vec<(Width, El<App>)> {
    let form = &d.answer;
    let sources = if form.recorded.is_empty() {
        FROM
    } else {
        FROM_RECORDED
    };
    let under = |field: &str| error(field).map(|why| ("intercept-rewrite-error", why));
    let headers_label = cx.text("match_replace.answer.headers");
    let headers = ui::text_area(
        "intercept-rewrite-headers",
        headers_label,
        form.headers.clone(),
    )
    .mono()
    .height(HEADERS_H)
    .placeholder("Content-Type: application/json")
    .invalid(error("headers").is_some())
    .on_change(|s: &mut App, _, v| with_draft(s, |d| d.answer.headers = v))
    .build(cx);
    let body_label = cx.text("match_replace.answer.body");
    let body = match form.from {
        From::Text => ui::bounded_text_area(
            "intercept-rewrite-body",
            body_label,
            d.id().unwrap_or("new"),
            &form.text,
        )
        .mono()
        .height(BODY_H)
        .invalid(error("body").is_some())
        .on_change(|s: &mut App, _, v| with_draft(s, |d| d.answer.text = v))
        .build(cx),
        From::File => file_line(cx, form),
        From::Recorded => {
            let size = form.recorded.trim_end_matches('=').len() as u64 * 3 / 4;
            role::body(
                cx.theme(),
                cx.format(
                    "match_replace.answer.recorded_size",
                    &[("size", &format_bytes(Some(size)))],
                ),
            )
            .key("intercept-rewrite-recorded")
        }
    };
    vec![
        (
            Width::Medium,
            draft_input(
                cx,
                "code",
                cx.text("match_replace.field.status_code"),
                "",
                (&form.code, "200"),
                |d, v| d.answer.code = v,
                error("code"),
            ),
        ),
        (
            Width::Medium,
            draft_select(
                app,
                cx,
                "intercept-rewrite-from",
                cx.text("match_replace.answer.from"),
                (sources, form.from),
                |d, v| d.answer.from = v,
            ),
        ),
        (
            Width::Full,
            labelled(
                cx,
                "intercept-rewrite-headers",
                headers_label,
                placeholders,
                headers,
                under("headers"),
            ),
        ),
        (
            Width::Full,
            labelled(
                cx,
                "intercept-rewrite-body",
                body_label,
                if form.from == From::Text {
                    placeholders
                } else {
                    ""
                },
                body,
                under("body"),
            ),
        ),
    ]
}

/// The chosen file, and the button that chooses one.
fn file_line(cx: &Cx, form: &Form) -> El<App> {
    let t = cx.theme();
    let words = match &form.file {
        Some(path) => role::body(t, path.display().to_string()),
        None => role::body(t, cx.text("match_replace.answer.no_file")).color(t.colors.text_muted),
    };
    row()
        .key("intercept-rewrite-file")
        .w_full()
        .gap(Tokens::of(t).gap)
        .align(Align::Center)
        .child(
            ui::button(
                cx,
                "intercept-rewrite-choose",
                cx.text("match_replace.answer.choose"),
                Button::Quiet,
            )
            .on_press(|s: &mut App, act: &mut Act| {
                let title = s.text("match_replace.answer.choose_title");
                act.open_panel(FILE_TAG, OpenOptions::new().title(title));
            })
            .build(cx),
        )
        .child(el().grow(1.0).min_w(0.0).child(words.max_lines(2)))
}

/// The chosen file is the answer's body; no file (cancelled) changes nothing.
pub fn on_file_choice(app: &mut App, choice: &FileChoice) {
    if let Some(path) = choice.paths.first() {
        with_draft(app, |d| {
            d.answer.from = From::File;
            d.answer.file = Some(path.clone());
        });
    }
}

/// Headers of a recorded response that are about how and when it was sent, not about what it says.
const OF_THE_SENDING: [&str; 7] = [
    "connection",
    "content-encoding",
    "content-length",
    "date",
    "keep-alive",
    "trailer",
    "transfer-encoding",
];

/// A new rule in the editor that gives `msg`'s response to the same request from now on. It is
/// not saved, so nothing is answered until the person has looked at it.
pub fn from_message(app: &mut App, msg: &Message) {
    let Some(host) = app.host.clone() else { return };
    let msg = msg.clone();
    let (store, blobs) = (host.store.clone(), host.blobs.clone());
    let reading = async move {
        tokio::task::spawn_blocking(move || {
            let answer = recorded_answer(&store, &blobs, &msg);
            (msg, answer)
        })
        .await
    };
    app.spawn(reading, |app, act, read| {
        let (msg, answer) = match read {
            Ok((msg, Ok(answer))) => (msg, answer),
            Ok((_, Err(why))) => return app.toast(Tone::Danger, not_staged_words(&why)),
            Err(why) => {
                let why = NotStaged::Other(why.to_string());
                return app.toast(Tone::Danger, not_staged_words(&why));
            }
        };
        let cut = answer.cut;
        let (form, long) = form_of(answer.code, &answer.headers, answer.body);
        let http = &mut app.match_replace.http;
        http.edit_new(draft_for(&msg, form));
        app.match_replace.mode = Mode::Http;
        app.open_pane(act, Pane::MatchReplace);
        act.focus("intercept-rewrite-code:input");
        if long {
            app.toast(Tone::Warning, app.text("match_replace.answer.too_long"));
        } else if cut {
            app.toast(Tone::Warning, app.text("match_replace.answer.was_cut"));
        }
    });
}

/// The form for a recorded response, and whether its body is too long for a rule to keep.
fn form_of(code: u16, headers: &HeaderList, body: Vec<u8>) -> (Form, bool) {
    let headers: Vec<(String, String)> = headers
        .iter()
        .filter(|(name, _)| !OF_THE_SENDING.iter().any(|h| name.eq_ignore_ascii_case(h)))
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    if body.len() > MAX_RULE_BODY_BYTES {
        let empty = AnswerBody::Text {
            text: String::new(),
        };
        let form = Form {
            from: From::File,
            ..Form::of(code, &headers, &empty)
        };
        return (form, true);
    }
    let body = match String::from_utf8(body) {
        Ok(text) => AnswerBody::Text { text },
        Err(not_text) => AnswerBody::Bytes {
            base64: base64::engine::general_purpose::STANDARD.encode(not_text.as_bytes()),
        },
    };
    (Form::of(code, &headers, &body), false)
}

/// A rule for just the request of `msg`.
fn draft_for(msg: &Message, answer: Form) -> Draft {
    let exactly = |text: &str| format!("^{}$", regex::escape(text));
    let (mut host, mut path) = (exactly(&msg.host), String::new());
    if let Ok(url) = url::Url::parse(&msg.url) {
        if let (Some(name), Some(port)) = (url.host_str(), url.port_or_known_default()) {
            host = exactly(&format!("{name}:{port}"));
        }
        path = exactly(&url[url::Position::BeforePath..url::Position::AfterQuery]);
    }
    let name = url::Url::parse(&msg.url).map_or_else(|_| msg.url.clone(), |u| u.path().to_string());
    Draft::answering(
        i18n::format("match_replace.answer.name", &[("path", &name)]),
        msg.method.clone(),
        (host, path),
        answer,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::panes::match_replace::http::{draft_from_rule, rule_from_draft};

    fn message() -> Message {
        Message::from_raw(
            "https://shop.test/api/me?full=1#top",
            "GET /api/me?full=1 HTTP/1.1\r\n\r\n".into(),
            None,
            "Test",
        )
    }

    /// The rule takes that request and no other, and comes back into the editor as it was.
    #[test]
    fn a_recorded_response_makes_a_rule_for_its_request_alone() {
        let headers: HeaderList = [
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
            ("Date", "Sat, 02 Jan 2027 01:22:40 GMT"),
            ("Content-Length", "31"),
            ("set-cookie", "a=1"),
            ("set-cookie", "b=2"),
        ]
        .into_iter()
        .collect();
        let (form, long) = form_of(403, &headers, br#"{"role":"user"}"#.to_vec());
        assert!(!long);
        let draft = draft_for(&message(), form);
        let rule = rule_from_draft(&draft, &[], "new".into()).unwrap();
        assert_eq!(
            rule.actions,
            [RewriteAction::AnswerWith {
                code: 403,
                headers: vec![
                    ("content-type".into(), "application/json".into()),
                    ("set-cookie".into(), "a=1".into()),
                    ("set-cookie".into(), "b=2".into()),
                ],
                body: AnswerBody::Text {
                    text: r#"{"role":"user"}"#.into()
                },
            }]
        );
        assert_eq!(rule.matcher.method.as_deref(), Some("GET"));
        let host = regex::Regex::new(rule.matcher.host_regex.as_deref().unwrap()).unwrap();
        assert!(host.is_match("shop.test:443"));
        assert!(!host.is_match("shop-test:443") && !host.is_match("my.shop.test:443"));
        let path = regex::Regex::new(rule.matcher.path_regex.as_deref().unwrap()).unwrap();
        assert!(path.is_match("/api/me?full=1") && !path.is_match("/api/me?full=12"));
        let back = draft_from_rule(&rule);
        let both = [rule.clone()];
        assert_eq!(rule_from_draft(&back, &both, "x".into()).unwrap(), rule);
    }

    #[test]
    fn a_body_that_is_not_text_keeps_its_bytes_and_a_long_one_needs_a_file() {
        let none = HeaderList::new();
        let (form, _) = form_of(200, &none, vec![0, 255, 1]);
        let kept = AnswerBody::Bytes {
            base64: "AP8B".into(),
        };
        assert!(
            matches!(form.action().unwrap(), RewriteAction::AnswerWith { body, .. } if body == kept)
        );
        let (form, long) = form_of(200, &none, vec![b'a'; MAX_RULE_BODY_BYTES + 1]);
        assert!(long);
        assert_eq!(form.fault(), Some("body"));
    }

    #[test]
    fn what_is_wrong_is_said_at_its_field() {
        let fault = |change: fn(&mut Form)| {
            let mut form = Form::default();
            change(&mut form);
            form.fault()
        };
        assert_eq!(fault(|_| ()), None);
        assert_eq!(fault(|f| f.code = "101".into()), Some("code"));
        assert_eq!(fault(|f| f.headers = "no colon".into()), Some("headers"));
        assert_eq!(fault(|f| f.from = From::File), Some("body"));
    }
}
