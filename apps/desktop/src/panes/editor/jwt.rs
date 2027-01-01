//! The JWT section of a request: which token (when it carries several), its algorithm, times,
//! header and claims. In an editable request the header and claims are edited as text and
//! signed with a key of the workspace's list or a typed one, left unsigned (`alg: none`) or
//! signed with a public key as the HMAC secret; only the token's bytes in the request change.

use std::rc::Rc;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use proxy::decoder_crypto::{JwtKey, jwt_sign, load_jwt_keys};
use proxy::{JwtInspectionResult, inspect_jwt};
use serde_json::Value;
use weft::kit::Tone;
use weft::{Act, Cx, El, col, row, wrap_row};

use super::token::{
    self, BuildError, Found, Place, Side, alg_none_token, key_confusion_token, object_error,
    parse_object, reassemble, segment_text, shown_json, token_parts,
};
use super::{OnText, StateOf, shows_exactly};
use crate::App;
use ui::{self, Kind, Tokens, form, space};

/// What the section keeps between view builds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The chosen token.
    pick: usize,
    /// The header and claims as typed, each for the token they were last written into: what
    /// is half typed stays while another token or tab is looked at.
    drafts: Vec<Draft>,
    /// The workspace's key list, read each time its menu opens.
    keys: Vec<JwtKey>,
    /// The name of the chosen key of that list; the typed one when none.
    key: Option<String>,
    secret: String,
    open: Option<Menu>,
    /// Why the last token was not built.
    error: Option<BuildError>,
    /// Tokens edited without signing: each as it was before, and as it became.
    unsigned: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Draft {
    token: String,
    header: String,
    payload: String,
}

/// The most edited tokens remembered; the oldest go first.
const MAX_DRAFTS: usize = 32;

/// Adds `item` to the newest end of `list`, which holds [`MAX_DRAFTS`] at the most.
fn keep<T>(list: &mut Vec<T>, item: T) {
    if list.len() >= MAX_DRAFTS {
        list.remove(0);
    }
    list.push(item);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Menu {
    Token,
    Key,
}

impl State {
    fn draft_of(&self, token: &str) -> Draft {
        match self.drafts.iter().find(|d| d.token == token) {
            Some(d) => d.clone(),
            None => {
                let [header, payload, _] = token_parts(token).unwrap_or(["", "", ""]);
                Draft {
                    token: token.to_string(),
                    header: shown_json(header),
                    payload: shown_json(payload),
                }
            }
        }
    }

    /// The key list as it is now. A chosen key that is gone from it leaves the typed one chosen,
    /// whose box would else stay hidden.
    fn take_keys(&mut self, keys: Vec<JwtKey>) {
        self.key = self
            .key
            .take()
            .filter(|chosen| keys.iter().any(|key| key.name == *chosen));
        self.keys = keys;
    }

    /// Whether `token` still has the signature of the claims it had before an edit.
    fn signature_is_old(&self, token: &str) -> bool {
        self.unsigned.iter().any(|(before, after)| {
            after == token
                && before != token
                && token_parts(token).is_some_and(|[.., s]| !s.is_empty())
        })
    }
}

/// What an editable section rewrites: the request's text, the token in it, and who takes the
/// new text.
#[derive(Clone)]
struct Target {
    message: Rc<str>,
    found: Rc<Found>,
    on: OnText,
    of: StateOf,
}

impl Target {
    fn write(&self, app: &mut App, act: &mut Act, token: &str) {
        let next = token::replace(&self.message, &self.found, token);
        (self.on)(app, act, next);
    }

    /// An edit of one side: once both are JSON objects the token is rebuilt, its signature
    /// kept.
    fn edit(&self, app: &mut App, act: &mut Act, side: Side, text: String) {
        let state = (self.of)(app);
        let mut draft = state.jwt.draft_of(&self.found.token);
        match side {
            Side::Header => draft.header = text,
            Side::Payload => draft.payload = text,
        }
        state.jwt.error = None;
        let whole =
            |text: &str, side| !text.trim().is_empty() && object_error(text, side).is_none();
        let ready = whole(&draft.header, Side::Header) && whole(&draft.payload, Side::Payload);
        let next = ready.then(|| reassemble(&draft.token, &draft.header, &draft.payload));
        let changed = next.filter(|next| *next != draft.token);
        state.jwt.drafts.retain(|d| d.token != draft.token);
        if let Some(next) = &changed {
            let unsigned = &mut state.jwt.unsigned;
            let before = match unsigned.iter().position(|(_, after)| *after == draft.token) {
                Some(i) => unsigned.remove(i).0,
                None => draft.token.clone(),
            };
            keep(unsigned, (before, next.clone()));
            draft.token = next.clone();
        }
        keep(&mut state.jwt.drafts, draft);
        if let Some(next) = changed {
            self.write(app, act, &next);
        }
    }

    /// Writes the token `build` makes of the header's and claims' text and the chosen key.
    fn build(
        &self,
        app: &mut App,
        act: &mut Act,
        build: fn(&str, &str, &str) -> Result<String, BuildError>,
    ) {
        let state = &(self.of)(app).jwt;
        let draft = state.draft_of(&self.found.token);
        let key = match &state.key {
            Some(name) => state
                .keys
                .iter()
                .find(|k| &k.name == name)
                .map(|k| k.material.clone())
                .unwrap_or_default(),
            None => state.secret.clone(),
        };
        let [header, payload, _] = token_parts(&self.found.token).unwrap_or(["", "", ""]);
        // An empty box is no object either, and a token of one is no token.
        let built = parse_object(&draft.header, Side::Header)
            .and_then(|_| parse_object(&draft.payload, Side::Payload))
            .map_err(BuildError::from)
            .and_then(|_| {
                build(
                    &segment_text(header, &draft.header),
                    &segment_text(payload, &draft.payload),
                    &key,
                )
            });
        let state = &mut (self.of)(app).jwt;
        match built {
            Ok(next) => {
                state.drafts.retain(|d| d.token != self.found.token);
                state
                    .unsigned
                    .retain(|(_, after)| *after != self.found.token);
                state.error = None;
                self.write(app, act, &next);
            }
            Err(e) => state.error = Some(e),
        }
    }
}

fn sign(header: &str, payload: &str, key: &str) -> Result<String, BuildError> {
    jwt_sign(header, payload, key).map_err(BuildError::Signer)
}

fn none(header: &str, payload: &str, _: &str) -> Result<String, BuildError> {
    alg_none_token(header, payload)
}

/// The place of a token in words.
fn place_words(cx: &Cx, place: &Place) -> String {
    let named = |key: &str, name: &str| cx.format(key, &[("name", &name)]);
    match place {
        Place::Path => cx.text("editor.jwt.in_path").to_string(),
        Place::Query(name) => named("editor.jwt.in_query", name),
        Place::Header(name) => name.clone(),
        Place::Cookie(name) => named("editor.jwt.in_cookie", name),
        Place::Body(Some(name)) => named("editor.jwt.in_field", name),
        Place::Body(None) => cx.text("editor.jwt.in_body").to_string(),
    }
}

/// The token's `exp`, `nbf` and `iat` as dates, and whether each is past at `now` seconds.
fn times(cx: &Cx, claims: &Value, now: f64) -> Vec<(&'static str, String)> {
    ["exp", "nbf", "iat"]
        .into_iter()
        .filter_map(|claim| {
            // Beyond year 5000 a number is not a time.
            let secs = claims
                .get(claim)?
                .as_f64()
                .filter(|s| (0.0..1.0e11).contains(s))?;
            let date = ui::utc_stamp((secs * 1000.0) as i64);
            let when = match (claim, secs < now) {
                ("exp", true) => "editor.jwt.expired",
                ("exp", false) => "editor.jwt.not_expired",
                (_, true) => "editor.jwt.past",
                (_, false) => "editor.jwt.future",
            };
            Some((claim, cx.format(when, &[("date", &date)])))
        })
        .collect()
}

fn facts(cx: &Cx, key: &str, inspected: &JwtInspectionResult) -> El<App> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64());
    let mut rows = vec![
        (
            cx.text("decoder.jwt.algorithm"),
            ui::text::sanitize_display(inspected.algorithm.clone()),
        ),
        (
            cx.text("decoder.jwt.signature"),
            cx.text(if inspected.signature_b64.is_empty() {
                "decoder.jwt.sig_empty"
            } else {
                "decoder.jwt.sig_present"
            })
            .to_string(),
        ),
    ];
    rows.extend(times(cx, &inspected.payload_json, now));
    let t = cx.theme();
    let size = Tokens::of(t).text.label.size;
    let look = super::headers::Look::of(t).flush();
    let name_w = super::headers::name_w(&look, rows.iter().map(|(n, _)| *n));
    col()
        .key(format!("{key}-facts"))
        .w_full()
        .children(rows.into_iter().enumerate().map(|(i, (name, value))| {
            // In a narrow half the value goes under its name: a date is one word.
            let least = ui::data_w(size, &value).min(ui::data_w(size, "0000-00-00 00:00"));
            wrap_row()
                .key(format!("{key}-fact-{i}"))
                .w_full()
                .pad_xy(space::SM, space::XXS)
                .child(ui::text::data_muted(t, name).w(name_w))
                .child(
                    ui::text::data(t, value)
                        .key(format!("{key}-fact-{i}-v"))
                        .w(0.0)
                        .grow(1.0)
                        .min_w(least)
                        .max_lines(3),
                )
        }))
}

/// A side's text: an editor where the request is edited and a field can show it exactly, else
/// the words.
fn json_part(
    cx: &Cx,
    key: &str,
    title: &str,
    text: &str,
    edit: Option<(&Target, Side)>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let exact = text.split('\n').all(shows_exactly);
    let height = (text.lines().count().clamp(1, 12) as f32) * tk.text.label.line + 2.0 * tk.block;
    let body = match edit.filter(|_| exact) {
        Some((target, side)) => {
            let target = target.clone();
            ui::text_area(format!("{key}-input"), title, text)
                .mono()
                .height(height.max(tk.control_h))
                .on_change(move |s: &mut App, act, v: String| target.edit(s, act, side, v))
                .build(cx)
        }
        None => {
            let shown = ui::text::sanitize_display(text);
            let version = ui::text_version(&shown);
            ui::code_view(format!("{key}-view"), shown, version)
                .max_height(height + tk.control_h)
                .build(cx)
        }
    };
    col()
        .key(key)
        .w_full()
        .gap(space::XS)
        .child(ui::text::label(t, title.to_string()).color(t.colors.text_muted))
        .child(body)
}

/// Reads the workspace's key list for the key menu.
fn load_keys(app: &mut App, of: StateOf) {
    let Some(store) = app.host.as_ref().map(|h| h.store.clone()) else {
        return;
    };
    app.spawn(
        async move { tokio::task::spawn_blocking(move || load_jwt_keys(&store)).await },
        move |app, _, read| match read.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(keys) => of(app).jwt.take_keys(keys),
            Err(e) => app.toast(Tone::Danger, e),
        },
    );
}

/// Signing: the key, and the three tokens that can be written from the header and claims.
fn signing(cx: &Cx, key: &str, state: &State, target: &Target) -> Vec<El<App>> {
    let secret = Arc::clone(&target.of);
    let has_key = state.key.is_some() || !state.secret.trim().is_empty();
    let button = |id: &str, words: &str, kind, needs_key: bool, build| {
        let target = target.clone();
        ui::button(cx, &format!("{key}-{id}"), words, kind)
            .disabled(needs_key && !has_key)
            .on_press(move |s: &mut App, act| target.build(s, act, build))
            .build(cx)
    };
    let mut out = vec![row().child(key_select(cx, key, state, &target.of))];
    if state.key.is_none() {
        out.push(
            ui::text_area(
                format!("{key}-secret"),
                cx.text("decoder.jwt.secret_or_key"),
                state.secret.clone(),
            )
            .placeholder(cx.text("decoder.jwt.pasted_placeholder"))
            .mono()
            .height(Tokens::of(cx.theme()).control_h * 2.0)
            .on_change(move |s: &mut App, _, v: String| secret(s).jwt.secret = v)
            .build(cx),
        );
    }
    out.push(
        wrap_row()
            .key(format!("{key}-actions"))
            .w_full()
            .gap(Tokens::of(cx.theme()).gap)
            .child(button(
                "sign",
                cx.text("decoder.jwt.sign"),
                Kind::Primary,
                true,
                sign,
            ))
            .child(button(
                "none",
                cx.text("decoder.jwt.alg_none"),
                Kind::Quiet,
                false,
                none,
            ))
            .child(button(
                "confusion",
                cx.text("decoder.jwt.confusion"),
                Kind::Quiet,
                true,
                key_confusion_token,
            )),
    );
    out
}

/// Which key signs: one of the workspace's list by name, or the typed one.
fn key_select(cx: &Cx, key: &str, state: &State, of: &StateOf) -> El<App> {
    let mut choices: Vec<&str> = state.keys.iter().map(|k| k.name.as_str()).collect();
    let chosen = state
        .key
        .as_ref()
        .and_then(|k| choices.iter().position(|n| n == k))
        .unwrap_or(choices.len());
    choices.push(cx.text("decoder.jwt.pasted_key"));
    let (open_of, choose) = (Arc::clone(of), Arc::clone(of));
    ui::select(&format!("{key}-key"), cx.text("decoder.jwt.key_source"))
        .options(choices)
        .selected(Some(chosen))
        .open(state.open == Some(Menu::Key))
        .on_open(move |s: &mut App, open| {
            if open {
                load_keys(s, Arc::clone(&open_of));
            }
            open_of(s).jwt.open = open.then_some(Menu::Key);
        })
        .on_choose(move |s: &mut App, i| {
            let state = &mut choose(s).jwt;
            state.open = None;
            state.key = state.keys.get(i).map(|k| k.name.clone());
        })
        .build(cx)
}

/// The section for `tokens` (at least one). `edit` is the request's text and who takes it
/// edited; a read-only message has none.
pub fn section(
    cx: &Cx,
    key: &str,
    tokens: &[Found],
    (state, of): (&State, StateOf),
    edit: Option<(&str, OnText)>,
) -> El<App> {
    let pick = state.pick.min(tokens.len().saturating_sub(1));
    let found = &tokens[pick];
    // A token in a chunked body is read only: the chunk's size would not follow it.
    let chunked = edit
        .as_ref()
        .is_some_and(|(message, _)| token::in_chunked_body(message, found));
    let edit = edit.filter(|_| !chunked);
    let target = edit.map(|(message, on)| Target {
        message: message.into(),
        found: Rc::new(found.clone()),
        on: Arc::clone(&on),
        of: Arc::clone(&of),
    });
    let mut rows = Vec::new();
    if tokens.len() > 1 {
        let choices: Vec<String> = tokens
            .iter()
            .enumerate()
            .map(|(i, f)| format!("{}. {}", i + 1, place_words(cx, &f.place)))
            .collect();
        let (open_of, choose) = (Arc::clone(&of), Arc::clone(&of));
        rows.push(
            row().child(
                ui::select(&format!("{key}-token"), cx.text("decoder.jwt.token"))
                    .options(choices.iter().map(String::as_str))
                    .selected(Some(pick))
                    .open(state.open == Some(Menu::Token))
                    .on_open(move |s: &mut App, open| {
                        open_of(s).jwt.open = open.then_some(Menu::Token);
                    })
                    .on_choose(move |s: &mut App, i| {
                        let state = &mut choose(s).jwt;
                        state.open = None;
                        state.pick = i;
                        state.error = None;
                    })
                    .build(cx),
            ),
        );
    }
    if chunked {
        let t = cx.theme();
        rows.push(
            ui::text::body(t, cx.text("editor.jwt.chunked"))
                .key(format!("{key}-chunked"))
                .color(t.colors.text_muted)
                .w_full()
                .wrap(true),
        );
    }
    // The token passed inspection when it was found.
    if let Ok(inspected) = inspect_jwt(&found.token) {
        rows.push(facts(cx, key, &inspected));
    }
    let draft = state.draft_of(&found.token);
    let t = cx.theme();
    for (side, id, title, text) in [
        (Side::Header, "header", "Header", &draft.header),
        (Side::Payload, "claims", "Claims", &draft.payload),
    ] {
        rows.push(json_part(
            cx,
            &format!("{key}-{id}"),
            title,
            text,
            target.as_ref().map(|t| (t, side)),
        ));
        if target.is_some()
            && let Some(why) = object_error(text, side)
        {
            rows.push(
                form::error(t, &format!("{key}-{id}-error"), &why.say(cx.strings())).w_full(),
            );
        }
    }
    if let Some(target) = &target {
        if state.signature_is_old(&found.token) {
            rows.push(
                ui::text::body(t, cx.text("editor.jwt.old_signature"))
                    .key(format!("{key}-old"))
                    .color(t.colors.warning)
                    .w_full(),
            );
        }
        rows.extend(signing(cx, key, state, target));
        if let Some(error) = &state.error {
            let words = cx.format(
                "decoder.jwt.build_failed",
                &[("error", &error.say(cx.strings()))],
            );
            rows.push(form::error(t, &format!("{key}-error"), &words).w_full());
        }
    }
    let note = (tokens.len() > 1).then(|| cx.plural("editor.jwt.tokens", tokens.len() as f64, &[]));
    form::section(
        cx,
        key,
        "JWT",
        note.as_deref(),
        [col().w_full().gap(Tokens::of(t).gap).children(rows)],
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::cell::{Cell, RefCell};

    use proxy::decoder_crypto::jwt_verify;
    use weft::Runtime;

    use super::*;
    use crate::panes::editor::pair::{Half, Pair};
    use crate::panes::editor::view::Mode;

    thread_local! {
        static TEXT: RefCell<String> = const { RefCell::new(String::new()) };
        static EDITABLE: Cell<bool> = const { Cell::new(true) };
    }

    fn view(app: &App, cx: &Cx) -> El<App> {
        let text: &'static str = Box::leak(TEXT.with(|t| t.borrow().clone()).into_boxed_str());
        let half = if EDITABLE.get() {
            Half::edit(
                text,
                "jwt",
                |_, _, t| TEXT.with(|held| *held.borrow_mut() = t),
                |_| String::new(),
            )
        } else {
            Half::text(text, |_| String::new())
        };
        Pair::new("t", &app.history.pair, |s| &mut s.history.pair)
            .width(900.0)
            .request(half)
            .build(app, cx)
    }

    fn window(editable: bool, message: &str) -> (tempfile::TempDir, Runtime<App>) {
        TEXT.with(|t| *t.borrow_mut() = message.to_string());
        EDITABLE.set(editable);
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut app = App::new(&dir, true);
        // Opened from another view, as a person does, in a window too low for all of it.
        app.history.pair.request = Mode::Pretty;
        let height = if editable { 2000.0 } else { 300.0 };
        let mut rt = Runtime::new(app, view, (900.0, height), 1.0, false);
        crate::setup(&mut rt, true);
        rt.advance(0.1);
        rt.update(|app, _| app.history.pair.request = Mode::Headers);
        rt.advance(0.1);
        rt.advance(0.1);
        (temp, rt)
    }

    fn message() -> (String, String) {
        let token = jwt_sign(r#"{"alg":"HS256"}"#, r#"{"sub":"bob","exp":1}"#, "old").unwrap();
        let text =
            format!("GET /a?x=%20 HTTP/1.1\nHost: shop.test\nAuthorization: Bearer {token}\n\n");
        (text, token)
    }

    const KEY: &str = "t-request-inspector-jwt";

    fn text() -> String {
        TEXT.with(|t| t.borrow().clone())
    }

    #[test]
    fn editing_the_claims_keeps_the_signature_and_signing_replaces_only_the_token() {
        let (before, token) = message();
        let (_temp, mut rt) = window(true, &before);
        let claims = format!("{KEY}-claims-input:area");
        assert!(rt.rect_of(&claims).is_some());
        assert!(rt.rect_of(&format!("{KEY}-old")).is_none());

        rt.update(|app, act| {
            let message: Rc<str> = text().into();
            let target = Target {
                found: Rc::new(token::find(&message).remove(0)),
                message,
                on: Arc::new(|_, _, t| TEXT.with(|held| *held.borrow_mut() = t)),
                of: Arc::new(|s| &mut s.history.pair.request_inspector),
            };
            target.edit(app, act, Side::Payload, r#"{"sub":"admin"}"#.to_string());
        });
        rt.advance(0.1);
        let edited = text();
        let now = token::find(&edited).remove(0).token;
        assert_eq!(
            token_parts(&now).unwrap()[2],
            token_parts(&token).unwrap()[2]
        );
        assert_eq!(edited, before.replace(&token, &now));
        assert!(
            rt.rect_of(&format!("{KEY}-old")).is_some(),
            "says the signature is old"
        );

        rt.update(|app, _| app.history.pair.request_inspector.jwt.secret = "new".to_string());
        rt.advance(0.1);
        assert!(rt.press_key(&format!("{KEY}-sign")));
        rt.advance(0.1);
        let signed = token::find(&text()).remove(0).token;
        assert!(jwt_verify(&signed, "new").unwrap().valid);
        assert_eq!(text(), before.replace(&token, &signed));
        assert!(rt.rect_of(&format!("{KEY}-old")).is_none());

        assert!(rt.press_key(&format!("{KEY}-none")));
        rt.advance(0.1);
        let unsigned = token::find(&text()).remove(0).token;
        assert!(unsigned.ends_with('.'), "{unsigned}");
        assert_eq!(text(), before.replace(&token, &unsigned));
    }

    #[test]
    fn an_empty_claims_box_is_refused_by_every_button_and_changes_nothing() {
        let (before, token) = message();
        let (_temp, mut rt) = window(true, &before);
        rt.update(|app, act| {
            let message: Rc<str> = text().into();
            let target = Target {
                found: Rc::new(token::find(&message).remove(0)),
                message,
                on: Arc::new(|_, _, t| TEXT.with(|held| *held.borrow_mut() = t)),
                of: Arc::new(|s| &mut s.history.pair.request_inspector),
            };
            target.edit(app, act, Side::Payload, " \n".to_string());
            app.history.pair.request_inspector.jwt.secret = "new".to_string();
        });
        rt.advance(0.1);
        for button in ["sign", "confusion", "none"] {
            rt.update(|app, _| app.history.pair.request_inspector.jwt.error = None);
            rt.advance(0.1);
            assert!(rt.press_key(&format!("{KEY}-{button}")));
            rt.advance(0.1);
            assert_eq!(text(), before, "{button}");
            assert_eq!(
                rt.state().history.pair.request_inspector.jwt.error,
                Some(BuildError::Json(token::JsonError::NotObject(Side::Payload))),
                "{button}"
            );
            assert!(rt.rect_of(&format!("{KEY}-error")).is_some(), "{button}");
        }
        assert_eq!(token::find(&text()).remove(0).token, token);
    }

    #[test]
    fn a_key_removed_from_the_list_brings_the_secret_box_back() {
        let (_temp, mut rt) = window(true, &message().0);
        let key = |name: &str| JwtKey {
            name: name.to_string(),
            material: "k".to_string(),
        };
        let take = |rt: &mut Runtime<App>, keys: Vec<JwtKey>| {
            rt.update(|app, _| {
                app.history
                    .pair
                    .request_inspector
                    .jwt
                    .take_keys(keys.clone())
            });
            rt.advance(0.1);
            rt.advance(0.1);
        };
        let secret = format!("{KEY}-secret:area");
        rt.update(|app, _| {
            app.history.pair.request_inspector.jwt.key = Some("staging".to_string());
        });
        take(&mut rt, vec![key("staging"), key("other")]);
        assert!(rt.rect_of(&secret).is_none(), "a key of the list signs");
        take(&mut rt, vec![key("other")]);
        assert!(rt.rect_of(&secret).is_some());
    }

    #[test]
    fn a_read_only_message_shows_the_token_over_its_headers_and_edits_nothing() {
        let (before, _) = message();
        let (_temp, mut rt) = window(false, &before);
        let well = rt.rect_of("t-request-view").expect("the well");
        let section = rt.rect_of("t-request-view-jwt-facts").expect("the facts");
        assert!(
            section.y >= well.y,
            "starts at its top: {section:?} {well:?}"
        );
        for control in ["claims-input:area", "sign", "none", "confusion"] {
            assert!(
                rt.rect_of(&format!("t-request-view-jwt-{control}"))
                    .is_none()
            );
        }
        assert!(rt.rect_of("t-request-view-jwt-claims-view").is_some());
    }

    #[test]
    fn half_typed_claims_stay_while_another_token_is_looked_at() {
        let sign = |sub: &str| {
            jwt_sign(r#"{"alg":"HS256"}"#, &format!(r#"{{"sub":"{sub}"}}"#), "k").unwrap()
        };
        let (a, b) = (sign("a"), sign("b"));
        let (_temp, mut rt) = window(
            true,
            &format!("GET /?t={a} HTTP/1.1\nAuthorization: Bearer {b}\n\n"),
        );
        for (pick, typed) in [(0, "{half"), (1, r#"{"sub":"c"}"#)] {
            rt.update(|app, act| {
                let message: Rc<str> = text().into();
                let target = Target {
                    found: Rc::new(token::find(&message).remove(pick)),
                    message,
                    on: Arc::new(|_, _, t| TEXT.with(|held| *held.borrow_mut() = t)),
                    of: Arc::new(|s| &mut s.history.pair.request_inspector),
                };
                target.edit(app, act, Side::Payload, typed.to_string());
            });
            rt.advance(0.1);
        }
        let state = &rt.state().history.pair.request_inspector.jwt;
        assert_eq!(state.draft_of(&a).payload, "{half");
    }
}
