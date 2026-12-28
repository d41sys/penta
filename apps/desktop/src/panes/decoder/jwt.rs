//! The JWT Workbench: a token (its header, payload and signature in their own colours), the
//! decoded header and claims as JSON to edit (editing re-encodes the token), its signature
//! (algorithm, key or secret, whether it verifies) and the attack helpers that build a new token
//! from it. Verifying and signing use `proxy::decoder_crypto`; nothing here is simulated.

use proxy::decoder_crypto::{
    JwtKey, JwtVerification, jwt_sign, jwt_verify, load_jwt_keys, save_jwt_keys,
};
use proxy::{DecoderStep, JwtInspectionResult, inspect_jwt, run_decoder_pipeline};
use serde_json::{Map, Value};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, Family, Strings, col, rich, row, span};

use super::{Open, forge, muted_label, opener, verdict};
use crate::App;
use crate::panes::Pane;
use crate::panes::findings::words::severity_key;
use ui::{self, FadeScroll, Kind, Size, Tokens, color, form, space};

/// A single-line field at the end of a form row.
const FIELD_W: f32 = 260.0;
/// The height of the JSON wells and the token's well.
/// The token's editor, and the header and claims parts under it.
const TOKEN_H: f32 = 96.0;
const JSON_H: f32 = 220.0;

/// The token, what is decoded from it, and what is built from it.
pub(super) struct Workbench {
    pub(super) input: String,
    /// The token's inspection; an error also while the field is empty.
    result: Result<JwtInspectionResult, String>,
    /// The header and the claims as JSON text, as the token carries them or as last edited.
    header: String,
    payload: String,
    header_error: Option<JsonError>,
    payload_error: Option<JsonError>,
    json_split: ui::SplitState,
    keys: Keys,
    /// The key signing and verifying use: one of `keys`, else `pasted_key`.
    key_choice: Option<usize>,
    pasted_key: String,
    new_key_name: String,
    new_key_material: String,
    /// A changed key list is being written; the list takes no other change until it is.
    keys_saving: bool,
    /// Whether the token verifies with the key; none while there is no token or no key.
    verified: Option<Result<JwtVerification, String>>,
    sign_error: Option<String>,
    helpers: Helpers,
    resign_secret: String,
}

impl Default for Workbench {
    fn default() -> Self {
        Self {
            input: String::new(),
            result: Err(String::new()),
            header: String::new(),
            payload: String::new(),
            header_error: None,
            payload_error: None,
            json_split: ui::SplitState::default(),
            keys: Keys::Idle,
            key_choice: None,
            pasted_key: String::new(),
            new_key_name: String::new(),
            new_key_material: String::new(),
            keys_saving: false,
            verified: None,
            sign_error: None,
            helpers: Helpers::default(),
            resign_secret: String::new(),
        }
    }
}

/// The workspace's JWT key list (`.penta-vault-jwt-keys.json`, through `WorkspaceRoot`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Keys {
    Idle,
    Loading,
    Loaded(Vec<JwtKey>),
    Failed(String),
}

impl Keys {
    fn list(&self) -> &[JwtKey] {
        match self {
            Keys::Loaded(keys) => keys,
            _ => &[],
        }
    }
}

/// What each attack helper built from the token, until the token changes.
#[derive(Default)]
struct Helpers {
    none: Option<Result<Built, BuildError>>,
    confusion: Option<Result<Built, BuildError>>,
    resign: Option<Result<Built, BuildError>>,
}

/// A token an attack helper built, and what was checked about it.
#[derive(Debug)]
struct Built {
    token: String,
    note: Note,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Side {
    Header,
    Payload,
}

/// Why text cannot be the header or the claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum JsonError {
    NotObject(Side),
    Invalid(Side, String),
}

impl JsonError {
    fn say(&self, words: &Strings) -> String {
        match self {
            Self::NotObject(side) => words
                .get(match side {
                    Side::Header => "decoder.jwt.header_not_object",
                    Side::Payload => "decoder.jwt.claims_not_object",
                })
                .to_string(),
            Self::Invalid(side, error) => words.format(
                match side {
                    Side::Header => "decoder.jwt.header_invalid",
                    Side::Payload => "decoder.jwt.claims_invalid",
                },
                &[("error", error)],
            ),
        }
    }
}

/// Why a helper built no token: the editors' JSON, or the signer's own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BuildError {
    Json(JsonError),
    Signer(String),
}

impl From<JsonError> for BuildError {
    fn from(why: JsonError) -> Self {
        Self::Json(why)
    }
}

impl BuildError {
    fn say(&self, words: &Strings) -> String {
        match self {
            Self::Json(why) => why.say(words),
            Self::Signer(why) => why.clone(),
        }
    }
}

/// What was checked about a built token.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Note {
    Unsigned,
    Checked {
        valid: bool,
        algorithm: String,
        against: Against,
    },
    Unchecked(String),
}

/// The key a built token was checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Against {
    KeyAbove,
    ThisSecret,
}

impl Note {
    fn say(&self, words: &Strings) -> String {
        match self {
            Self::Unsigned => words.get("decoder.jwt.note.unsigned").to_string(),
            Self::Checked {
                valid,
                algorithm,
                against,
            } => words.format(
                match (valid, against) {
                    (true, Against::KeyAbove) => "decoder.jwt.note.verifies_key",
                    (true, Against::ThisSecret) => "decoder.jwt.note.verifies_secret",
                    (false, Against::KeyAbove) => "decoder.jwt.note.fails_key",
                    (false, Against::ThisSecret) => "decoder.jwt.note.fails_secret",
                },
                &[("alg", algorithm)],
            ),
            Self::Unchecked(error) => {
                words.format("decoder.jwt.note.unchecked", &[("error", error)])
            }
        }
    }
}

impl Workbench {
    fn is_empty(&self) -> bool {
        strip_bearer(&self.input).is_empty()
    }

    /// The key material signing and verifying use.
    pub(super) fn chosen_key(&self) -> &str {
        self.key_choice
            .and_then(|i| self.keys.list().get(i))
            .map_or(self.pasted_key.as_str(), |k| k.material.as_str())
    }

    fn ready(&self) -> bool {
        !self.header.trim().is_empty()
            && !self.payload.trim().is_empty()
            && self.header_error.is_none()
            && self.payload_error.is_none()
    }

    fn set_input(&mut self, value: &str) {
        self.input = value.to_string();
        self.sign_error = None;
        self.result = inspect_jwt(&self.input);
        match token_parts(&self.input).filter(|_| self.result.is_ok()) {
            Some([h, p, _]) => {
                self.header = shown_json(h);
                self.payload = shown_json(p);
            }
            None => {
                self.header.clear();
                self.payload.clear();
            }
        }
        self.header_error = None;
        self.payload_error = None;
        self.changed();
    }

    /// An edit of the header or the claims: once both are JSON objects, the token is built
    /// again from them, its signature kept (so it no longer matches until it is signed).
    fn edit(&mut self, side: Side, text: String) {
        match side {
            Side::Header => self.header = text,
            Side::Payload => self.payload = text,
        }
        self.header_error = object_error(&self.header, Side::Header);
        self.payload_error = object_error(&self.payload, Side::Payload);
        self.sign_error = None;
        if self.ready() {
            self.input = reassemble(&self.input, &self.header, &self.payload);
            self.result = inspect_jwt(&self.input);
            self.changed();
        }
    }

    /// The token or the key changed: what was built from them and whether it verifies is stale.
    fn changed(&mut self) {
        self.helpers = Helpers::default();
        self.reverify();
    }

    fn reverify(&mut self) {
        let key = self.chosen_key();
        let verified =
            (self.result.is_ok() && !key.trim().is_empty()).then(|| jwt_verify(&self.input, key));
        self.verified = verified;
    }

    fn choose_key(&mut self, choice: Option<usize>) {
        self.key_choice = choice;
        self.reverify();
    }

    fn set_pasted_key(&mut self, key: String) {
        self.pasted_key = key;
        self.reverify();
    }

    /// The header and the claims as the token carries them: the editors' layout taken out.
    fn wire(&self) -> (String, String) {
        (compact(&self.header), compact(&self.payload))
    }

    /// Sign the header and claims with the key; the token becomes the result.
    fn sign(&mut self) {
        let (header, payload) = self.wire();
        match jwt_sign(&header, &payload, self.chosen_key()) {
            Ok(token) => {
                self.input = token;
                self.sign_error = None;
                self.result = inspect_jwt(&self.input);
                self.changed();
            }
            Err(e) => self.sign_error = Some(e),
        }
    }

    fn build_none(&mut self) {
        let (header, payload) = self.wire();
        self.helpers.none = Some(alg_none_token(&header, &payload).map(|token| Built {
            token,
            note: Note::Unsigned,
        }));
    }

    fn build_confusion(&mut self) {
        let key = self.chosen_key();
        if key.trim().is_empty() {
            self.helpers.confusion = None;
            return;
        }
        let (header, payload) = self.wire();
        let built = key_confusion_token(&header, &payload, key).map(|token| {
            let note = verified_note(&token, key, Against::KeyAbove);
            Built { token, note }
        });
        self.helpers.confusion = Some(built);
    }

    fn build_resign(&mut self) {
        let secret = &self.resign_secret;
        let (header, payload) = self.wire();
        let built = resign_token(&header, &payload, secret).map(|token| {
            let note = verified_note(&token, secret, Against::ThisSecret);
            Built { token, note }
        });
        self.helpers.resign = Some(built);
    }
}

/// What a built token checks out as against `key`.
fn verified_note(token: &str, key: &str, against: Against) -> Note {
    match jwt_verify(token, key) {
        Ok(v) => Note::Checked {
            valid: v.valid,
            algorithm: v.algorithm.to_string(),
            against,
        },
        Err(e) => Note::Unchecked(e),
    }
}

// ---- Pure helpers -------------------------------------------------------------------------

pub(super) fn strip_bearer(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 7
        && trimmed.as_bytes()[..6].eq_ignore_ascii_case(b"bearer")
        && trimmed.as_bytes()[6].is_ascii_whitespace()
    {
        trimmed[6..].trim()
    } else {
        trimmed
    }
}

pub(super) fn is_insecure_alg(alg: &str) -> bool {
    let lower = alg.trim().to_ascii_lowercase();
    lower.is_empty() || lower == "none" || lower == "missing"
}

/// A token's three dot-separated parts, whatever they hold.
fn token_parts(raw: &str) -> Option<[&str; 3]> {
    let mut parts = strip_bearer(raw).split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) => Some([h, p, s]),
        _ => None,
    }
}

fn b64url_encode(bytes: &[u8]) -> String {
    let out = run_decoder_pipeline(bytes, &[DecoderStep::Base64UrlEncode]);
    String::from_utf8(out.final_output.0).unwrap_or_default()
}

fn decoded_text(segment: &str) -> String {
    let out = run_decoder_pipeline(segment.as_bytes(), &[DecoderStep::Base64UrlDecode]);
    String::from_utf8_lossy(&out.final_output.0).into_owned()
}

/// `json` with its white space laid out again: indented when `pretty`, else none. Only white
/// space changes, so keys keep their order and numbers their digits.
fn layout_json(json: &str, pretty: bool) -> String {
    let mut out = String::with_capacity(json.len());
    let mut depth = 0usize;
    let mut chars = json.chars().filter({
        let (mut quoted, mut escaped) = (false, false);
        move |&c| {
            let keep = quoted || !c.is_ascii_whitespace();
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = quoted;
            } else if c == '"' {
                quoted = !quoted;
            }
            keep
        }
    });
    let line = |out: &mut String, depth: usize| {
        if pretty {
            out.push('\n');
            out.extend(std::iter::repeat_n("  ", depth));
        }
    };
    let (mut quoted, mut escaped) = (false, false);
    let mut next = chars.next();
    while let Some(c) = next {
        next = chars.next();
        if quoted {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
            continue;
        }
        match c {
            '{' | '[' => {
                out.push(c);
                depth += 1;
                if !matches!(next, Some('}' | ']')) {
                    line(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                if !out.ends_with(['{', '[']) {
                    line(&mut out, depth);
                }
                out.push(c);
            }
            ',' => {
                out.push(c);
                line(&mut out, depth);
            }
            ':' if pretty => out.push_str(": "),
            _ => {
                quoted = c == '"';
                out.push(c);
            }
        }
    }
    out
}

/// A segment as its editor shows it: indented where it is JSON, else as it decodes.
fn shown_json(segment: &str) -> String {
    let text = decoded_text(segment);
    if serde_json::from_str::<serde::de::IgnoredAny>(&text).is_ok() {
        layout_json(&text, true)
    } else {
        text
    }
}

/// The editor's JSON as a token carries it; text that is not JSON is left as typed.
fn compact(text: &str) -> String {
    if serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok() {
        layout_json(text, false)
    } else {
        text.to_string()
    }
}

/// The compact token for a header and claims as JSON text (encoded as given) and a signature
/// already in Base64URL.
fn assemble(header: &str, payload: &str, signature: &str) -> String {
    format!(
        "{}.{}.{signature}",
        b64url_encode(header.as_bytes()),
        b64url_encode(payload.as_bytes())
    )
}

/// The token for the editors' header and claims, keeping what is already in `token`: the
/// signature, and each segment whose editor text is still what is shown for it, byte for
/// byte (a segment is not re-encoded from its lossy text unless it was edited).
fn reassemble(token: &str, header: &str, payload: &str) -> String {
    let [h, p, s] = token_parts(token).unwrap_or(["", "", ""]);
    let segment = |kept: &str, text: &str| {
        if !kept.is_empty() && shown_json(kept) == text {
            kept.to_string()
        } else {
            b64url_encode(compact(text).as_bytes())
        }
    };
    format!("{}.{}.{s}", segment(h, header), segment(p, payload))
}

fn parse_object(text: &str, side: Side) -> Result<Map<String, Value>, JsonError> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(JsonError::NotObject(side)),
        Err(e) => Err(JsonError::Invalid(side, e.to_string())),
    }
}

/// Why `text` cannot be the header or the claims, none while it is empty (nothing typed yet).
fn object_error(text: &str, side: Side) -> Option<JsonError> {
    if text.trim().is_empty() {
        return None;
    }
    parse_object(text, side).err()
}

/// The token with the header's `alg` set to `none` and no signature.
pub(super) fn alg_none_token(header: &str, payload: &str) -> Result<String, BuildError> {
    let mut header = parse_object(header, Side::Header)?;
    parse_object(payload, Side::Payload)?;
    header.insert("alg".into(), Value::String("none".into()));
    Ok(assemble(&Value::Object(header).to_string(), payload, ""))
}

/// The token as HS256 signed with `public_key` as the HMAC secret: what a server that picks the
/// algorithm from the header accepts when it holds an RS256 public key.
pub(super) fn key_confusion_token(
    header: &str,
    payload: &str,
    public_key: &str,
) -> Result<String, BuildError> {
    let mut header = parse_object(header, Side::Header)?;
    header.insert("alg".into(), Value::String("HS256".into()));
    jwt_sign(&Value::Object(header).to_string(), payload, public_key).map_err(BuildError::Signer)
}

/// The token signed again with `secret`: HS384 and HS512 are kept, any other algorithm becomes
/// HS256.
pub(super) fn resign_token(
    header: &str,
    payload: &str,
    secret: &str,
) -> Result<String, BuildError> {
    let mut header = parse_object(header, Side::Header)?;
    // The signer knows the names in capitals only, so a header's `hs512` is signed as HS512.
    let alg = match header.get("alg").and_then(Value::as_str) {
        Some(a) if a.eq_ignore_ascii_case("HS384") => "HS384",
        Some(a) if a.eq_ignore_ascii_case("HS512") => "HS512",
        _ => "HS256",
    };
    header.insert("alg".into(), Value::String(alg.into()));
    jwt_sign(&Value::Object(header).to_string(), payload, secret).map_err(BuildError::Signer)
}

// ---- Keys ---------------------------------------------------------------------------------

/// Runs when the pane becomes active: the first time, read the workspace's JWT keys.
pub(super) fn opened(app: &mut App) {
    if app.decoder.jwt.keys == Keys::Idle {
        load_keys(app);
    }
}

pub(crate) fn set_jwt_input(app: &mut App, value: &str) {
    app.decoder.jwt.set_input(value);
}

fn workspace_dir(app: &App) -> Option<std::path::PathBuf> {
    app.host.as_ref().map(|h| h.workspace_dir.clone())
}

fn load_keys(app: &mut App) {
    let Some(dir) = workspace_dir(app) else {
        return;
    };
    app.decoder.jwt.keys = Keys::Loading;
    let read = async move {
        tokio::task::spawn_blocking(move || {
            let root = policy::WorkspaceRoot::open(&dir).map_err(|e| e.to_string())?;
            load_jwt_keys(&root)
        })
        .await
    };
    app.spawn(read, |app, _, result| {
        app.decoder.jwt.keys = match result.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(keys) => Keys::Loaded(keys),
            Err(e) => Keys::Failed(e),
        };
    });
}

/// Write `keys` as the workspace's key list; once written they are the list and `choose` moves
/// the chosen key to match.
fn store_keys(
    app: &mut App,
    keys: Vec<JwtKey>,
    choose: impl FnOnce(Option<usize>) -> Option<usize> + Send + 'static,
) {
    let Some(dir) = workspace_dir(app) else {
        return;
    };
    app.decoder.jwt.keys_saving = true;
    let shown = keys.clone();
    let write = async move {
        tokio::task::spawn_blocking(move || {
            let root = policy::WorkspaceRoot::open(&dir).map_err(|e| e.to_string())?;
            save_jwt_keys(&root, &keys)
        })
        .await
    };
    app.spawn(write, move |app, _, result| {
        app.decoder.jwt.keys_saving = false;
        match result.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(()) => {
                let d = &mut app.decoder.jwt;
                d.key_choice = choose(d.key_choice).filter(|&i| i < shown.len());
                d.keys = Keys::Loaded(shown);
                d.reverify();
            }
            Err(e) => app.toast(Tone::Danger, e),
        }
    });
}

impl Workbench {
    /// The key list a change starts from: only a loaded list with no save running, so a list
    /// still loading (or that failed to) is never written over.
    fn editable_keys(&self) -> Option<Vec<JwtKey>> {
        match &self.keys {
            Keys::Loaded(keys) if !self.keys_saving => Some(keys.clone()),
            _ => None,
        }
    }

    /// The list with the New key fields' key added (one of the same name replaced), and its
    /// index; the fields are emptied. `None` when the list cannot change or the fields are empty.
    fn with_new_key(&mut self) -> Option<(Vec<JwtKey>, usize)> {
        let name = self.new_key_name.trim().to_string();
        let material = self.new_key_material.trim().to_string();
        if name.is_empty() || material.is_empty() {
            return None;
        }
        let mut keys = self.editable_keys()?;
        keys.retain(|k| k.name != name);
        keys.push(JwtKey { name, material });
        self.new_key_name.clear();
        self.new_key_material.clear();
        let at = keys.len() - 1;
        Some((keys, at))
    }
}

fn choice_after_removal(choice: Option<usize>, removed: usize) -> Option<usize> {
    match choice {
        Some(i) if i == removed => None,
        Some(i) if i > removed => Some(i - 1),
        other => other,
    }
}

fn add_key(app: &mut App) {
    if let Some((keys, at)) = app.decoder.jwt.with_new_key() {
        store_keys(app, keys, move |_| Some(at));
    }
}

fn remove_key(app: &mut App, index: usize) {
    let Some(mut keys) = app.decoder.jwt.editable_keys() else {
        return;
    };
    if index >= keys.len() {
        return;
    }
    keys.remove(index);
    store_keys(app, keys, move |choice| choice_after_removal(choice, index));
}

// ---- View ---------------------------------------------------------------------------------

pub(super) fn view(app: &App, size: Size, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let w = &app.decoder.jwt;
    let inner = (app.pane_width(cx, Pane::Decoder) - 2.0 * tk.inset).min(form::COLUMN_W);
    let mut sections = vec![token_part(w, inner, cx), decoded_parts(w, size, inner, cx)];
    if let Ok(res) = &w.result {
        sections.push(checks_section(res, size, cx));
    }
    sections.extend([
        signature_section(app, size, cx),
        helpers_section(w, size, cx),
        forge::section(app, size, cx),
        forge::attack_section(app, size, cx),
    ]);
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "decoder-jwt-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.block)
        .child(form::column(
            "decoder-jwt-column",
            form::sections("decoder-jwt-sections", sections),
        ))
}

/// The token typed or pasted, and below it the same token with its three parts in their own
/// colours.
fn token_part(w: &Workbench, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut well = col()
        .key("decoder-jwt-token-body")
        .w_full()
        .gap(space::SM)
        .child(
            // As tall as the token, so no empty room parts it from its coloured copy.
            ui::text_area(
                "decoder-jwt-input",
                cx.text("decoder.jwt.token_input"),
                &w.input,
            )
            .placeholder(cx.text("decoder.jwt.paste"))
            .mono()
            .height(token_h(&w.input, width, &tk))
            .on_change(|s: &mut App, _, v: String| set_jwt_input(s, &v))
            .build(cx),
        );
    if let Some([h, p, s]) = token_parts(&w.input).filter(|_| !w.is_empty()) {
        let [header, payload, signature] = parts_ink(t);
        let dot = |e: &str| span(e.to_string()).color(t.colors.text_muted);
        let colored = rich([
            span(h.to_string()).color(header),
            dot("."),
            span(p.to_string()).color(payload),
            dot("."),
            span(s.to_string()).color(signature),
        ])
        .key("decoder-jwt-colored")
        .family(Family::Mono)
        .font_size(ui::text::data_size(t))
        .line_height(tk.text.label.line)
        .wrap(true)
        .break_words(true)
        .selectable()
        .w_full();
        let legend =
            |key: &str, words: &str, ink| ui::text::label(t, words).key(key).color(ink).shrink(0.0);
        well = well.child(
            col()
                .w_full()
                .pad_xy(tk.inset, 0.0)
                .pad_edges(weft::Edges {
                    top: 0.0,
                    right: tk.inset,
                    bottom: tk.block,
                    left: tk.inset,
                })
                .gap(space::SM)
                .child(colored)
                .child(
                    row()
                        .key("decoder-jwt-legend")
                        .gap(tk.block)
                        .child(legend("decoder-jwt-legend-header", "Header", header))
                        .child(legend("decoder-jwt-legend-payload", "Payload", payload))
                        .child(legend(
                            "decoder-jwt-legend-signature",
                            cx.text("decoder.jwt.signature"),
                            signature,
                        )),
                ),
        );
    }
    if !w.is_empty()
        && let Err(err) = &w.result
    {
        well = well.child(
            col().w_full().pad_xy(tk.inset, 0.0).child(
                ui::text::label(t, err.clone())
                    .key("decoder-jwt-error")
                    .color(t.colors.danger)
                    .max_lines(3),
            ),
        );
    }
    ui::card(
        ui::part("decoder-jwt-token-part")
            .title(cx.text("decoder.jwt.token"))
            .well(well)
            .build(t),
        t,
    )
}

/// The token editor's height in a box `width` px wide: its wrapped lines, two to
/// [`TOKEN_H`].
fn token_h(token: &str, width: f32, tk: &Tokens) -> f32 {
    let lines = (ui::data_w(tk.text.label.size, token) / (width - 2.0 * tk.inset).max(1.0)).ceil();
    let line = tk.text.label.line;
    (lines.max(2.0) * line + 2.0 * tk.block).min(TOKEN_H)
}

/// The inks of the header, the payload and the signature.
fn parts_ink(t: &weft::Theme) -> [weft::Color; 3] {
    use color::Hue;
    [Hue::Red, Hue::Purple, Hue::Blue].map(|h| color::hue(t, h))
}

/// The header and the claims as JSON to edit, side by side where there is room.
fn decoded_parts(w: &Workbench, size: Size, width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let editable = w.result.is_ok() || w.is_empty();
    let side = |key: &str, title: &str, text: &str, error: &Option<JsonError>, side: Side| {
        let body = if editable {
            let mut c = col().w_full().grow(1.0).min_h(0.0).child(
                ui::text_area(key, title, text)
                    .placeholder("{ }")
                    .mono()
                    .fill()
                    .on_change(move |s: &mut App, _, v: String| s.decoder.jwt.edit(side, v))
                    .build(cx),
            );
            if let Some(err) = error {
                c = c.child(
                    ui::text::label(t, err.say(cx.strings()))
                        .key(format!("{key}-error"))
                        .color(t.colors.danger)
                        .pad_xy(tk.inset, space::SM)
                        .max_lines(3),
                );
            }
            c
        } else {
            col()
                .w_full()
                .grow(1.0)
                .pad_xy(tk.inset, space::MD)
                .child(muted_label(t, cx.text("decoder.jwt.no_decode")).max_lines(2))
        };
        ui::part(format!("{key}-part"))
            .title(title)
            .well(body)
            .build(t)
    };
    let header = side(
        "decoder-jwt-header",
        "Header",
        &w.header,
        &w.header_error,
        Side::Header,
    );
    let claims = side(
        "decoder-jwt-payload",
        "Claims",
        &w.payload,
        &w.payload_error,
        Side::Payload,
    );
    let stacked = size == Size::Compact;
    let height = if stacked { 2.0 * JSON_H } else { JSON_H };
    let split = ui::split(
        "decoder-jwt-json",
        cx.text("decoder.jwt.resize"),
        &w.json_split,
        (width, height),
    )
    .min(220.0, 220.0)
    .stack(stacked);
    ui::card(
        split
            .build(cx, header, claims, |s| &mut s.decoder.jwt.json_split)
            .w_full()
            .h(height),
        t,
    )
}

/// What the audit says about the token: signature present, expiry and the findings.
fn checks_section(res: &JwtInspectionResult, size: Size, cx: &Cx) -> El<App> {
    let (sig, sig_tone) = if res.signature_b64.is_empty() {
        (cx.text("decoder.jwt.sig_empty"), Tone::Danger)
    } else {
        (cx.text("decoder.jwt.sig_present"), Tone::Neutral)
    };
    let (exp, exp_tone) = match res.expired {
        None => (cx.text("decoder.jwt.no_exp"), Tone::Warning),
        Some(true) => (cx.text("decoder.jwt.expired"), Tone::Warning),
        Some(false) => (cx.text("decoder.jwt.active"), Tone::Success),
    };
    let mut rows = vec![
        form::row(
            cx,
            "decoder-jwt-sig",
            size,
            cx.text("decoder.jwt.signature"),
            "",
            ui::tag(cx, sig, sig_tone),
        ),
        form::row(
            cx,
            "decoder-jwt-exp",
            size,
            cx.text("decoder.jwt.expiry"),
            "",
            ui::tag(cx, exp, exp_tone),
        ),
    ];
    for (i, f) in res.findings.iter().enumerate() {
        rows.push(form::row(
            cx,
            &format!("decoder-jwt-finding-{i}"),
            size,
            &f.code,
            &f.message,
            ui::tag(
                cx,
                cx.text(severity_key(&f.severity)),
                ui::tool::severity_tone(&f.severity),
            ),
        ));
    }
    let flagged = res.findings.len();
    let description = if flagged == 0 {
        cx.text("decoder.jwt.none_flagged").to_string()
    } else {
        cx.plural("decoder.jwt.flagged", flagged as f64, &[("n", &flagged)])
    };
    form::section(
        cx,
        "decoder-jwt-checks",
        cx.text("decoder.jwt.checks"),
        Some(&description),
        rows,
    )
}

/// The algorithm, the key or secret, whether the signature verifies, signing with the key, and
/// the workspace's key list.
fn signature_section(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let w = &d.jwt;

    let (alg, alg_tone) = match &w.result {
        Ok(res) => (
            res.algorithm.clone(),
            if is_insecure_alg(&res.algorithm) {
                Tone::Danger
            } else {
                Tone::Neutral
            },
        ),
        Err(_) => (
            cx.text("decoder.jwt.not_decoded").to_string(),
            Tone::Neutral,
        ),
    };
    let keys = w.keys.list();
    let mut choices: Vec<String> = keys.iter().map(|k| k.name.clone()).collect();
    choices.push(cx.text("decoder.jwt.pasted_key").to_string());
    let chosen = w
        .key_choice
        .filter(|&i| i < keys.len())
        .unwrap_or(keys.len());
    let key_select = ui::select("decoder-jwt-key", cx.text("decoder.jwt.key_source"))
        .options(choices.iter().map(String::as_str))
        .selected(Some(chosen))
        .open(d.open == Some(Open::JwtKey))
        .on_open(opener(Open::JwtKey))
        .on_choose(|s: &mut App, i| {
            s.decoder.open = None;
            let choice = (i < s.decoder.jwt.keys.list().len()).then_some(i);
            s.decoder.jwt.choose_key(choice);
        })
        .max_w(FIELD_W)
        .build(cx);
    let key_empty = w.chosen_key().trim().is_empty();

    let mut rows = vec![
        form::row(
            cx,
            "decoder-jwt-alg",
            size,
            cx.text("decoder.jwt.algorithm"),
            cx.text("decoder.jwt.algorithm_help"),
            ui::tag(cx, alg, alg_tone),
        ),
        form::row(
            cx,
            "decoder-jwt-key-row",
            size,
            cx.text("decoder.jwt.key_source"),
            cx.text("decoder.jwt.key_source_help"),
            key_select,
        ),
    ];
    if w.key_choice.is_none() {
        rows.push(form::stacked(
            cx,
            "decoder-jwt-pasted-key-row",
            cx.text("decoder.jwt.secret_or_key"),
            cx.text("decoder.jwt.secret_or_key_help"),
            ui::text_area(
                "decoder-jwt-pasted-key",
                cx.text("decoder.jwt.pasted_name"),
                &w.pasted_key,
            )
            .placeholder(cx.text("decoder.jwt.pasted_placeholder"))
            .mono()
            .height(84.0)
            .on_change(|s: &mut App, _, v: String| s.decoder.jwt.set_pasted_key(v))
            .build(cx),
        ));
    }
    rows.push(
        col()
            .key("decoder-jwt-verify-result")
            .w_full()
            .pad_xy(0.0, tk.block)
            .child(verify_result(w, cx)),
    );
    rows.push(form::row(
        cx,
        "decoder-jwt-sign-row",
        size,
        cx.text("decoder.jwt.sign"),
        cx.text("decoder.jwt.sign_help"),
        ui::button(
            cx,
            "decoder-jwt-sign-btn",
            cx.text("decoder.jwt.sign"),
            Kind::Quiet,
        )
        .disabled(key_empty || !w.ready())
        .on_press(|s: &mut App, _| s.decoder.jwt.sign())
        .build(cx),
    ));
    if let Some(err) = &w.sign_error {
        rows.push(
            col().w_full().pad_xy(0.0, tk.block).child(
                ui::text::label(t, cx.format("decoder.jwt.sign_failed", &[("error", err)]))
                    .key("decoder-jwt-sign-error")
                    .color(t.colors.danger),
            ),
        );
    }
    rows.push(keys_list(app, size, cx));
    form::section(
        cx,
        "decoder-jwt-signature",
        cx.text("decoder.jwt.verify"),
        Some(cx.text("decoder.jwt.verify_help")),
        rows,
    )
}

/// Whether the signature verifies, said plainly: it does, it does not, it cannot be checked, or
/// there is no key yet.
fn verify_result(w: &Workbench, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let unsigned = w
        .result
        .as_ref()
        .is_ok_and(|r| is_insecure_alg(&r.algorithm));
    if unsigned {
        return verdict(
            t,
            "decoder-jwt-unsigned",
            Tone::Warning,
            cx.text("decoder.jwt.unsigned"),
            cx.text("decoder.jwt.unsigned_help").to_string(),
        );
    }
    match &w.verified {
        Some(Ok(v)) if v.valid => verdict(
            t,
            "decoder-jwt-valid",
            Tone::Success,
            cx.text("decoder.jwt.valid"),
            cx.format("decoder.jwt.matches", &[("alg", &v.algorithm)]),
        ),
        Some(Ok(v)) => verdict(
            t,
            "decoder-jwt-invalid",
            Tone::Danger,
            cx.text("decoder.jwt.invalid"),
            cx.format("decoder.jwt.mismatch", &[("alg", &v.algorithm)]),
        ),
        Some(Err(e)) => verdict(
            t,
            "decoder-jwt-unverifiable",
            Tone::Danger,
            cx.text("decoder.jwt.unverifiable"),
            e.clone(),
        ),
        None => {
            let words = cx.text(if w.is_empty() || w.result.is_err() {
                "decoder.jwt.paste_to_check"
            } else {
                "decoder.jwt.key_to_check"
            });
            muted_label(t, words).key("decoder-jwt-no-key")
        }
    }
}

/// Three ways to build a new token from the header and claims above, each showing the token.
fn helpers_section(w: &Workbench, size: Size, cx: &Cx) -> El<App> {
    let ready = w.ready();
    let key_empty = w.chosen_key().trim().is_empty();
    let with_result = |line: El<App>, key: &str, shown: &Option<Result<Built, BuildError>>| {
        col()
            .w_full()
            .child(line)
            .children(shown.as_ref().map(|r| built_result(cx, key, r)))
    };
    let rows = vec![
        with_result(
            form::row(
                cx,
                "decoder-jwt-helper-none",
                size,
                cx.text("decoder.jwt.alg_none"),
                cx.text("decoder.jwt.alg_none_help"),
                ui::button(
                    cx,
                    "decoder-jwt-none-btn",
                    cx.text("decoder.jwt.build"),
                    Kind::Quiet,
                )
                .disabled(!ready)
                .on_press(|s: &mut App, _| s.decoder.jwt.build_none())
                .build(cx),
            ),
            "decoder-jwt-none",
            &w.helpers.none,
        ),
        with_result(
            form::row(
                cx,
                "decoder-jwt-helper-confusion",
                size,
                cx.text("decoder.jwt.confusion"),
                cx.text("decoder.jwt.confusion_help"),
                ui::button(
                    cx,
                    "decoder-jwt-confusion-btn",
                    cx.text("decoder.jwt.build"),
                    Kind::Quiet,
                )
                .disabled(!ready || key_empty)
                .on_press(|s: &mut App, _| s.decoder.jwt.build_confusion())
                .build(cx)
                .tooltip(cx.text(if key_empty {
                    "decoder.jwt.confusion_needs_key"
                } else {
                    "decoder.jwt.confusion_tip"
                })),
            ),
            "decoder-jwt-confusion",
            &w.helpers.confusion,
        ),
        with_result(
            form::row(
                cx,
                "decoder-jwt-helper-resign",
                size,
                cx.text("decoder.jwt.resign_title"),
                cx.text("decoder.jwt.resign_help"),
                ui::controls(
                    cx,
                    [
                        ui::field(
                            cx,
                            "decoder-jwt-resign-secret",
                            cx.text("decoder.jwt.resign_name"),
                            w.resign_secret.clone(),
                        )
                        .placeholder(cx.text("decoder.jwt.secret"))
                        .on_change(|s: &mut App, _, v| s.decoder.jwt.resign_secret = v)
                        .build(cx)
                        .w(160.0),
                        ui::button(
                            cx,
                            "decoder-jwt-resign-btn",
                            cx.text("decoder.jwt.resign"),
                            Kind::Quiet,
                        )
                        .disabled(!ready || w.resign_secret.is_empty())
                        .on_press(|s: &mut App, _| s.decoder.jwt.build_resign())
                        .build(cx),
                    ],
                ),
            ),
            "decoder-jwt-resigned",
            &w.helpers.resign,
        ),
    ];
    form::section(
        cx,
        "decoder-jwt-helpers",
        cx.text("decoder.jwt.helpers"),
        Some(cx.text("decoder.jwt.helpers_help")),
        rows,
    )
}

/// The token a helper built, with what was checked about it, or why it could not be built.
fn built_result(cx: &Cx, key: &str, shown: &Result<Built, BuildError>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let body = col()
        .key(format!("{key}-result"))
        .w_full()
        .gap(tk.gap)
        .pad_xy(0.0, tk.block);
    match shown {
        Err(e) => body.child(
            ui::text::label(
                t,
                cx.format(
                    "decoder.jwt.build_failed",
                    &[("error", &e.say(cx.strings()))],
                ),
            )
            .key(format!("{key}-error"))
            .color(t.colors.danger),
        ),
        Ok(built) => {
            let (copy, load) = (built.token.clone(), built.token.clone());
            body.child(
                ui::code_view(
                    format!("{key}-token"),
                    built.token.clone(),
                    ui::text_version(&built.token),
                )
                .max_height(TOKEN_H)
                .build(cx),
            )
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        ui::text::label(t, built.note.say(cx.strings()))
                            .key(format!("{key}-note"))
                            .color(t.colors.text_muted)
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0)
                            .max_lines(2),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("{key}-use"),
                            cx.text("decoder.jwt.use_token"),
                            Kind::Ghost,
                        )
                        .on_press(move |s: &mut App, _| set_jwt_input(s, &load))
                        .build(cx)
                        .shrink(0.0),
                    )
                    .child(
                        ui::icon_button(
                            cx,
                            &format!("{key}-copy"),
                            cx.text("decoder.jwt.copy_token"),
                            Builtin::Copy,
                        )
                        .on_press(move |s: &mut App, act| {
                            act.copy(copy.clone());
                            s.toast(Tone::Neutral, s.text("decoder.jwt.copied_token"));
                        })
                        .build(cx)
                        .shrink(0.0),
                    ),
            )
        }
    }
}

/// The workspace's key list: loading, failed, empty, or the keys by name; and the add form.
fn keys_list(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let mut list = col()
        .key("decoder-jwt-keys")
        .w_full()
        .gap(tk.gap)
        .pad_xy(0.0, tk.block);
    list = match &d.jwt.keys {
        Keys::Idle | Keys::Loading => list.child(
            ui::text::label(t, cx.text("decoder.jwt.keys_loading"))
                .key("decoder-jwt-keys-loading")
                .color(t.colors.text_muted),
        ),
        Keys::Failed(e) => list.child(
            ui::text::label(t, cx.format("decoder.jwt.keys_failed", &[("error", e)]))
                .key("decoder-jwt-keys-error")
                .color(t.colors.danger),
        ),
        Keys::Loaded(keys) if keys.is_empty() => list.child(
            ui::text::label(t, cx.text("decoder.jwt.keys_empty"))
                .key("decoder-jwt-keys-empty")
                .color(t.colors.text_muted),
        ),
        Keys::Loaded(keys) => keys.iter().enumerate().fold(list, |list, (i, key)| {
            list.child(
                row()
                    .key(format!("decoder-jwt-key-{i}"))
                    .w_full()
                    .h(tk.control_h)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::text::label(t, key.name.clone()).w(0.0).grow(1.0))
                    .child(
                        ui::icon_button(
                            cx,
                            &format!("decoder-jwt-key-remove-{i}"),
                            &cx.format("decoder.jwt.remove_key_named", &[("name", &key.name)]),
                            Builtin::Close,
                        )
                        .disabled(d.jwt.keys_saving)
                        .on_press(move |s: &mut App, _| remove_key(s, i))
                        .build(cx)
                        .tooltip(cx.text("decoder.jwt.remove_key")),
                    ),
            )
        }),
    };
    let can_add = matches!(d.jwt.keys, Keys::Loaded(_))
        && !d.jwt.keys_saving
        && !d.jwt.new_key_name.trim().is_empty()
        && !d.jwt.new_key_material.trim().is_empty();
    list.child(form::row(
        cx,
        "decoder-jwt-key-name-row",
        size,
        cx.text("decoder.jwt.new_key"),
        cx.text("decoder.jwt.new_key_help"),
        ui::controls(
            cx,
            [
                ui::field(
                    cx,
                    "decoder-jwt-key-name",
                    cx.text("decoder.jwt.key_name"),
                    d.jwt.new_key_name.clone(),
                )
                .placeholder("Staging HS256")
                .on_change(|s: &mut App, _, v| s.decoder.jwt.new_key_name = v)
                .build(cx)
                .w(160.0),
                ui::button(
                    cx,
                    "decoder-jwt-key-add",
                    cx.text("decoder.jwt.add_key"),
                    Kind::Quiet,
                )
                .disabled(!can_add)
                .on_press(|s: &mut App, _| add_key(s))
                .build(cx),
            ],
        ),
    ))
    .child(
        ui::text_area(
            "decoder-jwt-key-material",
            cx.text("decoder.jwt.material"),
            &d.jwt.new_key_material,
        )
        .placeholder(cx.text("decoder.jwt.material_placeholder"))
        .mono()
        .height(64.0)
        .on_change(|s: &mut App, _, v: String| s.decoder.jwt.new_key_material = v)
        .build(cx),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use proxy::jwt_attack::{JwtForgeOptions, forge_jwt_variants};

    use super::*;

    const SAMPLE: &str =
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyLTEwMSIsInJvbGUiOiJhdWRpdG9yIn0.";
    const HEADER: &str = r#"{"alg":"HS256","typ":"JWT"}"#;
    const CLAIMS: &str = r#"{"sub":"user-101","role":"auditor"}"#;
    const PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEexample\n-----END PUBLIC KEY-----\n";

    /// A workbench holding `token`, with `key` as its pasted key.
    fn bench(token: &str, key: &str) -> Workbench {
        let mut w = Workbench::default();
        w.set_input(token);
        w.set_pasted_key(key.to_string());
        w
    }

    fn valid(w: &Workbench) -> Option<bool> {
        w.verified.as_ref().map(|v| v.as_ref().unwrap().valid)
    }

    fn signature(token: &str) -> &str {
        token_parts(token).unwrap()[2]
    }

    fn words() -> Strings {
        crate::i18n::catalogs().unwrap().strings_for::<&str>(&[])
    }

    #[test]
    fn hs256_verifies_with_the_right_secret_and_not_the_wrong_one() {
        let token = jwt_sign(HEADER, CLAIMS, "right").unwrap();
        assert_eq!(valid(&bench(&token, "right")), Some(true));
        assert_eq!(valid(&bench(&token, "wrong")), Some(false));
        assert_eq!(valid(&bench(&token, "")), None, "no key, nothing checked");
        // The key can change after the token: the result follows it.
        let mut w = bench(&token, "wrong");
        w.set_pasted_key("right".to_string());
        assert_eq!(valid(&w), Some(true));
    }

    #[test]
    fn re_signing_changes_the_signature_and_verifies_with_the_new_secret() {
        let token = jwt_sign(HEADER, CLAIMS, "old").unwrap();
        let mut w = bench(&token, "old");
        w.resign_secret = "new".to_string();
        w.build_resign();
        let built = w.helpers.resign.take().unwrap().unwrap();
        assert_ne!(signature(&built.token), signature(&token));
        assert!(jwt_verify(&built.token, "new").unwrap().valid);
        assert!(!jwt_verify(&built.token, "old").unwrap().valid);
        assert!(built.note.say(&words()).contains("Verifies as HS256"));
    }

    #[test]
    fn re_signing_keeps_hs512_and_turns_other_algorithms_into_hs256() {
        let hs512 = r#"{"alg":"HS512","typ":"JWT"}"#;
        let token = resign_token(hs512, CLAIMS, "k").unwrap();
        assert_eq!(jwt_verify(&token, "k").unwrap().algorithm, "HS512");
        let token = resign_token(r#"{"alg":"RS256"}"#, CLAIMS, "k").unwrap();
        assert_eq!(jwt_verify(&token, "k").unwrap().algorithm, "HS256");
        assert!(resign_token("{not json", CLAIMS, "k").is_err());
    }

    #[test]
    fn alg_none_has_an_empty_signature_and_says_none() {
        let token = jwt_sign(HEADER, CLAIMS, "secret").unwrap();
        let mut w = bench(&token, "secret");
        w.build_none();
        let built = w.helpers.none.take().unwrap().unwrap();
        let res = inspect_jwt(&built.token).unwrap();
        assert_eq!(res.algorithm, "none");
        assert_eq!(res.header_json["alg"], "none");
        assert_eq!(
            res.header_json["typ"], "JWT",
            "the rest of the header stays"
        );
        assert_eq!(res.payload_json["role"], "auditor");
        assert!(res.signature_b64.is_empty());
        assert!(built.token.ends_with('.'));
    }

    #[test]
    fn key_confusion_verifies_as_hs256_with_the_public_key_bytes() {
        let rs256 = assemble(r#"{"alg":"RS256","typ":"JWT"}"#, CLAIMS, "c2ln");
        let mut w = bench(&rs256, PUBLIC_KEY);
        w.build_confusion();
        let built = w.helpers.confusion.take().unwrap().unwrap();
        let v = jwt_verify(&built.token, PUBLIC_KEY).unwrap();
        assert_eq!(v.algorithm, "HS256");
        assert!(v.valid);
        assert!(!jwt_verify(&built.token, "other").unwrap().valid);
        assert!(built.note.say(&words()).contains("the key above"));
        // No key, nothing to confuse.
        assert!(key_confusion_token(HEADER, CLAIMS, "").is_err());
    }

    #[test]
    fn re_signing_keeps_the_hmac_family_of_a_lowercase_alg() {
        let token = resign_token(r#"{"alg":"hs512"}"#, CLAIMS, "k").unwrap();
        let v = jwt_verify(&token, "k").unwrap();
        assert_eq!(v.algorithm, "HS512");
        assert!(v.valid);
        let token = resign_token(r#"{"alg":"Hs384"}"#, CLAIMS, "k").unwrap();
        assert_eq!(jwt_verify(&token, "k").unwrap().algorithm, "HS384");
    }

    #[test]
    fn editing_one_segment_leaves_the_other_byte_for_byte() {
        // A header segment as another encoder wrote it, with padding.
        let header = format!("{}==", b64url_encode(br#"{"alg":"HS256" }"#));
        let token = format!("{header}.{}.c2ln", b64url_encode(CLAIMS.as_bytes()));
        let mut w = Workbench::default();
        w.set_input(&token);
        assert!(w.result.is_ok(), "{:?}", w.result);
        w.edit(Side::Payload, r#"{"sub":"other"}"#.into());
        let [h, p, s] = token_parts(&w.input).unwrap();
        assert_eq!(h, header, "the header was not edited");
        assert_eq!(s, "c2ln");
        assert_eq!(decoded_text(p), r#"{"sub":"other"}"#);
    }

    #[test]
    fn indenting_the_claims_keeps_key_order_digits_and_strings() {
        let wire = r#"{"z":4102444800.50,"a":["{ , }\\\" :",{}],"b":[]}"#;
        let shown = layout_json(wire, true);
        assert!(
            shown.contains("\n  \"z\": 4102444800.50,\n  \"a\": [\n"),
            "{shown}"
        );
        assert_eq!(layout_json(&shown, false), wire);
    }

    #[test]
    fn key_confusion_with_no_key_builds_nothing() {
        let token = jwt_sign(HEADER, CLAIMS, "k").unwrap();
        let mut w = bench(&token, "  ");
        w.build_confusion();
        assert!(w.helpers.confusion.is_none());
    }

    #[test]
    fn editing_the_claims_builds_the_token_again_and_keeps_its_signature() {
        let token = jwt_sign(HEADER, CLAIMS, "k").unwrap();
        let mut w = bench(&token, "k");
        assert_eq!(compact(&w.payload), CLAIMS);
        assert!(w.payload.contains("\n  "), "shown indented: {}", w.payload);
        w.edit(
            Side::Payload,
            r#"{"sub":"user-101","role":"admin"}"#.to_string(),
        );
        let res = inspect_jwt(&w.input).unwrap();
        assert_eq!(res.payload_json["role"], "admin");
        assert_eq!(signature(&w.input), signature(&token));
        assert_eq!(
            valid(&w),
            Some(false),
            "the old signature no longer matches"
        );
        w.sign();
        assert_eq!(valid(&w), Some(true), "signing again makes it verify");
        // Not JSON: said so, and the token stays as it was.
        let before = w.input.clone();
        w.edit(Side::Header, "{\"alg\":".to_string());
        assert!(w.header_error.is_some());
        assert_eq!(w.input, before);
        w.edit(Side::Header, r#"["a"]"#.to_string());
        let why = w.header_error.as_ref().unwrap().say(&words());
        assert!(why.contains("JSON object"));
    }

    #[test]
    fn a_token_is_built_from_the_editors_when_the_field_is_empty() {
        let mut w = Workbench::default();
        w.edit(Side::Header, HEADER.to_string());
        assert!(w.input.is_empty(), "claims are still missing");
        w.edit(Side::Payload, CLAIMS.to_string());
        assert_eq!(inspect_jwt(&w.input).unwrap().algorithm, "HS256");
        assert!(w.input.ends_with('.'), "unsigned until it is signed");
    }

    #[test]
    fn forge_cracks_a_weak_secret_and_offers_the_variants() {
        let token = jwt_sign(HEADER, CLAIMS, "secret").unwrap();
        let forged = forge_jwt_variants(&token, &JwtForgeOptions::default()).unwrap();
        assert_eq!(forged.cracked_secret.as_deref(), Some("secret"));
        assert!(forged.variants.iter().any(|v| v.id == "alg-none-none"));
        assert!(
            forged
                .variants
                .iter()
                .any(|v| v.id == "weak-secret-resigned")
        );
    }

    const EC_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2KRiMohYjlrQ==\n-----END PUBLIC KEY-----";
    /// RFC 7515 appendix A.3.
    const ES256_TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

    #[test]
    fn a_pasted_public_key_verifies_an_es256_token_and_a_different_key_does_not() {
        let mut w = Workbench::default();
        w.set_input(ES256_TOKEN);
        w.set_pasted_key(EC_PUBLIC_KEY.into());
        assert!(matches!(&w.verified, Some(Ok(v)) if v.valid));
        w.set_pasted_key("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----".into());
        assert!(!matches!(&w.verified, Some(Ok(v)) if v.valid));
    }

    #[test]
    fn the_key_list_changes_only_when_loaded_and_not_saving() {
        let key = |n: &str| JwtKey {
            name: n.into(),
            material: "s".into(),
        };
        let mut d = Workbench {
            new_key_name: "new".into(),
            new_key_material: "secret".into(),
            ..Workbench::default()
        };
        for keys in [Keys::Idle, Keys::Loading, Keys::Failed("unreadable".into())] {
            d.keys = keys;
            assert!(d.with_new_key().is_none());
            assert_eq!(d.new_key_name, "new", "the typed key is kept");
        }
        d.keys = Keys::Loaded(vec![key("a"), key("new")]);
        d.keys_saving = true;
        assert!(d.with_new_key().is_none());
        assert!(d.editable_keys().is_none());
        d.keys_saving = false;
        let (keys, at) = d.with_new_key().unwrap_or_default();
        assert_eq!(
            keys.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(),
            ["a", "new"]
        );
        assert_eq!(at, 1);
        assert!(d.new_key_name.is_empty());
        assert_eq!(
            d.key_choice, None,
            "the choice moves only once the save succeeds"
        );

        assert_eq!(choice_after_removal(Some(2), 0), Some(1));
        assert_eq!(choice_after_removal(Some(0), 0), None);
        assert_eq!(choice_after_removal(Some(0), 1), Some(0));
    }

    #[test]
    fn jwt_alg_none_verify_and_bearer_prefix() {
        let res = inspect_jwt(&format!("Bearer {SAMPLE}")).unwrap();
        assert!(is_insecure_alg(&res.algorithm));
        assert!(inspect_jwt("a.b").is_err());
        assert!(inspect_jwt("").is_err());
        assert_eq!(strip_bearer("  bearer\tx.y.z "), "x.y.z");
        assert_eq!(strip_bearer("Bearé"), "Bearé");
    }

    #[test]
    fn jwt_inspection_flags_insecure_sample_token() {
        let res = inspect_jwt(SAMPLE).unwrap();
        assert_eq!(res.algorithm, "none");
        assert!(res.signature_b64.is_empty());
        assert!(res.findings.iter().any(|f| f.code == "JWT-ALG-NONE"));
        assert!(res.findings.iter().any(|f| f.code == "JWT-EMPTY-SIG"));
        assert!(res.findings.iter().any(|f| f.code == "JWT-MISSING-EXP"));
    }
}
