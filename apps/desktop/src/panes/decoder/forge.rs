//! The JWT Workbench's forge: every attack token built from the token above (alg none, key
//! confusion, weak-secret cracking, kid injection, embedded jwk, jku and x5u), and sending a
//! chosen set to a target within workspace scope.

use std::collections::HashSet;
use std::fmt::Display;

use proxy::active::AuditRequest;
use proxy::intruder::{AttackContext, AttackControl};
use proxy::jwt_attack::{
    JwtAttackReport, JwtForgeOptions, JwtForgeResult, JwtProbeSummary, JwtVariant,
    forge_jwt_variants, run_jwt_attack,
};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, row};

use super::jwt::set_jwt_input;
use super::{muted_label, verdict};
use crate::App;
use crate::http_text::parse_request;
use crate::panes::editor::token::strip_bearer;
use ui::{self, Kind, Size, Tokens, form, space};

const MAX_ATTACK_VARIANTS: usize = 64;
/// What the claims field asks for, shown as its placeholder and in its help.
const CLAIMS_EXAMPLE: &str = "{\"role\":\"admin\"}";
/// A single-line field at the end of a form row.
const FIELD_W: f32 = 260.0;

/// What the forge and the attack on a target keep.
#[derive(Default)]
pub(super) struct Forge {
    /// A JSON object of claims to set in every variant.
    claims: String,
    secrets: String,
    callback_url: String,
    forged: Option<JwtForgeResult>,
    error: Option<ForgeError>,
    excluded: HashSet<String>,
    origin: String,
    raw: String,
    busy: bool,
    report: Option<JwtAttackReport>,
}

impl Forge {
    fn chosen_variants(&self) -> Vec<JwtVariant> {
        self.forged
            .as_ref()
            .map(|f| {
                f.variants
                    .iter()
                    .filter(|v| !self.excluded.contains(&v.id))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Why nothing was forged: the claims to change, or the forger's own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ForgeError {
    NotObject,
    NotJson(String),
    Forger(String),
}

impl ForgeError {
    fn say(&self, format: impl Fn(&str, &[(&str, &dyn Display)]) -> String) -> String {
        match self {
            Self::NotObject => format(
                "decoder.forge.claims_not_object",
                &[("example", &CLAIMS_EXAMPLE)],
            ),
            Self::NotJson(e) => format("decoder.forge.claims_not_json", &[("error", e)]),
            Self::Forger(why) => why.clone(),
        }
    }
}

/// What the forge builds with: the chosen key as a PEM for key confusion when it is one, the
/// secrets to try, the claims to change, and the callback.
fn forge_options(key: &str, f: &Forge) -> Result<JwtForgeOptions, ForgeError> {
    let key = key.trim();
    let claims = f.claims.trim();
    let claim_overrides = if claims.is_empty() {
        serde_json::Map::new()
    } else {
        match serde_json::from_str(claims) {
            Ok(serde_json::Value::Object(map)) => map,
            Ok(_) => return Err(ForgeError::NotObject),
            Err(e) => return Err(ForgeError::NotJson(e.to_string())),
        }
    };
    Ok(JwtForgeOptions {
        public_key_pem: key.contains("-----BEGIN").then(|| key.to_string()),
        secret_wordlist: f
            .secrets
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
        claim_overrides,
        callback_url: (!f.callback_url.trim().is_empty())
            .then(|| f.callback_url.trim().to_string()),
    })
}

fn run_forge(app: &mut App) {
    let token = strip_bearer(&app.decoder.jwt.input).to_string();
    let opts = match forge_options(app.decoder.jwt.chosen_key(), &app.decoder.forge) {
        Ok(opts) => opts,
        Err(err) => {
            app.decoder.forge.error = Some(err);
            return;
        }
    };
    match forge_jwt_variants(&token, &opts) {
        Ok(res) => {
            let count = res.variants.len();
            let cracked = res.cracked_secret.clone();
            let f = &mut app.decoder.forge;
            f.forged = Some(res);
            f.error = None;
            f.excluded.clear();
            f.report = None;
            if let Some(secret) = cracked {
                let words = app.plural(
                    "decoder.forge.cracked_toast",
                    count as f64,
                    &[("secret", &secret), ("n", &count)],
                );
                app.toast(Tone::Warning, words);
            } else {
                let words =
                    app.plural("decoder.forge.forged_toast", count as f64, &[("n", &count)]);
                app.toast(Tone::Success, words);
            }
        }
        Err(err) => {
            app.toast(Tone::Danger, err.clone());
            app.decoder.forge.error = Some(ForgeError::Forger(err));
        }
    }
}

fn run_attack(app: &mut App) {
    if app.decoder.forge.busy {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("decoder.forge.no_workspace"));
        return;
    };
    let chosen = app.decoder.forge.chosen_variants();
    if chosen.is_empty() || chosen.len() > MAX_ATTACK_VARIANTS {
        let words = app.format("decoder.forge.pick", &[("max", &MAX_ATTACK_VARIANTS)]);
        app.toast(Tone::Danger, words);
        return;
    }
    let need_origin = app.text("decoder.forge.need_origin");
    let request = match build_audit_request(
        &app.decoder.forge.origin,
        &app.decoder.forge.raw,
        &need_origin,
    ) {
        Ok(req) => req,
        Err(err) => {
            app.toast(Tone::Danger, err);
            return;
        }
    };
    let token = strip_bearer(&app.decoder.jwt.input).to_string();
    app.decoder.forge.busy = true;
    app.decoder.forge.report = None;
    app.spawn(
        async move {
            let policy = host.scope.lock().await.for_operator();
            let pacer = host.pacer.lock().await.clone();
            let ctx = AttackContext {
                policy: &policy,
                pacer: &pacer,
                store: &host.store,
                blobs: Some(&host.blobs),
                bus: Some(&host.bus),
                sessions: Some(&host.sessions),
            };
            run_jwt_attack(&request, &token, &chosen, ctx, &AttackControl::default()).await
        },
        |app, _, report| {
            app.decoder.forge.busy = false;
            if let Some(err) = &report.error {
                app.toast(Tone::Danger, err.clone());
            } else {
                let accepted = report.results.iter().filter(|r| r.accepted).count();
                let tone = if accepted > 0 {
                    Tone::Danger
                } else {
                    Tone::Neutral
                };
                let words = app.format(
                    "decoder.forge.finished",
                    &[("accepted", &accepted), ("total", &report.results.len())],
                );
                app.toast(tone, words);
            }
            app.decoder.forge.report = Some(report);
        },
    );
}

/// Forge every variant from the token above, with the wordlist and callback it is given, and
/// show them to pick from.
pub(super) fn section(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let f = &d.forge;
    let well = |key: &str, label: &str, value: &str, ph: &str, set: fn(&mut Forge, String)| {
        ui::text_area(key, label, value)
            .placeholder(ph)
            .mono()
            .height(84.0)
            .on_change(move |s: &mut App, _, v: String| set(&mut s.decoder.forge, v))
            .build(cx)
    };
    let mut rows = vec![
        form::row(
            cx,
            "decoder-jwt-forge-row",
            size,
            cx.text("decoder.forge.forge"),
            cx.text("decoder.forge.forge_help"),
            ui::button(
                cx,
                "decoder-jwt-forge",
                cx.text("decoder.forge.forge"),
                Kind::Primary,
            )
            .icon(Builtin::Play)
            .disabled(strip_bearer(&d.jwt.input).is_empty())
            .on_press(|s: &mut App, _| run_forge(s))
            .build(cx),
        ),
        form::stacked(
            cx,
            "decoder-jwt-claims-row",
            cx.text("decoder.forge.claims"),
            cx.format("decoder.forge.claims_help", &[("example", &CLAIMS_EXAMPLE)]),
            well(
                "decoder-jwt-claims",
                cx.text("decoder.forge.claims_name"),
                &f.claims,
                CLAIMS_EXAMPLE,
                |f, v| f.claims = v,
            ),
        ),
        form::stacked(
            cx,
            "decoder-jwt-secrets-row",
            cx.text("decoder.forge.secrets"),
            cx.text("decoder.forge.secrets_help"),
            well(
                "decoder-jwt-secrets",
                cx.text("decoder.forge.secrets_name"),
                &f.secrets,
                "my-secret\nstaging-jwt-key",
                |f, v| f.secrets = v,
            ),
        ),
        form::row(
            cx,
            "decoder-jwt-callback-row",
            size,
            cx.text("decoder.forge.callback"),
            cx.text("decoder.forge.callback_help"),
            ui::field(
                cx,
                "decoder-jwt-callback",
                cx.text("decoder.forge.callback"),
                f.callback_url.clone(),
            )
            .placeholder("https://…")
            .on_change(|s: &mut App, _, v| s.decoder.forge.callback_url = v)
            .build(cx)
            .w(FIELD_W),
        ),
    ];
    if let Some(err) = &f.error {
        rows.push(col().w_full().pad_xy(0.0, tk.block).child(verdict(
            t,
            "decoder-jwt-forge-error",
            Tone::Danger,
            cx.text("decoder.forge.error"),
            err.say(|key, args| cx.format(key, args)),
        )));
    }
    if let Some(forged) = &f.forged {
        if let Some(secret) = &forged.cracked_secret {
            rows.push(col().w_full().pad_xy(0.0, tk.block).child(verdict(
                t,
                "decoder-jwt-cracked",
                Tone::Danger,
                cx.text("decoder.forge.cracked"),
                cx.format("decoder.forge.signed_with", &[("secret", secret)]),
            )));
        }
        rows.push(variants_list(app, forged, cx));
    }
    form::section(
        cx,
        "decoder-jwt-forge-section",
        cx.text("decoder.forge.more"),
        Some(cx.text("decoder.forge.more_help")),
        rows,
    )
}

fn variants_list(app: &App, forged: &JwtForgeResult, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let chosen_count = d.forge.chosen_variants().len();
    let jwks_copy = forged.jwks_json.clone();
    let mut head = row()
        .key("decoder-jwt-variants-head")
        .w_full()
        .h(tk.control_h + 2.0 * space::XS)
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::text::body_strong(t, cx.text("decoder.forge.variants")).shrink(0.0))
        .child(
            muted_label(
                t,
                cx.format(
                    "decoder.forge.chosen",
                    &[("n", &chosen_count), ("total", &forged.variants.len())],
                ),
            )
            .w(0.0)
            .grow(1.0),
        );
    if !forged.jwks_json.is_empty() {
        head = head.child(
            ui::button(
                cx,
                "decoder-jwt-copy-jwks",
                cx.text("decoder.forge.copy_jwks"),
                Kind::Quiet,
            )
            .icon(Builtin::Copy)
            .on_press(move |s: &mut App, act| {
                act.copy(jwks_copy.clone());
                s.toast(Tone::Neutral, s.text("decoder.forge.copied_jwks"));
            })
            .build(cx),
        );
    }

    let mut list = col().key("decoder-jwt-variants").w_full().child(head);
    for (i, variant) in forged.variants.iter().enumerate() {
        let included = !d.forge.excluded.contains(&variant.id);
        let vid = variant.id.clone();
        let copy_tok = variant.token.clone();
        let load_tok = variant.token.clone();
        list = list.child(
            row()
                .key(format!("decoder-jwt-variant-{i}"))
                .w_full()
                .pad_xy(0.0, space::SM)
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    ui::checkbox(
                        format!("decoder-jwt-var-check-{i}"),
                        cx.format("decoder.forge.send_variant", &[("id", &variant.id)]),
                    )
                    .state(included)
                    .hide_label()
                    .on_change(move |s: &mut App, _, check| {
                        if check.is_on() {
                            s.decoder.forge.excluded.remove(&vid);
                        } else {
                            s.decoder.forge.excluded.insert(vid.clone());
                        }
                    })
                    .build(cx),
                )
                .child(
                    col()
                        .w(0.0)
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XXS)
                        .child(
                            ui::text::data(t, variant.id.clone())
                                .tooltip(variant.id.clone())
                                .min_w(0.0),
                        )
                        .child(
                            ui::text::label(t, variant.description.clone())
                                .color(t.colors.text_muted)
                                .tooltip(variant.description.clone())
                                .min_w(0.0),
                        ),
                )
                .child(
                    ui::button(
                        cx,
                        &format!("decoder-jwt-var-inspect-{i}"),
                        cx.text("decoder.forge.inspect"),
                        Kind::Ghost,
                    )
                    .on_press(move |s: &mut App, _| set_jwt_input(s, &load_tok))
                    .build(cx)
                    .shrink(0.0),
                )
                .child(
                    ui::icon_button(
                        cx,
                        &format!("decoder-jwt-var-copy-{i}"),
                        cx.text("decoder.jwt.copy_token"),
                        Builtin::Copy,
                    )
                    .on_press(move |s: &mut App, act| {
                        act.copy(copy_tok.clone());
                        s.toast(Tone::Neutral, s.text("decoder.forge.copied_token"));
                    })
                    .build(cx)
                    .tooltip(cx.text("decoder.jwt.copy_token"))
                    .shrink(0.0),
                ),
        );
    }
    list.pad_xy(0.0, tk.block)
}

/// Send the chosen variants to a target, and what came back.
pub(super) fn attack_section(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let d = &app.decoder;
    let chosen_len = d.forge.chosen_variants().len();

    let mut rows = vec![
        form::row(
            cx,
            "decoder-jwt-origin-row",
            size,
            cx.text("decoder.forge.origin"),
            cx.text("decoder.forge.origin_help"),
            ui::field(
                cx,
                "decoder-jwt-origin",
                cx.text("decoder.forge.origin"),
                d.forge.origin.clone(),
            )
            .placeholder("https://app.example")
            .on_change(|s: &mut App, _, v| s.decoder.forge.origin = v)
            .build(cx)
            .w(FIELD_W),
        ),
        form::stacked(
            cx,
            "decoder-jwt-raw-request-row",
            "Request",
            cx.text("decoder.forge.request_help"),
            ui::text_area(
                "decoder-jwt-raw-request",
                cx.text("decoder.forge.request_name"),
                &d.forge.raw,
            )
            .placeholder("GET /api/me HTTP/1.1\nHost: app.example\nAuthorization: Bearer eyJ…")
            .mono()
            .height(120.0)
            .on_change(|s: &mut App, _, v: String| s.decoder.forge.raw = v)
            .build(cx),
        ),
        row()
            .key("decoder-jwt-run-row")
            .w_full()
            .pad_xy(0.0, tk.block)
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::button(
                    cx,
                    "decoder-jwt-run-attack",
                    cx.text("decoder.forge.run"),
                    Kind::Quiet,
                )
                .icon(Builtin::Play)
                .loading(d.forge.busy)
                .disabled(
                    d.forge.busy
                        || chosen_len == 0
                        || d.forge.raw.trim().is_empty()
                        || app.host.is_none(),
                )
                .on_press(|s: &mut App, _| run_attack(s))
                .build(cx),
            )
            .child(muted_label(
                t,
                cx.text(if chosen_len == 0 {
                    "decoder.forge.forge_first"
                } else {
                    "decoder.forge.saved_note"
                }),
            )),
    ];

    if let Some(report) = &d.forge.report {
        if let Some(err) = &report.error {
            rows.push(col().w_full().pad_xy(0.0, tk.block).child(verdict(
                t,
                "decoder-jwt-attack-err",
                Tone::Danger,
                cx.text("decoder.forge.attack_error"),
                err.clone(),
            )));
        }
        if report.inconclusive {
            rows.push(col().w_full().pad_xy(0.0, tk.block).child(verdict(
                t,
                "decoder-jwt-attack-inconclusive",
                Tone::Warning,
                cx.text("decoder.forge.inconclusive"),
                cx.text("decoder.forge.inconclusive_help").to_string(),
            )));
        }
        let probe = |p: Option<&JwtProbeSummary>| {
            p.map_or_else(
                || cx.text("decoder.forge.no_response").to_string(),
                |p| format!("{}, {} B", p.status, p.length),
            )
        };
        let accepted = report.results.iter().filter(|r| r.accepted).count();
        rows.push(form::row(
            cx,
            "decoder-jwt-baseline",
            size,
            cx.text("decoder.forge.valid_token"),
            "",
            ui::text::data(t, probe(report.baseline.as_ref())),
        ));
        rows.push(form::row(
            cx,
            "decoder-jwt-control",
            size,
            cx.text("decoder.forge.tampered"),
            "",
            ui::text::data(t, probe(report.control.as_ref())),
        ));
        rows.push(form::row(
            cx,
            "decoder-jwt-accepted",
            size,
            cx.text("decoder.forge.accepted"),
            cx.plural(
                "decoder.forge.findings_saved",
                report.findings.len() as f64,
                &[("n", &report.findings.len())],
            ),
            ui::tag(
                cx,
                cx.format(
                    "decoder.forge.of",
                    &[("n", &accepted), ("total", &report.results.len())],
                ),
                if accepted > 0 {
                    Tone::Danger
                } else {
                    Tone::Success
                },
            ),
        ));
        let mut table = col().key("decoder-jwt-attack-results").w_full();
        for (i, res) in report.results.iter().enumerate() {
            let status = res
                .response
                .as_ref()
                .map_or_else(|| "—".to_string(), |p| p.status.to_string());
            let len = res
                .response
                .as_ref()
                .map_or_else(|| "—".to_string(), |p| format!("{} B", p.length));
            table = table.child(
                row()
                    .key(format!("decoder-jwt-attack-row-{i}"))
                    .w_full()
                    .h(tk.row_h)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        ui::text::data(t, res.id.clone())
                            .tooltip(res.description.clone())
                            .w(0.0)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(ui::text::figure(t, status).w(56.0))
                    .child(ui::text::figure(t, len).w(72.0))
                    .child(ui::tag(
                        cx,
                        cx.text(if res.accepted {
                            "decoder.forge.accepted"
                        } else {
                            "decoder.forge.rejected"
                        }),
                        if res.accepted {
                            Tone::Danger
                        } else {
                            Tone::Neutral
                        },
                    )),
            );
        }
        rows.push(table);
    }

    form::section(
        cx,
        "decoder-jwt-attack-section",
        cx.text("decoder.forge.send"),
        Some(cx.text("decoder.forge.send_help")),
        rows,
    )
}

fn build_audit_request(origin: &str, raw: &str, need_origin: &str) -> Result<AuditRequest, String> {
    let parsed = parse_request(raw)?;
    let url = if parsed.target.starts_with("http://") || parsed.target.starts_with("https://") {
        parsed.target
    } else {
        let origin = origin.trim().trim_end_matches('/');
        if !(origin.starts_with("http://") || origin.starts_with("https://")) {
            return Err(need_origin.to_string());
        }
        if parsed.target.starts_with('/') {
            format!("{origin}{}", parsed.target)
        } else {
            format!("{origin}/{}", parsed.target)
        }
    };
    Ok(AuditRequest {
        method: parsed.method,
        url,
        headers: parsed.headers,
        body: parsed.body.into_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use proxy::decoder_crypto::{jwt_sign, jwt_verify};

    use super::*;

    const HEADER: &str = r#"{"alg":"HS256","typ":"JWT"}"#;
    const CLAIMS: &str = r#"{"sub":"user-101","role":"auditor"}"#;

    fn forged(key: &str, forge: &Forge, token: &str) -> Result<JwtForgeResult, String> {
        let opts = forge_options(key, forge).map_err(|e| format!("{e:?}"))?;
        forge_jwt_variants(token, &opts)
    }

    #[test]
    fn claims_to_change_are_set_in_the_variant_signed_with_the_cracked_secret() -> Result<(), String>
    {
        let token = jwt_sign(HEADER, CLAIMS, "secret")?;
        let forge = Forge {
            claims: r#"{"role":"admin"}"#.into(),
            ..Forge::default()
        };
        let res = forged("", &forge, &token)?;
        assert_eq!(res.cracked_secret.as_deref(), Some("secret"));
        let v = res
            .variants
            .iter()
            .find(|v| v.id == "weak-secret-resigned")
            .ok_or("no variant signed with the cracked secret")?;
        assert!(jwt_verify(&v.token, "secret")?.valid);
        let claims = v.token.split('.').nth(1).ok_or("no claims")?;
        assert_eq!(
            claims, "eyJyb2xlIjoiYWRtaW4iLCJzdWIiOiJ1c2VyLTEwMSJ9",
            "the claims are {{role: admin, sub: user-101}}"
        );
        Ok(())
    }

    #[test]
    fn claims_that_are_not_a_json_object_are_refused() {
        for bad in ["[1]", "{role", "7"] {
            let forge = Forge {
                claims: bad.into(),
                ..Forge::default()
            };
            assert!(forge_options("", &forge).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_pem_key_gives_the_key_confusion_token_and_a_secret_does_not() -> Result<(), String> {
        let token = jwt_sign(HEADER, CLAIMS, "a-secret-not-in-any-list")?;
        let pem = "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----";
        let with = forged(pem, &Forge::default(), &token)?;
        let v = with
            .variants
            .iter()
            .find(|v| v.id == "key-confusion")
            .ok_or("no key confusion variant")?;
        assert!(jwt_verify(&v.token, pem)?.valid);
        let without = forged("plain-secret", &Forge::default(), &token)?;
        assert!(without.variants.iter().all(|v| v.id != "key-confusion"));
        Ok(())
    }
}
