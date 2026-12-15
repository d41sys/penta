//! The JWT Workbench's forge: every attack token built from the token above (alg none, key
//! confusion, weak-secret cracking, kid injection, embedded jwk, jku and x5u), and sending a
//! chosen set to a target within workspace scope.

use std::collections::HashSet;

use penta_proxy::active::AuditRequest;
use penta_proxy::intruder::{AttackContext, AttackControl};
use penta_proxy::jwt_attack::{
    JwtAttackReport, JwtForgeOptions, JwtForgeResult, JwtProbeSummary, JwtVariant,
    forge_jwt_variants, run_jwt_attack,
};
use weft::kit::{Banner, Tone};
use weft::{Align, Builtin, Cx, El, col, row};

use super::jwt::{set_jwt_input, strip_bearer};
use super::muted_label;
use crate::App;
use crate::http_text::parse_request;
use crate::ui::{self, Kind, Size, Tokens, form, space};

const MAX_ATTACK_VARIANTS: usize = 64;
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
    error: Option<String>,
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

/// What the forge builds with: the chosen key as a PEM for key confusion when it is one, the
/// secrets to try, the claims to change, and the callback.
fn forge_options(key: &str, f: &Forge) -> Result<JwtForgeOptions, String> {
    let key = key.trim();
    let claims = f.claims.trim();
    let claim_overrides = if claims.is_empty() {
        serde_json::Map::new()
    } else {
        match serde_json::from_str(claims) {
            Ok(serde_json::Value::Object(map)) => map,
            Ok(_) => {
                return Err(
                    "Claims to change must be a JSON object, like {\"role\":\"admin\"}.".into(),
                );
            }
            Err(e) => return Err(format!("Claims to change are not JSON: {e}")),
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
                app.toast(
                    Tone::Warning,
                    format!("Cracked HMAC secret '{secret}' and forged {count} variants."),
                );
            } else {
                app.toast(Tone::Success, format!("Forged {count} JWT variants."));
            }
        }
        Err(err) => {
            app.decoder.forge.error = Some(err.clone());
            app.toast(Tone::Danger, err);
        }
    }
}

fn run_attack(app: &mut App) {
    if app.decoder.forge.busy {
        return;
    }
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, "No workspace is open.");
        return;
    };
    let chosen = app.decoder.forge.chosen_variants();
    if chosen.is_empty() || chosen.len() > MAX_ATTACK_VARIANTS {
        app.toast(
            Tone::Danger,
            format!("Pick 1 to {MAX_ATTACK_VARIANTS} variants to send."),
        );
        return;
    }
    let request = match build_audit_request(&app.decoder.forge.origin, &app.decoder.forge.raw) {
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
                app.toast(
                    tone,
                    format!(
                        "JWT attack finished: {accepted}/{} variants accepted.",
                        report.results.len()
                    ),
                );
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
            "Forge variants",
            "Builds every attack token from the token above. A PEM key chosen above is used for key confusion.",
            ui::button(cx, "decoder-jwt-forge", "Forge variants", Kind::Primary)
                .icon(Builtin::Play)
                .disabled(strip_bearer(&d.jwt.input).is_empty())
                .on_press(|s: &mut App, _| run_forge(s))
                .build(cx),
        ),
        form::stacked(
            cx,
            "decoder-jwt-claims-row",
            "Claims to change",
            "A JSON object set in every variant, such as {\"role\":\"admin\"}. Variants signed with a cracked secret verify with it.",
            well(
                "decoder-jwt-claims",
                "JWT claims to change in the variants",
                &f.claims,
                "{\"role\":\"admin\"}",
                |f, v| f.claims = v,
            ),
        ),
        form::stacked(
            cx,
            "decoder-jwt-secrets-row",
            "HMAC secrets to try",
            "One per line, tried with the built-in list.",
            well(
                "decoder-jwt-secrets",
                "JWT extra HMAC secrets",
                &f.secrets,
                "my-secret\nstaging-jwt-key",
                |f, v| f.secrets = v,
            ),
        ),
        form::row(
            cx,
            "decoder-jwt-callback-row",
            size,
            "Callback URL",
            "Where the jku and x5u variants point.",
            ui::field(
                cx,
                "decoder-jwt-callback",
                "Callback URL",
                f.callback_url.clone(),
            )
            .placeholder("https://…")
            .on_change(|s: &mut App, _, v| s.decoder.forge.callback_url = v)
            .build(cx)
            .w(FIELD_W),
        ),
    ];
    if let Some(err) = &f.error {
        rows.push(
            col().w_full().pad_xy(0.0, tk.block).child(
                Banner::callout("decoder-jwt-forge-error", Tone::Danger, err.clone())
                    .title("Forge error")
                    .build(cx),
            ),
        );
    }
    if let Some(forged) = &f.forged {
        if let Some(secret) = &forged.cracked_secret {
            rows.push(
                col().w_full().pad_xy(0.0, tk.block).child(
                    Banner::callout(
                        "decoder-jwt-cracked",
                        Tone::Danger,
                        format!("The token is signed with HMAC secret \"{secret}\"."),
                    )
                    .title("Signing secret cracked")
                    .build(cx),
                ),
            );
        }
        rows.push(variants_list(app, forged, cx));
    }
    form::section(
        cx,
        "decoder-jwt-forge-section",
        "More variants",
        Some(
            "Every attack token the Decoder can build from the token above; pick the ones to send below.",
        ),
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
        .child(ui::text::body_strong(t, "Forged variants").shrink(0.0))
        .child(
            muted_label(
                t,
                format!("{chosen_count} of {} chosen", forged.variants.len()),
            )
            .w(0.0)
            .grow(1.0),
        );
    if !forged.jwks_json.is_empty() {
        head = head.child(
            ui::button(cx, "decoder-jwt-copy-jwks", "Copy JWKS", Kind::Quiet)
                .icon(Builtin::Copy)
                .on_press(move |s: &mut App, act| {
                    act.copy(jwks_copy.clone());
                    s.toast(Tone::Neutral, "Copied JWKS JSON.");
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
                        format!("Send {}", variant.id),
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
                        "Inspect",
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
                        "Copy token",
                        Builtin::Copy,
                    )
                    .on_press(move |s: &mut App, act| {
                        act.copy(copy_tok.clone());
                        s.toast(Tone::Neutral, "Copied forged JWT token.");
                    })
                    .build(cx)
                    .tooltip("Copy token")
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
            "Target origin",
            "Used when the request line has only a path.",
            ui::field(
                cx,
                "decoder-jwt-origin",
                "Target origin",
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
            "The raw request whose token each variant replaces.",
            ui::text_area(
                "decoder-jwt-raw-request",
                "JWT target raw request",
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
                ui::button(cx, "decoder-jwt-run-attack", "Run attack", Kind::Quiet)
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
                if chosen_len == 0 {
                    "Forge variants first to send them."
                } else {
                    "Accepted variants are saved as workspace findings."
                },
            )),
    ];

    if let Some(report) = &d.forge.report {
        if let Some(err) = &report.error {
            rows.push(
                col().w_full().pad_xy(0.0, tk.block).child(
                    Banner::callout("decoder-jwt-attack-err", Tone::Danger, err.clone())
                        .title("Attack error")
                        .build(cx),
                ),
            );
        }
        if report.inconclusive {
            rows.push(
                col().w_full().pad_xy(0.0, tk.block).child(
                    Banner::callout(
                        "decoder-jwt-attack-inconclusive",
                        Tone::Warning,
                        "The endpoint answers the same with a tampered signature; pick a request that needs the token.",
                    )
                    .title("Inconclusive")
                    .build(cx),
                ),
            );
        }
        let probe = |p: Option<&JwtProbeSummary>| {
            p.map_or_else(
                || "no response".to_string(),
                |p| format!("{}, {} B", p.status, p.length),
            )
        };
        let accepted = report.results.iter().filter(|r| r.accepted).count();
        rows.push(form::row(
            cx,
            "decoder-jwt-baseline",
            size,
            "Valid token",
            "",
            ui::text::data(t, probe(report.baseline.as_ref())),
        ));
        rows.push(form::row(
            cx,
            "decoder-jwt-control",
            size,
            "Tampered signature",
            "",
            ui::text::data(t, probe(report.control.as_ref())),
        ));
        rows.push(form::row(
            cx,
            "decoder-jwt-accepted",
            size,
            "Accepted",
            format!("{} findings saved.", report.findings.len()),
            ui::tag(
                cx,
                format!("{accepted} of {}", report.results.len()),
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
                        if res.accepted { "Accepted" } else { "Rejected" },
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
        "Send to a target",
        Some(
            "Each chosen variant replaces the token in this request, within workspace scope and pacing.",
        ),
        rows,
    )
}

fn build_audit_request(origin: &str, raw: &str) -> Result<AuditRequest, String> {
    let parsed = parse_request(raw)?;
    let url = if parsed.target.starts_with("http://") || parsed.target.starts_with("https://") {
        parsed.target
    } else {
        let origin = origin.trim().trim_end_matches('/');
        if !(origin.starts_with("http://") || origin.starts_with("https://")) {
            return Err(
                "Enter a target origin starting with http:// or https://, e.g. https://app.example."
                    .to_string(),
            );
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
        body: parsed.body,
    })
}

#[cfg(test)]
mod tests {
    use penta_proxy::decoder_crypto::{jwt_sign, jwt_verify};

    use super::*;

    const HEADER: &str = r#"{"alg":"HS256","typ":"JWT"}"#;
    const CLAIMS: &str = r#"{"sub":"user-101","role":"auditor"}"#;

    fn forged(key: &str, forge: &Forge, token: &str) -> Result<JwtForgeResult, String> {
        forge_jwt_variants(token, &forge_options(key, forge)?)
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
