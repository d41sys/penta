//! Proxy and TLS: how targets are reached. Upstream proxies, client certificates, hosts the
//! proxy leaves encrypted and the port for invisible TLS. Each change is saved and handed to
//! the running proxy at once.

use std::fmt;
use std::io::Read as _;

use proxy::{
    ClientCertSetting, ClientIdentity, ListenerSettings, MAX_CLIENT_CERT_INPUT_BYTES,
    SecretChanges, UpstreamKind, UpstreamRuleSetting,
};
use settings_ui::page::{Group, Row};
use weft::{Align, Builtin, Cx, El, FileChoice, OpenOptions, col, row};
use weft::{Strings, kit::Tone};
use zeroize::Zeroizing;

use super::add_form::add_form;
use crate::App;
use ui::{self, Kind, Size, Tokens, form, space};

const CERT_FILE: &str = "settings-upstream-cert-file";
const KEY_FILE: &str = "settings-upstream-key-file";
const PROXY_CA_FILE: &str = "settings-upstream-proxy-ca-file";
const KINDS: [UpstreamKind; 4] = [
    UpstreamKind::Http,
    UpstreamKind::Https,
    UpstreamKind::Socks5,
    UpstreamKind::Direct,
];

/// A password or passphrase being typed: its `Debug` never says it.
#[derive(Default)]
struct Secret(String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Debug, Default)]
pub(super) struct UpstreamState {
    rule: Option<RuleForm>,
    cert: Option<CertForm>,
    host_input: String,
    /// The invisible TLS port as typed; `None` while it shows the saved one.
    port_input: Option<String>,
    saving: bool,
}

impl UpstreamState {
    pub(super) const fn saving(&self) -> bool {
        self.saving
    }
}

/// The dialog that adds or edits one upstream rule.
#[derive(Debug, Default)]
struct RuleForm {
    /// The rule being edited; `None` for a new one.
    id: Option<String>,
    destination: String,
    kind: UpstreamKind,
    host: String,
    port: String,
    username: String,
    /// Empty keeps the saved one.
    password: Secret,
    /// The proxy host and port the saved password was typed for.
    password_for: Option<(String, String)>,
    /// The saved CA certificate of an HTTPS proxy, as PEM.
    ca: String,
    /// A file to take the CA certificate from; empty keeps the saved one.
    ca_path: String,
    /// Why the last Save was refused.
    error: Option<String>,
}

/// The dialog that adds a client certificate.
#[derive(Debug, Default)]
struct CertForm {
    destination: String,
    pkcs12: bool,
    /// The certificate (PEM) or the archive (PKCS#12).
    cert_path: String,
    /// PEM only; empty when the certificate file holds the key.
    key_path: String,
    passphrase: Secret,
}

/// Save what `edit` makes of the settings, show it and then run `done`.
pub(super) fn save(
    app: &mut App,
    edit: impl FnOnce(&mut ListenerSettings) -> Result<SecretChanges, String> + Send + 'static,
    done: impl FnOnce(&mut App) + Send + 'static,
) {
    let Some(host) = app.host.clone() else { return };
    app.scope.upstream.saving = true;
    app.spawn(host.change_listener(edit), |app, _, result| {
        app.scope.upstream.saving = false;
        match result {
            Ok(saved) => {
                if let Some(page) = &mut app.scope.proxy {
                    page.saved = saved;
                }
                done(app);
            }
            // A refused rule says why in its dialog; anything else in a toast.
            Err(e) => match &mut app.scope.upstream.rule {
                Some(form) => form.error = Some(e),
                None => app.toast(
                    Tone::Danger,
                    app.format("settings.upstream.not_saved", &[("e", &e)]),
                ),
            },
        }
    });
}

/// Add `pattern` to the hosts that are not decrypted, then run `done`.
pub(crate) fn keep_encrypted(
    app: &mut App,
    pattern: String,
    done: impl FnOnce(&mut App) + Send + 'static,
) {
    save(
        app,
        move |settings| {
            if !settings.tls_passthrough.contains(&pattern) {
                settings.tls_passthrough.push(pattern);
            }
            Ok(SecretChanges::default())
        },
        done,
    );
}

pub(super) fn saved_toast(app: &mut App) {
    app.toast(Tone::Success, app.text("settings.upstream.saved"));
}

/// [`save`] for a change that needs no secret and says nothing when it works.
pub(super) fn change(app: &mut App, edit: impl FnOnce(&mut ListenerSettings) + Send + 'static) {
    save(
        app,
        |settings| {
            edit(settings);
            Ok(SecretChanges::default())
        },
        |_| {},
    );
}

pub(super) fn free_id<'a>(prefix: &str, taken: impl Iterator<Item = &'a str> + Clone) -> String {
    (1..)
        .map(|n| format!("{prefix}{n}"))
        .find(|id| taken.clone().all(|t| t != id))
        .unwrap_or_default()
}

fn typed_port(typed: &str) -> Option<u16> {
    typed.trim().parse().ok().filter(|port| *port > 0)
}

// ---- Upstream rules ---------------------------------------------------------------------

fn edit_rule(app: &mut App, rule: &UpstreamRuleSetting) {
    let port = if rule.proxy_port == 0 {
        String::new()
    } else {
        rule.proxy_port.to_string()
    };
    app.scope.upstream.rule = Some(RuleForm {
        id: Some(rule.id.clone()),
        destination: rule.destination.clone(),
        kind: rule.kind,
        host: rule.proxy_host.clone(),
        password_for: (!rule.username.is_empty()).then(|| (rule.proxy_host.clone(), port.clone())),
        port,
        username: rule.username.clone(),
        password: Secret::default(),
        ca: rule.proxy_ca.clone(),
        ca_path: String::new(),
        error: None,
    });
}

fn submit_rule(app: &mut App) {
    let Some(form) = &app.scope.upstream.rule else {
        return;
    };
    if app.scope.upstream.saving {
        return;
    }
    let direct = form.kind == UpstreamKind::Direct;
    let port = if direct {
        0
    } else if let Some(port) = typed_port(&form.port) {
        port
    } else {
        app.toast(Tone::Danger, app.text("settings.upstream.port_invalid"));
        return;
    };
    let id = form.id.clone();
    let mut rule = UpstreamRuleSetting {
        id: String::new(),
        enabled: true,
        destination: form.destination.trim().to_string(),
        kind: form.kind,
        proxy_host: if direct {
            String::new()
        } else {
            form.host.trim().to_string()
        },
        proxy_port: port,
        username: if direct {
            String::new()
        } else {
            form.username.trim().to_string()
        },
        proxy_ca: if form.kind == UpstreamKind::Https {
            form.ca.clone()
        } else {
            String::new()
        },
    };
    let ca_path = if form.kind == UpstreamKind::Https {
        form.ca_path.trim().to_string()
    } else {
        String::new()
    };
    let words = crate::i18n::words();
    let gone = app.text("settings.upstream.rule_gone");
    let password = Zeroizing::new(form.password.0.clone());
    save(
        app,
        move |settings| {
            if !ca_path.is_empty() {
                rule.proxy_ca = String::from_utf8_lossy(&read_file(&ca_path, &words)?).into_owned();
            }
            // Checked here too: the engine leaves a rule that is off unchecked.
            rule.proxy()?;
            let at = match &id {
                Some(id) => Some(
                    settings
                        .upstream_rules
                        .iter()
                        .position(|r| &r.id == id)
                        .ok_or(gone)?,
                ),
                None => None,
            };
            rule.id = id.unwrap_or_else(|| {
                free_id(
                    "rule-",
                    settings.upstream_rules.iter().map(|r| r.id.as_str()),
                )
            });
            let mut secrets = SecretChanges::default();
            if rule.username.is_empty() {
                secrets.passwords.insert(rule.id.clone(), String::new());
            } else if !password.is_empty() {
                secrets
                    .passwords
                    .insert(rule.id.clone(), password.to_string());
            }
            match at {
                Some(at) => {
                    rule.enabled = settings.upstream_rules[at].enabled;
                    settings.upstream_rules[at] = rule;
                }
                None => settings.upstream_rules.push(rule),
            }
            Ok(secrets)
        },
        |app| {
            app.scope.upstream.rule = None;
            saved_toast(app);
        },
    );
}

fn move_rule(app: &mut App, id: String, down: bool) {
    change(app, move |settings| {
        let rules = &mut settings.upstream_rules;
        if let Some(at) = rules.iter().position(|r| r.id == id) {
            let to = if down { at + 1 } else { at.saturating_sub(1) };
            if to < rules.len() {
                rules.swap(at, to);
            }
        }
    });
}

fn rule_words(cx: &Cx, rule: &UpstreamRuleSetting) -> String {
    let kind = match rule.kind {
        UpstreamKind::Direct => return cx.text("settings.upstream.direct_words").to_string(),
        UpstreamKind::Http => "HTTP",
        UpstreamKind::Https => "HTTPS",
        UpstreamKind::Socks5 => "SOCKS5",
    };
    let hop = format!("{kind} {}:{}", rule.proxy_host, rule.proxy_port);
    if rule.username.is_empty() {
        hop
    } else {
        cx.format(
            "settings.upstream.signed_in",
            &[("hop", &hop), ("user", &rule.username)],
        )
    }
}

fn rule_controls(cx: &Cx, at: usize, count: usize, rule: &UpstreamRuleSetting) -> El<App> {
    let key = format!("settings-upstream-rule-{at}");
    let (on_id, up_id, down_id, remove_id) = (
        rule.id.clone(),
        rule.id.clone(),
        rule.id.clone(),
        rule.id.clone(),
    );
    let edited = rule.clone();
    let name = cx.format(
        "settings.upstream.use_rule",
        &[("destination", &rule.destination)],
    );
    row().gap(space::XS).align(Align::Center).children([
        ui::switch(format!("{key}-on"), name)
            .hide_label()
            .on(rule.enabled)
            .on_change(move |s: &mut App, _, on| {
                let id = on_id.clone();
                change(s, move |settings| {
                    for rule in settings.upstream_rules.iter_mut().filter(|r| r.id == id) {
                        rule.enabled = on;
                    }
                });
            })
            .build(cx),
        ui::icon_button(
            cx,
            &format!("{key}-up"),
            cx.text("settings.upstream.move_up"),
            Builtin::ChevronUp,
        )
        .disabled(at == 0)
        .on_press(move |s: &mut App, _| move_rule(s, up_id.clone(), false))
        .build(cx),
        ui::icon_button(
            cx,
            &format!("{key}-down"),
            cx.text("settings.upstream.move_down"),
            Builtin::ChevronDown,
        )
        .disabled(at + 1 >= count)
        .on_press(move |s: &mut App, _| move_rule(s, down_id.clone(), true))
        .build(cx),
        ui::button(
            cx,
            &format!("{key}-edit"),
            cx.text("settings.upstream.edit"),
            Kind::Quiet,
        )
        .on_press(move |s: &mut App, _| edit_rule(s, &edited))
        .build(cx),
        ui::icon_button(
            cx,
            &format!("{key}-remove"),
            cx.text("settings.upstream.remove"),
            Builtin::Close,
        )
        .on_press(move |s: &mut App, _| {
            let id = remove_id.clone();
            change(s, move |settings| {
                settings.upstream_rules.retain(|r| r.id != id);
            });
        })
        .build(cx),
    ])
}

fn rule_rows(cx: &Cx, size: Size, saved: &ListenerSettings) -> Vec<Row<App>> {
    let count = saved.upstream_rules.len();
    let mut rows: Vec<Row<App>> = saved
        .upstream_rules
        .iter()
        .enumerate()
        .map(|(at, rule)| {
            Row::auto(
                cx,
                size,
                &format!("settings-row-upstream-rule-{at}"),
                &rule.destination,
                rule_words(cx, rule),
                rule_controls(cx, at, count, rule),
            )
        })
        .collect();
    rows.push(Row::inline(
        cx,
        "settings-row-upstream-add",
        cx.text("settings.upstream.new_rule"),
        cx.text("settings.upstream.first_match_wins"),
        ui::button(
            cx,
            "settings-upstream-add",
            cx.text("settings.upstream.add_proxy"),
            Kind::Quiet,
        )
        .on_press(|s: &mut App, _| s.scope.upstream.rule = Some(RuleForm::default_new()))
        .build(cx),
    ));
    rows
}

impl RuleForm {
    fn default_new() -> Self {
        Self {
            kind: UpstreamKind::Http,
            ..Self::default()
        }
    }
}

struct RuleField<'a> {
    key: &'a str,
    label: &'a str,
    value: &'a str,
    hint: &'a str,
    password: bool,
    invalid: bool,
    set: fn(&mut RuleForm, String),
}

fn rule_field(cx: &Cx, field: RuleField) -> El<App> {
    let RuleField {
        key,
        label,
        value,
        hint,
        password,
        invalid,
        set,
    } = field;
    let input = ui::field(cx, key, label, value.to_string())
        .placeholder(hint)
        .password(password)
        .invalid(invalid)
        .on_change(move |s: &mut App, _, v| {
            if let Some(form) = &mut s.scope.upstream.rule {
                set(form, v);
                form.error = None;
            }
        })
        .on_submit(|s: &mut App, _| submit_rule(s))
        .build(cx)
        .w_full();
    form::field(cx, &format!("{key}-field"), label, input)
}

/// A field of the rule dialog that is neither secret nor ever marked invalid.
fn plain_field(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    hint: &str,
    set: fn(&mut RuleForm, String),
) -> El<App> {
    rule_field(
        cx,
        RuleField {
            key,
            label,
            value,
            hint,
            password: false,
            invalid: false,
            set,
        },
    )
}

/// The CA certificate an HTTPS proxy is checked against, beside the public ones.
fn ca_field(cx: &Cx, f: &RuleForm) -> El<App> {
    let label = cx.text("settings.upstream.ca_file");
    let saved = !f.ca.is_empty() && f.ca_path.is_empty();
    let hint = if saved {
        cx.text("settings.upstream.ca_saved")
    } else {
        cx.text("settings.upstream.ca_hint")
    };
    let input = ui::field(cx, PROXY_CA_FILE, label, f.ca_path.clone())
        .placeholder(hint)
        .on_change(|s: &mut App, _, v| {
            if let Some(form) = &mut s.scope.upstream.rule {
                form.ca_path = v;
                form.error = None;
            }
        })
        .on_submit(|s: &mut App, _| submit_rule(s))
        .build(cx);
    let remove = saved.then(|| {
        ui::button(
            cx,
            "settings-upstream-proxy-ca-remove",
            cx.text("settings.upstream.remove"),
            Kind::Quiet,
        )
        .on_press(|s: &mut App, _| {
            if let Some(form) = &mut s.scope.upstream.rule {
                form.ca.clear();
                form.error = None;
            }
        })
        .build(cx)
    });
    file_line(cx, PROXY_CA_FILE, label, input, remove)
}

fn rule_dialog(app: &App, cx: &Cx, f: &RuleForm) -> Vec<El<App>> {
    let kinds = ui::segmented(
        "settings-upstream-kind",
        cx.text("settings.upstream.type"),
        [
            "HTTP",
            "HTTPS",
            "SOCKS5",
            cx.text("settings.upstream.direct"),
        ],
    )
    .selected(KINDS.iter().position(|k| *k == f.kind))
    .on_select(|s: &mut App, _, i| {
        if let (Some(form), Some(&kind)) = (&mut s.scope.upstream.rule, KINDS.get(i)) {
            form.kind = kind;
        }
    })
    .build(cx);
    let title = if f.id.is_some() {
        cx.text("settings.upstream.edit_rule")
    } else {
        cx.text("settings.upstream.new_rule")
    };
    let mut dialog = ui::dialog("settings-upstream-rule-dialog", title)
        .focus("settings-upstream-destination:input")
        .field(plain_field(
            cx,
            "settings-upstream-destination",
            cx.text("settings.upstream.destination"),
            &f.destination,
            cx.text("settings.upstream.destination_hint"),
            |f, v| f.destination = v,
        ))
        .field(form::field(
            cx,
            "settings-upstream-kind-field",
            cx.text("settings.upstream.type"),
            kinds,
        ));
    if f.kind != UpstreamKind::Direct {
        // A saved password belongs to the host and port it was typed for.
        let kept = f
            .password_for
            .as_ref()
            .is_some_and(|(host, port)| *host == f.host.trim() && *port == f.port.trim());
        let password = rule_field(
            cx,
            RuleField {
                key: "settings-upstream-password",
                label: cx.text("settings.upstream.password"),
                value: &f.password.0,
                hint: if kept {
                    cx.text("settings.upstream.password_saved")
                } else {
                    ""
                },
                password: true,
                invalid: f.error.is_some() && f.password.0.is_empty(),
                set: |f, v| f.password.0 = v,
            },
        );
        dialog = dialog
            .field(
                row()
                    .w_full()
                    .gap(Tokens::of(cx.theme()).gap)
                    .child(
                        plain_field(
                            cx,
                            "settings-upstream-host",
                            cx.text("settings.upstream.proxy_host"),
                            &f.host,
                            "proxy.corp.example",
                            |f, v| f.host = v,
                        )
                        .grow(1.0),
                    )
                    .child(
                        plain_field(
                            cx,
                            "settings-upstream-port",
                            cx.text("settings.upstream.proxy_port"),
                            &f.port,
                            "3128",
                            |f, v| f.port = v,
                        )
                        .w(space::XXL * 3.0),
                    ),
            )
            .field(plain_field(
                cx,
                "settings-upstream-username",
                cx.text("settings.upstream.username"),
                &f.username,
                cx.text("settings.upstream.username_hint"),
                |f, v| f.username = v,
            ))
            .field(password);
        if f.kind == UpstreamKind::Https {
            dialog = dialog.field(ca_field(cx, f));
        }
    }
    if let Some(error) = &f.error {
        let t = cx.theme();
        dialog = dialog.field(form::error(t, "settings-upstream-error", error).w_full());
    }
    dialog
        .primary(cx.text("settings.upstream.save"), |s: &mut App, _| {
            submit_rule(s);
        })
        .primary_enabled(!app.scope.upstream.saving)
        .on_dismiss(|s: &mut App, _| s.scope.upstream.rule = None)
        .build(cx)
}

// ---- Client certificates ----------------------------------------------------------------

/// The bytes of a file the person named, no more than a certificate may be.
fn read_file(path: &str, words: &Strings) -> Result<Zeroizing<Vec<u8>>, String> {
    let failed = |e: std::io::Error| {
        words.format(
            "settings.upstream.cannot_read",
            &[("path", &path), ("e", &e)],
        )
    };
    let file = std::fs::File::open(path).map_err(failed)?;
    if !file.metadata().map_err(failed)?.is_file() {
        return Err(words.format("settings.upstream.not_a_file", &[("path", &path)]));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    // One byte over, so the import refuses a longer file instead of reading part of it.
    file.take(MAX_CLIENT_CERT_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    Ok(bytes)
}

fn import(form: &CertForm, words: &Strings) -> Result<ClientIdentity, String> {
    let cert = read_file(&form.cert_path, words)?;
    let identity = if form.pkcs12 {
        ClientIdentity::from_pkcs12(&cert, &form.passphrase.0)
    } else if form.key_path.is_empty() {
        ClientIdentity::from_combined_pem(&cert)
    } else {
        ClientIdentity::from_pem(&cert, &read_file(&form.key_path, words)?)
    };
    identity.map_err(|e| e.to_string())
}

fn submit_cert(app: &mut App) {
    let Some(f) = &app.scope.upstream.cert else {
        return;
    };
    if app.scope.upstream.saving {
        return;
    }
    if f.cert_path.trim().is_empty() {
        app.toast(Tone::Danger, app.text("settings.upstream.choose_a_file"));
        return;
    }
    let form = CertForm {
        destination: f.destination.trim().to_string(),
        pkcs12: f.pkcs12,
        cert_path: f.cert_path.trim().to_string(),
        key_path: f.key_path.trim().to_string(),
        passphrase: Secret(f.passphrase.0.clone()),
    };
    let words = crate::i18n::words();
    save(
        app,
        move |settings| {
            let identity = import(&form, &words)?;
            let id = free_id("cert-", settings.client_certs.iter().map(|c| c.id.as_str()));
            settings.client_certs.push(ClientCertSetting {
                id: id.clone(),
                enabled: true,
                destination: form.destination,
                subject: identity.leaf_subject().to_string(),
            });
            let mut secrets = SecretChanges::default();
            secrets.client_certs.insert(id, identity);
            Ok(secrets)
        },
        |app| {
            app.scope.upstream.cert = None;
            saved_toast(app);
        },
    );
}

fn cert_controls(cx: &Cx, at: usize, cert: &ClientCertSetting) -> El<App> {
    let key = format!("settings-upstream-cert-{at}");
    let (on_id, remove_id) = (cert.id.clone(), cert.id.clone());
    let name = cx.format(
        "settings.upstream.use_certificate",
        &[("destination", &cert.destination)],
    );
    row().gap(space::XS).align(Align::Center).children([
        ui::switch(format!("{key}-on"), name)
            .hide_label()
            .on(cert.enabled)
            .on_change(move |s: &mut App, _, on| {
                let id = on_id.clone();
                change(s, move |settings| {
                    for cert in settings.client_certs.iter_mut().filter(|c| c.id == id) {
                        cert.enabled = on;
                    }
                });
            })
            .build(cx),
        ui::icon_button(
            cx,
            &format!("{key}-remove"),
            cx.text("settings.upstream.remove"),
            Builtin::Close,
        )
        .on_press(move |s: &mut App, _| {
            let id = remove_id.clone();
            change(s, move |settings| {
                settings.client_certs.retain(|c| c.id != id);
            });
        })
        .build(cx),
    ])
}

fn cert_rows(cx: &Cx, size: Size, saved: &ListenerSettings) -> Vec<Row<App>> {
    let mut rows: Vec<Row<App>> = saved
        .client_certs
        .iter()
        .enumerate()
        .map(|(at, cert)| {
            Row::auto(
                cx,
                size,
                &format!("settings-row-upstream-cert-{at}"),
                &cert.destination,
                &cert.subject,
                cert_controls(cx, at, cert),
            )
        })
        .collect();
    rows.push(Row::auto(
        cx,
        size,
        "settings-row-upstream-cert-add",
        cx.text("settings.upstream.new_certificate"),
        cx.text("settings.upstream.certificate_help"),
        ui::button(
            cx,
            "settings-upstream-cert-add",
            cx.text("settings.upstream.add_certificate"),
            Kind::Quiet,
        )
        .on_press(|s: &mut App, _| s.scope.upstream.cert = Some(CertForm::default()))
        .build(cx),
    ));
    rows
}

fn cert_field(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    hint: &str,
    password: bool,
    set: fn(&mut CertForm, String),
) -> El<App> {
    ui::field(cx, key, label, value.to_string())
        .placeholder(hint)
        .password(password)
        .on_change(move |s: &mut App, _, v| {
            if let Some(form) = &mut s.scope.upstream.cert {
                set(form, v);
            }
        })
        .on_submit(|s: &mut App, _| submit_cert(s))
        .build(cx)
        .w_full()
}

/// A path to type, and the button that picks it in the file panel.
fn file_line(
    cx: &Cx,
    tag: &'static str,
    label: &str,
    input: El<App>,
    after: Option<El<App>>,
) -> El<App> {
    let title = label.to_string();
    let mut line = row()
        .w_full()
        .gap(Tokens::of(cx.theme()).gap)
        .align(Align::Center)
        .child(input.grow(1.0).min_w(0.0))
        .child(
            ui::button(
                cx,
                &format!("{tag}-choose"),
                cx.text("settings.upstream.choose"),
                Kind::Quiet,
            )
            .on_press(move |_: &mut App, act| {
                let options = OpenOptions {
                    title: Some(title.clone()),
                    ..OpenOptions::default()
                };
                act.open_panel(tag, options);
            })
            .build(cx),
        );
    if let Some(after) = after {
        line = line.child(after);
    }
    form::field(cx, &format!("{tag}-field"), label, line)
}

/// A file of the certificate dialog.
fn file_field(
    cx: &Cx,
    tag: &'static str,
    label: &str,
    value: &str,
    hint: &str,
    set: fn(&mut CertForm, String),
) -> El<App> {
    let input = cert_field(cx, tag, label, value, hint, false, set);
    file_line(cx, tag, label, input, None)
}

/// The file panel's answer for the certificate or rule dialog; false when it was not asked from
/// here.
pub(super) fn on_file_choice(app: &mut App, choice: &FileChoice) -> bool {
    if choice.tag.as_str() == PROXY_CA_FILE {
        if let (Some(form), Some(path)) = (&mut app.scope.upstream.rule, choice.paths.first()) {
            form.ca_path = path.display().to_string();
            form.error = None;
        }
        return true;
    }
    let key = match choice.tag.as_str() {
        CERT_FILE => false,
        KEY_FILE => true,
        _ => return false,
    };
    if let (Some(form), Some(path)) = (&mut app.scope.upstream.cert, choice.paths.first()) {
        let path = path.display().to_string();
        if key {
            form.key_path = path;
        } else {
            form.cert_path = path;
        }
    }
    true
}

fn cert_dialog(app: &App, cx: &Cx, f: &CertForm) -> Vec<El<App>> {
    let formats = ui::segmented(
        "settings-upstream-format",
        cx.text("settings.upstream.format"),
        ["PEM", "PKCS#12"],
    )
    .selected(Some(usize::from(f.pkcs12)))
    .on_select(|s: &mut App, _, i| {
        if let Some(form) = &mut s.scope.upstream.cert {
            form.pkcs12 = i == 1;
        }
    })
    .build(cx);
    let destination = cert_field(
        cx,
        "settings-upstream-cert-destination",
        cx.text("settings.upstream.destination"),
        &f.destination,
        cx.text("settings.upstream.destination_hint"),
        false,
        |f, v| f.destination = v,
    );
    let mut dialog = ui::dialog(
        "settings-upstream-cert-dialog",
        cx.text("settings.upstream.new_certificate"),
    )
    .focus("settings-upstream-cert-destination:input")
    .field(form::field(
        cx,
        "settings-upstream-cert-destination-field",
        cx.text("settings.upstream.destination"),
        destination,
    ))
    .field(form::field(
        cx,
        "settings-upstream-format-field",
        cx.text("settings.upstream.format"),
        formats,
    ));
    dialog = if f.pkcs12 {
        let passphrase = cert_field(
            cx,
            "settings-upstream-passphrase",
            cx.text("settings.upstream.passphrase"),
            &f.passphrase.0,
            "",
            true,
            |f, v| f.passphrase.0 = v,
        );
        dialog
            .field(file_field(
                cx,
                CERT_FILE,
                cx.text("settings.upstream.pkcs12_file"),
                &f.cert_path,
                "client.p12",
                |f, v| f.cert_path = v,
            ))
            .field(form::field(
                cx,
                "settings-upstream-passphrase-field",
                cx.text("settings.upstream.passphrase"),
                passphrase,
            ))
    } else {
        dialog
            .field(file_field(
                cx,
                CERT_FILE,
                cx.text("settings.upstream.certificate_file"),
                &f.cert_path,
                "client.pem",
                |f, v| f.cert_path = v,
            ))
            .field(file_field(
                cx,
                KEY_FILE,
                cx.text("settings.upstream.key_file"),
                &f.key_path,
                cx.text("settings.upstream.key_file_hint"),
                |f, v| f.key_path = v,
            ))
    };
    dialog
        .primary(cx.text("settings.upstream.save"), |s: &mut App, _| {
            submit_cert(s);
        })
        .primary_enabled(!app.scope.upstream.saving)
        .on_dismiss(|s: &mut App, _| s.scope.upstream.cert = None)
        .build(cx)
}

// ---- Passthrough and invisible TLS ------------------------------------------------------

fn add_host(app: &mut App) {
    let host = app.scope.upstream.host_input.trim().to_string();
    if host.is_empty() || app.scope.upstream.saving {
        return;
    }
    save(
        app,
        move |settings| {
            if !settings.tls_passthrough.contains(&host) {
                settings.tls_passthrough.push(host);
            }
            Ok(SecretChanges::default())
        },
        |app| {
            app.scope.upstream.host_input.clear();
            saved_toast(app);
        },
    );
}

fn host_rows(app: &App, cx: &Cx, size: Size, saved: &ListenerSettings) -> Vec<Row<App>> {
    let mut rows: Vec<Row<App>> = saved
        .tls_passthrough
        .iter()
        .enumerate()
        .map(|(at, host)| {
            let removed = host.clone();
            Row::inline(
                cx,
                &format!("settings-row-upstream-host-{at}"),
                host,
                "",
                ui::icon_button(
                    cx,
                    &format!("settings-upstream-host-{at}-remove"),
                    cx.text("settings.upstream.remove"),
                    Builtin::Close,
                )
                .on_press(move |s: &mut App, _| {
                    let host = removed.clone();
                    change(s, move |settings| {
                        settings.tls_passthrough.retain(|h| h != &host);
                    });
                })
                .build(cx),
            )
        })
        .collect();
    let field = ui::field(
        cx,
        "settings-upstream-passthrough",
        cx.text("settings.upstream.host"),
        app.scope.upstream.host_input.clone(),
    )
    .placeholder("*.bank.example")
    .on_change(|s: &mut App, _, v| s.scope.upstream.host_input = v)
    .on_submit(|s: &mut App, _| add_host(s))
    .build(cx);
    let add = ui::button(
        cx,
        "settings-upstream-passthrough-add",
        cx.text("settings.upstream.add_host"),
        Kind::Quiet,
    )
    .on_press(|s: &mut App, _| add_host(s))
    .build(cx);
    rows.push(Row::stacked(
        cx,
        "settings-row-upstream-passthrough-add",
        cx.text("settings.upstream.new_host"),
        cx.text("settings.upstream.passthrough_help"),
        col()
            .w_full()
            .child(add_form(cx, size, vec![(field, 1.0)], add)),
    ));
    rows
}

/// Whether the invisible TLS port typed differs from the saved one.
pub(super) fn port_dirty(app: &App) -> bool {
    let saved = app.scope.proxy.as_ref().map(|p| p.saved.invisible_tls_port);
    matches!(
        (&app.scope.upstream.port_input, saved),
        (Some(typed), Some(saved)) if typed.trim() != saved.to_string()
    )
}

/// The section's Save, for the invisible TLS port.
pub(super) fn save_port(app: &mut App) {
    if !port_dirty(app) {
        return;
    }
    let Some(port) = app
        .scope
        .upstream
        .port_input
        .as_deref()
        .and_then(typed_port)
    else {
        app.toast(Tone::Danger, app.text("settings.upstream.port_invalid"));
        return;
    };
    save(
        app,
        move |settings| {
            settings.invisible_tls_port = port;
            Ok(SecretChanges::default())
        },
        |app| {
            app.scope.upstream.port_input = None;
            saved_toast(app);
        },
    );
}

fn port_row(app: &App, cx: &Cx, size: Size, saved: &ListenerSettings) -> Row<App> {
    let typed = app.scope.upstream.port_input.clone();
    let invalid = typed.as_deref().is_some_and(|t| typed_port(t).is_none());
    let label = cx.text("settings.upstream.invisible_port");
    let help = if invalid {
        cx.text("settings.upstream.port_invalid")
    } else {
        cx.text("settings.upstream.invisible_help")
    };
    let field = ui::field(
        cx,
        "settings-upstream-invisible",
        label,
        typed.unwrap_or_else(|| saved.invisible_tls_port.to_string()),
    )
    .placeholder("443")
    .invalid(invalid)
    .on_change(|s: &mut App, _, v| s.scope.upstream.port_input = Some(v))
    .on_submit(|s: &mut App, _| save_port(s))
    .build(cx)
    .w(space::XXL * 2.0 + space::LG);
    Row::auto(
        cx,
        size,
        "settings-row-upstream-invisible",
        label,
        help,
        field,
    )
}

// ---- The page ---------------------------------------------------------------------------

/// The groups of rows; none until the saved settings are read.
pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let Some(page) = &app.scope.proxy else {
        return Vec::new();
    };
    let saved = &page.saved;
    let mut hosts = host_rows(app, cx, size, saved);
    hosts.push(port_row(app, cx, size, saved));
    let [overrides, connections] = super::reach::groups(app, cx, size, saved);
    vec![
        Group::new(
            cx.text("settings.upstream.upstream_proxies"),
            rule_rows(cx, size, saved),
        ),
        overrides,
        connections,
        Group::new(
            cx.text("settings.upstream.client_certificates"),
            cert_rows(cx, size, saved),
        ),
        Group::new(cx.text("settings.upstream.tls_passthrough"), hosts),
    ]
}

/// The add or edit dialog, over the Settings panel.
pub(super) fn dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let state = &app.scope.upstream;
    if let Some(form) = &state.rule {
        rule_dialog(app, cx, form)
    } else if let Some(form) = &state.cert {
        cert_dialog(app, cx, form)
    } else {
        Vec::new()
    }
}
