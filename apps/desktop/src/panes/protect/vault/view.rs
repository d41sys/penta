//! The Vault section's scene: one centred form while the vault is not open; open, its secrets
//! in the rail beside the chosen secret and its policy.

use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, el, row};

use super::{Dialog, IdleLock, MIN_PASSPHRASE, Phase, PolicyDraft, State};
use crate::App;
use crate::panes::Pane;
use ui::{self, FadeScroll, Kind, Tokens, form, space};
use zeroize::Zeroizing;

/// What the table says in a value's place while it is hidden. The same for every secret: it
/// tells nothing of the value, not even its length.
pub(super) const HIDDEN: &str = "••••••••";

pub(in crate::panes::protect) fn view(app: &App, cx: &Cx) -> El<App> {
    match app.protect.vault.phase {
        Phase::Unlocked => unlocked(app, cx),
        _ => closed(app, cx),
    }
}

/// What the last step said: the notice, and its error when no dialog shows it.
fn said(cx: &Cx, st: &State) -> Vec<El<App>> {
    let t = cx.theme();
    let notice = st.notice.as_ref().map(|note| {
        ui::text::label(t, note.as_str())
            .key("protect-vault-notice")
            .color(t.colors.text_muted)
            .w_full()
            .max_w(form::COLUMN_W)
    });
    let error = st
        .error
        .as_ref()
        .filter(|_| !matches!(st.dialog, Some(Dialog::Add | Dialog::Restore(_))))
        .map(|err| {
            ui::text::body(t, err.as_str())
                .key("protect-vault-error")
                .color(t.colors.danger)
                .w_full()
                .max_w(form::COLUMN_W)
        });
    notice.into_iter().chain(error).collect()
}

/// While the vault is not open: one centred form, with the one action that fits its state.
fn closed(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect.vault;
    let (title, words) = match st.phase {
        Phase::Checking => ("Vault", "Checking the vault…"),
        Phase::Missing => (
            "Create a vault",
            "The key that seals your secrets is stored in a file sealed with the passphrase. Anyone with a copy of this workspace can try guesses at it, so a long one matters.",
        ),
        Phase::Locked => (
            "Vault locked",
            "Enter the passphrase to see and use the secrets.",
        ),
        Phase::Unlocked => ("Vault", ""),
        Phase::Unreadable => (
            "Vault unreadable",
            "The vault cannot be read, so nothing in it can be shown or changed.",
        ),
    };
    let mut body = vec![
        ui::text::body(t, words)
            .key("protect-vault-state-text")
            .color(t.colors.text_muted)
            .w_full(),
    ];
    let action = match st.phase {
        Phase::Missing => {
            body.push(passphrase_field(
                cx,
                "protect-vault-passphrase",
                "New passphrase",
                &st.passphrase,
                |s: &mut App, v| s.protect.vault.passphrase = Zeroizing::new(v),
            ));
            body.push(passphrase_field(
                cx,
                "protect-vault-repeat",
                "Repeat passphrase",
                &st.repeat,
                |s: &mut App, v| s.protect.vault.repeat = Zeroizing::new(v),
            ));
            body.push(
                ui::text::label(t, super::strength_hint(&st.passphrase))
                    .key("protect-vault-hint")
                    .color(t.colors.text_muted)
                    .w_full()
                    .max_lines(2)
                    .wrap(true),
            );
            Some(
                ui::button(cx, "protect-vault-create", "Create vault", Kind::Primary)
                    .icon(Builtin::KeyRound)
                    .disabled(st.busy || st.passphrase.chars().count() < MIN_PASSPHRASE)
                    .on_press(|s: &mut App, _| super::create(s))
                    .build(cx),
            )
        }
        Phase::Locked => {
            body.push(passphrase_field(
                cx,
                "protect-vault-passphrase",
                "Passphrase",
                &st.passphrase,
                |s: &mut App, v| s.protect.vault.passphrase = Zeroizing::new(v),
            ));
            Some(
                ui::button(cx, "protect-vault-unlock", "Unlock", Kind::Primary)
                    .icon(Builtin::Unlock)
                    .disabled(st.busy || st.passphrase.is_empty())
                    .on_press(|s: &mut App, _| super::unlock(s))
                    .build(cx),
            )
        }
        Phase::Unreadable => Some(
            ui::button(cx, "protect-vault-retry", "Try again", Kind::Primary)
                .icon(Builtin::Refresh)
                .on_press(|s: &mut App, _| super::check(s))
                .build(cx),
        ),
        Phase::Unlocked | Phase::Checking => None,
    };
    body.extend(said(cx, st));
    body.extend(action.map(|a| row().w_full().child(el().grow(1.0)).child(a)));
    col()
        .key("protect-vault-closed")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protect-vault-closed-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, space::XL)
        .align(Align::Center)
        .child(form::group(cx, "protect-vault-form", title, None, body).max_w(440.0))
}

fn passphrase_field(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    set: impl Fn(&mut App, String) + 'static,
) -> El<App> {
    form::field(
        cx,
        &format!("{key}-field"),
        label,
        ui::field(cx, key, label, value)
            .password(true)
            .on_change(move |s: &mut App, _, v| {
                s.protect.vault.touch();
                set(s, v)
            })
            .on_submit(|s: &mut App, _| match s.protect.vault.phase {
                Phase::Missing => super::create(s),
                Phase::Locked => super::unlock(s),
                _ => {}
            })
            .build(cx)
            .w_full(),
    )
}

/// The open vault: the secrets in the rail, the chosen one beside them.
fn unlocked(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect.vault;
    if st.secrets.is_empty() {
        let scene = ui::empty_state(
            cx,
            "protect-vault-empty",
            "No secrets yet",
            Some(
                "Add secret seals a value in the vault. A new secret has no policy, so nothing may use it until you allow it.",
            ),
            Some(
                ui::button(cx, "protect-vault-add-empty", "Add secret", Kind::Quiet)
                    .icon(Builtin::Plus)
                    .on_press(|s: &mut App, _| s.protect.vault.dialog = Some(Dialog::Add))
                    .build(cx),
            ),
        );
        return col()
            .key("protect-vault-bare")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .children(said(cx, st).into_iter().map(|e| e.pad_xy(tk.inset, tk.gap)))
            .child(scene.grow(1.0).h(0.0))
            .child(
                col()
                    .w_full()
                    .shrink(0.0)
                    .align(Align::Center)
                    .pad_xy(tk.inset, tk.inset)
                    .child(col().w_full().max_w(520.0).child(idle_row(app, cx))),
            );
    }
    let split = ui::master_detail(
        "protect-vault-body-split",
        "Resize secrets and policy",
        &app.protect.splits.get("protect-vault-body-split"),
        app.body_box(cx, Pane::Protect),
    );
    let detail_w = split.layout().second.0;
    let rows = st.secrets.iter().map(|r| {
        let key = r.key.clone();
        let uses = ui::count_label(r.uses as usize, "use", "uses");
        let row = ui::rail_row(format!("protect-vault-row-{}", r.key), r.name.clone())
            .detail(format!("{}, {uses}", r.env))
            .dim(r.revoked || r.unreadable)
            .selected(st.selected.as_deref() == Some(r.key.as_str()))
            .on_press(move |s: &mut App, _| {
                s.protect.vault.selected = Some(key.clone());
                s.protect.vault.follow_selection();
            });
        if r.unreadable {
            row.trail(ui::tag(cx, "Cannot be read", Tone::Danger))
        } else if r.revoked {
            row.trail(ui::tag(cx, "Revoked", Tone::Neutral))
        } else {
            row
        }
    });
    let rail = col()
        .key("protect-vault-secrets")
        .w_full()
        .h_full()
        .child(ui::rail_list(cx, "protect-vault-table", "Secrets", rows));
    split
        .build(
            cx,
            rail,
            secret_part(app, cx, detail_w).grow(1.0).h(0.0),
            |s: &mut App| s.protect.splits.at("protect-vault-body-split"),
        )
        .w_full()
        .grow(1.0)
        .h(0.0)
}

fn delete_button(cx: &Cx, key: &str) -> El<App> {
    let k = key.to_string();
    ui::icon_button(
        cx,
        &format!("protect-vault-delete-{key}"),
        "Delete secret",
        Builtin::Trash,
    )
    .on_press(move |s: &mut App, _| {
        s.protect.vault.dialog = Some(Dialog::Delete(k.clone()));
    })
    .build(cx)
}

/// The vault's own setting: when an unused vault locks itself.
fn idle_row(app: &App, cx: &Cx) -> El<App> {
    let st = &app.protect.vault;
    let selected = IdleLock::ALL.iter().position(|l| *l == st.idle_lock);
    form::rows(
        cx,
        "protect-vault-idle-rows",
        [form::stacked(
            cx,
            "protect-vault-idle-row",
            "Lock when idle",
            "The vault locks itself after this long unused, and shown values are hidden.",
            ui::select("protect-vault-idle", "Lock when idle")
                .options(IdleLock::ALL.iter().map(|l| l.label()))
                .selected(selected)
                .open(st.open_menu)
                .on_open(|s: &mut App, o| s.protect.vault.open_menu = o)
                .on_choose(|s: &mut App, i| {
                    if let Some(l) = IdleLock::ALL.get(i) {
                        super::set_idle_lock(s, *l);
                    }
                    s.protect.vault.open_menu = false;
                })
                .max_w(240.0)
                .build(cx),
        )],
    )
}

/// The chosen secret: its value, then who may use it.
fn secret_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect.vault;
    let Some(chosen) = st.chosen() else {
        return ui::part("protect-vault-policy")
            .title("Secret")
            .body([
                col().w_full().grow(1.0).h(0.0).child(ui::empty_state(
                    cx,
                    "protect-vault-policy-empty",
                    "No secret chosen",
                    Some("Choose a secret to set which hosts, methods and tools may use it."),
                    None,
                )),
                col()
                    .w_full()
                    .pad_xy(tk.inset, tk.block)
                    .child(idle_row(app, cx)),
            ])
            .build(t);
    };
    if chosen.unreadable {
        return ui::part("protect-vault-policy")
            .title(chosen.name.clone())
            .actions([delete_button(cx, &chosen.key)])
            .body([ui::empty_state(
                cx,
                "protect-vault-policy-unreadable",
                "This row cannot be read",
                Some("It fails verification under this vault's key: it was changed, or sealed with another key. It cannot be shown or edited. You can delete it."),
                None,
            )])
            .build(t);
    }
    let inner = (width - 2.0 * tk.inset).min(form::COLUMN_W) - 2.0 * tk.inset;
    let shown = st.is_shown(&chosen.key);
    let (k_show, k_copy) = (chosen.key.clone(), chosen.key.clone());
    let value = match st.shown_value(&chosen.key) {
        Some(v) => ui::text::data(t, v),
        None if chosen.revoked => ui::text::data_muted(t, "Revoked"),
        None => ui::text::data_muted(t, HIDDEN),
    };
    let value = row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .child(value.min_w(0.0).grow(1.0))
        .child(
            ui::icon_button(
                cx,
                &format!("protect-vault-reveal-{}", chosen.key),
                if shown { "Hide value" } else { "Show value" },
                if shown { Builtin::EyeOff } else { Builtin::Eye },
            )
            .disabled(chosen.revoked)
            .on_press(move |s: &mut App, _| {
                if s.protect.vault.is_shown(&k_show) {
                    s.protect.vault.hide();
                } else {
                    super::reveal(s, &k_show);
                }
            })
            .build(cx),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("protect-vault-copy-{}", chosen.key),
                "Copy value",
                Builtin::Copy,
            )
            .disabled(chosen.revoked)
            .on_press(move |s: &mut App, act| super::copy(s, act, &k_copy))
            .build(cx),
        )
        .child(delete_button(cx, &chosen.key));
    let fact = |key: &str, label: &str, words: String| {
        (
            form::Width::Short,
            form::field(cx, key, label, ui::text::body(t, words).max_lines(2)),
        )
    };
    let facts = vec![
        fact("protect-vault-fact-env", "Environment", chosen.env.clone()),
        fact(
            "protect-vault-fact-changed",
            "Changed",
            ui::utc_stamp(chosen.changed_ms),
        ),
        fact("protect-vault-fact-uses", "Uses", chosen.uses.to_string()),
        (
            form::Width::Full,
            form::field(cx, "protect-vault-fact-value", "Value", value),
        ),
    ];

    let d: &PolicyDraft = &st.policy;
    let line = |key: &str,
                label: &str,
                hint: &str,
                width: form::Width,
                value: &str,
                set: fn(&mut PolicyDraft, String)| {
        (
            width,
            form::field(
                cx,
                &format!("protect-vault-policy-{key}-row"),
                label,
                ui::field(cx, &format!("protect-vault-policy-{key}"), label, value)
                    .placeholder(hint)
                    .on_change(move |s: &mut App, _, v| {
                        s.protect.vault.touch();
                        set(&mut s.protect.vault.policy, v)
                    })
                    .build(cx)
                    .w_full(),
            ),
        )
    };
    let fields = vec![
        line(
            "hosts",
            "Hosts",
            "api.example.com, *.example.com",
            form::Width::Medium,
            &d.hosts,
            |p, v| p.hosts = Zeroizing::new(v),
        ),
        line(
            "methods",
            "Methods",
            "GET, POST",
            form::Width::Medium,
            &d.methods,
            |p, v| p.methods = Zeroizing::new(v),
        ),
        line(
            "paths",
            "Paths",
            "/api/v1/",
            form::Width::Medium,
            &d.paths,
            |p, v| p.paths = Zeroizing::new(v),
        ),
        line(
            "tools",
            "MCP tools",
            "server.tool",
            form::Width::Medium,
            &d.tools,
            |p, v| p.tools = Zeroizing::new(v),
        ),
        line(
            "uses",
            "Maximum uses",
            "No limit",
            form::Width::Short,
            &d.max_uses,
            |p, v| p.max_uses = Zeroizing::new(v),
        ),
    ];
    let dirty = *d != chosen.policy;
    let save = row()
        .key("protect-vault-policy-actions")
        .w_full()
        .child(el().grow(1.0))
        .child(
            ui::button(
                cx,
                "protect-vault-policy-save",
                "Save policy",
                Kind::Primary,
            )
            .disabled(!dirty || st.busy)
            .on_press(|s: &mut App, _| super::save_policy(s))
            .build(cx),
        );
    let note = st.shown.is_some().then(|| {
        ui::text::label(t, "A shown value hides again by itself").color(t.colors.text_muted)
    });
    let body = col()
        .key("protect-vault-policy-scroll-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protect-vault-policy-scroll", ui::Surface::Island)
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .gap(space::XL)
        .children(said(cx, st))
        .child(form::group(
            cx,
            "protect-vault-secret",
            "Secret",
            None,
            std::iter::once(form::grid(cx, inner, facts)).chain(note),
        ))
        .child(form::group(
            cx,
            "protect-vault-policy-form",
            "Policy",
            Some(ui::info(
                cx,
                "protect-vault-policy-help",
                "A new secret has no policy: until you allow something, nothing may use it. An empty Hosts, Methods or MCP tools allows none; empty Paths allows any path on an allowed host. It locks itself after the maximum uses.",
            )),
            [form::grid(cx, inner, fields), save],
        ))
        .child(form::group(
            cx,
            "protect-vault-idle-part",
            "Vault",
            None,
            [idle_row(app, cx)],
        ));
    ui::part("protect-vault-policy")
        .title(chosen.name.clone())
        .body([body])
        .build(t)
}

/// What the last failed step said, inside the dialog it came from.
fn dialog_error(cx: &Cx, st: &State) -> El<App> {
    st.error
        .as_ref()
        .map(|e| {
            ui::text::body(cx.theme(), e.as_str())
                .color(cx.theme().colors.danger)
                .w_full()
        })
        .unwrap_or_else(|| el().h(0.0))
}

/// The dialogs the section has open: Add secret, and the confirmation of a delete.
pub(in crate::panes::protect) fn dialogs(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.protect.vault;
    match &st.dialog {
        None => Vec::new(),
        Some(Dialog::Add) => {
            let field = |key: &str,
                         label: &str,
                         value: &str,
                         hint: &str,
                         set: fn(&mut App, String),
                         secret: bool| {
                form::field(
                    cx,
                    &format!("{key}-field"),
                    label,
                    ui::field(cx, key, label, value)
                        .placeholder(hint)
                        .password(secret)
                        .on_change(move |s: &mut App, _, v| {
                            s.protect.vault.touch();
                            set(s, v)
                        })
                        .build(cx),
                )
            };
            ui::dialog("protect-vault-add", "Add secret")
                .field(field(
                    "protect-vault-add-env",
                    "Environment",
                    &st.add.env,
                    "e.g. engagement",
                    |s, v| s.protect.vault.add.env = v,
                    false,
                ))
                .field(field(
                    "protect-vault-add-folder",
                    "Folder",
                    &st.add.folder,
                    "e.g. api",
                    |s, v| s.protect.vault.add.folder = v,
                    false,
                ))
                .field(field(
                    "protect-vault-add-name",
                    "Name",
                    &st.add.name,
                    "e.g. user_a_token",
                    |s, v| s.protect.vault.add.name = v,
                    false,
                ))
                .field(field(
                    "protect-vault-add-value",
                    "Value",
                    &st.add.value,
                    "The secret to seal",
                    |s, v| s.protect.vault.add.value = Zeroizing::new(v),
                    true,
                ))
                .field(dialog_error(cx, st))
                .focus("protect-vault-add-name:input")
                .primary_enabled(
                    !st.busy && !st.add.name.trim().is_empty() && !st.add.value.is_empty(),
                )
                .primary("Seal secret", |s: &mut App, _| super::add_secret(s))
                .on_dismiss(|s: &mut App, _| {
                    s.protect.vault.dialog = None;
                    s.protect.vault.add = super::AddDraft::default();
                    s.protect.vault.error = None;
                })
                .build(cx)
        }
        Some(Dialog::Restore(key)) => {
            let name = st
                .secrets
                .iter()
                .find(|r| &r.key == key)
                .map_or_else(|| key.clone(), |r| r.name.clone());
            let key = key.clone();
            ui::dialog("protect-vault-restore", "Restore revoked secret?")
                .field(
                    ui::text::body(
                        cx.theme(),
                        format!(
                            "{name} was revoked, so adding a value under that name does not bring it back. Restore seals the value you typed as its new version and makes the secret usable again, under the policy it had."
                        ),
                    )
                    .w_full(),
                )
                .field(dialog_error(cx, st))
                .primary_enabled(!st.busy)
                .primary("Restore", move |s: &mut App, _| {
                    super::restore_secret(s, &key)
                })
                .on_dismiss(|s: &mut App, _| {
                    s.protect.vault.dialog = None;
                    s.protect.vault.add = super::AddDraft::default();
                })
                .build(cx)
        }
        Some(Dialog::Delete(key)) => {
            let name = st
                .secrets
                .iter()
                .find(|r| &r.key == key)
                .map_or_else(|| key.clone(), |r| r.name.clone());
            let key = key.clone();
            ui::dialog("protect-vault-delete", "Delete secret?")
                .field(
                    ui::text::body(
                        cx.theme(),
                        format!(
                            "{name} and every earlier version of it are removed from the vault. This cannot be undone. {}",
                            cx.text("settings.backups.keep_note")
                        ),
                    )
                    .w_full(),
                )
                .danger(true)
                .primary_enabled(!st.busy)
                .primary("Delete", move |s: &mut App, _| {
                    super::delete_secret(s, &key)
                })
                .on_dismiss(|s: &mut App, _| s.protect.vault.dialog = None)
                .build(cx)
        }
    }
}
