//! The Vault section's scene: the state of the vault as a header part over the secrets table
//! and the chosen secret's policy.

use weft::kit::Tone;
use weft::{Align, Builtin, Cursor, Cx, El, col, el, row, wrap_row};

use super::{Dialog, IdleLock, MIN_PASSPHRASE, Phase, PolicyDraft, SecretRow, State};
use crate::App;
use crate::panes::Pane;
use ui::grid::{self, Col};
use ui::{self, FadeScroll, Kind, Size, Tokens, form, space};
use zeroize::Zeroizing;

/// What the table says in a value's place while it is hidden. The same for every secret: it
/// tells nothing of the value, not even its length.
pub(super) const HIDDEN: &str = "••••••••";

const COLS: [Col<'static>; 6] = [
    Col::fill("Name", 140.0),
    Col::text("Environment", 112.0).drops(2),
    Col::text("Changed", 144.0).drops(1),
    Col::num("Uses", 56.0).drops(3),
    Col::text("Value", 148.0),
    Col::text("", 3.0 * 32.0 + 3.0 * 8.0),
];

/// The header part's height for each state: its strip and the rows under it.
fn header_h(tk: &Tokens, phase: Phase, size: Size) -> f32 {
    let strip = tk.control_h + 2.0 * space::XS;
    let row = tk.control_h + 2.0 * tk.block;
    let words = 2.0 * tk.block + 36.0;
    match phase {
        Phase::Unlocked | Phase::Checking if size == Size::Compact => strip + words + row,
        Phase::Unlocked => strip + row,
        Phase::Checking => strip + row,
        Phase::Locked | Phase::Unreadable => strip + words + row,
        Phase::Missing => strip + words + row + 2.0 * 20.0,
    }
}

pub(in crate::panes::protect) fn view(app: &App, cx: &Cx, size: Size, pane_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect.vault;
    let (_, body_h) = crate::shell::pane_body_size(app, cx, Pane::Protect).unwrap_or((pane_w, 0.0));

    let header = state_part(app, cx, size);
    let rest = if st.phase == Phase::Unlocked {
        let inner = ui::split(
            "protect-vault-body-split",
            "Resize secrets and policy",
            &app.protect.splits.get("protect-vault-body-split"),
            (pane_w, (body_h - header_h(&tk, st.phase, size)).max(0.0)),
        )
        .master(size)
        .min(340.0, 380.0);
        let inner = if inner.layout().stacked {
            inner.initial(0.4)
        } else {
            inner.initial_px(440.0)
        };
        let lay = inner.layout();
        inner
            .build(
                cx,
                secrets_part(app, cx, lay.first.0),
                policy_part(app, cx, Size::of(lay.second.0)),
                |s: &mut App| s.protect.splits.at("protect-vault-body-split"),
            )
            .grow(1.0)
            .h(0.0)
    } else {
        locked_part(app, cx)
    };
    ui::split(
        "protect-vault-split",
        "Resize vault state",
        &app.protect.splits.get("protect-vault-split"),
        (pane_w, body_h),
    )
    .axis(ui::Axis::Vertical)
    .initial_px(header_h(&tk, st.phase, size))
    .min(header_h(&tk, Phase::Unlocked, size), 160.0)
    .max_first(header_h(&tk, Phase::Missing, size) + 120.0)
    .build(cx, header, rest, |s: &mut App| {
        s.protect.splits.at("protect-vault-split")
    })
    .grow(1.0)
    .h(0.0)
}

/// The vault's state and the one action that fits it.
fn state_part(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect.vault;
    let (words, tone, label) = match st.phase {
        Phase::Checking => ("Checking the vault…", Tone::Neutral, "Checking"),
        Phase::Missing => (
            "No vault yet. Choose a passphrase to create one. The key that seals your secrets is stored in a file sealed with it. Anyone with a copy of this workspace can try guesses at the passphrase, so a long one matters.",
            Tone::Neutral,
            "Not created",
        ),
        Phase::Locked => (
            "The vault is locked. Enter its passphrase to see and use its secrets.",
            Tone::Warning,
            "Locked",
        ),
        Phase::Unlocked => (
            "The vault is open. Values stay hidden until you show one, and hide again by themselves.",
            Tone::Success,
            "Unlocked",
        ),
        Phase::Unreadable => (
            "The vault cannot be read, so nothing in it can be shown or changed.",
            Tone::Danger,
            "Unreadable",
        ),
    };
    let (label, tone) = if st.busy && st.phase != Phase::Checking {
        ("Working", Tone::Neutral)
    } else {
        (label, tone)
    };
    let bar = ui::part::title_strip(
        t,
        "protect-vault-state-strip",
        Some("Vault"),
        None,
        Some((label.to_string(), tone)),
        [],
    );

    let mut controls = wrap_row()
        .key("protect-vault-controls")
        .gap(tk.gap)
        .align(Align::Center);
    match st.phase {
        Phase::Missing => {
            controls = controls
                .child(passphrase_field(
                    cx,
                    "protect-vault-passphrase",
                    "New passphrase",
                    &st.passphrase,
                    |s: &mut App, v| s.protect.vault.passphrase = Zeroizing::new(v),
                ))
                .child(passphrase_field(
                    cx,
                    "protect-vault-repeat",
                    "Repeat passphrase",
                    &st.repeat,
                    |s: &mut App, v| s.protect.vault.repeat = Zeroizing::new(v),
                ))
                .child(
                    ui::button(cx, "protect-vault-create", "Create vault", Kind::Primary)
                        .icon(Builtin::KeyRound)
                        .disabled(st.busy || st.passphrase.chars().count() < MIN_PASSPHRASE)
                        .on_press(|s: &mut App, _| super::create(s))
                        .build(cx),
                );
        }
        Phase::Locked => {
            controls = controls
                .child(passphrase_field(
                    cx,
                    "protect-vault-passphrase",
                    "Passphrase",
                    &st.passphrase,
                    |s: &mut App, v| s.protect.vault.passphrase = Zeroizing::new(v),
                ))
                .child(
                    ui::button(cx, "protect-vault-unlock", "Unlock", Kind::Primary)
                        .icon(Builtin::Unlock)
                        .disabled(st.busy || st.passphrase.is_empty())
                        .on_press(|s: &mut App, _| super::unlock(s))
                        .build(cx),
                );
        }
        Phase::Unlocked => {
            controls = controls.child(
                ui::button(cx, "protect-vault-lock", "Lock", Kind::Quiet)
                    .icon(Builtin::Lock)
                    .on_press(|s: &mut App, _| super::lock(s))
                    .build(cx),
            );
        }
        Phase::Unreadable => {
            controls = controls.child(
                ui::button(cx, "protect-vault-retry", "Try again", Kind::Primary)
                    .icon(Builtin::Refresh)
                    .on_press(|s: &mut App, _| super::check(s))
                    .build(cx),
            );
        }
        Phase::Checking => {}
    }

    let mut body = col()
        .key("protect-vault-state-text")
        .w_full()
        .gap(space::XS)
        .child(ui::text::body(t, words).color(t.colors.text_muted).w_full());
    if st.phase == Phase::Missing {
        body = body.child(
            ui::text::label(t, super::strength_hint(&st.passphrase))
                .key("protect-vault-hint")
                .color(t.colors.text_muted)
                .w_full()
                .max_lines(2)
                .wrap(true),
        );
    }
    if let Some(note) = st.notice.as_ref() {
        body = body.child(
            ui::text::label(t, note.as_str())
                .key("protect-vault-notice")
                .color(t.colors.text_muted)
                .w_full(),
        );
    }
    if let Some(err) = st
        .error
        .as_ref()
        .filter(|_| !matches!(st.dialog, Some(Dialog::Add | Dialog::Restore(_))))
    {
        body = body.child(
            ui::text::body(t, err.as_str())
                .key("protect-vault-error")
                .color(t.colors.danger)
                .w_full(),
        );
    }
    // The unlocked header holds one row: the words and the Lock button side by side.
    let content = if st.phase == Phase::Unlocked && size != Size::Compact {
        row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(body.min_w(0.0).grow(1.0))
            .child(controls.shrink(0.0))
    } else {
        col()
            .w_full()
            .gap(tk.block)
            .child(body)
            .child(controls.w_full())
    };
    ui::part("protect-vault-state")
        .bar(bar)
        .body([content.pad_xy(tk.inset, tk.block)])
        .build(t)
}

fn passphrase_field(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    set: impl Fn(&mut App, String) + 'static,
) -> El<App> {
    ui::field(cx, key, label, value)
        .placeholder(label)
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
        .w(220.0)
}

/// What the part under the header says while the vault is not open.
fn locked_part(app: &App, cx: &Cx) -> El<App> {
    let (title, words) = match app.protect.vault.phase {
        Phase::Unlocked | Phase::Checking => ("", None),
        Phase::Missing => (
            "No secrets yet",
            Some("Create the vault above, then add the secrets your tests use."),
        ),
        Phase::Locked => (
            "Secrets are hidden",
            Some("Unlock the vault to list them. Nothing is shown while it is locked."),
        ),
        Phase::Unreadable => (
            "Secrets cannot be listed",
            Some("Fix what the vault says above, then check again."),
        ),
    };
    ui::part("protect-vault-secrets")
        .title("Secrets")
        .body([ui::empty_state(
            cx,
            "protect-vault-locked",
            title,
            words,
            None,
        )])
        .build(cx.theme())
}

fn secrets_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect.vault;
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let table = grid::Table::new(&ink, &COLS).fit(width);
    let hint = st
        .shown
        .as_ref()
        .map(|_| "A shown value hides again by itself".to_string());
    let bar = ui::part::title_strip(
        t,
        "protect-vault-secrets-strip",
        Some("Secrets"),
        Some(&ui::count_label(st.secrets.len(), "secret", "secrets")),
        None,
        hint.map(|h| ui::text::label(t, h).color(t.colors.text_muted).shrink(0.0)),
    );
    let body = if st.secrets.is_empty() {
        ui::empty_state(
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
        )
    } else {
        let rows = st
            .secrets
            .iter()
            .map(|r| secret_row(cx, &table, &ink, st, r))
            .collect();
        table.list(
            cx,
            "protect-vault-table",
            "protect-vault-scroll",
            rows,
            None,
        )
    };
    let _ = tk;
    ui::part("protect-vault-secrets")
        .bar(bar)
        .body([body])
        .build(t)
}

fn secret_row(
    cx: &Cx,
    table: &grid::Table<'_>,
    ink: &grid::Ink,
    st: &State,
    r: &SecretRow,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let shown = st.is_shown(&r.key);
    let chosen = st.selected.as_deref() == Some(r.key.as_str());
    let key = r.key.clone();
    let value: El<App> = match st.shown_value(&r.key) {
        Some(v) => grid::data(ink, v, ink.strong),
        None if r.unreadable => grid::words(ink, "Cannot be read", ink.muted),
        None if r.revoked => grid::words(ink, "Revoked", ink.muted),
        None => grid::data(ink, HIDDEN, ink.muted),
    };
    let (k_show, k_copy, k_del) = (r.key.clone(), r.key.clone(), r.key.clone());
    let actions = row()
        .gap(tk.gap)
        .child(
            ui::icon_button(
                cx,
                &format!("protect-vault-reveal-{}", r.key),
                if shown { "Hide value" } else { "Show value" },
                if shown { Builtin::EyeOff } else { Builtin::Eye },
            )
            .disabled(r.revoked || r.unreadable)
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
                &format!("protect-vault-copy-{}", r.key),
                "Copy value",
                Builtin::Copy,
            )
            .disabled(r.revoked || r.unreadable)
            .on_press(move |s: &mut App, act| super::copy(s, act, &k_copy))
            .build(cx),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("protect-vault-delete-{}", r.key),
                "Delete secret",
                Builtin::Trash,
            )
            .on_press(move |s: &mut App, _| {
                s.protect.vault.dialog = Some(Dialog::Delete(k_del.clone()));
            })
            .build(cx),
        );
    table
        .row(
            chosen,
            [
                Some(grid::words(ink, r.name.as_str(), ink.strong)),
                Some(grid::words(ink, r.env.as_str(), ink.body)),
                Some(grid::words(ink, ui::utc_stamp(r.changed_ms), ink.body)),
                Some(grid::figure(ink, r.uses.to_string())),
                Some(value),
                Some(actions),
            ],
        )
        .key(format!("protect-vault-row-{}", r.key))
        .label(r.name.clone())
        .cursor(Cursor::Pointer)
        .on_press(move |s: &mut App| {
            s.protect.vault.selected = Some(key.clone());
            s.protect.vault.follow_selection();
        })
}

/// The vault's own setting: when an unused vault locks itself.
fn idle_row(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.protect.vault;
    let selected = IdleLock::ALL.iter().position(|l| *l == st.idle_lock);
    form::rows(
        cx,
        "protect-vault-idle-rows",
        [form::row(
            cx,
            "protect-vault-idle-row",
            size,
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
                .build(cx),
        )],
    )
}

/// The chosen secret's policy: who may use it, as settings rows.
fn policy_part(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect.vault;
    let Some(chosen) = st.chosen() else {
        return ui::part("protect-vault-policy")
            .title("Policy")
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
                    .child(idle_row(app, cx, size)),
            ])
            .build(t);
    };
    if chosen.unreadable {
        return ui::part("protect-vault-policy")
            .title("Policy")
            .body([ui::empty_state(
                cx,
                "protect-vault-policy-unreadable",
                "This row cannot be read",
                Some("It fails verification under this vault's key: it was changed, or sealed with another key. It cannot be shown or edited. You can delete it."),
                None,
            )])
            .build(t);
    }
    let d: &PolicyDraft = &st.policy;
    let line =
        |key: &str, label: &str, help: &str, value: &str, set: fn(&mut PolicyDraft, String)| {
            form::row(
                cx,
                &format!("protect-vault-policy-{key}-row"),
                size,
                label,
                help,
                ui::field(cx, &format!("protect-vault-policy-{key}"), label, value)
                    .on_change(move |s: &mut App, _, v| {
                        s.protect.vault.touch();
                        set(&mut s.protect.vault.policy, v)
                    })
                    .build(cx)
                    .w(200.0),
            )
        };
    let rows = [
        line(
            "hosts",
            "Hosts",
            "Where it may be sent, such as api.example.com or *.example.com. Empty allows none.",
            &d.hosts,
            |p, v| p.hosts = Zeroizing::new(v),
        ),
        line(
            "methods",
            "Methods",
            "HTTP methods it may be used with, such as GET, POST. Empty allows none.",
            &d.methods,
            |p, v| p.methods = Zeroizing::new(v),
        ),
        line(
            "paths",
            "Paths",
            "Only URLs under these prefixes, such as /api/v1/. Empty allows any path on an allowed host.",
            &d.paths,
            |p, v| p.paths = Zeroizing::new(v),
        ),
        line(
            "tools",
            "MCP tools",
            "Tools it may be passed to, as server.tool. Empty allows none.",
            &d.tools,
            |p, v| p.tools = Zeroizing::new(v),
        ),
        line(
            "uses",
            "Maximum uses",
            "It locks itself after this many uses. Empty means no limit.",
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
    let body = col()
        .key("protect-vault-policy-scroll-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protect-vault-policy-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .gap(tk.gap)
                .pad_xy(tk.inset, tk.block)
                .child(
                    ui::text::body(
                        t,
                        format!(
                            "{}. A new secret starts with no policy: until you allow something, nothing may use it.",
                            chosen.name
                        ),
                    )
                    .color(t.colors.text_muted)
                    .w_full(),
                )
                .child(form::rows(cx, "protect-vault-policy-rows", rows))
                .child(save)
                .child(idle_row(app, cx, size)),
        );
    ui::part("protect-vault-policy")
        .title("Policy")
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
                            "{name} and every earlier version of it are removed from the vault. This cannot be undone."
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
