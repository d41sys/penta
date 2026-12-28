//! The Hosts section: policy-gated remote host profiles, read-only `~/.ssh/config`
//! discovery, TOFU host-key pinning, keychain-only secret references, and tunnel routing.

use domain::{
    DiscoveredSshHost, HostRegistry, HostRoutingPrefs, HostSource, LocalhostRouting,
    parse_ssh_config,
};
use policy::{HostPolicyDecision, ScopePolicy, evaluate_remote_host};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, El, col, row};

use crate::App;
use crate::host::now_ms;
use settings_ui::page::{self, Group, Named, Row, footer, status_text};
use ui::{self, Kind, Size, Tokens, form, space, text};

#[derive(Debug, Default)]
pub(super) struct HostsSettingsState {
    pub loaded: bool,
    pub registry: HostRegistry,
    pub prefs: HostRoutingPrefs,
    pub saved_prefs: Option<HostRoutingPrefs>,
    pub saving: bool,
    pub draft_name: String,
    pub draft_hostname: String,
    pub draft_port: String,
    pub draft_user: String,
    pub draft_jump: String,
    pub draft_keychain_ref: String,
    pub form_error: Option<String>,
    pub discovered: Vec<DiscoveredSshHost>,
    pub discovered_checked: bool,
}

impl HostsSettingsState {
    fn dirty(&self) -> bool {
        self.saved_prefs
            .as_ref()
            .is_some_and(|saved| *saved != self.prefs)
    }
}

pub(super) fn load(app: &mut App) {
    if app.scope.hosts.loaded {
        return;
    }
    app.scope.hosts.draft_port = "22".to_string();
    let Some(host) = app.host.clone() else {
        app.scope.hosts.loaded = true;
        app.scope.hosts.saved_prefs = Some(app.scope.hosts.prefs.clone());
        return;
    };
    app.scope.hosts.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let reg = HostRegistry::load(&host.store).map_err(|e| e.to_string())?;
                let prefs = HostRegistry::load_prefs(&host.store).map_err(|e| e.to_string())?;
                Ok::<_, String>((reg, prefs))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((reg, prefs)) => {
                app.scope.hosts.registry = reg;
                app.scope.hosts.prefs = prefs.clone();
                app.scope.hosts.saved_prefs = Some(prefs);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.hosts.hosts_settings", &[("e", &e)]),
            ),
        },
    );
}

fn persist_registry(app: &mut App) {
    let reg = app.scope.hosts.registry.clone();
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                reg.save(&host.store, now_ms()).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            if let Err(e) = res {
                app.toast(
                    Tone::Danger,
                    app.format("settings.hosts.hosts_not_saved", &[("e", &e)]),
                );
            }
        },
    );
}

fn save_prefs(app: &mut App) {
    if app.scope.hosts.saving {
        return;
    }
    let prefs = app.scope.hosts.prefs.clone();
    let Some(host) = app.host.clone() else {
        app.scope.hosts.saved_prefs = Some(prefs);
        return;
    };
    app.scope.hosts.saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                HostRegistry::save_prefs(&host.store, &prefs, now_ms())
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>(prefs)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.hosts.saving = false;
            match res {
                Ok(prefs) => {
                    app.scope.hosts.saved_prefs = Some(prefs);
                    app.toast(
                        Tone::Success,
                        app.text("settings.hosts.host_routing_settings_saved"),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("settings.hosts.host_settings_not_saved", &[("e", &e)]),
                ),
            }
        },
    );
}

fn active_scope(app: &App) -> ScopePolicy {
    app.host
        .as_ref()
        .and_then(|h| h.scope.try_lock().ok().map(|g| g.clone()))
        .unwrap_or_default()
}

fn add_draft_host(app: &mut App) {
    let st = &app.scope.hosts;
    let port_raw = st.draft_port.trim();
    let port: u16 = if !port_raw.is_empty() && port_raw.bytes().all(|b| b.is_ascii_digit()) {
        match port_raw.parse::<u16>() {
            Ok(p) if p > 0 => p,
            _ => {
                app.scope.hosts.form_error = Some(
                    app.text("settings.hosts.port_must_be_number_between")
                        .to_string(),
                );
                return;
            }
        }
    } else {
        app.scope.hosts.form_error = Some(
            app.text("settings.hosts.port_must_be_number_between")
                .to_string(),
        );
        return;
    };
    let scope = active_scope(app);
    let allow_lab = app.scope.hosts.prefs.allow_private_lab_hosts;
    let name = app.scope.hosts.draft_name.clone();
    let hostname = app.scope.hosts.draft_hostname.clone();
    let user = app.scope.hosts.draft_user.clone();
    let jump = app.scope.hosts.draft_jump.clone();
    let keychain_ref = app.scope.hosts.draft_keychain_ref.clone();

    let validated = match evaluate_remote_host(
        &scope,
        &hostname,
        port,
        &user,
        (!jump.is_empty()).then_some(jump.as_str()),
        allow_lab,
    ) {
        Ok(v) => v,
        Err(err) => {
            app.scope.hosts.form_error = Some(err.to_string());
            return;
        }
    };
    if let HostPolicyDecision::RequireApproval { reason } = validated.decision {
        app.scope.hosts.form_error = Some(app.format(
            "settings.hosts.operator_approval_required",
            &[("reason", &reason)],
        ));
        return;
    }

    match app.scope.hosts.registry.add_host(
        &name,
        &validated.hostname,
        validated.port,
        &validated.username,
        validated.jump_host.as_deref(),
        (!keychain_ref.trim().is_empty()).then_some(keychain_ref.as_str()),
        HostSource::Manual,
    ) {
        Ok(_) => {
            app.scope.hosts.draft_name.clear();
            app.scope.hosts.draft_hostname.clear();
            app.scope.hosts.draft_port = "22".to_string();
            app.scope.hosts.draft_user.clear();
            app.scope.hosts.draft_jump.clear();
            app.scope.hosts.draft_keychain_ref.clear();
            app.scope.hosts.form_error = None;
            persist_registry(app);
            app.toast(
                Tone::Success,
                app.format("settings.hosts.added_remote_host", &[("name", &name)]),
            );
        }
        Err(err) => {
            app.scope.hosts.form_error = Some(err.to_string());
        }
    }
}

fn scan_ssh_config(app: &mut App) {
    app.scope.hosts.discovered_checked = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(|| {
                let home = std::env::var_os("HOME")?;
                let path = std::path::PathBuf::from(home).join(".ssh").join("config");
                let meta = std::fs::metadata(&path).ok()?;
                if !meta.is_file() || meta.len() > 256 * 1024 {
                    return None;
                }
                let text = std::fs::read_to_string(path).ok()?;
                Some(parse_ssh_config(&text))
            })
            .await
            .unwrap_or(None)
        },
        |app, _, found| {
            app.scope.hosts.discovered = found.unwrap_or_default();
        },
    );
}

/// A labelled field of the Add host form, growing `grow` times its share of the line.
fn labelled(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    hint: &str,
    grow: f32,
    set: impl Fn(&mut App, String) + 'static,
) -> El<App> {
    let input = ui::field(cx, key, label, value.to_string())
        .placeholder(hint)
        .on_change(move |s: &mut App, _, v| set(s, v))
        .build(cx)
        .w_full();
    form::field(cx, &format!("{key}-field"), label, input)
        .grow(grow)
        .w(0.0)
}

/// The login fields and the Add button: one line when there is room, two when compact so
/// that each placeholder reads whole.
fn host_login_line(cx: &Cx, st: &HostsSettingsState, size: Size) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let user = labelled(
        cx,
        "settings-host-user",
        cx.text("settings.hosts.username"),
        &st.draft_user,
        "analyst",
        1.0,
        |s, v| s.scope.hosts.draft_user = v,
    );
    let jump = labelled(
        cx,
        "settings-host-jump",
        cx.text("settings.hosts.jump_host_optional"),
        &st.draft_jump,
        "bastion.lab.local",
        1.0,
        |s, v| s.scope.hosts.draft_jump = v,
    );
    let keychain = labelled(
        cx,
        "settings-host-keychain",
        cx.text("settings.hosts.keychain_ref_optional"),
        &st.draft_keychain_ref,
        "keychain:lab-key",
        1.0,
        |s, v| s.scope.hosts.draft_keychain_ref = v,
    );
    let add = ui::button(
        cx,
        "settings-host-add",
        cx.text("settings.hosts.add_host"),
        Kind::Quiet,
    )
    .disabled(st.draft_hostname.trim().is_empty())
    .on_press(|s: &mut App, _| add_draft_host(s))
    .build(cx);
    let line = || row().w_full().gap(tk.gap).align(Align::End);
    if size == Size::Compact {
        col()
            .w_full()
            .gap(space::SM)
            .child(line().child(user).child(jump))
            .child(line().child(keychain).child(add))
    } else {
        line().child(user).child(jump).child(keychain).child(add)
    }
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let st = &app.scope.hosts;
    let p = &st.prefs;
    let t = cx.theme();
    let tk = Tokens::of(t);

    // A narrow panel gives the name a line of its own, so that its hint reads whole.
    let compact = size == Size::Compact;
    let name = labelled(
        cx,
        "settings-host-name",
        cx.text("settings.hosts.display_name"),
        &st.draft_name,
        cx.text("settings.hosts.staging_box"),
        1.0,
        |s, v| s.scope.hosts.draft_name = v,
    );
    let (name_line, name_inline) = if compact {
        (Some(name), None)
    } else {
        (None, Some(name))
    };

    let mut form_col = col()
        .w_full()
        .gap(space::SM)
        .children(name_line.map(|n| row().w_full().child(n)))
        .child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::End)
                .children(name_inline)
                .child(labelled(
                    cx,
                    "settings-host-hostname",
                    cx.text("settings.hosts.hostname_or_ip"),
                    &st.draft_hostname,
                    "10.0.0.12",
                    1.5,
                    |s, v| s.scope.hosts.draft_hostname = v,
                ))
                .child(
                    form::field(
                        cx,
                        "settings-host-port-cell",
                        cx.text("settings.hosts.port"),
                        ui::field(
                            cx,
                            "settings-host-port",
                            cx.text("settings.hosts.port"),
                            st.draft_port.clone(),
                        )
                        .placeholder("22")
                        .on_change(|s: &mut App, _, v| s.scope.hosts.draft_port = v)
                        .build(cx)
                        .w_full(),
                    )
                    .w(84.0),
                ),
        )
        .child(host_login_line(cx, st, size));
    if let Some(ref err) = st.form_error {
        form_col = form_col.child(
            text::caption(t, err.clone())
                .key("settings-host-error")
                .color(t.colors.danger)
                .max_lines(2),
        );
    }

    let mut host_rows = vec![Row::stacked(
        cx,
        "settings-row-host-add",
        cx.text("settings.hosts.add_remote_host"),
        cx.text("settings.hosts.validated_through_pentas_scope_polic"),
        form_col,
    )];

    let total_hosts = st.registry.hosts.len();
    for (idx, host) in st.registry.hosts.iter().enumerate() {
        let id_forget = host.id.clone();
        let detail = format!(
            "{}@{}:{} ({})",
            if host.username.is_empty() {
                cx.text("settings.word.default_user")
            } else {
                &host.username
            },
            host.hostname,
            host.port,
            super::word(cx, host.state.label())
        );
        let controls = row()
            .gap(space::XS)
            .align(Align::Center)
            .child(ui::tag(
                cx,
                super::word(cx, host.state.label()),
                Tone::Neutral,
            ))
            .child(
                ui::icon_button(
                    cx,
                    &format!("settings-host-up-{idx}"),
                    cx.text("settings.hosts.move_up"),
                    Builtin::ChevronUp,
                )
                .disabled(idx == 0)
                .on_press(move |s: &mut App, _| {
                    if s.scope.hosts.registry.move_host(idx, -1) {
                        persist_registry(s);
                    }
                })
                .build(cx),
            )
            .child(
                ui::icon_button(
                    cx,
                    &format!("settings-host-down-{idx}"),
                    cx.text("settings.hosts.move_down"),
                    Builtin::ChevronDown,
                )
                .disabled(idx + 1 >= total_hosts)
                .on_press(move |s: &mut App, _| {
                    if s.scope.hosts.registry.move_host(idx, 1) {
                        persist_registry(s);
                    }
                })
                .build(cx),
            )
            .child(
                ui::icon_button(
                    cx,
                    &format!("settings-host-forget-{idx}"),
                    cx.text("settings.hosts.forget_host"),
                    Builtin::Close,
                )
                .on_press(move |s: &mut App, _| {
                    if s.scope.hosts.registry.forget_host(&id_forget).is_ok() {
                        s.scope.sessions.manager.clear_host_references(&id_forget);
                        persist_registry(s);
                    }
                })
                .build(cx),
            );
        host_rows.push(Row::auto(
            cx,
            size,
            &format!("settings-row-host-{idx}"),
            &host.name,
            detail,
            controls,
        ));
    }

    let mut ssh_rows = vec![Row::inline(
        cx,
        "settings-row-host-ssh-scan",
        cx.text("settings.hosts.discover_from_ssh_config"),
        cx.text("settings.hosts.read_only_scan_of_standard"),
        ui::button(
            cx,
            "settings-host-ssh-scan",
            cx.text("settings.hosts.scan_config"),
            Kind::Quiet,
        )
        .on_press(|s: &mut App, _| scan_ssh_config(s))
        .build(cx),
    )];
    for (idx, d) in st.discovered.iter().take(6).enumerate() {
        let entry = d.clone();
        ssh_rows.push(Row::inline(
            cx,
            &format!("settings-row-ssh-discovered-{idx}"),
            &d.alias,
            format!("{}:{}", d.hostname, d.port),
            ui::button(
                cx,
                &format!("settings-ssh-import-{idx}"),
                cx.text("settings.hosts.import"),
                Kind::Quiet,
            )
            .on_press(move |s: &mut App, _| {
                let scope = active_scope(s);
                let allow_lab = s.scope.hosts.prefs.allow_private_lab_hosts;
                let validated = match evaluate_remote_host(
                    &scope,
                    &entry.hostname,
                    entry.port,
                    &entry.username,
                    entry.jump_host.as_deref(),
                    allow_lab,
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        s.toast(Tone::Danger, err.to_string());
                        return;
                    }
                };
                if let HostPolicyDecision::RequireApproval { reason } = validated.decision {
                    s.toast(
                        Tone::Danger,
                        s.format(
                            "settings.hosts.operator_approval_required",
                            &[("reason", &reason)],
                        ),
                    );
                    return;
                }
                if s.scope
                    .hosts
                    .registry
                    .add_host(
                        &entry.alias,
                        &validated.hostname,
                        validated.port,
                        &validated.username,
                        validated.jump_host.as_deref(),
                        None,
                        HostSource::SshConfig,
                    )
                    .is_ok()
                {
                    persist_registry(s);
                    s.toast(
                        Tone::Success,
                        s.format("settings.hosts.imported_host", &[("alias", &entry.alias)]),
                    );
                }
            })
            .build(cx),
        ));
    }

    let mut key_rows = Vec::new();
    for (idx, (auth, key)) in st.registry.pinned_keys.iter().enumerate() {
        let auth_forget = auth.clone();
        key_rows.push(Row::inline(
            cx,
            &format!("settings-row-host-key-{idx}"),
            auth,
            format!("{} {}", key.key_type, key.fingerprint_sha256),
            ui::button(
                cx,
                &format!("settings-host-key-forget-{idx}"),
                cx.text("settings.hosts.forget_key"),
                Kind::Quiet,
            )
            .on_press(move |s: &mut App, _| {
                if s.scope.hosts.registry.forget_host_key(&auth_forget) {
                    persist_registry(s);
                }
            })
            .build(cx),
        ));
    }
    if key_rows.is_empty() {
        key_rows.push(Row::inline(
            cx,
            "settings-row-host-keys-empty",
            cx.text("settings.hosts.saved_keys"),
            cx.text("settings.hosts.no_host_keys_pinned_yet"),
            ui::tag(cx, cx.text("settings.hosts.none"), Tone::Neutral),
        ));
    }

    let routing_rows = vec![
        page::choice(
            app,
            cx,
            size,
            Named {
                base: "host-localhost-routing",
                label: cx.text("settings.hosts.localhost_routing"),
                help: cx.text("settings.hosts.which_machine_answers_localhost_when"),
            },
            &LocalhostRouting::ALL.map(|r| (r, super::word(cx, r.label()))),
            p.localhost_routing,
            |s: &mut App, _, v| s.scope.hosts.prefs.localhost_routing = v,
        ),
        page::switch(
            cx,
            "host-allow-lab",
            cx.text("settings.hosts.allow_private_lab_hosts"),
            cx.text("settings.hosts.permit_rfc1918_and_local_lab"),
            p.allow_private_lab_hosts,
            |s: &mut App, _, on| s.scope.hosts.prefs.allow_private_lab_hosts = on,
        ),
        page::switch(
            cx,
            "host-notices",
            cx.text("settings.hosts.connection_notices"),
            cx.text("settings.hosts.notify_when_remote_host_disconnects"),
            p.connection_notices,
            |s: &mut App, _, on| s.scope.hosts.prefs.connection_notices = on,
        ),
        page::switch(
            cx,
            "host-share-sessions",
            cx.text("settings.hosts.share_local_sessions"),
            cx.text("settings.hosts.allow_authorized_remote_peers_to"),
            p.share_local_sessions,
            |s: &mut App, _, on| s.scope.hosts.prefs.share_local_sessions = on,
        ),
    ];

    vec![
        Group::new(cx.text("settings.hosts.remote_hosts"), host_rows),
        Group::new(cx.text("settings.hosts.ssh_config_discovery"), ssh_rows),
        Group::new(cx.text("settings.hosts.pinned_host_keys"), key_rows),
        Group::new(cx.text("settings.hosts.routing_and_notices"), routing_rows),
    ]
}

pub(super) fn actions(app: &App, cx: &Cx) -> Option<El<App>> {
    let st = &app.scope.hosts;
    let dirty = st.dirty();
    Some(footer(
        cx,
        status_text(
            cx,
            "settings-hosts-status",
            if dirty {
                cx.text("settings.hosts.unsaved_changes")
            } else {
                cx.text("settings.hosts.saved")
            }
            .to_string(),
        ),
        vec![
            ui::button(
                cx,
                "settings-hosts-save",
                cx.text("settings.hosts.save"),
                Kind::Primary,
            )
            .disabled(!dirty)
            .loading(st.saving)
            .on_press(|s: &mut App, _| save_prefs(s))
            .build(cx),
        ],
    ))
}
