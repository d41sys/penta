//! Settings page 08: Agent & AI (LLM providers, circuit breakers, ACP agents, outbound alerts).

use std::collections::BTreeMap;

use penta_agent::BreakerStatus;
use penta_core::{AlertChannelConfig, AlertChannelKind, AlertDeliveryRecord};
use weft::kit::{Switch, Tone};
use weft::{Align, Builtin, Cx, El, col, el, row};

use crate::App;
use crate::host::now_ms;
use crate::panes::agent::settings::{
    AcpAgentConfig, AgentSettings, AgentSettingsView, LlmKind, LlmProvider, get_settings_view,
    save_settings,
};
use crate::ui::{self, Kind, Size, Tokens, space, text};

use super::prefs::{
    ALERT_KIND_CHOICES, ALERT_SEVERITY_CHOICES, alert_kind_label, load_alert_channels,
    save_alert_channels,
};
use super::{controls, list, setting, stacked};

#[derive(Debug, Default)]
pub(super) struct AgentPageState {
    pub loaded: bool,
    pub view: Option<AgentSettingsView>,
    pub breakers: Vec<BreakerStatus>,
    pub alert_channels: Vec<AlertChannelConfig>,
    pub alert_deliveries: Vec<AlertDeliveryRecord>,
    pub saving: bool,

    // Select dropdown open flags
    pub default_provider_open: bool,
    pub default_acp_open: bool,
    pub provider_kind_open: bool,
    pub alert_kind_open: bool,
    pub alert_sev_open: bool,

    // Provider editor (inline)
    pub editing_provider: bool,
    pub edit_provider_id: Option<String>,
    pub prov_name: String,
    pub prov_kind: Option<LlmKind>,
    pub prov_base_url: String,
    pub prov_model: String,
    pub prov_api_key: String,
    pub prov_fallback: bool,

    // Custom ACP agent quick-add
    pub acp_form_open: bool,
    pub acp_name: String,
    pub acp_command: String,
    pub acp_model: String,

    // Outbound alert channel quick-add
    pub alert_form_open: bool,
    pub alert_name: String,
    pub alert_kind_idx: usize,
    pub alert_url: String,
    pub alert_sev_idx: usize,
}

impl AgentPageState {
    fn reset_provider_editor(&mut self) {
        self.editing_provider = false;
        self.edit_provider_id = None;
        self.prov_name.clear();
        self.prov_kind = Some(LlmKind::Openai);
        self.prov_base_url = "https://api.openai.com/v1/chat/completions".to_string();
        self.prov_model = "gpt-4o-mini".to_string();
        self.prov_api_key.clear();
        self.prov_fallback = false;
    }

    fn open_new_provider(&mut self) {
        self.reset_provider_editor();
        self.editing_provider = true;
    }

    fn open_edit_provider(&mut self, p: &LlmProvider) {
        self.editing_provider = true;
        self.edit_provider_id = Some(p.id.clone());
        self.prov_name = p.name.clone();
        self.prov_kind = Some(p.kind);
        self.prov_base_url = p.base_url.clone();
        self.prov_model = p.model.clone();
        self.prov_api_key.clear();
        self.prov_fallback = p.fallback;
    }
}

fn slugify(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

fn unique_id(base: &str, existing: &[String]) -> String {
    if !existing.iter().any(|id| id == base) {
        return base.to_string();
    }
    for n in 2..1000 {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|id| id == &candidate) {
            return candidate;
        }
    }
    format!("{base}-{}", now_ms())
}

// ---- Loaders & Mutations ------------------------------------------------------------------

pub(super) fn load_agent_page(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.agent_page.loaded = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let view = get_settings_view(&host)?;
                let ids: Vec<String> = view
                    .settings
                    .providers
                    .iter()
                    .map(|p| p.id.clone())
                    .collect();
                let breakers = host.llm_breakers.snapshot(&ids, now_ms());
                let channels = load_alert_channels(&host.store)?;
                let deliveries = host
                    .store
                    .list_alert_deliveries(50)
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>((view, breakers, channels, deliveries))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((view, breakers, channels, deliveries)) => {
                let s = &mut app.scope.agent_page;
                s.view = Some(view);
                s.breakers = breakers;
                s.alert_channels = channels;
                s.alert_deliveries = deliveries;
            }
            Err(e) => app.toast(Tone::Danger, format!("Agent settings: {e}")),
        },
    );
}

fn persist_agent_settings(
    app: &mut App,
    settings: AgentSettings,
    secrets: BTreeMap<String, String>,
    toast_msg: &'static str,
) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.agent_page.saving {
        return;
    }
    app.scope.agent_page.saving = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let view = save_settings(&host, settings, secrets)?;
                let ids: Vec<String> = view
                    .settings
                    .providers
                    .iter()
                    .map(|p| p.id.clone())
                    .collect();
                let breakers = host.llm_breakers.snapshot(&ids, now_ms());
                Ok::<_, String>((view, breakers))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| {
            app.scope.agent_page.saving = false;
            match res {
                Ok((view, breakers)) => {
                    app.scope.agent_page.view = Some(view);
                    app.scope.agent_page.breakers = breakers;
                    app.toast(Tone::Success, toast_msg);
                }
                Err(e) => app.toast(Tone::Danger, format!("Agent settings not saved: {e}")),
            }
        },
    );
}

fn save_provider_form(app: &mut App) {
    let Some(mut settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    let s = &app.scope.agent_page;
    let name = s.prov_name.trim().to_string();
    let base_url = s.prov_base_url.trim().to_string();
    let model = s.prov_model.trim().to_string();
    let kind = s.prov_kind.unwrap_or(LlmKind::Openai);
    let fallback = s.prov_fallback;
    let api_key = s.prov_api_key.trim().to_string();

    let id = if let Some(existing_id) = s.edit_provider_id.clone() {
        if let Some(target) = settings.providers.iter_mut().find(|p| p.id == existing_id) {
            target.name = name;
            target.kind = kind;
            target.base_url = base_url;
            target.model = model;
            target.fallback = fallback;
        }
        existing_id
    } else {
        let existing_ids: Vec<String> = settings.providers.iter().map(|p| p.id.clone()).collect();
        let new_id = unique_id(&slugify(&name, kind.label()), &existing_ids);
        settings.providers.push(LlmProvider {
            id: new_id.clone(),
            name,
            kind,
            base_url,
            model,
            fallback,
        });
        if settings.default_provider.is_empty() {
            settings.default_provider = new_id.clone();
        }
        new_id
    };

    let mut secrets = BTreeMap::new();
    if !api_key.is_empty() {
        secrets.insert(format!("llm:{id}"), api_key);
    }
    app.scope.agent_page.reset_provider_editor();
    persist_agent_settings(app, settings, secrets, "LLM provider saved.");
}

fn delete_provider(app: &mut App, id: String) {
    let Some(mut settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    settings.providers.retain(|p| p.id != id);
    if settings.default_provider == id {
        settings.default_provider = settings
            .providers
            .first()
            .map(|p| p.id.clone())
            .unwrap_or_default();
    }
    persist_agent_settings(app, settings, BTreeMap::new(), "LLM provider removed.");
}

fn clear_provider_key(app: &mut App, id: String) {
    let Some(settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    let secrets = BTreeMap::from([(format!("llm:{id}"), String::new())]);
    persist_agent_settings(app, settings, secrets, "Provider API key cleared.");
}

fn reset_breakers(app: &mut App, profile_id: Option<String>) {
    let Some(host) = app.host.clone() else { return };
    let all_ids: Vec<String> = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.providers.iter().map(|p| p.id.clone()).collect())
        .unwrap_or_default();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                match &profile_id {
                    Some(id) => host.llm_breakers.reset(id),
                    None => {
                        for id in &all_ids {
                            host.llm_breakers.reset(id);
                        }
                    }
                }
                host.llm_breakers.save_to_store(&host.store);
                host.llm_breakers.snapshot(&all_ids, now_ms())
            })
            .await
            .map_err(|e| e.to_string())
        },
        |app, _, res| match res {
            Ok(breakers) => {
                app.scope.agent_page.breakers = breakers;
                app.toast(Tone::Success, "Circuit breakers reset.");
            }
            Err(e) => app.toast(Tone::Danger, format!("Circuit breaker reset failed: {e}")),
        },
    );
}

fn add_acp_agent(app: &mut App, id_hint: String, name: String, command: String, model: String) {
    let Some(mut settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    let existing_ids: Vec<String> = settings.acp_agents.iter().map(|a| a.id.clone()).collect();
    let id = unique_id(&slugify(&id_hint, "agent"), &existing_ids);
    settings.acp_agents.push(AcpAgentConfig {
        id: id.clone(),
        name: name.trim().to_string(),
        command: command.trim().to_string(),
        env_names: Vec::new(),
        model: model.trim().to_string(),
    });
    if settings.default_acp_agent.is_empty() {
        settings.default_acp_agent = id;
    }
    app.scope.agent_page.acp_form_open = false;
    app.scope.agent_page.acp_name.clear();
    app.scope.agent_page.acp_command.clear();
    app.scope.agent_page.acp_model.clear();
    persist_agent_settings(app, settings, BTreeMap::new(), "ACP agent saved.");
}

fn delete_acp_agent(app: &mut App, id: String) {
    let Some(mut settings) = app
        .scope
        .agent_page
        .view
        .as_ref()
        .map(|v| v.settings.clone())
    else {
        return;
    };
    settings.acp_agents.retain(|a| a.id != id);
    if settings.default_acp_agent == id {
        settings.default_acp_agent = settings
            .acp_agents
            .first()
            .map(|a| a.id.clone())
            .unwrap_or_default();
    }
    persist_agent_settings(app, settings, BTreeMap::new(), "ACP agent removed.");
}

fn persist_alert_channels(
    app: &mut App,
    channels: Vec<AlertChannelConfig>,
    toast_msg: &'static str,
) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                save_alert_channels(&host.store, &channels)?;
                Ok::<_, String>(channels)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok(channels) => {
                app.scope.agent_page.alert_channels = channels;
                app.toast(Tone::Success, toast_msg);
            }
            Err(e) => app.toast(Tone::Danger, format!("Alert channels not saved: {e}")),
        },
    );
}

fn add_alert_channel(app: &mut App) {
    let s = &app.scope.agent_page;
    let name = s.alert_name.trim().to_string();
    let url = s.alert_url.trim().to_string();
    if name.is_empty() || url.is_empty() {
        app.toast(
            Tone::Danger,
            "Alert channel needs both a name and endpoint URL.",
        );
        return;
    }
    let kind = ALERT_KIND_CHOICES
        .get(s.alert_kind_idx)
        .map_or(AlertChannelKind::Webhook, |(k, _)| *k);
    let min_severity = ALERT_SEVERITY_CHOICES
        .get(s.alert_sev_idx)
        .copied()
        .unwrap_or("high")
        .to_string();
    let mut channels = s.alert_channels.clone();
    let existing: Vec<String> = channels.iter().map(|c| c.id.clone()).collect();
    let id = unique_id(&slugify(&name, "alert"), &existing);
    channels.push(AlertChannelConfig {
        id,
        name,
        kind,
        endpoint_url: url,
        min_severity,
        enabled: true,
        vulnclass_include: Vec::new(),
        vulnclass_exclude: Vec::new(),
    });
    app.scope.agent_page.alert_form_open = false;
    app.scope.agent_page.alert_name.clear();
    app.scope.agent_page.alert_url.clear();
    persist_alert_channels(app, channels, "Alert channel added.");
}

// ---- View ---------------------------------------------------------------------------------

const LLM_KINDS: [(LlmKind, &str); 3] = [
    (LlmKind::Openai, "OpenAI-compatible"),
    (LlmKind::Anthropic, "Anthropic"),
    (LlmKind::Ollama, "Ollama"),
];

fn providers_section(app: &App, cx: &Cx, size: Size, view: &AgentSettingsView) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.agent_page;
    let providers = &view.settings.providers;

    let provider_ids: Vec<String> = providers.iter().map(|p| p.id.clone()).collect();
    let selected_default = provider_ids
        .iter()
        .position(|id| *id == view.settings.default_provider);
    let default_picker = if providers.is_empty() {
        text::label(t, "No providers configured")
    } else {
        let ids_for_choose = provider_ids.clone();
        ui::select("settings-agent-default-provider", "Default provider")
            .max_w(260.0)
            .options(providers.iter().map(|p| p.name.clone()))
            .selected(selected_default)
            .open(s.default_provider_open)
            .on_open(|app: &mut App, open| app.scope.agent_page.default_provider_open = open)
            .on_choose(move |app: &mut App, i| {
                let Some(chosen) = ids_for_choose.get(i).cloned() else {
                    return;
                };
                let Some(mut next) = app
                    .scope
                    .agent_page
                    .view
                    .as_ref()
                    .map(|v| v.settings.clone())
                else {
                    return;
                };
                next.default_provider = chosen;
                persist_agent_settings(app, next, BTreeMap::new(), "Default provider updated.");
            })
            .build(cx)
    };

    let mut list_col = col().w_full().gap(space::SM);
    if providers.is_empty() {
        list_col = list_col.child(text::label(
            t,
            "No LLM providers configured yet. Add one below to run autonomous agent workflows.",
        ));
    } else {
        for (i, prov) in providers.iter().enumerate() {
            let key_slot = format!("llm:{}", prov.id);
            let has_key = view.secrets_set.contains(&key_slot);
            let is_default = view.settings.default_provider == prov.id;
            let prov_edit = prov.clone();
            let del_id = prov.id.clone();
            let clear_id = prov.id.clone();
            let detail = format!("{} · {}", prov.model, prov.base_url);

            let mut badges = controls(cx)
                .child(ui::tag(cx, prov.kind.label(), Tone::Neutral))
                .child(ui::tag(
                    cx,
                    if has_key { "Key set" } else { "No key" },
                    if has_key {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    },
                ));
            if is_default {
                badges = badges.child(ui::tag(cx, "Default", Tone::Accent));
            }
            if prov.fallback {
                badges = badges.child(ui::tag(cx, "Fallback", Tone::Warning));
            }

            let mut actions = ui::controls(
                cx,
                [
                    ui::button(cx, &format!("settings-prov-edit-{i}"), "Edit", Kind::Ghost)
                        .on_press(move |app: &mut App, _| {
                            app.scope.agent_page.open_edit_provider(&prov_edit);
                        })
                        .build(cx),
                    ui::icon_button(
                        cx,
                        &format!("settings-prov-del-{i}"),
                        "Remove provider",
                        Builtin::Trash,
                    )
                    .on_press(move |app: &mut App, _| delete_provider(app, del_id.clone()))
                    .build(cx),
                ],
            );
            if has_key {
                actions = ui::controls(
                    cx,
                    [
                        ui::button(
                            cx,
                            &format!("settings-prov-clear-key-{i}"),
                            "Clear key",
                            Kind::Ghost,
                        )
                        .on_press(move |app: &mut App, _| clear_provider_key(app, clear_id.clone()))
                        .build(cx),
                        actions,
                    ],
                );
            }

            list_col = list_col.child(
                col()
                    .key(format!("settings-agent-provider-{i}"))
                    .w_full()
                    .gap(space::XS)
                    .child(
                        row()
                            .w_full()
                            .gap(tk.gap)
                            .align(Align::Center)
                            .child(
                                col()
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .gap(space::XXS)
                                    .child(text::body_strong(t, &prov.name).tooltip(&prov.name))
                                    .child(text::data_muted(t, detail.clone()).tooltip(detail)),
                            )
                            .child(actions),
                    )
                    .child(badges),
            );
        }
    }

    if s.editing_provider {
        let kind_idx = LLM_KINDS
            .iter()
            .position(|(k, _)| Some(*k) == s.prov_kind)
            .unwrap_or(0);
        let editor = col()
            .key("settings-agent-provider-editor")
            .w_full()
            .pad(tk.block)
            .gap(tk.gap)
            .radius(tk.radius.control)
            .border(1.0, ui::color::hairline(t))
            .child(text::body_strong(
                t,
                if s.edit_provider_id.is_some() {
                    "Edit provider"
                } else {
                    "Add LLM provider"
                },
            ))
            .child(
                controls(cx)
                    .child(
                        ui::field(
                            cx,
                            "settings-prov-name",
                            "Provider name",
                            s.prov_name.clone(),
                        )
                        .placeholder("OpenAI / Ollama")
                        .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_name = v)
                        .build(cx)
                        .w(200.0),
                    )
                    .child(
                        ui::select("settings-prov-kind", "Provider API")
                            .options(LLM_KINDS.iter().map(|(_, l)| *l))
                            .selected(Some(kind_idx))
                            .open(s.provider_kind_open)
                            .on_open(|app: &mut App, open| {
                                app.scope.agent_page.provider_kind_open = open;
                            })
                            .on_choose(|app: &mut App, i| {
                                if let Some(&(kind, _)) = LLM_KINDS.get(i) {
                                    app.scope.agent_page.prov_kind = Some(kind);
                                }
                            })
                            .build(cx),
                    )
                    .child(
                        ui::field(cx, "settings-prov-model", "Model", s.prov_model.clone())
                            .placeholder("gpt-4o-mini")
                            .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_model = v)
                            .build(cx)
                            .w(180.0),
                    ),
            )
            .child(
                ui::field(cx, "settings-prov-url", "Base URL", s.prov_base_url.clone())
                    .placeholder("https://api.openai.com/v1/chat/completions")
                    .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_base_url = v)
                    .build(cx)
                    .w_full(),
            )
            .child(
                ui::field(cx, "settings-prov-key", "API key", s.prov_api_key.clone())
                    .placeholder("sk-… (saved owner-only 0600)")
                    .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_api_key = v)
                    .on_submit(|app: &mut App, _| save_provider_form(app))
                    .build(cx)
                    .w_full(),
            )
            .child(
                controls(cx)
                    .child(
                        Switch::new("settings-prov-fallback", "Use as failover backup")
                            .on(s.prov_fallback)
                            .on_change(|app: &mut App, _, on| {
                                app.scope.agent_page.prov_fallback = on;
                            })
                            .build(cx),
                    )
                    .child(el().grow(1.0))
                    .child(
                        ui::button(cx, "settings-prov-cancel", "Cancel", Kind::Ghost)
                            .on_press(|app: &mut App, _| {
                                app.scope.agent_page.reset_provider_editor();
                            })
                            .build(cx),
                    )
                    .child(
                        ui::button(cx, "settings-prov-save", "Save provider", Kind::Primary)
                            .loading(s.saving)
                            .on_press(|app: &mut App, _| save_provider_form(app))
                            .build(cx),
                    ),
            );
        list_col = list_col.child(editor);
    } else {
        list_col = list_col.child(
            row().child(
                ui::button(cx, "settings-prov-add", "Add provider", Kind::Quiet)
                    .icon(Builtin::Plus)
                    .on_press(|app: &mut App, _| app.scope.agent_page.open_new_provider())
                    .build(cx),
            ),
        );
    }

    vec![
        setting(
            "settings-row-agent-default-provider",
            cx,
            size,
            "Default LLM provider",
            "Primary model used for autonomous pentest runs and /btw assistant queries.",
            default_picker,
        ),
        stacked(
            "settings-row-agent-providers",
            cx,
            "LLM providers",
            "Saved in ~/.penta/agent-settings.json; API keys live separately in owner-only (0600) storage.",
            list_col,
        ),
    ]
}

fn breakers_section(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let breakers = &app.scope.agent_page.breakers;

    let mut body = col().w_full().gap(space::SM);
    if breakers.is_empty() {
        body = body.child(text::label(t, "No provider circuit breakers tracked."));
    } else {
        for (i, b) in breakers.iter().enumerate() {
            let id_reset = b.profile_id.clone();
            let detail = match &b.last_error {
                Some(err) => format!(
                    "trips: {} · failures: {} · {err}",
                    b.trip_count, b.consecutive_failures
                ),
                None => format!(
                    "trips: {} · consecutive failures: {}",
                    b.trip_count, b.consecutive_failures
                ),
            };
            body = body.child(
                row()
                    .key(format!("settings-breaker-{i}"))
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::tag(
                        cx,
                        if b.is_open { "Open" } else { "Closed" },
                        if b.is_open {
                            Tone::Danger
                        } else {
                            Tone::Success
                        },
                    ))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(space::XXS)
                            .child(text::body_strong(t, &b.profile_id).tooltip(&b.profile_id))
                            .child(text::data_muted(t, detail.clone()).tooltip(detail)),
                    )
                    .child(
                        ui::button(
                            cx,
                            &format!("settings-breaker-reset-{i}"),
                            "Reset",
                            Kind::Ghost,
                        )
                        .disabled(!b.is_open && b.trip_count == 0 && b.consecutive_failures == 0)
                        .on_press(move |app: &mut App, _| {
                            reset_breakers(app, Some(id_reset.clone()));
                        })
                        .build(cx),
                    ),
            );
        }
        body = body.child(
            row().child(
                ui::button(
                    cx,
                    "settings-breakers-reset-all",
                    "Reset all breakers",
                    Kind::Quiet,
                )
                .icon(Builtin::Refresh)
                .on_press(|app: &mut App, _| reset_breakers(app, None))
                .build(cx),
            ),
        );
    }

    stacked(
        "settings-row-agent-breakers",
        cx,
        "Circuit breakers",
        "Cooldown ladder (1m → 5m → 30m) protecting LLM failover pools from rate limits and auth errors.",
        body,
    )
}

fn acp_section(app: &App, cx: &Cx, size: Size, view: &AgentSettingsView) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.agent_page;
    let agents = &view.settings.acp_agents;

    let agent_ids: Vec<String> = agents.iter().map(|a| a.id.clone()).collect();
    let selected_acp = agent_ids
        .iter()
        .position(|id| *id == view.settings.default_acp_agent);
    let acp_picker = if agents.is_empty() {
        text::label(t, "No ACP agents configured")
    } else {
        let ids_for_choose = agent_ids.clone();
        ui::select("settings-agent-default-acp", "Default ACP agent")
            .max_w(260.0)
            .options(agents.iter().map(|a| a.name.clone()))
            .selected(selected_acp)
            .open(s.default_acp_open)
            .on_open(|app: &mut App, open| app.scope.agent_page.default_acp_open = open)
            .on_choose(move |app: &mut App, i| {
                let Some(chosen) = ids_for_choose.get(i).cloned() else {
                    return;
                };
                let Some(mut next) = app
                    .scope
                    .agent_page
                    .view
                    .as_ref()
                    .map(|v| v.settings.clone())
                else {
                    return;
                };
                next.default_acp_agent = chosen;
                persist_agent_settings(app, next, BTreeMap::new(), "Default ACP agent updated.");
            })
            .build(cx)
    };

    let mut body = col().w_full().gap(space::SM);
    if agents.is_empty() {
        body = body.child(text::label(t, "No external ACP adapters configured."));
    } else {
        for (i, ag) in agents.iter().enumerate() {
            let del_id = ag.id.clone();
            let detail = if ag.model.is_empty() {
                ag.command.clone()
            } else {
                format!("{} · model: {}", ag.command, ag.model)
            };
            body = body.child(
                row()
                    .key(format!("settings-acp-item-{i}"))
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(space::XXS)
                            .child(text::body_strong(t, &ag.name).tooltip(&ag.name))
                            .child(text::data_muted(t, detail.clone()).tooltip(detail)),
                    )
                    .child(
                        ui::icon_button(
                            cx,
                            &format!("settings-acp-del-{i}"),
                            "Remove ACP agent",
                            Builtin::Trash,
                        )
                        .on_press(move |app: &mut App, _| delete_acp_agent(app, del_id.clone()))
                        .build(cx),
                    ),
            );
        }
    }

    // Detected presets list (omp, claude_code, codex, copilot, gemini)
    let mut presets_col = col().w_full().gap(space::XS);
    presets_col = presets_col.child(text::caption(t, "Detected ACP presets"));
    for (i, det) in view.detected.iter().enumerate() {
        let already = agents.iter().any(|a| a.id == det.preset);
        let (badge_label, badge_tone) = match (&det.command, already) {
            (_, true) => ("Added", Tone::Success),
            (Some(_), false) => ("Ready", Tone::Accent),
            (None, false) => ("Not found", Tone::Neutral),
        };
        let subtitle = det
            .command
            .as_deref()
            .unwrap_or(det.install_hint)
            .to_string();
        let mut r = row()
            .key(format!("settings-acp-preset-{i}"))
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(ui::tag(cx, badge_label, badge_tone))
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(space::XXS)
                    .child(text::body_strong(t, det.name).tooltip(det.name))
                    .child(text::label(t, subtitle.clone()).tooltip(subtitle)),
            );
        if let Some(cmd) = &det.command
            && !already
        {
            let preset_id = det.preset.to_string();
            let preset_name = det.name.to_string();
            let cmd = cmd.clone();
            r = r.child(
                ui::button(
                    cx,
                    &format!("settings-acp-preset-add-{i}"),
                    "Add",
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| {
                    add_acp_agent(
                        app,
                        preset_id.clone(),
                        preset_name.clone(),
                        cmd.clone(),
                        String::new(),
                    );
                })
                .build(cx),
            );
        }
        presets_col = presets_col.child(r);
    }
    body = body.child(presets_col);

    if s.acp_form_open {
        let form = col()
            .key("settings-acp-custom-form")
            .w_full()
            .pad(tk.block)
            .gap(tk.gap)
            .radius(tk.radius.control)
            .border(1.0, ui::color::hairline(t))
            .child(text::body_strong(t, "Add custom ACP agent"))
            .child(
                controls(cx)
                    .child(
                        ui::field(cx, "settings-acp-name", "Agent name", s.acp_name.clone())
                            .placeholder("Custom adapter")
                            .on_change(|app: &mut App, _, v| app.scope.agent_page.acp_name = v)
                            .build(cx)
                            .w(200.0),
                    )
                    .child(
                        ui::field(
                            cx,
                            "settings-acp-model",
                            "Default model",
                            s.acp_model.clone(),
                        )
                        .placeholder("Optional")
                        .on_change(|app: &mut App, _, v| app.scope.agent_page.acp_model = v)
                        .build(cx)
                        .w(180.0),
                    ),
            )
            .child(
                ui::field(cx, "settings-acp-cmd", "Command", s.acp_command.clone())
                    .placeholder("omp --mode acp")
                    .on_change(|app: &mut App, _, v| app.scope.agent_page.acp_command = v)
                    .build(cx)
                    .w_full(),
            )
            .child(
                controls(cx)
                    .child(el().grow(1.0))
                    .child(
                        ui::button(cx, "settings-acp-cancel", "Cancel", Kind::Ghost)
                            .on_press(|app: &mut App, _| {
                                app.scope.agent_page.acp_form_open = false;
                            })
                            .build(cx),
                    )
                    .child(
                        ui::button(cx, "settings-acp-save", "Add agent", Kind::Primary)
                            .on_press(|app: &mut App, _| {
                                let name = app.scope.agent_page.acp_name.clone();
                                let cmd = app.scope.agent_page.acp_command.clone();
                                let model = app.scope.agent_page.acp_model.clone();
                                add_acp_agent(app, name.clone(), name, cmd, model);
                            })
                            .build(cx),
                    ),
            );
        body = body.child(form);
    } else {
        body = body.child(
            row().child(
                ui::button(
                    cx,
                    "settings-acp-add-custom",
                    "Add custom agent",
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| app.scope.agent_page.acp_form_open = true)
                .build(cx),
            ),
        );
    }

    vec![
        setting(
            "settings-row-agent-default-acp",
            cx,
            size,
            "Default ACP agent",
            "External coding/pentest CLI launched by default in the Agent Bridge.",
            acp_picker,
        ),
        stacked(
            "settings-row-agent-acp",
            cx,
            "ACP agents & detected presets",
            "Adapters resolved via penta-policy on your login PATH without invoking a shell.",
            body,
        ),
    ]
}

fn alerts_section(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.agent_page;

    let mut ch_body = col().w_full().gap(space::SM);
    if s.alert_channels.is_empty() {
        ch_body = ch_body.child(text::label(
            t,
            "No outbound alert channels configured in alert_channels_json.",
        ));
    } else {
        for (i, ch) in s.alert_channels.iter().enumerate() {
            let masked = ch.masked_target();
            let meta = format!(
                "{} · min {} · {masked}",
                alert_kind_label(ch.kind),
                ch.min_severity
            );
            let toggle_idx = i;
            let del_idx = i;
            ch_body = ch_body.child(
                row()
                    .key(format!("settings-alert-ch-{i}"))
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(space::XXS)
                            .child(text::body_strong(t, &ch.name).tooltip(&ch.name))
                            .child(text::data_muted(t, meta.clone()).tooltip(meta)),
                    )
                    .child(
                        Switch::new(format!("settings-alert-toggle-{i}"), "Channel enabled")
                            .hide_label()
                            .on(ch.enabled)
                            .on_change(move |app: &mut App, _, on| {
                                let mut next = app.scope.agent_page.alert_channels.clone();
                                if let Some(item) = next.get_mut(toggle_idx) {
                                    item.enabled = on;
                                }
                                persist_alert_channels(app, next, "Alert channel updated.");
                            })
                            .build(cx),
                    )
                    .child(
                        ui::icon_button(
                            cx,
                            &format!("settings-alert-del-{i}"),
                            "Remove channel",
                            Builtin::Trash,
                        )
                        .on_press(move |app: &mut App, _| {
                            let mut next = app.scope.agent_page.alert_channels.clone();
                            if del_idx < next.len() {
                                next.remove(del_idx);
                            }
                            persist_alert_channels(app, next, "Alert channel removed.");
                        })
                        .build(cx),
                    ),
            );
        }
    }

    if s.alert_form_open {
        let form = col()
            .key("settings-alert-add-form")
            .w_full()
            .pad(tk.block)
            .gap(tk.gap)
            .radius(tk.radius.control)
            .border(1.0, ui::color::hairline(t))
            .child(text::body_strong(t, "Add alert channel"))
            .child(
                controls(cx)
                    .child(
                        ui::field(
                            cx,
                            "settings-alert-name",
                            "Channel name",
                            s.alert_name.clone(),
                        )
                        .placeholder("SecOps Slack")
                        .on_change(|app: &mut App, _, v| app.scope.agent_page.alert_name = v)
                        .build(cx)
                        .w(180.0),
                    )
                    .child(
                        ui::select("settings-alert-kind", "Channel type")
                            .options(ALERT_KIND_CHOICES.iter().map(|(_, l)| *l))
                            .selected(Some(s.alert_kind_idx))
                            .open(s.alert_kind_open)
                            .on_open(|app: &mut App, open| {
                                app.scope.agent_page.alert_kind_open = open;
                            })
                            .on_choose(|app: &mut App, i| app.scope.agent_page.alert_kind_idx = i)
                            .build(cx),
                    )
                    .child(
                        ui::select("settings-alert-sev", "Min severity")
                            .options(ALERT_SEVERITY_CHOICES)
                            .selected(Some(s.alert_sev_idx))
                            .open(s.alert_sev_open)
                            .on_open(|app: &mut App, open| {
                                app.scope.agent_page.alert_sev_open = open;
                            })
                            .on_choose(|app: &mut App, i| app.scope.agent_page.alert_sev_idx = i)
                            .build(cx),
                    ),
            )
            .child(
                ui::field(cx, "settings-alert-url", "Webhook URL", s.alert_url.clone())
                    .placeholder("https://hooks.slack.com/services/…")
                    .on_change(|app: &mut App, _, v| app.scope.agent_page.alert_url = v)
                    .on_submit(|app: &mut App, _| add_alert_channel(app))
                    .build(cx)
                    .w_full(),
            )
            .child(
                controls(cx)
                    .child(el().grow(1.0))
                    .child(
                        ui::button(cx, "settings-alert-cancel", "Cancel", Kind::Ghost)
                            .on_press(|app: &mut App, _| {
                                app.scope.agent_page.alert_form_open = false;
                            })
                            .build(cx),
                    )
                    .child(
                        ui::button(cx, "settings-alert-save", "Add channel", Kind::Primary)
                            .on_press(|app: &mut App, _| add_alert_channel(app))
                            .build(cx),
                    ),
            );
        ch_body = ch_body.child(form);
    } else {
        ch_body = ch_body.child(
            row().child(
                ui::button(cx, "settings-alert-add", "Add alert channel", Kind::Quiet)
                    .icon(Builtin::Plus)
                    .on_press(|app: &mut App, _| {
                        app.scope.agent_page.alert_form_open = true;
                        app.scope.agent_page.alert_sev_idx = 3; // high
                    })
                    .build(cx),
            ),
        );
    }

    let mut del_body = col().w_full().gap(space::XS);
    if s.alert_deliveries.is_empty() {
        del_body = del_body.child(text::label(t, "No recent alert deliveries recorded."));
    } else {
        for (i, d) in s.alert_deliveries.iter().take(15).enumerate() {
            let tone = if d.status.eq_ignore_ascii_case("delivered")
                || d.status.eq_ignore_ascii_case("ok")
            {
                Tone::Success
            } else {
                Tone::Danger
            };
            let code = d
                .http_status
                .map_or_else(|| "—".to_string(), |c| format!("HTTP {c}"));
            let detail = if d.error_text.is_empty() {
                format!("{code} · {}ms", d.latency_ms)
            } else {
                format!("{code} · {}ms · {}", d.latency_ms, d.error_text)
            };
            del_body = del_body.child(
                row()
                    .key(format!("settings-alert-delivery-{i}"))
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::tag(cx, &d.status, tone))
                    .child(
                        text::body_strong(t, &d.channel_name)
                            .tooltip(&d.channel_name)
                            .shrink(0.0),
                    )
                    .child(
                        text::data_muted(t, detail.clone())
                            .tooltip(detail)
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            );
        }
    }

    vec![
        stacked(
            "settings-row-agent-alerts",
            cx,
            "Outbound alert channels",
            "Severity-filtered Slack, Discord, Telegram, DingTalk, Feishu, WeCom, or custom webhook alerts.",
            ch_body,
        ),
        stacked(
            "settings-row-agent-deliveries",
            cx,
            "Recent alert deliveries",
            "Latest 50 outbound alert dispatch records stored in this workspace.",
            del_body,
        ),
    ]
}

pub(super) fn agent_page(app: &App, cx: &Cx, size: Size) -> El<App> {
    let Some(view) = &app.scope.agent_page.view else {
        return text::label(cx.theme(), "Loading agent settings…").key("settings-agent-loading");
    };
    let mut rows = providers_section(app, cx, size, view);
    rows.push(breakers_section(app, cx));
    rows.extend(acp_section(app, cx, size, view));
    rows.extend(alerts_section(app, cx));
    list("settings-agent", cx, rows)
}
