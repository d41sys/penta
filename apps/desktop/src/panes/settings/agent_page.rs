//! The Agents section's model rows: LLM providers, their circuit breakers, and ACP agents.

use std::collections::BTreeMap;

use agent::{BreakerStatus, ModelRole};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, col, el, row};

use crate::App;
use crate::host::now_ms;
use crate::panes::agent::limits::RunLimits;
use crate::panes::agent::settings::{
    AcpAgentConfig, AgentSettings, AgentSettingsView, LlmKind, LlmProvider, edit_settings,
    get_settings_view, said_error,
};
use ui::{self, Kind, Size, Tokens, space, text};

use settings_ui::page::{Row, controls};

#[derive(Debug, Default)]
pub(super) struct AgentPageState {
    pub loaded: bool,
    pub view: Option<AgentSettingsView>,
    pub breakers: Vec<BreakerStatus>,
    /// The saves on their way.
    pub saving: usize,
    /// The run limits, once read.
    pub limits: Option<RunLimits>,

    // Select dropdown open flags
    pub default_provider_open: bool,
    pub role_open: Option<ModelRole>,
    pub default_acp_open: bool,
    pub provider_kind_open: bool,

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
}

impl AgentPageState {
    fn reset_provider_editor(&mut self) {
        self.editing_provider = false;
        self.edit_provider_id = None;
        self.prov_name.clear();
        self.prov_kind = Some(LlmKind::Openai);
        let (url, model) = starts_with(LlmKind::Openai);
        self.prov_base_url = url.to_string();
        self.prov_model = model.to_string();
        self.prov_api_key.clear();
        self.prov_fallback = false;
    }

    /// Takes `kind`, and its endpoint and model where the person typed none: a key must not go
    /// to the service chosen before.
    fn choose_kind(&mut self, kind: LlmKind) {
        let (old_url, old_model) = starts_with(self.prov_kind.unwrap_or(LlmKind::Openai));
        let (url, model) = starts_with(kind);
        self.prov_kind = Some(kind);
        if matches!(self.prov_base_url.trim(), now if now.is_empty() || now == old_url) {
            self.prov_base_url = url.to_string();
        }
        if matches!(self.prov_model.trim(), now if now.is_empty() || now == old_model) {
            self.prov_model = model.to_string();
        }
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

/// The endpoint and the model a provider of `kind` starts with.
fn starts_with(kind: LlmKind) -> (&'static str, &'static str) {
    match kind {
        LlmKind::Openai => ("https://api.openai.com/v1/chat/completions", "gpt-4o-mini"),
        LlmKind::Anthropic => ("https://api.anthropic.com/v1/messages", ""),
        LlmKind::Ollama => ("http://127.0.0.1:11434/v1/chat/completions", "llama3.1"),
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
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || RunLimits::load(&store))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(limits) => app.scope.agent_page.limits = Some(limits),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.agents.run_limits_not_read", &[("e", &e)]),
            ),
        },
    );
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
                Ok::<_, String>((view, breakers))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((view, breakers)) => {
                let s = &mut app.scope.agent_page;
                s.view = Some(view);
                s.breakers = breakers;
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.agent_page.agent_settings", &[("e", &e)]),
            ),
        },
    );
}

/// Makes `edit` on the saved settings; it returns the keys to keep (an empty one is deleted).
/// `saved` runs when that worked.
fn persist_agent_settings(
    app: &mut App,
    edit: impl FnOnce(&mut AgentSettings) -> BTreeMap<String, String> + Send + 'static,
    toast_key: &'static str,
    saved: impl FnOnce(&mut AgentPageState) + Send + 'static,
) {
    let Some(host) = app.host.clone() else { return };
    app.scope.agent_page.saving += 1;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let view = edit_settings(&host, edit)?;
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
            let page = &mut app.scope.agent_page;
            page.saving = page.saving.saturating_sub(1);
            match res {
                Ok((view, breakers)) => {
                    page.view = Some(view);
                    page.breakers = breakers;
                    saved(page);
                    // The composer names the model that answers.
                    crate::panes::agent::load_agent_settings(app);
                    let msg = app.text(toast_key);
                    app.toast(Tone::Success, msg);
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format(
                        "settings.agent_page.agent_settings_not_saved",
                        &[("e", &said_error(&e))],
                    ),
                ),
            }
        },
    );
}

fn save_provider_form(app: &mut App) {
    let s = &app.scope.agent_page;
    if s.saving > 0 {
        return;
    }
    let name = s.prov_name.trim().to_string();
    let base_url = s.prov_base_url.trim().to_string();
    let model = s.prov_model.trim().to_string();
    let kind = s.prov_kind.unwrap_or(LlmKind::Openai);
    let fallback = s.prov_fallback;
    let api_key = s.prov_api_key.trim().to_string();

    let edited = s.edit_provider_id.clone();
    persist_agent_settings(
        app,
        move |settings| {
            let id = edited.unwrap_or_else(|| {
                let ids: Vec<String> = settings.providers.iter().map(|p| p.id.clone()).collect();
                unique_id(&slugify(&name, kind.label()), &ids)
            });
            let provider = LlmProvider {
                id: id.clone(),
                name,
                kind,
                base_url,
                model,
                fallback,
            };
            match settings.providers.iter_mut().find(|p| p.id == id) {
                Some(saved) => *saved = provider,
                None => settings.providers.push(provider),
            }
            if settings.default_provider.is_empty() {
                settings.default_provider = id.clone();
            }
            let mut secrets = BTreeMap::new();
            if !api_key.is_empty() {
                secrets.insert(format!("llm:{id}"), api_key);
            }
            secrets
        },
        "settings.agent_page.llm_provider_saved",
        AgentPageState::reset_provider_editor,
    );
}

fn delete_provider(app: &mut App, id: String) {
    persist_agent_settings(
        app,
        move |settings| {
            settings.providers.retain(|p| p.id != id);
            if settings.default_provider == id {
                settings.default_provider = settings
                    .providers
                    .first()
                    .map(|p| p.id.clone())
                    .unwrap_or_default();
            }
            BTreeMap::new()
        },
        "settings.agent_page.llm_provider_removed",
        |_| {},
    );
}

fn clear_provider_key(app: &mut App, id: String) {
    persist_agent_settings(
        app,
        move |_| BTreeMap::from([(format!("llm:{id}"), String::new())]),
        "settings.agent_page.provider_api_key_cleared",
        |_| {},
    );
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
                app.toast(
                    Tone::Success,
                    app.text("settings.agent_page.circuit_breakers_reset"),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format(
                    "settings.agent_page.circuit_breaker_reset_failed",
                    &[("e", &e)],
                ),
            ),
        },
    );
}

fn add_acp_agent(
    app: &mut App,
    id_hint: String,
    name: String,
    command: String,
    model: String,
    saved: impl FnOnce(&mut AgentPageState) + Send + 'static,
) {
    if app.scope.agent_page.saving > 0 {
        return;
    }
    persist_agent_settings(
        app,
        move |settings| {
            let ids: Vec<String> = settings.acp_agents.iter().map(|a| a.id.clone()).collect();
            let id = unique_id(&slugify(&id_hint, "agent"), &ids);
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
            BTreeMap::new()
        },
        "settings.agent_page.acp_agent_saved",
        saved,
    );
}

fn delete_acp_agent(app: &mut App, id: String) {
    persist_agent_settings(
        app,
        move |settings| {
            settings.acp_agents.retain(|a| a.id != id);
            if settings.default_acp_agent == id {
                settings.default_acp_agent = settings
                    .acp_agents
                    .first()
                    .map(|a| a.id.clone())
                    .unwrap_or_default();
            }
            BTreeMap::new()
        },
        "settings.agent_page.acp_agent_removed",
        |_| {},
    );
}

// ---- View ---------------------------------------------------------------------------------

const LLM_KINDS: [(LlmKind, &str); 3] = [
    (LlmKind::Openai, "OpenAI-compatible"),
    (LlmKind::Anthropic, "Anthropic"),
    (LlmKind::Ollama, "Ollama"),
];

/// The model that does the work of `role`: the chat's own, or one of the linked providers.
fn role_row(app: &App, cx: &Cx, size: Size, view: &AgentSettingsView, role: ModelRole) -> Row<App> {
    let (base, label, help) = match role {
        ModelRole::Small => (
            "small",
            "settings.agent_page.small_jobs",
            "settings.agent_page.small_jobs_help",
        ),
        ModelRole::Reasoning => (
            "reasoning",
            "settings.agent_page.reasoning",
            "settings.agent_page.reasoning_help",
        ),
    };
    let ids: Vec<String> = view
        .settings
        .providers
        .iter()
        .map(|p| p.id.clone())
        .collect();
    let chosen = view.settings.roles.get(role);
    let chosen = chosen.and_then(|id| ids.iter().position(|have| have == id));
    let names = view.settings.providers.iter().map(|p| p.name.clone());
    let same = cx.text("settings.agent_page.same_as_chat").to_string();
    let picker = ui::select(&format!("settings-agent-role-{base}"), cx.text(label))
        .max_w(260.0)
        .options(std::iter::once(same).chain(names))
        .selected(Some(chosen.map_or(0, |i| i + 1)))
        .open(app.scope.agent_page.role_open == Some(role))
        .on_open(move |app: &mut App, open| {
            app.scope.agent_page.role_open = open.then_some(role);
        })
        .on_choose(move |app: &mut App, i| {
            let id = i.checked_sub(1).and_then(|i| ids.get(i)).cloned();
            persist_agent_settings(
                app,
                move |settings| {
                    settings.roles.set(role, id);
                    BTreeMap::new()
                },
                "settings.agent_page.role_updated",
                |_| {},
            );
        })
        .build(cx);
    Row::auto(
        cx,
        size,
        &format!("settings-row-agent-role-{base}"),
        cx.text(label),
        cx.text(help),
        picker,
    )
}

fn providers_section(app: &App, cx: &Cx, size: Size, view: &AgentSettingsView) -> Vec<Row<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.agent_page;
    let providers = &view.settings.providers;

    let provider_ids: Vec<String> = providers.iter().map(|p| p.id.clone()).collect();
    let selected_default = provider_ids
        .iter()
        .position(|id| *id == view.settings.default_provider);
    let default_picker = if providers.is_empty() {
        text::label(t, cx.text("settings.agent_page.no_providers_configured"))
    } else {
        let ids_for_choose = provider_ids.clone();
        ui::select(
            "settings-agent-default-provider",
            cx.text("settings.agent_page.default_provider"),
        )
        .max_w(260.0)
        .options(providers.iter().map(|p| p.name.clone()))
        .selected(selected_default)
        .open(s.default_provider_open)
        .on_open(|app: &mut App, open| app.scope.agent_page.default_provider_open = open)
        .on_choose(move |app: &mut App, i| {
            let Some(chosen) = ids_for_choose.get(i).cloned() else {
                return;
            };
            persist_agent_settings(
                app,
                move |settings| {
                    settings.default_provider = chosen;
                    BTreeMap::new()
                },
                "settings.agent_page.default_provider_updated",
                |_| {},
            );
        })
        .build(cx)
    };

    let mut list_col = col().w_full().gap(space::SM);
    if providers.is_empty() {
        list_col = list_col.child(text::label(
            t,
            cx.text("settings.agent_page.no_llm_providers_configured_yet"),
        ));
    } else {
        for (i, prov) in providers.iter().enumerate() {
            let key_slot = format!("llm:{}", prov.id);
            let has_key = view.secrets_set.contains(&key_slot);
            let is_default = view.settings.default_provider == prov.id;
            let prov_edit = prov.clone();
            let del_id = prov.id.clone();
            let clear_id = prov.id.clone();
            let detail = cx.format(
                "settings.agent_page.at",
                &[("model", &prov.model), ("base_url", &prov.base_url)],
            );

            let mut badges = controls(cx)
                .child(ui::tag(
                    cx,
                    super::word(cx, prov.kind.label()),
                    Tone::Neutral,
                ))
                .child(ui::tag(
                    cx,
                    if has_key {
                        cx.text("settings.agent_page.key_set")
                    } else {
                        cx.text("settings.agent_page.no_key")
                    },
                    if has_key {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    },
                ));
            if is_default {
                badges = badges.child(ui::tag(
                    cx,
                    cx.text("settings.agent_page.default"),
                    Tone::Accent,
                ));
            }
            if prov.fallback {
                badges = badges.child(ui::tag(
                    cx,
                    cx.text("settings.agent_page.fallback"),
                    Tone::Warning,
                ));
            }

            let mut actions = ui::controls(
                cx,
                [
                    ui::button(
                        cx,
                        &format!("settings-prov-edit-{i}"),
                        cx.text("settings.agent_page.edit"),
                        Kind::Ghost,
                    )
                    .on_press(move |app: &mut App, _| {
                        app.scope.agent_page.open_edit_provider(&prov_edit);
                    })
                    .build(cx),
                    ui::icon_button(
                        cx,
                        &format!("settings-prov-del-{i}"),
                        cx.text("settings.agent_page.remove_provider"),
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
                            cx.text("settings.agent_page.clear_key"),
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
            .fill(ui::color::well(t))
            .child(text::body_strong(
                t,
                if s.edit_provider_id.is_some() {
                    cx.text("settings.agent_page.edit_provider")
                } else {
                    cx.text("settings.agent_page.add_llm_provider")
                },
            ))
            .child(
                controls(cx)
                    .child(
                        ui::field(
                            cx,
                            "settings-prov-name",
                            cx.text("settings.agent_page.provider_name"),
                            s.prov_name.clone(),
                        )
                        .placeholder(cx.text("settings.agent_page.openai_ollama"))
                        .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_name = v)
                        .build(cx)
                        .w(200.0),
                    )
                    .child(
                        ui::select(
                            "settings-prov-kind",
                            cx.text("settings.agent_page.provider_api"),
                        )
                        .options(LLM_KINDS.iter().map(|(_, l)| *l))
                        .selected(Some(kind_idx))
                        .open(s.provider_kind_open)
                        .on_open(|app: &mut App, open| {
                            app.scope.agent_page.provider_kind_open = open;
                        })
                        .on_choose(|app: &mut App, i| {
                            if let Some(&(kind, _)) = LLM_KINDS.get(i) {
                                app.scope.agent_page.choose_kind(kind);
                            }
                        })
                        .build(cx),
                    )
                    .child(
                        ui::field(
                            cx,
                            "settings-prov-model",
                            cx.text("settings.agent_page.model"),
                            s.prov_model.clone(),
                        )
                        .placeholder("gpt-4o-mini")
                        .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_model = v)
                        .build(cx)
                        .w(180.0),
                    ),
            )
            .child(
                ui::field(
                    cx,
                    "settings-prov-url",
                    cx.text("settings.agent_page.base_url"),
                    s.prov_base_url.clone(),
                )
                .placeholder("https://api.openai.com/v1/chat/completions")
                .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_base_url = v)
                .build(cx)
                .w_full(),
            )
            .child(
                ui::field(
                    cx,
                    "settings-prov-key",
                    cx.text("settings.agent_page.api_key"),
                    s.prov_api_key.clone(),
                )
                .placeholder(cx.text("settings.agent_page.sk_saved_owner_only_0600"))
                .on_change(|app: &mut App, _, v| app.scope.agent_page.prov_api_key = v)
                .on_submit(|app: &mut App, _| save_provider_form(app))
                .build(cx)
                .w_full(),
            )
            .child(
                controls(cx)
                    .child(
                        ui::switch(
                            "settings-prov-fallback",
                            cx.text("settings.agent_page.use_as_failover_backup"),
                        )
                        .on(s.prov_fallback)
                        .on_change(|app: &mut App, _, on| {
                            app.scope.agent_page.prov_fallback = on;
                        })
                        .build(cx),
                    )
                    .child(el().grow(1.0))
                    .child(
                        ui::button_row("settings-prov-actions")
                            .button(
                                "settings-prov-cancel",
                                cx.text("settings.agent_page.cancel"),
                                Kind::Ghost,
                                |b| {
                                    b.on_press(|app: &mut App, _| {
                                        app.scope.agent_page.reset_provider_editor();
                                    })
                                },
                            )
                            .button(
                                "settings-prov-save",
                                cx.text("settings.agent_page.save_provider"),
                                Kind::Primary,
                                {
                                    let saving = s.saving > 0;
                                    move |b| {
                                        b.loading(saving)
                                            .on_press(|app: &mut App, _| save_provider_form(app))
                                    }
                                },
                            )
                            .build(cx),
                    ),
            );
        list_col = list_col.child(editor);
    } else {
        list_col = list_col.child(
            row().child(
                ui::button(
                    cx,
                    "settings-prov-add",
                    cx.text("settings.agent_page.add_provider"),
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| app.scope.agent_page.open_new_provider())
                .build(cx),
            ),
        );
    }

    let mut rows = vec![Row::auto(
        cx,
        size,
        "settings-row-agent-default-provider",
        cx.text("settings.agent_page.default_provider"),
        cx.text("settings.agent_page.model_autonomous_agent_and_side"),
        default_picker,
    )];
    if !providers.is_empty() {
        rows.extend(
            [ModelRole::Small, ModelRole::Reasoning]
                .map(|role| role_row(app, cx, size, view, role)),
        );
    }
    rows.push(
        Row::stacked(
            cx,
            "settings-row-agent-providers",
            cx.text("settings.agent_page.providers"),
            cx.text("settings.agent_page.where_models_run_settings_are"),
            list_col,
        )
        .also(cx.text("settings.agent_page.llm_openai_anthropic_ollama_api")),
    );
    rows
}

fn breakers_section(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let breakers = &app.scope.agent_page.breakers;

    let mut body = col().w_full().gap(space::SM);
    if breakers.is_empty() {
        body = body.child(text::label(
            t,
            cx.text("settings.agent_page.no_provider_circuit_breakers_tracked"),
        ));
    } else {
        for (i, b) in breakers.iter().enumerate() {
            let id_reset = b.profile_id.clone();
            let detail = match &b.last_error {
                Some(err) => cx.format(
                    "settings.agent_page.tripped_times_failures_2",
                    &[
                        ("trip_count", &b.trip_count),
                        ("consecutive_failures", &b.consecutive_failures),
                        ("err", &err),
                    ],
                ),
                None => cx.format(
                    "settings.agent_page.tripped_times_failures_in_row_2",
                    &[
                        ("trip_count", &b.trip_count),
                        ("consecutive_failures", &b.consecutive_failures),
                    ],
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
                        if b.is_open {
                            cx.text("settings.agent_page.open")
                        } else {
                            cx.text("settings.agent_page.closed")
                        },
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
                            cx.text("settings.agent_page.reset"),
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
                    cx.text("settings.agent_page.reset_all_breakers"),
                    Kind::Quiet,
                )
                .icon(Builtin::Refresh)
                .on_press(|app: &mut App, _| reset_breakers(app, None))
                .build(cx),
            ),
        );
    }

    Row::stacked(
        cx,
        "settings-row-agent-breakers",
        cx.text("settings.agent_page.circuit_breakers"),
        cx.text("settings.agent_page.provider_that_keeps_failing_with"),
        body,
    )
}

fn acp_section(app: &App, cx: &Cx, size: Size, view: &AgentSettingsView) -> Vec<Row<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.agent_page;
    let agents = &view.settings.acp_agents;

    let agent_ids: Vec<String> = agents.iter().map(|a| a.id.clone()).collect();
    let selected_acp = agent_ids
        .iter()
        .position(|id| *id == view.settings.default_acp_agent);
    let acp_picker = if agents.is_empty() {
        text::label(t, cx.text("settings.agent_page.no_acp_agents_configured"))
    } else {
        let ids_for_choose = agent_ids.clone();
        ui::select(
            "settings-agent-default-acp",
            cx.text("settings.agent_page.default_acp_agent"),
        )
        .max_w(260.0)
        .options(agents.iter().map(|a| a.name.clone()))
        .selected(selected_acp)
        .open(s.default_acp_open)
        .on_open(|app: &mut App, open| app.scope.agent_page.default_acp_open = open)
        .on_choose(move |app: &mut App, i| {
            let Some(chosen) = ids_for_choose.get(i).cloned() else {
                return;
            };
            persist_agent_settings(
                app,
                move |settings| {
                    settings.default_acp_agent = chosen;
                    BTreeMap::new()
                },
                "settings.agent_page.default_acp_agent_updated",
                |_| {},
            );
        })
        .build(cx)
    };

    let mut body = col().w_full().gap(space::SM);
    if agents.is_empty() {
        body = body.child(text::label(
            t,
            cx.text("settings.agent_page.no_external_acp_adapters_configured"),
        ));
    } else {
        for (i, ag) in agents.iter().enumerate() {
            let del_id = ag.id.clone();
            let detail = if ag.model.is_empty() {
                ag.command.clone()
            } else {
                cx.format(
                    "settings.agent_page.model_2",
                    &[("command", &ag.command), ("model", &ag.model)],
                )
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
                            cx.text("settings.agent_page.remove_acp_agent"),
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
    presets_col = presets_col.child(text::caption(
        t,
        cx.text("settings.agent_page.detected_acp_presets"),
    ));
    for (i, det) in view.detected.iter().enumerate() {
        let already = agents.iter().any(|a| a.id == det.preset);
        let (badge_label, badge_tone) = match (&det.command, already) {
            (_, true) => (cx.text("settings.agent_page.added"), Tone::Success),
            (Some(_), false) => (cx.text("settings.agent_page.ready"), Tone::Accent),
            (None, false) => (cx.text("settings.agent_page.not_found"), Tone::Neutral),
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
                    cx.text("settings.agent_page.add"),
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| {
                    add_acp_agent(
                        app,
                        preset_id.clone(),
                        preset_name.clone(),
                        cmd.clone(),
                        String::new(),
                        |_| {},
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
            .fill(ui::color::well(t))
            .child(text::body_strong(
                t,
                cx.text("settings.agent_page.add_custom_acp_agent"),
            ))
            .child(
                controls(cx)
                    .child(
                        ui::field(
                            cx,
                            "settings-acp-name",
                            cx.text("settings.agent_page.agent_name"),
                            s.acp_name.clone(),
                        )
                        .placeholder(cx.text("settings.agent_page.custom_adapter"))
                        .on_change(|app: &mut App, _, v| app.scope.agent_page.acp_name = v)
                        .build(cx)
                        .w(200.0),
                    )
                    .child(
                        ui::field(
                            cx,
                            "settings-acp-model",
                            cx.text("settings.agent_page.default_model"),
                            s.acp_model.clone(),
                        )
                        .placeholder(cx.text("settings.agent_page.optional"))
                        .on_change(|app: &mut App, _, v| app.scope.agent_page.acp_model = v)
                        .build(cx)
                        .w(180.0),
                    ),
            )
            .child(
                ui::field(
                    cx,
                    "settings-acp-cmd",
                    cx.text("settings.agent_page.command"),
                    s.acp_command.clone(),
                )
                .placeholder(cx.text("settings.agent_page.omp_mode_acp"))
                .on_change(|app: &mut App, _, v| app.scope.agent_page.acp_command = v)
                .build(cx)
                .w_full(),
            )
            .child(
                controls(cx).child(el().grow(1.0)).child(
                    ui::button_row("settings-acp-actions")
                        .button(
                            "settings-acp-cancel",
                            cx.text("settings.agent_page.cancel"),
                            Kind::Ghost,
                            |b| {
                                b.on_press(|app: &mut App, _| {
                                    app.scope.agent_page.acp_form_open = false;
                                })
                            },
                        )
                        .button(
                            "settings-acp-save",
                            cx.text("settings.agent_page.add_agent"),
                            Kind::Primary,
                            {
                                let saving = s.saving > 0;
                                move |b| {
                                    b.loading(saving).on_press(|app: &mut App, _| {
                                        let name = app.scope.agent_page.acp_name.clone();
                                        let cmd = app.scope.agent_page.acp_command.clone();
                                        let model = app.scope.agent_page.acp_model.clone();
                                        add_acp_agent(
                                            app,
                                            name.clone(),
                                            name,
                                            cmd,
                                            model,
                                            |page| {
                                                page.acp_form_open = false;
                                                page.acp_name.clear();
                                                page.acp_command.clear();
                                                page.acp_model.clear();
                                            },
                                        );
                                    })
                                }
                            },
                        )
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
                    cx.text("settings.agent_page.add_custom_agent"),
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| app.scope.agent_page.acp_form_open = true)
                .build(cx),
            ),
        );
    }

    vec![
        Row::auto(
            cx,
            size,
            "settings-row-agent-default-acp",
            cx.text("settings.agent_page.default_acp_agent"),
            cx.text("settings.agent_page.coding_or_pentest_tool_agent"),
            acp_picker,
        ),
        Row::stacked(
            cx,
            "settings-row-agent-acp",
            cx.text("settings.agent_page.acp_agents"),
            cx.text("settings.agent_page.tools_that_speak_agent_client"),
            body,
        )
        .also(cx.text("settings.agent_page.claude_code_codex_gemini_copilot")),
    ]
}

/// The provider, breaker and ACP rows; a placeholder row while the settings load.
pub(super) fn model_rows(app: &App, cx: &Cx, size: Size) -> Vec<Row<App>> {
    let Some(view) = app.scope.agent_page.view.as_ref() else {
        return vec![Row::stacked(
            cx,
            "settings-row-agent-providers",
            cx.text("settings.agent_page.providers"),
            cx.text("settings.agent_page.where_models_run"),
            text::label(
                cx.theme(),
                cx.text("settings.agent_page.reading_agent_settings"),
            )
            .key("settings-agent-loading"),
        )];
    };
    let mut rows = providers_section(app, cx, size, view);
    rows.push(breakers_section(app, cx));
    rows.extend(acp_section(app, cx, size, view));
    rows
}
