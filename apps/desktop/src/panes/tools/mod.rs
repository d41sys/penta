//! Tools pane: the registry's tools with their guide and run form, Custom tools, Remote MCP
//! servers and the Practice labs, each sub-tab in its own module.

mod command;
mod custom;
mod labs;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod live;
mod mcp;
mod plugins;
mod registry;

use std::collections::HashMap;

use ::plugins::{
    CustomToolDryRunResult, CustomToolTemplate, DomainSuiteMeta, RemoteMcpProbeResult,
    RemoteMcpServerConfig,
};
use domain::CustomToolRecord;
use policy::PolicyDecision;
use weft::kit::Tone;
use weft::md::Markdown;
use weft::{Act, Builtin, Cx, El, col};

use crate::App;
use crate::panes::{Pane, notes};

use custom::{CustomToolRunOutput, PendingCustomApproval};
pub(crate) use mcp::load_remote_mcp_servers;
pub use registry::{LoadedPlugin, load_registry_plugins, resolve_penta_cli};
pub use registry::{find_on_path, is_binary_on_path};

const HTTP_METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const CUSTOM_KINDS: [&str; 2] = ["http", "command"];

// ---- Sub-tabs & open popovers ------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolsTab {
    #[default]
    Plugins,
    CustomTools,
    RemoteMcp,
    PracticeLabs,
}

impl ToolsTab {
    const KEYS: [&'static str; 4] = [
        "tools.tab.plugins",
        "tools.tab.custom",
        "tools.tab.mcp",
        "tools.tab.labs",
    ];

    fn index(self) -> usize {
        match self {
            Self::Plugins => 0,
            Self::CustomTools => 1,
            Self::RemoteMcp => 2,
            Self::PracticeLabs => 3,
        }
    }

    fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::CustomTools,
            2 => Self::RemoteMcp,
            3 => Self::PracticeLabs,
            _ => Self::Plugins,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenMenu {
    Filter,
    /// The run form's action select.
    Action,
    /// The run form's option at this index of the action's options.
    Option(usize),
    CustomKind,
    HttpMethod,
    McpTool,
}

// ---- Pane state --------------------------------------------------------------------------

pub struct State {
    tab: ToolsTab,
    open_menu: Option<OpenMenu>,
    loaded: bool,

    // Plugins & Guides
    suites: Vec<DomainSuiteMeta>,
    catalog: Vec<registry::Tool>,
    /// A line for each registry entry that was left out, and why.
    registry_notes: Vec<String>,
    /// Who signed the registry; `None` while none was read.
    registry_signature: Option<::plugins::RegistrySignature>,
    plugin_query: String,
    plugin_filter: plugins::PluginFilter,
    /// The category (a suite's id) the list is held to.
    category: Option<String>,
    selected_plugin_id: Option<String>,
    guide_md: Markdown<App>,
    guide_md_id: Option<String>,
    run: plugins::Run,

    // Custom Tools
    custom_tools: Vec<CustomToolRecord>,
    ct_selected_id: Option<String>,
    ct_name: String,
    ct_description: String,
    ct_kind_idx: usize,
    ct_method_idx: usize,
    ct_target: String,
    ct_body: String,
    ct_schema: String,
    ct_enabled: bool,
    ct_params: String,
    ct_dry_run: Option<CustomToolDryRunResult>,
    ct_exec_busy: bool,
    ct_exec_result: Option<CustomToolRunOutput>,
    ct_pending_approval: Option<PendingCustomApproval>,

    // Remote MCP
    mcp_servers: Vec<RemoteMcpServerConfig>,
    /// Why the saved server list could not be read. While set, the list is not written back,
    /// so an add or remove cannot replace servers that are stored but unreadable.
    mcp_load_error: Option<String>,
    /// The operator pressed Discard once on the unreadable list; the next press erases it.
    mcp_discard_armed: bool,
    mcp_selected_id: Option<String>,
    /// The server list is being written: a second add or remove waits for it.
    mcp_saving: bool,
    /// A custom tool is being saved or deleted: a second press waits for it.
    ct_saving: bool,
    /// The detail shows the add-server form instead of the chosen server.
    mcp_adding: bool,
    mcp_name: String,
    mcp_url: String,
    mcp_auth_header: String,
    mcp_allow_local: bool,
    mcp_probes: HashMap<String, RemoteMcpProbeResult>,
    /// The workspace's MCP approvals and overrides, as of the last probe or decision.
    mcp_admissions: ::plugins::Admissions,
    /// The blocked tool whose override awaits confirmation.
    mcp_confirm_allow: Option<::plugins::McpToolDescriptor>,
    mcp_probe_busy: bool,
    mcp_call_tool_name: String,
    mcp_call_args: String,
    mcp_call_busy: bool,
    mcp_call_output: Option<String>,

    // Practice Labs
    lab_running_url: Option<String>,
    lab_scope_host: Option<String>,
    lab_busy: bool,
    lab_vault_seeded: bool,
    /// The starter lab the detail shows.
    lab_selected: usize,
    splits: ui::Splits,
}

impl Default for State {
    fn default() -> Self {
        Self {
            tab: ToolsTab::Plugins,
            open_menu: None,
            loaded: false,
            suites: Vec::new(),
            catalog: Vec::new(),
            registry_notes: Vec::new(),
            registry_signature: None,
            plugin_query: String::new(),
            plugin_filter: plugins::PluginFilter::All,
            category: None,
            selected_plugin_id: None,
            guide_md: notes::new_markdown_doc("tools-guide-md", ""),
            guide_md_id: None,
            run: plugins::Run::default(),

            custom_tools: Vec::new(),
            ct_selected_id: None,
            ct_name: "Check Invoice API".to_string(),
            ct_description: "Read-only invoice lookup".to_string(),
            ct_kind_idx: 0,
            ct_method_idx: 0,
            ct_target: "http://127.0.0.1:3000/api/invoices/{{id}}".to_string(),
            ct_body: String::new(),
            ct_schema: String::new(),
            ct_enabled: true,
            ct_params: "{\"id\":\"101\"}".to_string(),
            ct_dry_run: None,
            ct_exec_busy: false,
            ct_exec_result: None,
            ct_pending_approval: None,

            mcp_servers: Vec::new(),
            mcp_load_error: None,
            mcp_discard_armed: false,
            mcp_selected_id: None,
            mcp_saving: false,
            ct_saving: false,
            mcp_adding: false,
            mcp_name: String::new(),
            mcp_url: String::new(),
            mcp_auth_header: String::new(),
            mcp_allow_local: false,
            mcp_probes: HashMap::new(),
            mcp_admissions: ::plugins::Admissions::default(),
            mcp_confirm_allow: None,
            mcp_probe_busy: false,
            mcp_call_tool_name: String::new(),
            mcp_call_args: "{}".to_string(),
            mcp_call_busy: false,
            mcp_call_output: None,

            lab_running_url: None,
            lab_scope_host: None,
            lab_busy: false,
            lab_vault_seeded: false,
            lab_selected: 0,
            splits: ui::Splits::default(),
        }
    }
}

impl State {
    fn custom_kind(&self) -> &'static str {
        CUSTOM_KINDS
            .get(self.ct_kind_idx)
            .copied()
            .unwrap_or("http")
    }

    fn http_method(&self) -> &'static str {
        HTTP_METHODS
            .get(self.ct_method_idx)
            .copied()
            .unwrap_or("GET")
    }

    fn load_custom_tool_into_editor(&mut self, rec: &CustomToolRecord) {
        self.ct_selected_id = Some(rec.id.clone());
        self.ct_name = rec.name.clone();
        self.ct_description = rec.description.clone();
        self.ct_kind_idx = if rec.kind.eq_ignore_ascii_case("command") {
            1
        } else {
            0
        };
        self.ct_enabled = rec.enabled;
        self.ct_schema = rec.schema_json.clone();
        self.ct_pending_approval = None;
        self.ct_dry_run = None;
        self.ct_exec_result = None;
        if let Ok(tpl) = serde_json::from_str::<CustomToolTemplate>(&rec.template_json) {
            self.ct_target = tpl.target;
            self.ct_body = tpl.body;
            self.ct_method_idx = HTTP_METHODS
                .iter()
                .position(|m| m.eq_ignore_ascii_case(&tpl.method))
                .unwrap_or(0);
        }
    }

    fn reset_custom_tool_editor(&mut self) {
        self.ct_selected_id = None;
        self.ct_name = "New Custom Tool".to_string();
        self.ct_description.clear();
        self.ct_kind_idx = 0;
        self.ct_method_idx = 0;
        self.ct_target = "http://127.0.0.1:3000/api/{{id}}".to_string();
        self.ct_body.clear();
        self.ct_schema.clear();
        self.ct_enabled = true;
        self.ct_dry_run = None;
        self.ct_exec_result = None;
        self.ct_pending_approval = None;
    }

    fn build_custom_template(&self) -> CustomToolTemplate {
        CustomToolTemplate {
            method: self.http_method().to_string(),
            target: self.ct_target.trim().to_string(),
            body: self.ct_body.clone(),
        }
    }
}

// ---- Lifecycle & async actions -----------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    if !app.tools.loaded {
        app.tools.loaded = true;
        refresh_all(app);
    } else {
        refresh_lab_status(app);
    }
}

fn refresh_all(app: &mut App) {
    let Some(host) = app.host.clone() else {
        let loaded = registry::load_tools(
            ::plugins::resolve_registry_path().as_deref(),
            &crate::i18n::words(),
        );
        app.tools.suites = loaded.suites;
        app.tools.catalog = loaded.tools;
        app.tools.registry_notes = loaded.notes;
        app.tools.registry_signature = loaded.signature;
        if let Some(first) = app.tools.catalog.first().map(|t| t.plugin.id.clone()) {
            app.tools.choose_tool(&first, None);
        }
        return;
    };

    let words = crate::i18n::words();
    app.spawn(
        async move {
            let lab_info = host
                .active_lab
                .lock()
                .await
                .as_ref()
                .map(|l| (l.base_url(), l.addr.to_string()));
            let roles_count = host.vault_roles.lock().await.len();
            let store = host.store.clone();
            tokio::task::spawn_blocking(move || {
                let registry::Loaded {
                    suites,
                    tools: catalog,
                    notes,
                    signature,
                } = registry::load_tools(::plugins::resolve_registry_path().as_deref(), &words);
                let custom_tools = store.list_custom_tools().map_err(|e| e.to_string());
                let mcp_servers = load_remote_mcp_servers(&store);
                (
                    suites,
                    catalog,
                    (notes, signature),
                    custom_tools,
                    mcp_servers,
                    lab_info,
                    roles_count,
                )
            })
            .await
            .map_err(|e| e.to_string())
        },
        |app, _act, res| match res {
            Ok((
                suites,
                catalog,
                (notes, signature),
                custom_tools,
                mcp_servers,
                lab_info,
                roles_count,
            )) => {
                app.tools.suites = suites;
                app.tools.catalog = catalog;
                app.tools.registry_notes = notes;
                app.tools.registry_signature = signature;
                match custom_tools {
                    Ok(list) => app.tools.custom_tools = list,
                    Err(err) => {
                        let words = app.format("tools.load.custom_failed", &[("error", &err)]);
                        app.toast(Tone::Danger, words);
                        app.read_failed();
                    }
                }
                match mcp_servers {
                    Ok((list, headers_error)) => {
                        app.tools.mcp_servers = list;
                        if let Some(err) = headers_error {
                            let words = app.format("tools.mcp.headers_unread", &[("error", &err)]);
                            app.toast(Tone::Danger, words);
                        }
                        app.tools.mcp_load_error = None;
                        app.tools.mcp_discard_armed = false;
                    }
                    Err(err) => {
                        app.tools.mcp_servers.clear();
                        app.tools.mcp_load_error = Some(err);
                        app.read_failed();
                    }
                }
                if let Some((url, host_addr)) = lab_info {
                    app.tools.lab_running_url = Some(url);
                    app.tools.lab_scope_host = Some(host_addr);
                } else {
                    app.tools.lab_running_url = None;
                    app.tools.lab_scope_host = None;
                }
                app.tools.lab_vault_seeded = roles_count > 0;
                // What was chosen stays chosen; the registry's first tool is the start.
                let first = app.tools.catalog.first().map(|t| t.plugin.id.clone());
                let chosen = app
                    .tools
                    .selected_plugin_id
                    .clone()
                    .filter(|id| app.tools.catalog.iter().any(|t| &t.plugin.id == id))
                    .or(first);
                if let Some(id) = chosen {
                    let store = app.host.as_ref().map(|h| h.store.clone());
                    if app.tools.selected_plugin_id.as_deref() != Some(id.as_str()) {
                        app.tools.choose_tool(&id, store.as_ref());
                    } else {
                        // The registry was read again: the guide may have changed.
                        app.tools.guide_md_id = None;
                        app.tools.show_guide(&id);
                    }
                }
                if app.tools.mcp_selected_id.is_none()
                    && let Some(first_mcp) = app.tools.mcp_servers.first()
                {
                    app.tools.mcp_selected_id = Some(first_mcp.id.clone());
                }
            }
            Err(err) => {
                let words = app.format("tools.load.failed", &[("error", &err)]);
                app.toast(Tone::Danger, words);
                app.read_failed();
            }
        },
    );
}

fn refresh_lab_status(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.spawn(
        async move {
            let lab_info = host
                .active_lab
                .lock()
                .await
                .as_ref()
                .map(|l| (l.base_url(), l.addr.to_string()));
            let roles_count = host.vault_roles.lock().await.len();
            (lab_info, roles_count)
        },
        |app, _, (lab_info, roles_count)| {
            if let Some((url, scope_host)) = lab_info {
                app.tools.lab_running_url = Some(url);
                app.tools.lab_scope_host = Some(scope_host);
            } else {
                app.tools.lab_running_url = None;
                app.tools.lab_scope_host = None;
            }
            app.tools.lab_vault_seeded = roles_count > 0;
        },
    );
}

// ---- View --------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`).
pub fn subtabs(app: &App) -> Vec<ui::SubTab> {
    let labels = ToolsTab::KEYS.map(|key| app.text(key));
    super::sections(
        "tools-subtab",
        labels.iter().map(String::as_str),
        app.tools.tab.index(),
    )
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(app: &mut App, index: usize) {
    app.tools.tab = ToolsTab::from_index(index);
    app.tools.open_menu = None;
}

/// The island header's tools (`panes::header_actions`): the list's search and filter, the
/// section's actions, and its one primary.
pub fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let st = &app.tools;
    let tools = ui::header_tools("tools-tools");
    let refresh = |tools: ui::HeaderTools<App>| {
        tools.tool(
            "tools-refresh",
            cx.text("ui.refresh"),
            Builtin::Refresh,
            false,
            |app, _| app.refreshing(refresh_all),
        )
    };
    match st.tab {
        ToolsTab::Plugins => refresh(plugins::header_tools(app, cx, tools)),
        ToolsTab::CustomTools => tools
            .tool(
                "tools-ct-new",
                cx.text("tools.custom.new"),
                Builtin::Plus,
                false,
                |app, _| app.tools.reset_custom_tool_editor(),
            )
            .tool(
                "tools-ct-dryrun",
                cx.text("tools.custom.dry_run"),
                Builtin::Eye,
                false,
                |app, _| custom::run_custom_tool_dry_run(app),
            )
            .tool(
                "tools-ct-exec",
                cx.text(if st.ct_exec_busy {
                    "tools.custom.running"
                } else {
                    "tools.custom.execute"
                }),
                Builtin::Play,
                st.ct_exec_busy,
                |app, _| custom::execute_custom_tool_action(app, None),
            )
            .primary(
                "tools-ct-save",
                cx.text("tools.custom.save"),
                None,
                false,
                |app, _| custom::save_custom_tool(app),
            ),
        ToolsTab::RemoteMcp => {
            let tools = refresh(tools);
            // The add form carries its own "Add server", so the header offers it only while
            // a server shows.
            if mcp::adding(st) {
                tools
            } else {
                tools.primary(
                    "tools-mcp-new",
                    cx.text("tools.mcp.add_server"),
                    Some(Builtin::Plus),
                    false,
                    |app, _| app.tools.mcp_adding = true,
                )
            }
        }
        ToolsTab::PracticeLabs => {
            let tools = refresh(tools);
            if st.lab_running_url.is_some() {
                tools.primary(
                    "tools-lab-stop",
                    cx.text(if st.lab_busy {
                        "tools.lab.stopping"
                    } else {
                        "tools.lab.stop"
                    }),
                    Some(Builtin::Stop),
                    st.lab_busy,
                    |app, _| labs::stop_lab_action(app),
                )
            } else {
                tools.primary(
                    "tools-lab-start",
                    cx.text(if st.lab_busy {
                        "tools.lab.starting"
                    } else {
                        "tools.lab.start"
                    }),
                    Some(Builtin::Play),
                    st.lab_busy || app.host.is_none(),
                    |app, _| labs::start_lab_action(app),
                )
            }
        }
    }
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Tools).max(320.0);
    let body = match app.tools.tab {
        ToolsTab::Plugins => plugins::view(app, cx, width),
        ToolsTab::CustomTools => custom::view(app, cx, width),
        ToolsTab::RemoteMcp => mcp::view(app, cx, width),
        ToolsTab::PracticeLabs => labs::view(app, cx, width),
    };
    col()
        .key("tools-root")
        .w_full()
        .h_full()
        .child(body)
        .children(mcp::dialogs(app, cx))
}

/// A policy decision in words and the colour it reads in.
fn gate_words<'a>(cx: &'a Cx, decision: &PolicyDecision) -> (&'a str, weft::Color) {
    let colors = &cx.theme().colors;
    match decision {
        PolicyDecision::Allow => (cx.text("tools.gate.allowed"), colors.success),
        PolicyDecision::RequireApproval { .. } => (cx.text("tools.gate.ask"), colors.warning),
        PolicyDecision::Deny { .. } => (cx.text("tools.gate.blocked"), colors.danger),
    }
}
