//! Plugins installed in the workspace (`plugins/<id>`): install from the Store or a Git URL,
//! run an action after approving its exact command, follow the job on the Runs page, and route
//! its output files to Findings, the asset graph or the run's artifacts.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use penta_core::WorkspaceStore;
use penta_plugins::installer::{self, IncomingInstall};
use penta_plugins::{
    CollectedOutput, DockerClient, HostPlan, IngestTarget, LicenseClass, OutputFormat, ParamKind,
    ParamValue, PluginManifest, RequirementCheck, RunDirs, RunLimits, RunnerError, asset_kind_for,
    build_tier2_run_argv, check_proxy_enforceable, collect_outputs, container_mounts_workspace,
    container_name_for, finding_candidates_to_sarif, parse_asset_records, plan_host_action,
    probe_requirements, quote_command, read_output_file, render_and_gate_action_args,
    resolve_plugin_env, run_host_plan, run_tier2_job, sandbox_read_rules, workspace_readable,
};
use penta_policy::{
    EntryKind, OutputCallback, SandboxBackend, SandboxProfile, ScopePolicy, StreamedOutcome,
    WorkspaceRoot, detect_sandbox_backend, proxy_only_enforced, run_sandboxed_command_streaming,
};
use weft::kit::{Banner, Dialog, Switch, SwitchSize, Tone};
use weft::{Align, Builtin, Cursor, Cx, El, TextAlign, col, el, row, wrap_row};

use crate::App;
use crate::host::now_ms;
use crate::ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, text as role};

const APPROVALS_KV: &str = "extensions_plugin_approvals";
/// Lines of a job's output kept for the live tail.
const LOG_LINES: usize = 500;
const JOB_TIMEOUT_SECS: u64 = 4 * 60 * 60;
const SHORT_JOB_TIMEOUT_SECS: u64 = 15 * 60;
const JOB_OUTPUT_CAP: usize = 8 * 1024 * 1024;
const DIALOG_W: f32 = 600.0;
/// Least time between two redraws a job's output asks for.
const WAKE_MS: i64 = 250;
/// Longest the app waits, when it closes or switches workspace, for running jobs to stop
/// (their process groups killed and their containers stopped with `docker kill`).
pub(super) const JOB_TEARDOWN_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

// ---- State --------------------------------------------------------------------------------

/// A region's data: still loading, failed with a message, or here.
pub(super) enum Load<T> {
    Loading,
    Failed(String),
    Ready(T),
}

/// A plugin installed in this workspace.
#[derive(Clone)]
pub(super) struct Installed {
    pub manifest: PluginManifest,
    /// Files in `skills/<id>`, counted when the list was read (never while drawing).
    pub skill_files: usize,
}

/// What the operator typed for one parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Draft {
    Text(String),
    Switch(bool),
    Tokens { items: Vec<String>, input: String },
}

/// Secrets typed into this session's vault, keyed by `(plugin id, variable name)`: a value
/// saved for one plugin is never passed to another that declares the same name. They live in
/// memory only and are never shown, logged or saved.
#[derive(Default)]
struct Secrets(BTreeMap<(String, String), String>);

impl Secrets {
    /// Forget every value saved for `plugin_id` (its install was replaced by another source).
    fn clear_plugin(&mut self, plugin_id: &str) {
        self.0.retain(|(p, _), _| p != plugin_id);
    }

    /// The values saved for `plugin_id`, by variable name.
    fn for_plugin(&self, plugin_id: &str) -> BTreeMap<String, String> {
        self.0
            .iter()
            .filter(|((p, _), _)| p == plugin_id)
            .map(|((_, name), v)| (name.clone(), v.clone()))
            .collect()
    }
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.keys()).finish()
    }
}

/// How an approved action starts.
enum Start {
    Host {
        plan: HostPlan,
        proxy: Option<String>,
    },
    Container {
        argv: Vec<String>,
        name: String,
    },
    Binary {
        exe: PathBuf,
        args: Vec<String>,
        proxy: Option<String>,
    },
}

/// An action waiting for the operator's approval.
struct Pending {
    manifest: PluginManifest,
    action: String,
    dirs: RunDirs,
    command: String,
    sandbox: String,
    /// What the operator must know before approving (an unenforced proxy, a changed manifest, …).
    notes: Vec<String>,
    policy_note: Option<String>,
    checks: Vec<RequirementCheck>,
    start: Start,
    signature: String,
    started_ms: i64,
}

/// Where an install comes from.
enum InstallFrom {
    Bundle(PathBuf),
    Fetched(IncomingInstall),
}

struct PendingInstall {
    manifest: PluginManifest,
    from: InstallFrom,
    synthesized: bool,
    /// The install of the same id this one would replace, described for the dialog.
    replaces: Option<String>,
}

enum PluginDialog {
    Approve(Box<Pending>),
    Install(Box<PendingInstall>),
    AddGit,
    /// Switching workspace while jobs run: stop them first?
    SwitchWorkspace,
    /// Closing the window (`quit: false`) or quitting while jobs run: stop them first?
    Exit {
        quit: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum JobStatus {
    Running,
    Exited(i32),
    TimedOut,
    Cancelled,
    Failed(String),
}

/// What a finished run's outputs added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct IngestCounts {
    pub findings: usize,
    pub deduplicated: usize,
    pub assets: usize,
    pub artifacts: usize,
    pub errors: Vec<String>,
}

#[derive(Default)]
pub(super) struct JobLog {
    lines: VecDeque<String>,
    dropped: usize,
    version: u64,
}

impl JobLog {
    fn push(&mut self, line: String) {
        if self.lines.len() == LOG_LINES {
            self.lines.pop_front();
            self.dropped += 1;
        }
        self.lines.push_back(line);
        self.version += 1;
    }
}

pub(super) struct Job {
    pub id: u64,
    pub plugin_name: String,
    pub action: String,
    pub command: String,
    pub run_rel: String,
    pub started_ms: i64,
    pub ended_ms: Option<i64>,
    pub status: JobStatus,
    log: Arc<StdMutex<JobLog>>,
    cancel: Option<tokio::sync::watch::Sender<bool>>,
    /// Set by the job's task once its process (and container) is gone, before its files are
    /// routed; [`stop_running_jobs`] waits on it.
    stopped: Arc<AtomicBool>,
    /// The container of a tier 2 run, named in the report when it could not be stopped.
    container: Option<String>,
    pub outputs: Vec<CollectedOutput>,
    pub skipped: Vec<String>,
    pub ingest: IngestCounts,
}

pub(super) struct Plugins {
    pub list: Load<Vec<Installed>>,
    pub broken: Vec<(String, String)>,
    drafts: BTreeMap<String, Draft>,
    action: BTreeMap<String, usize>,
    approvals: BTreeMap<String, String>,
    dialog: Option<PluginDialog>,
    pub jobs: Vec<Job>,
    pub job_sel: Option<u64>,
    next_job: u64,
    secrets: Secrets,
    secret_drafts: BTreeMap<(String, String), String>,
    /// A workspace switch waiting for the operator to stop the running jobs.
    pub switch_to: Option<PathBuf>,
    switch_confirmed: Option<PathBuf>,
    /// The operator agreed to stop the running jobs and close or quit.
    exit_confirmed: bool,
    git_url: String,
    git_commit: String,
    busy: Option<String>,
    open_select: Option<String>,
}

impl Default for Plugins {
    fn default() -> Self {
        Self {
            list: Load::Loading,
            broken: Vec::new(),
            drafts: BTreeMap::new(),
            action: BTreeMap::new(),
            approvals: BTreeMap::new(),
            dialog: None,
            jobs: Vec::new(),
            job_sel: None,
            next_job: 1,
            secrets: Secrets::default(),
            secret_drafts: BTreeMap::new(),
            switch_to: None,
            switch_confirmed: None,
            exit_confirmed: false,
            git_url: String::new(),
            git_commit: String::new(),
            busy: None,
            open_select: None,
        }
    }
}

impl Plugins {
    pub fn installed(&self) -> &[Installed] {
        match &self.list {
            Load::Ready(list) => list,
            _ => &[],
        }
    }

    fn find(&self, id: &str) -> Option<&Installed> {
        self.installed().iter().find(|p| p.manifest.id == id)
    }

    fn draft_key(plugin: &str, action: &str, param: &str) -> String {
        format!("{plugin}/{action}/{param}")
    }

    /// The typed values of an action's form.
    fn values(&self, manifest: &PluginManifest, action: &str) -> BTreeMap<String, ParamValue> {
        let Some(spec) = manifest.actions.iter().find(|a| a.name == action) else {
            return BTreeMap::new();
        };
        let mut out = BTreeMap::new();
        for (name, p) in &spec.params {
            let draft = self
                .drafts
                .get(&Self::draft_key(&manifest.id, action, name));
            let value = match (p.kind(), draft) {
                (ParamKind::Bool, Some(Draft::Switch(on))) => ParamValue::Bool(*on),
                (ParamKind::Bool, _) => ParamValue::Bool(false),
                (ParamKind::List, Some(Draft::Tokens { items, input })) => {
                    let mut all = items.clone();
                    if !input.trim().is_empty() {
                        all.push(input.trim().to_string());
                    }
                    ParamValue::List(all)
                }
                (ParamKind::List, _) => ParamValue::List(Vec::new()),
                (_, Some(Draft::Text(t))) => ParamValue::Text(t.clone()),
                _ => continue,
            };
            out.insert(name.clone(), value);
        }
        out
    }
}

// ---- Loading ------------------------------------------------------------------------------

/// Read the workspace's installed plugins and the saved approvals.
pub(super) fn refresh(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    if !matches!(app.extensions.plugins.list, Load::Ready(_)) {
        app.extensions.plugins.list = Load::Loading;
    }
    let ws = host.workspace_dir.clone();
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let mut ok = Vec::new();
                let mut broken = Vec::new();
                for entry in installer::list_installed_plugins(&ws) {
                    match entry {
                        Ok((manifest, _)) => {
                            let skill_files = if manifest.runtime.skill.is_some() {
                                penta_agent::list_skill_files(&ws, &manifest.id).len()
                            } else {
                                0
                            };
                            ok.push(Installed {
                                manifest,
                                skill_files,
                            });
                        }
                        Err(e) => broken.push(e),
                    }
                }
                let approvals = load_approvals(&store)?;
                Ok::<_, String>((ok, broken, approvals))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res: Result<_, String>| {
            let st = &mut app.extensions.plugins;
            match res {
                Ok((ok, broken, approvals)) => {
                    let containers = ok.iter().any(|p| p.manifest.runtime.tier == 2);
                    st.list = Load::Ready(ok);
                    st.broken = broken;
                    st.approvals = approvals;
                    if containers && !LEFTOVERS_SWEPT.swap(true, Ordering::AcqRel) {
                        remove_leftover_containers(app);
                    }
                }
                Err(e) => st.list = Load::Failed(e),
            }
        },
    );
}

/// Set once this process has looked for containers an earlier Penta left behind.
static LEFTOVERS_SWEPT: AtomicBool = AtomicBool::new(false);

/// Remove the containers a Penta that has exited left running (labelled with its process id),
/// once per start, and say which.
fn remove_leftover_containers(app: &mut App) {
    app.spawn(
        async move {
            match DockerClient::prepare().await {
                Ok(client) => penta_plugins::remove_leftover_containers(&client).await,
                Err(_) => Vec::new(),
            }
        },
        |app, _, removed: Vec<String>| {
            if !removed.is_empty() {
                app.toast(
                    Tone::Neutral,
                    format!(
                        "Removed {} left by an earlier Penta: {}",
                        ui::count_label(removed.len(), "container", "containers"),
                        removed.join(", ")
                    ),
                );
            }
        },
    );
}

fn load_approvals(store: &WorkspaceStore) -> Result<BTreeMap<String, String>, String> {
    match store.get_kv(APPROVALS_KV).map_err(|e| e.to_string())? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| e.to_string()),
        None => Ok(BTreeMap::new()),
    }
}

fn save_approvals(store: &WorkspaceStore, map: &BTreeMap<String, String>) -> Result<(), String> {
    let raw = serde_json::to_string(map).map_err(|e| e.to_string())?;
    store
        .set_kv(APPROVALS_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

/// What an approval covers: the whole manifest as parsed (command, requirements, cwd, env
/// values, parameters, outputs, risk and the pinned source commit), the action, and the
/// fingerprint of every file in the plugin folder ([`installer::plugin_tree_digest`]), so a
/// rewritten script asks again too.
fn approval_signature(manifest: &PluginManifest, action: &str, tree: &str) -> String {
    format!("{}@{tree}", approval_prefix(manifest, action))
}

/// The part of [`approval_signature`] that does not depend on the plugin's files.
fn approval_prefix(manifest: &PluginManifest, action: &str) -> String {
    format!("{action}@{}", manifest.digest())
}

// ---- Install ------------------------------------------------------------------------------

/// Open the install dialog for a Store bundle.
pub(super) fn install_from_store(app: &mut App, bundle_dir: Option<PathBuf>) {
    let Some(dir) = bundle_dir else {
        app.toast(
            Tone::Warning,
            "This Store entry has no plugin bundle to install.",
        );
        return;
    };
    app.extensions.plugins.busy = Some("Reading the plugin…".to_string());
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                PluginManifest::load_from_dir(&dir)
                    .map(|(m, _)| (m, dir))
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res: Result<(PluginManifest, PathBuf), String>| {
            app.extensions.plugins.busy = None;
            match res {
                Ok((manifest, dir)) => {
                    open_install_dialog(app, manifest, InstallFrom::Bundle(dir), false)
                }
                Err(e) => app.toast(Tone::Danger, format!("The plugin cannot be installed: {e}")),
            }
        },
    );
}

fn open_install_dialog(
    app: &mut App,
    manifest: PluginManifest,
    from: InstallFrom,
    synthesized: bool,
) {
    let st = &mut app.extensions.plugins;
    let replaces = st.find(&manifest.id).map(|old| {
        format!(
            "{} {} from {}",
            old.manifest.name,
            old.manifest.version,
            source_words(&old.manifest)
        )
    });
    st.dialog = Some(PluginDialog::Install(Box::new(PendingInstall {
        manifest,
        from,
        synthesized,
        replaces,
    })));
}

/// Open "Add from Git URL".
pub(super) fn open_add_git(app: &mut App) {
    app.extensions.plugins.dialog = Some(PluginDialog::AddGit);
}

/// Fetch the pinned commit (the operator approved the shown `git` commands), then show what
/// it holds before installing.
fn fetch_git(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let source = penta_plugins::GitSource {
        git: app.extensions.plugins.git_url.trim().to_string(),
        commit: app
            .extensions
            .plugins
            .git_commit
            .trim()
            .to_ascii_lowercase(),
    };
    if let Err(e) = penta_plugins::manifest::validate_git_source(&source) {
        app.toast(Tone::Warning, e);
        return;
    }
    app.extensions.plugins.busy = Some("Fetching the repository…".to_string());
    let ws = host.workspace_dir.clone();
    app.spawn(
        async move {
            let incoming = installer::stage_install(&ws).map_err(|e| e.to_string())?;
            let fetched = async {
                installer::clone_git_source(&incoming, &source)
                    .await
                    .map_err(|e| e.to_string())?;
                installer::checkout_manifest(&incoming, &source).map_err(|e| e.to_string())
            }
            .await;
            match fetched {
                Ok((manifest, synthesized)) => Ok((incoming, manifest, synthesized)),
                Err(e) => {
                    installer::discard_incoming(&ws, &incoming);
                    Err(e)
                }
            }
        },
        |app, _, res: Result<_, String>| {
            app.extensions.plugins.busy = None;
            match res {
                Ok((incoming, manifest, synthesized)) => {
                    open_install_dialog(app, manifest, InstallFrom::Fetched(incoming), synthesized);
                }
                Err(e) => app.toast(Tone::Danger, format!("The repository was not fetched: {e}")),
            }
        },
    );
}

fn cancel_dialog(app: &mut App) {
    match app.extensions.plugins.dialog.take() {
        Some(PluginDialog::Install(p)) => {
            if let InstallFrom::Fetched(incoming) = &p.from
                && let Some(host) = &app.host
            {
                installer::discard_incoming(&host.workspace_dir, incoming);
            }
        }
        Some(PluginDialog::Approve(p)) => discard_unused_run_dir(&p.dirs.run_dir),
        Some(PluginDialog::SwitchWorkspace) => app.extensions.plugins.switch_to = None,
        Some(PluginDialog::AddGit | PluginDialog::Exit { .. }) | None => {}
    }
}

/// Remove a run folder that never ran: it holds only its `.penta-run` marker. Goes through
/// `penta-policy`'s confined file access, which never follows a symlink.
fn discard_unused_run_dir(run_dir: &Path) {
    let (Some(parent), Some(name)) = (run_dir.parent(), run_dir.file_name()) else {
        return;
    };
    let Ok(run) = WorkspaceRoot::open(run_dir) else {
        return;
    };
    let Ok(entries) = run.read_dir(None, 3) else {
        return;
    };
    let only_marker = entries
        .iter()
        .all(|e| e.name == ".penta-run" && e.kind == EntryKind::File);
    if !only_marker {
        return;
    }
    if !entries.is_empty() && run.remove_file(".penta-run").is_err() {
        return;
    }
    if let Ok(parent) = WorkspaceRoot::open(parent) {
        let _ = parent.remove_empty_dir(name);
    }
}

/// Install a plugin bundle or fetched repository into `plugins/<id>`, copying its skill
/// folder into `skills/<id>` when it has one.
fn confirm_install(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let Some(PluginDialog::Install(pending)) = app.extensions.plugins.dialog.take() else {
        return;
    };
    let name = pending.manifest.name.clone();
    // The dialog named the install it replaces; confirming it is the operator's consent.
    let replace = pending.replaces.is_some();
    app.extensions.plugins.busy = Some(format!("Installing {name}…"));
    let ws = host.workspace_dir.clone();
    app.spawn(
        async move { install_plugin(&ws, *pending, replace).await },
        move |app, _, res: Result<String, String>| {
            app.extensions.plugins.busy = None;
            match res {
                Ok(id) => {
                    if replace {
                        // Secrets were entered for the install that was replaced, which may
                        // have come from another source; the new one starts without them.
                        let st = &mut app.extensions.plugins;
                        st.secrets.clear_plugin(&id);
                        st.secret_drafts.retain(|(p, _), _| p != &id);
                    }
                    app.toast(Tone::Success, format!("{name} installed"));
                    app.extensions.installed_select_plugin(&id);
                    refresh(app);
                }
                Err(e) => app.toast(Tone::Danger, format!("{name} was not installed: {e}")),
            }
        },
    );
}

async fn install_plugin(
    ws: &Path,
    pending: PendingInstall,
    replace: bool,
) -> Result<String, String> {
    let PendingInstall { manifest, from, .. } = pending;
    if manifest.runtime.skill.is_some() && penta_agent::is_builtin_skill_id(&manifest.id) {
        if let InstallFrom::Fetched(incoming) = &from {
            installer::discard_incoming(ws, incoming);
        }
        return Err(format!(
            "'{}' is a built-in playbook; an installed skill cannot replace it",
            manifest.id
        ));
    }
    let incoming = match from {
        InstallFrom::Fetched(incoming) => incoming,
        InstallFrom::Bundle(dir) => {
            let incoming = installer::stage_install(ws).map_err(|e| e.to_string())?;
            let staged = async {
                installer::stage_bundle_files(&incoming, &dir).map_err(|e| e.to_string())?;
                if let Some(source) = &manifest.source {
                    installer::clone_git_source(&incoming, source)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                Ok::<_, String>(())
            }
            .await;
            if let Err(e) = staged {
                installer::discard_incoming(ws, &incoming);
                return Err(e);
            }
            incoming
        }
    };
    let dir = match installer::finalize_install(ws, &incoming, &manifest, replace) {
        Ok(dir) => dir,
        Err(e) => {
            installer::discard_incoming(ws, &incoming);
            return Err(e.to_string());
        }
    };
    if let Some(skill) = &manifest.runtime.skill {
        let base = if manifest.source.is_some() {
            dir.join("src")
        } else {
            dir.clone()
        };
        let folder = if skill.dir == "." {
            base
        } else {
            base.join(&skill.dir)
        };
        let ws_owned = ws.to_path_buf();
        let id = manifest.id.clone();
        tokio::task::spawn_blocking(move || {
            penta_agent::install_skill_folder(&ws_owned, &id, &folder)
        })
        .await
        .map_err(|e| e.to_string())??;
    }
    Ok(manifest.id)
}

// ---- Run ----------------------------------------------------------------------------------

fn run_name(action: &str, seq: u64) -> String {
    let slug: String = action
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(40)
        .collect();
    format!("{}-{}-{seq}", slug.trim_matches('-'), now_ms().max(0))
}

/// A program named on `PATH`, for tier 1 plugins.
fn find_on_path(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        return None;
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

/// Plan the chosen action, probe what it needs, then ask for approval (or start it when this
/// exact command was approved before and nothing else needs a decision).
fn request_run(app: &mut App, plugin_id: &str) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let st = &mut app.extensions.plugins;
    let Some(installed) = st.find(plugin_id).cloned() else {
        return;
    };
    let manifest = installed.manifest;
    let idx = st.action.get(plugin_id).copied().unwrap_or(0);
    let Some(action) = manifest.actions.get(idx).map(|a| a.name.clone()) else {
        return;
    };
    let values = st.values(&manifest, &action);
    let seq = st.next_job;
    let ws = host.workspace_dir.clone();
    let scope = host.scope_snapshot();
    let proxy = host.proxy_addr();
    st.busy = Some(format!("Checking {}…", manifest.name));
    app.spawn(
        async move {
            let scope = scope.await;
            let proxy = proxy.await.map(|a| format!("http://{a}"));
            plan_run(&ws, manifest, &action, &values, &scope, proxy, seq).await
        },
        move |app, _, res: Result<Pending, String>| {
            app.extensions.plugins.busy = None;
            match res {
                Ok(p) => {
                    let ready = p.checks.iter().all(|c| c.problem.is_none());
                    let key = format!("{}::{}", p.manifest.id, p.action);
                    let stored = app.extensions.plugins.approvals.get(&key);
                    let known = stored == Some(&p.signature);
                    let prefix = format!("{}@", approval_prefix(&p.manifest, &p.action));
                    let mut p = p;
                    if !known && stored.is_some_and(|s| s.starts_with(&prefix)) {
                        p.notes.push(
                            "Files in its plugin folder changed since you approved this action; check them before you run it again."
                                .to_string(),
                        );
                    }
                    if known && ready && p.policy_note.is_none() && p.notes.is_empty() {
                        start_job(app, p);
                    } else {
                        app.extensions.plugins.dialog = Some(PluginDialog::Approve(Box::new(p)));
                    }
                }
                Err(e) => app.toast(Tone::Danger, e),
            }
        },
    );
}

/// Plan a run from the manifest as it is on disk now (not the copy loaded with the list), so
/// the approval binds to exactly what will run.
async fn plan_run(
    ws: &Path,
    listed: PluginManifest,
    action: &str,
    values: &BTreeMap<String, ParamValue>,
    scope: &ScopePolicy,
    proxy: Option<String>,
    seq: u64,
) -> Result<Pending, String> {
    let plugin_dir = ws.join("plugins").join(&listed.id);
    let skill_dir = ws.join("skills").join(&listed.id);
    let name = listed.name.clone();
    let (manifest, tree) = tokio::task::spawn_blocking(move || {
        let manifest = PluginManifest::load_from_dir(&plugin_dir)
            .map_err(|e| format!("{name} cannot be read: {e}"))?
            .0;
        let skill = manifest
            .runtime
            .skill
            .is_some()
            .then_some(skill_dir.as_path());
        let tree = installer::plugin_tree_digest(&plugin_dir, skill)
            .map_err(|e| format!("{name} cannot be checked: {e}"))?;
        Ok::<_, String>((manifest, tree))
    })
    .await
    .map_err(|e| e.to_string())??;
    let mut notes = Vec::new();
    if manifest.digest() != listed.digest() {
        notes.push(
            "Its plugin.yaml changed since the list was loaded; check the command again."
                .to_string(),
        );
    }
    let dirs =
        RunDirs::prepare(ws, &manifest, &run_name(action, seq)).map_err(|e| e.to_string())?;
    let signature = approval_signature(&manifest, action, &tree);
    match plan_in(
        &manifest, action, values, scope, proxy, &dirs, ws, notes, signature,
    )
    .await
    {
        Ok(p) => Ok(p),
        Err(e) => {
            discard_unused_run_dir(&dirs.run_dir);
            Err(e)
        }
    }
}

/// Words for a sandbox backend: what the tool can read and write under it, as it really is.
fn sandbox_words(backend: SandboxBackend, scope: &str, manifest: &PluginManifest) -> String {
    let except = if workspace_readable(manifest) {
        "credential stores (SSH, cloud, browser profiles, shell history) and Penta's settings"
    } else {
        "credential stores (SSH, cloud, browser profiles, shell history), Penta's settings and this workspace's data"
    };
    match backend {
        SandboxBackend::MacOsSeatbelt => format!(
            "macOS sandbox: can read files on this machine except {except}; writes only to {scope}. A process it detaches with its input closed (a daemon) can outlive Cancel"
        ),
        SandboxBackend::LinuxBubblewrap => {
            let sockets = if manifest.runtime.network == "none" {
                ""
            } else {
                "; with network on, Linux abstract sockets (X11, D-Bus) stay reachable"
            };
            format!(
                "bubblewrap: can read files on this machine except {except}; writes only to {scope}{sockets}"
            )
        }
        SandboxBackend::RestrictedSubprocess => {
            "No OS sandbox on this machine: the tool can write anywhere you can".to_string()
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn plan_in(
    manifest: &PluginManifest,
    action: &str,
    values: &BTreeMap<String, ParamValue>,
    scope: &ScopePolicy,
    proxy: Option<String>,
    dirs: &RunDirs,
    ws: &Path,
    mut notes: Vec<String>,
    signature: String,
) -> Result<Pending, String> {
    let gated = |approved: bool| -> Result<(Start, String, String), RunnerError> {
        match manifest.runtime.tier {
            3 => {
                let plan = plan_host_action(manifest, action, values, dirs, scope, approved)?;
                let command = plan.command_line();
                let sandbox = if plan.os_sandbox {
                    sandbox_words(plan.sandbox, "its working folder", manifest)
                } else if manifest
                    .requirements()
                    .unwrap_or_default()
                    .iter()
                    .any(|r| r.tool == penta_plugins::RequiredTool::Docker)
                {
                    "OS sandbox off: the tool needs Docker, so it can write anywhere you can"
                        .to_string()
                } else {
                    sandbox_words(plan.sandbox, "", manifest)
                };
                let proxy = (plan.network == "proxy_required")
                    .then(|| proxy.clone())
                    .flatten();
                Ok((Start::Host { plan, proxy }, command, sandbox))
            }
            2 => {
                let params = text_values(values);
                let args = render_and_gate_action_args(manifest, action, &params, scope, approved)?;
                let name = container_name_for(
                    &manifest.id,
                    &dirs
                        .run_dir
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                );
                let argv = build_tier2_run_argv(manifest, &args, ws, &dirs.run_dir, &name)?;
                let command = quote_command("docker", &argv);
                Ok((
                    Start::Container { argv, name },
                    command,
                    container_words(manifest),
                ))
            }
            _ => {
                let params = text_values(values);
                let args = render_and_gate_action_args(manifest, action, &params, scope, approved)?;
                let entry = manifest
                    .runtime
                    .binary
                    .as_ref()
                    .map(|b| b.entrypoint.clone())
                    .unwrap_or_default();
                let exe = find_on_path(&entry).ok_or_else(|| {
                    RunnerError::Invalid(format!("{entry} is not on PATH; install it first"))
                })?;
                let backend = detect_sandbox_backend(true);
                let proxy = tier1_proxy(&manifest.runtime.network, proxy.clone(), backend)?;
                let command = quote_command(&exe.display().to_string(), &args);
                Ok((
                    Start::Binary { exe, args, proxy },
                    command,
                    sandbox_words(backend, "the run folder", manifest),
                ))
            }
        }
    };
    let (start, command, sandbox, policy_note) = match gated(false) {
        Ok((s, c, b)) => (s, c, b, None),
        Err(RunnerError::ApprovalRequired(reason)) => {
            let (s, c, b) = gated(true).map_err(|e| e.to_string())?;
            (s, c, b, Some(reason))
        }
        Err(e) => return Err(e.to_string()),
    };
    if manifest.runtime.network == "proxy_required" {
        let enforced = match &start {
            Start::Host { plan, .. } => Some(plan.proxy_enforced),
            Start::Binary { .. } => Some(proxy_only_enforced(detect_sandbox_backend(true))),
            Start::Container { .. } => None,
        };
        match enforced {
            Some(false) => notes.push(
                "The proxy is set for this tool, but this machine cannot stop it from connecting to the network directly."
                    .to_string(),
            ),
            Some(true) => {}
            None => notes.push(
                "No network: a container cannot reach the Penta proxy on this machine, so this tool runs with networking off."
                    .to_string(),
            ),
        }
    }
    if let Start::Host { plan, .. } = &start {
        if let Some(target) = &plan.program_target {
            notes.push(format!(
                "{} is a link; the program that runs is {}.",
                plan.program,
                target.display()
            ));
        }
        if plan.cwd.ends_with("src") {
            notes.push(
                "It runs in its source folder, which is also its home folder: config files there (such as .curlrc) apply to the programs it starts."
                    .to_string(),
            );
        }
    }
    if manifest.runtime.tier == 3
        && manifest
            .requirements()
            .unwrap_or_default()
            .iter()
            .any(|r| r.tool == penta_plugins::RequiredTool::Docker)
    {
        notes.push(
            "Containers this tool starts itself keep running after Cancel; stop them with the tool's own stop action."
                .to_string(),
        );
    }
    let requirements = manifest.requirements().unwrap_or_default();
    let checks = probe_requirements(&requirements, &dirs.run_dir).await;
    Ok(Pending {
        manifest: manifest.clone(),
        action: action.to_string(),
        dirs: dirs.clone(),
        command,
        sandbox,
        notes,
        policy_note,
        checks,
        start,
        signature,
        started_ms: now_ms(),
    })
}

fn text_values(values: &BTreeMap<String, ParamValue>) -> BTreeMap<String, String> {
    values
        .iter()
        .filter_map(|(k, v)| match v {
            ParamValue::Text(t) => Some((k.clone(), t.clone())),
            ParamValue::Bool(b) => Some((k.clone(), b.to_string())),
            ParamValue::List(items) => items.first().map(|i| (k.clone(), i.clone())),
        })
        .collect()
}

fn approve_and_start(app: &mut App) {
    let Some(PluginDialog::Approve(p)) = app.extensions.plugins.dialog.take() else {
        return;
    };
    let key = format!("{}::{}", p.manifest.id, p.action);
    app.extensions
        .plugins
        .approvals
        .insert(key, p.signature.clone());
    if let Some(host) = &app.host
        && let Err(e) = save_approvals(&host.store, &app.extensions.plugins.approvals)
    {
        app.toast(Tone::Warning, format!("The approval was not saved: {e}"));
    }
    start_job(app, *p);
}

/// Start an approved action as a job. It keeps running when the pane changes; its output
/// streams into the job's tail and its files are routed when it ends.
fn start_job(app: &mut App, p: Pending) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let secrets = app.extensions.plugins.secrets.for_plugin(&p.manifest.id);
    let env = match resolve_plugin_env(&p.manifest, &secrets) {
        Ok(env) => env,
        Err(e) => {
            app.toast(Tone::Warning, e.to_string());
            return;
        }
    };
    let st = &mut app.extensions.plugins;
    let id = st.next_job;
    st.next_job += 1;
    let log = Arc::new(StdMutex::new(JobLog::default()));
    let stopped = Arc::new(AtomicBool::new(false));
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let run_rel = p
        .dirs
        .run_dir
        .strip_prefix(&p.dirs.workspace)
        .map(|r| r.display().to_string())
        .unwrap_or_default();
    let container = match &p.start {
        Start::Container { name, .. } => Some(name.clone()),
        _ => None,
    };
    st.jobs.insert(
        0,
        Job {
            id,
            plugin_name: p.manifest.name.clone(),
            action: p.action.clone(),
            command: p.command.clone(),
            run_rel,
            started_ms: p.started_ms,
            ended_ms: None,
            status: JobStatus::Running,
            log: Arc::clone(&log),
            cancel: Some(cancel_tx),
            stopped: Arc::clone(&stopped),
            container,
            outputs: Vec::new(),
            skipped: Vec::new(),
            ingest: IngestCounts::default(),
        },
    );
    st.job_sel = Some(id);
    app.extensions.tab = super::ExtensionsTab::Runs;

    let ui = app.ui.clone();
    let last_wake = Arc::new(AtomicI64::new(0));
    let sink = Arc::clone(&log);
    let on_output: OutputCallback = Arc::new(move |_stream, line: &str| {
        if let Ok(mut l) = sink.lock() {
            l.push(line.to_string());
        }
        let now = now_ms();
        if now - last_wake.load(Ordering::Relaxed) >= WAKE_MS {
            last_wake.store(now, Ordering::Relaxed);
            if let Some(ui) = &ui {
                ui.send(|_: &mut App, _| {});
            }
        }
    });
    let long = p
        .manifest
        .actions
        .iter()
        .find(|a| a.name == p.action)
        .is_some_and(|a| a.long_running);
    let limits = RunLimits {
        timeout_secs: if long {
            JOB_TIMEOUT_SECS
        } else {
            SHORT_JOB_TIMEOUT_SECS
        },
        max_output_bytes: JOB_OUTPUT_CAP,
    };
    let store = host.store.clone();
    let started = std::time::SystemTime::now();
    let Pending {
        manifest,
        action,
        dirs,
        start,
        ..
    } = p;
    app.spawn(
        async move {
            let (outcome, search_dir) = match start {
                Start::Host { plan, proxy } => {
                    let cwd = plan.cwd.clone();
                    let out =
                        run_host_plan(&plan, env, proxy.as_deref(), limits, on_output, cancel_rx)
                            .await;
                    (out, cwd)
                }
                Start::Container { argv, name } => {
                    // Literal values are in the argv; the client gets only the vault ones.
                    let vault: BTreeMap<String, String> = env
                        .into_iter()
                        .filter(|(k, _)| {
                            manifest.env.get(k).is_some_and(|v| {
                                v.from == penta_plugins::manifest::EnvSource::Vault
                            })
                        })
                        .collect();
                    // Preparing the client (a `docker context inspect`) stops on cancel too.
                    let mut cancelled = cancel_rx.clone();
                    let prepared = tokio::select! {
                        client = DockerClient::prepare() => Some(client),
                        _ = cancelled.wait_for(|c| *c) => None,
                    };
                    let out = match prepared {
                        None => Ok(StreamedOutcome::Cancelled { duration_ms: 0 }),
                        Some(Err(e)) => Err(e),
                        Some(Ok(client)) => {
                            run_tier2_job(
                                &argv,
                                &name,
                                &client,
                                &vault,
                                &dirs.run_dir,
                                limits,
                                on_output,
                                cancel_rx,
                            )
                            .await
                        }
                    };
                    (out, dirs.run_dir.clone())
                }
                Start::Binary { exe, args, proxy } => {
                    let profile = tier1_profile(&manifest, &dirs, proxy, env, limits);
                    let out = run_sandboxed_command_streaming(
                        &exe.display().to_string(),
                        &args,
                        &profile,
                        on_output,
                        cancel_rx,
                    )
                    .await
                    .map_err(|e| match e {
                        penta_policy::SandboxError::TimedOut(s) => RunnerError::TimedOut(s),
                        other => RunnerError::Invalid(format!("the plugin could not run: {other}")),
                    });
                    (out, dirs.run_dir.clone())
                }
            };
            stopped.store(true, Ordering::Release);
            let routed = tokio::task::spawn_blocking(move || {
                let collected = collect_outputs(&manifest, &action, &search_dir, &dirs, started)
                    .map_err(|e| e.to_string())?;
                let counts = ingest_outputs(&store, &manifest.id, &dirs.run_dir, &collected.files);
                Ok::<_, String>((collected, counts))
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);
            (outcome, routed)
        },
        move |app, _, (outcome, routed)| {
            let Some(job) = app.extensions.plugins.jobs.iter_mut().find(|j| j.id == id) else {
                return;
            };
            job.ended_ms = Some(now_ms());
            job.cancel = None;
            job.status = match outcome {
                Ok(StreamedOutcome::Exited(o)) => JobStatus::Exited(o.exit_code),
                Ok(StreamedOutcome::Cancelled { .. }) => JobStatus::Cancelled,
                Err(RunnerError::TimedOut(_)) => JobStatus::TimedOut,
                Err(e) => JobStatus::Failed(e.to_string()),
            };
            match routed {
                Ok((collected, counts)) => {
                    job.outputs = collected.files;
                    job.skipped = collected.skipped;
                    job.ingest = counts;
                }
                Err(e) => job.ingest.errors.push(e),
            }
            let words = format!("{} {} finished", job.plugin_name, job.action);
            let tone = if job.status == JobStatus::Exited(0) {
                Tone::Success
            } else {
                Tone::Warning
            };
            app.toast(tone, words);
        },
    );
}

/// The proxy a tier 1 run gets under `backend`: the running Penta proxy for `proxy_required`
/// (refused when it is not running, or listens where the sandbox cannot hold the tool to
/// it), none otherwise. `network: none` is refused when no OS sandbox can enforce it.
fn tier1_proxy(
    network: &str,
    proxy: Option<String>,
    backend: SandboxBackend,
) -> Result<Option<String>, RunnerError> {
    match network {
        "proxy_required" => {
            let proxy = proxy.ok_or_else(|| {
                RunnerError::PolicyDenied(
                    "this plugin sends its traffic through the Penta proxy; start the proxy first"
                        .to_string(),
                )
            })?;
            check_proxy_enforceable(&proxy, backend)?;
            Ok(Some(proxy))
        }
        "none" if backend == SandboxBackend::RestrictedSubprocess => Err(
            RunnerError::PolicyDenied(
                "network 'none' cannot be enforced: this machine has no OS sandbox (sandbox-exec or bwrap)"
                    .to_string(),
            ),
        ),
        _ => Ok(None),
    }
}

/// What a tier 2 container can reach, for the approval dialog.
fn container_words(manifest: &PluginManifest) -> String {
    if container_mounts_workspace(manifest) {
        "Container: no capabilities, read-only root; it can read the workspace data, captured traffic included"
            .to_string()
    } else {
        "Container: no capabilities, read-only root; it sees only its run folder".to_string()
    }
}

/// The sandbox profile of a tier 1 run: the run folder, the plugin's env, what it may not
/// read ([`sandbox_read_rules`]), and with `proxy_required` the proxy, held to its port where
/// the OS sandbox can do that.
fn tier1_profile(
    manifest: &PluginManifest,
    dirs: &RunDirs,
    proxy: Option<String>,
    mut env: BTreeMap<String, String>,
    limits: RunLimits,
) -> SandboxProfile {
    let (deny_read, allow_read) = sandbox_read_rules(manifest, dirs);
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    SandboxProfile {
        working_dir: dirs.run_dir.clone(),
        allow_network: manifest.runtime.network != "none",
        use_os_sandbox: true,
        proxy_only: proxy.is_some(),
        deny_read,
        allow_read,
        proxy_url: proxy,
        timeout_secs: limits.timeout_secs,
        max_output_bytes: limits.max_output_bytes,
        env_allowlist: env,
    }
}

/// Whether any job is still running.
pub(crate) fn has_running_jobs(app: &App) -> bool {
    app.extensions
        .plugins
        .jobs
        .iter()
        .any(|j| j.status == JobStatus::Running)
}

/// Ask every running job to stop (its whole process group, its container).
fn cancel_running_jobs(plugins: &Plugins) {
    for job in &plugins.jobs {
        if let Some(tx) = &job.cancel {
            let _ = tx.send(true);
        }
    }
}

/// Before switching to `folder`: `true` when nothing runs or the operator already agreed to
/// stop the jobs for this switch; otherwise ask on the Runs page and return `false`.
pub(crate) fn confirm_switch(app: &mut App, act: &mut weft::Act, folder: &Path) -> bool {
    let st = &mut app.extensions.plugins;
    if st.switch_confirmed.as_deref() == Some(folder) {
        st.switch_confirmed = None;
        return true;
    }
    if !has_running_jobs(app) {
        return true;
    }
    app.extensions.plugins.switch_to = Some(folder.to_path_buf());
    app.extensions.plugins.dialog = Some(PluginDialog::SwitchWorkspace);
    app.extensions.tab = super::ExtensionsTab::Runs;
    app.open_pane(act, crate::panes::Pane::Extensions);
    false
}

/// Before closing the window (`quit: false`) or quitting: `true` when nothing runs or the
/// operator already agreed to stop the jobs; otherwise ask on the Runs page and return
/// `false`, so the app neither closes with jobs running nor blocks without saying why.
pub(crate) fn confirm_exit(app: &mut App, act: &mut weft::Act, quit: bool) -> bool {
    if app.extensions.plugins.exit_confirmed || !has_running_jobs(app) {
        return true;
    }
    app.extensions.plugins.dialog = Some(PluginDialog::Exit { quit });
    app.extensions.tab = super::ExtensionsTab::Runs;
    app.open_pane(act, crate::panes::Pane::Extensions);
    false
}

fn stop_jobs_and_exit(app: &mut App, act: &mut weft::Act, quit: bool) {
    app.extensions.plugins.dialog = None;
    app.extensions.plugins.exit_confirmed = true;
    // Stops the jobs (waiting for their teardown), then the workspace's services.
    app.shutdown_for_exit();
    if quit {
        act.quit();
    } else {
        act.close();
    }
}

fn stop_jobs_and_switch(app: &mut App, act: &mut weft::Act) {
    app.extensions.plugins.dialog = None;
    let Some(folder) = app.extensions.plugins.switch_to.take() else {
        return;
    };
    // `switch_workspace` stops the jobs and waits for them before the old host goes away.
    app.extensions.plugins.switch_confirmed = Some(folder.clone());
    app.switch_workspace(act, folder);
}

/// Cancel every running job and wait, at most `limit`, until each one's process group is
/// killed and its container stopped. Called before the workspace's host and runtime are
/// dropped (closing the window, quitting, switching workspace), which would otherwise drop the
/// job tasks before a `docker kill` ran. Returns the jobs that had not stopped by then
/// (empty when every one did), each named with its container when it has one.
pub(super) fn stop_running_jobs(plugins: &Plugins, limit: std::time::Duration) -> Vec<String> {
    cancel_running_jobs(plugins);
    let deadline = std::time::Instant::now() + limit;
    loop {
        let left: Vec<&Job> = plugins
            .jobs
            .iter()
            .filter(|j| j.status == JobStatus::Running && !j.stopped.load(Ordering::Acquire))
            .collect();
        if left.is_empty() {
            return Vec::new();
        }
        if std::time::Instant::now() >= deadline {
            return left
                .iter()
                .map(|j| match &j.container {
                    Some(name) => format!("{} {} (container {name})", j.plugin_name, j.action),
                    None => format!("{} {}", j.plugin_name, j.action),
                })
                .collect();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn cancel_job(app: &mut App, id: u64) {
    if let Some(job) = app.extensions.plugins.jobs.iter().find(|j| j.id == id)
        && let Some(tx) = &job.cancel
    {
        let _ = tx.send(true);
    }
}

/// Route a finished run's output files: SARIF and `finding_candidate` records to Findings
/// (through the SARIF ingest, so they are deduplicated and cleaned like any scanner's),
/// `asset_<kind>` records to the asset graph, and everything else stays a run artifact.
pub(crate) fn ingest_outputs(
    store: &WorkspaceStore,
    plugin_id: &str,
    run_dir: &Path,
    files: &[CollectedOutput],
) -> IngestCounts {
    let mut counts = IngestCounts::default();
    for file in files {
        let target = penta_plugins::ActionOutputFile {
            path_glob: file.rel_path.clone(),
            format: file.format,
            ingest_as: file.ingest_as.clone(),
        }
        .target();
        if target == IngestTarget::Artifact {
            counts.artifacts += 1;
            continue;
        }
        // One no-follow, regular-file-only, size-capped read: a process still alive cannot
        // swap the file for a symlink to a host file or make it grow without bound.
        let text = match read_output_file(run_dir, &file.rel_path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                counts.errors.push(format!("{}: {e}", file.rel_path));
                continue;
            }
        };
        let jsonl = file.format == OutputFormat::Jsonl;
        let res = match target {
            IngestTarget::Findings => {
                let sarif = if file.format == OutputFormat::Sarif {
                    Ok(text)
                } else {
                    finding_candidates_to_sarif(&text, jsonl, plugin_id)
                };
                sarif
                    .and_then(|s| {
                        penta_agent::ingest_scan_output(penta_agent::ScanFormat::Sarif, &s, store)
                    })
                    .map(|r| {
                        counts.findings += r.findings_added;
                        counts.deduplicated += r.findings_deduplicated;
                    })
            }
            IngestTarget::Assets(kind) => asset_kind_for(&kind)
                .ok_or_else(|| format!("unknown asset kind {kind}"))
                .and_then(|k| parse_asset_records(&text, jsonl, k, plugin_id))
                .and_then(|nodes| {
                    let ts = now_ms();
                    for node in &nodes {
                        store.upsert_asset(node, ts).map_err(|e| e.to_string())?;
                    }
                    counts.assets += nodes.len();
                    Ok(())
                }),
            IngestTarget::Artifact => Ok(()),
        };
        if let Err(e) = res {
            counts.errors.push(format!("{}: {e}", file.rel_path));
        }
    }
    counts
}

// ---- Views --------------------------------------------------------------------------------

/// The tone of a licence class's badge.
pub(crate) fn license_tone(class: LicenseClass) -> Tone {
    match class {
        LicenseClass::Permissive => Tone::Success,
        LicenseClass::Copyleft => Tone::Warning,
        LicenseClass::NonCommercial => Tone::Danger,
        LicenseClass::Unknown => Tone::Neutral,
    }
}

/// What a licence class asks of the operator, or `None` when it asks nothing.
pub(crate) fn license_warning(class: LicenseClass) -> Option<&'static str> {
    match class {
        LicenseClass::Copyleft => Some(
            "Copyleft licence: changes you distribute, or run as a network service, must be shared under the same licence.",
        ),
        LicenseClass::NonCommercial => {
            Some("Non-commercial licence: you may not use this tool for paid work.")
        }
        LicenseClass::Unknown => {
            Some("Unknown licence: check the terms in its source before you use it.")
        }
        LicenseClass::Permissive => None,
    }
}

fn tier_words(tier: u8) -> &'static str {
    match tier {
        0 => "Tier 0: HTTP probe",
        1 => "Tier 1: sandboxed binary",
        2 => "Tier 2: container",
        _ => "Tier 3: host process",
    }
}

fn network_words(network: &str) -> &'static str {
    match network {
        "none" => "None",
        "proxy_required" => "Through the Penta proxy",
        "direct" => "Direct, not through the proxy",
        _ => "Unknown",
    }
}

fn source_words(m: &PluginManifest) -> String {
    match &m.source {
        Some(s) => format!("{} at {}", s.git, &s.commit[..12.min(s.commit.len())]),
        None => match &m.runtime.host {
            Some(h) => h.command.join(" "),
            None => "Bundled with Penta".to_string(),
        },
    }
}

/// The detail of an installed plugin under the Installed table: facts, the action chooser,
/// its parameter form and Run.
pub(super) fn view_detail(app: &App, cx: &Cx, size: Size, id: &str) -> El<App> {
    let t = cx.theme();
    let st = &app.extensions.plugins;
    let Some(p) = st.find(id) else {
        return ui::empty_state(
            cx,
            "extensions-plugin-missing",
            "This plugin is no longer installed",
            Some("Refresh to read the workspace's plugins again."),
            None,
        );
    };
    let m = &p.manifest;
    let class = m.license_class();
    let value = |s: String| crate::panes::workflows::value(t, s);
    let mut facts = vec![
        form::row(
            cx,
            "extensions-plugin-tier",
            size,
            "Tier",
            "",
            value(tier_words(m.runtime.tier).to_string()),
        ),
        form::row(
            cx,
            "extensions-plugin-license",
            size,
            "Licence",
            license_warning(class).unwrap_or(""),
            ui::controls(
                cx,
                [ui::tag(
                    cx,
                    format!("{} · {}", m.license, class.label()),
                    license_tone(class),
                )],
            ),
        ),
        form::row(
            cx,
            "extensions-plugin-source",
            size,
            "Source",
            "",
            value(source_words(m)),
        ),
        form::row(
            cx,
            "extensions-plugin-network",
            size,
            "Network",
            "",
            value(network_words(&m.runtime.network).to_string()),
        ),
    ];
    if let Ok(reqs) = m.requirements()
        && !reqs.is_empty()
    {
        let words = reqs
            .iter()
            .map(|r| r.label())
            .collect::<Vec<_>>()
            .join(", ");
        facts.push(form::row(
            cx,
            "extensions-plugin-needs",
            size,
            "Needs",
            "",
            value(words),
        ));
    }
    if m.runtime.skill.is_some() {
        let files = p.skill_files;
        facts.push(form::row(
            cx,
            "extensions-plugin-skill",
            size,
            "Skill",
            "Playbooks in Notes list it; the agent reads its files on demand.",
            value(format!(
                "skills/{} · {}",
                m.id,
                ui::count_label(files, "file", "files")
            )),
        ));
    }

    let mut parts: Vec<El<App>> = vec![
        col()
            .w_full()
            .gap(ui::space::XS)
            .child(ui::text::title(t, m.name.as_str()))
            .child(role::body(t, m.summary.as_str()).color(t.colors.text_muted)),
        form::section(cx, "extensions-plugin-about", "About", None, facts),
    ];
    if !m.env.is_empty() {
        parts.push(view_secrets(app, cx, size, m));
    }
    if m.actions.is_empty() {
        parts.push(
            role::body(
                t,
                "This plugin has no actions to run; it adds a skill only.",
            )
            .color(t.colors.text_muted),
        );
    } else {
        parts.push(view_action_form(app, cx, size, m));
    }
    col()
        .key("extensions-plugin-detail")
        .w_full()
        .gap(ui::space::XL)
        .children(parts)
}

fn view_secrets(app: &App, cx: &Cx, size: Size, m: &PluginManifest) -> El<App> {
    let st = &app.extensions.plugins;
    let mut rows = Vec::new();
    for (name, var) in &m.env {
        if var.from != penta_plugins::EnvSource::Vault {
            continue;
        }
        let slot = (m.id.clone(), name.clone());
        let stored = st.secrets.0.contains_key(&slot);
        let draft = st.secret_drafts.get(&slot).cloned().unwrap_or_default();
        let key = format!("extensions-secret-{}", name.to_ascii_lowercase());
        let n1 = slot.clone();
        let n2 = slot;
        let field = ui::field(cx, &key, name, draft.clone())
            .password(true)
            .placeholder(if stored {
                "Stored for this session"
            } else {
                "Paste the value"
            })
            .on_change(move |app: &mut App, _, v| {
                app.extensions.plugins.secret_drafts.insert(n1.clone(), v);
            })
            .build(cx)
            .w(220.0);
        let save = ui::button(
            cx,
            &format!("{key}-save"),
            if stored { "Replace" } else { "Save" },
            Kind::Quiet,
        )
        .disabled(draft.is_empty())
        .on_press(move |app: &mut App, _| {
            let st = &mut app.extensions.plugins;
            if let Some(v) = st.secret_drafts.remove(&n2) {
                st.secrets.0.insert(n2.clone(), v);
            }
        })
        .build(cx);
        let help = format!(
            "{}{}",
            var.description.clone().unwrap_or_default(),
            if var.required { " Required." } else { "" }
        );
        rows.push(form::row(
            cx,
            &format!("{key}-row"),
            size,
            name,
            help.trim(),
            ui::controls(cx, [field, save]),
        ));
    }
    form::section(
        cx,
        "extensions-plugin-vault",
        "Vault",
        Some("Kept in memory for this session only, and passed only to this plugin."),
        rows,
    )
}

fn view_action_form(app: &App, cx: &Cx, size: Size, m: &PluginManifest) -> El<App> {
    let t = cx.theme();
    let st = &app.extensions.plugins;
    let idx = st
        .action
        .get(&m.id)
        .copied()
        .unwrap_or(0)
        .min(m.actions.len().saturating_sub(1));
    let Some(action) = m.actions.get(idx) else {
        return el();
    };
    let pid = m.id.clone();
    let choose_key = format!("extensions-plugin-action-{}", m.id);
    let chooser = ui::select(&choose_key, "Action")
        .options(m.actions.iter().map(|a| a.name.replace('_', " ")))
        .selected(Some(idx))
        .open(st.open_select.as_deref() == Some(choose_key.as_str()))
        .on_open({
            let k = choose_key.clone();
            move |app: &mut App, open| app.extensions.plugins.open_select = open.then(|| k.clone())
        })
        .on_choose(move |app: &mut App, i| {
            app.extensions.plugins.action.insert(pid.clone(), i);
        })
        .build(cx);
    let mut rows = vec![form::row(
        cx,
        "extensions-plugin-action-row",
        size,
        "Action",
        action.description.as_str(),
        chooser,
    )];
    for (name, p) in &action.params {
        let dkey = Plugins::draft_key(&m.id, &action.name, name);
        let key = format!("extensions-param-{}", name.replace('_', "-"));
        let label = name.replace('_', " ");
        let label = crate::panes::extensions::capitalized(&label);
        let help = format!(
            "{}{}",
            p.description.clone().unwrap_or_default(),
            if p.required { " Required." } else { "" }
        );
        let draft = st.drafts.get(&dkey).cloned();
        let control = match p.kind() {
            ParamKind::Bool => {
                let on = matches!(draft, Some(Draft::Switch(true)));
                let k = dkey.clone();
                Switch::new(key.clone(), label.clone())
                    .on(on)
                    .size(SwitchSize::Small)
                    .hide_label()
                    .on_change(move |app: &mut App, _, v| {
                        app.extensions
                            .plugins
                            .drafts
                            .insert(k.clone(), Draft::Switch(v));
                    })
                    .build(cx)
            }
            ParamKind::Enum => {
                let current = match &draft {
                    Some(Draft::Text(v)) => p.values.iter().position(|x| x == v),
                    _ => None,
                };
                let k = dkey.clone();
                let opts = p.values.clone();
                let sk = key.clone();
                ui::select(&key, &label)
                    .options(p.values.iter().cloned())
                    .selected(current)
                    .open(st.open_select.as_deref() == Some(key.as_str()))
                    .on_open(move |app: &mut App, open| {
                        app.extensions.plugins.open_select = open.then(|| sk.clone())
                    })
                    .on_choose(move |app: &mut App, i| {
                        if let Some(v) = opts.get(i) {
                            app.extensions
                                .plugins
                                .drafts
                                .insert(k.clone(), Draft::Text(v.clone()));
                        }
                    })
                    .build(cx)
            }
            ParamKind::List => view_tokens(cx, &key, &label, &dkey, draft.as_ref()),
            _ => {
                let text = match &draft {
                    Some(Draft::Text(v)) => v.clone(),
                    _ => String::new(),
                };
                let k = dkey.clone();
                ui::field(cx, &key, &label, text)
                    .placeholder(match p.kind() {
                        ParamKind::Url => "https://",
                        ParamKind::Path => "/absolute/path",
                        ParamKind::Integer => "0",
                        _ => "",
                    })
                    .on_change(move |app: &mut App, _, v| {
                        app.extensions
                            .plugins
                            .drafts
                            .insert(k.clone(), Draft::Text(v));
                    })
                    .build(cx)
                    .w(260.0)
            }
        };
        rows.push(form::row(
            cx,
            &format!("{key}-row"),
            size,
            &label,
            help.trim(),
            control,
        ));
    }
    let pid = m.id.clone();
    let busy = st.busy.is_some();
    let run = ui::button(cx, "extensions-plugin-run", "Run", Kind::Primary)
        .icon(Builtin::Play)
        .disabled(busy || app.host.is_none())
        .on_press(move |app: &mut App, _| request_run(app, &pid))
        .build(cx);
    let note = st
        .busy
        .as_ref()
        .map(|b| role::label(t, b.clone()).color(t.colors.text_muted));
    col()
        .key("extensions-plugin-actions")
        .w_full()
        .gap(Tokens::of(t).gap)
        .child(form::section(
            cx,
            "extensions-plugin-run-form",
            "Run",
            None,
            rows,
        ))
        .child(ui::controls(cx, note.into_iter().chain([run])))
}

/// A list parameter: its items as tags with a remove button each, and a field that adds one
/// on Return.
fn view_tokens(cx: &Cx, key: &str, label: &str, dkey: &str, draft: Option<&Draft>) -> El<App> {
    let t = cx.theme();
    let (items, input) = match draft {
        Some(Draft::Tokens { items, input }) => (items.clone(), input.clone()),
        _ => (Vec::new(), String::new()),
    };
    let mut chips = wrap_row().gap(Tokens::of(t).gap).align(Align::Center);
    for (i, item) in items.iter().enumerate() {
        let k = dkey.to_string();
        chips = chips.child(
            row()
                .gap(ui::space::XS)
                .align(Align::Center)
                .child(ui::tag(cx, item.clone(), Tone::Neutral))
                .child(
                    ui::icon_button(
                        cx,
                        &format!("{key}-remove-{i}"),
                        &format!("Remove {item}"),
                        Builtin::Close,
                    )
                    .on_press(move |app: &mut App, _| {
                        if let Some(Draft::Tokens { items, .. }) =
                            app.extensions.plugins.drafts.get_mut(&k)
                            && i < items.len()
                        {
                            items.remove(i);
                        }
                    })
                    .build(cx),
                ),
        );
    }
    let k1 = dkey.to_string();
    let k2 = dkey.to_string();
    let field = ui::field(cx, key, label, input)
        .placeholder("Type a value, then Return")
        .on_change(move |app: &mut App, _, v| {
            let entry = app
                .extensions
                .plugins
                .drafts
                .entry(k1.clone())
                .or_insert(Draft::Tokens {
                    items: Vec::new(),
                    input: String::new(),
                });
            if let Draft::Tokens { input, .. } = entry {
                *input = v;
            } else {
                *entry = Draft::Tokens {
                    items: Vec::new(),
                    input: v,
                };
            }
        })
        .on_submit(move |app: &mut App, _| {
            if let Some(Draft::Tokens { items, input }) = app.extensions.plugins.drafts.get_mut(&k2)
            {
                let v = input.trim().to_string();
                if !v.is_empty() && !items.contains(&v) {
                    items.push(v);
                }
                input.clear();
            }
        })
        .build(cx)
        .w(220.0);
    col()
        .gap(ui::space::XS)
        .align(Align::End)
        .child(field)
        .child(chips)
}

/// The plugin dialogs: approve a run, install, add from a Git URL.
pub(super) fn view_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.extensions.plugins;
    let Some(dialog) = st.dialog.as_ref() else {
        return Vec::new();
    };
    let size = Size::Regular;
    let value = |s: String| crate::panes::workflows::value(t, s);
    let cancel = ui::button(cx, "extensions-dialog-cancel", "Cancel", Kind::Ghost)
        .on_press(|app: &mut App, _| cancel_dialog(app))
        .build(cx);
    let (key, title, body): (&str, &str, El<App>) = match dialog {
        PluginDialog::Approve(p) => {
            let class = p.manifest.license_class();
            let blocked = p.checks.iter().any(|c| c.problem.is_some());
            let mut rows = vec![
                form::stacked(
                    cx,
                    "extensions-approve-command",
                    "Command",
                    "Started exactly like this, without a shell.",
                    ui::code_view(
                        "extensions-approve-command-text",
                        p.command.clone(),
                        ui::text_version(&p.command),
                    )
                    .max_height(140.0)
                    .build(cx),
                ),
                form::row(
                    cx,
                    "extensions-approve-tier",
                    size,
                    "Tier",
                    "",
                    value(tier_words(p.manifest.runtime.tier).to_string()),
                ),
                form::row(
                    cx,
                    "extensions-approve-sandbox",
                    size,
                    "Sandbox",
                    "",
                    value(p.sandbox.clone()),
                ),
                form::row(
                    cx,
                    "extensions-approve-network",
                    size,
                    "Network",
                    "",
                    value(network_words(&p.manifest.runtime.network).to_string()),
                ),
                form::row(
                    cx,
                    "extensions-approve-license",
                    size,
                    "Licence",
                    license_warning(class).unwrap_or(""),
                    ui::controls(
                        cx,
                        [ui::tag(
                            cx,
                            format!("{} · {}", p.manifest.license, class.label()),
                            license_tone(class),
                        )],
                    ),
                ),
                form::row(
                    cx,
                    "extensions-approve-folder",
                    size,
                    "Run folder",
                    "",
                    value(
                        p.dirs
                            .run_dir
                            .strip_prefix(&p.dirs.workspace)
                            .map(|r| r.display().to_string())
                            .unwrap_or_default(),
                    ),
                ),
            ];
            if !p.manifest.env.is_empty() {
                rows.push(form::row(
                    cx,
                    "extensions-approve-env",
                    size,
                    "Environment",
                    "Vault values are never shown; fixed values are shown as set.",
                    value(
                        p.manifest
                            .env
                            .iter()
                            .map(|(name, var)| match (&var.from, &var.value) {
                                (penta_plugins::EnvSource::Literal, Some(v)) => {
                                    format!("{name}={}", quote_command(v, &[]))
                                }
                                _ => format!("{name} (from the vault)"),
                            })
                            .collect::<Vec<_>>()
                            .join("\n"),
                    ),
                ));
            }
            for (i, c) in p.checks.iter().enumerate() {
                let (words, color) = match (&c.problem, &c.found) {
                    (Some(problem), _) => (problem.clone(), t.colors.danger),
                    (None, Some(v)) => (format!("Found {v}"), t.colors.success),
                    (None, None) => ("Found".to_string(), t.colors.success),
                };
                rows.push(form::row(
                    cx,
                    &format!("extensions-approve-req-{i}"),
                    size,
                    &c.requirement.label(),
                    "",
                    value(words).color(color),
                ));
            }
            let body = col()
                .w_full()
                .gap(tk.block)
                .children(p.notes.iter().enumerate().map(|(i, n)| {
                    Banner::callout(
                        format!("extensions-approve-note-{i}"),
                        Tone::Warning,
                        n.clone(),
                    )
                    .build(cx)
                }))
                .children(p.policy_note.as_ref().map(|n| {
                    Banner::callout(
                        "extensions-approve-policy",
                        Tone::Warning,
                        format!("Scope needs your approval: {n}"),
                    )
                    .build(cx)
                }))
                .child(form::rows(cx, "extensions-approve-rows", rows))
                .child(ui::dialog_footer(
                    cx,
                    vec![
                        cancel,
                        ui::button(
                            cx,
                            "extensions-approve-run",
                            "Approve and run",
                            Kind::Primary,
                        )
                        .icon(Builtin::Play)
                        .disabled(blocked)
                        .on_press(|app: &mut App, _| approve_and_start(app))
                        .build(cx),
                    ],
                ));
            ("extensions-approve", "Run this command?", body)
        }
        PluginDialog::Install(p) => {
            let m = &p.manifest;
            let class = m.license_class();
            let mut rows = vec![
                form::row(
                    cx,
                    "extensions-install-name",
                    size,
                    "Plugin",
                    "",
                    value(format!("{} {}", m.name, m.version)),
                ),
                form::row(
                    cx,
                    "extensions-install-tier",
                    size,
                    "Tier",
                    "",
                    value(tier_words(m.runtime.tier).to_string()),
                ),
                form::row(
                    cx,
                    "extensions-install-source",
                    size,
                    "Source",
                    "",
                    value(source_words(m)),
                ),
                form::row(
                    cx,
                    "extensions-install-license",
                    size,
                    "Licence",
                    "",
                    ui::controls(
                        cx,
                        [ui::tag(
                            cx,
                            format!("{} · {}", m.license, class.label()),
                            license_tone(class),
                        )],
                    ),
                ),
            ];
            if p.synthesized {
                rows.push(form::row(
                    cx,
                    "extensions-install-synth",
                    size,
                    "Manifest",
                    "",
                    value(
                        "Made from the repository's SKILL.md: installs the skill, with no actions"
                            .to_string(),
                    ),
                ));
            }
            let fetch = matches!(p.from, InstallFrom::Bundle(_)) && m.source.is_some();
            let steps = m.source.as_ref().filter(|_| fetch).map(|s| {
                installer::git_clone_steps(s)
                    .iter()
                    .map(|step| step.join(" "))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            let body = col()
                .w_full()
                .gap(tk.block)
                .children(license_warning(class).map(|w| {
                    Banner::callout(
                        "extensions-install-warning",
                        if class == LicenseClass::NonCommercial {
                            Tone::Danger
                        } else {
                            Tone::Warning
                        },
                        w,
                    )
                    .build(cx)
                }))
                .children(p.replaces.as_ref().map(|old| {
                    Banner::callout(
                        "extensions-install-replaces",
                        Tone::Warning,
                        format!(
                            "This replaces the installed {old}. Its folder and earlier approvals no longer apply."
                        ),
                    )
                    .build(cx)
                }))
                .child(form::rows(cx, "extensions-install-rows", rows))
                .children(steps.map(|s| {
                    form::stacked(
                        cx,
                        "extensions-install-git",
                        "Fetches the pinned source with",
                        "Run in the plugin's folder, without a shell, hooks or symlinks.",
                        ui::code_view(
                            "extensions-install-git-text",
                            s.clone(),
                            ui::text_version(&s),
                        )
                        .max_height(120.0)
                        .build(cx),
                    )
                }))
                .child(ui::dialog_footer(
                    cx,
                    vec![
                        cancel,
                        ui::button(
                            cx,
                            "extensions-install-confirm",
                            if p.replaces.is_some() {
                                "Replace installed"
                            } else {
                                "Install"
                            },
                            Kind::Primary,
                        )
                            .icon(Builtin::Download)
                            .disabled(st.busy.is_some())
                            .on_press(|app: &mut App, _| confirm_install(app))
                            .build(cx),
                    ],
                ));
            ("extensions-install", "Install this plugin?", body)
        }
        PluginDialog::SwitchWorkspace => {
            let running = st
                .jobs
                .iter()
                .filter(|j| j.status == JobStatus::Running)
                .count();
            let body = col()
                .w_full()
                .gap(tk.block)
                .child(role::body(
                    t,
                    format!(
                        "{} still running in this workspace. Switching stops {} (the process and everything it started) and keeps the output it wrote so far.",
                        ui::count_label(running, "job is", "jobs are"),
                        if running == 1 { "it" } else { "them" }
                    ),
                ))
                .child(ui::dialog_footer(
                    cx,
                    vec![
                        cancel,
                        ui::button(
                            cx,
                            "extensions-switch-confirm",
                            "Stop jobs and switch",
                            Kind::Danger,
                        )
                        .on_press(stop_jobs_and_switch)
                        .build(cx),
                    ],
                ));
            ("extensions-switch", "Stop the running jobs?", body)
        }
        PluginDialog::Exit { quit } => {
            let quit = *quit;
            let running = st
                .jobs
                .iter()
                .filter(|j| j.status == JobStatus::Running)
                .count();
            let (verb, label) = if quit {
                ("Quitting", "Stop jobs and quit")
            } else {
                ("Closing", "Stop jobs and close")
            };
            let body = col()
                .w_full()
                .gap(tk.block)
                .child(role::body(
                    t,
                    format!(
                        "{} still running in this workspace. {verb} stops {} (the process and everything it started, waiting up to {} seconds) and keeps the output it wrote so far.",
                        ui::count_label(running, "job is", "jobs are"),
                        if running == 1 { "it" } else { "them" },
                        JOB_TEARDOWN_WAIT.as_secs()
                    ),
                ))
                .child(ui::dialog_footer(
                    cx,
                    vec![
                        cancel,
                        ui::button(cx, "extensions-exit-confirm", label, Kind::Danger)
                            .on_press(move |app: &mut App, act| stop_jobs_and_exit(app, act, quit))
                            .build(cx),
                    ],
                ));
            ("extensions-exit", "Stop the running jobs?", body)
        }
        PluginDialog::AddGit => {
            let source = penta_plugins::GitSource {
                git: st.git_url.trim().to_string(),
                commit: st.git_commit.trim().to_ascii_lowercase(),
            };
            let valid = penta_plugins::manifest::validate_git_source(&source);
            let steps = installer::git_clone_steps(&source)
                .iter()
                .map(|s| s.join(" "))
                .collect::<Vec<_>>()
                .join("\n");
            let rows = vec![
                form::stacked(
                    cx,
                    "extensions-git-url-row",
                    "Repository",
                    "An https URL.",
                    ui::field(
                        cx,
                        "extensions-git-url",
                        "Repository URL",
                        st.git_url.clone(),
                    )
                    .placeholder("https://github.com/owner/repo")
                    .on_change(|app: &mut App, _, v| app.extensions.plugins.git_url = v)
                    .build(cx),
                ),
                form::stacked(
                    cx,
                    "extensions-git-commit-row",
                    "Commit",
                    "The full 40-character commit to pin; branches and tags move.",
                    ui::field(cx, "extensions-git-commit", "Commit", st.git_commit.clone())
                        .placeholder("40 hex characters")
                        .on_change(|app: &mut App, _, v| app.extensions.plugins.git_commit = v)
                        .build(cx),
                ),
                form::stacked(
                    cx,
                    "extensions-git-steps",
                    "Penta runs",
                    "In a new folder under plugins/, without a shell, hooks or symlinks. You see the licence before anything is installed.",
                    ui::code_view(
                        "extensions-git-steps-text",
                        steps.clone(),
                        ui::text_version(&steps),
                    )
                    .max_height(140.0)
                    .build(cx),
                ),
            ];
            let error = (!st.git_url.is_empty() && !st.git_commit.is_empty())
                .then(|| valid.clone().err())
                .flatten();
            let body = col()
                .w_full()
                .gap(tk.block)
                .child(form::rows(cx, "extensions-git-rows", rows))
                .children(error.map(|e| role::body(t, e).color(t.colors.danger)))
                .children(
                    st.busy
                        .as_ref()
                        .map(|b| role::label(t, b.clone()).color(t.colors.text_muted)),
                )
                .child(ui::dialog_footer(
                    cx,
                    vec![
                        cancel,
                        ui::button(cx, "extensions-git-fetch", "Fetch", Kind::Primary)
                            .icon(Builtin::Download)
                            .disabled(valid.is_err() || st.busy.is_some())
                            .on_press(|app: &mut App, _| fetch_git(app))
                            .build(cx),
                    ],
                ));
            ("extensions-git", "Add from Git URL", body)
        }
    };
    Dialog::new(key, title)
        .size(DIALOG_W)
        .close_label("Close")
        .child(body)
        .on_dismiss(|app: &mut App, _| cancel_dialog(app))
        .build(cx)
        .into()
}

fn status_words(t: &weft::Theme, s: &JobStatus) -> (String, weft::Color) {
    match s {
        JobStatus::Running => ("Running".to_string(), t.colors.accent),
        JobStatus::Exited(0) => ("Done".to_string(), t.colors.success),
        JobStatus::Exited(code) => (format!("Exit {code}"), t.colors.danger),
        JobStatus::TimedOut => ("Timed out".to_string(), t.colors.danger),
        JobStatus::Cancelled => ("Cancelled".to_string(), t.colors.text_muted),
        JobStatus::Failed(_) => ("Failed".to_string(), t.colors.danger),
    }
}

fn duration_words(job: &Job) -> String {
    let end = job.ended_ms.unwrap_or_else(now_ms);
    let secs = ((end - job.started_ms).max(0) / 1000) as u64;
    if secs >= 3600 {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn ingest_words(job: &Job) -> String {
    if job.status == JobStatus::Running {
        return "—".to_string();
    }
    let i = &job.ingest;
    let mut parts = Vec::new();
    if i.findings > 0 || i.deduplicated > 0 {
        parts.push(ui::count_label(i.findings, "finding", "findings"));
    }
    if i.assets > 0 {
        parts.push(ui::count_label(i.assets, "asset", "assets"));
    }
    if i.artifacts > 0 {
        parts.push(ui::count_label(i.artifacts, "file", "files"));
    }
    if !i.errors.is_empty() {
        parts.push(ui::count_label(i.errors.len(), "error", "errors"));
    }
    if parts.is_empty() {
        "No outputs".to_string()
    } else {
        parts.join(", ")
    }
}

/// The Runs page: every job of this session, with its live output, outputs and ingest counts.
pub(super) fn view_runs(app: &App, cx: &Cx, width: f32, size: Size) -> El<App> {
    let t = cx.theme();
    let st = &app.extensions.plugins;
    let ink = grid::Ink::of(t);
    let (status_w, dur_w, out_w) = (96.0, 88.0, 180.0);
    let wide = size != Size::Compact;
    let mut fixed = vec![status_w, dur_w];
    if wide {
        fixed.push(out_w);
    }
    let mut cols: Vec<crate::panes::workflows::Column> = vec![
        ("Run", crate::panes::workflows::flex_w(width, &fixed), false),
        ("Status", status_w, false),
        ("Duration", dur_w, true),
    ];
    if wide {
        cols.push(("Outputs", out_w, false));
    }
    let selected = st
        .job_sel
        .filter(|id| st.jobs.iter().any(|j| j.id == *id))
        .or_else(|| st.jobs.first().map(|j| j.id));
    let mut rows = col()
        .key("extensions-runs-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "extensions-runs-scroll", ui::Surface::Island);
    if st.jobs.is_empty() {
        let action = match st.installed().first() {
            Some(p) => {
                let id = p.manifest.id.clone();
                ui::button(
                    cx,
                    "extensions-runs-open",
                    "Open installed plugins",
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| {
                    app.extensions.installed_select_plugin(&id);
                    app.extensions.tab = super::ExtensionsTab::Installed;
                })
                .build(cx)
            }
            None => ui::button(cx, "extensions-runs-store", "Open the Store", Kind::Quiet)
                .on_press(|app: &mut App, _| app.extensions.tab = super::ExtensionsTab::Store)
                .build(cx),
        };
        rows = rows.child(ui::empty_state(
            cx,
            "extensions-runs-empty",
            "No runs yet",
            Some("Run an installed plugin's action; its jobs are listed here while Penta is open."),
            Some(action),
        ));
    }
    for job in &st.jobs {
        let (words, color) = status_words(t, &job.status);
        let mut cells = vec![
            grid::cell(
                &ink,
                0,
                cols[0].1,
                Some(
                    crate::panes::workflows::cell_words(
                        t,
                        format!("{} · {}", job.plugin_name, job.action.replace('_', " ")),
                        ink.strong,
                    )
                    .tooltip(job.command.clone()),
                ),
            ),
            grid::cell(
                &ink,
                1,
                status_w,
                Some(crate::panes::workflows::cell_words(t, words, color)),
            ),
            grid::cell(
                &ink,
                2,
                dur_w,
                Some(grid::data(&ink, duration_words(job), ink.body).text_align(TextAlign::End)),
            ),
        ];
        if wide {
            cells.push(grid::cell(
                &ink,
                3,
                out_w,
                Some(crate::panes::workflows::cell_words(
                    t,
                    ingest_words(job),
                    ink.body,
                )),
            ));
        }
        let id = job.id;
        rows = rows.child(
            grid::row_of(&ink, selected == Some(job.id), None, 0.0, cells)
                .key(format!("extensions-runs-row-{}", job.id))
                .label(format!("{} {}", job.plugin_name, job.action))
                .cursor(Cursor::Pointer)
                .on_press(move |app: &mut App| app.extensions.plugins.job_sel = Some(id)),
        );
    }
    let detail = selected
        .and_then(|id| st.jobs.iter().find(|j| j.id == id))
        .map(|job| view_job(cx, size, job));
    col()
        .key("extensions-runs-tab")
        .grow(1.0)
        .h(0.0)
        .w_full()
        .child(crate::panes::workflows::table_head(
            cx,
            "extensions-runs-head",
            &cols,
        ))
        .child(super::table_over_detail(
            app,
            cx,
            "extensions-runs-split",
            size,
            rows,
            detail,
        ))
}

fn view_job(cx: &Cx, size: Size, job: &Job) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (lines, dropped, version) = job
        .log
        .lock()
        .map(|l| {
            (
                l.lines.iter().cloned().collect::<Vec<_>>().join("\n"),
                l.dropped,
                l.version,
            )
        })
        .unwrap_or_default();
    let id = job.id;
    let mut head_actions = Vec::new();
    if job.status == JobStatus::Running {
        head_actions.push(
            ui::button(cx, "extensions-run-cancel", "Cancel", Kind::Quiet)
                .icon(Builtin::Stop)
                .on_press(move |app: &mut App, _| cancel_job(app, id))
                .build(cx),
        );
    }
    let (words, color) = status_words(t, &job.status);
    let head = ui::strip_head(
        cx,
        vec![
            role::body_strong(
                t,
                format!("{} · {}", job.plugin_name, job.action.replace('_', " ")),
            ),
            role::label(t, words).color(color),
        ],
        head_actions,
    );
    let mut facts = vec![form::row(
        cx,
        "extensions-run-folder",
        size,
        "Run folder",
        "",
        crate::panes::workflows::value(t, job.run_rel.clone()),
    )];
    if let JobStatus::Failed(e) = &job.status {
        facts.push(form::row(
            cx,
            "extensions-run-error",
            size,
            "Error",
            "",
            role::body(t, e.clone()).color(t.colors.danger),
        ));
    }
    for (i, e) in job.ingest.errors.iter().chain(&job.skipped).enumerate() {
        facts.push(form::row(
            cx,
            &format!("extensions-run-ingest-err-{i}"),
            size,
            "Not ingested",
            "",
            role::body(t, e.clone()).color(t.colors.warning),
        ));
    }
    for (i, out) in job.outputs.iter().enumerate() {
        let rel = format!("{}/{}", job.run_rel, out.rel_path);
        let routed = match out.ingest_as.as_str() {
            "sarif" | "finding_candidate" => "Findings",
            a if a.starts_with("asset_") => "Asset graph",
            _ => "Artifact",
        };
        let open = ui::button(
            cx,
            &format!("extensions-run-open-{i}"),
            "Open in Notes",
            Kind::Ghost,
        )
        .disabled(!matches!(
            out.format,
            OutputFormat::Md
                | OutputFormat::Json
                | OutputFormat::Jsonl
                | OutputFormat::Csv
                | OutputFormat::Sarif
        ))
        .on_press(move |app: &mut App, act| crate::panes::notes::open_file(app, act, &rel))
        .build(cx);
        facts.push(form::row(
            cx,
            &format!("extensions-run-out-{i}"),
            size,
            &out.rel_path,
            format!("{} · {} B", routed, out.bytes),
            open,
        ));
    }
    let log_text = if lines.is_empty() {
        if job.status == JobStatus::Running {
            "Waiting for output…".to_string()
        } else {
            "The run printed nothing.".to_string()
        }
    } else if dropped > 0 {
        format!("… {dropped} earlier lines not kept\n{lines}")
    } else {
        lines
    };
    col()
        .key("extensions-run-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .pad_xy(tk.inset, tk.gap)
        .gap(tk.gap)
        .child(head)
        .child(form::rows(cx, "extensions-run-facts", facts))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(ui::code_view("extensions-run-log", log_text, version).build(cx)),
        )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const FAKE: &str = r#"apiVersion: penta/v1
id: fake
name: Fake tool
version: 1.0.0
summary: A fake tool used by the tests.
license: AGPL-3.0-only
risk: passive
guide: GUIDE.md
runtime:
  tier: 3
  network: none
  filesystem: workspace_ro
  host:
    command: ["{{plugin_dir}}/fake-tool"]
env:
  FAKE_TOKEN:
    from: vault
    required: true
actions:
  - name: scan
    description: Scan a host.
    risk: passive
    args_template: ["--target", "{{target}}", "{{verbose}}"]
    params:
      target: { type: host, required: true, scope_checked: true }
      verbose: { type: bool, flag: "-v" }
    outputs:
      - { path_glob: "out/findings.json", format: json, ingest_as: finding_candidate }
      - { path_glob: "out/accounts.jsonl", format: jsonl, ingest_as: asset_identity }
      - { path_glob: "out/report.md", format: md, ingest_as: artifact }
"#;

    const SCRIPT: &str = r#"#!/bin/sh
for a in "$@"; do printf 'arg=%s\n' "$a"; done
printf 'token_len=%s\n' "${#FAKE_TOKEN}"
mkdir -p out
printf '{"findings":[{"title":"Reflected XSS","severity":"high","description":"q is echoed back","url":"http://app.test/search"}]}' > out/findings.json
printf '{"url":"https://github.com/alice"}\n{"url":"https://gitlab.com/alice"}\n' > out/accounts.jsonl
printf '# Report\n' > out/report.md
"#;

    #[cfg(unix)]
    #[test]
    fn fake_tool_output_is_routed_to_findings_assets_and_artifacts() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let ws = std::env::temp_dir().join(format!("penta-ext-desk-{nanos}"));
        let dir = ws.join("plugins/fake");
        std::fs::create_dir_all(&dir).unwrap();
        let ws = std::fs::canonicalize(&ws).unwrap();
        std::fs::write(dir.join("plugin.yaml"), FAKE).unwrap();
        std::fs::write(
            dir.join("GUIDE.md"),
            "# Fake tool\nUsed by the tests only.\n",
        )
        .unwrap();
        std::fs::write(dir.join("fake-tool"), SCRIPT).unwrap();
        std::fs::set_permissions(
            dir.join("fake-tool"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let listed = installer::list_installed_plugins(&ws);
        let manifest = listed[0].as_ref().unwrap().0.clone();
        assert_eq!(manifest.license_class(), LicenseClass::Copyleft);
        assert!(license_warning(manifest.license_class()).is_some());

        let dirs = RunDirs::prepare(&ws, &manifest, &run_name("scan", 1)).unwrap();
        let scope = ScopePolicy::new(vec!["app.test".to_string()], vec![], true);
        let mut values = BTreeMap::new();
        values.insert(
            "target".to_string(),
            ParamValue::Text("app.test".to_string()),
        );
        values.insert("verbose".to_string(), ParamValue::Bool(true));
        let plan = plan_host_action(&manifest, "scan", &values, &dirs, &scope, false).unwrap();
        let mut secrets = BTreeMap::new();
        secrets.insert("FAKE_TOKEN".to_string(), "abc".to_string());
        let env = resolve_plugin_env(&manifest, &secrets).unwrap();

        let log = Arc::new(StdMutex::new(JobLog::default()));
        let sink = Arc::clone(&log);
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let started = std::time::SystemTime::now();
        let outcome = rt
            .block_on(run_host_plan(
                &plan,
                env,
                None,
                RunLimits {
                    timeout_secs: 30,
                    max_output_bytes: 64 * 1024,
                },
                Arc::new(move |_, line: &str| sink.lock().unwrap().push(line.to_string())),
                rx,
            ))
            .unwrap();
        assert!(matches!(outcome, StreamedOutcome::Exited(ref o) if o.exit_code == 0));
        let lines: Vec<String> = log.lock().unwrap().lines.iter().cloned().collect();
        assert_eq!(
            lines,
            ["arg=--target", "arg=app.test", "arg=-v", "token_len=3"]
        );

        let collected = collect_outputs(&manifest, "scan", &plan.cwd, &dirs, started).unwrap();
        let store = WorkspaceStore::open_in_memory().unwrap();
        let counts = ingest_outputs(&store, &manifest.id, &dirs.run_dir, &collected.files);
        assert_eq!(counts.errors, Vec::<String>::new());
        assert_eq!(
            (counts.findings, counts.assets, counts.artifacts),
            (1, 2, 1)
        );
        let findings = store.list_findings().unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("Reflected XSS") && f.severity == "high")
        );
        let identities: Vec<String> = store
            .load_asset_graph()
            .unwrap()
            .export_snapshot()
            .nodes
            .into_iter()
            .filter(|n| n.kind == penta_core::AssetKind::IdentityPrincipal)
            .map(|n| n.label)
            .collect();
        assert_eq!(identities.len(), 2);
        assert!(identities.contains(&"https://github.com/alice".to_string()));
        // Running the same output again adds no duplicate finding.
        let again = ingest_outputs(&store, &manifest.id, &dirs.run_dir, &collected.files);
        assert_eq!(again.findings, 0);
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn approval_covers_the_command_shape_not_the_values() {
        let dir = std::env::temp_dir().join(format!(
            "penta-ext-sig-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.yaml"), FAKE).unwrap();
        std::fs::write(
            dir.join("GUIDE.md"),
            "# Fake tool\nUsed by the tests only.\n",
        )
        .unwrap();
        let m = PluginManifest::load_from_dir(&dir).unwrap().0;
        let _ = std::fs::remove_dir_all(&dir);
        let a = approval_signature(&m, "scan", "tree-1");
        let mut changed = m.clone();
        changed.actions[0].args_template.push("--all".to_string());
        assert_ne!(a, approval_signature(&changed, "scan", "tree-1"));
        let mut network = m.clone();
        network.runtime.network = "direct".to_string();
        assert_ne!(a, approval_signature(&network, "scan", "tree-1"));
        // A rewritten script in the plugin folder (another fingerprint) asks again.
        assert_ne!(a, approval_signature(&m, "scan", "tree-2"));
        assert!(a.starts_with(&approval_prefix(&m, "scan")));
        // A plugin that adds `docker` (which turns the OS sandbox off) asks again.
        let mut docker = m.clone();
        if let Some(h) = docker.runtime.host.as_mut() {
            h.requires.push("docker".to_string());
        }
        assert_ne!(a, approval_signature(&docker, "scan", "tree-1"));
    }

    #[test]
    fn a_secret_saved_for_one_plugin_never_reaches_another() {
        let mut secrets = Secrets::default();
        secrets.0.insert(
            ("plugin-a".to_string(), "GITHUB_TOKEN".to_string()),
            "a-token".to_string(),
        );
        assert_eq!(
            secrets
                .for_plugin("plugin-a")
                .get("GITHUB_TOKEN")
                .map(String::as_str),
            Some("a-token")
        );
        assert!(secrets.for_plugin("plugin-b").is_empty());
        assert!(!format!("{secrets:?}").contains("a-token"));
        // Replacing plugin-a's install forgets what was saved for it.
        secrets.clear_plugin("plugin-a");
        assert!(secrets.for_plugin("plugin-a").is_empty());
    }

    #[test]
    fn tier1_proxy_required_runs_through_the_proxy_or_not_at_all() {
        let sb = SandboxBackend::MacOsSeatbelt;
        assert!(matches!(
            tier1_proxy("proxy_required", None, sb),
            Err(RunnerError::PolicyDenied(_))
        ));
        let proxy = tier1_proxy(
            "proxy_required",
            Some("http://127.0.0.1:8788".to_string()),
            sb,
        )
        .unwrap();
        assert_eq!(proxy.as_deref(), Some("http://127.0.0.1:8788"));
        assert_eq!(
            tier1_proxy("none", Some("http://127.0.0.1:8788".to_string()), sb).unwrap(),
            None
        );
        // A proxy off loopback cannot be enforced by the sandbox: refused, not silently cut off.
        assert!(matches!(
            tier1_proxy(
                "proxy_required",
                Some("http://0.0.0.0:8788".to_string()),
                sb
            ),
            Err(RunnerError::PolicyDenied(_))
        ));
        let dir = std::env::temp_dir();
        let m = fake_manifest();
        let limits = RunLimits {
            timeout_secs: 5,
            max_output_bytes: 1024,
        };
        let prof = tier1_profile(&m, &test_dirs(&dir), proxy, BTreeMap::new(), limits);
        assert_eq!(prof.proxy_url.as_deref(), Some("http://127.0.0.1:8788"));
        assert!(prof.proxy_only && prof.use_os_sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_a_tier1_job_stops_it() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let m = fake_manifest();
        let dir = std::env::temp_dir();
        let limits = RunLimits {
            timeout_secs: 60,
            max_output_bytes: 1024,
        };
        let prof = tier1_profile(&m, &test_dirs(&dir), None, BTreeMap::new(), limits);
        let (tx, rx) = tokio::sync::watch::channel(false);
        let started = std::time::Instant::now();
        let args = vec!["30".to_string()];
        let out = rt.block_on(async move {
            let run = run_sandboxed_command_streaming(
                "/bin/sleep",
                &args,
                &prof,
                Arc::new(|_, _: &str| {}),
                rx,
            );
            tokio::pin!(run);
            tokio::select! {
                res = &mut run => res,
                () = tokio::time::sleep(std::time::Duration::from_millis(300)) => {
                    let _ = tx.send(true);
                    run.await
                }
            }
        });
        assert!(
            matches!(out, Ok(StreamedOutcome::Cancelled { .. })),
            "{out:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// SecExec2 M1: a tier 1 tool with `network: none` is refused where no OS sandbox can
    /// enforce it, as for tier 3.
    #[test]
    fn tier1_network_none_needs_an_os_sandbox() {
        assert!(matches!(
            tier1_proxy("none", None, SandboxBackend::RestrictedSubprocess),
            Err(RunnerError::PolicyDenied(_))
        ));
        assert_eq!(
            tier1_proxy("none", None, SandboxBackend::LinuxBubblewrap).unwrap(),
            None
        );
    }

    fn test_dirs(dir: &Path) -> RunDirs {
        RunDirs {
            workspace: dir.to_path_buf(),
            plugin_dir: dir.join("plugins/fake"),
            source_dir: None,
            skill_dir: None,
            run_dir: dir.to_path_buf(),
        }
    }

    fn running_job(id: u64) -> (Job, tokio::sync::watch::Receiver<bool>, Arc<AtomicBool>) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let stopped = Arc::new(AtomicBool::new(false));
        let job = Job {
            id,
            plugin_name: "Fake".to_string(),
            action: "scan".to_string(),
            command: String::new(),
            run_rel: String::new(),
            started_ms: 0,
            ended_ms: None,
            status: JobStatus::Running,
            log: Arc::new(StdMutex::new(JobLog::default())),
            cancel: Some(tx),
            stopped: Arc::clone(&stopped),
            container: Some(format!("penta-fake-run-{id}")),
            outputs: Vec::new(),
            skipped: Vec::new(),
            ingest: IngestCounts::default(),
        };
        (job, rx, stopped)
    }

    /// SecExec2 N2: closing, quitting or switching cancels every job and then waits until each
    /// one's teardown (process group, `docker kill`) has finished, up to a limit.
    #[test]
    fn stopping_jobs_waits_for_their_teardown() {
        let mut plugins = Plugins::default();
        let (job, mut rx, stopped) = running_job(1);
        plugins.jobs.push(job);
        // The job's task: on cancel it takes 200 ms to stop (as a `docker kill` does).
        let task = std::thread::spawn(move || {
            while !*rx.borrow_and_update() {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            stopped.store(true, Ordering::Release);
        });
        let started = std::time::Instant::now();
        assert!(stop_running_jobs(&plugins, std::time::Duration::from_secs(5)).is_empty());
        assert!(started.elapsed() >= std::time::Duration::from_millis(200));
        task.join().unwrap();

        // A job that never stops does not hang the app past the limit.
        let mut stuck = Plugins::default();
        let (job, rx, _stopped) = running_job(2);
        stuck.jobs.push(job);
        // SecExec3 M4: what could not be stopped is reported, its container named.
        assert_eq!(
            stop_running_jobs(&stuck, std::time::Duration::from_millis(100)),
            vec!["Fake scan (container penta-fake-run-2)".to_string()]
        );
        assert!(*rx.borrow());
    }

    #[test]
    fn a_run_folder_that_never_ran_is_removed() {
        let dir = std::env::temp_dir().join(format!(
            "penta-ext-unused-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".penta-run"), b"").unwrap();
        discard_unused_run_dir(&dir);
        assert!(!dir.exists());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".penta-run"), b"").unwrap();
        std::fs::write(dir.join("out.json"), b"{}").unwrap();
        discard_unused_run_dir(&dir);
        assert!(dir.join("out.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fake_manifest() -> PluginManifest {
        let dir = std::env::temp_dir().join(format!(
            "penta-ext-fake-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plugin.yaml"), FAKE).unwrap();
        std::fs::write(
            dir.join("GUIDE.md"),
            "# Fake tool\nUsed by the tests only.\n",
        )
        .unwrap();
        let m = PluginManifest::load_from_dir(&dir).unwrap().0;
        let _ = std::fs::remove_dir_all(&dir);
        m
    }

    #[test]
    fn job_log_keeps_the_last_lines() {
        let mut log = JobLog::default();
        for i in 0..(LOG_LINES + 3) {
            log.push(i.to_string());
        }
        assert_eq!(log.lines.len(), LOG_LINES);
        assert_eq!(log.dropped, 3);
        assert_eq!(log.lines.front().map(String::as_str), Some("3"));
    }
}
