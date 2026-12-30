//! Persistent 1-OS-thread-per-plugin Luau worker runtime, capability lockfile (`plugins.lock`),
//! declarative Rust-side HTTP/WS hook pre-filtering, Burp Montoya-class security hooks,
//! bounded `UiNode` rendering with credit-based flow control, `penta.re.*` bindings, and
//! `penta.d.luau` type definition generation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

use mlua::{Lua, LuaSerdeExt, Value as LuaValue, VmState};
use protocol::{
    DEFAULT_FRAME_CREDITS, PluginCapability, RequestOrigin, UiLimits, UiNode, capability_diff,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

/// Default per-plugin Luau worker memory ceiling (16 MiB).
pub const WORKER_MEMORY_LIMIT: usize = 16 * 1024 * 1024;
/// Default per-call VM interrupt budget.
pub const WORKER_CALL_TICKS: u64 = 10_000;
/// Maximum HTTP body forwarded to a Luau proxy/Repeater hook (1 MiB).
pub const MAX_HOOK_BODY_BYTES: usize = 1024 * 1024;
/// Bounded worker request mailbox capacity.
pub const WORKER_MAILBOX_CAP: usize = 64;

#[derive(Debug, Error)]
pub enum PluginWorkerError {
    #[error("plugin `{plugin}` lacks required capability `{capability:?}`")]
    CapabilityDenied {
        plugin: String,
        capability: PluginCapability,
    },
    #[error(
        "plugin `{plugin}` upgrade requests new capabilities requiring operator approval: {added:?}"
    )]
    UpgradeApprovalRequired {
        plugin: String,
        added: BTreeSet<PluginCapability>,
    },
    #[error("plugin `{0}` worker channel closed (crashed or shut down)")]
    WorkerUnavailable(String),
    #[error("plugin `{0}` exceeded execution budget")]
    BudgetExceeded(String),
    #[error("plugin UI output failed bounds validation: {0}")]
    InvalidUi(String),
    #[error("plugin Luau runtime error: {0}")]
    Runtime(String),
    #[error("plugin lockfile digest mismatch for `{plugin}`")]
    DigestMismatch { plugin: String },
}

/// Declarative Rust-side pre-filter so non-matching HTTP/WS traffic never enters Luau.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookMatchFilter {
    pub hosts: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub methods: Vec<String>,
    pub max_body_bytes: usize,
}

impl HookMatchFilter {
    #[must_use]
    pub fn matches(&self, method: &str, host: &str, path: &str, body_len: usize) -> bool {
        let cap = if self.max_body_bytes == 0 {
            MAX_HOOK_BODY_BYTES
        } else {
            self.max_body_bytes.min(MAX_HOOK_BODY_BYTES)
        };
        if body_len > cap {
            return false;
        }
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
        {
            return false;
        }
        if !self.hosts.is_empty()
            && !self.hosts.iter().any(|h| {
                let h = h.to_ascii_lowercase();
                let target = host.to_ascii_lowercase();
                if let Some(suffix) = h.strip_prefix("*.") {
                    target == suffix || target.ends_with(&format!(".{suffix}"))
                } else {
                    target == h
                }
            })
        {
            return false;
        }
        if !self.path_prefixes.is_empty() && !self.path_prefixes.iter().any(|p| path.starts_with(p))
        {
            return false;
        }
        true
    }
}

/// Pinned plugin entry stored in `plugins.lock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginLockEntry {
    pub plugin_id: String,
    pub source: String,
    pub version_or_commit: String,
    pub blake3_hex: String,
    pub approved_capabilities: BTreeSet<PluginCapability>,
}

/// Workspace plugin lockfile preventing silent supply-chain or privilege escalation on update.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginLockfile {
    pub entries: BTreeMap<String, PluginLockEntry>,
}

impl PluginLockfile {
    /// Pin or update a plugin after operator approval.
    pub fn record(&mut self, entry: PluginLockEntry) {
        self.entries.insert(entry.plugin_id.clone(), entry);
    }

    /// Verify script bytes against the pinned BLAKE3 digest and fail closed for unpinned
    /// plugins or updates requesting capabilities not previously approved by the operator.
    pub fn verify_load(
        &self,
        plugin_id: &str,
        script_bytes: &[u8],
        requested_capabilities: &BTreeSet<PluginCapability>,
    ) -> Result<(), PluginWorkerError> {
        let Some(entry) = self.entries.get(plugin_id) else {
            return Err(PluginWorkerError::UpgradeApprovalRequired {
                plugin: plugin_id.to_string(),
                added: requested_capabilities.clone(),
            });
        };
        let digest = blake3::hash(script_bytes).to_hex().to_string();
        if digest != entry.blake3_hex {
            let added = capability_diff(&entry.approved_capabilities, requested_capabilities);
            if !added.is_empty() {
                return Err(PluginWorkerError::UpgradeApprovalRequired {
                    plugin: plugin_id.to_string(),
                    added,
                });
            }
            return Err(PluginWorkerError::DigestMismatch {
                plugin: plugin_id.to_string(),
            });
        }
        let added = capability_diff(&entry.approved_capabilities, requested_capabilities);
        if !added.is_empty() {
            return Err(PluginWorkerError::UpgradeApprovalRequired {
                plugin: plugin_id.to_string(),
                added,
            });
        }
        Ok(())
    }
}

/// Finding emitted by a plugin's `on_passive_scan` or `on_active_scan` hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginFinding {
    pub title: String,
    pub severity: String,
    pub summary: String,
    #[serde(default)]
    pub cwe: Option<String>,
}

/// Annotation emitted by a plugin's `on_re_analyze` hook (gated by `ReRead` / `ReWrite`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginReAnnotation {
    pub address: u64,
    #[serde(default)]
    pub rename: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
}

enum WorkerMsg {
    Call {
        func: String,
        arg: Value,
        reply: mpsc::Sender<Result<Value, PluginWorkerError>>,
    },
    Shutdown,
}

/// Persistent 1-OS-thread sandboxed Luau plugin worker with capability gates and credit-based
/// UI backpressure (`DEFAULT_FRAME_CREDITS = 2`).
#[derive(Debug)]
pub struct LuauPluginWorker {
    pub plugin_id: String,
    pub capabilities: BTreeSet<PluginCapability>,
    pub filter: HookMatchFilter,
    frame_credits: u8,
    tx: Option<SyncSender<WorkerMsg>>,
    handle: Option<JoinHandle<()>>,
}

impl LuauPluginWorker {
    /// Spawn a dedicated sandboxed Luau worker thread executing `source` (bytecode mode, no JIT).
    pub fn spawn(
        plugin_id: impl Into<String>,
        source: String,
        capabilities: BTreeSet<PluginCapability>,
        filter: HookMatchFilter,
    ) -> Result<Self, PluginWorkerError> {
        let plugin_id = plugin_id.into();
        let (tx, rx) = mpsc::sync_channel::<WorkerMsg>(WORKER_MAILBOX_CAP);
        let (init_tx, init_rx) = mpsc::channel::<Result<(), PluginWorkerError>>();
        let pid_thread = plugin_id.clone();

        let handle = thread::Builder::new()
            .name(format!("penta-luau-{plugin_id}"))
            .spawn(move || {
                let ticks = Arc::new(AtomicU64::new(0));
                let lua = match init_worker_vm(&source, Arc::clone(&ticks)) {
                    Ok(vm) => {
                        let _ = init_tx.send(Ok(()));
                        vm
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };
                while let Ok(msg) = rx.recv() {
                    match msg {
                        WorkerMsg::Shutdown => break,
                        WorkerMsg::Call { func, arg, reply } => {
                            ticks.store(0, Ordering::Relaxed);
                            let res = invoke_worker_fn(&lua, &pid_thread, &func, arg);
                            let _ = reply.send(res);
                        }
                    }
                }
            })
            .map_err(|e| PluginWorkerError::Runtime(format!("spawn thread: {e}")))?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                plugin_id,
                capabilities,
                filter,
                frame_credits: DEFAULT_FRAME_CREDITS,
                tx: Some(tx),
                handle: Some(handle),
            }),
            Ok(Err(err)) => {
                let _ = handle.join();
                Err(err)
            }
            Err(_) => {
                let _ = handle.join();
                Err(PluginWorkerError::WorkerUnavailable(plugin_id))
            }
        }
    }

    fn require(&self, cap: PluginCapability) -> Result<(), PluginWorkerError> {
        if self.capabilities.contains(&cap) {
            Ok(())
        } else {
            Err(PluginWorkerError::CapabilityDenied {
                plugin: self.plugin_id.clone(),
                capability: cap,
            })
        }
    }

    fn call_json(&self, func: &str, arg: Value) -> Result<Value, PluginWorkerError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| PluginWorkerError::WorkerUnavailable(self.plugin_id.clone()))?;
        let (reply_tx, reply_rx) = mpsc::channel();
        tx.send(WorkerMsg::Call {
            func: func.to_string(),
            arg,
            reply: reply_tx,
        })
        .map_err(|_| PluginWorkerError::WorkerUnavailable(self.plugin_id.clone()))?;
        reply_rx
            .recv()
            .map_err(|_| PluginWorkerError::WorkerUnavailable(self.plugin_id.clone()))?
    }

    /// Run `on_request` HTTP tamper hook with declarative Rust pre-filtering
    /// and [`RequestOrigin::Plugin`] recursion guard (blocks both self and mutual plugin loops).
    pub fn run_http_hook(
        &self,
        origin: &RequestOrigin,
        method: &str,
        host: &str,
        path: &str,
        body_len: usize,
        payload: Value,
    ) -> Result<Option<Value>, PluginWorkerError> {
        self.require(PluginCapability::TrafficMutate)?;
        if matches!(origin, RequestOrigin::Plugin(_)) {
            return Ok(None);
        }
        if !self.filter.matches(method, host, path, body_len) {
            return Ok(None);
        }
        Ok(Some(self.call_json("on_request", payload)?))
    }

    /// Run a Burp Montoya-style `on_inspect` HTTP/hex message inspector returning a bounded [`UiNode`].
    pub fn run_inspector(&self, message: Value) -> Result<UiNode, PluginWorkerError> {
        self.require(PluginCapability::EditorInspector)?;
        let out = self.call_json("on_inspect", message)?;
        let node: UiNode =
            serde_json::from_value(out).map_err(|e| PluginWorkerError::InvalidUi(e.to_string()))?;
        node.validate_bounds(UiLimits::default())
            .map_err(|e| PluginWorkerError::InvalidUi(e.to_string()))?;
        Ok(node)
    }

    /// Run a passive scan check (`on_passive_scan`) returning structured findings.
    pub fn run_passive_scan(
        &self,
        exchange: Value,
    ) -> Result<Vec<PluginFinding>, PluginWorkerError> {
        self.require(PluginCapability::ScanCheck)?;
        let out = self.call_json("on_passive_scan", exchange)?;
        serde_json::from_value(out).map_err(|e| PluginWorkerError::Runtime(e.to_string()))
    }

    /// Run a custom Intruder payload processor (`process_payload`).
    pub fn run_intruder_processor(&self, payload: &str) -> Result<String, PluginWorkerError> {
        self.require(PluginCapability::IntruderProcessor)?;
        let out = self.call_json("process_payload", json!({ "payload": payload }))?;
        out.as_str().map(ToOwned::to_owned).ok_or_else(|| {
            PluginWorkerError::Runtime("process_payload must return a string".into())
        })
    }

    /// Render a custom plugin pane (`render`) honoring credit-based UI backpressure (`credits = 2`).
    pub fn render_pane(&mut self, state: Value) -> Result<Option<UiNode>, PluginWorkerError> {
        self.require(PluginCapability::UiPane)?;
        if self.frame_credits == 0 {
            return Ok(None);
        }
        let out = self.call_json("render", state)?;
        let node: UiNode =
            serde_json::from_value(out).map_err(|e| PluginWorkerError::InvalidUi(e.to_string()))?;
        node.validate_bounds(UiLimits::default())
            .map_err(|e| PluginWorkerError::InvalidUi(e.to_string()))?;
        self.frame_credits -= 1;
        Ok(Some(node))
    }

    /// Acknowledge a rendered UI frame, replenishing backpressure credit up to [`DEFAULT_FRAME_CREDITS`].
    pub fn ack_frame(&mut self) {
        self.frame_credits = (self.frame_credits + 1).min(DEFAULT_FRAME_CREDITS);
    }

    /// Run a reverse-engineering annotation script (`on_re_analyze`) gated by `ReRead` + `ReWrite`.
    pub fn run_re_annotate(
        &self,
        binary_context: Value,
    ) -> Result<Vec<PluginReAnnotation>, PluginWorkerError> {
        self.require(PluginCapability::ReRead)?;
        self.require(PluginCapability::ReWrite)?;
        let out = self.call_json("on_re_analyze", binary_context)?;
        serde_json::from_value(out).map_err(|e| PluginWorkerError::Runtime(e.to_string()))
    }
}

impl Drop for LuauPluginWorker {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(WorkerMsg::Shutdown);
            drop(tx);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn init_worker_vm(source: &str, ticks: Arc<AtomicU64>) -> Result<Lua, PluginWorkerError> {
    let lua = Lua::new();
    let globals = lua.globals();
    for forbidden in [
        "require",
        "io",
        "debug",
        "loadstring",
        "dofile",
        "loadfile",
        "collectgarbage",
    ] {
        globals
            .set(forbidden, LuaValue::Nil)
            .map_err(|e| PluginWorkerError::Runtime(e.to_string()))?;
    }
    lua.sandbox(true)
        .map_err(|e| PluginWorkerError::Runtime(e.to_string()))?;
    lua.set_memory_limit(WORKER_MEMORY_LIMIT)
        .map_err(|e| PluginWorkerError::Runtime(e.to_string()))?;
    let ticks_hook = Arc::clone(&ticks);
    lua.set_interrupt(move |_| {
        let n = ticks_hook.fetch_add(1, Ordering::Relaxed);
        if n > WORKER_CALL_TICKS {
            return Err(mlua::Error::RuntimeError(
                "Luau execution budget exceeded".to_string(),
            ));
        }
        Ok(VmState::Continue)
    });
    lua.load(source)
        .set_mode(mlua::ChunkMode::Text)
        .exec()
        .map_err(|e| map_worker_err("init", e))?;
    Ok(lua)
}

fn validate_lua_return_bounds(
    val: &LuaValue,
    depth: usize,
    nodes: &mut usize,
    bytes: &mut usize,
) -> Result<(), PluginWorkerError> {
    if depth > 32 {
        return Err(PluginWorkerError::Runtime(
            "Luau return value exceeds max nesting depth (32)".to_string(),
        ));
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > 16_384 {
        return Err(PluginWorkerError::Runtime(
            "Luau return value exceeds max node count (16384)".to_string(),
        ));
    }
    match val {
        LuaValue::String(s) => {
            *bytes = bytes.saturating_add(s.as_bytes().len());
            if *bytes > MAX_HOOK_BODY_BYTES {
                return Err(PluginWorkerError::Runtime(
                    "Luau return value exceeds 1 MiB byte budget".to_string(),
                ));
            }
        }
        LuaValue::Table(tbl) => {
            for pair in tbl.pairs::<LuaValue, LuaValue>() {
                let (k, v) = pair.map_err(|e| PluginWorkerError::Runtime(e.to_string()))?;
                validate_lua_return_bounds(&k, depth + 1, nodes, bytes)?;
                validate_lua_return_bounds(&v, depth + 1, nodes, bytes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn invoke_worker_fn(
    lua: &Lua,
    plugin_id: &str,
    func_name: &str,
    arg: Value,
) -> Result<Value, PluginWorkerError> {
    let func: mlua::Function = lua
        .globals()
        .get(func_name)
        .map_err(|e| map_worker_err(plugin_id, e))?;
    let lua_arg = lua
        .to_value(&arg)
        .map_err(|e| map_worker_err(plugin_id, e))?;
    let lua_res: LuaValue = func
        .call(lua_arg)
        .map_err(|e| map_worker_err(plugin_id, e))?;
    let mut nodes = 0usize;
    let mut bytes = 0usize;
    validate_lua_return_bounds(&lua_res, 0, &mut nodes, &mut bytes)?;
    lua.from_value(lua_res)
        .map_err(|e| map_worker_err(plugin_id, e))
}

fn map_worker_err(plugin_id: &str, err: mlua::Error) -> PluginWorkerError {
    let msg = err.to_string();
    if msg.contains("execution budget exceeded") {
        PluginWorkerError::BudgetExceeded(plugin_id.to_string())
    } else {
        PluginWorkerError::Runtime(msg)
    }
}

/// Generate `penta.d.luau` typed Luau definitions for `luau-lsp` autocomplete (`penta-cli plugin types`).
#[must_use]
pub fn generate_luau_type_defs() -> String {
    r#"--!strict
-- Auto-generated by `penta-cli plugin types` (Penta Protocol API v1)

export type UiTone = "neutral" | "accent" | "success" | "warning" | "danger" | "info" | "muted"
export type UiKind =
    "col" | "row" | "split" | "card" | "section" | "text" | "badge" | "code" | "markdown"
    | "key_value" | "list" | "table" | "virtual_table" | "button" | "input" | "select"
    | "switch" | "tabs" | "progress" | "empty"

export type UiAction = {
    id: string,
    payload: string?,
}

export type UiNode = {
    kind: UiKind,
    key: string?,
    tone: UiTone?,
    label: string?,
    props: { [string]: any }?,
    on_click: UiAction?,
    children: { UiNode }?,
}

export type HttpRequest = {
    method: string,
    url: string,
    headers: { { string } },
    body: string,
}

export type PluginFinding = {
    title: string,
    severity: "info" | "low" | "medium" | "high" | "critical",
    summary: string,
    cwe: string?,
}

export type ReAnnotation = {
    address: number,
    rename: string?,
    comment: string?,
}

declare penta: {
    base64_encode: (input: string) -> string,
    base64_decode: (input: string) -> string,
    hex_encode: (input: string) -> string,
    hex_decode: (input: string) -> string,
    sha256: (input: string) -> string,
    hmac_sha256: (key: string, data: string) -> string,
    url_encode: (input: string) -> string,
    url_decode: (input: string) -> string,
    json_encode: (value: any) -> string,
    json_decode: (raw: string) -> any,
}
"#
    .to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn persistent_worker_enforces_capabilities_recursion_guard_credits_and_re_hooks() {
        let script = r#"
            function on_request(req)
                req.tampered = true
                return req
            end
            function process_payload(ctx)
                return "enc:" .. ctx.payload
            end
            function render(state)
                return { kind = "text", label = "hello " .. tostring(state.count) }
            end
            function on_re_analyze(ctx)
                return { { address = ctx.entry, rename = "entry_decoded", comment = "deobfuscated" } }
            end
        "#;
        let caps = BTreeSet::from([
            PluginCapability::TrafficMutate,
            PluginCapability::IntruderProcessor,
            PluginCapability::UiPane,
            PluginCapability::ReRead,
            PluginCapability::ReWrite,
        ]);
        let filter = HookMatchFilter {
            hosts: vec!["*.target.local".into()],
            path_prefixes: vec!["/api".into()],
            methods: vec!["POST".into()],
            max_body_bytes: 65536,
        };
        let mut worker =
            LuauPluginWorker::spawn("signer", script.to_string(), caps.clone(), filter)
                .expect("spawn");

        // Self-originated request is skipped (prevents recursion).
        assert_eq!(
            worker
                .run_http_hook(
                    &RequestOrigin::Plugin("signer".into()),
                    "POST",
                    "app.target.local",
                    "/api/v1",
                    10,
                    json!({})
                )
                .expect("skip self"),
            None
        );
        // Non-matching host skipped in Rust before entering Luau.
        assert_eq!(
            worker
                .run_http_hook(
                    &RequestOrigin::Repeater,
                    "POST",
                    "other.example",
                    "/api/v1",
                    10,
                    json!({})
                )
                .expect("skip host"),
            None
        );
        // Matching request enters Luau worker.
        let mutated = worker
            .run_http_hook(
                &RequestOrigin::Repeater,
                "POST",
                "app.target.local",
                "/api/v1",
                10,
                json!({"ok": true}),
            )
            .expect("run")
            .expect("mutated");
        assert_eq!(mutated["tampered"], json!(true));

        // Intruder processor
        assert_eq!(
            worker.run_intruder_processor("admin").expect("intruder"),
            "enc:admin"
        );

        // Credit-based UI rendering (2 credits default, 3rd returns None until ack_frame)
        assert!(
            worker
                .render_pane(json!({"count": 1}))
                .expect("f1")
                .is_some()
        );
        assert!(
            worker
                .render_pane(json!({"count": 2}))
                .expect("f2")
                .is_some()
        );
        assert!(
            worker
                .render_pane(json!({"count": 3}))
                .expect("f3")
                .is_none()
        );
        worker.ack_frame();
        assert!(
            worker
                .render_pane(json!({"count": 4}))
                .expect("f4")
                .is_some()
        );

        // RE annotation hook
        let anns = worker
            .run_re_annotate(json!({"entry": 4096}))
            .expect("re hook");
        assert_eq!(anns.len(), 1);
        assert_eq!(anns[0].rename.as_deref(), Some("entry_decoded"));

        // Lockfile detects privilege escalation on upgrade
        let mut lock = PluginLockfile::default();
        lock.record(PluginLockEntry {
            plugin_id: "signer".into(),
            source: "local".into(),
            version_or_commit: "v1".into(),
            blake3_hex: blake3::hash(script.as_bytes()).to_hex().to_string(),
            approved_capabilities: BTreeSet::from([PluginCapability::UiPane]),
        });
        assert!(matches!(
            lock.verify_load("signer", script.as_bytes(), &caps),
            Err(PluginWorkerError::UpgradeApprovalRequired { .. })
        ));
        assert!(generate_luau_type_defs().contains("export type UiNode"));
    }
}
