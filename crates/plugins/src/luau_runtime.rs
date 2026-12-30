//! Persistent 1-OS-thread-per-plugin Luau worker: inspectors and panes returning a bounded
//! `UiNode` with credit-based flow control, behind capability gates; and the `penta.d.luau`
//! type definitions.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

use mlua::{Lua, LuaSerdeExt, Value as LuaValue, VmState};
use protocol::{DEFAULT_FRAME_CREDITS, PluginCapability, UiLimits, UiNode};
use serde_json::Value;
use thiserror::Error;

use crate::luau::register_penta_stdlib;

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
    #[error("plugin `{0}` worker channel closed (crashed or shut down)")]
    WorkerUnavailable(String),
    #[error("plugin `{0}` exceeded execution budget")]
    BudgetExceeded(String),
    #[error("plugin UI output failed bounds validation: {0}")]
    InvalidUi(String),
    #[error("plugin Luau runtime error: {0}")]
    Runtime(String),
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

    /// Run an `on_inspect` HTTP/hex message inspector returning a bounded [`UiNode`].
    pub fn run_inspector(&self, message: Value) -> Result<UiNode, PluginWorkerError> {
        self.require(PluginCapability::EditorInspector)?;
        let out = self.call_json("on_inspect", message)?;
        let node: UiNode =
            serde_json::from_value(out).map_err(|e| PluginWorkerError::InvalidUi(e.to_string()))?;
        node.validate_bounds(UiLimits::default())
            .map_err(|e| PluginWorkerError::InvalidUi(e.to_string()))?;
        Ok(node)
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
    register_penta_stdlib(&lua).map_err(|e| PluginWorkerError::Runtime(e.to_string()))?;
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

export type Header = { name: string, value: string }

export type Request = {
    method: string?,
    url: string,
    -- A map of name to value, or an ordered list, which may repeat a name.
    headers: { [string]: string } | { Header } | { { string } } | nil,
    body: string?,
}

export type Response = {
    id: number,
    status: number,
    headers: { Header },
    body: string,
    time_ms: number,
}

export type Finding = {
    title: string,
    severity: "info" | "low" | "medium" | "high" | "critical",
    cwe: string,
    summary: string,
    evidence: { number },
    parameter: string?,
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

    -- The rest exists only while a person runs a script (`run(msg)`), never in a traffic
    -- hook, an output parser, an inspector or a pane.

    -- Send one request, recorded in History, under the workspace's scope and traffic
    -- settings. Redirects are not followed. `nil` and a reason when it was refused or failed.
    send: (request: Request) -> (Response?, string?),
    -- Record a candidate finding on History ids; returns its id.
    finding: (report: Finding) -> string,
    -- Show a line to the person. `print` does the same.
    log: (...any) -> (),
    -- Wait, at most 60000 ms at a time.
    sleep: (ms: number) -> (),
}
"#
    .to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_worker_gates_by_capability_has_the_helpers_and_waits_for_frames_to_be_acked() {
        let script = r#"
            function on_inspect(msg)
                return { kind = "text", label = penta.hex_encode(msg.bytes) }
            end
            function render(state)
                return { kind = "text", label = "hello " .. tostring(state.count) }
            end
        "#;
        let mut worker = LuauPluginWorker::spawn(
            "viewer",
            script.to_string(),
            BTreeSet::from([PluginCapability::UiPane]),
        )
        .expect("spawn");
        assert!(matches!(
            worker.run_inspector(json!({ "bytes": "A" })),
            Err(PluginWorkerError::CapabilityDenied { .. })
        ));
        worker
            .capabilities
            .insert(PluginCapability::EditorInspector);
        let node = worker
            .run_inspector(json!({ "bytes": "A" }))
            .expect("inspect");
        assert_eq!(node.label.as_deref(), Some("41"));

        // Two frames may be out; the third waits for an ack.
        let mut frame = |count| {
            worker
                .render_pane(json!({ "count": count }))
                .expect("render")
                .is_some()
        };
        assert_eq!([frame(1), frame(2), frame(3)], [true, true, false]);
        worker.ack_frame();
        assert!(
            worker
                .render_pane(json!({ "count": 4 }))
                .expect("render")
                .is_some()
        );
    }
}
