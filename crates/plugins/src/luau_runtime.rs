//! Persistent 1-OS-thread-per-plugin Luau worker: panes returning a bounded
//! `UiNode` with credit-based flow control, behind capability gates.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

use mlua::{Lua, LuaSerdeExt, Value as LuaValue, VmState};
use protocol::{DEFAULT_FRAME_CREDITS, PluginCapability, UiLimits, UiNode};
use serde_json::Value;
use thiserror::Error;

use crate::luau::{load_script, sandboxed_lua};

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
    let lua = sandboxed_lua(WORKER_MEMORY_LIMIT, |_| Ok(()))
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
    load_script(&lua, source, "=plugin.luau")
        .and_then(|script| script.exec())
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_worker_gates_by_capability_has_the_helpers_and_waits_for_frames_to_be_acked() {
        let script = r#"
            function render(state)
                return { kind = "text", label = penta.hex_encode("A") .. tostring(state.count) }
            end
        "#;
        let mut worker =
            LuauPluginWorker::spawn("viewer", script.to_string(), BTreeSet::new()).expect("spawn");
        assert!(matches!(
            worker.render_pane(json!({ "count": 0 })),
            Err(PluginWorkerError::CapabilityDenied { .. })
        ));
        worker.capabilities.insert(PluginCapability::UiPane);

        // Two frames may be out; the third waits for an ack.
        let mut frame = |count| {
            worker
                .render_pane(json!({ "count": count }))
                .expect("render")
                .map(|node| node.label)
        };
        assert_eq!(frame(1), Some(Some("411".to_string())));
        assert!(frame(2).is_some());
        assert!(frame(3).is_none());
        worker.ack_frame();
        assert!(
            worker
                .render_pane(json!({ "count": 4 }))
                .expect("render")
                .is_some()
        );
    }
}
