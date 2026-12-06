//! Sandboxed Luau (`mlua`) VM for hot-reloadable output parsers, traffic highlighters, and Mentor helpers.
//!
//! Zero filesystem, network, or OS access; bounded memory (8 MiB) and bounded VM instruction quota.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mlua::{Lua, LuaSerdeExt, Value as LuaValue, VmState};
use serde_json::Value as JsonValue;
use thiserror::Error;

const DEFAULT_LUAU_MEMORY_LIMIT: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_INTERRUPT_TICKS: u64 = 5_000;

#[derive(Debug, Error)]
pub enum LuauError {
    #[error("Luau runtime error: {0}")]
    Runtime(#[from] mlua::Error),
    #[error("Luau script exceeded execution budget")]
    BudgetExceeded,
}

/// Run a sandboxed Luau parser script exposing `parse(input)` against raw tool output.
///
/// The script runs with `lua.sandbox(true)`, 8 MiB memory ceiling, and a hard tick budget
/// to neutralize infinite loops or OOM payloads.
pub fn run_sandboxed_parser(script: &str, raw_input: &str) -> Result<JsonValue, LuauError> {
    let lua = Lua::new();
    lua.sandbox(true)?;
    lua.set_memory_limit(DEFAULT_LUAU_MEMORY_LIMIT)?;

    let ticks = Arc::new(AtomicU64::new(0));
    let ticks_hook = Arc::clone(&ticks);
    lua.set_interrupt(move |_| {
        let count = ticks_hook.fetch_add(1, Ordering::Relaxed);
        if count > DEFAULT_MAX_INTERRUPT_TICKS {
            return Err(mlua::Error::RuntimeError(
                "Luau execution budget exceeded".to_string(),
            ));
        }
        Ok(VmState::Continue)
    });

    lua.load(script).set_name("parser.luau").exec()?;
    let parse_fn: mlua::Function = lua.globals().get("parse")?;
    let result: LuaValue = parse_fn.call(raw_input).map_err(|err| {
        if err.to_string().contains("execution budget exceeded") {
            LuauError::BudgetExceeded
        } else {
            LuauError::Runtime(err)
        }
    })?;
    let json: JsonValue = lua.from_value(result)?;
    Ok(json)
}

/// Execute a sandboxed Luau HTTP rewrite hook (`on_request(msg)` or `on_response(msg)`).
/// Receives `{ method, path, headers, body }` and returns the modified message JSON.
pub fn run_luau_http_hook(
    script: &str,
    fn_name: &str,
    payload: &JsonValue,
) -> Result<JsonValue, LuauError> {
    let lua = Lua::new();
    lua.sandbox(true)?;
    lua.set_memory_limit(DEFAULT_LUAU_MEMORY_LIMIT)?;

    let ticks = Arc::new(AtomicU64::new(0));
    let ticks_hook = Arc::clone(&ticks);
    lua.set_interrupt(move |_| {
        let count = ticks_hook.fetch_add(1, Ordering::Relaxed);
        if count > DEFAULT_MAX_INTERRUPT_TICKS {
            return Err(mlua::Error::RuntimeError(
                "Luau execution budget exceeded".to_string(),
            ));
        }
        Ok(VmState::Continue)
    });

    lua.load(script).set_name("rewrite_hook.luau").exec()?;
    let hook_fn: mlua::Function = lua.globals().get(fn_name)?;
    let arg = lua.to_value(payload)?;
    let result: LuaValue = hook_fn.call(arg).map_err(|err| {
        if err.to_string().contains("execution budget exceeded") {
            LuauError::BudgetExceeded
        } else {
            LuauError::Runtime(err)
        }
    })?;
    let out: JsonValue = lua.from_value(result)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn luau_http_hook_mutates_headers_and_body_safely() -> Result<(), Box<dyn std::error::Error>> {
        let script = r#"
function on_request(req)
  req.headers["X-Penta-Hook"] = "signed-v1"
  req.body = string.gsub(req.body, "guest", "auditor")
  return req
end
"#;
        let input = json!({
            "method": "POST",
            "path": "/api/profile",
            "headers": { "Content-Type": "application/json" },
            "body": "{\"role\":\"guest\"}"
        });
        let out = run_luau_http_hook(script, "on_request", &input)?;
        assert_eq!(out["headers"]["X-Penta-Hook"], "signed-v1");
        assert_eq!(out["body"], "{\"role\":\"auditor\"}");
        Ok(())
    }
}
