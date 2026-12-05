//! Sandboxed Luau (`mlua`) VM for hot-reloadable output parsers, HTTP tamper hooks, and Mentor helpers.
//!
//! Zero filesystem, network, or OS access; bounded memory (8 MiB), bounded VM instruction quota,
//! and a pure-Rust `penta.*` crypto/encoding stdlib (`base64`, `hex`, `sha256`, `hmac_sha256`,
//! `url_encode`, `url_decode`, `json_encode`, `json_decode`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use mlua::{Lua, LuaSerdeExt, Value as LuaValue, VmState};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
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

fn new_sandboxed_lua() -> Result<Lua, LuauError> {
    let lua = Lua::new();
    register_penta_stdlib(&lua)?;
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
    Ok(lua)
}

fn register_penta_stdlib(lua: &Lua) -> Result<(), mlua::Error> {
    let tbl = lua.create_table()?;

    tbl.set(
        "base64_encode",
        lua.create_function(|_, input: String| Ok(BASE64_STD.encode(input.as_bytes())))?,
    )?;
    tbl.set(
        "base64_decode",
        lua.create_function(|_, input: String| {
            let bytes = BASE64_STD
                .decode(input.trim())
                .map_err(|e| mlua::Error::RuntimeError(format!("base64 decode error: {e}")))?;
            Ok(String::from_utf8_lossy(&bytes).to_string())
        })?,
    )?;
    tbl.set(
        "hex_encode",
        lua.create_function(|_, input: String| Ok(hex::encode(input.as_bytes())))?,
    )?;
    tbl.set(
        "hex_decode",
        lua.create_function(|_, input: String| {
            let bytes = hex::decode(input.trim())
                .map_err(|e| mlua::Error::RuntimeError(format!("hex decode error: {e}")))?;
            Ok(String::from_utf8_lossy(&bytes).to_string())
        })?,
    )?;
    tbl.set(
        "sha256",
        lua.create_function(|_, input: String| {
            let mut hasher = Sha256::new();
            hasher.update(input.as_bytes());
            Ok(hex::encode(hasher.finalize()))
        })?,
    )?;
    tbl.set(
        "hmac_sha256",
        lua.create_function(|_, (key, msg): (String, String)| {
            Ok(hex::encode(hmac_sha256_bytes(
                key.as_bytes(),
                msg.as_bytes(),
            )))
        })?,
    )?;
    tbl.set(
        "url_encode",
        lua.create_function(|_, input: String| Ok(percent_encode(&input)))?,
    )?;
    tbl.set(
        "url_decode",
        lua.create_function(|_, input: String| Ok(percent_decode(&input)))?,
    )?;
    tbl.set(
        "json_encode",
        lua.create_function(|lua_ctx, val: LuaValue| {
            let j: JsonValue = lua_ctx.from_value(val)?;
            serde_json::to_string(&j)
                .map_err(|e| mlua::Error::RuntimeError(format!("json encode error: {e}")))
        })?,
    )?;
    tbl.set(
        "json_decode",
        lua.create_function(|lua_ctx, input: String| {
            let j: JsonValue = serde_json::from_str(&input)
                .map_err(|e| mlua::Error::RuntimeError(format!("json decode error: {e}")))?;
            lua_ctx.to_value(&j)
        })?,
    )?;

    lua.globals().set("penta", tbl)?;
    Ok(())
}

fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0_u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        let digest = h.finalize();
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let final_hash = outer.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&final_hash);
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Run a sandboxed Luau parser script exposing `parse(input)` against raw tool output.
pub fn run_sandboxed_parser(script: &str, raw_input: &str) -> Result<JsonValue, LuauError> {
    let lua = new_sandboxed_lua()?;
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
    let lua = new_sandboxed_lua()?;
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
    fn luau_http_hook_mutates_headers_and_body_with_crypto_stdlib()
    -> Result<(), Box<dyn std::error::Error>> {
        let script = r#"
function on_request(req)
  local sig = penta.hmac_sha256("lab-secret", req.body)
  req.headers["X-Penta-Sig"] = sig
  req.headers["X-Penta-B64"] = penta.base64_encode("ok")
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
        assert_eq!(out["headers"]["X-Penta-B64"], "b2s=");
        assert_eq!(
            out["headers"]["X-Penta-Sig"].as_str().map(str::len),
            Some(64)
        );
        assert_eq!(out["body"], "{\"role\":\"auditor\"}");
        Ok(())
    }
}
