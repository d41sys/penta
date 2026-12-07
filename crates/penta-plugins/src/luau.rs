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
/// Maximum input byte length accepted by any `penta.*` Rust stdlib helper (512 KiB).
pub const MAX_STDLIB_INPUT_BYTES: usize = 512 * 1024;
/// Maximum output byte length produced by any `penta.*` Rust stdlib helper (1 MiB).
pub const MAX_STDLIB_OUTPUT_BYTES: usize = 1024 * 1024;
/// Maximum JSON / Lua table nesting depth accepted by `penta.json_encode` / `penta.json_decode`.
pub const MAX_JSON_DEPTH: usize = 32;
/// Maximum total JSON / Lua table nodes traversed by `penta.json_encode` / `penta.json_decode`.
const MAX_JSON_NODES: usize = 16_384;

#[derive(Debug, Error)]
pub enum LuauError {
    #[error("Luau runtime error: {0}")]
    Runtime(#[from] mlua::Error),
    #[error("Luau script exceeded execution budget")]
    BudgetExceeded,
}

fn map_luau_err(err: mlua::Error) -> LuauError {
    if err.to_string().contains("execution budget exceeded") {
        LuauError::BudgetExceeded
    } else {
        LuauError::Runtime(err)
    }
}

fn new_sandboxed_lua() -> Result<Lua, LuauError> {
    let lua = Lua::new();
    // Explicitly remove dangerous globals before freezing `_G` with `lua.sandbox(true)`.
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
        globals.set(forbidden, LuaValue::Nil)?;
    }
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

fn check_input_len(op: &str, bytes: &[u8]) -> Result<(), mlua::Error> {
    if bytes.len() > MAX_STDLIB_INPUT_BYTES {
        return Err(mlua::Error::RuntimeError(format!(
            "penta.{op} input length {} exceeds limit of {MAX_STDLIB_INPUT_BYTES} bytes",
            bytes.len()
        )));
    }
    Ok(())
}

fn check_output_len(op: &str, len: usize) -> Result<(), mlua::Error> {
    if len > MAX_STDLIB_OUTPUT_BYTES {
        return Err(mlua::Error::RuntimeError(format!(
            "penta.{op} output length {len} exceeds limit of {MAX_STDLIB_OUTPUT_BYTES} bytes"
        )));
    }
    Ok(())
}

fn validate_lua_value_bounds(
    val: &LuaValue,
    depth: usize,
    nodes: &mut usize,
) -> Result<(), mlua::Error> {
    if depth > MAX_JSON_DEPTH {
        return Err(mlua::Error::RuntimeError(format!(
            "penta.json_encode nesting depth exceeds limit of {MAX_JSON_DEPTH}"
        )));
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_JSON_NODES {
        return Err(mlua::Error::RuntimeError(format!(
            "penta.json_encode node count exceeds limit of {MAX_JSON_NODES}"
        )));
    }
    match val {
        LuaValue::String(s) => check_input_len("json_encode", &s.as_bytes()),
        LuaValue::Table(tbl) => {
            for pair in tbl.pairs::<LuaValue, LuaValue>() {
                let (k, v) = pair?;
                validate_lua_value_bounds(&k, depth + 1, nodes)?;
                validate_lua_value_bounds(&v, depth + 1, nodes)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_json_value_bounds(
    val: &JsonValue,
    depth: usize,
    nodes: &mut usize,
) -> Result<(), mlua::Error> {
    if depth > MAX_JSON_DEPTH {
        return Err(mlua::Error::RuntimeError(format!(
            "penta.json_decode nesting depth exceeds limit of {MAX_JSON_DEPTH}"
        )));
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_JSON_NODES {
        return Err(mlua::Error::RuntimeError(format!(
            "penta.json_decode node count exceeds limit of {MAX_JSON_NODES}"
        )));
    }
    match val {
        JsonValue::Array(items) => {
            for item in items {
                validate_json_value_bounds(item, depth + 1, nodes)?;
            }
            Ok(())
        }
        JsonValue::Object(map) => {
            for (_, v) in map {
                validate_json_value_bounds(v, depth + 1, nodes)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn register_penta_stdlib(lua: &Lua) -> Result<(), mlua::Error> {
    let tbl = lua.create_table()?;

    tbl.set(
        "base64_encode",
        lua.create_function(|_, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("base64_encode", &raw)?;
            let encoded = BASE64_STD.encode(&*raw);
            check_output_len("base64_encode", encoded.len())?;
            Ok(encoded)
        })?,
    )?;
    tbl.set(
        "base64_decode",
        lua.create_function(|_, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("base64_decode", &raw)?;
            let text = std::str::from_utf8(&raw)
                .map_err(|e| mlua::Error::RuntimeError(format!("base64 UTF-8 error: {e}")))?;
            let bytes = BASE64_STD
                .decode(text.trim())
                .map_err(|e| mlua::Error::RuntimeError(format!("base64 decode error: {e}")))?;
            check_output_len("base64_decode", bytes.len())?;
            Ok(String::from_utf8_lossy(&bytes).to_string())
        })?,
    )?;
    tbl.set(
        "hex_encode",
        lua.create_function(|_, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("hex_encode", &raw)?;
            check_output_len("hex_encode", raw.len().saturating_mul(2))?;
            Ok(hex::encode(&*raw))
        })?,
    )?;
    tbl.set(
        "hex_decode",
        lua.create_function(|_, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("hex_decode", &raw)?;
            let text = std::str::from_utf8(&raw)
                .map_err(|e| mlua::Error::RuntimeError(format!("hex UTF-8 error: {e}")))?;
            let bytes = hex::decode(text.trim())
                .map_err(|e| mlua::Error::RuntimeError(format!("hex decode error: {e}")))?;
            check_output_len("hex_decode", bytes.len())?;
            Ok(String::from_utf8_lossy(&bytes).to_string())
        })?,
    )?;
    tbl.set(
        "sha256",
        lua.create_function(|_, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("sha256", &raw)?;
            let mut hasher = Sha256::new();
            hasher.update(&*raw);
            Ok(hex::encode(hasher.finalize()))
        })?,
    )?;
    tbl.set(
        "hmac_sha256",
        lua.create_function(|_, (key, msg): (mlua::String, mlua::String)| {
            let key_bytes = key.as_bytes();
            let msg_bytes = msg.as_bytes();
            check_input_len("hmac_sha256", &key_bytes)?;
            check_input_len("hmac_sha256", &msg_bytes)?;
            Ok(hex::encode(hmac_sha256_bytes(&key_bytes, &msg_bytes)))
        })?,
    )?;
    tbl.set(
        "url_encode",
        lua.create_function(|_, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("url_encode", &raw)?;
            percent_encode_bounded(&raw)
        })?,
    )?;
    tbl.set(
        "url_decode",
        lua.create_function(|_, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("url_decode", &raw)?;
            let decoded = percent_decode(&raw);
            check_output_len("url_decode", decoded.len())?;
            Ok(decoded)
        })?,
    )?;
    tbl.set(
        "json_encode",
        lua.create_function(|lua_ctx, val: LuaValue| {
            let mut nodes = 0;
            validate_lua_value_bounds(&val, 0, &mut nodes)?;
            let j: JsonValue = lua_ctx.from_value(val)?;
            let encoded = serde_json::to_string(&j)
                .map_err(|e| mlua::Error::RuntimeError(format!("json encode error: {e}")))?;
            check_output_len("json_encode", encoded.len())?;
            Ok(encoded)
        })?,
    )?;
    tbl.set(
        "json_decode",
        lua.create_function(|lua_ctx, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("json_decode", &raw)?;
            let text = std::str::from_utf8(&raw)
                .map_err(|e| mlua::Error::RuntimeError(format!("json UTF-8 error: {e}")))?;
            let j: JsonValue = serde_json::from_str(text)
                .map_err(|e| mlua::Error::RuntimeError(format!("json decode error: {e}")))?;
            let mut nodes = 0;
            validate_json_value_bounds(&j, 0, &mut nodes)?;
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

fn percent_encode_bounded(input: &[u8]) -> Result<String, mlua::Error> {
    let mut out = String::with_capacity(input.len().min(MAX_STDLIB_OUTPUT_BYTES));
    for &b in input {
        let added = if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            1
        } else {
            3
        };
        check_output_len("url_encode", out.len().saturating_add(added))?;
        if added == 1 {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(out)
}

fn percent_decode(bytes: &[u8]) -> String {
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
    lua.load(script)
        .set_name("parser.luau")
        .exec()
        .map_err(map_luau_err)?;
    let parse_fn: mlua::Function = lua.globals().get("parse")?;
    let result: LuaValue = parse_fn.call(raw_input).map_err(map_luau_err)?;
    let mut nodes = 0;
    validate_lua_value_bounds(&result, 0, &mut nodes)?;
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
    lua.load(script)
        .set_name("rewrite_hook.luau")
        .exec()
        .map_err(map_luau_err)?;
    let hook_fn: mlua::Function = lua.globals().get(fn_name)?;
    let arg = lua.to_value(payload)?;
    let result: LuaValue = hook_fn.call(arg).map_err(map_luau_err)?;
    let mut nodes = 0;
    validate_lua_value_bounds(&result, 0, &mut nodes)?;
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

    #[test]
    fn luau_maps_top_level_budget_and_enforces_stdlib_depth_and_output_caps() {
        assert!(matches!(
            run_sandboxed_parser("while true do end function parse(x) return x end", "a"),
            Err(LuauError::BudgetExceeded)
        ));
        assert!(matches!(
            run_luau_http_hook(
                "while true do end function on_request(r) return r end",
                "on_request",
                &json!({})
            ),
            Err(LuauError::BudgetExceeded)
        ));
        // Output expansion cap: 400 KiB of '!' is under 512 KiB input cap, but url_encode expands 3x to 1.2 MiB (> 1 MiB output cap)
        assert!(
            run_sandboxed_parser(
                "function parse(x) return penta.url_encode(string.rep('!', 400 * 1024)) end",
                "a"
            )
            .is_err()
        );
        // Excessive JSON nesting depth blocked
        assert!(
            run_sandboxed_parser(
                "function parse(x) return penta.json_decode(string.rep('[', 64) .. string.rep(']', 64)) end",
                "a"
            )
            .is_err()
        );
    }
}
