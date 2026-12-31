//! Sandboxed Luau (`mlua`) VM for hot-reloadable output parsers, HTTP tamper hooks, and Mentor helpers.
//!
//! Zero filesystem, network, or OS access; bounded memory (8 MiB), bounded VM instruction quota,
//! and a pure-Rust `penta.*` crypto/encoding stdlib (`base64`, `hex`, `sha256`, `hmac_sha256`,
//! `url_encode`, `url_decode`, `json_encode`, `json_decode`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use domain::HeaderList;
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
/// The most text one value copied out of the VM holds.
const MAX_JSON_TEXT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum LuauError {
    #[error("Luau runtime error: {0}")]
    Runtime(#[from] mlua::Error),
    #[error("Luau script exceeded execution budget")]
    BudgetExceeded,
    #[error("Luau script does not define function `{0}`")]
    MissingFunction(String),
}

fn map_luau_err(err: mlua::Error) -> LuauError {
    if err.to_string().contains("execution budget exceeded") {
        LuauError::BudgetExceeded
    } else {
        LuauError::Runtime(err)
    }
}

fn new_sandboxed_lua() -> Result<Lua, LuauError> {
    new_sandboxed_lua_until(None)
}

/// [`new_sandboxed_lua`], with a time of day the script also has to be done by.
fn new_sandboxed_lua_until(deadline: Option<std::time::Instant>) -> Result<Lua, LuauError> {
    let lua = sandboxed_lua(DEFAULT_LUAU_MEMORY_LIMIT, |_| Ok(()))?;
    let ticks = Arc::new(AtomicU64::new(0));
    let ticks_hook = Arc::clone(&ticks);
    lua.set_interrupt(move |_| {
        let count = ticks_hook.fetch_add(1, Ordering::Relaxed);
        if count > DEFAULT_MAX_INTERRUPT_TICKS
            || deadline.is_some_and(|d| std::time::Instant::now() >= d)
        {
            return Err(mlua::Error::RuntimeError(
                "Luau execution budget exceeded".to_string(),
            ));
        }
        Ok(VmState::Continue)
    });
    Ok(lua)
}

/// A VM with the `penta` helpers, no way out and at most `memory` bytes. `add` puts more in
/// before the globals are frozen. The caller sets the interrupt that bounds its running time.
pub(crate) fn sandboxed_lua(
    memory: usize,
    add: impl FnOnce(&Lua) -> Result<(), mlua::Error>,
) -> Result<Lua, mlua::Error> {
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
    crate::luau_search::bound_plain_search(&lua)?;
    add(&lua)?;
    lua.sandbox(true)?;
    lua.set_memory_limit(memory)?;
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

/// Refuse `val`, called `what` in the error, when it is too deep or too large to copy out of
/// the VM. A string counts at each place that holds it: the copy has one for each.
pub(crate) fn validate_lua_value_bounds(what: &str, val: &LuaValue) -> Result<(), mlua::Error> {
    fn walk(
        what: &str,
        val: &LuaValue,
        depth: usize,
        nodes: &mut usize,
        bytes: &mut usize,
    ) -> Result<(), mlua::Error> {
        let over = |limit: &str, most: usize| {
            Err(mlua::Error::RuntimeError(format!(
                "{what} {limit} exceeds limit of {most}"
            )))
        };
        if depth > MAX_JSON_DEPTH {
            return over("nesting depth", MAX_JSON_DEPTH);
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > MAX_JSON_NODES {
            return over("node count", MAX_JSON_NODES);
        }
        match val {
            LuaValue::String(s) => {
                let len = s.as_bytes().len();
                *bytes = bytes.saturating_add(len);
                if len > MAX_STDLIB_INPUT_BYTES {
                    return over("string length in bytes", MAX_STDLIB_INPUT_BYTES);
                }
                if *bytes > MAX_JSON_TEXT_BYTES {
                    return over("text in bytes", MAX_JSON_TEXT_BYTES);
                }
            }
            LuaValue::Table(table) => {
                for pair in table.pairs::<LuaValue, LuaValue>() {
                    let (key, value) = pair?;
                    walk(what, &key, depth + 1, nodes, bytes)?;
                    walk(what, &value, depth + 1, nodes, bytes)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    walk(what, val, 0, &mut 0, &mut 0)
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

pub(crate) fn register_penta_stdlib(lua: &Lua) -> Result<(), mlua::Error> {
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
        "hex_encode",
        lua.create_function(|_, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("hex_encode", &raw)?;
            check_output_len("hex_encode", raw.len().saturating_mul(2))?;
            Ok(hex::encode(&*raw))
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
        "json_encode",
        lua.create_function(|lua_ctx, val: LuaValue| {
            validate_lua_value_bounds("penta.json_encode", &val)?;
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

    set_decoders(lua, &tbl, Decoded::Text)?;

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

fn percent_decode(bytes: &[u8]) -> Vec<u8> {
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
    out
}

/// What the decoding helpers give back.
#[derive(Clone, Copy)]
pub(crate) enum Decoded {
    /// Text, with what is not UTF-8 replaced: what a hook or a parser returns is read as text.
    Text,
    /// Exactly the bytes, which may be a body to send.
    Bytes,
}

/// Put `base64_decode`, `hex_decode` and `url_decode` into `tbl`.
pub(crate) fn set_decoders(lua: &Lua, tbl: &mlua::Table, give: Decoded) -> Result<(), mlua::Error> {
    let string = move |lua: &Lua, bytes: Vec<u8>| match give {
        Decoded::Text => lua.create_string(String::from_utf8_lossy(&bytes).as_bytes()),
        Decoded::Bytes => lua.create_string(bytes),
    };
    tbl.set(
        "base64_decode",
        lua.create_function(move |lua, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("base64_decode", &raw)?;
            let text = std::str::from_utf8(&raw)
                .map_err(|e| mlua::Error::RuntimeError(format!("base64 UTF-8 error: {e}")))?;
            let bytes = BASE64_STD
                .decode(text.trim())
                .map_err(|e| mlua::Error::RuntimeError(format!("base64 decode error: {e}")))?;
            check_output_len("base64_decode", bytes.len())?;
            string(lua, bytes)
        })?,
    )?;
    tbl.set(
        "hex_decode",
        lua.create_function(move |lua, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("hex_decode", &raw)?;
            let text = std::str::from_utf8(&raw)
                .map_err(|e| mlua::Error::RuntimeError(format!("hex UTF-8 error: {e}")))?;
            let bytes = hex::decode(text.trim())
                .map_err(|e| mlua::Error::RuntimeError(format!("hex decode error: {e}")))?;
            check_output_len("hex_decode", bytes.len())?;
            string(lua, bytes)
        })?,
    )?;
    tbl.set(
        "url_decode",
        lua.create_function(move |lua, input: mlua::String| {
            let raw = input.as_bytes();
            check_input_len("url_decode", &raw)?;
            let bytes = percent_decode(&raw);
            check_output_len("url_decode", bytes.len())?;
            string(lua, bytes)
        })?,
    )?;
    Ok(())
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
    validate_lua_value_bounds("the returned value's", &result)?;
    let json: JsonValue = lua.from_value(result)?;
    Ok(json)
}

/// Compile an HTTP rewrite hook and require each of `fn_names` (`on_request`, `on_response`)
/// to be a function, without running any of them against traffic.
pub fn validate_luau_http_hook(script: &str, fn_names: &[&str]) -> Result<(), LuauError> {
    let lua = new_sandboxed_lua()?;
    lua.load(script)
        .set_name("rewrite_hook.luau")
        .exec()
        .map_err(map_luau_err)?;
    for name in fn_names {
        if !matches!(lua.globals().get::<LuaValue>(*name)?, LuaValue::Function(_)) {
            return Err(LuauError::MissingFunction((*name).to_string()));
        }
    }
    Ok(())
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
    if let LuaValue::Table(msg) = &arg {
        attach_header_list(&lua, msg, payload.get("headers"))?;
        if let (Some(LuaValue::Table(resp)), Some(resp_json)) = (
            msg.get::<Option<LuaValue>>("response")?,
            payload.get("response"),
        ) {
            attach_header_list(&lua, &resp, resp_json.get("headers"))?;
        }
    }
    let result: LuaValue = hook_fn.call(arg).map_err(map_luau_err)?;
    validate_lua_value_bounds("the returned value's", &result)?;
    let mut out: JsonValue = lua.from_value(result)?;
    normalize_header_field(&mut out);
    if let Some(resp) = out.get_mut("response") {
        normalize_header_field(resp);
    }
    Ok(out)
}

/// The time one `on_view` has, loading its script included. It is looked at between
/// instructions, so one long call of a helper ends first.
const VIEW_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);

/// Execute a sandboxed `on_view(msg)`: `msg` is `payload` with `body` set to the message's
/// bytes. Returns the text it returned, `None` for nil.
pub(crate) fn run_luau_view_hook(
    script: &str,
    payload: &JsonValue,
    body: &[u8],
) -> Result<Option<String>, LuauError> {
    let deadline = std::time::Instant::now() + VIEW_DEADLINE;
    let lua = new_sandboxed_lua_until(Some(deadline))?;
    lua.load(script)
        .set_name("view_hook.luau")
        .exec()
        .map_err(map_luau_err)?;
    let hook_fn: mlua::Function = lua.globals().get("on_view")?;
    let msg = lua.create_table()?;
    if let Some(fields) = payload.as_object() {
        for (key, value) in fields {
            msg.raw_set(key.as_str(), lua.to_value(value)?)?;
        }
    }
    attach_header_list(&lua, &msg, payload.get("headers"))?;
    msg.raw_set("body", lua.create_string(body)?)?;
    match hook_fn.call(msg).map_err(map_luau_err)? {
        LuaValue::Nil => Ok(None),
        LuaValue::String(text) => Ok(Some(String::from_utf8_lossy(&text.as_bytes()).into_owned())),
        other => Err(mlua::Error::RuntimeError(format!(
            "on_view returns text or nil, not a {}",
            other.type_name()
        ))
        .into()),
    }
}

/// Replace `owner.headers` with the script view of a header list: an ordered array of
/// `{ name = ..., value = ... }` entries (wire order, repeats kept) whose metatable also answers
/// `headers["Host"]` with the first value of that name (case-insensitive). Assigning
/// `headers["X-Name"] = v` replaces the first line of that name and drops later repeats, or
/// appends a line; assigning `nil` removes every line of that name.
pub(crate) fn attach_header_list(
    lua: &Lua,
    owner: &mlua::Table,
    headers: Option<&JsonValue>,
) -> Result<(), LuauError> {
    let Some(headers) = headers else {
        return Ok(());
    };
    let list: HeaderList = serde_json::from_value(headers.clone()).unwrap_or_default();
    let table = lua.create_table()?;
    for (index, (name, value)) in list.iter().enumerate() {
        let entry = lua.create_table()?;
        entry.raw_set("name", name)?;
        entry.raw_set("value", value)?;
        table.raw_set(index + 1, entry)?;
    }
    let meta = lua.create_table()?;
    meta.raw_set(
        "__index",
        lua.create_function(|_, (table, key): (mlua::Table, LuaValue)| {
            let LuaValue::String(key) = key else {
                return Ok(LuaValue::Nil);
            };
            let key = key.to_str()?.to_string();
            for index in 1..=table.raw_len() {
                if let LuaValue::Table(entry) = table.raw_get::<LuaValue>(index)? {
                    let name: String = entry.raw_get("name")?;
                    if name.eq_ignore_ascii_case(&key) {
                        return entry.raw_get("value");
                    }
                }
            }
            Ok(LuaValue::Nil)
        })?,
    )?;
    meta.raw_set(
        "__newindex",
        lua.create_function(
            |lua, (table, key, value): (mlua::Table, LuaValue, LuaValue)| {
                let LuaValue::String(key) = key else {
                    return table.raw_set(key, value);
                };
                let key = key.to_str()?.to_string();
                let new_value = match &value {
                    LuaValue::Nil => None,
                    LuaValue::String(s) => Some(s.to_str()?.to_string()),
                    other => Some(other.to_string()?),
                };
                let mut kept: Vec<LuaValue> = Vec::new();
                let mut replaced = false;
                for index in 1..=table.raw_len() {
                    let item: LuaValue = table.raw_get(index)?;
                    if let LuaValue::Table(entry) = &item {
                        let name: String = entry.raw_get("name")?;
                        if name.eq_ignore_ascii_case(&key) {
                            if let (Some(v), false) = (&new_value, replaced) {
                                entry.raw_set("value", v.as_str())?;
                                replaced = true;
                                kept.push(item);
                            }
                            continue;
                        }
                    }
                    kept.push(item);
                }
                if let (Some(v), false) = (&new_value, replaced) {
                    let entry = lua.create_table()?;
                    entry.raw_set("name", key)?;
                    entry.raw_set("value", v.as_str())?;
                    kept.push(LuaValue::Table(entry));
                }
                let old_len = table.raw_len();
                for (index, item) in kept.iter().enumerate() {
                    table.raw_set(index + 1, item.clone())?;
                }
                for index in kept.len() + 1..=old_len {
                    table.raw_set(index, LuaValue::Nil)?;
                }
                Ok(())
            },
        )?,
    )?;
    table.set_metatable(Some(meta));
    owner.raw_set("headers", table)?;
    Ok(())
}

/// Return script headers in the wire form `[[name, value], ...]`. Entries may be
/// `{ name, value }` tables or `{ name, value }` arrays; a plain `{ Name = value }` map (old
/// scripts that build a new table) is accepted too.
fn normalize_header_field(owner: &mut JsonValue) {
    let Some(headers) = owner.get_mut("headers") else {
        return;
    };
    let list: HeaderList = match &*headers {
        JsonValue::Array(items) => items
            .iter()
            .filter_map(|item| match item {
                JsonValue::Object(entry) => Some((
                    entry.get("name")?.as_str()?.to_string(),
                    json_scalar_text(entry.get("value")?),
                )),
                JsonValue::Array(pair) => Some((
                    pair.first()?.as_str()?.to_string(),
                    json_scalar_text(pair.get(1)?),
                )),
                _ => None,
            })
            .collect(),
        JsonValue::Object(map) if map.is_empty() => HeaderList::new(),
        other => serde_json::from_value(other.clone()).unwrap_or_default(),
    };
    *headers = serde_json::to_value(&list).unwrap_or(JsonValue::Array(Vec::new()));
}

fn json_scalar_text(value: &JsonValue) -> String {
    match value {
        JsonValue::String(s) => s.clone(),
        other => other.to_string(),
    }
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
            "headers": [["Content-Type", "application/json"]],
            "body": "{\"role\":\"guest\"}"
        });
        let out = run_luau_http_hook(script, "on_request", &input)?;
        let headers = HeaderList::from_json(&out["headers"].to_string())?;
        assert_eq!(headers.get("X-Penta-B64"), Some("b2s="));
        assert_eq!(headers.get("X-Penta-Sig").map(str::len), Some(64));
        assert_eq!(out["body"], "{\"role\":\"auditor\"}");
        Ok(())
    }

    #[test]
    fn a_hook_on_a_long_body_searches_it_in_time() -> Result<(), Box<dyn std::error::Error>> {
        let script = r#"
function run(msg)
  local text = string.rep("a", 2000000)
  return { found = text:find(string.rep("a", 1000000) .. "b", 1, true) ~= nil }
end
"#;
        let started = std::time::Instant::now();
        assert_eq!(
            run_luau_http_hook(script, "run", &json!({}))?["found"],
            false
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        Ok(())
    }

    #[test]
    fn luau_hook_headers_keep_order_and_repeats_and_answer_name_lookup()
    -> Result<(), Box<dyn std::error::Error>> {
        let script = r#"
function run(msg)
  local seen = {}
  for _, h in ipairs(msg.headers) do
    table.insert(seen, h.name .. "=" .. h.value)
  end
  msg.headers["x-trace"] = "t2"
  msg.headers["Cookie"] = nil
  msg.headers["X-New"] = "n"
  return { headers = msg.headers, host = msg.headers["HOST"], seen = table.concat(seen, ","),
           status_cookie = msg.response.headers["set-cookie"] }
end
"#;
        let input = json!({
            "headers": [["Host", "a.test"], ["Cookie", "a=1"], ["X-Trace", "t1"], ["Cookie", "b=2"], ["x-trace", "t3"]],
            "response": { "status": 200, "headers": [["Set-Cookie", "s=1"], ["Set-Cookie", "s=2"]], "body": "" }
        });
        let out = run_luau_http_hook(script, "run", &input)?;
        assert_eq!(out["host"], "a.test");
        assert_eq!(out["status_cookie"], "s=1");
        assert_eq!(
            out["seen"],
            "Host=a.test,Cookie=a=1,X-Trace=t1,Cookie=b=2,x-trace=t3"
        );
        assert_eq!(
            out["headers"],
            json!([["Host", "a.test"], ["X-Trace", "t2"], ["X-New", "n"]])
        );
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
