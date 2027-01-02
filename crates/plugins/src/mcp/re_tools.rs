//! Static reverse-engineering tools (`re_*`), for Penta's MCP server and its own agent.
//!
//! A [`ReSession`] holds the binaries loaded during one server or agent run. Files are read
//! and project files written only through `policy::WorkspaceRoot`, so a path outside
//! the workspace (`..`, absolute, a symlink out of it) is refused. Every list is paged
//! (`limit` 1..=200) and every response is capped at [`MAX_RE_RESPONSE_BYTES`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use domain::re::{
    Binary, BinaryPlace, Control, MAX_QUOTE_CHARS, MAX_RE_BINARY_BYTES, MAX_RE_PATTERN_BYTES,
    MAX_RE_PROJECT_BYTES, MAX_RE_RANGE_BYTES, MAX_RE_SEARCH_HITS, MAX_RE_SEARCH_TEXT,
    MIN_PSEUDO_C_QUOTE_CHARS, MIN_QUOTE_BYTES, Project, ReError, SearchKind, content_hash,
    is_blake3, project_path,
};
use domain::static_re::{
    BinaryFormat, MAX_RE_PAGE_LIMIT, PagedReQuery, detect_format, sanitize_re_text,
};
use domain::{BlobStore, WorkspaceStore};
use policy::{FsConfinementError, WorkspaceRoot};
use proxy::model_view::ModelView;
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::{JSONRPC_INVALID_PARAMS, JSONRPC_SERVER_ERROR};
use crate::re_files;

/// Most binaries one session keeps loaded. The one unused for longest makes room for another.
pub const MAX_RE_LOADED: usize = 8;
/// Most memory the analyses one session keeps loaded may hold together
/// ([`Binary::footprint`]).
pub const MAX_RE_SESSION_BYTES: usize = 512 * 1024 * 1024;
/// Largest response text one `re_*` call returns.
pub const MAX_RE_RESPONSE_BYTES: usize = 1024 * 1024;
/// Memory an analysis is given room for, per byte of its file, where dropping other binaries can
/// make that room.
const ROOM_PER_FILE_BYTE: usize = 8;
const MAX_RE_PATH_BYTES: usize = 1024;
const DEFAULT_LIMIT: usize = 50;
/// Bytes of a script's source one `re_deobfuscate_js` call returns, unless it asks for more.
const DEFAULT_SOURCE_BYTES: usize = 8 * 1024;
/// Less than the agent loop keeps of one answer, which holds the report's lists too.
const MAX_SOURCE_BYTES: usize = 16 * 1024;

/// Said of a file with no addresses a finding could cite.
const NOT_RECORDED: &str = "Penta cannot record a finding in this kind of file yet: `record_finding` refuses it. State the problem in your answer instead.";

type ToolResult = Result<Value, (i64, String)>;

/// Binaries loaded through `re_load` in one MCP server run or one agent run.
#[derive(Debug)]
pub struct ReSession {
    root: PathBuf,
    loaded: BTreeMap<String, Loaded>,
    /// The memory the loaded analyses may hold together.
    budget: usize,
    /// Counts the uses of the loaded binaries.
    uses: u64,
}

#[derive(Debug)]
struct Loaded {
    path: String,
    bin: Binary,
    project: Project,
    footprint: usize,
    /// [`ReSession::uses`] when it was last used.
    last_use: u64,
}

/// One change to a binary's names and comments.
#[derive(Debug, Clone, Copy)]
pub enum ReEdit<'a> {
    /// Name `addr`; an empty name removes the user's name.
    Rename(u64, &'a str),
    /// Comment `addr`; an empty comment removes it.
    Comment(u64, &'a str),
}

/// Why a binary's project file could not be read or saved.
#[derive(Debug, thiserror::Error)]
pub enum ReProjectError {
    /// The edit itself was refused (a bad or duplicate name, a comment too long).
    #[error("{0}")]
    Edit(ReError),
    /// The saved file is not a project for this binary; it is left as it is.
    #[error("the project file {path} cannot be used: {error}")]
    Unusable { path: String, error: ReError },
    /// Another save held the project's lock for longer than the save waits.
    #[error("the project file {path} is busy: another save is still writing it, try again")]
    Busy { path: String },
    #[error("{path}: {error}")]
    File {
        path: String,
        error: FsConfinementError,
    },
}

/// How long a save waits for another save of the same project to finish.
const RE_SAVE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The names and comments saved for the binary `blake3` under `root` (`re/<blake3>.json`),
/// or a new project when none is saved.
pub fn load_re_project(root: &WorkspaceRoot, blake3: &str) -> Result<Project, ReProjectError> {
    let path = project_path(blake3);
    // Read no further than a project can be long.
    match root.read_bytes(&path, MAX_RE_PROJECT_BYTES as u64) {
        Ok(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| ReProjectError::Unusable {
                path: path.clone(),
                error: ReError::Malformed("the project file is not UTF-8".to_string()),
            })?;
            Project::from_json(&text, blake3)
                .map_err(|error| ReProjectError::Unusable { path, error })
        }
        Err(FsConfinementError::Io(io)) if io.kind() == std::io::ErrorKind::NotFound => {
            Ok(Project::new(blake3))
        }
        Err(error) => Err(ReProjectError::File { path, error }),
    }
}

/// Apply `edit` to the project as it is saved now, not as the caller last read it, and
/// write it back: names and comments another writer (the desktop pane, an MCP client) saved
/// since are kept. Returns the project as saved. The MCP tools and the Reverse Engineering
/// pane both save through here. The read, edit and write run under an exclusive advisory
/// lock on `re/<blake3>.lock`, so two processes (the desktop and `penta-cli mcp serve`) saving at
/// once both keep their edit.
pub fn save_re_edit(
    root: &WorkspaceRoot,
    blake3: &str,
    edit: ReEdit<'_>,
) -> Result<Project, ReProjectError> {
    save_re_edit_waiting(root, blake3, edit, RE_SAVE_LOCK_WAIT)
}

fn save_re_edit_waiting(
    root: &WorkspaceRoot,
    blake3: &str,
    edit: ReEdit<'_>,
    wait: std::time::Duration,
) -> Result<Project, ReProjectError> {
    // The edit, and the project as JSON: a project too large to read back is refused too.
    let apply = |project: &mut Project| {
        match edit {
            ReEdit::Rename(addr, name) => project.rename(addr, name),
            ReEdit::Comment(addr, text) => project.comment(addr, text),
        }
        .and_then(|()| project.to_json())
        .map_err(ReProjectError::Edit)
    };
    // A refused edit (a bad or duplicate name) stops here, before anything is created.
    apply(&mut load_re_project(root, blake3)?)?;
    let lock_path = project_lock_path(blake3);
    let _lock = root
        .lock_exclusive(&lock_path, wait)
        .map_err(|error| match error {
            FsConfinementError::Io(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                ReProjectError::Busy {
                    path: project_path(blake3),
                }
            }
            error => ReProjectError::File {
                path: lock_path,
                error,
            },
        })?;
    let mut project = load_re_project(root, blake3)?;
    let json = apply(&mut project)?;
    let path = project_path(blake3);
    root.write_bytes_atomic(&path, json.as_bytes())
        .map_err(|error| ReProjectError::File { path, error })?;
    Ok(project)
}

/// The lock file that serialises saves of the project `re/<blake3>.json`.
fn project_lock_path(blake3: &str) -> String {
    let json = project_path(blake3);
    format!("{}.lock", json.strip_suffix(".json").unwrap_or(&json))
}

fn map_project(e: ReProjectError) -> (i64, String) {
    match e {
        ReProjectError::Edit(e) => invalid(e.to_string()),
        ReProjectError::Unusable { .. } | ReProjectError::Busy { .. } => {
            (JSONRPC_SERVER_ERROR, e.to_string())
        }
        ReProjectError::File { path, error } => map_fs(&path, error),
    }
}

impl ReSession {
    /// A session whose files live under the workspace directory `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            loaded: BTreeMap::new(),
            budget: MAX_RE_SESSION_BYTES,
            uses: 0,
        }
    }

    fn mark_used(&mut self, handle: &str) {
        self.uses += 1;
        if let Some(l) = self.loaded.get_mut(handle) {
            l.last_use = self.uses;
        }
    }

    /// Drops the binaries unused for longest until one more may be loaded and `bytes` more of
    /// memory are free, or none is left.
    fn make_room(&mut self, bytes: usize) {
        while self.loaded.len() >= MAX_RE_LOADED || self.used().saturating_add(bytes) > self.budget
        {
            let oldest = self.loaded.iter().min_by_key(|(_, l)| l.last_use);
            let Some(handle) = oldest.map(|(handle, _)| handle.clone()) else {
                break;
            };
            self.loaded.remove(&handle);
        }
    }

    fn used(&self) -> usize {
        self.loaded.values().map(|l| l.footprint).sum()
    }

    fn workspace(&self) -> Result<WorkspaceRoot, (i64, String)> {
        WorkspaceRoot::open(&self.root).map_err(|e| {
            (
                JSONRPC_SERVER_ERROR,
                format!("cannot open the workspace: {e}"),
            )
        })
    }

    fn get(&self, handle: &str) -> Result<&Loaded, (i64, String)> {
        self.loaded
            .get(handle)
            .ok_or_else(|| unknown_handle(handle))
    }
}

fn unknown_handle(handle: &str) -> (i64, String) {
    (
        JSONRPC_INVALID_PARAMS,
        format!("no binary is loaded with handle '{handle}'; call re_load (again) first"),
    )
}

fn invalid(msg: impl Into<String>) -> (i64, String) {
    (JSONRPC_INVALID_PARAMS, msg.into())
}

fn map_re(e: ReError) -> (i64, String) {
    match e {
        ReError::InvalidQuery(_) | ReError::NotFound(_) => (JSONRPC_INVALID_PARAMS, e.to_string()),
        _ => (JSONRPC_SERVER_ERROR, e.to_string()),
    }
}

fn map_fs(path: &str, e: FsConfinementError) -> (i64, String) {
    match e {
        FsConfinementError::EscapeBlocked { .. } => invalid(format!(
            "'{path}' is outside the workspace; give a path relative to the workspace root"
        )),
        FsConfinementError::TooLarge { limit, .. } => invalid(format!(
            "'{path}' is larger than the {limit} bytes this tool reads"
        )),
        FsConfinementError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => {
            invalid(format!("'{path}' does not exist in the workspace"))
        }
        FsConfinementError::Io(io) => (
            JSONRPC_SERVER_ERROR,
            format!("cannot read '{path}': {}", io.kind()),
        ),
    }
}

/// Text content holding `payload` as JSON, refused when larger than the response cap.
fn respond(payload: &impl Serialize) -> ToolResult {
    let text = serde_json::to_string(payload).map_err(|e| (JSONRPC_SERVER_ERROR, e.to_string()))?;
    if text.len() > MAX_RE_RESPONSE_BYTES {
        return Err(invalid(format!(
            "the response would be {} bytes, more than {MAX_RE_RESPONSE_BYTES}; ask for a smaller page",
            text.len()
        )));
    }
    Ok(json!({ "content": [{ "type": "text", "text": text }] }))
}

struct Args<'a> {
    tool: &'a str,
    map: &'a Map<String, Value>,
}

impl<'a> Args<'a> {
    fn new(
        tool: &'a str,
        args: Option<&'a Value>,
        allowed: &[&str],
    ) -> Result<Self, (i64, String)> {
        let map = args
            .and_then(Value::as_object)
            .ok_or_else(|| invalid(format!("{tool} needs an arguments object")))?;
        if let Some(bad) = map.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(invalid(format!(
                "unexpected parameter '{}' for {tool}; allowed: {}",
                domain::static_re::sanitize_re_text(bad)
                    .chars()
                    .take(64)
                    .collect::<String>(),
                allowed.join(", ")
            )));
        }
        Ok(Self { tool, map })
    }

    fn str_opt(&self, key: &str, max: usize) -> Result<Option<&'a str>, (i64, String)> {
        match self.map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if s.len() <= max => Ok(Some(s.as_str())),
            Some(Value::String(_)) => Err(invalid(format!(
                "'{key}' for {} is longer than {max} bytes",
                self.tool
            ))),
            Some(_) => Err(invalid(format!(
                "'{key}' for {} must be a string",
                self.tool
            ))),
        }
    }

    fn str_req(&self, key: &str, max: usize) -> Result<&'a str, (i64, String)> {
        self.str_opt(key, max)?
            .ok_or_else(|| invalid(format!("{} needs the string parameter '{key}'", self.tool)))
    }

    fn usize_opt(&self, key: &str) -> Result<Option<usize>, (i64, String)> {
        match self.map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .map(Some)
                .ok_or_else(|| {
                    invalid(format!(
                        "'{key}' for {} must be a non-negative integer",
                        self.tool
                    ))
                }),
        }
    }

    fn page(&self) -> Result<PagedReQuery, (i64, String)> {
        let offset = self.usize_opt("offset")?.unwrap_or(0);
        let limit = self.usize_opt("limit")?.unwrap_or(DEFAULT_LIMIT);
        if limit == 0 || limit > MAX_RE_PAGE_LIMIT {
            return Err(invalid(format!(
                "'limit' for {} must be 1 to {MAX_RE_PAGE_LIMIT}",
                self.tool
            )));
        }
        Ok(PagedReQuery { offset, limit })
    }

    fn handle(&self) -> Result<&'a str, (i64, String)> {
        let h = self.str_req("handle", 64)?;
        if h.len() != 16 || !h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(invalid(
                "'handle' must be the 16-character handle re_load returned",
            ));
        }
        Ok(h)
    }

    fn address(&self, key: &str) -> Result<u64, (i64, String)> {
        let bad = || {
            invalid(format!(
                "'{key}' for {} must be an integer or a hex string like \"0x401000\"",
                self.tool
            ))
        };
        match self.map.get(key) {
            Some(Value::Number(n)) => n.as_u64().ok_or_else(bad),
            Some(Value::String(s)) => {
                let t = s.trim();
                let hex = t
                    .strip_prefix("0x")
                    .or_else(|| t.strip_prefix("0X"))
                    .unwrap_or(t);
                if hex.is_empty() || hex.len() > 16 {
                    return Err(bad());
                }
                u64::from_str_radix(hex, 16).map_err(|_| bad())
            }
            _ => Err(invalid(format!(
                "{} needs the parameter '{key}'",
                self.tool
            ))),
        }
    }
}

fn path_prop(what: &str) -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": MAX_RE_PATH_BYTES, "description": what })
}

/// The fields of a finding's evidence item that cites an address in a binary.
pub(super) fn citation_props() -> Map<String, Value> {
    props(vec![
        (
            "file",
            path_prop(
                "The cited file: a source file with `line`, or a binary of the workspace with `blake3`, `address` and `quote`.",
            ),
        ),
        (
            "blake3",
            json!({ "type": "string", "pattern": "^[0-9a-f]{64}$", "description": "BLAKE3 of the binary, as re_load gives it (binary_blake3)." }),
        ),
        (
            "address",
            address_prop("The vulnerable address in the binary."),
        ),
        (
            "quote",
            json!({ "type": "string", "maxLength": 4 * MAX_QUOTE_CHARS, "description": format!("What stands at that address, copied from the tool result: instructions from that address on, the string that starts there, at least {MIN_QUOTE_BYTES} bytes from there as hex pairs, or at least {MIN_PSEUDO_C_QUOTE_CHARS} characters from anywhere in the body of the pseudo-C of the function that starts there.") }),
        ),
    ])
}

fn page_props() -> Value {
    json!({
        "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "Index of the first item to return." },
        "limit": { "type": "integer", "minimum": 1, "maximum": MAX_RE_PAGE_LIMIT, "default": DEFAULT_LIMIT, "description": "Most items to return." }
    })
}

fn handle_prop() -> Value {
    json!({ "type": "string", "pattern": "^[0-9a-f]{16}$", "description": "Handle returned by re_load." })
}

fn address_prop(what: &str) -> Value {
    json!({
        "description": what,
        "oneOf": [
            { "type": "integer", "minimum": 0 },
            { "type": "string", "pattern": "^(0[xX])?[0-9a-fA-F]{1,16}$" }
        ]
    })
}

fn schema(required: &[&str], mut props: Map<String, Value>, paged: bool) -> Value {
    if paged && let Value::Object(p) = page_props() {
        props.extend(p);
    }
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": props
    })
}

fn props(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

/// The `re_*` tool descriptors, in the order `tools/list` shows them.
#[must_use]
pub fn re_tool_descriptors() -> Vec<Value> {
    let paged_note = format!(
        "Paged: limit 1 to {MAX_RE_PAGE_LIMIT}; responses over {MAX_RE_RESPONSE_BYTES} bytes are refused."
    );
    vec![
        json!({
            "name": "re_load",
            "description": format!(
                "Load an ELF, Mach-O (thin or fat) or PE file from the workspace and analyse it: sections, symbols, imports, exports, strings, functions, basic blocks and cross-references. The path is relative to the workspace root; paths outside it, including symlinks that lead out, are refused. Files over {MAX_RE_BINARY_BYTES} bytes are refused. Disassembly covers x86, x86-64 and AArch64 only; jump tables are not followed. At most {MAX_RE_LOADED} binaries stay loaded, fewer when they are large: loading another drops the one unused for longest, and its handle then needs re_load again. Returns a handle for the other re_ tools and a summary. User names and comments are kept in re/<blake3>.json in the workspace."
            ),
            "inputSchema": schema(&["path"], props(vec![(
                "path",
                json!({ "type": "string", "minLength": 1, "maxLength": MAX_RE_PATH_BYTES, "description": "Workspace-relative path of the binary." }),
            )]), false)
        }),
        json!({
            "name": "re_functions",
            "description": format!("List the functions of a loaded binary by address: name, address, size, blocks, instructions and how each was found. Optional filter on name or hex address. {paged_note}"),
            "inputSchema": schema(&["handle"], props(vec![
                ("handle", handle_prop()),
                ("filter", json!({ "type": "string", "maxLength": MAX_RE_SEARCH_TEXT, "description": "Substring of the name or hex address, any case." })),
            ]), true)
        }),
        json!({
            "name": "re_disassemble",
            "description": format!("Disassemble the function holding an address, or a raw range of up to {MAX_RE_RANGE_BYTES} bytes when length is given. Each line has the address, bytes, mnemonic, operands with names resolved, the label, the user's comment and what a referenced address holds. A line whose bytes hold a secret is hidden whole. With include_blocks the function's basic blocks and control-flow edges are added. {paged_note}"),
            "inputSchema": schema(&["handle", "address"], props(vec![
                ("handle", handle_prop()),
                ("address", address_prop("Function start, an address inside a function, or the start of the range.")),
                ("length", json!({ "type": "integer", "minimum": 1, "maximum": MAX_RE_RANGE_BYTES, "description": "Disassemble this many bytes from address instead of a function." })),
                ("include_blocks", json!({ "type": "boolean", "default": false, "description": "Add the function's blocks and edges (at most 4096 blocks)." })),
            ]), true)
        }),
        json!({
            "name": "re_decompile",
            "description": format!("Structured pseudo-C of the function holding an address, paged by line. Loops and if/else are recovered where the graph allows; anything else is a labelled goto. Calls show the callee's name and string literals are inlined, but there are no types, variables or call arguments, and instructions without a translation appear as __asm(\"...\"). {paged_note}"),
            "inputSchema": schema(&["handle", "address"], props(vec![
                ("handle", handle_prop()),
                ("address", address_prop("Function start or an address inside the function.")),
            ]), true)
        }),
        json!({
            "name": "re_xrefs",
            "description": format!("Cross-references to an address (calls, jumps, data and string references that point at it) or from it (what the instruction at the address refers to, or every reference made by the function starting there). Only references encoded in instructions are found: direct branches, RIP-relative and absolute operands, ADR and ADRP pairs. {paged_note}"),
            "inputSchema": schema(&["handle", "address", "direction"], props(vec![
                ("handle", handle_prop()),
                ("address", address_prop("The address.")),
                ("direction", json!({ "type": "string", "enum": ["to", "from"], "description": "References to the address, or from it." })),
            ]), true)
        }),
        json!({
            "name": "re_strings",
            "description": format!("Printable ASCII and UTF-16LE strings (NUL-terminated, at least 4 characters) in non-code sections, with addresses and how many references point at each. Values are cleaned of control characters and capped at 1024 bytes. {paged_note}"),
            "inputSchema": schema(&["handle"], props(vec![
                ("handle", handle_prop()),
                ("filter", json!({ "type": "string", "maxLength": MAX_RE_SEARCH_TEXT, "description": "Substring of the value, any case." })),
            ]), true)
        }),
        json!({
            "name": "re_imports",
            "description": format!("Imported symbols with their library (Mach-O, PE), the slot the loader fills and the stub that jumps through it. {paged_note}"),
            "inputSchema": schema(&["handle"], props(vec![("handle", handle_prop())]), true)
        }),
        json!({
            "name": "re_exports",
            "description": format!("Exported symbols with addresses. {paged_note}"),
            "inputSchema": schema(&["handle"], props(vec![("handle", handle_prop())]), true)
        }),
        json!({
            "name": "re_search",
            "description": format!("Search a loaded binary: bytes (hex pairs, ?? for any byte, at most {MAX_RE_PATTERN_BYTES} bytes), string (substring of a found string) or instruction (substring of an instruction's text with names resolved). At most {MAX_RE_SEARCH_HITS} hits are collected. {paged_note}"),
            "inputSchema": schema(&["handle", "kind", "pattern"], props(vec![
                ("handle", handle_prop()),
                ("kind", json!({ "type": "string", "enum": ["bytes", "string", "instruction"] })),
                ("pattern", json!({ "type": "string", "minLength": 1, "maxLength": MAX_RE_SEARCH_TEXT })),
            ]), true)
        }),
        json!({
            "name": "re_rename",
            "description": "Name an address (a function or a label) in the binary's project; an empty name removes the user name. Names are 1 to 128 characters of letters, digits and _.$@:<>~- and must be unique. Saved to re/<blake3>.json in the workspace.",
            "inputSchema": schema(&["handle", "address", "name"], props(vec![
                ("handle", handle_prop()),
                ("address", address_prop("The address to name.")),
                ("name", json!({ "type": "string", "maxLength": 128 })),
            ]), false)
        }),
        json!({
            "name": "re_comment",
            "description": "Comment an address in the binary's project; an empty comment removes it. At most 2048 bytes; control characters are removed. Saved to re/<blake3>.json in the workspace.",
            "inputSchema": schema(&["handle", "address", "comment"], props(vec![
                ("handle", handle_prop()),
                ("address", address_prop("The address to comment.")),
                ("comment", json!({ "type": "string", "maxLength": 2048 })),
            ]), false)
        }),
        json!({
            "name": "re_deobfuscate_js",
            "description": format!("Undo the obfuscation of a JavaScript file, or of an HTML page's inline scripts, without running it: escapes, string tables, joined strings and base64. Returns the addresses and API routes it names, DOM sinks, anti-debugging, embedded WebAssembly and the source from source_offset on. {NOT_RECORDED} {paged_note} The page applies to each list."),
            "inputSchema": schema(&["path"], props(vec![
                ("path", path_prop("Workspace-relative path of the .js or .html file.")),
                ("source_offset", json!({ "type": "integer", "minimum": 0, "default": 0, "description": "Byte of the deobfuscated source to start at." })),
                ("source_length", json!({ "type": "integer", "minimum": 1, "maximum": MAX_SOURCE_BYTES, "default": DEFAULT_SOURCE_BYTES, "description": "Most bytes of source to return." })),
            ]), true)
        }),
        json!({
            "name": "re_wasm",
            "description": format!("Read a WebAssembly module without running it: imports, exports, memories, tables, data segments, source maps and debug data left in, and what in them is risky. {NOT_RECORDED} {paged_note} The page applies to each list."),
            "inputSchema": schema(&["path"], props(vec![
                ("path", path_prop("Workspace-relative path of the .wasm file.")),
            ]), true)
        }),
        json!({
            "name": "re_android_manifest",
            "description": format!("Read the manifest of an Android app: package, SDK levels, permissions, exported components, and settings that weaken it (debuggable, backup, cleartext traffic). {NOT_RECORDED} {paged_note} The page applies to each list."),
            "inputSchema": schema(&["path"], props(vec![
                ("path", path_prop("Workspace-relative path of an .apk, or of a binary AndroidManifest.xml.")),
            ]), true)
        }),
        json!({
            "name": "re_compare",
            "description": format!("Compare two versions of an executable or library: imports, strings, sections and mitigations that were added, removed or changed. {paged_note} The page applies to each list."),
            "inputSchema": schema(&["old", "new"], props(vec![
                ("old", path_prop("Workspace-relative path of the older file.")),
                ("new", path_prop("Workspace-relative path of the newer file.")),
            ]), true)
        }),
    ]
}

/// What a `re_*` tool needs and does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReToolKind {
    /// Opens a file of the workspace.
    File,
    /// Reads a binary `re_load` opened.
    Loaded,
    /// Saves a name or a comment for a loaded binary.
    Edit,
}

/// The kind of the `re_*` tool `name`; `None` when it is not one.
#[must_use]
pub fn re_tool_kind(name: &str) -> Option<ReToolKind> {
    Some(match name {
        "re_load" | "re_deobfuscate_js" | "re_wasm" | "re_android_manifest" | "re_compare" => {
            ReToolKind::File
        }
        "re_functions" | "re_disassemble" | "re_decompile" | "re_xrefs" | "re_strings"
        | "re_imports" | "re_exports" | "re_search" => ReToolKind::Loaded,
        "re_rename" | "re_comment" => ReToolKind::Edit,
        _ => return None,
    })
}

/// The `re_*` tools that open a file or save something; they run only after the authorize
/// step.
pub(super) fn is_gated_tool(name: &str) -> bool {
    matches!(
        re_tool_kind(name),
        Some(ReToolKind::File | ReToolKind::Edit)
    )
}

/// What a `re_*` call runs under: what decides which bytes of a file a model may be shown, and
/// what stops it.
pub struct ReGuard<'a> {
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    pub view: &'a ModelView,
    /// Stops the analysis the call runs.
    pub control: Arc<Control>,
}

impl std::fmt::Debug for ReGuard<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReGuard").finish_non_exhaustive()
    }
}

impl ReGuard<'_> {
    /// Refuses a body of History that holds a secret, known now or learned since it was loaded.
    fn allows(&self, blake3: &str, bytes: &[u8]) -> Result<(), (i64, String)> {
        self.view
            .may_show_bytes(self.store, self.blobs, blake3, bytes, true)
            .map_err(|why| (JSONRPC_SERVER_ERROR, why))
    }

    /// Hides the workspace's secrets in a text.
    fn masker(&self) -> Result<impl Fn(&str) -> String + '_, (i64, String)> {
        let scrubber = self
            .view
            .masker(self.store, self.blobs)
            .map_err(|why| (JSONRPC_SERVER_ERROR, why))?;
        Ok(move |text: &str| scrubber.scrub(text))
    }
}

/// A place in a binary that was found to hold the text quoted from it. Only
/// [`ReSession::cite`] makes one.
pub(crate) struct CitedAddress {
    place: BinaryPlace,
    quote: String,
}

impl CitedAddress {
    pub(crate) fn place(&self) -> &BinaryPlace {
        &self.place
    }

    pub(crate) fn quote(&self) -> &str {
        &self.quote
    }
}

/// Run the `re_*` tool `name` and return its text, or why it was refused; `None` when `name` is
/// not one. The caller masks the text.
pub fn call_re_tool(
    guard: &ReGuard<'_>,
    session: &mut ReSession,
    name: &str,
    args: &Value,
) -> Option<Result<String, String>> {
    let result = call(guard, Some(session), name, Some(args))?;
    Some(
        result
            .map(|r| {
                r["content"][0]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            })
            .map_err(|(_, why)| why),
    )
}

/// Run the `re_*` tool `name`, or `None` when `name` is not one.
pub(super) fn call(
    guard: &ReGuard<'_>,
    session: Option<&mut ReSession>,
    name: &str,
    args: Option<&Value>,
) -> Option<ToolResult> {
    re_tool_kind(name)?;
    let Some(s) = session else {
        return Some(Err((
            JSONRPC_SERVER_ERROR,
            format!(
                "{name} needs a workspace: run it through `penta-cli mcp serve --workspace <dir>`"
            ),
        )));
    };
    if guard.control.is_cancelled() {
        return Some(Err((
            JSONRPC_SERVER_ERROR,
            "the call was stopped".to_string(),
        )));
    }
    if let Some(handle) = args.and_then(|a| a.get("handle")).and_then(Value::as_str) {
        s.mark_used(handle);
        if let Some(l) = s.loaded.get(handle)
            && let Err(refused) = guard.allows(l.bin.blake3(), l.bin.content())
        {
            return Some(Err(refused));
        }
    }
    Some(match name {
        "re_load" => re_load(guard, s, args),
        "re_functions" => re_functions(s, args),
        "re_disassemble" => re_disassemble(guard, s, args),
        "re_decompile" => re_decompile(s, args),
        "re_xrefs" => re_xrefs(s, args),
        "re_strings" => re_strings(s, args),
        "re_imports" => re_imports(s, args),
        "re_exports" => re_exports(s, args),
        "re_search" => re_search(guard, s, args),
        "re_rename" => re_edit(s, args, true),
        "re_comment" => re_edit(s, args, false),
        "re_deobfuscate_js" => re_deobfuscate_js(guard, s, args),
        "re_wasm" => re_wasm(guard, s, args),
        "re_android_manifest" => re_android_manifest(guard, s, args),
        "re_compare" => re_compare(guard, s, args),
        _ => return None,
    })
}

impl ReSession {
    /// Whether a binary is loaded, which the tools of [`ReToolKind::Loaded`] need.
    #[must_use]
    pub fn has_loaded(&self) -> bool {
        !self.loaded.is_empty()
    }

    /// Checks an evidence item `{file, blake3, address, quote}` against the file it cites: the
    /// file is the one that was read, and the quote stands at the address. `read` keeps the
    /// BLAKE3 of each file this call has read, so that no other item reads it again.
    ///
    /// # Errors
    /// Why the citation does not hold.
    pub(crate) fn cite(
        &mut self,
        guard: &ReGuard<'_>,
        read: &mut BTreeMap<String, String>,
        item: &Value,
    ) -> Result<CitedAddress, String> {
        let text = |(_, why): (i64, String)| format!("evidence: {why}");
        let a = Args::new(
            "a binary's evidence item",
            Some(item),
            &["file", "blake3", "address", "quote"],
        )
        .map_err(text)?;
        let file = a.str_req("file", MAX_RE_PATH_BYTES).map_err(text)?;
        let blake3 = a.str_req("blake3", 64).map_err(text)?;
        let address = a.address("address").map_err(text)?;
        let quote = a.str_req("quote", 4 * MAX_QUOTE_CHARS).map_err(text)?;
        if !is_blake3(blake3) {
            return Err("evidence: 'blake3' must be 64 lowercase hex digits".to_string());
        }
        let other = |actual: &str| {
            format!(
                "evidence {file}: its BLAKE3 is {actual}, not {blake3}. It is another file, or it changed since it was read"
            )
        };
        match read.get(file) {
            Some(actual) if actual != blake3 => return Err(other(actual)),
            // Another item's file may have taken its room since.
            Some(_) if self.loaded.contains_key(&blake3[..16]) => {}
            _ => {
                let (bytes, actual) = self.read(guard, file).map_err(text)?;
                if actual != blake3 {
                    return Err(other(&actual));
                }
                if !matches!(
                    detect_format(&bytes),
                    BinaryFormat::Elf
                        | BinaryFormat::Pe
                        | BinaryFormat::MachO
                        | BinaryFormat::MachOFat
                ) {
                    return Err(format!("evidence {file}: {NOT_RECORDED}"));
                }
                self.load(guard, file, bytes, actual.clone())
                    .map_err(text)?;
                read.insert(file.to_string(), actual);
            }
        }
        self.mark_used(&blake3[..16]);
        let mask = guard.masker().map_err(text)?;
        let quote = self
            .get(&blake3[..16])
            .map_err(text)?
            .bin
            .check_quote(address, quote, &mask)
            .map_err(|e| format!("evidence {file}: {e}"))?;
        Ok(CitedAddress {
            place: BinaryPlace {
                file: file.to_string(),
                blake3: blake3.to_string(),
                address,
            },
            quote,
        })
    }

    /// The bytes of a workspace file that a model may be shown, and their BLAKE3. Every tool
    /// that takes a path reads it here.
    fn read(&self, guard: &ReGuard<'_>, path: &str) -> Result<(Vec<u8>, String), (i64, String)> {
        let refused = || {
            invalid(format!(
                "'{path}' holds secrets that Penta keeps and is not read"
            ))
        };
        if domain::holds_penta_secrets(&self.root, Path::new(path)) {
            return Err(refused());
        }
        let bytes = self
            .workspace()?
            .read_bytes(path, MAX_RE_BINARY_BYTES as u64)
            .map_err(|e| map_fs(path, e))?;
        // A copy of the workspace's database, or of its log, under any name.
        if [
            &b"SQLite format 3\0"[..],
            b"\x37\x7f\x06\x82",
            b"\x37\x7f\x06\x83",
        ]
        .iter()
        .any(|magic| bytes.starts_with(magic))
        {
            return Err(refused());
        }
        let blake3 = content_hash(&bytes);
        guard.allows(&blake3, &bytes)?;
        Ok((bytes, blake3))
    }
}

impl ReSession {
    /// Analyses and keeps `bytes`, the file at `path` whose hash is `blake3`, unless it is
    /// loaded already. Returns its handle.
    fn load(
        &mut self,
        guard: &ReGuard<'_>,
        path: &str,
        bytes: Vec<u8>,
        blake3: String,
    ) -> Result<String, (i64, String)> {
        let root = self.workspace()?;
        let handle = blake3[..16].to_string();
        if let Some(l) = self.loaded.get_mut(&handle) {
            l.project = load_re_project(&root, &blake3).map_err(map_project)?;
            l.path = path.to_string();
            self.mark_used(&handle);
            return Ok(handle);
        }
        let project = load_re_project(&root, &blake3).map_err(map_project)?;
        // The cap is checked before the analysis, which is the costly part.
        if bytes.len() > self.budget {
            return Err(invalid(format!(
                "'{path}' does not fit in the {} MiB a session has for binaries",
                self.budget >> 20
            )));
        }
        self.make_room(bytes.len().saturating_mul(ROOM_PER_FILE_BYTE));
        let used = self.used();
        // The analysis charges what it collects to what is left, and stops before passing it.
        let left = self.budget.saturating_sub(used) as u64;
        guard.control.restart_with_budget(left);
        let mask = guard.masker()?;
        let bin = Binary::analyze_masked(bytes, None, &guard.control, &mask).map_err(map_re)?;
        let footprint = bin.footprint();
        if used.saturating_add(footprint) > self.budget {
            return Err(invalid(format!(
                "analysing '{path}' takes {} MiB, more than the {} MiB left in this session",
                footprint >> 20,
                self.budget.saturating_sub(used) >> 20
            )));
        }
        self.loaded.insert(
            handle.clone(),
            Loaded {
                path: path.to_string(),
                bin,
                project,
                footprint,
                last_use: 0,
            },
        );
        self.mark_used(&handle);
        Ok(handle)
    }
}

fn re_load(guard: &ReGuard<'_>, s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_load", args, &["path"])?;
    let path = a.str_req("path", MAX_RE_PATH_BYTES)?;
    let (bytes, blake3) = s.read(guard, path)?;
    let handle = s.load(guard, path, bytes, blake3)?;
    let summary = s.get(&handle)?.bin.summary();
    respond(&json!({ "handle": handle, "path": path, "summary": summary }))
}

/// Removes control characters and direction overrides from every text in `value`.
fn clean(value: &mut Value) {
    match value {
        Value::String(s) => *s = sanitize_re_text(s),
        Value::Array(items) => items.iter_mut().for_each(clean),
        Value::Object(map) => map.values_mut().for_each(clean),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// [`paged_lists`] of a file that no finding can cite, which the agent is told.
fn unrecorded(
    report: &impl Serialize,
    page: PagedReQuery,
) -> Result<Map<String, Value>, (i64, String)> {
    let mut fields = paged_lists(report, page)?;
    fields.insert("note".to_string(), json!(NOT_RECORDED));
    Ok(fields)
}

/// `report` as JSON with each of its lists cut to `page` and given with its full length.
fn paged_lists(
    report: &impl Serialize,
    page: PagedReQuery,
) -> Result<Map<String, Value>, (i64, String)> {
    let value = serde_json::to_value(report).map_err(|e| (JSONRPC_SERVER_ERROR, e.to_string()))?;
    let Value::Object(mut fields) = value else {
        return Err((JSONRPC_SERVER_ERROR, "the report has no fields".to_string()));
    };
    for field in fields.values_mut() {
        if let Value::Array(all) = field {
            let total = all.len();
            let mut items = Value::Array(
                std::mem::take(all)
                    .into_iter()
                    .skip(page.offset)
                    .take(page.limit)
                    .collect(),
            );
            clean(&mut items);
            *field = json!({ "total": total, "items": items });
        } else {
            clean(field);
        }
    }
    Ok(fields)
}

fn re_deobfuscate_js(guard: &ReGuard<'_>, s: &ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new(
        "re_deobfuscate_js",
        args,
        &["path", "source_offset", "source_length", "offset", "limit"],
    )?;
    let page = a.page()?;
    let from = a.usize_opt("source_offset")?.unwrap_or(0);
    let length = a
        .usize_opt("source_length")?
        .unwrap_or(DEFAULT_SOURCE_BYTES);
    if length == 0 || length > MAX_SOURCE_BYTES {
        return Err(invalid(format!(
            "'source_length' for re_deobfuscate_js must be 1 to {MAX_SOURCE_BYTES}"
        )));
    }
    let (bytes, _) = s.read(guard, a.str_req("path", MAX_RE_PATH_BYTES)?)?;
    let mask = guard.masker()?;
    // Masked whole, before the page is cut from it.
    let mut report = re_files::javascript(&bytes, &guard.control, &mask).map_err(invalid)?;
    let source = std::mem::take(&mut report.deobfuscated_source);
    let mut out = unrecorded(&report, page)?;
    let start = source.floor_char_boundary(from);
    let mut end = source.floor_char_boundary(start.saturating_add(length));
    if end == start {
        end = source.ceil_char_boundary(start.saturating_add(1));
    }
    let text: Vec<String> = source[start..end]
        .split('\n')
        .map(|line| sanitize_re_text(&line.replace('\t', " ")))
        .collect();
    out.insert(
        "deobfuscated_source".to_string(),
        json!({
            "offset": start,
            "next_offset": (end < source.len()).then_some(end),
            "total_bytes": source.len(),
            "text": text.join("\n"),
        }),
    );
    respond(&out)
}

fn re_wasm(guard: &ReGuard<'_>, s: &ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_wasm", args, &["path", "offset", "limit"])?;
    let page = a.page()?;
    let (bytes, _) = s.read(guard, a.str_req("path", MAX_RE_PATH_BYTES)?)?;
    let report = re_files::wasm(&bytes, &guard.control, &guard.masker()?).map_err(invalid)?;
    respond(&unrecorded(&report, page)?)
}

fn re_android_manifest(guard: &ReGuard<'_>, s: &ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_android_manifest", args, &["path", "offset", "limit"])?;
    let page = a.page()?;
    let (bytes, _) = s.read(guard, a.str_req("path", MAX_RE_PATH_BYTES)?)?;
    let report =
        re_files::android_manifest(&bytes, &guard.control, &guard.masker()?).map_err(invalid)?;
    respond(&unrecorded(&report, page)?)
}

fn re_compare(guard: &ReGuard<'_>, s: &ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_compare", args, &["old", "new", "offset", "limit"])?;
    let page = a.page()?;
    let (old, _) = s.read(guard, a.str_req("old", MAX_RE_PATH_BYTES)?)?;
    let (new, _) = s.read(guard, a.str_req("new", MAX_RE_PATH_BYTES)?)?;
    let report =
        re_files::compare(&old, &new, &guard.control, &guard.masker()?).map_err(invalid)?;
    respond(&paged_lists(&report, page)?)
}

fn re_functions(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new(
        "re_functions",
        args,
        &["handle", "filter", "offset", "limit"],
    )?;
    let l = s.get(a.handle()?)?;
    let filter = a.str_opt("filter", MAX_RE_SEARCH_TEXT)?;
    respond(
        &l.bin
            .functions(&l.project, filter, a.page()?)
            .map_err(map_re)?,
    )
}

fn re_disassemble(guard: &ReGuard<'_>, s: &ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new(
        "re_disassemble",
        args,
        &[
            "handle",
            "address",
            "length",
            "include_blocks",
            "offset",
            "limit",
        ],
    )?;
    let l = s.get(a.handle()?)?;
    let addr = a.address("address")?;
    let page = a.page()?;
    let blocks = match a.map.get("include_blocks") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(invalid(
                "'include_blocks' for re_disassemble must be true or false",
            ));
        }
    };
    if let Some(len) = a.usize_opt("length")? {
        if len as u64 > MAX_RE_RANGE_BYTES || len == 0 {
            return Err(invalid(format!(
                "'length' for re_disassemble must be 1 to {MAX_RE_RANGE_BYTES}"
            )));
        }
        if blocks {
            return Err(invalid("'include_blocks' needs a function, not a range"));
        }
        let mut lines = l
            .bin
            .disassemble_range(&l.project, addr, len as u64, page)
            .map_err(map_re)?;
        l.bin.hide_lines(&mut lines.items, &guard.masker()?);
        return respond(&lines);
    }
    let mut lines = l
        .bin
        .disassemble_function(&l.project, addr, page)
        .map_err(map_re)?;
    l.bin.hide_lines(&mut lines.items, &guard.masker()?);
    if blocks {
        let graph = l.bin.graph(&l.project, addr).map_err(map_re)?;
        return respond(&json!({ "listing": lines, "graph": graph }));
    }
    respond(&lines)
}

fn re_decompile(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new(
        "re_decompile",
        args,
        &["handle", "address", "offset", "limit"],
    )?;
    let l = s.get(a.handle()?)?;
    let addr = a.address("address")?;
    let function = l.bin.function_of(addr);
    let page = l
        .bin
        .decompile(&l.project, addr, a.page()?)
        .map_err(map_re)?;
    respond(&json!({ "function": function, "lines": page }))
}

fn re_xrefs(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new(
        "re_xrefs",
        args,
        &["handle", "address", "direction", "offset", "limit"],
    )?;
    let l = s.get(a.handle()?)?;
    let addr = a.address("address")?;
    let page = a.page()?;
    let res = match a.str_req("direction", 8)? {
        "to" => l.bin.xrefs_to(&l.project, addr, page),
        "from" => l.bin.xrefs_from(&l.project, addr, page),
        _ => {
            return Err(invalid(
                "'direction' for re_xrefs must be \"to\" or \"from\"",
            ));
        }
    }
    .map_err(map_re)?;
    respond(&res)
}

fn re_strings(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_strings", args, &["handle", "filter", "offset", "limit"])?;
    let l = s.get(a.handle()?)?;
    let filter = a.str_opt("filter", MAX_RE_SEARCH_TEXT)?;
    respond(&l.bin.strings(filter, a.page()?).map_err(map_re)?)
}

fn re_imports(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_imports", args, &["handle", "offset", "limit"])?;
    let l = s.get(a.handle()?)?;
    respond(&l.bin.imports(a.page()?).map_err(map_re)?)
}

fn re_exports(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_exports", args, &["handle", "offset", "limit"])?;
    let l = s.get(a.handle()?)?;
    respond(&l.bin.exports(a.page()?).map_err(map_re)?)
}

fn re_search(guard: &ReGuard<'_>, s: &ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new(
        "re_search",
        args,
        &["handle", "kind", "pattern", "offset", "limit"],
    )?;
    let l = s.get(a.handle()?)?;
    let kind = match a.str_req("kind", 16)? {
        "bytes" => SearchKind::Bytes,
        "string" => SearchKind::String,
        "instruction" => SearchKind::Instruction,
        _ => {
            return Err(invalid(
                "'kind' for re_search must be \"bytes\", \"string\" or \"instruction\"",
            ));
        }
    };
    let pattern = a.str_req("pattern", MAX_RE_SEARCH_TEXT)?;
    let mut hits = l
        .bin
        .search(&l.project, kind, pattern, a.page()?)
        .map_err(map_re)?;
    l.bin.hide_hits(&mut hits.items, kind, &guard.masker()?);
    respond(&hits)
}

fn re_edit(s: &mut ReSession, args: Option<&Value>, rename: bool) -> ToolResult {
    let (tool, field, max) = if rename {
        ("re_rename", "name", 128)
    } else {
        ("re_comment", "comment", 2048)
    };
    let a = Args::new(tool, args, &["handle", "address", field])?;
    let handle = a.handle()?.to_string();
    let addr = a.address("address")?;
    let text = a.str_req(field, max)?;
    let root = s.workspace()?;
    let l = s
        .loaded
        .get_mut(&handle)
        .ok_or_else(|| unknown_handle(&handle))?;
    if !l.bin.is_mapped(addr) {
        return Err(invalid(format!(
            "{addr:#x} is not an address in {}",
            l.path
        )));
    }
    let edit = if rename {
        ReEdit::Rename(addr, text)
    } else {
        ReEdit::Comment(addr, text)
    };
    l.project = save_re_edit(&root, l.bin.blake3(), edit).map_err(map_project)?;
    let rel = project_path(l.bin.blake3());
    let value = if rename {
        l.project.names.get(&addr).cloned()
    } else {
        l.project.comments.get(&addr).cloned()
    };
    respond(&json!({ "address": addr, field: value, "saved_to": rel }))
}

#[cfg(test)]
mod tests {
    use super::super::{JsonRpcRequest, McpWriteContext, handle_mcp_server_request_with_ctx};
    use super::*;
    use domain::WorkspaceStore;
    use policy::ScopePolicy;
    use std::time::Duration;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn tmp_workspace(label: &str) -> Result<PathBuf, std::io::Error> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "penta-mcp-re-tools-{label}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn put(buf: &mut Vec<u8>, off: usize, bytes: &[u8]) {
        if buf.len() < off + bytes.len() {
            buf.resize(off + bytes.len(), 0);
        }
        buf[off..off + bytes.len()].copy_from_slice(bytes);
    }

    const MAIN: u64 = 0x40_1000;
    const HELPER: u64 = 0x40_1010;
    const STR: u64 = 0x40_2000;

    /// A static ELF64 x86-64 executable: `main` loads "tool fixture" and calls a helper.
    fn tiny_elf() -> Vec<u8> {
        let mut f = vec![0u8; 0x2000];
        let mut code = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x8d, 0x3d];
        let lea_end = MAIN + code.len() as u64 + 4;
        code.extend(((STR as i64 - lea_end as i64) as i32).to_le_bytes());
        code.push(0xe8);
        let call_end = MAIN + code.len() as u64 + 4;
        code.extend(((HELPER as i64 - call_end as i64) as i32).to_le_bytes());
        code.extend([0x5d, 0xc3]);
        put(&mut f, 0x1000, &code);
        put(&mut f, 0x1010, &[0x31, 0xc0, 0xc3]);
        put(&mut f, 0x2000, b"tool fixture\0");
        let strtab = b"\0main\0";
        let mut symtab = vec![0u8; 48];
        symtab[24..28].copy_from_slice(&1u32.to_le_bytes());
        symtab[28] = 0x12;
        symtab[30..32].copy_from_slice(&1u16.to_le_bytes());
        symtab[32..40].copy_from_slice(&MAIN.to_le_bytes());
        let shstr = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
        let symoff = 0x2010;
        put(&mut f, symoff, &symtab);
        let stroff = symoff + symtab.len();
        put(&mut f, stroff, strtab);
        let shstroff = stroff + strtab.len();
        put(&mut f, shstroff, shstr);
        let shoff = (shstroff + shstr.len()).div_ceil(8) * 8;
        let len = shoff + 6 * 64;
        f.resize(len, 0);
        put(&mut f, 0, &[0x7f, b'E', b'L', b'F', 2, 1, 1]);
        put(&mut f, 16, &2u16.to_le_bytes());
        put(&mut f, 18, &0x3eu16.to_le_bytes());
        put(&mut f, 24, &MAIN.to_le_bytes());
        put(&mut f, 32, &64u64.to_le_bytes());
        put(&mut f, 40, &(shoff as u64).to_le_bytes());
        put(&mut f, 54, &56u16.to_le_bytes());
        put(&mut f, 56, &1u16.to_le_bytes());
        put(&mut f, 58, &64u16.to_le_bytes());
        put(&mut f, 60, &6u16.to_le_bytes());
        put(&mut f, 62, &5u16.to_le_bytes());
        put(&mut f, 64, &1u32.to_le_bytes());
        put(&mut f, 68, &5u32.to_le_bytes());
        put(&mut f, 80, &0x40_0000u64.to_le_bytes());
        put(&mut f, 96, &(len as u64).to_le_bytes());
        put(&mut f, 104, &(len as u64).to_le_bytes());
        let sh = |f: &mut Vec<u8>, i: usize, vals: (u32, u32, u64, u64, usize, usize, u32, u64)| {
            let b = shoff + i * 64;
            put(f, b, &vals.0.to_le_bytes());
            put(f, b + 4, &vals.1.to_le_bytes());
            put(f, b + 8, &vals.2.to_le_bytes());
            put(f, b + 16, &vals.3.to_le_bytes());
            put(f, b + 24, &(vals.4 as u64).to_le_bytes());
            put(f, b + 32, &(vals.5 as u64).to_le_bytes());
            put(f, b + 40, &vals.6.to_le_bytes());
            put(f, b + 56, &vals.7.to_le_bytes());
        };
        sh(&mut f, 1, (1, 1, 6, MAIN, 0x1000, 0x20, 0, 0));
        sh(&mut f, 2, (7, 1, 2, STR, 0x2000, 13, 0, 0));
        sh(&mut f, 3, (15, 2, 0, 0, symoff, symtab.len(), 4, 24));
        sh(&mut f, 4, (23, 3, 0, 0, stroff, strtab.len(), 0, 0));
        sh(&mut f, 5, (31, 3, 0, 0, shstroff, shstr.len(), 0, 0));
        f
    }

    struct Harness {
        store: WorkspaceStore,
        session: ReSession,
        dir: PathBuf,
        id: u64,
        runtime: tokio::runtime::Runtime,
    }

    impl Harness {
        fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let dir = tmp_workspace(label)?;
            std::fs::create_dir_all(dir.join("bin"))?;
            std::fs::write(dir.join("bin/tiny"), tiny_elf())?;
            let store = WorkspaceStore::open_in_memory()?;
            // Renames and comments are writes: the operator's approval rules allow them here.
            for pattern in ["re_rename", "re_comment"] {
                store.upsert_approval_rule(&domain::ApprovalRuleRecord {
                    id: pattern.to_string(),
                    name: pattern.to_string(),
                    enabled: true,
                    match_kind: "string".to_string(),
                    pattern: pattern.to_string(),
                    action: "allow".to_string(),
                    created_at_ms: 0,
                })?;
            }
            Ok(Self {
                runtime: tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?,
                store,
                session: ReSession::new(&dir),
                dir,
                id: 0,
            })
        }

        fn rpc(&mut self, method: &str, params: Value) -> super::super::JsonRpcResponse {
            self.id += 1;
            let req = JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: json!(self.id),
                method: method.to_string(),
                params,
            };
            let ctx = McpWriteContext {
                scope: Box::new(|| Ok(ScopePolicy::default())),
                store: &self.store,
                blobs: None,
                repo: None,
                workspace: self.dir.clone(),
                proxy_url: None,
                verifier: None,
                grants: Default::default(),
                docker: None,
                view: super::super::workspace_view(&self.dir),
                sessions: Default::default(),
                budget: Default::default(),
                traffic: Default::default(),
            };
            self.runtime.block_on(handle_mcp_server_request_with_ctx(
                &req,
                Some(&mut self.session),
                &ctx,
            ))
        }

        /// Call a tool and parse its text content; `Err` holds the JSON-RPC error message.
        fn call(&mut self, name: &str, args: Value) -> Result<Value, String> {
            let resp = self.rpc("tools/call", json!({ "name": name, "arguments": args }));
            if let Some(err) = resp.error {
                return Err(err["message"].as_str().unwrap_or_default().to_string());
            }
            let text = resp
                .result
                .as_ref()
                .and_then(|r| r["content"][0]["text"].as_str())
                .unwrap_or_default()
                .to_string();
            // A write tool refuses in a result, its reason as plain words.
            if resp.result.is_some_and(|r| r["isError"] == true) {
                return Err(text);
            }
            serde_json::from_str(&text).map_err(|e| e.to_string())
        }

        fn load(&mut self) -> Result<String, Box<dyn std::error::Error>> {
            let v = self.call("re_load", json!({ "path": "bin/tiny" }))?;
            Ok(v["handle"].as_str().ok_or("handle")?.to_string())
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn a_finding_stands_only_on_what_the_cited_address_of_the_cited_file_holds() -> TestResult {
        let mut h = Harness::new("cite")?;
        let blake3 = content_hash(&tiny_elf());
        // The call to the helper in `main`.
        let call = MAIN + 11;
        let finding = |hash: &str, address: u64, quote: &str| {
            json!({
                "title": "Unchecked call",
                "cwe": "CWE-252",
                "severity": "low",
                "summary": "The helper's answer is not checked.",
                "counterevidence": "none found",
                "evidence": [{
                    "file": "bin/tiny",
                    "blake3": hash,
                    "address": format!("{address:#x}"),
                    "quote": quote,
                }]
            })
        };
        let quote = format!("call FUN_{HELPER:x}");
        let mut refused = |args: Value| {
            let reply = h.rpc(
                "tools/call",
                json!({ "name": "record_finding", "arguments": args }),
            );
            serde_json::to_string(&(reply.result, reply.error)).unwrap_or_default()
        };
        let elsewhere = refused(finding(&blake3, MAIN, &quote));
        assert!(elsewhere.contains("does not stand at"), "{elsewhere}");
        let other_file = refused(finding(&"0".repeat(64), call, &quote));
        assert!(other_file.contains("its BLAKE3 is"), "{other_file}");
        assert!(h.store.list_findings()?.is_empty());

        // A name the agent gave is not something the file says.
        let handle = h.load()?;
        h.call(
            "re_rename",
            json!({ "handle": handle, "address": format!("{HELPER:#x}"), "name": "unsafe_copy" }),
        )?;
        assert!(
            h.call("record_finding", finding(&blake3, call, "call unsafe_copy"))
                .is_err()
        );

        let first = h.call("record_finding", finding(&blake3, call, &quote))?;
        assert_eq!(first["status"], "candidate", "{first}");
        let again = h.call("record_finding", finding(&blake3, call, &quote))?;
        assert_eq!(again["deduplicated"], true, "{again}");
        assert_eq!(h.store.list_findings()?.len(), 1);
        Ok(())
    }

    #[test]
    fn mcp_re_tools_load_list_disassemble_decompile_xrefs_rename_and_persist() -> TestResult {
        let mut h = Harness::new("flow")?;
        let handle = h.load()?;
        let load = h.call("re_load", json!({ "path": "bin/tiny" }))?;
        assert_eq!(load["summary"]["format"], "elf");
        assert_eq!(load["summary"]["functions"], 2);

        let funcs = h.call("re_functions", json!({ "handle": handle }))?;
        let names: Vec<&str> = funcs["items"]
            .as_array()
            .ok_or("items")?
            .iter()
            .filter_map(|f| f["name"].as_str())
            .collect();
        assert_eq!(names, vec!["main", "FUN_401010"]);

        let dis = h.call(
            "re_disassemble",
            json!({ "handle": handle, "address": "0x401000", "include_blocks": true }),
        )?;
        let lines = dis["listing"]["items"].as_array().ok_or("lines")?;
        let call = lines
            .iter()
            .find(|l| l["mnemonic"] == "call")
            .ok_or("call")?;
        assert_eq!(call["operands"], "FUN_401010");
        let lea = lines.iter().find(|l| l["mnemonic"] == "lea").ok_or("lea")?;
        assert_eq!(lea["auto_comment"], "\"tool fixture\"");
        assert_eq!(dis["graph"]["blocks"].as_array().map(Vec::len), Some(1));
        let range = h.call(
            "re_disassemble",
            json!({ "handle": handle, "address": MAIN, "length": 4 }),
        )?;
        assert_eq!(range["items"][0]["mnemonic"], "push");

        let dec = h.call(
            "re_decompile",
            json!({ "handle": handle, "address": "401000" }),
        )?;
        let text: Vec<&str> = dec["lines"]["items"]
            .as_array()
            .ok_or("dec")?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let text = text.join("\n");
        assert!(text.contains("rdi = \"tool fixture\";"), "{text}");
        assert!(text.contains("FUN_401010();"), "{text}");

        let to = h.call(
            "re_xrefs",
            json!({ "handle": handle, "address": HELPER, "direction": "to" }),
        )?;
        assert_eq!(to["items"][0]["from_name"], "main");
        let from = h.call(
            "re_xrefs",
            json!({ "handle": handle, "address": MAIN, "direction": "from" }),
        )?;
        assert!(from["total"].as_u64().is_some_and(|n| n >= 2));

        let strs = h.call(
            "re_strings",
            json!({ "handle": handle, "filter": "FIXTURE" }),
        )?;
        assert_eq!(strs["items"][0]["addr"], STR);
        assert_eq!(
            h.call("re_imports", json!({ "handle": handle }))?["total"],
            0
        );
        assert_eq!(
            h.call("re_exports", json!({ "handle": handle }))?["total"],
            0
        );
        let hits = h.call(
            "re_search",
            json!({ "handle": handle, "kind": "instruction", "pattern": "xor eax" }),
        )?;
        assert_eq!(hits["items"][0]["addr"], HELPER);
        let hits = h.call(
            "re_search",
            json!({ "handle": handle, "kind": "bytes", "pattern": "31 c0 c3" }),
        )?;
        assert_eq!(hits["total"], 1);

        let r = h.call(
            "re_rename",
            json!({ "handle": handle, "address": HELPER, "name": "zero_eax" }),
        )?;
        assert_eq!(r["name"], "zero_eax");
        h.call(
            "re_comment",
            json!({ "handle": handle, "address": "0x40100b", "comment": "the only call" }),
        )?;
        let funcs = h.call("re_functions", json!({ "handle": handle }))?;
        assert_eq!(funcs["items"][1]["name"], "zero_eax");
        let saved = r["saved_to"].as_str().ok_or("saved_to")?;
        assert!(h.dir.join(saved).is_file());

        // A fresh session reads the saved project back.
        h.session = ReSession::new(&h.dir);
        let handle = h.load()?;
        let dis = h.call(
            "re_disassemble",
            json!({ "handle": handle, "address": MAIN }),
        )?;
        let call = dis["items"]
            .as_array()
            .ok_or("items")?
            .iter()
            .find(|l| l["mnemonic"] == "call")
            .ok_or("call")?;
        assert_eq!(call["operands"], "zero_eax");
        assert_eq!(call["comment"], "the only call");
        Ok(())
    }

    #[test]
    fn no_re_tool_reads_a_file_penta_keeps_secrets_in() -> TestResult {
        let mut h = Harness::new("secrets")?;
        for (name, content) in [
            (".penta-vault-logins.json", "hunter2"),
            ("workspace.sqlite", "var a = 1;"),
            ("workspace.sqlite-wal", "var a = 1;"),
            ("workspace.sqlite-shm", "var a = 1;"),
            // A copy of the database under another name.
            ("copy.js", "SQLite format 3\0 hunter2"),
        ] {
            std::fs::write(h.dir.join(name), content)?;
            for (tool, args) in [
                ("re_load", json!({ "path": name })),
                ("re_deobfuscate_js", json!({ "path": name })),
                ("re_wasm", json!({ "path": name })),
                ("re_android_manifest", json!({ "path": name })),
                ("re_compare", json!({ "old": "bin/tiny", "new": name })),
            ] {
                let err = h.call(tool, args).err().ok_or("it was read")?;
                assert!(err.contains("holds secrets"), "{tool} {name}: {err}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_secret_across_the_end_of_a_page_of_source_is_masked_in_both_pages() -> TestResult {
        let mut h = Harness::new("source")?;
        let head = format!("// {} DB_PASSWORD=", "x".repeat(DEFAULT_SOURCE_BYTES - 23));
        let script = format!("{head}hunter2hunter2\nvar url = '/api/' + 'users';\n");
        std::fs::write(h.dir.join("app.js"), script)?;
        let first = h.call("re_deobfuscate_js", json!({ "path": "app.js" }))?;
        assert_eq!(first["api_routes"]["items"][0], "/api/users");
        let next = &first["deobfuscated_source"]["next_offset"];
        assert!(next.is_u64(), "{next}");
        let second = h.call(
            "re_deobfuscate_js",
            json!({ "path": "app.js", "source_offset": next }),
        )?;
        for page in [&first, &second] {
            assert!(!page.to_string().contains("hunter2"), "{page}");
        }

        std::fs::write(h.dir.join("app.js"), b"var a = 1;\0")?;
        let err = h
            .call("re_deobfuscate_js", json!({ "path": "app.js" }))
            .err()
            .ok_or("a file that is no text was read")?;
        assert!(err.contains("not UTF-8 text"), "{err}");
        Ok(())
    }

    /// The lines of a private key made up here, and the key in its armour.
    fn private_key() -> (Vec<String>, String) {
        const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let lines: Vec<String> = (0..12usize)
            .map(|line| {
                (0..64usize)
                    .map(|i| char::from(DIGITS[(line * 7 + i * i * 5 + i * 11) % 64]))
                    .collect()
            })
            .collect();
        let kind = ["RSA", "PRIVATE", "KEY"].join(" ");
        let pem = format!(
            "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
            lines.join("\n")
        );
        (lines, pem)
    }

    /// A WebAssembly module with one data segment.
    fn wasm_with(data: &[u8]) -> Result<Vec<u8>, std::num::TryFromIntError> {
        // Always two bytes, which is allowed.
        fn leb(n: usize) -> Result<[u8; 2], std::num::TryFromIntError> {
            Ok([u8::try_from(n & 0x7f)? | 0x80, u8::try_from(n >> 7)?])
        }
        let body = [&[1, 1][..], &leb(data.len())?, data].concat();
        Ok([&b"\0asm\x01\0\0\0\x0b"[..], &leb(body.len())?, &body].concat())
    }

    #[test]
    fn no_line_of_a_private_key_leaves_in_a_list_of_strings() -> TestResult {
        let mut h = Harness::new("key")?;
        let (lines, pem) = private_key();
        std::fs::write(h.dir.join("app.wasm"), wasm_with(pem.as_bytes())?)?;
        std::fs::write(
            h.dir.join("bin/new"),
            [&tiny_elf()[..], b"\0", pem.as_bytes()].concat(),
        )?;
        let wide: Vec<u8> = pem.bytes().flat_map(|b| [b, 0]).collect();
        std::fs::write(h.dir.join("bin/wide"), [tiny_elf(), wide].concat())?;
        for (tool, args) in [
            ("re_wasm", json!({ "path": "app.wasm" })),
            ("re_compare", json!({ "old": "bin/tiny", "new": "bin/new" })),
            (
                "re_compare",
                json!({ "old": "bin/tiny", "new": "bin/wide" }),
            ),
        ] {
            let answer = h.call(tool, args)?.to_string();
            assert!(answer.contains("REDACTED"), "{tool}: {answer}");
            for line in &lines {
                assert!(!answer.contains(&line[..16]), "{tool}: {answer}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_password_after_a_tab_is_hidden_with_the_name_before_it() -> TestResult {
        let mut h = Harness::new("tab")?;
        let password = "hunter2".repeat(3);
        let text = format!("\0DB_PASSWORD=\t{password}\0");
        std::fs::write(h.dir.join("app.wasm"), wasm_with(text.as_bytes())?)?;
        std::fs::write(
            h.dir.join("bin/new"),
            [&tiny_elf()[..], text.as_bytes()].concat(),
        )?;
        for (tool, args) in [
            ("re_wasm", json!({ "path": "app.wasm" })),
            ("re_compare", json!({ "old": "bin/tiny", "new": "bin/new" })),
        ] {
            let answer = h.call(tool, args)?.to_string();
            assert!(answer.contains("REDACTED"), "{tool}: {answer}");
            assert!(!answer.contains("hunter2"), "{tool}: {answer}");
        }
        Ok(())
    }

    #[test]
    fn a_secret_longer_than_what_is_shown_is_hidden_as_text_and_as_bytes() -> TestResult {
        use domain::re::samples::{ELF_RODATA, ELF_TEXT, elf64, x86_code};

        let mut h = Harness::new("token")?;
        let part = |n: usize| "kZ3xQ9vB7mW1".repeat(n);
        let head = ["eyJhbGciOiJI", "UzI1NiJ9"].concat();
        let token = format!("{head}.{}{}.{}", "eyJzdWIi", part(20), part(4));
        // The list of strings cuts this one in the middle of the password.
        let long = format!("{} DB_PASSWORD=hunter2hunter2", "x".repeat(1_003));
        let fx = x86_code(ELF_TEXT, ELF_RODATA);
        let rodata = format!("{token}\0{long}\0");
        let file = elf64(
            0x3e,
            fx.main,
            &fx.code,
            rodata.as_bytes(),
            &[("main", fx.main, 2)],
        );
        std::fs::write(h.dir.join("bin/token"), file)?;
        let loaded = h.call("re_load", json!({ "path": "bin/token" }))?;
        let handle = &loaded["handle"];

        for (tool, args) in [
            ("re_strings", json!({ "handle": handle })),
            (
                "re_decompile",
                json!({ "handle": handle, "address": fx.main }),
            ),
            (
                "re_disassemble",
                json!({ "handle": handle, "address": fx.main }),
            ),
        ] {
            let answer = h.call(tool, args)?.to_string();
            assert!(answer.contains("REDACTED"), "{tool}: {answer}");
            for secret in [head.as_str(), &part(1), "hunter2"] {
                assert!(!answer.contains(secret), "{tool}: {answer}");
            }
        }

        // A page that starts in the middle of the token is a part of it all the same.
        let inside = ELF_RODATA + 100;
        let listed = h.call(
            "re_disassemble",
            json!({ "handle": handle, "address": inside, "length": 64 }),
        )?;
        let lines = listed["items"].as_array().ok_or("no lines")?;
        assert!(!lines.is_empty());
        for line in lines {
            assert_eq!(
                (&line["bytes"], &line["mnemonic"], &line["operands"]),
                (&json!("[REDACTED]"), &json!("[REDACTED]"), &json!("")),
                "{line}"
            );
        }
        let hits = h.call(
            "re_search",
            json!({ "handle": handle, "kind": "bytes", "pattern": "65 79 4a ?? ?? ?? ?? ??" }),
        )?;
        assert_eq!(hits["items"][0]["addr"], ELF_RODATA);
        assert_eq!(hits["items"][0]["text"], "[REDACTED]");
        // Code is shown as it is.
        let code = h.call(
            "re_search",
            json!({ "handle": handle, "kind": "bytes", "pattern": "55 48 89 e5" }),
        )?;
        assert_eq!(code["items"][0]["text"], "55 48 89 e5");
        Ok(())
    }

    #[test]
    fn an_agent_is_told_that_a_module_cannot_hold_a_finding_yet() -> TestResult {
        let mut h = Harness::new("unrecorded")?;
        let module = wasm_with(b"hello")?;
        std::fs::write(h.dir.join("app.wasm"), &module)?;
        let answer = h.call("re_wasm", json!({ "path": "app.wasm" }))?;
        assert_eq!(answer["note"], NOT_RECORDED);
        let refused = h
            .call(
                "record_finding",
                json!({
                    "title": "Debug data",
                    "cwe": "CWE-489",
                    "severity": "low",
                    "summary": "The module has debug data.",
                    "counterevidence": "none found",
                    "evidence": [{
                        "file": "app.wasm",
                        "blake3": content_hash(&module),
                        "address": 0,
                        "quote": "hello there",
                    }]
                }),
            )
            .err()
            .ok_or("a finding in a module was recorded")?;
        assert!(refused.contains(NOT_RECORDED), "{refused}");
        Ok(())
    }

    #[test]
    fn a_ninth_binary_takes_the_place_of_the_one_unused_for_longest() -> TestResult {
        let mut h = Harness::new("ninth")?;
        let mut handles = Vec::new();
        for n in 0..=MAX_RE_LOADED {
            if n == MAX_RE_LOADED {
                // The first is used again, so the second is the one to go.
                h.call("re_functions", json!({ "handle": handles[0] }))?;
            }
            let path = format!("bin/{n}");
            let file = [tiny_elf(), vec![1; n + 1]].concat();
            std::fs::write(h.dir.join(&path), file)?;
            handles.push(h.call("re_load", json!({ "path": path }))?["handle"].clone());
        }
        assert_eq!(h.session.loaded.len(), MAX_RE_LOADED);
        for (n, handle) in handles.iter().enumerate() {
            let listed = h.call("re_functions", json!({ "handle": handle }));
            match listed {
                Err(why) if n == 1 => assert!(why.contains("re_load"), "{why}"),
                listed => assert!(n != 1 && listed.is_ok(), "{n}: {listed:?}"),
            }
        }
        Ok(())
    }

    #[test]
    fn mcp_re_load_refuses_paths_outside_the_workspace() -> TestResult {
        let mut h = Harness::new("escape")?;
        let outside = tmp_workspace("escape-outside")?;
        std::fs::write(outside.join("secret.bin"), tiny_elf())?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("secret.bin"), h.dir.join("link.bin"))?;
        let outside_abs = outside.join("secret.bin").display().to_string();
        let mut bad = vec![
            "../secret.bin",
            "bin/../../secret.bin",
            "/etc/passwd",
            outside_abs.as_str(),
        ];
        if cfg!(unix) {
            bad.push("link.bin");
        }
        for path in bad {
            let err = h
                .call("re_load", json!({ "path": path }))
                .err()
                .ok_or("expected an error")?;
            assert!(err.contains("outside the workspace"), "{path}: {err}");
        }
        let err = h
            .call("re_load", json!({ "path": "missing.bin" }))
            .err()
            .ok_or("missing")?;
        assert!(err.contains("does not exist"), "{err}");
        std::fs::write(h.dir.join("notes.txt"), b"plain text")?;
        assert!(h.call("re_load", json!({ "path": "notes.txt" })).is_err());
        assert!(h.session.loaded.is_empty());
        let _ = std::fs::remove_dir_all(&outside);
        Ok(())
    }

    #[test]
    fn mcp_re_tools_refuse_oversized_and_malformed_requests() -> TestResult {
        let mut h = Harness::new("oversized")?;
        let handle = h.load()?;
        let huge = 10_000;
        let cases = [
            (
                "re_load",
                json!({ "path": "a".repeat(MAX_RE_PATH_BYTES + 1) }),
            ),
            ("re_functions", json!({ "handle": handle, "limit": huge })),
            (
                "re_functions",
                json!({ "handle": handle, "filter": "f".repeat(MAX_RE_SEARCH_TEXT + 1) }),
            ),
            (
                "re_disassemble",
                json!({ "handle": handle, "address": MAIN, "limit": huge }),
            ),
            (
                "re_disassemble",
                json!({ "handle": handle, "address": MAIN, "length": MAX_RE_RANGE_BYTES + 1 }),
            ),
            (
                "re_decompile",
                json!({ "handle": handle, "address": MAIN, "limit": huge }),
            ),
            (
                "re_xrefs",
                json!({ "handle": handle, "address": MAIN, "direction": "to", "limit": huge }),
            ),
            ("re_strings", json!({ "handle": handle, "limit": huge })),
            ("re_imports", json!({ "handle": handle, "limit": huge })),
            ("re_exports", json!({ "handle": handle, "limit": 0 })),
            (
                "re_search",
                json!({ "handle": handle, "kind": "string", "pattern": "p".repeat(MAX_RE_SEARCH_TEXT + 1) }),
            ),
            (
                "re_search",
                json!({ "handle": handle, "kind": "bytes", "pattern": "41".repeat(MAX_RE_PATTERN_BYTES + 1) }),
            ),
            (
                "re_rename",
                json!({ "handle": handle, "address": MAIN, "name": "n".repeat(129) }),
            ),
            (
                "re_comment",
                json!({ "handle": handle, "address": MAIN, "comment": "c".repeat(2049) }),
            ),
            // Malformed: unknown handle, bad handle, extra parameter, bad address, unmapped address.
            ("re_functions", json!({ "handle": "0123456789abcdef" })),
            ("re_functions", json!({ "handle": "../../etc/passwd" })),
            (
                "re_functions",
                json!({ "handle": handle, "path": "/etc/passwd" }),
            ),
            (
                "re_decompile",
                json!({ "handle": handle, "address": "0xzz" }),
            ),
            ("re_decompile", json!({ "handle": handle, "address": 1 })),
            (
                "re_xrefs",
                json!({ "handle": handle, "address": MAIN, "direction": "sideways" }),
            ),
            (
                "re_rename",
                json!({ "handle": handle, "address": 1, "name": "x" }),
            ),
            (
                "re_rename",
                json!({ "handle": handle, "address": MAIN, "name": "../x" }),
            ),
        ];
        for (tool, args) in cases {
            let resp = h.rpc("tools/call", json!({ "name": tool, "arguments": args }));
            let err = resp
                .error
                .ok_or_else(|| format!("{tool} {args} should fail"))?;
            assert_eq!(err["code"], JSONRPC_INVALID_PARAMS, "{tool} {args}: {err}");
        }
        // Nothing was written by the refused edits.
        assert!(!h.dir.join("re").exists());
        Ok(())
    }

    #[test]
    fn mcp_re_session_bounds_the_memory_of_its_loaded_binaries() -> TestResult {
        let mut h = Harness::new("budget")?;
        let mut other = tiny_elf();
        other.push(1);
        std::fs::write(h.dir.join("bin/other"), other)?;
        h.load()?;
        let used = h.session.used();
        assert!(used >= tiny_elf().len(), "{used}");
        // Room for one analysis and less than a second, which takes the place of the first.
        h.session.budget = used + tiny_elf().len() / 2;
        h.call("re_load", json!({ "path": "bin/other" }))?;
        assert_eq!(h.session.loaded.len(), 1);
        assert!(h.session.used() <= h.session.budget);

        h.session.budget = tiny_elf().len() / 2;
        let err = h
            .call("re_load", json!({ "path": "bin/tiny" }))
            .err()
            .ok_or("a binary larger than the session may hold was loaded")?;
        assert!(err.contains("MiB"), "{err}");
        Ok(())
    }

    #[test]
    fn mcp_and_pane_edits_to_one_project_file_keep_each_others_names() -> TestResult {
        let mut h = Harness::new("merge")?;
        let handle = h.load()?;
        h.call(
            "re_rename",
            json!({ "handle": handle, "address": MAIN, "name": "agent_main" }),
        )?;
        // The desktop pane saves through the same function with the project it read at open.
        let root = WorkspaceRoot::open(&h.dir)?;
        let blake3 = content_hash(&tiny_elf());
        save_re_edit(&root, &blake3, ReEdit::Rename(HELPER, "pane_helper"))?;
        // The MCP session's copy predates the pane's edit; its next edit must keep it.
        h.call(
            "re_comment",
            json!({ "handle": handle, "address": MAIN, "comment": "entry" }),
        )?;
        let saved = load_re_project(&root, &blake3)?;
        assert_eq!(
            saved.names.get(&MAIN).map(String::as_str),
            Some("agent_main")
        );
        assert_eq!(
            saved.names.get(&HELPER).map(String::as_str),
            Some("pane_helper")
        );
        assert_eq!(saved.comments.get(&MAIN).map(String::as_str), Some("entry"));
        // The session shows what was saved.
        let listed = h.call("re_functions", json!({ "handle": handle }))?;
        assert!(listed.to_string().contains("pane_helper"), "{listed}");
        Ok(())
    }

    #[test]
    fn concurrent_saves_of_one_project_keep_every_edit() -> TestResult {
        // Two writers (as the desktop and `penta-cli mcp serve` would be) each save 40 names at
        // once, each through its own handle on the workspace: none is lost.
        let h = Harness::new("lock")?;
        let blake3 = content_hash(&tiny_elf());
        let writers: Vec<_> = (0..2u64)
            .map(|w| {
                let dir = h.dir.clone();
                let blake3 = blake3.clone();
                std::thread::spawn(move || -> Result<(), String> {
                    let root = WorkspaceRoot::open(&dir).map_err(|e| e.to_string())?;
                    for i in 0..40u64 {
                        let name = format!("w{w}_n{i}");
                        save_re_edit(
                            &root,
                            &blake3,
                            ReEdit::Rename(0x1000 + w * 0x100 + i, &name),
                        )
                        .map_err(|e| e.to_string())?;
                    }
                    Ok(())
                })
            })
            .collect();
        for w in writers {
            w.join().map_err(|_| "writer panicked")??;
        }
        let root = WorkspaceRoot::open(&h.dir)?;
        let saved = load_re_project(&root, &blake3)?;
        assert_eq!(saved.names.len(), 80, "{:?}", saved.names);
        Ok(())
    }

    #[test]
    fn an_oversized_project_file_is_refused_without_reading_it_whole() -> TestResult {
        let h = Harness::new("bigproject")?;
        let blake3 = content_hash(&tiny_elf());
        let path = h.dir.join(project_path(&blake3));
        std::fs::create_dir_all(path.parent().ok_or("parent")?)?;
        std::fs::write(&path, vec![b' '; MAX_RE_PROJECT_BYTES + 1])?;
        let root = WorkspaceRoot::open(&h.dir)?;
        let err = load_re_project(&root, &blake3)
            .err()
            .ok_or("an oversized project should be refused")?;
        assert!(
            matches!(
                err,
                ReProjectError::File {
                    error: FsConfinementError::TooLarge { .. },
                    ..
                }
            ),
            "{err}"
        );
        Ok(())
    }

    #[test]
    fn an_edit_that_would_make_the_project_unreadable_is_refused_before_writing() -> TestResult {
        let h = Harness::new("fullproject")?;
        let blake3 = content_hash(&tiny_elf());
        let root = WorkspaceRoot::open(&h.dir)?;
        // The most 2 KiB comments a project file can hold, found by halving.
        let text = "c".repeat(domain::re::project::MAX_RE_COMMENT_BYTES);
        let with = |n: u64| -> Result<Project, ReError> {
            let mut p = Project::new(&blake3);
            for a in 0..n {
                p.comment(a, &text)?;
            }
            Ok(p)
        };
        let (mut fits, mut over) = (1u64, 9_000u64);
        while over - fits > 1 {
            let mid = u64::midpoint(fits, over);
            if with(mid)?.to_json().is_ok() {
                fits = mid;
            } else {
                over = mid;
            }
        }
        let full = with(fits)?.to_json()?;
        let path = project_path(&blake3);
        root.write_bytes_atomic(&path, full.as_bytes())?;
        let err = save_re_edit(&root, &blake3, ReEdit::Comment(fits, &text))
            .err()
            .ok_or("an edit past the file cap should be refused")?;
        assert!(
            matches!(&err, ReProjectError::Edit(ReError::Limit(_))),
            "{err}"
        );
        // The file is as it was, and still loads.
        assert_eq!(std::fs::read_to_string(h.dir.join(&path))?, full);
        assert_eq!(load_re_project(&root, &blake3)?.comments.len() as u64, fits);
        Ok(())
    }

    #[test]
    fn a_save_waits_a_bounded_time_for_a_held_lock_then_reports_busy() -> TestResult {
        let h = Harness::new("busy")?;
        let blake3 = content_hash(&tiny_elf());
        let root = WorkspaceRoot::open(&h.dir)?;
        // Another writer holds the lock and does not let go.
        let held = root.lock_exclusive(project_lock_path(&blake3), Duration::ZERO)?;
        let other = WorkspaceRoot::open(&h.dir)?;
        let started = std::time::Instant::now();
        let err = save_re_edit_waiting(
            &other,
            &blake3,
            ReEdit::Rename(0x1000, "late"),
            Duration::from_millis(200),
        )
        .err()
        .ok_or("a save behind a held lock should give up")?;
        let took = started.elapsed();
        assert!(matches!(err, ReProjectError::Busy { .. }), "{err}");
        assert!(err.to_string().contains("busy"), "{err}");
        assert!(
            took >= Duration::from_millis(200) && took < Duration::from_secs(5),
            "{took:?}"
        );
        assert!(!h.dir.join(project_path(&blake3)).exists());
        drop(held);
        save_re_edit_waiting(
            &other,
            &blake3,
            ReEdit::Rename(0x1000, "late"),
            Duration::from_millis(200),
        )?;
        Ok(())
    }

    #[test]
    fn an_analysis_that_would_pass_the_session_budget_stops_before_holding_it() -> TestResult {
        let mut h = Harness::new("analysisbudget")?;
        // Room for the file's bytes, none for what the analysis builds from them.
        h.session.budget = tiny_elf().len();
        let err = h
            .call("re_load", json!({ "path": "bin/tiny" }))
            .err()
            .ok_or("the analysis should not fit")?;
        assert!(err.contains("memory"), "{err}");
        assert!(h.session.loaded.is_empty());
        Ok(())
    }
}
