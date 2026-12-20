//! Static reverse-engineering tools (`re_*`) on Penta's MCP server.
//!
//! A [`ReSession`] holds the binaries loaded during one `penta mcp serve` run. Files are read
//! and project files written only through `policy::WorkspaceRoot`, so a path outside
//! the workspace (`..`, absolute, a symlink out of it) is refused. Every list is paged
//! (`limit` 1..=200) and every response is capped at [`MAX_RE_RESPONSE_BYTES`].

use std::collections::BTreeMap;
use std::path::PathBuf;

use domain::re::{
    Binary, Control, MAX_RE_BINARY_BYTES, MAX_RE_PATTERN_BYTES, MAX_RE_PROJECT_BYTES,
    MAX_RE_RANGE_BYTES, MAX_RE_SEARCH_HITS, MAX_RE_SEARCH_TEXT, Project, ReError, SearchKind,
    Status, Target, absence_note, content_hash, project_path,
};
use domain::static_re::{MAX_RE_PAGE_LIMIT, PagedReQuery, PagedReResult};
use policy::{FsConfinementError, WorkspaceRoot};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::{JSONRPC_INVALID_PARAMS, JSONRPC_SERVER_ERROR};

/// Most binaries one session keeps loaded.
pub const MAX_RE_LOADED: usize = 8;
/// Most memory the analyses one session keeps loaded may hold together
/// ([`Binary::footprint`]).
pub const MAX_RE_SESSION_BYTES: usize = 512 * 1024 * 1024;
/// Largest response text one `re_*` call returns.
pub const MAX_RE_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_RE_PATH_BYTES: usize = 1024;
const DEFAULT_LIMIT: usize = 50;

type ToolResult = Result<Value, (i64, String)>;

/// Binaries loaded through `re_load` in one MCP server run.
#[derive(Debug)]
pub struct ReSession {
    root: PathBuf,
    loaded: BTreeMap<String, Loaded>,
    /// The memory the loaded analyses may hold together.
    budget: usize,
}

#[derive(Debug)]
struct Loaded {
    path: String,
    bin: Binary,
    project: Project,
    footprint: usize,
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
/// lock on `re/<blake3>.lock`, so two processes (the desktop and `penta mcp serve`) saving at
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
        format!("no binary is loaded with handle '{handle}'; call re_load first"),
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

/// `payload` with the answer's `status` and `partial_reasons` added, and, when `empty`, the
/// note that an empty answer is not proof of absence.
fn respond_with_status(payload: &impl Serialize, status: &Status, empty: bool) -> ToolResult {
    let mut v = serde_json::to_value(payload).map_err(|e| (JSONRPC_SERVER_ERROR, e.to_string()))?;
    if let Value::Object(m) = &mut v {
        m.insert("status".to_string(), json!(status.status));
        m.insert("partial_reasons".to_string(), json!(status.partial_reasons));
        if empty {
            m.insert("note".to_string(), json!(absence_note(status)));
        }
    }
    respond(&v)
}

/// A paged answer from `bin`, with the binary's completeness and `extra` reasons.
fn respond_paged<T: Serialize>(
    bin: &Binary,
    page: &PagedReResult<T>,
    extra: impl IntoIterator<Item = String>,
) -> ToolResult {
    let status = bin.status().with(extra);
    respond_with_status(page, &status, page.items.is_empty())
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
pub(super) fn tool_descriptors() -> Vec<Value> {
    let paged_note = format!(
        "Paged: limit 1 to {MAX_RE_PAGE_LIMIT}; responses over {MAX_RE_RESPONSE_BYTES} bytes are refused."
    );
    vec![
        json!({
            "name": "re_load",
            "description": format!(
                "Load an ELF, Mach-O (thin or fat) or PE file from the workspace and analyse it: sections, symbols, imports, exports, strings, functions, basic blocks and cross-references. The path is relative to the workspace root; paths outside it, including symlinks that lead out, are refused. Files over {MAX_RE_BINARY_BYTES} bytes are refused. Disassembly covers x86, x86-64 and AArch64 only; jump tables are not followed. At most {MAX_RE_LOADED} binaries stay loaded. Returns a handle for the other re_ tools and a summary. User names and comments are kept in re/<blake3>.json in the workspace."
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
            "description": format!("Disassemble the function holding an address, or a raw range of up to {MAX_RE_RANGE_BYTES} bytes when length is given. Each line has the address, bytes, mnemonic, operands with names resolved, the label, the user's comment and what a referenced address holds. With include_blocks the function's basic blocks and control-flow edges are added. {paged_note}"),
            "inputSchema": schema(&["handle", "address"], props(vec![
                ("handle", handle_prop()),
                ("address", address_prop("Function start, an address inside a function, or the start of the range.")),
                ("length", json!({ "type": "integer", "minimum": 1, "maximum": MAX_RE_RANGE_BYTES, "description": "Disassemble this many bytes from address instead of a function." })),
                ("include_blocks", json!({ "type": "boolean", "default": false, "description": "Add the function's blocks and edges (at most 4096 blocks)." })),
            ]), true)
        }),
        json!({
            "name": "re_decompile",
            "description": format!("Structured pseudo-C of the function holding an address, paged by line. Loops and if/else are recovered where the graph allows; anything else is a labelled goto. Calls show the callee's name and string literals are inlined, but there are no types, variables or call arguments, and instructions without a translation appear as __asm(\"...\"). `lines.items` are the pseudo-C lines as text; the parallel `evidence` array (same length and order) gives, per line, addr, size, bytes and file_offset of the lowest instruction it comes from (none for braces and labels; source_is says when the line merges several instructions). The answer has status complete or partial with partial_reasons (indirect jumps, untranslated instructions, cut functions), the names' named_by (user, import, symbol_table, heuristic), and which keys are inferred and which are observed. {paged_note}"),
            "inputSchema": schema(&["handle", "address"], props(vec![
                ("handle", handle_prop()),
                ("address", address_prop("Function start or an address inside the function.")),
            ]), true)
        }),
        json!({
            "name": "re_value_origin",
            "description": "Where the value of a register comes from just before the instruction at an address, searched backwards through the function (x86-64 and AArch64). Sources are constant (with the string literal or symbol it points at), parameter, call_result (with the callee), load and unknown (with the reason); each cites the instruction that makes it (address, bytes, file offset, text) and lists the copies and arithmetic between. Frame-slot spills (`[rbp-8]`, `[sp, #8]`) are followed. With follow_callers (default true) each parameter lists what its direct callers pass there. Not SSA, no alias analysis: status is partial when a path was cut or guessed.",
            "inputSchema": schema(&["handle", "address"], props(vec![
                ("handle", handle_prop()),
                ("address", address_prop("The instruction the question is asked before (an instruction start inside a function).")),
                ("register", json!({ "type": "string", "maxLength": 16, "description": "Register name, such as rdi, edi, x0 or w0. Give this or arg." })),
                ("arg", json!({ "type": "integer", "minimum": 0, "maximum": 7, "description": "Argument number from 0 in the platform's calling convention (System V and AAPCS64; Windows x64 for PE). Give this or register." })),
                ("follow_callers", json!({ "type": "boolean", "default": true, "description": "For a parameter, also list what each direct caller passes (one level)." })),
            ]), false)
        }),
        json!({
            "name": "re_caller_args",
            "description": "What each direct caller of a function passes in one argument: for every call (and tail jump) site, the call instruction and the possible sources of that argument register, as re_value_origin reports them (x86-64 and AArch64). Callers through pointers, from outside the binary or through the entry point are not listed; the answer says so with status partial.",
            "inputSchema": schema(&["handle", "function", "arg_index"], props(vec![
                ("handle", handle_prop()),
                ("function", address_prop("The function's start, or an address inside it.")),
                ("arg_index", json!({ "type": "integer", "minimum": 0, "maximum": 7, "description": "Argument number from 0." })),
            ]), false)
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
    ]
}

/// Run the `re_*` tool `name`, or `None` when `name` is not one.
pub(super) fn call(
    session: Option<&mut ReSession>,
    name: &str,
    args: Option<&Value>,
) -> Option<ToolResult> {
    if !name.starts_with("re_") {
        return None;
    }
    let known = [
        "re_load",
        "re_functions",
        "re_disassemble",
        "re_decompile",
        "re_value_origin",
        "re_caller_args",
        "re_xrefs",
        "re_strings",
        "re_imports",
        "re_exports",
        "re_search",
        "re_rename",
        "re_comment",
    ];
    if !known.contains(&name) {
        return None;
    }
    let Some(s) = session else {
        return Some(Err((
            JSONRPC_SERVER_ERROR,
            format!("{name} needs a workspace: run it through `penta mcp serve --workspace <dir>`"),
        )));
    };
    Some(match name {
        "re_load" => re_load(s, args),
        "re_functions" => re_functions(s, args),
        "re_disassemble" => re_disassemble(s, args),
        "re_decompile" => re_decompile(s, args),
        "re_value_origin" => re_value_origin(s, args),
        "re_caller_args" => re_caller_args(s, args),
        "re_xrefs" => re_xrefs(s, args),
        "re_strings" => re_strings(s, args),
        "re_imports" => re_imports(s, args),
        "re_exports" => re_exports(s, args),
        "re_search" => re_search(s, args),
        "re_rename" => re_edit(s, args, true),
        _ => re_edit(s, args, false),
    })
}

fn re_load(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_load", args, &["path"])?;
    let path = a.str_req("path", MAX_RE_PATH_BYTES)?;
    let root = s.workspace()?;
    let bytes = root
        .read_bytes(path, MAX_RE_BINARY_BYTES as u64)
        .map_err(|e| map_fs(path, e))?;
    let blake3 = content_hash(&bytes);
    let handle = blake3[..16].to_string();
    // The caps are checked before the analysis, which is the costly part.
    if let Some(l) = s.loaded.get_mut(&handle) {
        l.project = load_re_project(&root, &blake3).map_err(map_project)?;
        l.path = path.to_string();
        let summary = l.bin.summary();
        return respond(&json!({ "handle": handle, "path": path, "summary": summary }));
    }
    if s.loaded.len() >= MAX_RE_LOADED {
        return Err(invalid(format!(
            "{MAX_RE_LOADED} binaries are already loaded in this session"
        )));
    }
    let used = s.used();
    let over_budget = |more: usize| used.saturating_add(more) > s.budget;
    if over_budget(bytes.len()) {
        return Err(invalid(format!(
            "the binaries loaded in this session already hold {} MiB of the {} MiB allowed",
            used >> 20,
            s.budget >> 20
        )));
    }
    let project = load_re_project(&root, &blake3).map_err(map_project)?;
    // The analysis charges what it collects to what is left, and stops before passing it.
    let left = s.budget.saturating_sub(used) as u64;
    let bin = Binary::analyze(bytes, &Control::with_budget(left)).map_err(map_re)?;
    let footprint = bin.footprint();
    if over_budget(footprint) {
        return Err(invalid(format!(
            "analysing '{path}' takes {} MiB, more than the {} MiB left in this session",
            footprint >> 20,
            s.budget.saturating_sub(used) >> 20
        )));
    }
    let summary = bin.summary();
    s.loaded.insert(
        handle.clone(),
        Loaded {
            path: path.to_string(),
            bin,
            project,
            footprint,
        },
    );
    respond(&json!({ "handle": handle, "path": path, "summary": summary }))
}

fn re_functions(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new(
        "re_functions",
        args,
        &["handle", "filter", "offset", "limit"],
    )?;
    let l = s.get(a.handle()?)?;
    let filter = a.str_opt("filter", MAX_RE_SEARCH_TEXT)?;
    let page = l
        .bin
        .functions(&l.project, filter, a.page()?)
        .map_err(map_re)?;
    respond_paged(&l.bin, &page, [])
}

fn re_disassemble(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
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
        let lines = l
            .bin
            .disassemble_range(&l.project, addr, len as u64, page)
            .map_err(map_re)?;
        return respond_paged(&l.bin, &lines, []);
    }
    let lines = l
        .bin
        .disassemble_function(&l.project, addr, page)
        .map_err(map_re)?;
    if blocks {
        let graph = l.bin.graph(&l.project, addr).map_err(map_re)?;
        let status = l.bin.status();
        return respond_with_status(
            &json!({ "listing": lines, "graph": graph }),
            &status,
            lines.items.is_empty(),
        );
    }
    respond_paged(&l.bin, &lines, [])
}

fn re_decompile(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new(
        "re_decompile",
        args,
        &["handle", "address", "offset", "limit"],
    )?;
    let l = s.get(a.handle()?)?;
    let addr = a.address("address")?;
    let evidence = l
        .bin
        .decompile_evidence(&l.project, addr, a.page()?)
        .map_err(map_re)?;
    respond(&evidence)
}

fn re_value_origin(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new(
        "re_value_origin",
        args,
        &["handle", "address", "register", "arg", "follow_callers"],
    )?;
    let l = s.get(a.handle()?)?;
    let addr = a.address("address")?;
    let target = match (a.str_opt("register", 16)?, a.usize_opt("arg")?) {
        (Some(r), None) => Target::Register(r.to_string()),
        (None, Some(n)) => Target::Arg(n),
        _ => {
            return Err(invalid(
                "re_value_origin needs exactly one of 'register' and 'arg'",
            ));
        }
    };
    let follow = match a.map.get("follow_callers") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(invalid(
                "'follow_callers' for re_value_origin must be true or false",
            ));
        }
    };
    let out = l
        .bin
        .value_origin(&l.project, addr, &target, follow)
        .map_err(map_re)?;
    respond(&out)
}

fn re_caller_args(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_caller_args", args, &["handle", "function", "arg_index"])?;
    let l = s.get(a.handle()?)?;
    let func = a.address("function")?;
    let index = a
        .usize_opt("arg_index")?
        .ok_or_else(|| invalid("re_caller_args needs the integer parameter 'arg_index'"))?;
    let out = l.bin.caller_args(&l.project, func, index).map_err(map_re)?;
    respond(&out)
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
    respond_paged(
        &l.bin,
        &res,
        [
            "only references encoded in instructions are found: calls through registers, jump tables and computed addresses are not"
                .to_string(),
        ],
    )
}

fn re_strings(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_strings", args, &["handle", "filter", "offset", "limit"])?;
    let l = s.get(a.handle()?)?;
    let filter = a.str_opt("filter", MAX_RE_SEARCH_TEXT)?;
    let page = l.bin.strings(filter, a.page()?).map_err(map_re)?;
    respond_paged(&l.bin, &page, [])
}

fn re_imports(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_imports", args, &["handle", "offset", "limit"])?;
    let l = s.get(a.handle()?)?;
    let page = l.bin.imports(a.page()?).map_err(map_re)?;
    respond_paged(&l.bin, &page, [])
}

fn re_exports(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
    let a = Args::new("re_exports", args, &["handle", "offset", "limit"])?;
    let l = s.get(a.handle()?)?;
    let page = l.bin.exports(a.page()?).map_err(map_re)?;
    respond_paged(&l.bin, &page, [])
}

fn re_search(s: &mut ReSession, args: Option<&Value>) -> ToolResult {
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
    let page = l
        .bin
        .search(&l.project, kind, pattern, a.page()?)
        .map_err(map_re)?;
    let capped = (page.total >= MAX_RE_SEARCH_HITS).then(|| {
        format!("the search stopped at {MAX_RE_SEARCH_HITS} hits; later matches are not listed")
    });
    respond_paged(&l.bin, &page, capped)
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
    use super::super::{
        JsonRpcRequest, handle_mcp_server_request_with_re, screen_mcp_tool_metadata,
    };
    use super::*;
    use domain::WorkspaceStore;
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
    }

    impl Harness {
        fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let dir = tmp_workspace(label)?;
            std::fs::create_dir_all(dir.join("bin"))?;
            std::fs::write(dir.join("bin/tiny"), tiny_elf())?;
            Ok(Self {
                store: WorkspaceStore::open_in_memory()?,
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
            handle_mcp_server_request_with_re(&req, &self.store, None, Some(&mut self.session))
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
    fn mcp_re_tools_are_listed_with_safe_closed_schemas_only_with_a_session() -> TestResult {
        let mut h = Harness::new("list")?;
        let resp = h.rpc("tools/list", json!({}));
        let tools = resp
            .result
            .as_ref()
            .and_then(|r| r["tools"].as_array())
            .ok_or("tools")?
            .clone();
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        for n in [
            "query_binary_re",
            "re_load",
            "re_functions",
            "re_disassemble",
            "re_decompile",
            "re_value_origin",
            "re_caller_args",
            "re_xrefs",
            "re_strings",
            "re_imports",
            "re_exports",
            "re_search",
            "re_rename",
            "re_comment",
        ] {
            assert!(names.contains(&n), "{n} missing from {names:?}");
        }
        for t in tools
            .iter()
            .filter(|t| t["name"].as_str().is_some_and(|n| n.starts_with("re_")))
        {
            let name = t["name"].as_str().unwrap_or_default();
            let desc = t["description"].as_str().unwrap_or_default();
            assert!(
                screen_mcp_tool_metadata(name, desc, &t["inputSchema"]).is_empty(),
                "{name}"
            );
            assert_eq!(
                t["inputSchema"]["additionalProperties"],
                json!(false),
                "{name}"
            );
        }
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: json!(1),
            method: "tools/list".to_string(),
            params: json!({}),
        };
        let plain = handle_mcp_server_request_with_re(&req, &h.store, None, None);
        let plain_names = plain
            .result
            .as_ref()
            .and_then(|r| r["tools"].as_array())
            .map_or(0, Vec::len);
        assert_eq!(plain_names, 5);
        let no_session = handle_mcp_server_request_with_re(
            &JsonRpcRequest {
                method: "tools/call".to_string(),
                params: json!({ "name": "re_load", "arguments": { "path": "bin/tiny" } }),
                ..req
            },
            &h.store,
            None,
            None,
        );
        assert!(no_session.error.is_some());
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
    fn mcp_re_answers_carry_evidence_status_and_the_absence_note() -> TestResult {
        let mut h = Harness::new("evidence")?;
        let handle = h.load()?;
        let dec = h.call(
            "re_decompile",
            json!({ "handle": handle, "address": "401000" }),
        )?;
        assert_eq!(dec["status"], "complete");
        assert_eq!(dec["function"]["named_by"], "symbol_table");
        // `lines.items` stays plain strings; `evidence` is parallel to it.
        assert_eq!(
            dec["lines"]["items"].as_array().map(Vec::len),
            dec["evidence"].as_array().map(Vec::len)
        );
        assert!(dec["lines"]["items"][0].is_string());
        let call = dec["evidence"]
            .as_array()
            .ok_or("evidence")?
            .iter()
            .find(|l| {
                l["text"]
                    .as_str()
                    .is_some_and(|t| t.contains("FUN_401010();"))
            })
            .ok_or("call line")?;
        assert_eq!(call["addr"], MAIN + 11);
        assert_eq!(
            call["bytes"].as_str().map(|b| b.split(' ').count()),
            Some(5)
        );
        assert!(call["file_offset"].is_u64());
        assert!(dec["inferred"].as_array().is_some_and(|a| !a.is_empty()));

        let dis = h.call(
            "re_disassemble",
            json!({ "handle": handle, "address": MAIN }),
        )?;
        assert_eq!(dis["items"][0]["size"], 1);
        assert_eq!(dis["items"][0]["file_offset"], 0x1000);
        assert_eq!(dis["status"], "complete");
        assert!(dis.get("note").is_none());

        // Nothing refers to the middle of main: an empty answer that says what it does not prove.
        let none = h.call(
            "re_xrefs",
            json!({ "handle": handle, "address": MAIN + 1, "direction": "to" }),
        )?;
        assert_eq!(none["total"], 0);
        assert_eq!(none["status"], "partial");
        assert!(
            none["note"]
                .as_str()
                .is_some_and(|n| n.contains("not proof of absence")),
            "{none}"
        );
        let strs = h.call("re_strings", json!({ "handle": handle, "filter": "zzzz" }))?;
        assert!(strs["note"].as_str().is_some());
        Ok(())
    }

    #[test]
    fn mcp_re_value_origin_and_caller_args_cite_instructions() -> TestResult {
        let mut h = Harness::new("flow")?;
        let handle = h.load()?;
        let origin = h.call(
            "re_value_origin",
            json!({ "handle": handle, "address": MAIN + 11, "arg": 0 }),
        )?;
        let src = &origin["sources"][0];
        assert_eq!(src["kind"], "constant");
        assert_eq!(src["literal"], "\"tool fixture\"");
        assert_eq!(src["produced_by"]["addr"], MAIN + 4);
        assert!(
            src["produced_by"]["text"]
                .as_str()
                .is_some_and(|t| t.starts_with("lea rdi"))
        );
        assert_eq!(origin["status"], "complete");

        let callers = h.call(
            "re_caller_args",
            json!({ "handle": handle, "function": HELPER, "arg_index": 0 }),
        )?;
        assert_eq!(callers["call_sites"][0]["call_site"]["addr"], MAIN + 11);
        assert_eq!(callers["call_sites"][0]["sources"][0]["kind"], "constant");
        assert_eq!(callers["call_sites"][0]["caller_name"], "main");

        for bad in [
            json!({ "handle": handle, "address": MAIN + 11 }),
            json!({ "handle": handle, "address": MAIN + 11, "arg": 0, "register": "rdi" }),
            json!({ "handle": handle, "address": MAIN + 11, "register": "bogus" }),
            json!({ "handle": handle, "address": MAIN + 12, "arg": 0 }),
        ] {
            assert!(h.call("re_value_origin", bad.clone()).is_err(), "{bad}");
        }
        assert!(
            h.call(
                "re_caller_args",
                json!({ "handle": handle, "function": HELPER })
            )
            .is_err()
        );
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
    fn mcp_re_session_keeps_at_most_eight_binaries() -> TestResult {
        let mut h = Harness::new("cap")?;
        let base = tiny_elf();
        for i in 0..=MAX_RE_LOADED {
            let mut b = base.clone();
            b.push(i as u8);
            std::fs::write(h.dir.join(format!("bin/t{i}")), b)?;
        }
        for i in 0..MAX_RE_LOADED {
            h.call("re_load", json!({ "path": format!("bin/t{i}") }))?;
        }
        let err = h
            .call(
                "re_load",
                json!({ "path": format!("bin/t{MAX_RE_LOADED}") }),
            )
            .err()
            .ok_or("ninth load should fail")?;
        assert!(err.contains("already loaded"), "{err}");
        // Loading one that is already open still works.
        h.call("re_load", json!({ "path": "bin/t0" }))?;
        // The cap is checked before the analysis: a file that is not a binary is refused for
        // the cap, not after being parsed.
        std::fs::write(h.dir.join("bin/notes.txt"), b"not a binary")?;
        let err = h
            .call("re_load", json!({ "path": "bin/notes.txt" }))
            .err()
            .ok_or("a ninth file should be refused")?;
        assert!(err.contains("already loaded"), "{err}");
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
        // Room for the first analysis and less than a second.
        h.session.budget = used + tiny_elf().len() / 2;
        let err = h
            .call("re_load", json!({ "path": "bin/other" }))
            .err()
            .ok_or("the second binary should not fit")?;
        assert!(err.contains("MiB"), "{err}");
        assert_eq!(h.session.loaded.len(), 1);
        h.session.budget = used * 3;
        h.call("re_load", json!({ "path": "bin/other" }))?;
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
        // Two writers (as the desktop and `penta mcp serve` would be) each save 40 names at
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
