//! A script a person runs: `run(msg)`, which may send requests and record findings.
//!
//! Only a run has `penta.send`, `penta.finding`, `penta.log` and `penta.sleep`; traffic hooks,
//! output parsers and a hook test get none of them, so a send cannot start another script.
//!
//! Every send is a recorded replay under the policy and traffic settings it is given: scope is
//! judged for each request, a `Host` header naming another host is refused, a `{{vault:…}}`
//! handle is refused (no vault is attached), and the workspace's pacer, host rules, hooks and
//! upstream apply; session rules do not. Redirects are not followed. The limits of
//! [`ScriptLimits`] end a run, as do Stop and Stop all, and a script cannot catch that away.
//! The memory limit is the exception: going over it is an error where it happens, which the
//! script may catch and go on, still within the limit.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use domain::{BlobStore, EventBus, HeaderList, TrafficRecord, TrafficState, WorkspaceStore};
use mlua::{Lua, LuaSerdeExt, MultiValue, Value as LuaValue, VmState};
use policy::ScopePolicy;
use proxy::model_view::ModelView;
use proxy::replay::{ReplayError, ReplayOptions, ReplayRequest, ReplayResponse};
use proxy::suite::ToolSource;
use proxy::{ProxyPipelineControls, replay_with_options};
use serde_json::{Value, json};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::luau::{
    Decoded, attach_header_list, load_script, sandboxed_lua, set_decoders,
    validate_lua_value_bounds,
};
use crate::record::{Evidence, Ledger, Report, Reporter};

/// The longest one `penta.sleep` waits.
const MAX_SLEEP_MS: f64 = 60_000.0;
/// The longest log line kept, in characters.
const MAX_LOG_LINE_CHARS: usize = 4_000;
/// Interrupts a run may take before it has sent anything.
const BASE_COMPUTE: u64 = 20_000_000;
/// Interrupts each request sent and each response byte handed to the script add, so a loop over
/// many answers can finish.
const COMPUTE_PER_REQUEST: u64 = 200_000;
const COMPUTE_PER_BYTE: u64 = 4;
/// Interrupts between two looks at the clock and at Stop.
const LOOK_EVERY: u64 = 1_024;

/// What ends a run, apart from the script itself.
#[derive(Debug, Clone, Copy)]
pub struct ScriptLimits {
    /// Requests sent, and names looked up in vain for one.
    pub requests: u32,
    /// Time from start to end, waiting included.
    pub wall: Duration,
    /// Response body bytes handed to the script.
    pub response_bytes: u64,
    /// Bytes the script's VM may hold.
    pub memory: usize,
    /// Log lines kept; later ones are counted and dropped.
    pub log_lines: usize,
    /// Interrupts, which only computing takes: an endless loop ends here.
    pub compute: u64,
}

impl Default for ScriptLimits {
    fn default() -> Self {
        Self {
            requests: 1_000,
            wall: Duration::from_secs(600),
            response_bytes: 256 * 1024 * 1024,
            memory: 64 * 1024 * 1024,
            log_lines: 1_000,
            compute: BASE_COMPUTE,
        }
    }
}

/// The limit that ended a run, with its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptLimit {
    Requests(u32),
    Time(Duration),
    ResponseBytes(u64),
    Memory(usize),
    Compute,
}

impl std::fmt::Display for ScriptLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Requests(n) => write!(f, "the limit of {n} requests was reached"),
            Self::Time(t) => write!(f, "the time limit of {} s was reached", t.as_secs()),
            Self::ResponseBytes(n) => {
                write!(f, "the limit of {n} bytes of responses was reached")
            }
            Self::Memory(n) => write!(f, "the memory limit of {} MiB was reached", n >> 20),
            Self::Compute => f.write_str("it computed for too long without ending"),
        }
    }
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptEnd {
    Done,
    /// The script failed; what Luau said.
    Failed(String),
    Stopped,
    Limit(ScriptLimit),
}

/// A finding a run recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunFinding {
    pub id: String,
    pub title: String,
    pub severity: String,
    /// The first exchange it cites.
    pub traffic_id: Option<i64>,
    /// It joined a finding already recorded at its place.
    pub joined: bool,
    /// What a person had decided about that finding, which stays.
    pub person_verdict: Option<String>,
}

/// What came of a run.
#[derive(Debug, Clone)]
pub struct ScriptReport {
    pub end: ScriptEnd,
    /// Requests that went out, or were on their way when the run ended.
    pub sent: u32,
    pub findings: Vec<RunFinding>,
    /// What `run` returned; `None` when it returned nothing or did not end by itself.
    pub value: Option<Value>,
    /// Log lines over the limit, which were not kept.
    pub dropped_lines: u64,
    pub duration: Duration,
}

/// Ends the run it was given to. Clones end the same run.
#[derive(Debug, Clone)]
pub struct ScriptCancel(Arc<watch::Sender<bool>>);

impl Default for ScriptCancel {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }
}

impl ScriptCancel {
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    async fn cancelled(&self) {
        // The sender is held by `self`, so it cannot close.
        let _ = self.0.subscribe().wait_for(|stop| *stop).await;
    }
}

/// The workspace a run sends and records in.
#[derive(Debug)]
pub struct ScriptHost {
    pub store: WorkspaceStore,
    pub blobs: BlobStore,
    pub bus: EventBus,
    /// Judges every request of the run.
    pub policy: ScopePolicy,
    /// The saved traffic settings: pacer, host rules, hooks, identity.
    pub pipeline: ProxyPipelineControls,
    /// Masks the text of a finding as it is stored.
    pub view: ModelView,
}

/// The message `run(msg)` gets for a recorded exchange.
///
/// Its bodies are not text: `requestBody` is the bytes that were on the wire, which the headers
/// describe, and `responseBody` (also `body`) has its content coding taken off, as the body of
/// a `penta.send` answer does. A body History does not hold all of is left out, and
/// `requestBodyMissing` or `responseBodyMissing` is then true.
#[derive(Debug, Clone)]
pub struct ScriptMessage {
    fields: Value,
    request_body: Option<Vec<u8>>,
    response_body: Option<Vec<u8>>,
}

#[must_use]
pub fn script_message(record: &TrafficRecord, blobs: &BlobStore) -> ScriptMessage {
    let headers = |json: &str| HeaderList::from_json(json).unwrap_or_default();
    let request = headers(&record.request_headers_json);
    let response = headers(&record.response_headers_json);
    let stored = |hash: &str| blobs.get(hash).ok();
    let request_body = match &record.request_blob_hash {
        _ if record.request_body_missing => None,
        Some(hash) => stored(hash),
        None => Some(Vec::new()),
    };
    let response_body = match &record.response_blob_hash {
        _ if record.response_body_cut() => None,
        Some(hash) => stored(hash).and_then(|raw| {
            match response.get_joined("content-encoding") {
                Some(coding) => match proxy::decode_http_body(
                    Some(&coding),
                    &raw,
                    proxy::DEFAULT_MAX_DECODED_BYTES,
                ) {
                    Ok(decoded) => Some(decoded.bytes),
                    // Too large to unpack: part of it would pass for all of it.
                    Err(proxy::EncodingError::LimitExceeded { .. }) => None,
                    Err(_) => Some(raw),
                },
                None => Some(raw),
            }
        }),
        // No body is an empty one only when the whole answer came and was kept.
        None => (record.state == TrafficState::Complete
            && record.status_code != 0
            && !record.state_reason.contains("response body"))
        .then(Vec::new),
    };
    let map = |headers: &HeaderList| {
        headers
            .iter()
            .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
            .collect::<serde_json::Map<_, _>>()
    };
    let scheme = match record.scheme {
        domain::TrafficScheme::Https => "https",
        domain::TrafficScheme::Unknown if record.host.ends_with(":443") => "https",
        _ => "http",
    };
    let mut fields = json!({
        "id": record.id,
        "url": format!("{scheme}://{}{}", record.host, record.path),
        "method": record.method,
        "host": record.host,
        "path": record.path,
        "statusCode": record.status_code,
        "headers": request,
        "requestHeaders": map(&request),
        "responseHeaders": map(&response),
    });
    if request_body.is_none() {
        fields["requestBodyMissing"] = Value::Bool(true);
    }
    if response_body.is_none() {
        fields["responseBodyMissing"] = Value::Bool(true);
    }
    ScriptMessage {
        fields,
        request_body,
        response_body,
    }
}

impl ScriptMessage {
    fn to_lua(&self, lua: &Lua) -> Result<LuaValue, mlua::Error> {
        let argument = lua.to_value(&self.fields)?;
        let LuaValue::Table(table) = &argument else {
            return Ok(argument);
        };
        attach_header_list(lua, table, self.fields.get("headers"))
            .map_err(mlua::Error::external)?;
        if let Some(body) = &self.request_body {
            table.raw_set("requestBody", lua.create_string(body)?)?;
        }
        if let Some(body) = &self.response_body {
            let body = lua.create_string(body)?;
            table.raw_set("body", &body)?;
            table.raw_set("responseBody", body)?;
        }
        Ok(argument)
    }
}

/// A copy of `value`, which a script returned, with its strings made text, so that one holding
/// a body's bytes can be shown. Its depth and size have been checked.
fn readable(value: LuaValue, lua: &Lua) -> Result<LuaValue, mlua::Error> {
    match value {
        LuaValue::String(s) if std::str::from_utf8(&s.as_bytes()).is_err() => {
            let text = String::from_utf8_lossy(&s.as_bytes()).into_owned();
            lua.create_string(&text).map(LuaValue::String)
        }
        LuaValue::Table(table) => {
            let list = !table.raw_get::<LuaValue>(1)?.is_nil();
            // The script may have frozen its own.
            let copy = lua.create_table()?;
            for pair in table.pairs::<LuaValue, LuaValue>() {
                let (key, value) = pair?;
                // Keys that differ stay different, and only a list is numbered.
                let key = match key {
                    LuaValue::String(s) if std::str::from_utf8(&s.as_bytes()).is_err() => {
                        lua.to_value(&s.as_bytes().escape_ascii().to_string())?
                    }
                    LuaValue::Integer(number) if !list => lua.to_value(&number.to_string())?,
                    LuaValue::Number(number) if !list => lua.to_value(&number.to_string())?,
                    key => key,
                };
                copy.raw_set(key, readable(value, lua)?)?;
            }
            // It tells an empty array from an empty object.
            copy.set_metatable(table.metatable());
            Ok(LuaValue::Table(copy))
        }
        other => Ok(other),
    }
}

#[derive(Debug, Clone, Copy)]
enum Halt {
    Stopped,
    Limit(ScriptLimit),
}

struct Run {
    host: ScriptHost,
    limits: ScriptLimits,
    handle: Handle,
    deadline: Instant,
    cancel: ScriptCancel,
    stop_all: policy::stop::Ticket,
    log: Box<dyn Fn(&str) + Send>,
    halt: Cell<Option<Halt>>,
    ticks: Cell<u64>,
    compute: Cell<u64>,
    sent: Cell<u32>,
    /// Requests given up because their host has no usable address. Each is a lookup and a row
    /// in History, so it counts towards the limit, but nothing was sent.
    unresolved: Cell<u32>,
    handed: Cell<u64>,
    lines: Cell<usize>,
    dropped: Cell<u64>,
    findings: RefCell<Vec<RunFinding>>,
}

fn lua_error(text: impl Into<String>) -> mlua::Error {
    mlua::Error::RuntimeError(text.into())
}

impl Run {
    /// End the run for `halt`, unless it has ended already. The error is for the script, which
    /// gets it again from whatever it calls next.
    fn halt(&self, halt: Halt) -> mlua::Error {
        if self.halt.get().is_none() {
            self.halt.set(Some(halt));
        }
        lua_error("the run has ended")
    }

    fn check(&self) -> Result<(), mlua::Error> {
        if let Some(halt) = self.halt.get() {
            return Err(self.halt(halt));
        }
        if self.cancel.is_cancelled() || self.stop_all.is_stopped() {
            return Err(self.halt(Halt::Stopped));
        }
        if Instant::now() >= self.deadline {
            return Err(self.halt(Halt::Limit(ScriptLimit::Time(self.limits.wall))));
        }
        Ok(())
    }

    fn interrupt(&self) -> Result<VmState, mlua::Error> {
        let ticks = self.ticks.get() + 1;
        self.ticks.set(ticks);
        if self.halt.get().is_some() || ticks.is_multiple_of(LOOK_EVERY) {
            self.check()?;
        }
        if ticks > self.compute.get() {
            return Err(self.halt(Halt::Limit(ScriptLimit::Compute)));
        }
        Ok(VmState::Continue)
    }

    /// Wait for `future`, unless the run is stopped or out of time first.
    fn wait<T>(&self, future: impl Future<Output = T>) -> Option<T> {
        self.handle.block_on(async {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => None,
                () = self.stop_all.stopped() => None,
                () = tokio::time::sleep_until(self.deadline) => None,
                out = future => Some(out),
            }
        })
    }

    fn log(&self, values: MultiValue) -> Result<(), mlua::Error> {
        self.check()?;
        if self.lines.get() >= self.limits.log_lines {
            self.dropped.set(self.dropped.get() + 1);
            return Ok(());
        }
        let mut line = String::new();
        for (index, value) in values.iter().enumerate() {
            if index > 0 {
                line.push('\t');
            }
            match value {
                LuaValue::String(s) => line.push_str(&String::from_utf8_lossy(&s.as_bytes())),
                other => line.push_str(&other.to_string()?),
            }
            if line.len() > MAX_LOG_LINE_CHARS * 4 {
                break;
            }
        }
        if let Some((cut, _)) = line.char_indices().nth(MAX_LOG_LINE_CHARS) {
            line.truncate(cut);
            line.push('…');
        }
        self.lines.set(self.lines.get() + 1);
        (self.log)(&line);
        Ok(())
    }

    fn sleep(&self, ms: f64) -> Result<(), mlua::Error> {
        self.check()?;
        let ms = if ms.is_finite() {
            ms.clamp(0.0, MAX_SLEEP_MS)
        } else {
            0.0
        };
        self.wait(tokio::time::sleep(Duration::from_secs_f64(ms / 1000.0)));
        self.check()
    }

    fn replay(&self, request: &ReplayRequest) -> Option<Result<ReplayResponse, ReplayError>> {
        let options = ReplayOptions {
            blobs: Some(&self.host.blobs),
            bus: Some(&self.host.bus),
            pipeline: Some(&self.host.pipeline),
            tool_source: ToolSource::Script,
            ..ReplayOptions::default()
        };
        self.wait(replay_with_options(
            request,
            &self.host.policy,
            &self.host.store,
            options,
        ))
        // A script cannot tell the start of an answer from all of it.
        .map(|sent| sent.and_then(ReplayResponse::whole))
    }

    fn count_sent(&self) {
        self.sent.set(self.sent.get() + 1);
        self.compute
            .set(self.compute.get().saturating_add(COMPUTE_PER_REQUEST));
    }

    /// `penta.send`: the answer, or `nil` and why there is none.
    fn send(&self, lua: &Lua, args: mlua::Table) -> Result<MultiValue, mlua::Error> {
        self.check()?;
        if self.sent.get().saturating_add(self.unresolved.get()) >= self.limits.requests {
            return Err(self.halt(Halt::Limit(ScriptLimit::Requests(self.limits.requests))));
        }
        let request = read_request(&args)?;
        let started = Instant::now();
        let Some(outcome) = self.replay(&request) else {
            self.count_sent();
            self.check()?;
            return Err(lua_error("the run has ended"));
        };
        let response = match outcome {
            Ok(response) => response,
            Err(err) => {
                match err {
                    ReplayError::Transport(_)
                    | ReplayError::TimedOut(_)
                    | ReplayError::Unrecorded { .. } => self.count_sent(),
                    ReplayError::Dns(_) => self.unresolved.set(self.unresolved.get() + 1),
                    _ => {}
                }
                // A stop that ended the send ends the run.
                self.check()?;
                return Ok(MultiValue::from_iter([
                    LuaValue::Nil,
                    LuaValue::String(lua.create_string(err.to_string())?),
                ]));
            }
        };
        self.count_sent();
        let time_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let table = self.response_table(lua, response, time_ms)?;
        Ok(MultiValue::from_iter([LuaValue::Table(table)]))
    }

    fn response_table(
        &self,
        lua: &Lua,
        response: ReplayResponse,
        time_ms: u64,
    ) -> Result<mlua::Table, mlua::Error> {
        let left = self.limits.response_bytes - self.handed.get();
        let over = || {
            self.halt(Halt::Limit(ScriptLimit::ResponseBytes(
                self.limits.response_bytes,
            )))
        };
        // The content coding is taken off; the bytes under it are handed over unchanged. One
        // that cannot be taken off leaves the body as it came.
        let body = match response.headers.get_joined("content-encoding") {
            Some(coding) => {
                let limit = usize::try_from(left).unwrap_or(usize::MAX);
                match proxy::decode_http_body(Some(&coding), &response.body, limit) {
                    Ok(decoded) => decoded.bytes,
                    Err(proxy::EncodingError::LimitExceeded { .. }) => return Err(over()),
                    Err(_) => response.body,
                }
            }
            None => response.body,
        };
        let len = body.len() as u64;
        if len > left {
            return Err(over());
        }
        self.handed.set(self.handed.get() + len);
        self.compute.set(
            self.compute
                .get()
                .saturating_add(len.saturating_mul(COMPUTE_PER_BYTE)),
        );
        let table = lua.create_table()?;
        table.raw_set("id", response.traffic_id)?;
        table.raw_set("status", response.status_code)?;
        table.raw_set("time_ms", time_ms)?;
        table.raw_set("body", lua.create_string(&body)?)?;
        let headers = serde_json::to_value(&response.headers).map_err(mlua::Error::external)?;
        attach_header_list(lua, &table, Some(&headers)).map_err(mlua::Error::external)?;
        Ok(table)
    }

    /// `penta.finding`: the finding's id.
    fn finding(&self, args: mlua::Table) -> Result<String, mlua::Error> {
        self.check()?;
        let text = |name: &str| -> Result<String, mlua::Error> {
            args.get::<Option<String>>(name)?
                .ok_or_else(|| lua_error(format!("penta.finding needs '{name}'")))
        };
        let (title, severity) = (text("title")?, text("severity")?);
        let (cwe, summary) = (text("cwe")?, text("summary")?);
        let parameter: Option<String> = args.get("parameter")?;
        let cited: mlua::Table = args
            .get::<Option<mlua::Table>>("evidence")?
            .ok_or_else(|| lua_error("penta.finding needs 'evidence', a list of History ids"))?;
        crate::record::check_evidence_count(cited.raw_len()).map_err(lua_error)?;
        let evidence = cited
            .sequence_values::<i64>()
            .map(|id| id.map(Evidence::Traffic))
            .collect::<Result<Vec<_>, _>>()?;
        let ledger = Ledger {
            store: &self.host.store,
            blobs: Some(&self.host.blobs),
            repo: None,
            view: &self.host.view,
        };
        let recorded = ledger
            .report(&Report {
                title: &title,
                cwe: &cwe,
                severity: &severity,
                summary: &summary,
                parameter: parameter.as_deref(),
                evidence: &evidence,
                by: Reporter::Script,
            })
            .map_err(lua_error)?;
        let id = recorded.finding_id.clone();
        let mut findings = self.findings.borrow_mut();
        if !findings.iter().any(|f| f.id == id) {
            findings.push(RunFinding {
                id: recorded.finding_id,
                title: recorded.title,
                severity: recorded.severity,
                traffic_id: recorded.traffic_id,
                joined: recorded.deduplicated,
                person_verdict: recorded.person_verdict,
            });
        }
        Ok(id)
    }
}

/// The request a `penta.send` table asks for.
fn read_request(args: &mlua::Table) -> Result<ReplayRequest, mlua::Error> {
    let method = args
        .get::<Option<String>>("method")?
        .unwrap_or_else(|| "GET".to_string())
        .to_ascii_uppercase();
    let url = args
        .get::<Option<String>>("url")?
        .ok_or_else(|| lua_error("penta.send needs 'url'"))?;
    let body = args
        .get::<Option<mlua::String>>("body")?
        .map(|body| body.as_bytes().to_vec())
        .unwrap_or_default();
    let mut headers = match args.get::<Option<mlua::Table>>("headers")? {
        Some(table) => read_headers(&table)?,
        None => HeaderList::new(),
    };
    // A length copied from another body would cut this one or leave the server waiting: the
    // right one is written instead.
    if headers
        .get("content-length")
        .is_some_and(|v| v.trim().parse() != Ok(body.len()))
    {
        headers.remove("content-length");
    }
    Ok(ReplayRequest {
        method,
        url,
        headers,
        body,
    })
}

/// Headers as an ordered list of `{ name =, value = }` or `{ name, value }` entries, or as a
/// map of name to value (sent in name order).
fn read_headers(table: &mlua::Table) -> Result<HeaderList, mlua::Error> {
    // A string many entries share is one in the VM and one for each in the copy.
    validate_lua_value_bounds("penta.send's headers", &LuaValue::Table(table.clone()))?;
    let bad = || lua_error("'headers' is a map of name to value, or a list of {name, value}");
    let mut headers = HeaderList::new();
    if table.raw_len() > 0 {
        for entry in table.sequence_values::<mlua::Table>() {
            let entry = entry?;
            let name: Option<String> = match entry.raw_get::<Option<String>>("name")? {
                Some(name) => Some(name),
                None => entry.raw_get(1)?,
            };
            let value: Option<String> = match entry.raw_get::<Option<String>>("value")? {
                Some(value) => Some(value),
                None => entry.raw_get(2)?,
            };
            headers.push(name.ok_or_else(bad)?, value.ok_or_else(bad)?);
        }
        return Ok(headers);
    }
    let mut entries = table
        .pairs::<String, String>()
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort();
    for (name, value) in entries {
        headers.push(name, value);
    }
    Ok(headers)
}

/// Put the four functions of a run into `penta`, and `print` onto the log.
fn add_run_functions(lua: &Lua, run: &Rc<Run>) -> Result<(), mlua::Error> {
    let penta: mlua::Table = lua.globals().get("penta")?;
    // What a run decodes may be a body: its bytes are kept.
    set_decoders(lua, &penta, Decoded::Bytes)?;
    let log = {
        let run = Rc::clone(run);
        lua.create_function(move |_, values: MultiValue| run.log(values))?
    };
    penta.set("log", &log)?;
    lua.globals().set("print", log)?;
    let this = Rc::clone(run);
    penta.set(
        "send",
        lua.create_function(move |lua, args: mlua::Table| this.send(lua, args))?,
    )?;
    let this = Rc::clone(run);
    penta.set(
        "finding",
        lua.create_function(move |_, args: mlua::Table| this.finding(args))?,
    )?;
    let this = Rc::clone(run);
    penta.set(
        "sleep",
        lua.create_function(move |_, ms: f64| this.sleep(ms))?,
    )?;
    Ok(())
}

/// Load the script and call `entry` with `message`.
fn call(
    run: &Rc<Run>,
    source: &str,
    entry: &str,
    message: Option<&ScriptMessage>,
) -> Result<Option<Value>, mlua::Error> {
    let lua = sandboxed_lua(run.limits.memory, |lua| add_run_functions(lua, run))?;
    let interrupted = Rc::clone(run);
    lua.set_interrupt(move |_| interrupted.interrupt());
    load_script(&lua, source, "=script.luau")?.exec()?;
    let LuaValue::Function(function) = lua.globals().get::<LuaValue>(entry)? else {
        return Err(lua_error(format!(
            "the script does not define function `{entry}`"
        )));
    };
    let argument = match message {
        Some(message) => message.to_lua(&lua)?,
        None => LuaValue::Nil,
    };
    let returned: LuaValue = function.call(argument)?;
    if returned.is_nil() {
        return Ok(None);
    }
    validate_lua_value_bounds("the returned value's", &returned)?;
    lua.from_value(readable(returned, &lua)?).map(Some)
}

/// Run `source`: call `entry(message)` and give back what came of it. Log lines are handed to
/// `log` as they are written. The script runs on a thread of its own.
pub async fn run_script(
    host: ScriptHost,
    source: String,
    entry: String,
    message: Option<ScriptMessage>,
    limits: ScriptLimits,
    cancel: ScriptCancel,
    log: impl Fn(&str) + Send + 'static,
) -> ScriptReport {
    let handle = Handle::current();
    // Held until the run has ended, which is what Stop all waits for.
    let work = policy::stop::begin(policy::stop::WorkKind::Script);
    let ran = tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let run = Rc::new(Run {
            host,
            limits,
            handle,
            deadline: started + limits.wall,
            cancel,
            stop_all: work.ticket(),
            log: Box::new(log),
            halt: Cell::new(None),
            ticks: Cell::new(0),
            compute: Cell::new(limits.compute),
            sent: Cell::new(0),
            unresolved: Cell::new(0),
            handed: Cell::new(0),
            lines: Cell::new(0),
            dropped: Cell::new(0),
            findings: RefCell::new(Vec::new()),
        });
        let outcome = call(&run, &source, &entry, message.as_ref());
        // A script that caught the end of its run and returned still ran into it.
        let (end, value) = match (run.halt.get(), outcome) {
            (Some(Halt::Stopped), _) => (ScriptEnd::Stopped, None),
            (Some(Halt::Limit(limit)), _) => (ScriptEnd::Limit(limit), None),
            (None, Ok(value)) => (ScriptEnd::Done, value),
            (None, Err(err)) => {
                let mut text = err.to_string();
                // The traceback is of the VM's frames, which says nothing more than the line.
                if let Some(at) = text.find("\nstack traceback:") {
                    text.truncate(at);
                }
                if text.contains("not enough memory") {
                    let limit = ScriptLimit::Memory(limits.memory);
                    (ScriptEnd::Limit(limit), None)
                } else {
                    (ScriptEnd::Failed(text), None)
                }
            }
        };
        ScriptReport {
            end,
            sent: run.sent.get(),
            findings: run.findings.take(),
            value,
            dropped_lines: run.dropped.get(),
            duration: started.elapsed(),
        }
    })
    .await;
    ran.unwrap_or_else(|err| ScriptReport {
        end: ScriptEnd::Failed(format!("the script runner failed: {err}")),
        sent: 0,
        findings: Vec::new(),
        value: None,
        dropped_lines: 0,
        duration: Duration::ZERO,
    })
}
