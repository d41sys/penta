//! The API a workspace has captured, small enough for a model to read: first the list of
//! endpoints, then the schemas of the one it asks for. Holds names and types, no values.
//!
//! The agent loop and `penta mcp serve` both offer it as the `api_map` tool.

use std::collections::{BTreeMap, BTreeSet};

use domain::{BlobStore, TrafficRecord, WorkspaceStore};
use protect::ModelVisibleScrubber;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use url::Url;

use crate::intercept::{STATIC_FILE_EXTENSIONS, path_extension};
use crate::traffic_schema::{
    MAX_SYNTH_EXCHANGES, NEXT_DATA_KEY, Sighting, TrafficSchemaError, extract_origin,
    openapi_for_model, samples_from_records, verify_zero_leak_gate,
};

/// Most bytes of JSON one answer holds.
const MAX_ANSWER_BYTES: usize = 48 * 1024;

/// Most endpoints one answer lists.
const MAX_LISTED: usize = 100;

/// Most query parameters, operations or hosts named on one line of the list.
const MAX_NAMES_PER_LINE: usize = 20;

/// Longer names and paths are cut. A line of the list then always fits an answer.
const MAX_NAME_BYTES: usize = 100;
const MAX_PATH_BYTES: usize = 400;

/// Most bytes of bodies read for one answer, newest exchanges first.
const MAX_READ_BYTES: usize = 64 * 1024 * 1024;

pub const API_MAP_TOOL: &str = "api_map";

pub const API_MAP_DESCRIPTION: &str = "Map of the API seen in captured traffic. Without `path`: every endpoint with its query parameters, statuses and GraphQL operations. With `path`, exactly as listed: the request and response schemas of that endpoint. Values are never shown, and a `{slug}`, `{id}`, `{uuid}` or `{token_id}` in a path stands for one. `x-next-data` on an HTML page is the schema of the data a Next.js page was rendered from.";

/// What to show. The default is the first page of all endpoints.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiMapQuery {
    pub host: Option<String>,
    pub path: Option<String>,
    pub operation: Option<String>,
    pub offset: usize,
}

impl ApiMapQuery {
    /// Read the arguments of a tool call; none at all is the default.
    pub fn from_arguments(arguments: Option<&Value>) -> Result<Self, String> {
        match arguments {
            None | Some(Value::Null) => Ok(Self::default()),
            Some(arguments) => Self::deserialize(arguments).map_err(|e| e.to_string()),
        }
    }
}

/// The JSON Schema of the tool's arguments.
#[must_use]
pub fn api_map_input_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "host": {
                "type": "string",
                "description": "Only this host, such as `api.example.com` or `https://api.example.com:8443`."
            },
            "path": {
                "type": "string",
                "description": "A path from the list, such as `/users/{id}`, to see its schemas."
            },
            "operation": {
                "type": "string",
                "description": "With `path`: only the schemas of this GraphQL operation."
            },
            "offset": {
                "type": "integer",
                "minimum": 0,
                "description": "Without `path`: the `next_offset` of the page before."
            }
        }
    })
}

/// Answer `query` from the newest captured exchanges, as JSON text. Every name the target chose
/// is in safe mode: credentials seen in the headers are masked wherever they come back, personal
/// data is left out, and so is a lone name in a path when its response is that name's record.
pub fn api_map(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    query: &ApiMapQuery,
) -> Result<String, TrafficSchemaError> {
    answer(store, blobs, query, None)
}

/// [`api_map`] of only the endpoints with an exchange that `judge` calls untested and none that
/// it calls tested. An error when it ignores all there are: an empty list would say that
/// everything was tested.
pub fn api_map_of_untested(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    query: &ApiMapQuery,
    judge: &dyn Fn(&TrafficRecord) -> Sighting,
) -> Result<String, TrafficSchemaError> {
    answer(store, blobs, query, Some(judge))
}

fn answer(
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    query: &ApiMapQuery,
    judge: Option<&dyn Fn(&TrafficRecord) -> Sighting>,
) -> Result<String, TrafficSchemaError> {
    let mut records = store
        .list_traffic(MAX_SYNTH_EXCHANGES)
        .map_err(|e| TrafficSchemaError::Store(e.to_string()))?;
    let older_not_read = records.len() == MAX_SYNTH_EXCHANGES;
    // An exchange without an answer says nothing about the API.
    records.retain(|r| (100..=599).contains(&r.status_code) && !is_static_file(r));
    let sightings: Option<Vec<Sighting>> = judge.map(|judge| records.iter().map(judge).collect());
    let (samples, bodies_not_read) = samples_from_records(records, blobs, MAX_READ_BYTES);

    let mut scrubber = ModelVisibleScrubber::new(None);
    for sample in &samples {
        for headers in [&sample.request_headers, &sample.response_headers] {
            scrubber.learn_headers(&headers.iter().cloned().collect());
        }
    }
    let asked = |origin: &str| {
        query
            .host
            .as_deref()
            .is_none_or(|host| is_origin(origin, host))
    };
    if let Some(sightings) = &sightings {
        let mut judged = samples
            .iter()
            .zip(sightings)
            .filter(|(_, sighting)| **sighting != Sighting::Ignored)
            .filter_map(|(sample, _)| extract_origin(&Url::parse(&sample.url).ok()?));
        if !judged.any(|origin| asked(&origin)) {
            return Err(TrafficSchemaError::InvalidInput(
                "no captured exchange is with an in-scope endpoint (on this `host`)".to_string(),
            ));
        }
    }
    let (mut openapi, stats) = openapi_for_model(&samples, asked, sightings.as_deref());
    mask_names(&mut openapi, &scrubber);

    let mut answer = match &query.path {
        Some(path) => endpoint(&openapi, path, query.operation.as_deref())?,
        None => endpoints(&openapi, query.offset),
    };
    if older_not_read {
        answer.insert("only_newest_exchanges".into(), MAX_SYNTH_EXCHANGES.into());
    }
    for (key, count) in [
        ("exchanges_with_bodies_not_read", bodies_not_read),
        (
            "exchanges_beyond_endpoint_limit",
            stats.path_templates_dropped_by_cap,
        ),
    ] {
        if count > 0 {
            answer.insert(key.into(), count.into());
        }
    }
    let answer = Value::Object(answer).to_string();
    verify_zero_leak_gate(&answer, &[])?;
    Ok(answer)
}

fn is_static_file(record: &TrafficRecord) -> bool {
    record.method.eq_ignore_ascii_case("GET")
        && path_extension(&record.path)
            .is_some_and(|ext| STATIC_FILE_EXTENSIONS.contains(&ext.as_str()))
}

/// Replace what must not be shown in the names of `openapi`, and cut long ones. The document's
/// own words stay: a cookie worth `parameters` must not take the structure apart. Names that
/// differ still differ after it.
fn mask_names(openapi: &mut Value, scrubber: &ModelVisibleScrubber<'_>) {
    let mut names: BTreeSet<(String, usize)> = BTreeSet::new();
    rename(openapi, &mut |name, max| {
        names.insert((name.clone(), max));
        name
    });
    // All in one go, as each pass builds a matcher over every credential. The scrubber keeps the
    // shape of JSON. An object, as in a list `password` would say that the name after it is one.
    let numbered: BTreeMap<usize, &str> = names
        .iter()
        .map(|(name, _)| name.as_str())
        .enumerate()
        .collect();
    let scrubbed: BTreeMap<usize, String> =
        serde_json::from_str(&scrubber.scrub(&json!(numbered).to_string())).unwrap_or_default();
    // Cut after scrubbing, so that no half of a secret stays, and before the gate, which may
    // refuse what is left of a longer number.
    let mut shown: Vec<String> = names
        .iter()
        .enumerate()
        .map(|(at, (_, max))| clip(scrubbed.get(&at).map_or(REDACTED, String::as_str), *max))
        .collect();
    redact_personal_data(&mut shown);

    // Paths apart from the other names: a property called `/users` leaves the path alone.
    let mut taken: BTreeSet<(usize, String)> = BTreeSet::new();
    let mut copies: BTreeMap<(usize, String), usize> = BTreeMap::new();
    let shown: BTreeMap<(String, usize), String> = names
        .into_iter()
        .zip(shown)
        .map(|(name, shown)| {
            let max = name.1;
            let mut unique = shown.clone();
            while !taken.insert((max, unique.clone())) {
                let copy = copies.entry((max, shown.clone())).or_insert(1);
                *copy += 1;
                unique = format!("{shown}#{copy}");
            }
            (name, unique)
        })
        .collect();
    rename(openapi, &mut |name, max| {
        shown
            .get(&(name, max))
            .map_or_else(|| REDACTED.to_string(), String::clone)
    });
}

const REDACTED: &str = "[redacted]";

/// Replace the `names` the redaction gate would refuse the whole answer for.
fn redact_personal_data(names: &mut [String]) {
    if names.is_empty() || verify_zero_leak_gate(&Value::from(&*names).to_string(), &[]).is_ok() {
        return;
    }
    if let [name] = names {
        *name = REDACTED.to_string();
        return;
    }
    let (left, right) = names.split_at_mut(names.len() / 2);
    redact_personal_data(left);
    redact_personal_data(right);
}

/// Pass every name in `openapi` that comes from the target through `change`, with the most
/// bytes it may have.
fn rename(openapi: &mut Value, change: &mut impl FnMut(String, usize) -> String) {
    rename_servers(openapi, change);
    let Some(paths) = openapi.get_mut("paths").and_then(Value::as_object_mut) else {
        return;
    };
    rename_keys(paths, MAX_PATH_BYTES, change);
    let operations = paths.values_mut().filter_map(Value::as_object_mut);
    for op in operations.flat_map(Map::values_mut) {
        rename_servers(op, change);
        if let Some(Value::Array(names)) = op.get_mut("x-graphql-operations") {
            names
                .iter_mut()
                .for_each(|name| rename_string(name, change));
        }
        if let Some(Value::Array(params)) = op.get_mut("parameters") {
            for param in params {
                if let Some(name) = param.get_mut("name") {
                    rename_string(name, change);
                }
                if let Some(schema) = param.get_mut("schema") {
                    rename_in_schema(schema, change);
                }
            }
        }
        for content in contents(op) {
            rename_keys(content, MAX_NAME_BYTES, change);
            for media in content.values_mut() {
                if let Some(schema) = media.get_mut("schema") {
                    rename_in_schema(schema, change);
                }
            }
        }
    }
}

fn rename_servers(holder: &mut Value, change: &mut impl FnMut(String, usize) -> String) {
    let servers = holder.get_mut("servers").and_then(Value::as_array_mut);
    for server in servers.into_iter().flatten() {
        if let Some(url) = server.get_mut("url") {
            rename_string(url, change);
        }
    }
}

fn rename_in_schema(schema: &mut Value, change: &mut impl FnMut(String, usize) -> String) {
    let Some(map) = schema.as_object_mut() else {
        return;
    };
    if let Some(Value::String(title)) = map.get_mut("title") {
        // Its parts, so that they stay the operation and the hosts named elsewhere.
        let (label, hosts) = split_title(title);
        let label = label.map(|label| change(label.to_string(), MAX_NAME_BYTES));
        let hosts: Vec<String> = hosts
            .into_iter()
            .flat_map(|hosts| hosts.split(", "))
            .map(|host| change(host.to_string(), MAX_NAME_BYTES))
            .collect();
        *title = match (label, hosts.is_empty()) {
            (Some(label), true) => label,
            (Some(label), false) => format!("{label} at {}", hosts.join(", ")),
            (None, _) => hosts.join(", "),
        };
    }
    if let Some(Value::Array(names)) = map.get_mut("required") {
        names
            .iter_mut()
            .for_each(|name| rename_string(name, change));
    }
    if let Some(Value::Object(properties)) = map.get_mut("properties") {
        rename_keys(properties, MAX_NAME_BYTES, change);
        for property in properties.values_mut() {
            rename_in_schema(property, change);
        }
    }
    for key in ["items", NEXT_DATA_KEY] {
        if let Some(inner) = map.get_mut(key) {
            rename_in_schema(inner, change);
        }
    }
    if let Some(Value::Array(branches)) = map.get_mut("anyOf") {
        for branch in branches {
            rename_in_schema(branch, change);
        }
    }
}

fn rename_string(value: &mut Value, change: &mut impl FnMut(String, usize) -> String) {
    if let Value::String(text) = value {
        *text = change(std::mem::take(text), MAX_NAME_BYTES);
    }
}

fn rename_keys(
    map: &mut Map<String, Value>,
    max: usize,
    change: &mut impl FnMut(String, usize) -> String,
) {
    *map = std::mem::take(map)
        .into_iter()
        .map(|(key, value)| (change(key, max), value))
        .collect();
}

/// The GraphQL operation and the hosts in the title of a schema (see `combine_schemas`).
fn split_title(title: &str) -> (Option<&str>, Option<&str>) {
    let is_url = |text: &str| text.starts_with("http://") || text.starts_with("https://");
    match title.rsplit_once(" at ") {
        Some((label, hosts)) if is_url(hosts) => (Some(label), Some(hosts)),
        _ if is_url(title) => (None, Some(title)),
        _ => (Some(title), None),
    }
}

/// The `content` maps of the request and the responses of an operation.
fn contents(op: &mut Value) -> Vec<&mut Map<String, Value>> {
    let Some(op) = op.as_object_mut() else {
        return Vec::new();
    };
    op.iter_mut()
        .flat_map(|(key, value)| match key.as_str() {
            "requestBody" => vec![value],
            "responses" => value
                .as_object_mut()
                .into_iter()
                .flat_map(Map::values_mut)
                .collect(),
            _ => Vec::new(),
        })
        .filter_map(|holder| holder.get_mut("content")?.as_object_mut())
        .collect()
}

/// `text` cut to at most `max` bytes.
fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let end = text.floor_char_boundary(max.saturating_sub("…".len()));
    format!("{}…", &text[..end])
}

fn servers_of(holder: &Value) -> Vec<&str> {
    holder["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|server| server["url"].as_str())
        .collect()
}

/// Whether `host`, given with or without its scheme, is `origin`.
fn is_origin(origin: &str, host: &str) -> bool {
    let host = host.trim().trim_end_matches('/');
    let bare = origin.split_once("://").map_or(origin, |(_, bare)| bare);
    origin.eq_ignore_ascii_case(host) || bare.eq_ignore_ascii_case(host)
}

/// Put at most [`MAX_NAMES_PER_LINE`] of `names` on a line of the list, and how many are left.
fn add_names(line: &mut Map<String, Value>, key: &str, names: &[&str]) {
    if names.is_empty() {
        return;
    }
    let shown = &names[..names.len().min(MAX_NAMES_PER_LINE)];
    line.insert(key.into(), json!(shown));
    if names.len() > MAX_NAMES_PER_LINE {
        line.insert(
            format!("more_{key}"),
            (names.len() - MAX_NAMES_PER_LINE).into(),
        );
    }
}

fn strings(list: &Value) -> Vec<&str> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// One page of the operations of `openapi`, one line each.
fn endpoints(openapi: &Value, offset: usize) -> Map<String, Value> {
    let operations: Vec<(&String, &String, &Value)> = openapi["paths"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(path, item)| Some((path, item.as_object()?)))
        .flat_map(|(path, item)| item.iter().map(move |(method, op)| (path, method, op)))
        .collect();

    let mut answer = Map::new();
    let hosts = json!(servers_of(openapi));
    let mut bytes = hosts.to_string().len();
    answer.insert("hosts".into(), hosts);
    answer.insert("total".into(), operations.len().into());

    let mut page: Vec<Value> = Vec::new();
    for (path, method, op) in operations.iter().skip(offset).take(MAX_LISTED) {
        let mut line = Map::new();
        line.insert("method".into(), method.to_ascii_uppercase().into());
        line.insert("path".into(), path.as_str().into());
        let query: Vec<&str> = op["parameters"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|param| param["in"] == "query")
            .filter_map(|param| param["name"].as_str())
            .collect();
        add_names(&mut line, "query", &query);
        if let Some(responses) = op["responses"].as_object() {
            line.insert("statuses".into(), responses.keys().cloned().collect());
        }
        add_names(
            &mut line,
            "operations",
            &strings(&op["x-graphql-operations"]),
        );
        add_names(&mut line, "hosts", &servers_of(op));
        let line = Value::Object(line);
        bytes += line.to_string().len();
        if bytes > MAX_ANSWER_BYTES && !page.is_empty() {
            break;
        }
        page.push(line);
    }
    let next = offset.saturating_add(page.len());
    if next < operations.len() {
        answer.insert("next_offset".into(), next.into());
    }
    answer.insert("endpoints".into(), page.into());
    answer
}

/// The schemas of every method of `path`, cut at the depth that fits one answer.
fn endpoint(
    openapi: &Value,
    path: &str,
    operation: Option<&str>,
) -> Result<Map<String, Value>, TrafficSchemaError> {
    let refuse = |why: &str| TrafficSchemaError::InvalidInput(why.to_string());
    let Some(mut methods) = openapi["paths"].get(path).cloned() else {
        return Err(refuse(
            "no captured endpoint has this `path` (on this `host`); leave `path` out to list them",
        ));
    };
    if let Some(operation) = operation {
        let mut ops = methods.as_object().into_iter().flat_map(Map::values);
        if !ops.any(|op| strings(&op["x-graphql-operations"]).contains(&operation)) {
            return Err(refuse(
                "this endpoint has no such `operation`; the answer without it names them",
            ));
        }
        for op in methods
            .as_object_mut()
            .into_iter()
            .flat_map(Map::values_mut)
        {
            keep_operation(op, operation);
        }
    }

    let mut cut_at = None;
    let mut depths = [8, 4, 3, 2, 1, 0].into_iter();
    while methods.to_string().len() > MAX_ANSWER_BYTES {
        let Some(depth) = depths.next() else {
            return Err(refuse(
                "this endpoint is too large to show; name one `host` or `operation`",
            ));
        };
        for op in methods
            .as_object_mut()
            .into_iter()
            .flat_map(Map::values_mut)
        {
            for media in contents(op).into_iter().flat_map(Map::values_mut) {
                if let Some(schema) = media.get_mut("schema") {
                    cut_schema(schema, depth);
                }
            }
        }
        cut_at = Some(depth);
    }

    let mut answer = Map::new();
    answer.insert("path".into(), path.into());
    // An operation of a map of one host does not name it.
    if let [only] = servers_of(openapi)[..] {
        answer.insert("host".into(), only.into());
    }
    answer.insert("methods".into(), methods);
    if let Some(depth) = cut_at {
        answer.insert("schemas_cut_at_depth".into(), depth.into());
    }
    Ok(answer)
}

/// Keep the bodies of `op` that belong to the GraphQL operation `label`. Parameters are not
/// kept apart by operation.
fn keep_operation(op: &mut Value, label: &str) {
    let keep_content = |holder: &mut Value| {
        let Some(Value::Object(content)) = holder.get_mut("content") else {
            return true;
        };
        content.retain(|_, media| {
            media
                .get_mut("schema")
                .is_none_or(|schema| keep_branches(schema, label))
        });
        !content.is_empty()
    };
    let Some(op) = op.as_object_mut() else {
        return;
    };
    if op
        .get_mut("requestBody")
        .is_some_and(|body| !keep_content(body))
    {
        op.remove("requestBody");
    }
    if let Some(Value::Object(responses)) = op.get_mut("responses") {
        responses.retain(|_, response| keep_content(response));
    }
}

/// Drop the branches of other operations; false when nothing is left.
fn keep_branches(schema: &mut Value, label: &str) -> bool {
    if let Some(Value::Array(branches)) = schema.get_mut("anyOf") {
        branches.retain_mut(|branch| keep_branches(branch, label));
        return !branches.is_empty();
    }
    schema["title"]
        .as_str()
        .and_then(|title| split_title(title).0)
        .is_none_or(|of| of == label)
}

/// Leave out what lies more than `depth` objects or lists below `schema`.
fn cut_schema(schema: &mut Value, depth: usize) {
    let Some(map) = schema.as_object_mut() else {
        return;
    };
    if let Some(Value::Array(branches)) = map.get_mut("anyOf") {
        for branch in branches {
            cut_schema(branch, depth);
        }
        return;
    }
    if depth == 0 {
        map.retain(|key, _| matches!(key.as_str(), "type" | "format" | "title"));
        return;
    }
    if let Some(Value::Object(properties)) = map.get_mut("properties") {
        for property in properties.values_mut() {
            cut_schema(property, depth - 1);
        }
    }
    for key in ["items", NEXT_DATA_KEY] {
        if let Some(inner) = map.get_mut(key) {
            cut_schema(inner, depth - 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Workspace {
        dir: std::path::PathBuf,
        store: WorkspaceStore,
        blobs: BlobStore,
    }

    impl Workspace {
        fn new(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let dir =
                std::env::temp_dir().join(format!("penta-api-map-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Ok(Self {
                store: WorkspaceStore::open_in_memory()?,
                blobs: BlobStore::open(&dir)?,
                dir,
            })
        }

        fn add(&self, method: &str, url: &str, request: &str, response: &str) -> TestResult {
            let json_type = r#"{"content-type":"application/json"}"#;
            self.record(method, url, request, response.as_bytes(), json_type)
        }

        fn record(
            &self,
            method: &str,
            url: &str,
            request: &str,
            response: &[u8],
            response_headers: &str,
        ) -> TestResult {
            let (host, path) = url.split_once('/').ok_or("url")?;
            let pin = domain::blobs::pin();
            self.store.record_traffic(&TrafficRecord {
                method: method.into(),
                host: host.into(),
                path: format!("/{path}"),
                status_code: 200,
                request_blob_hash: Some(self.blobs.put(request.as_bytes(), &pin)?),
                response_blob_hash: Some(self.blobs.put(response, &pin)?),
                request_headers_json:
                    r#"{"content-type":"application/json","cookie":"sid=ordinary9Qm2Lx7"}"#.into(),
                response_headers_json: response_headers.into(),
                scheme: domain::TrafficScheme::Https,
                ..TrafficRecord::default()
            })?;
            Ok(())
        }

        fn ask(&self, arguments: &Value) -> Result<Value, Box<dyn std::error::Error>> {
            let query = ApiMapQuery::from_arguments(Some(arguments))?;
            let text = api_map(&self.store, Some(&self.blobs), &query)?;
            assert!(text.len() <= MAX_ANSWER_BYTES + 1024, "{}", text.len());
            assert!(!text.contains("ordinary9Qm2Lx7"), "{text}");
            Ok(serde_json::from_str(&text)?)
        }
    }

    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn paths(answer: &Value) -> Vec<&str> {
        answer["endpoints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|line| line["path"].as_str())
            .collect()
    }

    #[test]
    fn the_list_masks_lone_names_and_echoed_cookies_and_skips_static_files() -> TestResult {
        let ws = Workspace::new("list")?;
        ws.add("GET", "a.example/users/alice", "", r#"{"login":"Alice"}"#)?;
        ws.add("DELETE", "a.example/users/alice", "", "{}")?;
        // Not the record of its last segment.
        ws.add(
            "GET",
            "a.example/admin/reboot",
            "",
            r#"{"action":"reboot"}"#,
        )?;
        ws.add("GET", "a.example/users/settings", "", r#"{"id":1}"#)?;
        ws.add("GET", "a.example/echo/ordinary9Qm2Lx7?q=1", "", "{}")?;
        ws.add("GET", "a.example/app.js", "", "x")?;
        ws.add("GET", "b.example/ping", "", "{}")?;
        // Words of the document itself, and personal data, chosen by the target.
        ws.record(
            "GET",
            "b.example/ping?bob@corp.example=1",
            "",
            br#"{"members":{"bob@corp.example":{"role":"x"}}}"#,
            r#"{"content-type":"application/json","set-cookie":"a=parameters"}"#,
        )?;

        let all = ws.ask(&json!({}))?;
        assert_eq!(
            paths(&all),
            [
                "/admin/reboot",
                "/echo/[REDACTED_VAULT_SECRET]",
                "/ping",
                "/users/settings",
                "/users/{slug}",
                "/users/{slug}"
            ]
        );
        assert_eq!(all["total"], 6);
        assert_eq!(all["endpoints"][1]["query"], json!(["q"]));
        assert_eq!(all["endpoints"][2]["hosts"], json!(["https://b.example"]));
        let echo = ws.ask(&json!({ "path": "/echo/[REDACTED_VAULT_SECRET]" }))?;
        assert_eq!(echo["methods"]["get"]["parameters"][0]["name"], "q");
        let ping = ws.ask(&json!({ "path": "/ping" }))?;
        assert_eq!(
            ping["methods"]["get"]["parameters"][0]["name"],
            "[redacted]"
        );
        assert!(!ping.to_string().contains("bob"));
        for host in ["b.example", "https://b.example/", "B.example"] {
            assert_eq!(
                paths(&ws.ask(&json!({ "host": host }))?),
                ["/ping"],
                "{host}"
            );
        }
        assert!(ApiMapQuery::from_arguments(Some(&json!({ "hots": "x" }))).is_err());
        Ok(())
    }

    #[test]
    fn one_endpoint_shows_its_schemas_also_from_compressed_bodies() -> TestResult {
        let ws = Workspace::new("detail")?;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(br#"{"id":1,"password":"hunter2hunter2","cookie":"c","token":{"a":1}}"#)?;
        ws.record(
            "GET",
            "a.example/me",
            "",
            &gzip.finish()?,
            r#"{"content-type":"application/json","content-encoding":"gzip"}"#,
        )?;
        let me = ws.ask(&json!({ "path": "/me" }))?;
        let schema =
            &me["methods"]["get"]["responses"]["200"]["content"]["application/json"]["schema"];
        assert_eq!(
            schema["properties"]["password"],
            json!({ "type": "string" })
        );
        assert_eq!(
            schema["properties"]["token"]["properties"]["a"]["type"],
            "integer"
        );
        assert!(!me.to_string().contains("hunter2"));
        assert!(ws.ask(&json!({ "path": "/nope" })).is_err());
        Ok(())
    }

    #[test]
    fn a_host_filter_keeps_the_paths_of_the_list_and_only_its_schemas() -> TestResult {
        let ws = Workspace::new("hosts")?;
        ws.add("GET", "a.example/users/42?page=1", "", r#"{"total":1}"#)?;
        ws.add(
            "GET",
            "b.example/users/alice?page=x",
            "",
            r#"{"login":"alice"}"#,
        )?;
        assert_eq!(paths(&ws.ask(&json!({}))?), ["/users/{slug}"]);
        let a = ws.ask(&json!({ "path": "/users/{slug}", "host": "a.example" }))?;
        let get = &a["methods"]["get"];
        let schema = &get["responses"]["200"]["content"]["application/json"]["schema"];
        assert_eq!(
            schema["properties"],
            json!({ "total": { "type": "integer" } })
        );
        assert_eq!(get["parameters"][1]["schema"]["type"], "integer");
        assert_eq!(get["responses"].as_object().map(Map::len), Some(1));
        assert!(
            ws.ask(&json!({ "path": "/users/{slug}", "host": "c.example" }))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn names_that_look_alike_once_masked_or_cut_all_stay() -> TestResult {
        let ws = Workspace::new("alike")?;
        // Cut to 100 bytes, this ends in what reads as a social security number.
        let number = format!("{} 123-45-67890000", "a".repeat(85));
        let long = "z".repeat(150);
        let emails: Vec<String> = (0..100)
            .map(|i| format!(r#""u{i}@corp.example":1"#))
            .collect();
        ws.add(
            "GET",
            "a.example/one/123-45-6789",
            "",
            &format!(
                r#"{{"{number}":1,"{long}1":1,"{long}2":1,{}}}"#,
                emails.join(",")
            ),
        )?;
        ws.add("POST", "a.example/two/123-45-6789", "", "{}")?;
        ws.add("GET", "a.example/three/ordinary9Qm2Lx7", "", "{}")?;
        // A property called as a path is no copy of it.
        ws.add("GET", "a.example/spec", "", r#"{"/spec":1}"#)?;

        let list = ws.ask(&json!({}))?;
        assert_eq!(list["total"], 4);
        assert!(paths(&list).contains(&"/spec"));
        let mut properties = 0;
        for path in paths(&list) {
            let one = ws.ask(&json!({ "path": path }))?;
            assert!(!one.to_string().contains("corp.example"), "{one}");
            let ok = &one["methods"]["get"]["responses"]["200"]["content"]["application/json"];
            let shown = ok["schema"]["properties"].as_object();
            properties += shown.map_or(0, Map::len);
        }
        assert_eq!(properties, 104);
        Ok(())
    }

    #[test]
    fn key_blocks_split_over_names_do_not_mix_the_names_up() -> TestResult {
        let ws = Workspace::new("blocks")?;
        // One property opens a key block and the next one closes it.
        let line = |word: &str| format!("-----{word} PRIVATE KEY-----");
        let body = format!(r#"{{"{}":1,"{}":1}}"#, line("BEGIN"), line("END"));
        ws.add("GET", "a.example/keys", "", &body)?;
        ws.add("GET", "a.example/other?q=1", "", r#"{"total":1}"#)?;
        assert_eq!(paths(&ws.ask(&json!({}))?), ["/keys", "/other"]);
        let other = ws.ask(&json!({ "path": "/other" }))?;
        let ok = &other["methods"]["get"]["responses"]["200"]["content"]["application/json"];
        assert!(ok["schema"]["properties"]["total"].is_object(), "{other}");
        Ok(())
    }

    #[test]
    fn a_next_js_page_shows_its_data_and_which_segments_are_names() -> TestResult {
        let ws = Workspace::new("next")?;
        let html = r#"{"content-type":"text/html; charset=utf-8"}"#;
        let page = |filler: usize, props: &str, route: &str| {
            format!(
                r#"<html>{}<script id="__NEXT_DATA__" type="application/json">{{"props":{props},"page":"{route}","query":{{"name":"alice"}}}}</script></html>"#,
                "x".repeat(filler)
            )
        };
        let user =
            r#"{"pageProps":{"user":{"age":3,"session":"ordinary9Qm2Lx7"},"bob@corp.example":1}}"#;
        let user_page = page(0, user, "/users/[name]");
        ws.record(
            "GET",
            "a.example/en/users/alice",
            "",
            user_page.as_bytes(),
            html,
        )?;
        ws.add("DELETE", "a.example/en/users/alice", "", "{}")?;
        ws.add("GET", "a.example/en/users/alice/posts", "", "{}")?;
        // More than is read of a body, with the data at the end.
        let large = page(400 * 1024, r#"{"pageProps":{"total":1}}"#, "/reports");
        ws.record("GET", "a.example/reports", "", large.as_bytes(), html)?;
        // A route that is not the one of this path says nothing about it.
        let rewritten = page(0, r#"{"pageProps":{}}"#, "/shop/[item]");
        ws.record(
            "GET",
            "a.example/about/team",
            "",
            rewritten.as_bytes(),
            html,
        )?;
        let catch_all = page(0, r#"{"pageProps":{}}"#, "/docs/[...path]");
        ws.record(
            "GET",
            "a.example/docs/install",
            "",
            catch_all.as_bytes(),
            html,
        )?;

        assert_eq!(
            paths(&ws.ask(&json!({}))?),
            [
                "/about/team",
                "/docs/install",
                "/en/users/{slug}",
                "/en/users/{slug}",
                "/en/users/{slug}/posts",
                "/reports"
            ]
        );
        let data = |path: &str| -> Result<Value, Box<dyn std::error::Error>> {
            let one = ws.ask(&json!({ "path": path }))?;
            let ok = &one["methods"]["get"]["responses"]["200"]["content"]["text/html"]["schema"];
            assert_eq!(ok["type"], "string", "{one}");
            Ok(ok["x-next-data"]["properties"]["pageProps"]["properties"].clone())
        };
        let user = data("/en/users/{slug}")?;
        assert_eq!(user["user"]["properties"]["age"]["type"], "integer");
        assert_eq!(user["[redacted]"]["type"], "integer", "{user}");
        assert_eq!(data("/reports")?["total"]["type"], "integer");
        Ok(())
    }

    #[test]
    fn an_operation_filter_drops_what_others_answered() -> TestResult {
        let ws = Workspace::new("operation")?;
        let url = "a.example/graphql?page=1";
        ws.add("POST", url, r#"{"operationName":"Op1"}"#, r#"{"a":1}"#)?;
        ws.add(
            "POST",
            "b.example/graphql?page=x",
            r#"{"operationName":"Op1"}"#,
            r#"{"b":1}"#,
        )?;
        ws.record(
            "POST",
            url,
            r#"{"operationName":"Op2"}"#,
            br#"{"other":1}"#,
            r#"{"content-type":"text/other+json"}"#,
        )?;
        let one = ws.ask(&json!({ "path": "/graphql", "operation": "Op1" }))?;
        assert!(
            !one["methods"]["post"]["responses"]
                .to_string()
                .contains("other")
        );
        let page = &one["methods"]["post"]["parameters"][0]["schema"]["anyOf"];
        assert_eq!(page.as_array().map(Vec::len), Some(2));
        Ok(())
    }

    #[test]
    fn names_as_long_as_a_target_likes_still_fit() -> TestResult {
        let ws = Workspace::new("long")?;
        let long = "x".repeat(60_000);
        ws.add(
            "GET",
            &format!("a.example/q?{long}=1"),
            "",
            &format!(r#"{{"{long}":1}}"#),
        )?;
        ws.add("GET", &format!("a.example/{long}/%20"), "", "{}")?;
        for i in 0..64 {
            let batch: Vec<String> = (0..64)
                .map(|n| format!(r#"{{"operationName":"Op{i}_{n}_{}"}}"#, "y".repeat(110)))
                .collect();
            ws.add(
                "POST",
                "a.example/graphql",
                &format!("[{}]", batch.join(",")),
                "{}",
            )?;
        }
        let list = ws.ask(&json!({}))?;
        assert_eq!(list["total"], 3);
        assert_eq!(list["endpoints"][0]["more_operations"], 44);
        for line in list["endpoints"].as_array().ok_or("list")? {
            ws.ask(&json!({ "path": line["path"] }))?;
        }
        ws.ask(&json!({
            "path": "/graphql",
            "operation": list["endpoints"][0]["operations"][3],
        }))?;
        Ok(())
    }

    #[test]
    fn a_large_graphql_endpoint_is_cut_to_fit_and_shows_one_operation_whole() -> TestResult {
        let ws = Workspace::new("graphql")?;
        for i in 0..40 {
            let fields: Vec<String> = (0..60)
                .map(|f| format!(r#""field{f}":{{"x":1}}"#))
                .collect();
            ws.add(
                "POST",
                "a.example/graphql",
                &format!(r#"{{"operationName":"Op{i}"}}"#),
                &format!(r#"{{"data":{{{}}}}}"#, fields.join(",")),
            )?;
        }
        let list = ws.ask(&json!({}))?;
        let names = list["endpoints"][0]["operations"].as_array();
        assert_eq!(names.map(Vec::len), Some(MAX_NAMES_PER_LINE));
        assert_eq!(list["endpoints"][0]["more_operations"], 20);

        let whole = ws.ask(&json!({ "path": "/graphql" }))?;
        assert!(whole["schemas_cut_at_depth"].is_number());
        let one = ws.ask(&json!({ "path": "/graphql", "operation": "Op1" }))?;
        assert!(one.get("schemas_cut_at_depth").is_none());
        let branches = &one["methods"]["post"]["responses"]["200"]["content"]["application/json"]["schema"]
            ["anyOf"];
        assert_eq!(branches.as_array().map(Vec::len), Some(1));
        assert_eq!(branches[0]["title"], "Op1");
        assert!(
            ws.ask(&json!({ "path": "/graphql", "operation": "Op" }))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn pages_cover_every_endpoint_once() -> TestResult {
        let ws = Workspace::new("pages")?;
        for i in 0..MAX_LISTED + 5 {
            ws.add("GET", &format!("a.example/p{i:03}/x"), "", "{}")?;
        }
        let first = ws.ask(&json!({}))?;
        let second = ws.ask(&json!({ "offset": first["next_offset"] }))?;
        let mut seen = paths(&first);
        seen.extend(paths(&second));
        seen.dedup();
        assert_eq!(seen.len(), MAX_LISTED + 5);
        assert!(second.get("next_offset").is_none());
        assert!(paths(&ws.ask(&json!({ "offset": usize::MAX }))?).is_empty());
        Ok(())
    }
}
