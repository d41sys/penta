//! The endpoints a request is for: one, or one for each operation a GraphQL or JSON-RPC request
//! asks for.

use domain::{EndpointKey, Operation, TryReason};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use super::{MAX_ARRAY_SAMPLE_ITEMS, MAX_BODY_BYTES, is_graphql_path};
use crate::api_import::is_valid_graphql_name;
use crate::authz::is_login_redirect;
use crate::graphql_doc::graphql_operations;

/// One thing a request asks an endpoint for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestSubject {
    pub key: EndpointKey,
    /// The client's own name for the operation: shown, never compared.
    pub label: Option<String>,
}

/// Why the answer of `status` with `location` to a request for `url` can carry no conclusion
/// about what was asked: none came (status 0), the server turned it away for too many requests,
/// a gateway answered in its place, or it asked the sender to sign in.
#[must_use]
pub fn unanswered(url: &str, status: u16, location: &str) -> Option<TryReason> {
    match status {
        0 => Some(TryReason::NoAnswer),
        401 => Some(TryReason::SessionExpired),
        429 => Some(TryReason::RateLimited),
        502..=504 => Some(TryReason::GatewayError),
        300..=399 if is_login_redirect(url, location) => Some(TryReason::SessionExpired),
        _ => None,
    }
}

/// Why a negative result says nothing when it rests on the unchanged request to `url` that was
/// answered so: [`unanswered`], or the server refused the request itself.
#[must_use]
pub fn baseline_refusal(url: &str, status: u16, location: &str) -> Option<TryReason> {
    match status {
        401 => Some(TryReason::BaselineUnauthorized),
        // 419: an expired or missing anti-CSRF token.
        403 | 419 => Some(TryReason::BaselineForbidden),
        404 => Some(TryReason::BaselineNotFound),
        _ => unanswered(url, status, location),
    }
}

/// The endpoints of a request as sent on the wire: `method` and `url` as they went out, and the
/// body decoded. A batch gives one for each element, without repeats. Empty when `url` is not an
/// `http` or `https` URL.
#[must_use]
pub fn request_subjects(method: &str, url: &str, body: &[u8]) -> Vec<RequestSubject> {
    let Some(key) = EndpointKey::observed(method, url) else {
        return Vec::new();
    };
    let mut subjects: Vec<RequestSubject> = Vec::new();
    for (operation, label) in operations(url, body) {
        let key = key.clone().with_operation(Some(operation));
        if !subjects.iter().any(|seen| seen.key == key) {
            subjects.push(RequestSubject { key, label });
        }
    }
    if subjects.is_empty() {
        subjects.push(RequestSubject { key, label: None });
    }
    subjects
}

fn operations(url: &str, body: &[u8]) -> Vec<(Operation, Option<String>)> {
    let Ok(url) = Url::parse(url) else {
        return Vec::new();
    };
    let graphql = is_graphql_path(&url);
    let param = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    let extensions = param("extensions").and_then(|text| serde_json::from_str::<Value>(&text).ok());
    let from_url = graphql_operation(
        param("query").as_deref(),
        param("operationName").as_deref(),
        extensions.as_ref(),
        graphql,
    );
    if let Some(operation) = from_url {
        return vec![operation];
    }
    if body.is_empty() || body.len() > MAX_BODY_BYTES {
        return Vec::new();
    }
    let of = |request: &Value| {
        if request["jsonrpc"].is_string() {
            let operation = Operation::json_rpc(request["method"].as_str()?)?;
            return Some((operation, None));
        }
        graphql_operation(
            request["query"].as_str(),
            request["operationName"].as_str(),
            request.get("extensions"),
            graphql,
        )
    };
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Array(batch)) => batch
            .iter()
            .take(MAX_ARRAY_SAMPLE_ITEMS)
            .filter_map(of)
            .collect(),
        Ok(request) => of(&request).into_iter().collect(),
        Err(_) if graphql => std::str::from_utf8(body)
            .ok()
            .and_then(|document| graphql_operation(Some(document), None, None, true))
            .into_iter()
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// The operation `document` asks for: the one `name` picks, else the first. `None` when it asks
/// for none that can be told.
fn graphql_operation(
    document: Option<&str>,
    name: Option<&str>,
    extensions: Option<&Value>,
    on_graphql_path: bool,
) -> Option<(Operation, Option<String>)> {
    let label = |name: Option<&str>| {
        name.filter(|name| is_valid_graphql_name(name))
            .map(str::to_string)
    };
    let found = document.map(graphql_operations).unwrap_or_default();
    let chosen = found
        .iter()
        .find(|operation| name.is_some() && operation.name == name)
        .or_else(|| found.first());
    if let Some(chosen) = chosen {
        let fields = chosen
            .root_fields
            .iter()
            .copied()
            .filter(|field| is_valid_graphql_name(field));
        let operation = Operation::graphql(chosen.kind, fields);
        return Some((operation, label(name.or(chosen.name))));
    }
    // A document-less request elsewhere is no GraphQL only because it has a `query`.
    let hash = extensions?["persistedQuery"]["sha256Hash"].as_str()?;
    (on_graphql_path && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| (Operation::persisted(hash), label(name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(body: &str) -> Vec<String> {
        request_subjects("POST", "https://a.test/graphql", body.as_bytes())
            .into_iter()
            .map(|subject| {
                subject
                    .key
                    .operation()
                    .map_or("", Operation::as_str)
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn the_root_fields_say_what_an_operation_is_and_the_clients_name_does_not() {
        let delete = keys(r#"{"query":"query Home { deleteUser }","operationName":"Home"}"#);
        let me = keys(r#"{"query":"query Home { me }","operationName":"Home"}"#);
        assert_eq!(delete, ["query:deleteUser"]);
        assert_eq!(me, ["query:me"]);
        assert_eq!(keys(r#"{"query":"query Other { me }"}"#), me);
        assert_eq!(keys(r#"{"query":"mutation { b a }"}"#), ["mutation:a,b"]);
        assert_eq!(
            keys(r#"[{"query":"{ me }"},{"query":"{ deleteUser }"},{"query":"{ me }"}]"#),
            ["query:me", "query:deleteUser"]
        );
        let rpc = r#"[{"jsonrpc":"2.0","method":"eth_call","id":1},{"jsonrpc":"2.0","method":"net_version"}]"#;
        assert_eq!(keys(rpc), ["rpc:eth_call", "rpc:net_version"]);
        assert_eq!(keys(r#"{"a":1}"#), [""]);
    }
}
