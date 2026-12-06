//! OpenAPI 3.x / Swagger 2.0 & GraphQL Introspection Endpoint Importer.
//!
//! Parses API schemas into structured endpoints, seeds Repeater requests, and persists
//! origin + endpoint nodes/edges into Penta's Asset Graph.

use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{AssetKind, AssetNode, WorkspaceStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

const MAX_SCHEMA_BYTES: usize = 5 * 1024 * 1024;
const MAX_IMPORTED_ENDPOINTS: usize = 2000;
const MAX_GQL_NAME_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedApiEndpoint {
    pub method: String,
    pub path: String,
    pub url: String,
    pub summary: String,
    pub sample_body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiImportResult {
    pub schema_kind: String,
    pub base_url: String,
    pub endpoints: Vec<ImportedApiEndpoint>,
    pub nodes_added: usize,
}

/// Parse an OpenAPI 3.x / Swagger 2.0 JSON or GraphQL introspection JSON document and
/// optionally persist discovered endpoints into the workspace Asset Graph.
pub fn import_api_schema(
    raw_json: &str,
    default_base_url: &str,
    store: Option<&WorkspaceStore>,
) -> Result<ApiImportResult, String> {
    if raw_json.len() > MAX_SCHEMA_BYTES {
        return Err(format!(
            "API schema size ({} bytes) exceeds maximum of {MAX_SCHEMA_BYTES} bytes",
            raw_json.len()
        ));
    }
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid API schema JSON: {e}"))?;

    let mut endpoints = Vec::new();
    let (schema_kind, parsed_base, base_url) = if val.get("paths").is_some() {
        let resolved_base = resolve_openapi_base_url(&val, default_base_url)?;
        let clean_base = resolved_base.as_str().trim_end_matches('/').to_string();

        if let Some(paths) = val["paths"].as_object() {
            for (raw_path, methods_obj) in paths {
                let path = if raw_path.starts_with('/') {
                    raw_path.clone()
                } else {
                    format!("/{raw_path}")
                };
                if let Some(map) = methods_obj.as_object() {
                    for (method, spec) in map {
                        let m = method.to_ascii_uppercase();
                        if !matches!(
                            m.as_str(),
                            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD"
                        ) {
                            continue;
                        }
                        if endpoints.len() >= MAX_IMPORTED_ENDPOINTS {
                            return Err(format!(
                                "API schema exceeds maximum of {MAX_IMPORTED_ENDPOINTS} endpoints"
                            ));
                        }
                        let summary = spec["summary"]
                            .as_str()
                            .or_else(|| spec["operationId"].as_str())
                            .unwrap_or("")
                            .to_string();
                        let sample_body = if matches!(m.as_str(), "POST" | "PUT" | "PATCH") {
                            "{}".to_string()
                        } else {
                            String::new()
                        };
                        endpoints.push(ImportedApiEndpoint {
                            method: m,
                            path: path.clone(),
                            url: format!("{clean_base}{path}"),
                            summary,
                            sample_body,
                        });
                    }
                }
            }
        }
        ("openapi".to_string(), resolved_base, clean_base)
    } else if val.get("__schema").is_some() || val["data"].get("__schema").is_some() {
        let schema = val
            .get("__schema")
            .or_else(|| val["data"].get("__schema"))
            .unwrap_or(&Value::Null);
        let parsed_default = parse_http_url(default_base_url, "default_base_url")?;
        let clean_base = parsed_default.as_str().trim_end_matches('/').to_string();
        let gql_url = if clean_base.ends_with("/graphql") {
            clean_base
        } else {
            format!("{clean_base}/graphql")
        };
        let query_name: Option<&str> = match schema.get("queryType") {
            Some(Value::Null) => None,
            Some(v) => v.get("name").and_then(Value::as_str),
            None => Some("Query"),
        };
        let mutation_name: Option<&str> = match schema.get("mutationType") {
            Some(Value::Null) | None => None,
            Some(v) => v.get("name").and_then(Value::as_str),
        };
        if let Some(types) = schema["types"].as_array() {
            for t in types {
                let Some(tname) = t["name"].as_str() else {
                    continue;
                };
                let op_kind = if mutation_name.is_some_and(|m| m == tname) {
                    "mutation"
                } else if query_name.is_some_and(|q| q == tname) {
                    "query"
                } else {
                    continue;
                };
                if let Some(fields) = t["fields"].as_array() {
                    for f in fields {
                        let Some(fname) = f["name"].as_str() else {
                            continue;
                        };
                        if !is_valid_graphql_name(fname) {
                            continue;
                        }
                        if endpoints.len() >= MAX_IMPORTED_ENDPOINTS {
                            return Err(format!(
                                "GraphQL schema exceeds maximum of {MAX_IMPORTED_ENDPOINTS} endpoints"
                            ));
                        }
                        let desc = f["description"].as_str().unwrap_or("").to_string();
                        let body = json!({
                            "query": format!("{op_kind} {{ {fname} }}")
                        })
                        .to_string();
                        endpoints.push(ImportedApiEndpoint {
                            method: "POST".to_string(),
                            path: format!("/graphql#{op_kind}:{fname}"),
                            url: gql_url.clone(),
                            summary: if desc.is_empty() {
                                format!("GraphQL {op_kind} {fname}")
                            } else {
                                desc
                            },
                            sample_body: body,
                        });
                    }
                }
            }
        }
        ("graphql".to_string(), parsed_default, gql_url)
    } else {
        return Err(
            "Unrecognized schema format: expected OpenAPI/Swagger (`paths`) or GraphQL introspection (`__schema`)."
                .to_string(),
        );
    };

    let origin_host = parsed_base.host_str().unwrap_or("").to_string();
    let origin_authority = match parsed_base.port() {
        Some(port) => format!("{origin_host}:{port}"),
        None => origin_host.clone(),
    };

    let mut nodes_added = 0;
    if let Some(st) = store {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
            .unwrap_or(0);
        let origin_id = format!("origin:{base_url}");
        if st
            .upsert_asset(
                &AssetNode {
                    id: origin_id.clone(),
                    kind: AssetKind::Origin,
                    label: base_url.clone(),
                    metadata: json!({
                        "source": schema_kind,
                        "host": origin_host,
                        "base_url": base_url,
                    }),
                },
                ts,
            )
            .is_ok()
        {
            nodes_added += 1;
        }
        for ep in &endpoints {
            let ep_id = format!("endpoint:{origin_authority}:{}:{}", ep.method, ep.path);
            if st
                .upsert_asset(
                    &AssetNode {
                        id: ep_id.clone(),
                        kind: AssetKind::Endpoint,
                        label: format!("{} {}", ep.method, ep.path),
                        metadata: json!({
                            "host": origin_host,
                            "method": ep.method,
                            "url": ep.url,
                            "summary": ep.summary,
                            "source": schema_kind
                        }),
                    },
                    ts,
                )
                .is_ok()
            {
                let _ = st.add_asset_edge(&origin_id, &ep_id, "exposes");
                nodes_added += 1;
            }
        }
    }

    Ok(ApiImportResult {
        schema_kind,
        base_url,
        endpoints,
        nodes_added,
    })
}

fn resolve_openapi_base_url(val: &Value, default_base_url: &str) -> Result<Url, String> {
    if let Some(server_url) = val["servers"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|s| s["url"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(abs) = Url::parse(server_url) {
            return validate_http_url(abs, "OpenAPI server URL");
        }
        let default_url = parse_http_url(default_base_url, "default_base_url")?;
        let joined = default_url.join(server_url).map_err(|e| {
            format!("Failed to resolve relative OpenAPI server URL '{server_url}': {e}")
        })?;
        return validate_http_url(joined, "resolved OpenAPI server URL");
    }

    if let Some(host) = val["host"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let scheme = val["schemes"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|s| s.as_str())
            .unwrap_or("https")
            .trim();
        let raw_bp = val["basePath"].as_str().unwrap_or("").trim();
        let bp = if raw_bp.is_empty() || raw_bp.starts_with('/') {
            raw_bp.to_string()
        } else {
            format!("/{raw_bp}")
        };
        return parse_http_url(&format!("{scheme}://{host}{bp}"), "Swagger base URL");
    }

    parse_http_url(default_base_url, "default_base_url")
}

fn parse_http_url(raw: &str, label: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("Invalid {label}: {e}"))?;
    validate_http_url(parsed, label)
}

fn validate_http_url(parsed: Url, label: &str) -> Result<Url, String> {
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "Disallowed scheme '{}' in {label}; only http/https are permitted",
            parsed.scheme()
        ));
    }
    if parsed.host_str().is_none() {
        return Err(format!("Missing host in {label}"));
    }
    Ok(parsed)
}

fn is_valid_graphql_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_GQL_NAME_LEN {
        return false;
    }
    (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_openapi_and_graphql_introspection() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let oa = r#"{
            "openapi": "3.0.0",
            "servers": [{ "url": "http://127.0.0.1:3000" }],
            "paths": {
                "/api/invoices/{id}": {
                    "get": { "summary": "Fetch invoice" },
                    "delete": { "summary": "Delete invoice" }
                }
            }
        }"#;
        let res = import_api_schema(oa, "http://127.0.0.1:3000", Some(&store))?;
        assert_eq!(res.schema_kind, "openapi");
        assert_eq!(res.endpoints.len(), 2);
        assert!(res.nodes_added >= 3);

        let gql = r#"{
            "data": {
                "__schema": {
                    "queryType": { "name": "Query" },
                    "types": [{
                        "name": "Query",
                        "fields": [{ "name": "viewer", "description": "Current user" }]
                    }]
                }
            }
        }"#;
        let gql_res = import_api_schema(gql, "http://127.0.0.1:3000", Some(&store))?;
        assert_eq!(gql_res.schema_kind, "graphql");
        assert_eq!(gql_res.endpoints.len(), 1);
        assert!(gql_res.endpoints[0].sample_body.contains("viewer"));
        Ok(())
    }

    #[test]
    fn resolves_relative_servers_validates_schemes_normalizes_paths_and_isolates_hosts()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let oa_rel = r#"{
            "openapi": "3.0.0",
            "servers": [{ "url": "/v2" }],
            "paths": {
                "health": { "get": { "summary": "Health check" } }
            }
        }"#;
        let r1 = import_api_schema(oa_rel, "https://alpha.lab.local", Some(&store))?;
        assert_eq!(r1.base_url, "https://alpha.lab.local/v2");
        assert_eq!(r1.endpoints[0].path, "/health");
        assert_eq!(r1.endpoints[0].url, "https://alpha.lab.local/v2/health");

        let r2 = import_api_schema(oa_rel, "https://beta.lab.local", Some(&store))?;
        assert_eq!(r2.endpoints[0].url, "https://beta.lab.local/v2/health");

        let snap = store.load_asset_graph()?.export_snapshot();
        let endpoint_nodes: Vec<_> = snap
            .nodes
            .iter()
            .filter(|n| n.kind == AssetKind::Endpoint)
            .collect();
        assert_eq!(
            endpoint_nodes.len(),
            2,
            "endpoints from different hosts must not collide"
        );
        let origin_node = snap
            .nodes
            .iter()
            .find(|n| n.id == "origin:https://alpha.lab.local/v2")
            .ok_or("missing origin node")?;
        assert_eq!(origin_node.metadata["host"], "alpha.lab.local");

        // Disallowed scheme rejected
        let bad_scheme = r#"{
            "openapi": "3.0.0",
            "servers": [{ "url": "file:///etc/passwd" }],
            "paths": { "/x": { "get": {} } }
        }"#;
        assert!(import_api_schema(bad_scheme, "https://alpha.lab.local", None).is_err());
        Ok(())
    }

    #[test]
    fn respects_null_graphql_mutation_type_validates_field_names_and_enforces_caps()
    -> Result<(), String> {
        let gql = r#"{
            "data": {
                "__schema": {
                    "queryType": { "name": "Query" },
                    "mutationType": null,
                    "types": [
                        {
                            "name": "Query",
                            "fields": [
                                { "name": "validField_1" },
                                { "name": "evil } mutation { dropAll" }
                            ]
                        },
                        {
                            "name": "Mutation",
                            "fields": [{ "name": "deleteAll" }]
                        }
                    ]
                }
            }
        }"#;
        let res = import_api_schema(gql, "https://api.lab.local", None)?;
        assert_eq!(res.endpoints.len(), 1);
        assert_eq!(res.endpoints[0].path, "/graphql#query:validField_1");

        // Oversized schema rejected
        let huge = " ".repeat(MAX_SCHEMA_BYTES + 1);
        assert!(import_api_schema(&huge, "https://api.lab.local", None).is_err());
        Ok(())
    }
}
