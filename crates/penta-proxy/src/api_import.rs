//! OpenAPI 3.x / Swagger 2.0 & GraphQL Introspection Endpoint Importer.
//!
//! Parses API schemas into structured endpoints, seeds Repeater requests, and persists
//! origin + endpoint nodes/edges into Penta's Asset Graph.

use std::time::{SystemTime, UNIX_EPOCH};

use penta_core::{AssetKind, AssetNode, WorkspaceStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid API schema JSON: {e}"))?;

    let mut endpoints = Vec::new();
    let (schema_kind, base_url) = if val.get("paths").is_some() {
        let server_url = val["servers"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|s| s["url"].as_str())
            .map(ToString::to_string)
            .or_else(|| {
                val["host"].as_str().map(|h| {
                    let scheme = val["schemes"]
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(|s| s.as_str())
                        .unwrap_or("https");
                    let bp = val["basePath"].as_str().unwrap_or("");
                    format!("{scheme}://{h}{bp}")
                })
            })
            .unwrap_or_else(|| default_base_url.trim_end_matches('/').to_string());
        let clean_base = server_url.trim_end_matches('/').to_string();

        if let Some(paths) = val["paths"].as_object() {
            for (path, methods_obj) in paths {
                if let Some(map) = methods_obj.as_object() {
                    for (method, spec) in map {
                        let m = method.to_ascii_uppercase();
                        if !matches!(
                            m.as_str(),
                            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD"
                        ) {
                            continue;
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
        ("openapi".to_string(), clean_base)
    } else if val.get("__schema").is_some() || val["data"].get("__schema").is_some() {
        let schema = val
            .get("__schema")
            .or_else(|| val["data"].get("__schema"))
            .unwrap_or(&Value::Null);
        let clean_base = default_base_url.trim_end_matches('/').to_string();
        let gql_url = if clean_base.ends_with("/graphql") {
            clean_base.clone()
        } else {
            format!("{clean_base}/graphql")
        };
        let query_name = schema["queryType"]["name"].as_str().unwrap_or("Query");
        let mutation_name = schema["mutationType"]["name"]
            .as_str()
            .unwrap_or("Mutation");
        if let Some(types) = schema["types"].as_array() {
            for t in types {
                let Some(tname) = t["name"].as_str() else {
                    continue;
                };
                if tname != query_name && tname != mutation_name {
                    continue;
                }
                let op_kind = if tname == mutation_name {
                    "mutation"
                } else {
                    "query"
                };
                if let Some(fields) = t["fields"].as_array() {
                    for f in fields {
                        let Some(fname) = f["name"].as_str() else {
                            continue;
                        };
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
        ("graphql".to_string(), gql_url)
    } else {
        return Err(
            "Unrecognized schema format: expected OpenAPI/Swagger (`paths`) or GraphQL introspection (`__schema`)."
                .to_string(),
        );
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
                    metadata: json!({ "source": schema_kind, "host": base_url }),
                },
                ts,
            )
            .is_ok()
        {
            nodes_added += 1;
        }
        for ep in &endpoints {
            let ep_id = format!("endpoint:{}:{}", ep.method, ep.path);
            if st
                .upsert_asset(
                    &AssetNode {
                        id: ep_id.clone(),
                        kind: AssetKind::Endpoint,
                        label: format!("{} {}", ep.method, ep.path),
                        metadata: json!({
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
}
