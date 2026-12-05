//! Workspace Custom Tool Builder (`command` and `http` tools with JSON Schema parameter
//! rendering, Shell AST policy gate, ScopePolicy gate, and dry-run preview)
//! inspired by ARTEX (`server/customtool.go`).

use std::collections::BTreeMap;

use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy, evaluate_shell_command};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomToolTemplate {
    /// For `http`: HTTP method (`GET`/`POST`). Ignored for `command`.
    #[serde(default = "default_get")]
    pub method: String,
    /// For `http`: URL template (`http://127.0.0.1:3000/api/{{id}}`).
    /// For `command`: shell template (`curl -sI {{url}}`).
    pub target: String,
    #[serde(default)]
    pub body: String,
}

fn default_get() -> String {
    "GET".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomToolDryRunResult {
    pub kind: String,
    pub rendered_target: String,
    pub rendered_body: String,
    pub policy_decision: String,
    pub policy_reason: String,
}

/// Render `{{param}}` placeholders in a custom tool template and check policy before execution.
pub fn dry_run_custom_tool(
    kind: &str,
    template: &CustomToolTemplate,
    params: &BTreeMap<String, Value>,
    scope: &ScopePolicy,
) -> CustomToolDryRunResult {
    let rendered_target = render_placeholders(&template.target, params);
    let rendered_body = render_placeholders(&template.body, params);

    let (decision, reason) = if kind.eq_ignore_ascii_case("command") {
        match evaluate_shell_command(&rendered_target) {
            PolicyDecision::Allow => (
                "allow".to_string(),
                "Allowed by shell AST policy.".to_string(),
            ),
            PolicyDecision::RequireApproval { reason } => ("ask".to_string(), reason),
            PolicyDecision::Deny { reason } => ("deny".to_string(), reason),
        }
    } else {
        let host = url::Url::parse(&rendered_target)
            .ok()
            .and_then(|u| match (u.host_str(), u.port()) {
                (Some(h), Some(p)) => Some(format!("{h}:{p}")),
                (Some(h), None) => Some(h.to_string()),
                _ => None,
            })
            .unwrap_or_default();
        if host.is_empty() {
            (
                "deny".to_string(),
                "Rendered URL is missing a valid host.".to_string(),
            )
        } else {
            let risk = match template.method.to_ascii_uppercase().as_str() {
                "GET" | "HEAD" | "OPTIONS" => ActionRisk::Passive,
                _ => ActionRisk::Active,
            };
            match scope.evaluate_host(&host, risk) {
                PolicyDecision::Allow => {
                    ("allow".to_string(), format!("In-scope target '{host}'."))
                }
                PolicyDecision::RequireApproval { reason } => ("ask".to_string(), reason),
                PolicyDecision::Deny { reason } => ("deny".to_string(), reason),
            }
        }
    };

    CustomToolDryRunResult {
        kind: kind.to_string(),
        rendered_target,
        rendered_body,
        policy_decision: decision,
        policy_reason: reason,
    }
}

fn render_placeholders(template: &str, params: &BTreeMap<String, Value>) -> String {
    let mut out = template.to_string();
    for (k, v) in params {
        let val_str = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        out = out.replace(&format!("{{{{{k}}}}}"), &val_str);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn custom_tool_dry_run_renders_and_enforces_shell_and_scope_policy() {
        let scope = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        let mut params = BTreeMap::new();
        params.insert("id".to_string(), json!("101"));

        let http_tpl = CustomToolTemplate {
            method: "GET".to_string(),
            target: "http://127.0.0.1:3000/api/invoices/{{id}}".to_string(),
            body: String::new(),
        };
        let res = dry_run_custom_tool("http", &http_tpl, &params, &scope);
        assert_eq!(res.policy_decision, "allow");
        assert_eq!(
            res.rendered_target,
            "http://127.0.0.1:3000/api/invoices/101"
        );

        let bad_cmd = CustomToolTemplate {
            method: String::new(),
            target: "rm -rf /".to_string(),
            body: String::new(),
        };
        let denied = dry_run_custom_tool("command", &bad_cmd, &params, &scope);
        assert_eq!(denied.policy_decision, "deny");
    }
}
