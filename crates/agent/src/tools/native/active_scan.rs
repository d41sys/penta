//! `active_scan`: the active audit (injection, traversal, redirect, ... checks) over History
//! items or URLs.

use plugins::{
    TargetKind, TargetParam, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin,
    ToolOutput,
};
use policy::{ActionRisk, EffectClass};
use proxy::active::{ActiveAuditConfig, AuditRequest, CheckId, run_active_audit};
use proxy::audit_config::AuditStrategy;
use serde_json::{Value, json};

use super::{NativeEngine, attack_ctx, clip, int_arg, invalid, requests_arg, with_cancel};

/// Most probes one call may send.
const MAX_PROBES: usize = 2_000;
const MAX_ISSUES_LISTED: usize = 30;

pub(super) struct ActiveScan;

impl NativeEngine for ActiveScan {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "active_scan".to_string(),
            description: "Run Penta's active audit against in-scope requests: SQL, command and template injection, \
                reflected XSS, path traversal, open redirect, header injection, XXE and cache poisoning probes on every \
                parameter. Name History items (`traffic_ids`) or URLs (`urls`, sent with `method`, `headers` and `body`). \
                Confirmed issues are stored as candidate findings; the result lists them with the proof requests."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "traffic_ids": { "type": "array", "items": { "type": "integer" }, "description": "History items to audit." },
                    "urls": { "type": "array", "items": { "type": "string", "format": "uri" } },
                    "method": { "type": "string", "description": "Method for `urls` (default GET)." },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" } },
                    "body": { "type": "string" },
                    "strategy": { "type": "string", "enum": ["fast", "balanced", "thorough"], "description": "Default balanced; fast skips timing checks." },
                    "checks": { "type": "array", "items": { "type": "string" }, "description": "Check ids to run (snake_case, e.g. sql_error, xss_reflected); empty runs all." },
                    "max_requests": { "type": "integer", "description": format!("Probe budget, at most {MAX_PROBES}.") }
                },
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Active,
                class: EffectClass::Noisy,
                reaches_target: true,
                writes_workspace: true,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["web", "api"]),
            targets: vec![TargetParam {
                name: "urls".to_string(),
                kind: TargetKind::Url,
            }],
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let requests = requests_arg(cx, args, ActionRisk::Active)?;
            let strategy = match args.get("strategy").and_then(Value::as_str) {
                None | Some("balanced") => AuditStrategy::Balanced,
                Some("fast") => AuditStrategy::Fast,
                Some("thorough") => AuditStrategy::Thorough,
                Some(other) => return Err(invalid(format!("unknown strategy '{other}'"))),
            };
            let checks: Vec<CheckId> = match args.get("checks") {
                None | Some(Value::Null) => Vec::new(),
                Some(list) => serde_json::from_value(list.clone())
                    .map_err(|e| invalid(format!("'checks': {e}")))?,
            };
            let cfg = ActiveAuditConfig {
                strategy,
                checks,
                max_requests: int_arg(args, "max_requests", 500, 1, MAX_PROBES)?,
                ..ActiveAuditConfig::default()
            };
            let audit: Vec<AuditRequest> = requests
                .into_iter()
                .map(|r| AuditRequest {
                    method: r.method,
                    url: r.url,
                    headers: r.headers,
                    body: String::from_utf8_lossy(&r.body).into_owned(),
                })
                .collect();
            let control = proxy::AttackControl::default();
            let report = with_cancel(
                cx,
                &control,
                run_active_audit(&audit, &cfg, attack_ctx(cx), &control, |_| {}),
            )
            .await;
            if let Some(error) = &report.error
                && report.requests_sent == 0
            {
                return Err(ToolError::PolicyDenied(error.clone()));
            }
            let mut text = format!(
                "active_scan: {} of {} requests audited, {} probes sent, {} issue(s){}.",
                report.items_done,
                report.items_total,
                report.requests_sent,
                report.issues.len(),
                if report.stopped {
                    ", stopped early"
                } else {
                    ""
                }
            );
            for issue in report.issues.iter().take(MAX_ISSUES_LISTED) {
                text.push_str(&format!(
                    "\n- [{}] {} at {} {} (parameter {:?} `{}`), confidence {:?}, finding {}, proof traffic {:?}",
                    issue.severity,
                    issue.title,
                    issue.method,
                    issue.url,
                    issue.insertion_point.kind,
                    issue.insertion_point.name,
                    issue.confidence,
                    issue.finding_id.as_deref().unwrap_or("-"),
                    issue.traffic_ids,
                ));
            }
            if report.issues.len() > MAX_ISSUES_LISTED {
                text.push_str(&format!(
                    "\n... {} more issue(s) are in Findings.",
                    report.issues.len() - MAX_ISSUES_LISTED
                ));
            }
            Ok(ToolOutput::text(clip(text)))
        })
    }
}
