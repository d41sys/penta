//! `race_burst`: barrier-synchronised concurrent requests for limit-overrun races.

use plugins::{
    TargetKind, TargetParam, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin,
    ToolOutput,
};
use policy::{ActionRisk, EffectClass};
use proxy::race::{MAX_RACE_CONCURRENCY, run_race_burst};
use serde_json::{Value, json};

use super::{NativeEngine, clip, int_arg, request_arg};

pub(super) struct RaceBurst;

impl NativeEngine for RaceBurst {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "race_burst".to_string(),
            description: format!(
                "Send one request {MAX_RACE_CONCURRENCY} times at most, all released at the same instant, to find \
                 limit-overrun races (a single-use coupon redeemed twice, a balance spent twice). Name a History item \
                 (`traffic_id`) or a `url` with `method`, `headers` and `body`. Several 2xx answers to a request that should \
                 succeed once is a race. Do not aim it at a request that moves real money."
            ),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "traffic_id": { "type": "integer" },
                    "url": { "type": "string", "format": "uri" },
                    "method": { "type": "string" },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" } },
                    "body": { "type": "string" },
                    "concurrency": { "type": "integer", "description": format!("2 to {MAX_RACE_CONCURRENCY}, default 10.") }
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
                name: "url".to_string(),
                kind: TargetKind::Url,
            }],
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            // `request_arg` reads `traffic_ids` and `urls`; this tool names one of each kind.
            let mut named = args.clone();
            if let Some(id) = args.get("traffic_id") {
                named["traffic_ids"] = json!([id]);
            }
            if let Some(url) = args.get("url") {
                named["urls"] = json!([url]);
            }
            let request = request_arg(cx, &named, ActionRisk::Active)?;
            let concurrency = int_arg(args, "concurrency", 10, 2, MAX_RACE_CONCURRENCY)?;
            if let Ok(parsed) = url::Url::parse(&request.url)
                && let Some(host) = parsed.host_str()
            {
                // The burst sends `concurrency` requests, so it takes that many tokens.
                for _ in 0..concurrency {
                    if cx.is_cancelled() {
                        return Err(ToolError::Failed("cancelled before the burst".into()));
                    }
                    cx.pacer
                        .acquire_checked(host)
                        .await
                        .map_err(|e| ToolError::Failed(e.to_string()))?;
                }
            }
            let report =
                run_race_burst(&request, concurrency, cx.policy, cx.store, cx.blobs, cx.bus)
                    .await
                    .map_err(|e| match e {
                        proxy::ReplayError::PolicyDenied(reason) => ToolError::PolicyDenied(reason),
                        other => ToolError::Failed(other.to_string()),
                    })?;
            let histogram: Vec<String> = report
                .status_histogram
                .iter()
                .map(|(status, n)| format!("HTTP {status} x{n}"))
                .collect();
            let text = format!(
                "race_burst: {} request(s) to {} released together in {} ms: {}; {} error(s), {} timeout(s). \
                 potential_race_condition: {}.\nAttempts are in History.",
                report.concurrency,
                report.target_url,
                report.total_wall_ms,
                histogram.join(", "),
                report.error_count,
                report.timeout_count,
                report.potential_race_condition,
            );
            Ok(ToolOutput::text(clip(text)))
        })
    }
}
