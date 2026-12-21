//! `desync_probe`: request-smuggling probes (CL.TE, TE.CL, CL.0) against an origin and path.

use plugins::{
    TargetKind, TargetParam, ToolCx, ToolDescriptor, ToolEffect, ToolFuture, ToolOrigin, ToolOutput,
};
use policy::{ActionRisk, EffectClass};
use proxy::desync::{DesyncEvent, DesyncOptions, run_desync_scan};
use serde_json::{Value, json};

use super::{NativeEngine, attack_ctx, bool_arg, clip, int_arg, requests_arg, with_cancel};

pub(super) struct DesyncProbe;

impl NativeEngine for DesyncProbe {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "desync_probe".to_string(),
            description: "Probe an origin and path for HTTP request smuggling (CL.TE, TE.CL, CL.0) with timing and \
                          follow-up probes that poison nothing a real user shares. Name History items (`traffic_ids`) or \
                          URLs (`urls`). A confirmed desync is stored as a finding. Needs the operator's approval."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "traffic_ids": { "type": "array", "items": { "type": "integer" } },
                    "urls": { "type": "array", "items": { "type": "string", "format": "uri" } },
                    "timeout_ms": { "type": "integer", "description": "How long a timing probe waits before it counts as a hang (default 8000)." },
                    "cl_te": { "type": "boolean", "description": "Probe CL.TE (default true)." },
                    "te_cl": { "type": "boolean", "description": "Probe TE.CL (default true)." },
                    "cl_0": { "type": "boolean", "description": "Probe CL.0 (default true)." }
                },
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Intrusive,
                class: EffectClass::Noisy,
                reaches_target: true,
                writes_workspace: true,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["web"]),
            targets: vec![TargetParam {
                name: "urls".to_string(),
                kind: TargetKind::Url,
            }],
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let requests = requests_arg(cx, args, ActionRisk::Intrusive)?;
            let defaults = DesyncOptions::default();
            let flag = |key: &str, default: bool| {
                if args.get(key).is_some() {
                    bool_arg(args, key)
                } else {
                    default
                }
            };
            let options = DesyncOptions {
                timeout_ms: u64::try_from(int_arg(args, "timeout_ms", 8_000, 500, 30_000)?)
                    .unwrap_or(defaults.timeout_ms),
                probe_cl_te: flag("cl_te", defaults.probe_cl_te),
                probe_te_cl: flag("te_cl", defaults.probe_te_cl),
                probe_cl_0: flag("cl_0", defaults.probe_cl_0),
            };
            let control = proxy::AttackControl::default();
            let mut found = Vec::new();
            let mut skipped = Vec::new();
            let report =
                with_cancel(
                    cx,
                    &control,
                    run_desync_scan(&requests, options, attack_ctx(cx), &control, |event| {
                        match event {
                            DesyncEvent::Finding { finding } => found.push(format!(
                                "- [{}] {} at {} {}: {} (finding {})",
                                format!("{:?}", finding.severity).to_lowercase(),
                                finding.title,
                                finding.method,
                                finding.url,
                                finding.evidence,
                                finding.finding_id.as_deref().unwrap_or("-"),
                            )),
                            DesyncEvent::Skipped { url, reason } => {
                                skipped.push(format!("- {url}: {reason}"));
                            }
                            DesyncEvent::Item { .. } | DesyncEvent::Progress { .. } => {}
                        }
                    }),
                )
                .await;
            let mut text = format!(
                "desync_probe: {} origin(s) probed, {} request(s) sent, {} finding(s), {} skipped.",
                report.items_done, report.requests_sent, report.findings, report.skipped
            );
            for line in found.iter().chain(skipped.iter()) {
                text.push('\n');
                text.push_str(line);
            }
            Ok(ToolOutput::text(clip(text)))
        })
    }
}
