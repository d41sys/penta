//! `intruder_attack`: a marked request template swept with payload lists.

use plugins::{
    TargetKind, TargetParam, ToolCx, ToolDescriptor, ToolEffect, ToolError, ToolFuture, ToolOrigin,
    ToolOutput,
};
use policy::{ActionRisk, EffectClass};
use proxy::intruder::{
    GrepSettings, IntruderAttack, IntruderConfig, IntruderMode, ResourcePool,
    builtin_intruder_presets, run_intruder_attack,
};
use serde_json::{Value, json};

use super::{
    NativeEngine, attack_ctx, bool_arg, clip, headers_arg, int_arg, invalid, opt_str_arg,
    require_in_scope, str_arg, string_list, with_cancel,
};

/// Most requests one call sends; a larger sweep is a job for the Intruder pane.
const MAX_ROWS: usize = 500;
const MAX_CONCURRENCY: usize = 4;
const MAX_LISTS: usize = 5;
const MAX_PAYLOADS_PER_LIST: usize = 500;
const ROWS_LISTED: usize = 20;

pub(super) struct IntruderAttackTool;

fn mode(name: Option<&str>) -> Result<IntruderMode, ToolError> {
    match name {
        None | Some("sniper") => Ok(IntruderMode::Sniper),
        Some("battering_ram") => Ok(IntruderMode::BatteringRam),
        Some("pitchfork") => Ok(IntruderMode::Pitchfork),
        Some("cluster_bomb") => Ok(IntruderMode::ClusterBomb),
        Some(other) => Err(invalid(format!("unknown mode '{other}'"))),
    }
}

impl NativeEngine for IntruderAttackTool {
    fn descriptor(&self) -> ToolDescriptor {
        let presets: Vec<String> = builtin_intruder_presets().into_keys().collect();
        ToolDescriptor {
            name: "intruder_attack".to_string(),
            description: format!(
                "Sweep a request template with payload lists (Intruder). Mark each position with section signs in \
                 `url_template` or `body_template`, for example `https://app.example/items/§1§`. Rows are scope-checked, \
                 paced and recorded in History; the result lists the rows that differ from the baseline in status or size. \
                 At most {MAX_ROWS} requests per call."
            ),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "method": { "type": "string", "description": "Default GET." },
                    "url_template": { "type": "string" },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" } },
                    "body_template": { "type": "string" },
                    "mode": { "type": "string", "enum": ["sniper", "battering_ram", "pitchfork", "cluster_bomb"] },
                    "payload_lists": {
                        "type": "array",
                        "items": { "type": "array", "items": { "type": "string" } },
                        "description": format!("One list per marked position, at most {MAX_LISTS} lists of {MAX_PAYLOADS_PER_LIST}.")
                    },
                    "presets": {
                        "type": "array",
                        "items": { "type": "string", "enum": presets },
                        "description": "Built-in lists used as payload lists after `payload_lists`."
                    },
                    "match_terms": { "type": "array", "items": { "type": "string" }, "description": "Flag rows whose response holds a term." },
                    "flag_reflected": { "type": "boolean" },
                    "max_requests": { "type": "integer" },
                    "concurrency": { "type": "integer", "description": format!("At most {MAX_CONCURRENCY}.") },
                    "delay_ms": { "type": "integer" }
                },
                "required": ["url_template"],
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
                name: "url_template".to_string(),
                kind: TargetKind::Url,
            }],
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let url_template = str_arg(args, "url_template")?.to_string();
            require_in_scope(cx, &url_template.replace('§', ""), ActionRisk::Active)?;
            let mut payload_lists: Vec<Vec<String>> = match args.get("payload_lists") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(lists)) if lists.len() <= MAX_LISTS => lists
                    .iter()
                    .map(|l| {
                        let items = l
                            .as_array()
                            .filter(|a| a.len() <= MAX_PAYLOADS_PER_LIST)
                            .ok_or_else(|| {
                                invalid(format!(
                                    "each payload list is an array of at most {MAX_PAYLOADS_PER_LIST} text values"
                                ))
                            })?;
                        items
                            .iter()
                            .map(|i| {
                                i.as_str()
                                    .map(str::to_string)
                                    .ok_or_else(|| invalid("payloads must be text"))
                            })
                            .collect()
                    })
                    .collect::<Result<_, _>>()?,
                Some(_) => {
                    return Err(invalid(format!(
                        "'payload_lists' must be at most {MAX_LISTS} lists"
                    )));
                }
            };
            let presets = builtin_intruder_presets();
            for name in string_list(args, "presets", MAX_LISTS)? {
                payload_lists.push(
                    presets
                        .get(&name)
                        .cloned()
                        .ok_or_else(|| invalid(format!("unknown preset '{name}'")))?,
                );
            }
            if payload_lists.is_empty() {
                return Err(invalid("give 'payload_lists' or 'presets'"));
            }
            let attack = IntruderAttack {
                request: IntruderConfig {
                    method: opt_str_arg(args, "method")?
                        .unwrap_or("GET")
                        .to_ascii_uppercase(),
                    url_template,
                    headers: headers_arg(args, "headers")?,
                    body_template: opt_str_arg(args, "body_template")?
                        .unwrap_or_default()
                        .to_string(),
                    mode: mode(opt_str_arg(args, "mode")?)?,
                    payload_lists,
                    max_requests: int_arg(args, "max_requests", 50, 1, MAX_ROWS)?,
                },
                payload_sets: Vec::new(),
                grep: GrepSettings {
                    match_terms: string_list(args, "match_terms", 10)?,
                    flag_reflected: bool_arg(args, "flag_reflected"),
                    ..GrepSettings::default()
                },
                pool: ResourcePool {
                    concurrency: int_arg(args, "concurrency", 1, 1, MAX_CONCURRENCY)?,
                    delay_ms: u64::try_from(int_arg(args, "delay_ms", 0, 0, 10_000)?).unwrap_or(0),
                    ..ResourcePool::default()
                },
                send_baseline: true,
            };
            let control = proxy::AttackControl::default();
            let result = with_cancel(
                cx,
                &control,
                run_intruder_attack(&attack, attack_ctx(cx), &control, |_| {}),
            )
            .await;
            if result.total_sent == 0
                && let Some(reason) = result.rows.first().and_then(|r| r.error.as_deref())
            {
                return Err(ToolError::Failed(reason.to_string()));
            }
            let anomalies: Vec<_> = result.rows.iter().filter(|r| r.anomaly).collect();
            let mut text = format!(
                "intruder_attack: {} request(s) sent, baseline HTTP {} ({} bytes), {} row(s) differ{}.",
                result.total_sent,
                result
                    .baseline_status
                    .map_or("-".to_string(), |s| s.to_string()),
                result.baseline_bytes,
                anomalies.len(),
                if result.stopped {
                    ", stopped early"
                } else {
                    ""
                },
            );
            for row in anomalies.iter().take(ROWS_LISTED) {
                text.push_str(&format!(
                    "\n- #{} payloads {:?}: {} , {} bytes, {} ms, traffic {:?}{}{}",
                    row.index,
                    row.payloads,
                    row.status_code
                        .map_or("no response".to_string(), |s| format!("HTTP {s}")),
                    row.response_bytes,
                    row.duration_ms,
                    row.traffic_id,
                    if row.matches.iter().any(|m| *m) {
                        ", term matched"
                    } else {
                        ""
                    },
                    row.error
                        .as_deref()
                        .map_or(String::new(), |e| format!(", error: {e}")),
                ));
            }
            if anomalies.len() > ROWS_LISTED {
                text.push_str(&format!(
                    "\n... {} more differing row(s) are in History (tool: intruder).",
                    anomalies.len() - ROWS_LISTED
                ));
            }
            Ok(ToolOutput::text(clip(text)))
        })
    }
}
