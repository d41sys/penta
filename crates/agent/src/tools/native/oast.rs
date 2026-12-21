//! `oast_create_payload` and `oast_poll`: an out-of-band callback catcher the agent mints
//! payload URLs from and reads hits off.

use std::sync::Mutex;
use std::time::Duration;

use domain::EventBus;
use plugins::{ToolCx, ToolDescriptor, ToolEffect, ToolFuture, ToolOrigin, ToolOutput};
use policy::{ActionRisk, EffectClass};
use proxy::oast::{
    OAST_IDENTIFIER_LEN, RunningOastCatcher, generate_oast_identifier, start_oast_catcher,
};
use serde_json::{Value, json};

use super::{NativeEngine, clip, failed, int_arg, invalid, str_arg};

/// The catcher the tools of one host share. It lives until the host is dropped, because
/// dropping a [`RunningOastCatcher`] closes its listener and the hits after that are lost.
#[derive(Default)]
pub(super) struct CatcherSlot(Mutex<Option<RunningOastCatcher>>);

impl CatcherSlot {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<RunningOastCatcher>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub(super) struct CreatePayload(pub(super) std::sync::Arc<CatcherSlot>);

impl NativeEngine for CreatePayload {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "oast_create_payload".to_string(),
            description: "Mint an out-of-band callback URL for blind SSRF, injected URLs and webhooks. Put the URL in a \
                          request with another tool, then read the hits with `oast_poll` and the returned token. The catcher \
                          listens on loopback only, so a target that is not on this machine cannot reach it."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Active,
                class: EffectClass::Read,
                reaches_target: false,
                writes_workspace: true,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["web", "api", "cloud", "ai"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, _args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let existing = self
                .0
                .lock()
                .as_ref()
                .map(RunningOastCatcher::callback_base);
            let base = match existing {
                Some(base) => base,
                None => {
                    let bus = cx.bus.cloned().unwrap_or_else(EventBus::new);
                    let catcher =
                        start_oast_catcher("127.0.0.1:0", false, cx.store.clone(), bus, None, None)
                            .await
                            .map_err(failed)?;
                    let mut slot = self.0.lock();
                    // Another call may have started one while this awaited; keep the first.
                    slot.get_or_insert(catcher).callback_base()
                }
            };
            let token = generate_oast_identifier();
            let url = format!("{base}/{token}");
            Ok(ToolOutput::text(
                json!({ "token": token, "url": url }).to_string(),
            ))
        })
    }
}

pub(super) struct PollHits;

impl NativeEngine for PollHits {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            name: "oast_poll".to_string(),
            description: "List the callbacks a token from `oast_create_payload` has received. With `wait_secs` the call \
                          waits for the first hit."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "token": { "type": "string" },
                    "wait_secs": { "type": "integer", "description": "Wait up to this long for a hit (at most 30)." }
                },
                "required": ["token"],
                "additionalProperties": false
            }),
            effect: ToolEffect {
                risk: ActionRisk::Passive,
                class: EffectClass::Read,
                reaches_target: false,
                writes_workspace: false,
            },
            origin: ToolOrigin::Native,
            tags: plugins::tags(["web", "api", "cloud", "ai"]),
            targets: Vec::new(),
        }
    }

    fn run<'a>(&'a self, args: &'a Value, cx: &'a ToolCx<'a>) -> ToolFuture<'a> {
        Box::pin(async move {
            let token = str_arg(args, "token")?.to_string();
            // Only a token this tool minted can be polled: a short or odd one would match
            // other callbacks.
            if token.len() != OAST_IDENTIFIER_LEN
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                return Err(invalid(format!(
                    "'token' must be the {OAST_IDENTIFIER_LEN} lower-case letters and digits oast_create_payload returned"
                )));
            }
            let wait = Duration::from_secs(int_arg(args, "wait_secs", 0, 0, 30)? as u64);
            let started = std::time::Instant::now();
            loop {
                let hits = cx
                    .store
                    .list_oast_callbacks_for_token(&token, 500)
                    .map_err(failed)?;
                if !hits.is_empty() || started.elapsed() >= wait || cx.is_cancelled() {
                    let listed: Vec<Value> = hits
                        .iter()
                        .map(|h| {
                            json!({
                                "id": h.id,
                                "method": h.method,
                                "path": h.path,
                                "remote_addr": h.remote_addr,
                                "timestamp_ms": h.timestamp_ms,
                                "body_preview": h.body_preview,
                            })
                        })
                        .collect();
                    return Ok(ToolOutput::text(clip(
                        json!({ "token": token, "hit_count": listed.len(), "hits": listed })
                            .to_string(),
                    )));
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
    }
}
