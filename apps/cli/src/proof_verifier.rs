//! The proof gate behind `verify_poc` in `penta mcp serve`: the same submission the agent loop
//! sends, decided by the same gate.

use agent::{
    GateContext, GateError, ProxyRoute, further_sends, parse_submission, submit_finding,
    verify_poc_input_schema,
};
use plugins::{PocFuture, PocSubmission, PocVerifier};
use serde_json::Value;

#[derive(Debug)]
pub struct ProofGateVerifier;

impl PocVerifier for ProofGateVerifier {
    fn schema(&self) -> Value {
        verify_poc_input_schema("send_http")
    }

    fn further_sends(&self, arguments: &Value) -> Vec<&'static str> {
        further_sends(arguments)
    }

    fn verify<'a>(&'a self, submission: PocSubmission<'a>) -> PocFuture<'a> {
        Box::pin(async move {
            let mut parsed = parse_submission(submission.arguments).map_err(|e| e.to_string())?;
            let applied = parsed.apply_roles(submission.store, &submission.view.vault)?;
            let ctx = GateContext {
                policy: submission.policy,
                store: submission.store,
                blobs: submission.blobs,
                repo_root: submission.repo_root,
                proxy: submission.proxy_url.map(ProxyRoute::External),
                vault: Some(&applied.vault),
                now_ms: now_ms(),
            };
            submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence)
                .await
                .map(|outcome| {
                    let mut verdict = outcome.to_json();
                    if !applied.note.is_empty() {
                        verdict["roles"] = Value::String(applied.note.clone());
                    }
                    verdict
                })
                .map_err(|e: GateError| e.to_string())
        })
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
