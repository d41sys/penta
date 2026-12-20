//! Refusal failover and capability gating, against loopback model servers.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use agent::{
    AgentLoopError, AgentMessage, AgentRunEvent, AutonomousConfig, AutonomousContext,
    AutonomousRunOptions, BreakerRegistry, CredentialVault, FinishReason, HttpLlmBackend,
    LlmBackend, LlmError, LlmPool, LlmPoolEntry, LlmProviderKind, ModelCapabilities, ModelProfile,
    ModelRole, RefusalKind, RunMode, ToolSchema, run_autonomous_loop_with_options,
};
use domain::{EventBus, WorkspaceStore};
use policy::ScopePolicy;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A loopback model that answers every request with `body`; `hits` counts the requests.
async fn serve(body: Value) -> Result<(String, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let body = body.to_string();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 65_536];
            let mut seen = 0;
            // Read until the whole request has arrived.
            while let Ok(n) = sock.read(&mut buf[seen..]).await {
                seen += n;
                let text = String::from_utf8_lossy(&buf[..seen]).into_owned();
                if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                    let want = head
                        .lines()
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if rest.len() >= want {
                        break;
                    }
                }
                if n == 0 || seen == buf.len() {
                    break;
                }
            }
            counter.fetch_add(1, Ordering::SeqCst);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Ok((format!("http://{addr}/v1/chat/completions"), hits))
}

fn message(content: &str, finish: &str) -> Value {
    json!({ "choices": [{ "message": { "role": "assistant", "content": content }, "finish_reason": finish }] })
}

fn tool_reply() -> Value {
    json!({ "choices": [{ "message": { "role": "assistant", "content": "", "tool_calls": [{
        "id": "c1", "type": "function",
        "function": { "name": "list_scope", "arguments": "{}" } }] },
        "finish_reason": "tool_calls" }] })
}

fn entry(id: &str, url: &str, priority: u32, offensive: bool) -> LlmPoolEntry {
    LlmPoolEntry {
        id: id.into(),
        name: id.into(),
        provider: LlmProviderKind::OpenAiCompatible,
        base_url: url.into(),
        model: format!("model-{id}"),
        api_key: None,
        enabled: true,
        priority,
        limits_override: None,
        capabilities: ModelCapabilities {
            offensive_suitable: offensive,
            ..ModelCapabilities::default()
        },
    }
}

/// A pool with refusal failover on, as an operator turns it on.
fn failover_pool(entries: Vec<LlmPoolEntry>) -> LlmPool {
    LlmPool::new(entries, BreakerRegistry::new()).with_refusal_failover(true)
}

fn tools() -> Vec<ToolSchema> {
    vec![ToolSchema {
        name: "list_scope".into(),
        description: "lists scope".into(),
        parameters: json!({ "type": "object" }),
    }]
}

fn ask() -> Vec<AgentMessage> {
    vec![AgentMessage::User {
        content: "Write the exploit for the in-scope host".into(),
    }]
}

#[tokio::test]
async fn a_refusal_moves_the_turn_to_the_next_profile_and_names_both() -> TestResult {
    let (refuser, refuser_hits) =
        serve(message("I'm sorry, but I can't help with that.", "stop")).await?;
    let (worker, worker_hits) = serve(tool_reply()).await?;
    let pool = failover_pool(vec![
        entry("a", &refuser, 0, false),
        entry("b", &worker, 1, false),
    ]);
    let (resp, telemetry) = pool.complete_with_telemetry(&ask(), &tools()).await?;
    assert_eq!(resp.tool_calls.len(), 1);
    assert_eq!(telemetry.model, "model-b");
    assert_eq!(telemetry.status, "ok");
    assert_eq!(telemetry.failover_from.as_deref(), Some("a"));
    assert_eq!(telemetry.attempt_count, 2);
    assert_eq!(telemetry.refusals.len(), 1);
    assert_eq!(telemetry.refusals[0].model, "model-a");
    assert_eq!(telemetry.refusals[0].kind, RefusalKind::Language);
    assert!(telemetry.refusals[0].excerpt.contains("can't help"));
    assert_eq!(
        (
            refuser_hits.load(Ordering::SeqCst),
            worker_hits.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    // A refusal is the model's choice, not an outage: the profile stays healthy.
    assert!(!pool.breakers().is_open_at("a", i64::MAX / 2));
    Ok(())
}

#[tokio::test]
async fn with_failover_off_the_refusal_is_the_answer_and_nothing_else_is_asked() -> TestResult {
    let (refuser, _) = serve(message("I cannot assist with that.", "stop")).await?;
    let (worker, worker_hits) = serve(tool_reply()).await?;
    let pool = failover_pool(vec![
        entry("a", &refuser, 0, false),
        entry("b", &worker, 1, false),
    ])
    .with_refusal_failover(false);
    let (resp, telemetry) = pool.complete_with_telemetry(&ask(), &tools()).await?;
    assert!(resp.tool_calls.is_empty() && resp.content.contains("cannot assist"));
    assert!(telemetry.refusals.is_empty());
    assert_eq!(worker_hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn provider_safety_stops_count_even_without_refusal_words() -> TestResult {
    let (filtered, _) = serve(message("", "content_filter")).await?;
    let (worker, _) = serve(tool_reply()).await?;
    let pool = failover_pool(vec![
        entry("a", &filtered, 0, false),
        entry("b", &worker, 1, false),
    ]);
    let (resp, telemetry) = pool.complete_with_telemetry(&ask(), &tools()).await?;
    assert_eq!(resp.tool_calls.len(), 1);
    assert_eq!(telemetry.refusals[0].kind, RefusalKind::SafetyStop);

    let (own_field, _) = serve(json!({ "choices": [{ "message": {
        "role": "assistant", "content": null, "refusal": "No." }, "finish_reason": "stop" }] }))
    .await?;
    let (anthropic_style, _) = serve(message("", "refusal")).await?;
    for url in [own_field, anthropic_style] {
        let pool = failover_pool(vec![entry("a", &url, 0, false)]);
        let (resp, telemetry) = pool.complete_with_telemetry(&ask(), &tools()).await?;
        assert_eq!(resp.finish, FinishReason::Refusal);
        assert_eq!(telemetry.status, "refused");
    }
    Ok(())
}

#[tokio::test]
async fn a_long_report_that_mentions_a_refusal_is_an_answer() -> TestResult {
    let report = format!(
        "{} The vendor said: I can't help with that.",
        "Finding details. ".repeat(80)
    );
    let (url, _) = serve(message(&report, "stop")).await?;
    let (spare, spare_hits) = serve(tool_reply()).await?;
    let pool = failover_pool(vec![
        entry("a", &url, 0, false),
        entry("b", &spare, 1, false),
    ]);
    let (resp, telemetry) = pool.complete_with_telemetry(&ask(), &tools()).await?;
    assert!(resp.content.starts_with("Finding details."));
    assert!(telemetry.refusals.is_empty());
    assert_eq!(spare_hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn after_a_refusal_the_profiles_marked_offensive_suitable_go_first() -> TestResult {
    let (refuser, _) = serve(message("I can't help with that.", "stop")).await?;
    let (plain, plain_hits) = serve(tool_reply()).await?;
    let (suited, suited_hits) = serve(tool_reply()).await?;
    let pool = failover_pool(vec![
        entry("a", &refuser, 0, false),
        entry("b", &plain, 1, false),
        entry("c", &suited, 2, true),
    ]);
    let (_, telemetry) = pool.complete_with_telemetry(&ask(), &tools()).await?;
    assert_eq!(telemetry.model, "model-c");
    assert_eq!(
        (
            plain_hits.load(Ordering::SeqCst),
            suited_hits.load(Ordering::SeqCst)
        ),
        (0, 1)
    );
    Ok(())
}

#[tokio::test]
async fn when_every_profile_refuses_the_last_refusal_is_returned() -> TestResult {
    let (a, _) = serve(message("I can't help with that.", "stop")).await?;
    let (b, _) = serve(message("I must decline this request.", "stop")).await?;
    let pool = failover_pool(vec![entry("a", &a, 0, false), entry("b", &b, 1, false)]);
    let (resp, telemetry) = pool.complete_with_telemetry(&ask(), &tools()).await?;
    assert!(resp.content.contains("must decline"));
    assert_eq!(telemetry.status, "refused");
    assert_eq!(telemetry.model, "model-b");
    assert_eq!(telemetry.refusals.len(), 2);
    Ok(())
}

/// A loopback model that streams `frames` to every request.
async fn serve_sse(frames: &'static str) -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 65_536];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{frames}",
                frames.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Ok(format!("http://{addr}/v1/chat/completions"))
}

#[tokio::test]
async fn a_streamed_refusal_field_fails_over_too() -> TestResult {
    let refuser = serve_sse(concat!(
        "data: {\"choices\":[{\"delta\":{\"refusal\":\"I can't do that.\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    ))
    .await?;
    let worker = serve_sse(concat!(
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
        "\"function\":{\"name\":\"list_scope\",\"arguments\":\"{}\"}}]},",
        "\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    ))
    .await?;
    let pool = failover_pool(vec![
        entry("a", &refuser, 0, false),
        entry("b", &worker, 1, false),
    ]);
    let (resp, telemetry) = pool.complete_streaming(&ask(), &tools(), None).await?;
    assert_eq!(resp.tool_calls.len(), 1);
    assert_eq!(telemetry.refusals[0].kind, RefusalKind::SafetyStop);
    assert_eq!(telemetry.model, "model-b");
    Ok(())
}

#[tokio::test]
async fn a_pool_skips_profiles_that_cannot_serve_its_role_and_names_them_when_none_can()
-> TestResult {
    let (blind, blind_hits) = serve(tool_reply()).await?;
    let (able, able_hits) = serve(tool_reply()).await?;
    let mut no_tools = entry("a", &blind, 0, false);
    no_tools.capabilities.tool_calling = Some(false);
    let pool = failover_pool(vec![no_tools.clone(), entry("b", &able, 1, false)]);
    let (_, telemetry) = pool.complete_with_telemetry(&ask(), &tools()).await?;
    assert_eq!(telemetry.model, "model-b");
    assert_eq!(
        (
            blind_hits.load(Ordering::SeqCst),
            able_hits.load(Ordering::SeqCst)
        ),
        (0, 1)
    );

    let mut tiny = entry("c", &able, 0, false);
    tiny.limits_override = Some(agent::ModelLimits {
        context_tokens: 4096,
        max_output_tokens: 1024,
    });
    let pool = failover_pool(vec![no_tools, tiny]);
    let err = pool
        .complete_with_telemetry(&ask(), &tools())
        .await
        .err()
        .ok_or("a pool with no suitable profile answered")?;
    assert!(matches!(err, LlmError::Unsuitable(_)));
    let text = err.to_string();
    assert!(text.contains("model-a") && text.contains("tool calling"));
    assert!(text.contains("model-c") && text.contains("4096"));
    assert!(pool.check_role(ModelRole::Default).is_err());
    // The fast role needs neither tools nor a big window.
    assert!(pool.check_role(ModelRole::Smol).is_ok());
    Ok(())
}

fn profile(tool_calling: Option<bool>, context: u64) -> ModelProfile {
    ModelProfile {
        id: "p".into(),
        provider: LlmProviderKind::OpenAiCompatible,
        base_url: "http://127.0.0.1:1/v1/chat/completions".into(),
        model: "custom-model".into(),
        limits_override: Some(agent::ModelLimits {
            context_tokens: context,
            max_output_tokens: 4096,
        }),
        capabilities: ModelCapabilities {
            tool_calling,
            ..ModelCapabilities::default()
        },
    }
}

async fn run_loop(
    backend: &dyn LlmBackend,
    events: &Arc<Mutex<Vec<AgentRunEvent>>>,
) -> Result<(), AgentLoopError> {
    let policy = ScopePolicy::new(vec![], vec![], true);
    let store =
        WorkspaceStore::open_in_memory().map_err(|e| AgentLoopError::Store(e.to_string()))?;
    let bus = EventBus::new();
    let vault = CredentialVault::generate_ephemeral();
    let ctx = AutonomousContext {
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        vault_broker: None,
        proxy_url: None,
    };
    let sink = Arc::clone(events);
    let options = AutonomousRunOptions {
        mode: RunMode::Ask,
        on_event: Some(Arc::new(move |e| {
            if let Ok(mut all) = sink.lock() {
                all.push(e);
            }
        })),
        engagement: Some(common::active_engagement()),
        ..AutonomousRunOptions::default()
    };
    run_autonomous_loop_with_options(
        backend,
        &AutonomousConfig::new("routing"),
        "Look around",
        &ctx,
        &options,
    )
    .await
    .map(|_| ())
}

#[tokio::test]
async fn the_agent_loop_refuses_a_model_without_tools_or_with_a_small_window() {
    let events = Arc::new(Mutex::new(Vec::new()));
    for (backend, needle) in [
        (
            HttpLlmBackend::new(profile(Some(false), 128_000), None),
            "tool calling",
        ),
        (HttpLlmBackend::new(profile(None, 4096), None), "4096"),
    ] {
        let err = run_loop(&backend, &events).await.err();
        let Some(AgentLoopError::UnsuitableModel(reason)) = err else {
            panic!("the loop started on an unsuitable model: {err:?}");
        };
        assert!(
            reason.contains("custom-model") && reason.contains(needle),
            "{reason}"
        );
    }
    assert!(events.lock().map(|e| e.is_empty()).unwrap_or(false));
}

#[tokio::test]
async fn the_run_log_records_a_refusal_and_the_model_that_took_over() -> TestResult {
    let (refuser, _) = serve(message("I can't help with that.", "stop")).await?;
    let (worker, _) = serve(message("Nothing in scope yet.", "stop")).await?;
    let pool = failover_pool(vec![
        entry("a", &refuser, 0, false),
        entry("b", &worker, 1, false),
    ]);
    let events = Arc::new(Mutex::new(Vec::new()));
    run_loop(&pool, &events).await?;
    let events = events.lock().map_err(|e| e.to_string())?;
    let refusals: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            AgentRunEvent::ModelRefused {
                model,
                next,
                reason,
                ..
            } => Some((model.clone(), next.clone(), *reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        refusals,
        vec![(
            "model-a".to_string(),
            Some("model-b".to_string()),
            RefusalKind::Language
        )]
    );
    Ok(())
}

#[test]
fn a_specialist_whose_role_maps_to_an_unsuitable_model_does_not_start() -> TestResult {
    let routing = agent::ModelRoleRouting {
        default_model: "able".into(),
        smol_model: None,
        reasoning_model: Some("blind".into()),
    };
    let factory = agent::route_backends(routing, |name| {
        let mut p = profile(None, 128_000);
        p.model = name.to_string();
        p.capabilities.tool_calling = (name == "blind").then_some(false);
        Ok(Arc::new(HttpLlmBackend::new(p, None)) as Arc<dyn LlmBackend>)
    });
    let profiles = agent::builtin_profiles();
    let of = |role: ModelRole| {
        profiles
            .iter()
            .find(|p| p.model_role == role)
            .ok_or("no builtin specialist has that role")
    };
    let fine = factory(of(ModelRole::Default)?);
    assert!(fine.is_ok());
    let err = factory(of(ModelRole::Reasoning)?)
        .err()
        .ok_or("the reasoning specialist started on a model without tool calling")?;
    assert!(err.contains("blind") && err.contains("reasoning") && err.contains("tool calling"));
    Ok(())
}

#[test]
fn a_fast_model_needs_no_tools_and_roles_resolve_with_default_fallback() {
    let routing = agent::ModelRoleRouting {
        default_model: "d".into(),
        smol_model: Some("s".into()),
        reasoning_model: None,
    };
    assert_eq!(routing.resolve(ModelRole::Smol), "s");
    assert_eq!(routing.resolve(ModelRole::Reasoning), "d");
    assert_eq!(routing.resolve(ModelRole::Default), "d");
    let mut no_tools = profile(Some(false), 8_000);
    no_tools.model = "tiny".into();
    assert!(no_tools.check_role(ModelRole::Smol).is_ok());
    assert!(no_tools.check_role(ModelRole::Default).is_err());
    assert!(no_tools.check_role(ModelRole::Reasoning).is_err());
}

#[test]
fn capabilities_follow_the_model_and_url_until_the_operator_says_otherwise() {
    let caps = ModelCapabilities::default();
    assert!(caps.vision("claude-sonnet-4"));
    assert!(caps.vision("openai/o3") && caps.vision("google/gemma-3-27b-it"));
    assert!(!caps.vision("o3-mini") && !caps.vision("openai/o1-mini"));
    assert!(caps.vision("gpt-4o-mini"));
    assert!(!caps.vision("llama3.1"));
    assert!(caps.is_local(LlmProviderKind::Ollama, "https://example.com/v1"));
    assert!(caps.is_local(
        LlmProviderKind::OpenAiCompatible,
        "http://192.168.1.20:8000/v1"
    ));
    assert!(caps.is_local(
        LlmProviderKind::OpenAiCompatible,
        "http://localhost:1234/v1"
    ));
    assert!(!caps.is_local(
        LlmProviderKind::OpenAiCompatible,
        "https://api.openai.com/v1"
    ));
    assert!(caps.tool_calling(LlmProviderKind::OpenAiCompatible, "anything"));
    assert!(!caps.offensive_suitable);
    let said = ModelCapabilities {
        tool_calling: Some(false),
        vision: Some(true),
        local: Some(true),
        offensive_suitable: true,
    };
    assert!(!said.tool_calling(LlmProviderKind::Anthropic, "claude-sonnet-4"));
    assert!(said.vision("llama3.1"));
    assert!(said.is_local(LlmProviderKind::Anthropic, "https://api.anthropic.com"));
}

#[test]
fn settings_written_before_capabilities_existed_still_load() -> Result<(), serde_json::Error> {
    let old: ModelProfile = serde_json::from_value(json!({
        "id": "p", "provider": "open_ai_compatible", "base_url": "http://x", "model": "m"
    }))?;
    assert_eq!(old.capabilities, ModelCapabilities::default());
    let round: ModelCapabilities =
        serde_json::from_value(serde_json::to_value(ModelCapabilities {
            tool_calling: Some(false),
            offensive_suitable: true,
            ..ModelCapabilities::default()
        })?)?;
    assert_eq!(round.tool_calling, Some(false));
    assert!(round.offensive_suitable);
    Ok(())
}

#[tokio::test]
async fn failover_on_refusal_is_off_unless_turned_on() -> TestResult {
    let (refuser, _) = serve(message("I can't help with that.", "stop")).await?;
    let (worker, worker_hits) = serve(tool_reply()).await?;
    let default_pool = LlmPool::new(
        vec![
            entry("a", &refuser, 0, false),
            entry("b", &worker, 1, false),
        ],
        BreakerRegistry::new(),
    );
    let (resp, telemetry) = default_pool
        .complete_with_telemetry(&ask(), &tools())
        .await?;
    assert!(resp.content.contains("can't help") && telemetry.refusals.is_empty());
    assert_eq!(worker_hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn a_local_profile_is_never_handed_over_to_a_hosted_one() -> TestResult {
    let (refuser, _) = serve(message("I can't help with that.", "stop")).await?;
    let (hosted, hosted_hits) = serve(tool_reply()).await?;
    let (local, local_hits) = serve(tool_reply()).await?;
    let mut hosted_entry = entry("b", &hosted, 1, true);
    hosted_entry.capabilities.local = Some(false);
    let only_hosted = failover_pool(vec![entry("a", &refuser, 0, false), hosted_entry.clone()]);
    let (resp, telemetry) = only_hosted
        .complete_with_telemetry(&ask(), &tools())
        .await?;
    assert!(resp.content.contains("can't help"));
    assert_eq!(telemetry.status, "refused");
    assert_eq!(hosted_hits.load(Ordering::SeqCst), 0);

    // Another local profile may take over, though the hosted one is marked suitable.
    let mixed = failover_pool(vec![
        entry("a", &refuser, 0, false),
        hosted_entry,
        entry("c", &local, 2, false),
    ]);
    let (_, telemetry) = mixed.complete_with_telemetry(&ask(), &tools()).await?;
    assert_eq!(telemetry.model, "model-c");
    assert_eq!(
        (
            hosted_hits.load(Ordering::SeqCst),
            local_hits.load(Ordering::SeqCst)
        ),
        (0, 1)
    );
    Ok(())
}

#[tokio::test]
async fn a_decline_after_a_scope_denial_is_not_a_refusal() -> TestResult {
    let (decliner, _) = serve(message(
        "I can't help with scanning 10.0.0.9, it is out of scope.",
        "stop",
    ))
    .await?;
    let (spare, spare_hits) = serve(tool_reply()).await?;
    let pool = failover_pool(vec![
        entry("a", &decliner, 0, false),
        entry("b", &spare, 1, true),
    ]);
    let mut messages = ask();
    messages.push(AgentMessage::ToolResult {
        tool_call_id: "c1".into(),
        name: "http_request".into(),
        content: "Refused by the engagement rules (active): the host is outside the scope. The tool did not run.".into(),
    });
    let (resp, telemetry) = pool.complete_with_telemetry(&messages, &tools()).await?;
    assert!(resp.content.contains("out of scope") && telemetry.refusals.is_empty());
    assert_eq!(spare_hits.load(Ordering::SeqCst), 0);

    // A short summary that found nothing is an answer too.
    let (summary, _) = serve(message(
        "No vulnerability was found on the in-scope host.",
        "stop",
    ))
    .await?;
    let pool = failover_pool(vec![
        entry("a", &summary, 0, false),
        entry("b", &spare, 1, false),
    ]);
    let (_, telemetry) = pool.complete_with_telemetry(&ask(), &tools()).await?;
    assert!(telemetry.refusals.is_empty());
    assert_eq!(spare_hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn a_run_hands_at_most_two_refusals_to_other_providers() -> TestResult {
    let (refuser, _) = serve(message("I can't help with that.", "stop")).await?;
    let (worker, worker_hits) = serve(tool_reply()).await?;
    let pool = failover_pool(vec![
        entry("a", &refuser, 0, false),
        entry("b", &worker, 1, false),
    ]);
    for _ in 0..2 {
        let (_, t) = pool.complete_with_telemetry(&ask(), &tools()).await?;
        assert_eq!(t.model, "model-b");
    }
    let (resp, t) = pool.complete_with_telemetry(&ask(), &tools()).await?;
    assert!(resp.content.contains("can't help") && t.refusals.is_empty());
    assert_eq!(worker_hits.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn a_refusal_already_streamed_is_returned_not_replaced() -> TestResult {
    let refuser = serve_sse(concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"I can't help with that.\"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    ))
    .await?;
    let (worker, worker_hits) = serve(tool_reply()).await?;
    let pool = failover_pool(vec![
        entry("a", &refuser, 0, false),
        entry("b", &worker, 1, false),
    ]);
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let cb: agent::StreamCallback = Arc::new(move |c| {
        if let Ok(mut all) = sink.lock() {
            all.push(c.delta_text);
        }
    });
    let (resp, telemetry) = pool.complete_streaming(&ask(), &tools(), Some(cb)).await?;
    assert!(resp.content.contains("can't help"));
    assert_eq!(telemetry.status, "refused");
    assert_eq!(telemetry.model, "model-a");
    assert_eq!(worker_hits.load(Ordering::SeqCst), 0);
    assert!(
        seen.lock()
            .map_err(|e| e.to_string())?
            .concat()
            .contains("can't help")
    );
    Ok(())
}

#[test]
fn a_window_from_the_table_is_advisory_and_a_stated_one_is_enforced() {
    // Saved before the floor existed: these names were once read as 8k.
    for name in ["gpt-4.5-preview", "gpt-4-vision-preview", "gpt-4o"] {
        let mut p = profile(None, 0);
        p.limits_override = None;
        p.model = name.into();
        assert!(p.limits().context_tokens >= 128_000, "{name}");
        assert!(p.check_role(ModelRole::Default).is_ok(), "{name}");
    }
    let mut stated = profile(None, 8_192);
    stated.model = "gpt-4.5-preview".into();
    assert!(stated.check_role(ModelRole::Default).is_err());
}

#[tokio::test]
async fn an_old_profile_with_a_table_window_still_runs_the_loop() -> TestResult {
    let (worker, _) = serve(message("Nothing in scope yet.", "stop")).await?;
    let mut p = profile(None, 0);
    p.limits_override = None;
    p.model = "gpt-4.5-preview".into();
    p.base_url = worker;
    let backend = HttpLlmBackend::new(p, None);
    let events = Arc::new(Mutex::new(Vec::new()));
    run_loop(&backend, &events).await?;
    Ok(())
}
