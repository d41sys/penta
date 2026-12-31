//! Integration tests for Issue #118:
//! - Live OpenAI & Anthropic SSE token streaming over loopback HTTP
//! - Safe-window LlmPool failover (429/500 before first token -> secondary + exact telemetry)
//! - Mid-stream abort after first token emitted MUST NOT replay on another provider
//! - StagnationDetector unit + end-to-end autonomous loop guardrail redirect
//! - Canonical 5-state coverage validation & hypothesis close/reopen evidence invariants
//! - Workspace custom `SKILL.md` + active `task_goals` injection, shared `Arc<EgressPacer>`, streaming
//! - Pooled `/btw` side-question failover with zero tool definitions and nonce framing

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use agent::{
    AgentMessage, AgentStreamChunk, AutonomousConfig, AutonomousContext, AutonomousRunOptions,
    BreakerRegistry, CANONICAL_COVERAGE_OUTCOMES, LlmBackend, LlmPool, LlmPoolEntry,
    LlmProviderKind, StagnationDetector, Usage, Verdict, answer_side_question_with_pool,
    run_autonomous_loop_with_options, save_playbook_skill,
};
use domain::{EventBus, TaskGoalRecord, WorkspaceStore};
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use protect::AgentVaultBroker;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn read_http_request(sock: &mut TcpStream) -> String {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut content_length: Option<usize> = None;
    let mut header_end: Option<usize> = None;

    for _ in 0..32 {
        let Ok(n) = sock.read(&mut chunk).await else {
            break;
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);

        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let headers_str = String::from_utf8_lossy(&raw[..end]);
            for line in headers_str.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse::<usize>().ok();
                }
            }
        }

        if let Some(end) = header_end {
            let expected = content_length.unwrap_or(0);
            if raw.len() >= end + expected {
                break;
            }
        }
    }

    String::from_utf8_lossy(&raw).into_owned()
}

fn extract_http_body(raw_http: &str) -> &str {
    raw_http.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!("penta-issue118-{label}-{nanos}"))
}

#[tokio::test]
async fn live_openai_sse_streaming_delivers_incremental_chunks_and_telemetry()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let _req = read_http_request(&mut sock).await;
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(headers.as_bytes()).await;

            let frames = [
                "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"Alpha \"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"Beta \"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"Gamma\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n",
            ];
            for frame in frames {
                let chunk = format!("{:x}\r\n{frame}\r\n", frame.len());
                let _ = sock.write_all(chunk.as_bytes()).await;
                let _ = sock.flush().await;
            }
            let _ = sock.write_all(b"0\r\n\r\n").await;
        }
    });

    let pool = LlmPool::new(
        vec![LlmPoolEntry {
            id: "openai-primary".to_string(),
            name: "OpenAI Primary".to_string(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: format!("http://{addr}/v1/chat/completions"),
            model: "gpt-stream-test".to_string(),
            api_key: Some("sk-live-test".to_string()),
            enabled: true,
            priority: 1,
            limits_override: None,
        }],
        BreakerRegistry::new(),
        agent::ModelGate::outside_any_workspace("test"),
    );

    let chunks: Arc<Mutex<Vec<AgentStreamChunk>>> = Arc::new(Mutex::new(Vec::new()));
    let chunks_cb = Arc::clone(&chunks);
    let cb = Arc::new(move |chunk: AgentStreamChunk| {
        if let Ok(mut guard) = chunks_cb.lock() {
            guard.push(chunk);
        }
    });

    let messages = vec![AgentMessage::User {
        content: "Stream a test".to_string(),
    }];
    let (resp, telemetry) = pool.complete_streaming(&messages, &[], Some(cb)).await?;

    assert_eq!(resp.content, "Alpha Beta Gamma");
    let received = chunks.lock().map_err(|_| "mutex poisoned")?.clone();
    assert_eq!(received.len(), 4);
    let concatenated: String = received.iter().map(|c| c.delta_text.as_str()).collect();
    assert_eq!(concatenated, "Alpha Beta Gamma");
    assert!(!received[0].done);
    assert!(!received[1].done);
    assert!(!received[2].done);
    assert!(received[3].done);
    assert_eq!(received[0].provider, "openai-primary");
    assert_eq!(received[0].model, "gpt-stream-test");

    assert_eq!(telemetry.provider, "openai-primary");
    assert_ne!(telemetry.provider, "llm_pool");
    assert_eq!(telemetry.model, "gpt-stream-test");
    assert_eq!(telemetry.failover_from, None);
    assert_eq!(telemetry.attempt_count, 1);
    assert_eq!(telemetry.status, "ok");
    assert_eq!(pool.last_telemetry(), Some(telemetry));
    Ok(())
}

#[tokio::test]
async fn live_anthropic_sse_streaming_delivers_incremental_chunks()
-> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let _req = read_http_request(&mut sock).await;
            let sse_body = concat!(
                "event: message_start\n",
                "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":42}}}\n\n",
                "event: content_block_delta\n",
                "data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"Claude \"}}\n\n",
                "event: content_block_delta\n",
                "data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"streamed ok\"}}\n\n",
                "event: message_delta\n",
                "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":12}}\n\n",
                "event: message_stop\n",
                "data: {\"type\":\"message_stop\"}\n\n",
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse_body}",
                sse_body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let pool = LlmPool::new(
        vec![LlmPoolEntry {
            id: "anthropic-main".to_string(),
            name: "Anthropic".to_string(),
            provider: LlmProviderKind::Anthropic,
            base_url: format!("http://{addr}/v1/messages"),
            model: "claude-sonnet-test".to_string(),
            api_key: Some("sk-ant-test".to_string()),
            enabled: true,
            priority: 1,
            limits_override: None,
        }],
        BreakerRegistry::new(),
        agent::ModelGate::outside_any_workspace("test"),
    );

    let chunks: Arc<Mutex<Vec<AgentStreamChunk>>> = Arc::new(Mutex::new(Vec::new()));
    let chunks_cb = Arc::clone(&chunks);
    let cb = Arc::new(move |chunk: AgentStreamChunk| {
        if let Ok(mut guard) = chunks_cb.lock() {
            guard.push(chunk);
        }
    });

    let messages = vec![AgentMessage::User {
        content: "Stream Anthropic".to_string(),
    }];
    let (resp, telemetry) = pool.complete_streaming(&messages, &[], Some(cb)).await?;
    assert_eq!(resp.content, "Claude streamed ok");
    assert_eq!(resp.usage, Usage::from_counts(Some(42), Some(12)));
    assert_eq!(telemetry.provider, "anthropic-main");
    assert_eq!(telemetry.attempt_count, 1);

    let received = chunks.lock().map_err(|_| "mutex poisoned")?.clone();
    let concatenated: String = received.iter().map(|c| c.delta_text.as_str()).collect();
    assert_eq!(concatenated, "Claude streamed ok");
    assert!(received.last().is_some_and(|c| c.done));
    Ok(())
}

#[tokio::test]
async fn safe_window_failover_on_429_and_500_streams_from_secondary_with_exact_telemetry()
-> Result<(), Box<dyn std::error::Error>> {
    for status_line in ["429 Too Many Requests", "500 Internal Server Error"] {
        let primary = TcpListener::bind("127.0.0.1:0").await?;
        let primary_addr = primary.local_addr()?;
        let status_owned = status_line.to_string();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = primary.accept().await {
                let _req = read_http_request(&mut sock).await;
                let resp = format!(
                    "HTTP/1.1 {status_owned}\r\nContent-Length: 10\r\nConnection: close\r\n\r\nrate limit"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let secondary = TcpListener::bind("127.0.0.1:0").await?;
        let secondary_addr = secondary.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = secondary.accept().await {
                let _req = read_http_request(&mut sock).await;
                let body = concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"Failover \"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"succeeded\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: [DONE]\n\n",
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let pool = LlmPool::new(
            vec![
                LlmPoolEntry {
                    id: "primary".to_string(),
                    name: "Primary".to_string(),
                    provider: LlmProviderKind::OpenAiCompatible,
                    base_url: format!("http://{primary_addr}/v1/chat/completions"),
                    model: "gpt-primary".to_string(),
                    api_key: Some("k1".to_string()),
                    enabled: true,
                    priority: 1,
                    limits_override: None,
                },
                LlmPoolEntry {
                    id: "secondary".to_string(),
                    name: "Secondary".to_string(),
                    provider: LlmProviderKind::OpenAiCompatible,
                    base_url: format!("http://{secondary_addr}/v1/chat/completions"),
                    model: "gpt-secondary".to_string(),
                    api_key: Some("k2".to_string()),
                    enabled: true,
                    priority: 2,
                    limits_override: None,
                },
            ],
            BreakerRegistry::new(),
            agent::ModelGate::outside_any_workspace("test"),
        );

        let streamed: Arc<Mutex<Vec<AgentStreamChunk>>> = Arc::new(Mutex::new(Vec::new()));
        let streamed_cb = Arc::clone(&streamed);
        let cb = Arc::new(move |c: AgentStreamChunk| {
            if let Ok(mut guard) = streamed_cb.lock() {
                guard.push(c);
            }
        });

        let messages = vec![AgentMessage::User {
            content: "Hello".to_string(),
        }];
        let (resp, telemetry) = pool.complete_streaming(&messages, &[], Some(cb)).await?;
        assert_eq!(resp.content, "Failover succeeded");
        assert_eq!(telemetry.provider, "secondary");
        assert_ne!(telemetry.provider, "llm_pool");
        assert_eq!(telemetry.model, "gpt-secondary");
        assert_eq!(telemetry.failover_from.as_deref(), Some("primary"));
        assert_eq!(telemetry.attempt_count, 2);
        assert_eq!(telemetry.status, "ok");
        assert_eq!(pool.last_telemetry(), Some(telemetry));
        assert_eq!(pool.provider_label(), "secondary");
        assert_eq!(pool.model_label(), "gpt-secondary");

        let received = streamed.lock().map_err(|_| "mutex poisoned")?.clone();
        let joined: String = received.iter().map(|c| c.delta_text.as_str()).collect();
        assert_eq!(joined, "Failover succeeded");
    }
    Ok(())
}

#[tokio::test]
async fn mid_stream_abort_after_first_chunk_does_not_failover_to_secondary()
-> Result<(), Box<dyn std::error::Error>> {
    let primary = TcpListener::bind("127.0.0.1:0").await?;
    let primary_addr = primary.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = primary.accept().await {
            let _req = read_http_request(&mut sock).await;
            // Send first valid SSE chunk via chunked transfer encoding, then abruptly close without terminator.
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let frame = "data: {\"choices\":[{\"delta\":{\"content\":\"Partial token \"}}]}\n\n";
            let chunk = format!("{:x}\r\n{frame}\r\n", frame.len());
            let _ = sock.write_all(headers.as_bytes()).await;
            let _ = sock.write_all(chunk.as_bytes()).await;
            let _ = sock.flush().await;
            // Drop socket abruptly without sending [DONE] or terminating chunk "0\r\n\r\n"
        }
    });

    let secondary_hits = Arc::new(AtomicUsize::new(0));
    let secondary_hits_srv = Arc::clone(&secondary_hits);
    let secondary = TcpListener::bind("127.0.0.1:0").await?;
    let secondary_addr = secondary.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = secondary.accept().await {
            secondary_hits_srv.fetch_add(1, Ordering::SeqCst);
            let _req = read_http_request(&mut sock).await;
            let body = "data: {\"choices\":[{\"delta\":{\"content\":\"Should never run\"}}]}\n\ndata: [DONE]\n\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let pool = LlmPool::new(
        vec![
            LlmPoolEntry {
                id: "primary".to_string(),
                name: "Primary".to_string(),
                provider: LlmProviderKind::OpenAiCompatible,
                base_url: format!("http://{primary_addr}/v1/chat/completions"),
                model: "gpt-primary".to_string(),
                api_key: None,
                enabled: true,
                priority: 1,
                limits_override: None,
            },
            LlmPoolEntry {
                id: "secondary".to_string(),
                name: "Secondary".to_string(),
                provider: LlmProviderKind::OpenAiCompatible,
                base_url: format!("http://{secondary_addr}/v1/chat/completions"),
                model: "gpt-secondary".to_string(),
                api_key: None,
                enabled: true,
                priority: 2,
                limits_override: None,
            },
        ],
        BreakerRegistry::new(),
        agent::ModelGate::outside_any_workspace("test"),
    );

    let chunks: Arc<Mutex<Vec<AgentStreamChunk>>> = Arc::new(Mutex::new(Vec::new()));
    let chunks_cb = Arc::clone(&chunks);
    let cb = Arc::new(move |c: AgentStreamChunk| {
        if let Ok(mut guard) = chunks_cb.lock() {
            guard.push(c);
        }
    });

    let messages = vec![AgentMessage::User {
        content: "Stream mid-abort".to_string(),
    }];
    let res = pool.complete_streaming(&messages, &[], Some(cb)).await;
    assert!(res.is_err());

    // First chunk was emitted before the abort, so secondary MUST NOT be invoked.
    assert_eq!(secondary_hits.load(Ordering::SeqCst), 0);
    let received = chunks.lock().map_err(|_| "mutex poisoned")?.clone();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].delta_text, "Partial token ");

    let tel = pool.last_telemetry();
    assert!(tel.is_some());
    if let Some(t) = tel {
        assert_eq!(t.provider, "primary");
        assert_eq!(t.attempt_count, 1);
        assert_eq!(t.status, "aborted_mid_stream");
    }
    Ok(())
}

#[tokio::test]
async fn stagnation_detector_triggers_and_resets_and_redirects_autonomous_loop()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Direct unit behavior check
    let mut det = StagnationDetector::new(4);
    assert_eq!(det.observe(0, 0, 0, 0), Verdict::Quiet);
    assert_eq!(det.observe(0, 0, 0, 0), Verdict::Quiet);
    assert_eq!(det.observe(0, 0, 0, 0), Verdict::Quiet);
    assert!(matches!(det.observe(0, 0, 0, 0), Verdict::Nudge(_)));
    assert_eq!(det.observe(0, 0, 1, 0), Verdict::Quiet);
    assert_eq!(det.stagnant_turns(), 0);

    // 2. End-to-end inside autonomous loop: 4 turns calling `knowledge_lookup` with distinct
    // queries (so AntiPollDetector doesn't trigger, only StagnationDetector triggers).
    let llm_listener = TcpListener::bind("127.0.0.1:0").await?;
    let llm_addr = llm_listener.local_addr()?;
    let captured_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured_bodies);

    tokio::spawn(async move {
        for turn in 0..5 {
            let Ok((mut sock, _)) = llm_listener.accept().await else {
                break;
            };
            let raw = read_http_request(&mut sock).await;
            let req_body = extract_http_body(&raw).to_string();
            if let Ok(mut guard) = captured_srv.lock() {
                guard.push(req_body);
            }

            let resp_json = if turn < 4 {
                json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": format!("Looking up topic {turn}"),
                            "tool_calls": [{
                                "id": format!("call_{turn}"),
                                "type": "function",
                                "function": {
                                    "name": "knowledge_lookup",
                                    "arguments": json!({ "query": format!("CWE-{turn}"), "limit": 1 }).to_string()
                                }
                            }]
                        }
                    }],
                    "usage": { "prompt_tokens": 50, "completion_tokens": 15 }
                })
            } else {
                json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": "Received stagnation redirect; wrapping up assessment."
                        }
                    }],
                    "usage": { "prompt_tokens": 60, "completion_tokens": 20 }
                })
            }
            .to_string();

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                resp_json.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let pool = LlmPool::new(
        vec![LlmPoolEntry {
            id: "mock-openai".to_string(),
            name: "Mock".to_string(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: format!("http://{llm_addr}/v1/chat/completions"),
            model: "gpt-mock".to_string(),
            api_key: None,
            enabled: true,
            priority: 1,
            limits_override: None,
        }],
        BreakerRegistry::new(),
        agent::ModelGate::outside_any_workspace("test"),
    );

    let store = WorkspaceStore::open_in_memory()?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
    let vault = AgentVaultBroker::ephemeral();
    let cfg = AutonomousConfig::new("sess-stagnation").with_stagnation_threshold(4);
    let ctx = AutonomousContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        proxy: None,
    };

    let summary = run_autonomous_loop_with_options(
        &pool,
        &cfg,
        "Run assessment",
        &ctx,
        &AutonomousRunOptions::default(),
    )
    .await?;

    assert_eq!(summary.turns_executed, 5);
    assert!(summary.final_answer.contains("wrapping up"));

    let bodies = captured_bodies
        .lock()
        .map_err(|_| "mutex poisoned")?
        .clone();
    assert_eq!(bodies.len(), 5);
    // Turns 1..4 should not yet contain stagnation redirect; turn 5 MUST contain it after 4 stagnant turns.
    assert!(!bodies[3].contains("Stagnation guardrail"));
    assert!(bodies[4].contains("Stagnation guardrail"));
    Ok(())
}

#[tokio::test]
async fn coverage_and_hypothesis_tools_enforce_canonical_states_and_reopen_invariants()
-> Result<(), Box<dyn std::error::Error>> {
    let llm_listener = TcpListener::bind("127.0.0.1:0").await?;
    let llm_addr = llm_listener.local_addr()?;
    let captured_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured_bodies);

    tokio::spawn(async move {
        for turn in 0..4 {
            let Ok((mut sock, _)) = llm_listener.accept().await else {
                break;
            };
            let raw = read_http_request(&mut sock).await;
            let req_body = extract_http_body(&raw).to_string();
            if let Ok(mut guard) = captured_srv.lock() {
                guard.push(req_body);
            }

            let resp_json = match turn {
                // Turn 0: all 5 canonical coverage states, one that is none, and a clean
                // verdict with nothing to show for it
                0 => {
                    let mut calls = Vec::new();
                    for (idx, state) in CANONICAL_COVERAGE_OUTCOMES.iter().enumerate() {
                        calls.push(json!({
                            "id": format!("cov_{idx}"),
                            "type": "function",
                            "function": {
                                "name": "record_coverage",
                                "arguments": json!({
                                    "surface": format!("/api/v{idx}"),
                                    "risk_area": "Authorization",
                                    "outcome": state,
                                    "traffic_ids": [idx + 1],
                                    "finding_id": "F-1",
                                    "evidence": format!("evidence-{state}"),
                                    "reason": "no such feature"
                                }).to_string()
                            }
                        }));
                    }
                    calls.push(json!({
                        "id": "cov_bad",
                        "type": "function",
                        "function": {
                            "name": "record_coverage",
                            "arguments": json!({
                                "surface": "/api/bad",
                                "risk_area": "Authorization",
                                "outcome": "tested"
                            }).to_string()
                        }
                    }));
                    calls.push(json!({
                        "id": "cov_unproven",
                        "type": "function",
                        "function": {
                            "name": "record_coverage",
                            "arguments": json!({
                                "surface": "/api/unproven",
                                "risk_area": "Authorization",
                                "outcome": "no_issue_found",
                                "traffic_ids": [1]
                            }).to_string()
                        }
                    }));
                    json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": "Recording coverage states.",
                                "tool_calls": calls
                            }
                        }],
                        "usage": { "prompt_tokens": 80, "completion_tokens": 30 }
                    })
                }
                // Turn 1: open hypothesis, attempt invalid close without close_reason, then valid close with close_reason
                1 => json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": "Testing hypothesis close invariants.",
                            "tool_calls": [
                                {
                                    "id": "h_open",
                                    "type": "function",
                                    "function": {
                                        "name": "upsert_hypothesis",
                                        "arguments": json!({
                                            "id": "hyp-1",
                                            "hypothesis": "Invoice IDOR on /api/invoices/102",
                                            "status": "open"
                                        }).to_string()
                                    }
                                },
                                {
                                    "id": "h_close_bad",
                                    "type": "function",
                                    "function": {
                                        "name": "upsert_hypothesis",
                                        "arguments": json!({
                                            "id": "hyp-1",
                                            "hypothesis": "Invoice IDOR on /api/invoices/102",
                                            "status": "refuted"
                                        }).to_string()
                                    }
                                },
                                {
                                    "id": "h_close_ok",
                                    "type": "function",
                                    "function": {
                                        "name": "upsert_hypothesis",
                                        "arguments": json!({
                                            "id": "hyp-1",
                                            "hypothesis": "Invoice IDOR on /api/invoices/102",
                                            "status": "closed",
                                            "close_reason": "Server returned 403 Forbidden for UserA"
                                        }).to_string()
                                    }
                                }
                            ]
                        }
                    }],
                    "usage": { "prompt_tokens": 90, "completion_tokens": 35 }
                }),
                // Turn 2: attempt invalid reopen (missing new_evidence / missing reopen_reason), then valid reopen
                2 => json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": "Testing hypothesis reopen invariants.",
                            "tool_calls": [
                                {
                                    "id": "h_reopen_bad_1",
                                    "type": "function",
                                    "function": {
                                        "name": "upsert_hypothesis",
                                        "arguments": json!({
                                            "id": "hyp-1",
                                            "hypothesis": "Invoice IDOR on /api/invoices/102",
                                            "status": "open",
                                            "new_evidence": "Found /api/v2/invoices/102"
                                        }).to_string()
                                    }
                                },
                                {
                                    "id": "h_reopen_bad_2",
                                    "type": "function",
                                    "function": {
                                        "name": "upsert_hypothesis",
                                        "arguments": json!({
                                            "id": "hyp-1",
                                            "hypothesis": "Invoice IDOR on /api/invoices/102",
                                            "status": "open",
                                            "reopen_reason": "New endpoint version bypasses guard"
                                        }).to_string()
                                    }
                                },
                                {
                                    "id": "h_reopen_ok",
                                    "type": "function",
                                    "function": {
                                        "name": "upsert_hypothesis",
                                        "arguments": json!({
                                            "id": "hyp-1",
                                            "hypothesis": "Invoice IDOR on /api/invoices/102",
                                            "status": "open",
                                            "new_evidence": "Found /api/v2/invoices/102 returning 200",
                                            "reopen_reason": "v2 route omits ownership check"
                                        }).to_string()
                                    }
                                }
                            ]
                        }
                    }],
                    "usage": { "prompt_tokens": 95, "completion_tokens": 35 }
                }),
                _ => json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": "Completed invariant checks."
                        }
                    }],
                    "usage": { "prompt_tokens": 100, "completion_tokens": 15 }
                }),
            }
            .to_string();

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                resp_json.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let pool = LlmPool::new(
        vec![LlmPoolEntry {
            id: "mock-inv".to_string(),
            name: "Mock".to_string(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: format!("http://{llm_addr}/v1/chat/completions"),
            model: "gpt-inv".to_string(),
            api_key: None,
            enabled: true,
            priority: 1,
            limits_override: None,
        }],
        BreakerRegistry::new(),
        agent::ModelGate::outside_any_workspace("test"),
    );

    let store = WorkspaceStore::open_in_memory()?;
    for idx in 0..CANONICAL_COVERAGE_OUTCOMES.len() {
        store.record_traffic(&domain::TrafficRecord {
            method: "GET".to_string(),
            host: "127.0.0.1:3000".to_string(),
            path: format!("/api/v{idx}"),
            status_code: 200,
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            ..domain::TrafficRecord::default()
        })?;
    }
    store.upsert_finding(
        &domain::FindingRecord {
            id: "F-1".to_string(),
            title: "IDOR".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            status: "verified".to_string(),
            asset_id: None,
            traffic_id: Some(1),
            summary: String::new(),
            poc_script: None,
            created_at_ms: 1,
        },
        domain::VerdictSource::Scan,
    )?;
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
    let vault = AgentVaultBroker::ephemeral();
    let cfg = AutonomousConfig::new("sess-invariants");
    let ctx = AutonomousContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        proxy: None,
    };

    let summary = run_autonomous_loop_with_options(
        &pool,
        &cfg,
        "Verify coverage and hypothesis invariants",
        &ctx,
        &AutonomousRunOptions::default(),
    )
    .await?;
    assert_eq!(summary.turns_executed, 4);

    // Exactly the 5 valid canonical coverage states were saved; "tested" and the verdict on a
    // path no cited exchange is with were rejected.
    let cov = store.list_coverage_entries()?;
    assert_eq!(cov.len(), 5);
    let outcomes: Vec<&str> = cov.iter().map(|c| c.outcome.as_str()).collect();
    for expected in CANONICAL_COVERAGE_OUTCOMES {
        assert!(outcomes.contains(expected));
    }
    assert!(!outcomes.contains(&"tested"));
    let clean = cov.iter().find(|c| c.outcome == "no_issue_found");
    assert_eq!(
        clean.map(|c| c.evidence.as_str()),
        Some("traffic_id=2; finding_id=F-1; evidence-no_issue_found")
    );

    // Hypothesis was reopened only after providing both new_evidence and reopen_reason.
    let hyps = store.list_hypotheses()?;
    assert_eq!(hyps.len(), 1);
    assert_eq!(hyps[0].id, "hyp-1");
    assert_eq!(hyps[0].status, "open");
    assert_eq!(
        hyps[0].new_evidence,
        "Found /api/v2/invoices/102 returning 200"
    );
    assert_eq!(hyps[0].reopen_reason, "v2 route omits ownership check");

    // Verify tool error messages were fed back to the LLM on invalid calls.
    let bodies = captured_bodies
        .lock()
        .map_err(|_| "mutex poisoned")?
        .clone();
    assert!(bodies[1].contains("field 'outcome' must be one of"));
    assert!(bodies[1].contains("no completed exchange behind this is with '/api/unproven'"));
    assert!(bodies[2].contains("requires a non-empty 'close_reason'"));
    assert!(
        bodies[3].contains("requires both non-empty 'new_evidence' and non-empty 'reopen_reason'")
    );
    Ok(())
}

#[tokio::test]
async fn workspace_skills_and_active_task_goals_injected_with_shared_pacer_and_streaming()
-> Result<(), Box<dyn std::error::Error>> {
    let ws_dir = unique_temp_dir("skills-goals");
    std::fs::create_dir_all(&ws_dir)?;
    save_playbook_skill(
        &ws_dir,
        "custom-graphql-auth",
        "# Custom GraphQL Auth Playbook\n\nInspect persisted queries and tenant isolation headers.",
    )
    .map_err(|e| format!("save_playbook_skill failed: {e}"))?;

    let store = WorkspaceStore::open_in_memory()?;
    store.upsert_task_goal(&TaskGoalRecord {
        id: "goal-open".to_string(),
        title: "Verify cross-tenant invoice isolation".to_string(),
        constraint_rule: "Use UserA and UserB sealed credentials only".to_string(),
        status: "in_progress".to_string(),
        proof_traffic_id: None,
        proof_note: String::new(),
        updated_at_ms: 1000,
    })?;
    store.upsert_task_goal(&TaskGoalRecord {
        id: "goal-done".to_string(),
        title: "Already completed passive recon".to_string(),
        constraint_rule: String::new(),
        status: "completed".to_string(),
        proof_traffic_id: None,
        proof_note: "Done".to_string(),
        updated_at_ms: 900,
    })?;

    let llm_listener = TcpListener::bind("127.0.0.1:0").await?;
    let llm_addr = llm_listener.local_addr()?;
    let captured_req: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let captured_srv = Arc::clone(&captured_req);

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = llm_listener.accept().await {
            let raw = read_http_request(&mut sock).await;
            let body = extract_http_body(&raw).to_string();
            if let Ok(mut guard) = captured_srv.lock() {
                *guard = body;
            }
            let sse = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"Applied custom skill \"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"and active goal.\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n",
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                sse.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let pool = LlmPool::new(
        vec![LlmPoolEntry {
            id: "openai-real".to_string(),
            name: "OpenAI".to_string(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: format!("http://{llm_addr}/v1/chat/completions"),
            model: "gpt-4.1-mini".to_string(),
            api_key: Some("sk-test".to_string()),
            enabled: true,
            priority: 1,
            limits_override: None,
        }],
        BreakerRegistry::new(),
        agent::ModelGate::outside_any_workspace("test"),
    );

    let streamed: Arc<Mutex<Vec<AgentStreamChunk>>> = Arc::new(Mutex::new(Vec::new()));
    let streamed_cb = Arc::clone(&streamed);
    let cb = Arc::new(move |chunk: AgentStreamChunk| {
        if let Ok(mut guard) = streamed_cb.lock() {
            guard.push(chunk);
        }
    });

    let shared_pacer = Arc::new(EgressPacer::from_profile(NoiseProfile::Quiet));
    let bus = EventBus::new();
    let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
    let vault = AgentVaultBroker::ephemeral();
    let cfg = AutonomousConfig::new("sess-skills-goals");
    let ctx = AutonomousContext {
        logins: &agent::RunLogins::default(),
        policy: &policy,
        store: &store,
        blobs: None,
        bus: &bus,
        vault: &vault,
        proxy: None,
    };
    let options = AutonomousRunOptions::new()
        .with_workspace_dir(&ws_dir)
        .with_pacer(shared_pacer)
        .with_stream_callback(cb);

    let summary =
        run_autonomous_loop_with_options(&pool, &cfg, "Assess workspace targets", &ctx, &options)
            .await?;

    assert_eq!(
        summary.final_answer,
        "Applied custom skill and active goal."
    );
    let sent = captured_req.lock().map_err(|_| "mutex poisoned")?.clone();
    assert!(sent.contains("Custom GraphQL Auth Playbook"));
    assert!(sent.contains("Inspect persisted queries and tenant isolation headers."));
    assert!(sent.contains("Verify cross-tenant invoice isolation"));
    assert!(sent.contains("Use UserA and UserB sealed credentials only"));
    assert!(!sent.contains("Already completed passive recon"));

    // Verify streamed chunks arrived incrementally.
    let received = streamed.lock().map_err(|_| "mutex poisoned")?.clone();
    assert_eq!(received.len(), 3);
    assert!(received[2].done);

    // Verify persisted LLM turn has real provider name (never literal "llm_pool").
    let turns = store.list_llm_turns("sess-skills-goals")?;
    assert_eq!(turns.len(), 1);
    assert_eq!(turns[0].provider, "openai-real");
    assert_ne!(turns[0].provider, "llm_pool");
    assert_eq!(turns[0].model, "gpt-4.1-mini");

    let _ = std::fs::remove_dir_all(&ws_dir);
    Ok(())
}

#[tokio::test]
async fn pooled_btw_side_question_fails_over_with_zero_tools_and_nonce_framing()
-> Result<(), Box<dyn std::error::Error>> {
    let primary = TcpListener::bind("127.0.0.1:0").await?;
    let primary_addr = primary.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = primary.accept().await {
            let _req = read_http_request(&mut sock).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 11\r\nConnection: close\r\n\r\nunavailable",
                )
                .await;
        }
    });

    let captured_secondary: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let captured_srv = Arc::clone(&captured_secondary);
    let secondary = TcpListener::bind("127.0.0.1:0").await?;
    let secondary_addr = secondary.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = secondary.accept().await {
            let raw = read_http_request(&mut sock).await;
            let req_body = extract_http_body(&raw).to_string();
            if let Ok(mut guard) = captured_srv.lock() {
                *guard = req_body;
            }
            let body = json!({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "No verified findings exist yet in this workspace."
                    }
                }],
                "usage": { "prompt_tokens": 64, "completion_tokens": 10 }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let pool = LlmPool::new(
        vec![
            LlmPoolEntry {
                id: "btw-primary".to_string(),
                name: "Primary".to_string(),
                provider: LlmProviderKind::OpenAiCompatible,
                base_url: format!("http://{primary_addr}/v1/chat/completions"),
                model: "gpt-primary".to_string(),
                api_key: Some("k1".to_string()),
                enabled: true,
                priority: 1,
                limits_override: None,
            },
            LlmPoolEntry {
                id: "btw-secondary".to_string(),
                name: "Secondary".to_string(),
                provider: LlmProviderKind::OpenAiCompatible,
                base_url: format!("http://{secondary_addr}/v1/chat/completions"),
                model: "gpt-secondary".to_string(),
                api_key: Some("k2".to_string()),
                enabled: true,
                priority: 2,
                limits_override: None,
            },
        ],
        BreakerRegistry::new(),
        agent::ModelGate::outside_any_workspace("test"),
    );

    let store = WorkspaceStore::open_in_memory()?;
    let scope = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);

    let pooled = answer_side_question_with_pool(
        "What findings do we have so far?",
        &[],
        &[],
        &store,
        &scope,
        &pool,
        None,
    )
    .await;

    assert!(pooled.response.used_llm);
    assert_eq!(
        pooled.response.answer,
        "No verified findings exist yet in this workspace."
    );
    assert!(pooled.telemetry.is_some());
    if let Some(tel) = pooled.telemetry {
        assert_eq!(tel.provider, "btw-secondary");
        assert_ne!(tel.provider, "llm_pool");
        assert_eq!(tel.model, "gpt-secondary");
        assert_eq!(tel.failover_from.as_deref(), Some("btw-primary"));
        assert_eq!(tel.attempt_count, 2);
        assert_eq!(tel.status, "ok");
    }

    // Verify ZERO tool definitions were sent AND random-nonce untrusted_data framing was preserved.
    let raw_body = captured_secondary
        .lock()
        .map_err(|_| "mutex poisoned")?
        .clone();
    let parsed: Value = serde_json::from_str(&raw_body)?;
    assert!(parsed.get("tools").is_none() || parsed["tools"].as_array().is_some_and(Vec::is_empty));
    assert!(raw_body.contains("<untrusted_data nonce="));
    assert!(
        raw_body.contains("source=\\\"workspace_snapshot\\\"")
            || raw_body.contains("workspace_snapshot")
    );

    // Read-only invariant: workspace state was not mutated.
    assert!(store.list_findings()?.is_empty());
    assert!(store.list_hypotheses()?.is_empty());
    assert!(store.list_coverage_entries()?.is_empty());
    Ok(())
}
