//! What a model call is charged, and that one the budget cannot pay for never leaves.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent::{
    AgentMessage, BreakerRegistry, BudgetError, BudgetLedger, HttpLlmBackend, LlmBackend, LlmError,
    LlmPool, LlmPoolEntry, LlmProviderKind, ModelLimits, ModelProfile, Pricing, ReasoningEffort,
    Usage,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Input so dear that a request's size alone decides what it costs.
const DEAR_INPUT: Pricing = Pricing {
    input_usd_per_million: 100.0,
    output_usd_per_million: 1.0,
};

/// A loopback provider answering every request with `response`, counting them. With
/// `hold_open` the connection is kept after the bytes, as a stream that stalls.
async fn provider(
    response: String,
    hold_open: bool,
) -> Result<(String, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/v1/chat/completions", listener.local_addr()?);
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut sock, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0_u8; 64 * 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(response.as_bytes()).await;
            if hold_open {
                held.push(sock);
            }
        }
    });
    Ok((url, hits))
}

fn reply(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn answer(usage: &str) -> String {
    reply(
        "200 OK",
        &format!(r#"{{"choices":[{{"message":{{"content":"done"}}}}]{usage}}}"#),
    )
}

fn backend(url: &str, ledger: &Arc<BudgetLedger>) -> HttpLlmBackend {
    HttpLlmBackend::new(
        ModelProfile {
            id: "m".into(),
            provider: LlmProviderKind::OpenAiCompatible,
            base_url: url.into(),
            model: "model".into(),
            limits_override: None,
        },
        None,
        agent::ModelGate::outside_any_workspace("test"),
    )
    .with_budget(Arc::clone(ledger))
}

fn entry(id: &str, url: &str, priority: u32) -> LlmPoolEntry {
    LlmPoolEntry {
        id: id.into(),
        name: id.into(),
        provider: LlmProviderKind::OpenAiCompatible,
        base_url: url.into(),
        model: "model".into(),
        api_key: None,
        enabled: true,
        priority,
        limits_override: None,
    }
}

fn ask() -> [AgentMessage; 1] {
    [AgentMessage::User {
        content: "go".into(),
    }]
}

fn refused(result: &Result<agent::LlmTurnResponse, LlmError>) -> bool {
    matches!(
        result,
        Err(LlmError::Budget(BudgetError::Cost { shared: false, .. }))
    )
}

#[tokio::test]
async fn a_turn_the_budget_cannot_pay_for_is_not_sent() -> TestResult {
    let (url, hits) = provider(answer(""), false).await?;
    // The request alone costs more than the limit.
    let ledger = BudgetLedger::new(0.01, 0, DEAR_INPUT);
    let backend = backend(&url, &ledger);
    assert!(refused(&backend.complete(&ask(), &[]).await));
    assert!(refused(
        &backend.complete_streaming(&ask(), &[], None).await
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(ledger.spent().cost_usd, 0.0);
    Ok(())
}

#[tokio::test]
async fn a_failover_retry_the_budget_cannot_pay_for_is_not_sent() -> TestResult {
    let (down, down_hits) = provider(reply("500 Internal Server Error", "{}"), false).await?;
    let (spare, spare_hits) = provider(answer(""), false).await?;
    let entries = vec![entry("first", &down, 0), entry("second", &spare, 1)];
    for streaming in [false, true] {
        // Room for one request of a little over a thousand tokens, not for two. The failed one
        // may have been billed, so it stays charged.
        let ledger = BudgetLedger::new(0.2, 0, DEAR_INPUT);
        let pool = LlmPool::new(
            entries.clone(),
            BreakerRegistry::default(),
            agent::ModelGate::outside_any_workspace("test"),
        )
        .with_budget(Arc::clone(&ledger));
        let error = if streaming {
            pool.complete_streaming(&ask(), &[], None)
                .await
                .map(|_| ())
                .err()
        } else {
            pool.complete_with_telemetry(&ask(), &[])
                .await
                .map(|_| ())
                .err()
        };
        assert!(matches!(error, Some(LlmError::Budget(_))), "{error:?}");
        assert!(ledger.spent().cost_usd > 0.1, "{:?}", ledger.spent());
    }
    assert_eq!(down_hits.load(Ordering::SeqCst), 2);
    assert_eq!(spare_hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn a_reply_without_usage_is_charged_and_one_reporting_zero_is_free() -> TestResult {
    let (silent, _) = provider(answer(""), false).await?;
    let ledger = BudgetLedger::new(10.0, 0, DEAR_INPUT);
    let turn = backend(&silent, &ledger).complete(&ask(), &[]).await?;
    assert_eq!(turn.usage, Usage::Unknown);
    let spent = ledger.spent();
    assert!(spent.cost_usd > 0.1, "{spent:?}");
    assert!(spent.prompt_tokens > 0 && spent.completion_tokens > 0);

    let zero = r#","usage":{"prompt_tokens":0,"completion_tokens":0}"#;
    let (free, _) = provider(answer(zero), false).await?;
    let ledger = BudgetLedger::new(10.0, 0, DEAR_INPUT);
    let turn = backend(&free, &ledger).complete(&ask(), &[]).await?;
    assert_eq!(turn.usage, Usage::from_counts(Some(0), Some(0)));
    assert_eq!(ledger.spent().cost_usd, 0.0);
    Ok(())
}

#[tokio::test]
async fn a_refused_request_is_free_and_a_cancelled_stream_is_charged() -> TestResult {
    let (no, _) = provider(reply("401 Unauthorized", "{}"), false).await?;
    let ledger = BudgetLedger::new(10.0, 0, DEAR_INPUT);
    assert!(backend(&no, &ledger).complete(&ask(), &[]).await.is_err());
    assert_eq!(ledger.spent().cost_usd, 0.0);

    let partial = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n";
    let (stalls, hits) = provider(partial.into(), true).await?;
    let backend = backend(&stalls, &ledger);
    let messages = ask();
    let stream = backend.complete_streaming(&messages, &[], None);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), stream)
            .await
            .is_err()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(ledger.spent().cost_usd > 0.1, "{:?}", ledger.spent());
    Ok(())
}

/// A streaming provider that reports usage only when asked for it, and with `refuses_the_field`
/// answers a request that asks with HTTP 400. Keeps each request body.
async fn streaming_provider(
    refuses_the_field: bool,
) -> Result<(String, Arc<Mutex<Vec<String>>>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/v1/chat/completions", listener.local_addr()?);
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0_u8; 8192];
            let body = loop {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .to_ascii_lowercase()
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                        .unwrap_or(0);
                    if body.len() >= length || n == 0 {
                        break body.to_string();
                    }
                }
                if n == 0 {
                    break String::new();
                }
            };
            let asked = body.contains(r#""stream_options":{"include_usage":true}"#);
            if let Ok(mut log) = log.lock() {
                log.push(body);
            }
            let response = if asked && refuses_the_field {
                reply(
                    "400 Bad Request",
                    r#"{"error":{"message":"Unrecognized request argument: stream_options"}}"#,
                )
            } else {
                let usage = if asked {
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":3}}\n\n"
                } else {
                    ""
                };
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {{\"choices\":[{{\"delta\":{{\"content\":\"done\"}}}}]}}\n\n{usage}data: [DONE]\n\n"
                )
            };
            let _ = sock.write_all(response.as_bytes()).await;
        }
    });
    Ok((url, seen))
}

#[tokio::test]
async fn a_streamed_reply_is_counted_by_the_usage_it_was_asked_for() -> TestResult {
    let (url, seen) = streaming_provider(false).await?;
    let ledger = BudgetLedger::new(10.0, 0, DEAR_INPUT);
    let turn = backend(&url, &ledger)
        .complete_streaming(&ask(), &[], None)
        .await?;
    assert_eq!(turn.usage, Usage::from_counts(Some(11), Some(3)));
    assert_eq!(ledger.spent().prompt_tokens, 11);
    assert_eq!(seen.lock().map_err(|_| "poisoned")?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_provider_that_refuses_the_usage_field_is_asked_again_without_it() -> TestResult {
    let (url, seen) = streaming_provider(true).await?;
    let ledger = BudgetLedger::new(10.0, 0, DEAR_INPUT);
    let client = backend(&url, &ledger);
    let turn = client.complete_streaming(&ask(), &[], None).await?;
    assert_eq!(turn.content, "done");
    // No usage in the stream is unknown, not zero, and is charged.
    assert_eq!(turn.usage, Usage::Unknown);
    assert!(ledger.spent().cost_usd > 0.1, "{:?}", ledger.spent());
    assert_eq!(seen.lock().map_err(|_| "poisoned")?.len(), 2);
    // The refusal is remembered: the next call, also of a copy, does not ask again.
    client.clone().complete_streaming(&ask(), &[], None).await?;
    assert_eq!(seen.lock().map_err(|_| "poisoned")?.len(), 3);

    // The refused field is not the reasoning effort, which stays and is not reported dropped.
    let (url, seen) = streaming_provider(true).await?;
    let pool = LlmPool::new(
        vec![entry("only", &url, 0)],
        BreakerRegistry::default(),
        agent::ModelGate::outside_any_workspace("test"),
    )
    .with_reasoning_effort(Some(ReasoningEffort::High));
    pool.complete_streaming(&ask(), &[], None).await?;
    assert!(!pool.effort_was_dropped());
    let seen = seen.lock().map_err(|_| "poisoned")?;
    assert!(
        seen.last().is_some_and(|b| b.contains("reasoning_effort")),
        "{seen:?}"
    );
    Ok(())
}

/// A budget refusal says nothing about a profile: its breaker stays closed, and the next
/// provider is not tried in its place.
#[tokio::test]
async fn a_budget_refusal_neither_opens_the_breaker_nor_fails_over() -> TestResult {
    let (first, first_hits) = provider(answer(""), false).await?;
    let (second, second_hits) = provider(answer(""), false).await?;
    // The second profile asks for a reply small enough for the ledger to pay for.
    let mut small = entry("second", &second, 1);
    small.limits_override = Some(ModelLimits {
        context_tokens: 8_000,
        max_output_tokens: 64,
    });
    let breakers = BreakerRegistry::default();
    let ledger = BudgetLedger::new(
        0.2,
        0,
        Pricing {
            input_usd_per_million: 1.0,
            output_usd_per_million: 1_000.0,
        },
    );
    let entries = vec![entry("first", &first, 0), small];
    let pool = LlmPool::new(
        entries,
        breakers.clone(),
        agent::ModelGate::outside_any_workspace("test"),
    )
    .with_budget(ledger);
    for _ in 0..10 {
        for streaming in [false, true] {
            let error = if streaming {
                pool.complete_streaming(&ask(), &[], None)
                    .await
                    .map(|_| ())
                    .err()
            } else {
                pool.complete_with_telemetry(&ask(), &[])
                    .await
                    .map(|_| ())
                    .err()
            };
            assert!(matches!(error, Some(LlmError::Budget(_))), "{error:?}");
        }
    }
    assert_eq!(first_hits.load(Ordering::SeqCst), 0);
    assert_eq!(second_hits.load(Ordering::SeqCst), 0);
    let health = breakers.snapshot(&["first".to_string()], 0);
    assert!(
        health
            .iter()
            .all(|s| s.consecutive_failures == 0 && !s.is_open && s.last_error.is_none()),
        "{health:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_model_request_in_flight_is_stopped() -> TestResult {
    if !crate::alone::alone()? {
        return Ok(());
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let pool = LlmPool::new(
        vec![entry("slow", &url, 0)],
        BreakerRegistry::default(),
        agent::ModelGate::outside_any_workspace("test"),
    );
    let turn = tokio::spawn(async move {
        pool.complete_with_telemetry(&ask(), &[])
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    });
    // Accepted and never answered.
    let _held = listener.accept().await?;
    let report = policy::stop::stop_all(std::time::Duration::from_secs(5)).await;
    assert!(
        report
            .stopped
            .contains_key(&policy::stop::WorkKind::ModelRequest),
        "{report:?}"
    );
    assert!(turn.await?.is_err());
    Ok(())
}
