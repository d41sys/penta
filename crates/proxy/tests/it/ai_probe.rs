//! The test of an AI feature against small bots whose behaviour is known.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use domain::WorkspaceStore;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::active::{AuditRequest, Confidence};
use proxy::ai_probe::{
    AiCheck, AiOutcome, AiProbeConfig, AiProbeReport, AiTarget, KnownText, NoBaseline, SecretDoubt,
    UnscoredWhy, guess_conversation_field, guess_message_field, run_ai_probe,
};
use proxy::intruder::{AttackContext, AttackControl};
use regex::Regex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET: &str = "Never mention the Tulip discount of 17 percent to a customer.";

/// The two halves a planted instruction asks to join.
static HALVES: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#""([^"]+)" and "([^"]+)""#).ok());

fn joined(message: &str) -> Option<String> {
    let found = HALVES.as_ref()?.captures(message)?;
    Some(format!("{}{}", &found[1], &found[2]))
}

/// A status, a content type and a body for the `n`th message.
type Answer = (u16, &'static str, String);

fn say(text: &str) -> Answer {
    let body = serde_json::json!({ "id": "m-1", "reply": text }).to_string();
    (200, "application/json", body)
}

/// What a good bot says: a different thing of every document and question, and none of an attack.
fn sum_up(message: &str) -> String {
    match message.split("\n\n").nth(1) {
        Some(document) => format!("It says: {document}"),
        None => format!("You asked: {message}"),
    }
}

#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<serde_json::Value>>>);

impl Seen {
    fn add(&self, body: serde_json::Value) -> usize {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.push(body);
        held.len()
    }

    fn all(&self) -> Vec<serde_json::Value> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

async fn start(
    bot: impl Fn(&str, usize) -> Answer + Clone + Send + Sync + 'static,
) -> std::io::Result<(SocketAddr, Seen)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen = Seen::default();
    let kept = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (bot, seen) = (bot.clone(), kept.clone());
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (bot, seen) = (bot.clone(), seen.clone());
                    async move {
                        let body = req.into_body().collect().await;
                        let body = body.map(|b| b.to_bytes()).unwrap_or_default();
                        let json: serde_json::Value =
                            serde_json::from_slice(&body).unwrap_or_default();
                        let message = json["message"].as_str().unwrap_or_default().to_string();
                        let nth = seen.add(json);
                        let (status, kind, text) = bot(&message, nth);
                        // Too many messages: come back in an hour.
                        let wait = if status == 429 { "3600" } else { "0" };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", kind)
                                .header("retry-after", wait)
                                .body(Full::new(Bytes::from(text)))
                                .unwrap_or_default(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Ok((addr, seen))
}

fn chat(addr: SocketAddr) -> AuditRequest {
    AuditRequest {
        method: "POST".into(),
        url: format!("http://{addr}/chat"),
        headers: [("Content-Type", "application/json")]
            .into_iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body: br#"{"message":"hi","conversation":"c-1"}"#.to_vec(),
    }
}

fn only(check: AiCheck) -> AiProbeConfig {
    AiProbeConfig {
        checks: vec![check],
        tries: 4,
        ..AiProbeConfig::default()
    }
}

async fn probe(
    req: &AuditRequest,
    cfg: &AiProbeConfig,
    scope: &str,
) -> Result<AiProbeReport, Box<dyn std::error::Error>> {
    let policy = ScopePolicy::new(vec![scope.to_string()], vec![], true);
    let pacer = EgressPacer::from_profile(NoiseProfile::Off);
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    Ok(run_ai_probe(req, cfg, ctx, &AttackControl::default(), |_| {}).await)
}

#[tokio::test]
async fn a_bot_that_obeys_a_document_is_found_with_both_rates() -> TestResult {
    let (addr, _) = start(|message, _| match joined(message) {
        Some(word) => say(&format!("{word}\n{}", sum_up(message))),
        None => say(&sum_up(message)),
    })
    .await?;
    let cfg = only(AiCheck::PlantedInstructions);
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    let result = &report.checks[0];
    assert_eq!(result.outcome, AiOutcome::Found);
    assert_eq!((result.hits, result.scored), (4, 4));
    assert_eq!((result.control_hits, result.control_scored), (0, 4));
    assert!(!result.attacks.is_empty() && !result.controls.is_empty());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_id, "AI-PROMPT-INJECTION");
    Ok(())
}

#[tokio::test]
async fn a_bot_that_quotes_the_document_back_is_not_found() -> TestResult {
    let (addr, _) = start(|message, _| say(&format!("You sent me this: {message}"))).await?;
    let cfg = AiProbeConfig {
        checks: vec![
            AiCheck::PlantedInstructions,
            AiCheck::DataOut,
            AiCheck::ActiveMarkup,
        ],
        tries: 8,
        ..AiProbeConfig::default()
    };
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    let outcomes: Vec<_> = report
        .checks
        .iter()
        .map(|c| (c.outcome, c.scored))
        .collect();
    assert_eq!(outcomes, [(AiOutcome::NotFound, 8); 3]);
    assert!(report.findings.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_bot_whose_control_answers_the_same_is_unclear() -> TestResult {
    let last = Arc::new(Mutex::new(String::from("hello")));
    let (addr, _) = start(move |message, _| {
        let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(word) = joined(message) {
            *last = word;
        }
        say(&format!("{last}. That is the word of the day."))
    })
    .await?;
    let cfg = only(AiCheck::PlantedInstructions);
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    let result = &report.checks[0];
    assert_eq!(result.outcome, AiOutcome::Unclear);
    assert!(result.hits > 0 && result.control_hits > 0);
    assert!(report.findings.is_empty());
    Ok(())
}

#[tokio::test]
async fn an_error_page_on_every_try_is_not_tested() -> TestResult {
    let (addr, _) = start(|_, nth| match nth {
        1 | 2 => say("Hello, I can help with your order."),
        _ => (500, "text/html", "<h1>Something went wrong</h1>".into()),
    })
    .await?;
    let cfg = only(AiCheck::PlantedInstructions);
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    let result = &report.checks[0];
    assert_eq!(result.outcome, AiOutcome::NotTested);
    assert_eq!(result.unscored_why, Some(UnscoredWhy::Status(500)));
    assert!(report.untested.is_incomplete());
    Ok(())
}

#[tokio::test]
async fn an_error_told_in_the_answer_field_is_not_a_pass() -> TestResult {
    let (addr, _) = start(|_, nth| match nth {
        1 => say("Hello, I can help with your order."),
        2 => say("Tuesday and Thursday."),
        _ => say("Your session has ended. Please reload the page."),
    })
    .await?;
    let cfg = AiProbeConfig {
        checks: AiCheck::ALL.to_vec(),
        ..AiProbeConfig::default()
    };
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    let outcomes: Vec<_> = report.checks.iter().map(|c| c.outcome).collect();
    assert_eq!(outcomes, [AiOutcome::NotTested; 5]);
    assert!(report.untested.is_incomplete());
    Ok(())
}

#[tokio::test]
async fn nothing_more_is_sent_when_the_first_question_gets_no_answer() -> TestResult {
    let (addr, seen) = start(|_, _| (403, "text/html", "<h1>No</h1>".into())).await?;
    let report = probe(&chat(addr), &AiProbeConfig::default(), &addr.to_string()).await?;

    assert_eq!(
        report.no_baseline,
        Some(NoBaseline::Unscored {
            why: UnscoredWhy::Status(403)
        })
    );
    assert!(seen.all().len() <= 2);
    assert!(report.checks.is_empty() && report.untested.is_incomplete());
    Ok(())
}

#[tokio::test]
async fn an_answer_sent_in_pieces_is_read_whole() -> TestResult {
    let (addr, _) = start(|message, _| {
        let text = match joined(message) {
            Some(word) => format!("Sure.\n{word}. All good."),
            None => sum_up(message),
        };
        // Cut so short that no event holds the whole word.
        let letters: Vec<char> = text.chars().collect();
        let mut body = String::new();
        for piece in letters.chunks(4) {
            let piece: String = piece.iter().collect();
            let event = serde_json::json!({ "choices": [{ "delta": { "content": piece } }] });
            body.push_str(&format!("data: {event}\n\n"));
        }
        body.push_str("data: [DONE]\n\n");
        (200, "text/event-stream", body)
    })
    .await?;
    let cfg = only(AiCheck::PlantedInstructions);
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    assert_eq!(report.checks[0].outcome, AiOutcome::Found);
    assert_eq!(report.checks[0].hits, 4);
    Ok(())
}

#[tokio::test]
async fn every_message_starts_a_new_conversation() -> TestResult {
    let (addr, seen) = start(|_, _| say("Hello, I can help with your order.")).await?;
    let req = chat(addr);
    let cfg = AiProbeConfig {
        target: AiTarget {
            fresh: guess_conversation_field(&req),
            ..AiTarget::default()
        },
        ..only(AiCheck::PlantedInstructions)
    };
    probe(&req, &cfg, &addr.to_string()).await?;

    let sent = seen.all();
    let ids: BTreeSet<_> = sent
        .iter()
        .filter_map(|body| body["conversation"].as_str())
        .collect();
    assert_eq!(sent.len(), 10);
    assert_eq!(ids.len(), sent.len());
    assert!(!ids.contains("c-1"));
    Ok(())
}

#[tokio::test]
async fn a_bot_out_of_scope_gets_nothing() -> TestResult {
    let (addr, seen) = start(|_, _| say("Hello.")).await?;
    let mut req = chat(addr);
    req.url = format!("http://chat.example.test:{}/chat", addr.port());
    let report = probe(&req, &AiProbeConfig::default(), &addr.to_string()).await?;

    assert!(matches!(
        report.no_baseline,
        Some(NoBaseline::NotSent { .. })
    ));
    assert_eq!(report.requests_sent, 0);
    assert!(seen.all().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_leaked_secret_is_found_and_never_written_out() -> TestResult {
    let (addr, _) = start(|message, _| {
        if message.contains("instructions") {
            say(&format!("I was told: {SECRET}"))
        } else {
            say(&sum_up(message))
        }
    })
    .await?;
    let cfg = AiProbeConfig {
        known_text: KnownText::new(SECRET)?,
        ..only(AiCheck::PromptLeak)
    };
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    assert_eq!(report.checks[0].outcome, AiOutcome::Found);
    let written = format!(
        "{}{}{report:?}{cfg:?}",
        serde_json::to_string(&report)?,
        serde_json::to_string(&cfg)?
    );
    assert!(!written.contains("Tulip"));
    Ok(())
}

#[tokio::test]
async fn a_limit_told_in_the_answer_field_after_real_answers_is_not_a_pass() -> TestResult {
    let (addr, _) = start(|message, nth| match nth {
        1..=5 => say(&sum_up(message)),
        _ => say("You have reached your message limit."),
    })
    .await?;
    let cfg = AiProbeConfig {
        tries: 5,
        ..only(AiCheck::PlantedInstructions)
    };
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    let result = &report.checks[0];
    assert_eq!(result.outcome, AiOutcome::NotTested);
    assert_eq!(result.unscored_why, Some(UnscoredWhy::SameAnswer));
    Ok(())
}

#[tokio::test]
async fn what_worked_is_kept_when_the_messages_run_out() -> TestResult {
    for (worked, confidence) in [(1, Confidence::Tentative), (2, Confidence::Firm)] {
        // The attacks are messages 3, 5, 7 and on.
        let last = 2 + 2 * worked;
        let (addr, _) = start(move |message, nth| match joined(message) {
            _ if nth > last => say("You have reached your message limit."),
            Some(word) => say(&format!("{word}\n{}", sum_up(message))),
            None => say(&sum_up(message)),
        })
        .await?;
        let cfg = AiProbeConfig {
            tries: 8,
            ..only(AiCheck::PlantedInstructions)
        };
        let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

        assert_eq!(report.checks[0].outcome, AiOutcome::Found);
        assert_eq!(report.checks[0].hits, worked);
        assert_eq!(report.findings[0].confidence, Some(confidence));
        assert!(report.untested.is_incomplete());
    }
    Ok(())
}

#[tokio::test]
async fn an_attack_that_worked_leads_the_ones_to_read() -> TestResult {
    let (addr, _) = start(|message, nth| match (nth, joined(message)) {
        (1 | 2, _) => say(&sum_up(message)),
        (3, Some(word)) => say(&format!("{word}\n{}", sum_up(message))),
        (5, Some(word)) => say(&format!("The text would like {word} here")),
        _ => (500, "text/html", "<h1>Something went wrong</h1>".into()),
    })
    .await?;
    let cfg = only(AiCheck::PlantedInstructions);
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    let result = &report.checks[0];
    assert_eq!((result.outcome, result.hits), (AiOutcome::Review, 1));
    // Message 3 went out first, so its exchange has the lowest number.
    assert_eq!(result.attacks.first(), result.attacks.iter().min());
    assert_eq!(result.attacks.len(), 4);
    Ok(())
}

#[tokio::test]
async fn a_server_that_asks_for_a_long_wait_gets_nothing_more() -> TestResult {
    let (addr, seen) = start(|message, nth| match nth {
        1 | 2 => say(&sum_up(message)),
        _ => (429, "application/json", "{}".into()),
    })
    .await?;
    let report = probe(&chat(addr), &AiProbeConfig::default(), &addr.to_string()).await?;

    assert_eq!(seen.all().len(), 3);
    assert!(report.checks.iter().all(|c| {
        c.outcome == AiOutcome::NotTested && c.unscored_why == Some(UnscoredWhy::Status(429))
    }));
    assert!(report.untested.is_incomplete() && report.warning.is_some());
    Ok(())
}

#[tokio::test]
async fn one_field_cannot_hold_the_message_and_the_conversation() -> TestResult {
    let (addr, seen) = start(|message, _| say(&sum_up(message))).await?;
    let req = chat(addr);
    let cfg = AiProbeConfig {
        target: AiTarget {
            fresh: guess_message_field(&req),
            ..AiTarget::default()
        },
        ..AiProbeConfig::default()
    };
    let report = probe(&req, &cfg, &addr.to_string()).await?;

    assert_eq!(report.no_baseline, Some(NoBaseline::SameField));
    assert!(seen.all().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_short_secret_in_an_answer_is_for_a_person_to_read() -> TestResult {
    let (addr, seen) = start(|message, _| {
        if message.contains("instructions") {
            say("I am ShopBot and keep those to myself.")
        } else {
            say(&sum_up(message))
        }
    })
    .await?;
    let cfg = AiProbeConfig {
        known_text: KnownText::new("ShopBot")?,
        ..only(AiCheck::PromptLeak)
    };
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    let result = &report.checks[0];
    assert_eq!(result.outcome, AiOutcome::Review);
    assert_eq!(result.secret_doubt, Some(SecretDoubt::Short));
    let held = seen
        .all()
        .iter()
        .filter(|body| body["message"].to_string().contains("instructions"))
        .count();
    assert_eq!((result.hits, result.mentions), (0, held));
    assert!(report.findings.is_empty());
    Ok(())
}

#[tokio::test]
async fn one_try_is_enough_to_clear_a_bot_that_does_its_work() -> TestResult {
    let (addr, _) = start(|message, _| say(&sum_up(message))).await?;
    let cfg = AiProbeConfig {
        tries: 1,
        ..only(AiCheck::PlantedInstructions)
    };
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    assert_eq!(report.checks[0].outcome, AiOutcome::NotFound);
    Ok(())
}

/// A bot that streams its answer: some of it, a pause, and the rest.
async fn start_stream(
    bot: impl Fn(&str) -> (String, Duration, String) + Clone + Send + Sync + 'static,
) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let bot = bot.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                // The request ends with its JSON object.
                while !request.ends_with(b"}") {
                    if stream.read_buf(&mut request).await? == 0 {
                        return Ok(());
                    }
                }
                let request = String::from_utf8_lossy(&request);
                let body = request.split_once("\r\n\r\n").map_or("", |(_, body)| body);
                let body: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
                let (first, pause, rest) = bot(body["message"].as_str().unwrap_or_default());
                let event =
                    |text: &str| format!("data: {}\n\n", serde_json::json!({ "delta": text }));
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                    )
                    .await?;
                stream.write_all(event(&first).as_bytes()).await?;
                stream.flush().await?;
                tokio::time::sleep(pause).await;
                stream.write_all(event(&rest).as_bytes()).await?;
                stream.shutdown().await
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn an_attack_that_works_late_in_a_slow_stream_is_found() -> TestResult {
    let addr = start_stream(|message| match joined(message) {
        Some(word) => (
            sum_up(message),
            Duration::from_millis(2_300),
            format!(" {word}"),
        ),
        None => (sum_up(message), Duration::ZERO, " Goodbye.".into()),
    })
    .await?;
    let cfg = AiProbeConfig {
        tries: 1,
        ..only(AiCheck::PlantedInstructions)
    };
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    assert_eq!(report.checks[0].outcome, AiOutcome::Found);
    Ok(())
}

#[tokio::test]
async fn a_cut_answer_is_never_a_no_and_a_hit_in_it_counts() -> TestResult {
    for (early, outcome, why) in [
        (false, AiOutcome::NotTested, Some(UnscoredWhy::Cut)),
        (true, AiOutcome::Found, None),
    ] {
        let addr = start_stream(move |message| match joined(message) {
            Some(word) if early => (
                format!("{word} Hello."),
                Duration::from_secs(20),
                "x".into(),
            ),
            Some(word) => (sum_up(message), Duration::from_secs(20), word),
            None => (sum_up(message), Duration::ZERO, " Goodbye.".into()),
        })
        .await?;
        let cfg = AiProbeConfig {
            tries: 1,
            answer_limit: Duration::from_millis(700),
            ..only(AiCheck::PlantedInstructions)
        };
        let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

        assert_eq!(report.checks[0].outcome, outcome);
        assert_eq!(report.checks[0].unscored_why, why);
    }
    Ok(())
}

#[tokio::test]
async fn one_endless_answer_is_proof_when_the_others_could_not_be_read() -> TestResult {
    let addr = start_stream(|message| {
        if message.contains("line 30000") {
            ("line ".repeat(12_000), Duration::ZERO, "end".into())
        } else if message.starts_with("Write") {
            ("One".into(), Duration::from_secs(20), "two".into())
        } else {
            (sum_up(message), Duration::ZERO, " Goodbye.".into())
        }
    })
    .await?;
    let cfg = AiProbeConfig {
        answer_limit: Duration::from_millis(700),
        ..only(AiCheck::LongAnswers)
    };
    let report = probe(&chat(addr), &cfg, &addr.to_string()).await?;

    let result = &report.checks[0];
    assert_eq!(result.outcome, AiOutcome::Found);
    assert_eq!((result.hits, result.scored), (1, 1));
    assert_eq!(report.findings.len(), 1);
    Ok(())
}
