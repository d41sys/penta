//! A rule that answers in the server's place.

use std::sync::atomic::Ordering;

use domain::{ANSWERED_REASON, TrafficState, WorkspaceStore};
use http_body_util::BodyExt;
use proxy::{
    AnswerBody, ProxyStartOptions, RewriteAction, RewriteMatcher, RewritePhase, RewriteRule,
    validate_rewrite_rule,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::mitm_client::{H1, TestResult, listener, origin, read_request};

fn rule(name: &str, path: &str, body: AnswerBody) -> RewriteRule {
    RewriteRule {
        id: name.to_string(),
        name: name.to_string(),
        enabled: true,
        priority: 10,
        phase: RewritePhase::Request,
        matcher: RewriteMatcher {
            path_regex: Some(format!("^{path}$")),
            ..RewriteMatcher::default()
        },
        actions: vec![RewriteAction::AnswerWith {
            code: 418,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-Role".into(), "{{role}}".into()),
                // The length is always that of the body.
                ("Content-Length".into(), "9999".into()),
            ],
            body,
        }],
    }
}

fn text(text: &str) -> AnswerBody {
    AnswerBody::Text { text: text.into() }
}

#[tokio::test]
async fn a_rule_answers_and_the_server_gets_no_request() -> TestResult {
    let (addr, connections) = origin(b"http/1.1", |mut stream, _| async move {
        while read_request(&mut stream).await.is_some() {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nreal")
                .await;
        }
    })
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, blobs) = listener("answer", &store, 1 << 20, ProxyStartOptions::default()).await?;
    proxy
        .rewrite
        .set_variables([("role".to_string(), "admin".to_string())].into());
    let mut me = rule("Forged role", "/me", text("{\"role\":\"{{role}}\"}"));
    proxy.rewrite.upsert_rule(me.clone())?;
    // One for responses answers too: it has no response to wait for.
    proxy.rewrite.upsert_rule(RewriteRule {
        phase: RewritePhase::Response,
        ..rule(
            "Bytes",
            "/bytes",
            AnswerBody::Bytes {
                base64: "AP8B".into(),
            },
        )
    })?;

    let mut client = H1::open(&proxy, addr.port()).await?;
    let resp = client.request("GET", "/me", &[]).await?;
    assert_eq!(resp.status().as_u16(), 418);
    assert_eq!(resp.headers()["x-role"], "admin");
    assert_eq!(resp.headers()["content-length"], "16");
    let body = resp.into_body().collect().await?.to_bytes();
    assert_eq!(&body[..], b"{\"role\":\"admin\"}");

    let row = store.list_traffic(1)?.pop().ok_or("no row")?;
    assert_eq!((row.state, row.status_code), (TrafficState::Complete, 418));
    assert_eq!(
        row.state_reason,
        format!("{ANSWERED_REASON}: rule 'Forged role'")
    );
    let stored = blobs.get(row.response_blob_hash.as_deref().ok_or("no body")?)?;
    assert_eq!(stored, body);
    assert!(
        store.list_passive_alerts(10)?.is_empty(),
        "the site did not write it"
    );

    assert_eq!(client.get("/bytes").await?.1.as_ref(), [0, 255, 1]);
    let head = client.request("HEAD", "/me", &[]).await?;
    assert_eq!(head.headers()["content-length"], "16");
    assert!(head.into_body().collect().await?.to_bytes().is_empty());
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "the server was asked"
    );

    me.enabled = false;
    proxy.rewrite.upsert_rule(me)?;
    assert_eq!(client.get("/me").await?, (200, "real".into()));
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_file_is_read_for_each_answer_and_a_missing_one_names_the_rule() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("app.js");
    std::fs::write(&file, "one")?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _blobs) = listener("file", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let from_file = rule(
        "My script",
        "/app.js",
        AnswerBody::File { path: file.clone() },
    );
    proxy.rewrite.upsert_rule(from_file)?;
    // Nothing listens there, which does not matter.
    let mut client = H1::open(&proxy, 9).await?;
    assert_eq!(client.get("/app.js").await?, (418, "one".into()));
    std::fs::write(&file, "two")?;
    assert_eq!(client.get("/app.js").await?, (418, "two".into()));
    std::fs::remove_file(&file)?;
    let (status, said) = client.get("/app.js").await?;
    let said = String::from_utf8_lossy(&said).into_owned();
    assert_eq!(status, 502);
    assert!(said.contains("'My script'"), "{said}");
    assert!(said.contains("nothing was sent"), "{said}");
    assert!(!said.contains(&*file.to_string_lossy()), "{said}");
    let row = store.list_traffic(1)?.pop().ok_or("no row")?;
    assert_eq!(row.state, TrafficState::Failed);
    assert!(
        row.state_reason.contains("'My script'"),
        "{}",
        row.state_reason
    );
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn history_records_an_answer_only_when_the_client_gets_it() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _blobs) = listener("heads", &store, 1 << 20, ProxyStartOptions::default()).await?;
    let mut named = rule("Named", "/", text("hi"));
    if let RewriteAction::AnswerWith { headers, .. } = &mut named.actions[0] {
        headers.push(("X-Name".into(), "Nguyễn".into()));
    }
    proxy.rewrite.upsert_rule(named)?;
    let mut client = H1::open(&proxy, 9).await?;
    let resp = client.request("GET", "/", &[]).await?;
    assert_eq!(resp.status().as_u16(), 418);
    assert_eq!(resp.headers()["x-name"].as_bytes(), "Nguyễn".as_bytes());
    resp.into_body().collect().await?;
    let row = store.list_traffic(1)?.pop().ok_or("no row")?;
    assert_eq!((row.state, row.status_code), (TrafficState::Complete, 418));

    // A variable can hold what no header can.
    proxy
        .rewrite
        .set_variables([("role".to_string(), "a\r\nX-More: b".to_string())].into());
    let (status, said) = client.get("/").await?;
    let said = String::from_utf8_lossy(&said).into_owned();
    assert_eq!(status, 502);
    assert!(said.contains("'X-Role'"), "{said}");
    let row = store.list_traffic(1)?.pop().ok_or("no row")?;
    assert_eq!(row.state, TrafficState::Failed);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn the_browser_crawl_is_not_answered_by_a_rule() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _blobs) = listener("crawl", &store, 1 << 20, ProxyStartOptions::default()).await?;
    proxy.rewrite.upsert_rule(rule("All", ".*", text("mine")))?;
    let crawler = proxy.crawler_listener().await?;
    for (through, answered) in [(proxy.addr, true), (crawler.addr, false)] {
        let mut client = tokio::net::TcpStream::connect(through).await?;
        client
            .write_all(
                b"GET http://localhost:9/ HTTP/1.1\r\nHost: localhost:9\r\nConnection: close\r\n\r\n",
            )
            .await?;
        let mut said = String::new();
        client.read_to_string(&mut said).await?;
        assert_eq!(said.starts_with("HTTP/1.1 418"), answered, "{said}");
    }
    drop(crawler);
    proxy.shutdown().await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_link_put_in_place_of_the_file_is_not_followed() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (secret, file) = (dir.path().join("secret"), dir.path().join("app.js"));
    std::fs::write(&secret, "secret")?;
    std::os::unix::fs::symlink(&secret, &file)?;
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _blobs) = listener("link", &store, 1 << 20, ProxyStartOptions::default()).await?;
    proxy
        .rewrite
        .upsert_rule(rule("Script", "/", AnswerBody::File { path: file }))?;
    let mut client = H1::open(&proxy, 9).await?;
    let (status, said) = client.get("/").await?;
    assert_eq!(status, 502, "{said:?}");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_host_outside_the_scope_gets_no_answer_from_a_rule() -> TestResult {
    let store = WorkspaceStore::open_in_memory()?;
    let (proxy, _blobs) = listener("scope", &store, 1 << 20, ProxyStartOptions::default()).await?;
    proxy.rewrite.upsert_rule(rule("All", ".*", text("mine")))?;
    let mut client = tokio::net::TcpStream::connect(proxy.addr).await?;
    client
        .write_all(
            b"GET http://other.test/ HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n",
        )
        .await?;
    let mut said = String::new();
    client.read_to_string(&mut said).await?;
    assert!(said.starts_with("HTTP/1.1 403"), "{said}");
    proxy.shutdown().await;
    Ok(())
}

#[test]
fn an_answer_that_cannot_be_given_is_refused_when_it_is_saved() {
    let with = |code: u16, body: AnswerBody| {
        let mut rule = rule("r", "/", body.clone());
        rule.actions = vec![RewriteAction::AnswerWith {
            code,
            headers: Vec::new(),
            body,
        }];
        validate_rewrite_rule(&rule)
    };
    assert!(with(200, text("")).is_ok());
    assert!(with(101, text("")).is_err());
    assert!(with(200, text(&"a".repeat(proxy::MAX_RULE_BODY_BYTES + 1))).is_err());
    assert!(with(200, AnswerBody::Bytes { base64: "!".into() }).is_err());
    let quoted = |name: &str, value: &str| {
        let mut rule = rule("r", "/", text(""));
        rule.actions = vec![RewriteAction::AnswerWith {
            code: 200,
            headers: vec![(name.into(), value.into())],
            body: text(""),
        }];
        validate_rewrite_rule(&rule)
    };
    assert!(quoted("X-Name", "Nguyễn").is_ok());
    assert!(quoted("\"Content-Type\"", "text/html").is_err());
    assert!(quoted("X-Name", "a\u{1}b").is_err());
    let relative = "app.js".into();
    assert!(with(200, AnswerBody::File { path: relative }).is_err());
}
