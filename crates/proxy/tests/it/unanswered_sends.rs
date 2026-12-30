//! A send of Penta's own that gets no answer is in History, marked failed, once.

use std::net::SocketAddr;
use std::time::Duration;

use domain::{BlobStore, TrafficRecord, TrafficState, TrafficTool, WorkspaceStore};
use policy::ScopePolicy;
use proxy::group_send::{GroupRequest, GroupSendMode, send_group};
use proxy::replay::{
    RedirectMode, ReplayInput, ReplayOptions, ReplayRequest, replay_following_redirects,
    replay_with_options,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scope() -> ScopePolicy {
    ScopePolicy::new(vec!["127.0.0.1".into()], vec![], true)
}

/// A port nothing listens at.
async fn closed() -> std::io::Result<SocketAddr> {
    TcpListener::bind("127.0.0.1:0").await?.local_addr()
}

/// Reads one request head, then does what `then` says with it.
async fn server(answer: Option<String>, hold: bool) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut head = [0_u8; 4096];
                let _ = socket.read(&mut head).await;
                if hold {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                if let Some(answer) = answer {
                    let _ = socket.write_all(answer.as_bytes()).await;
                }
            });
        }
    });
    Ok(addr)
}

fn request(url: String) -> ReplayRequest {
    ReplayRequest {
        method: "POST".into(),
        url,
        headers: [("X-Probe", "1")].into_iter().collect(),
        body: b"a=1".to_vec(),
    }
}

fn only_row(store: &WorkspaceStore) -> Result<TrafficRecord, Box<dyn std::error::Error>> {
    let mut rows = store.list_traffic(10)?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    Ok(rows.remove(0))
}

fn failed(row: &TrafficRecord, why: &str) {
    assert_eq!(row.state, TrafficState::Failed);
    assert_eq!(row.status_code, 0);
    assert!(row.state_reason.contains(why), "{}", row.state_reason);
    assert_eq!(row.method, "POST");
    assert!(row.request_headers_json.contains("X-Probe"));
}

#[tokio::test]
async fn a_send_that_cannot_connect_read_or_shake_hands_is_recorded_once() -> TestResult {
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path())?;
    let hangs_up = server(None, false).await?;
    let plain = server(Some("HTTP/1.1 200 OK\r\n\r\n".into()), false).await?;
    for (url, why) in [
        (format!("http://{}/a", closed().await?), "connect failed"),
        (format!("http://{hangs_up}/a"), "error"),
        (format!("https://{plain}/a"), "TLS handshake failed"),
    ] {
        let store = WorkspaceStore::open_in_memory()?;
        let options = ReplayOptions {
            blobs: Some(&blobs),
            ..ReplayOptions::default()
        };
        let sent = replay_with_options(&request(url), &scope(), &store, options).await;
        assert!(sent.is_err(), "{sent:?}");
        let row = only_row(&store)?;
        failed(&row, why);
        assert_eq!(row.tool, TrafficTool::Repeater);
        assert!(row.request_blob_hash.is_some());
    }
    Ok(())
}

#[tokio::test]
async fn a_send_given_up_on_is_recorded_once() -> TestResult {
    let silent = server(None, true).await?;
    let store = WorkspaceStore::open_in_memory()?;
    let options = ReplayOptions {
        timeout: Some(Duration::from_millis(300)),
        ..ReplayOptions::default()
    };
    let url = format!("http://{silent}/a");
    let sent = replay_with_options(&request(url), &scope(), &store, options).await;
    assert!(sent.is_err(), "{sent:?}");
    failed(&only_row(&store)?, "given up");
    Ok(())
}

#[tokio::test]
async fn each_hop_of_a_redirect_chain_has_one_row() -> TestResult {
    let gone = closed().await?;
    let first = server(
        Some(format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{gone}/b\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )),
        false,
    )
    .await?;
    let store = WorkspaceStore::open_in_memory()?;
    let req = request(format!("http://{first}/a"));
    let chain = replay_following_redirects(
        ReplayInput::Framed(&req),
        &scope(),
        &store,
        ReplayOptions::default(),
        RedirectMode::Always,
        5,
    )
    .await?;
    assert!(chain.error.is_some());
    let mut rows = store.list_traffic(10)?;
    rows.sort_by_key(|row| row.id);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].state, TrafficState::Complete);
    assert_eq!(rows[1].state, TrafficState::Failed);
    Ok(())
}

#[tokio::test]
async fn raw_and_group_sends_are_recorded_too() -> TestResult {
    let gone = closed().await?;
    let url = format!("http://{gone}/a");
    let store = WorkspaceStore::open_in_memory()?;
    let raw =
        format!("POST /a HTTP/1.1\r\nHost: {gone}\r\nX-Probe: 1\r\nContent-Length: 3\r\n\r\na=1");
    let chain = replay_following_redirects(
        ReplayInput::Verbatim {
            url: &url,
            raw: raw.as_bytes(),
        },
        &scope(),
        &store,
        ReplayOptions::default(),
        RedirectMode::Never,
        0,
    )
    .await;
    assert!(chain.is_err());
    failed(&only_row(&store)?, "connect failed");

    let store = WorkspaceStore::open_in_memory()?;
    let group = [GroupRequest {
        request: request(url),
        redirect: RedirectMode::Never,
        redirect_cookies: false,
    }];
    send_group(
        &group,
        GroupSendMode::SingleConnection,
        &scope(),
        &store,
        ReplayOptions::default(),
    )
    .await;
    failed(&only_row(&store)?, "connect failed");
    Ok(())
}

#[tokio::test]
async fn a_refused_send_leaves_no_row_and_no_secret_is_stored() -> TestResult {
    let gone = closed().await?;
    let store = WorkspaceStore::open_in_memory()?;
    let outside = request("http://outside.example/a".into());
    let sent = replay_with_options(&outside, &scope(), &store, ReplayOptions::default()).await;
    assert!(sent.is_err());
    assert!(store.list_traffic(10)?.is_empty());

    let broker = protect::AgentVaultBroker::ephemeral();
    let bundle =
        protect::AccessBundle::for_http(vec![gone.to_string()], vec!["POST".into()], vec![]);
    broker.put_secret("operator", "env", "", "key", "s3cr3t-value-123", bundle)?;
    let mut req = request(format!("http://{gone}/a"));
    req.headers
        .push("Authorization", "Bearer {{vault:env/key}}");
    let options = ReplayOptions {
        vault_broker: Some(&broker),
        ..ReplayOptions::default()
    };
    let sent = replay_with_options(&req, &scope(), &store, options).await;
    assert!(sent.is_err());
    let row = only_row(&store)?;
    assert!(row.request_headers_json.contains("{{vault:"), "{row:?}");
    assert!(!row.request_headers_json.contains("s3cr3t-value-123"));
    Ok(())
}
