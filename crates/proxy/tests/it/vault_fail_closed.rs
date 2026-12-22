//! A response that cannot be decoded cannot be searched for the secret that was sent with its
//! request, so none of its bytes are kept or passed on.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use policy::ScopePolicy;
use protect::{AccessBundle, AgentVaultBroker};
use proxy::authz::{AuthzConfig, AuthzVerdict, classify};
use proxy::race::run_last_byte_race;
use proxy::replay::{RedirectMode, ReplayInput, replay_following_redirects};
use proxy::{
    ProxyConfig, ReplayOptions, ReplayRequest, diff_role_replay, redact_response_with_vault,
    replay_with_options, start_proxy_with_vault,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET: &str = "failClosedKey7Qm2Lx";

/// Claims gzip and sends bytes that are not, with the request's `X-Key` among them.
async fn broken_gzip_server() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            let _ = sock.read(&mut buf).await;
            let body = format!("not gzip: {SECRET}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Ok(addr)
}

struct Env {
    policy: ScopePolicy,
    store: WorkspaceStore,
    blobs: BlobStore,
    broker: AgentVaultBroker,
    dir: std::path::PathBuf,
}

impl Env {
    fn new(addr: SocketAddr, name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-closed-{name}-{}", std::process::id()));
        let broker = AgentVaultBroker::ephemeral();
        broker.put_secret(
            "operator",
            "env",
            "",
            "key",
            SECRET,
            AccessBundle::for_http(vec![addr.to_string()], vec!["GET".into()], vec![]),
        )?;
        Ok(Self {
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            store: WorkspaceStore::open_in_memory()?,
            blobs: BlobStore::open(dir.join("blobs"))?,
            broker,
            dir,
        })
    }

    /// The one recorded exchange says why its body is gone and holds only the placeholder.
    fn assert_withheld(&self) -> TestResult {
        let record = self
            .store
            .list_traffic(1)?
            .pop()
            .ok_or("nothing recorded")?;
        assert!(
            record.state_reason.contains("withheld"),
            "{}",
            record.state_reason
        );
        let hash = record.response_blob_hash.ok_or("no response body")?;
        let body = String::from_utf8(self.blobs.get(&hash)?)?;
        assert!(body.starts_with("[REDACTED"), "{body}");
        assert!(!body.contains(SECRET));
        Ok(())
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn an_undecodable_replay_response_is_replaced_by_a_placeholder() -> TestResult {
    let addr = broken_gzip_server().await?;
    let env = Env::new(addr, "replay")?;
    let mut headers = HeaderList::new();
    headers.push("X-Key", "{{vault:env/key}}");

    let response = replay_with_options(
        &ReplayRequest {
            method: "GET".into(),
            url: format!("http://{addr}/"),
            headers,
            body: Vec::new(),
        },
        &env.policy,
        &env.store,
        ReplayOptions {
            blobs: Some(&env.blobs),
            vault_broker: Some(&env.broker),
            ..ReplayOptions::default()
        },
    )
    .await?;

    assert!(!response.body_utf8.contains(SECRET));
    assert!(!String::from_utf8_lossy(&response.body).contains(SECRET));
    env.assert_withheld()
}

#[tokio::test]
async fn an_undecodable_proxied_response_reaches_neither_client_nor_history() -> TestResult {
    let addr = broken_gzip_server().await?;
    let env = Env::new(addr, "proxy")?;
    let running = start_proxy_with_vault(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        env.policy.clone(),
        env.store.clone(),
        env.blobs.clone(),
        EventBus::new(),
        "vault-closed",
        Some(env.broker.clone()),
    )
    .await?;

    let mut client = TcpStream::connect(running.addr).await?;
    client
        .write_all(
            format!(
                "GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nX-Key: {{{{vault:env/key}}}}\r\n\
                 Connection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await?;
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.contains("[REDACTED"), "{answer}");
    assert!(!answer.contains(SECRET), "{answer}");
    env.assert_withheld()
}

fn gzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    enc.finish()
}

fn zlib(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    enc.finish()
}

fn raw_deflate(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    enc.finish()
}

/// `data` (under 64 KiB) as a brotli stream of one uncompressed block.
fn brotli(data: &[u8]) -> Vec<u8> {
    let len = data.len() - 1;
    // WBITS 22, then a meta-block of MLEN bytes stored as they are, then the empty last one.
    let header = 0b1011_u32 | (u32::try_from(len).unwrap_or(0) << 7) | (1 << 23);
    let mut out = header.to_le_bytes()[..3].to_vec();
    out.extend_from_slice(data);
    out.push(3);
    out
}

fn scrubbed(encoding: &str, body: &[u8]) -> (Option<String>, Vec<u8>) {
    let redactor =
        protect::ResponseRedactor::from_secrets(vec![Zeroizing::new(SECRET.to_string())]);
    let mut headers = HeaderList::new();
    headers.push("Content-Encoding", encoding);
    let mut bytes = body.to_vec();
    let withheld = redact_response_with_vault(&redactor, &mut headers, &mut bytes);
    (withheld, bytes)
}

fn holds_secret(bytes: &[u8]) -> bool {
    bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes())
}

#[test]
fn a_secret_in_a_later_gzip_member_is_scrubbed() -> TestResult {
    let mut body = gzip(b"harmless ")?;
    body.extend(gzip(format!("echo {SECRET}").as_bytes())?);
    let (withheld, kept) = scrubbed("gzip", &body);
    assert!(withheld.is_none(), "{withheld:?}");
    let text = String::from_utf8(kept)?;
    assert!(
        text.starts_with("harmless ") && !text.contains(SECRET),
        "{text:?}"
    );
    Ok(())
}

#[test]
fn bytes_the_decoder_did_not_read_withhold_the_body() -> TestResult {
    let harmless = b"harmless".as_slice();
    for (encoding, mut body) in [
        ("gzip", gzip(harmless)?),
        ("deflate", zlib(harmless)?),
        ("deflate", raw_deflate(harmless)?),
        ("br", brotli(harmless)),
    ] {
        let (withheld, kept) = scrubbed(encoding, &body);
        assert!(withheld.is_none(), "{encoding}: {withheld:?}");
        assert_eq!(kept, body, "{encoding}");
        body.extend_from_slice(SECRET.as_bytes());
        let (withheld, kept) = scrubbed(encoding, &body);
        assert!(withheld.is_some(), "{encoding}");
        assert!(!holds_secret(&kept), "{encoding}");
        // Further than any read-ahead of the decoder.
        let at = body.len() - SECRET.len();
        body.splice(at..at, vec![b' '; 16 * 1024]);
        let (withheld, kept) = scrubbed(encoding, &body);
        assert!(withheld.is_some(), "{encoding}, far behind");
        assert!(!holds_secret(&kept), "{encoding}, far behind");
    }
    Ok(())
}

/// HEAD, 204, 304 and empty redirects often name an encoding for the body they do not send.
#[test]
fn an_empty_body_is_passed_on_empty_whatever_its_encoding() {
    for encoding in ["gzip", "br", "deflate", "zstd", "gzip, br"] {
        let (withheld, kept) = scrubbed(encoding, b"");
        assert!(withheld.is_none(), "{encoding}: {withheld:?}");
        assert!(kept.is_empty(), "{encoding}");
    }
}

#[test]
fn stacked_and_unknown_encodings_withhold_the_body() -> TestResult {
    let plain = format!("echo {SECRET}");
    for (encoding, body) in [
        ("gzip, gzip", gzip(&gzip(plain.as_bytes())?)?),
        ("zstd", plain.clone().into_bytes()),
        ("x-custom", plain.clone().into_bytes()),
    ] {
        let (withheld, kept) = scrubbed(encoding, &body);
        assert!(withheld.is_some(), "{encoding}");
        assert!(!holds_secret(&kept), "{encoding}");
    }
    Ok(())
}

#[tokio::test]
async fn a_handle_no_vault_fills_in_never_reaches_the_server() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    let env = Env::new(addr, "unresolved")?;
    let mut headers = HeaderList::new();
    headers.push("Authorization", "{{vault:role/user_a}}");
    let request = ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}/"),
        headers,
        body: Vec::new(),
    };
    for broker in [None, Some(&env.broker)] {
        let sent = replay_with_options(
            &request,
            &env.policy,
            &env.store,
            ReplayOptions {
                vault_broker: broker,
                ..ReplayOptions::default()
            },
        )
        .await;
        let err = sent.err().ok_or("it was sent")?.to_string();
        assert!(
            err.contains("vault") && err.contains("nothing was sent"),
            "{err}"
        );
    }
    let raw = format!("GET / HTTP/1.1\r\nHost: {addr}\r\nX-Key: {{{{vault:env/key}}}}\r\n\r\n");
    let verbatim = replay_following_redirects(
        ReplayInput::Verbatim {
            url: &format!("http://{addr}/"),
            raw: raw.as_bytes(),
        },
        &env.policy,
        &env.store,
        ReplayOptions::default(),
        RedirectMode::Never,
        0,
    )
    .await;
    assert!(verbatim.is_err());
    let race = run_last_byte_race(
        &[request.clone(), request],
        &env.policy,
        &env.store,
        None,
        None,
        None,
        std::time::Duration::from_secs(2),
    )
    .await;
    assert!(race.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn two_withheld_bodies_are_not_evidence_of_a_bypass() -> TestResult {
    let addr = broken_gzip_server().await?;
    let env = Env::new(addr, "compare")?;
    let request = ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}/"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let diff = diff_role_replay(
        &request,
        "user_b",
        Some(("X-Key", "{{vault:env/key}}")),
        "user_a",
        Some(("X-Key", "{{vault:env/key}}")),
        &env.policy,
        &env.store,
        ReplayOptions {
            blobs: Some(&env.blobs),
            vault_broker: Some(&env.broker),
            ..ReplayOptions::default()
        },
    )
    .await?;
    assert!(!diff.potential_auth_bypass, "{diff:?}");
    let shown = serde_json::to_string(&diff)?;
    assert!(shown.contains("withheld"), "{shown}");

    let record = env.store.list_traffic(1)?.pop().ok_or("nothing recorded")?;
    let placeholder = env
        .blobs
        .get(&record.response_blob_hash.ok_or("no body")?)?;
    let (verdict, similarity) = classify(
        200,
        &placeholder,
        200,
        &HeaderList::new(),
        &placeholder,
        &AuthzConfig::default(),
    );
    assert_eq!(verdict, AuthzVerdict::Uncertain);
    assert!(similarity < 0.01, "{similarity}");
    Ok(())
}
