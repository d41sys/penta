//! Every CLI command that sends leaves through the workspace's saved upstream rule.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use std::process::Stdio;

use domain::{WorkspaceLayout, WorkspaceStore};
use proxy::{
    LISTENER_SETTINGS_KEY, ListenerSettings, SecretChanges, Upstream, UpstreamKind,
    UpstreamRuleSetting,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;

type TestResult = Result<(), Box<dyn Error>>;

/// A fake upstream proxy, and an origin no connection may reach directly.
struct Chain {
    origin: std::net::TcpListener,
    proxy_port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Chain {
    /// The proxy answers every request with `ok` and refuses a tunnel.
    async fn new() -> Result<Self, Box<dyn Error>> {
        let origin = std::net::TcpListener::bind("127.0.0.1:0")?;
        origin.set_nonblocking(true)?;
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_port = proxy.local_addr()?.port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = proxy.accept().await {
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let mut got = Vec::new();
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&got);
                    let line = head.lines().next().unwrap_or_default().to_string();
                    let answer: &[u8] = if line.starts_with("CONNECT ") {
                        b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
                    };
                    if let Ok(mut log) = log.lock() {
                        log.push(line);
                    }
                    let _ = sock.write_all(answer).await;
                });
            }
        });
        Ok(Self {
            origin,
            proxy_port,
            seen,
        })
    }

    fn origin_addr(&self) -> Result<SocketAddr, Box<dyn Error>> {
        Ok(self.origin.local_addr()?)
    }

    /// Save a `*` rule through the proxy, as Settings does.
    fn save(&self, store: &WorkspaceStore) -> Result<Upstream, Box<dyn Error>> {
        let settings = ListenerSettings {
            upstream_rules: vec![UpstreamRuleSetting {
                id: "all".to_string(),
                enabled: true,
                destination: "*".to_string(),
                kind: UpstreamKind::Http,
                proxy_host: "127.0.0.1".to_string(),
                proxy_port: self.proxy_port,
                username: String::new(),
                proxy_ca: String::new(),
            }],
            ..ListenerSettings::default()
        };
        Ok(settings.save(store, SecretChanges::default())?)
    }

    /// The proxy saw a request starting with `first_line`, and the origin saw no connection.
    fn carried(&self, first_line: &str) -> TestResult {
        let seen = self.seen.lock().map_err(|_| "poisoned")?;
        assert!(
            seen.iter().any(|line| line.starts_with(first_line)),
            "{first_line}: {seen:?}"
        );
        assert!(
            matches!(&self.origin.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the origin got a direct connection"
        );
        Ok(())
    }
}

/// `penta-cli` with the Penta folder of this process, which saves the rules: they were given here.
fn penta(args: &[&str]) -> Command {
    let mut command = Command::from(crate::cli());
    command.envs(os::penta_home().map(|home| ("PENTA_HOME", home)));
    command.args(args).kill_on_drop(true);
    command
}

async fn init(label: &str) -> Result<(String, WorkspaceStore), Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("penta-upstream-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.to_string_lossy().into_owned();
    let out = penta(&["init", &ws, "--scope", "127.0.0.1"])
        .output()
        .await?;
    assert!(out.status.success(), "{out:?}");
    let store = WorkspaceStore::open(&WorkspaceLayout::from_root(&dir).db_file)?;
    Ok((ws, store))
}

#[tokio::test]
async fn replay_race_and_cbom_tls_take_the_saved_rule() -> TestResult {
    let chain = Chain::new().await?;
    let (ws, store) = init("send").await?;
    chain.save(&store)?;
    let origin = chain.origin_addr()?;

    let url = format!("http://{origin}/replay");
    let out = penta(&["replay", "--workspace", &ws, "--url", &url])
        .output()
        .await?;
    assert!(out.status.success(), "{out:?}");
    chain.carried(&format!("GET {url} "))?;

    let url = format!("http://{origin}/race");
    let out = penta(&[
        "workflow",
        "race",
        "--workspace",
        &ws,
        "--url",
        &url,
        "--count",
        "2",
    ])
    .output()
    .await?;
    assert!(out.status.success(), "{out:?}");
    chain.carried(&format!("POST {url} "))?;

    let port = origin.port().to_string();
    let out = penta(&[
        "workflow",
        "cbom-tls",
        "--workspace",
        &ws,
        "--host",
        "127.0.0.1",
        "--port",
        &port,
    ])
    .output()
    .await?;
    assert!(!out.status.success(), "the fake proxy refuses the tunnel");
    chain.carried(&format!("CONNECT {origin} "))
}

#[tokio::test]
async fn the_proxy_command_takes_the_saved_rule() -> TestResult {
    let chain = Chain::new().await?;
    let (ws, store) = init("proxy").await?;
    chain.save(&store)?;
    let mut child = penta(&["proxy", "--workspace", &ws, "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()?;
    let mut lines = BufReader::new(child.stdout.take().ok_or("no stdout")?).lines();
    let line = lines.next_line().await?.ok_or("the proxy did not start")?;
    let address = line.rsplit("http://").next().ok_or("no address")?;
    let origin = chain.origin_addr()?;
    let url = format!("http://{origin}/listener");
    let mut client = tokio::net::TcpStream::connect(address).await?;
    client
        .write_all(
            format!("GET {url} HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await?;
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await?;
    chain.carried(&format!("GET {url} "))
}

#[tokio::test]
async fn unreadable_settings_stop_a_command_with_an_error() -> TestResult {
    let chain = Chain::new().await?;
    let (ws, store) = init("unreadable").await?;
    store.set_kv(LISTENER_SETTINGS_KEY, "{", 1)?;
    let url = format!("http://{}/", chain.origin_addr()?);
    for args in [
        vec!["proxy", "--workspace", &ws, "--listen", "127.0.0.1:0"],
        vec!["replay", "--workspace", &ws, "--url", &url],
    ] {
        let run = penta(&args).output();
        let out = tokio::time::timeout(std::time::Duration::from_secs(30), run).await??;
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?}");
        assert!(err.contains("listener settings are unreadable"), "{err}");
    }
    assert!(chain.seen.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(chain.origin.accept().is_err());
    Ok(())
}
