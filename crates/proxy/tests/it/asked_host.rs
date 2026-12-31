//! A request can be sent to one host and ask for another in its `Host` line. The proxy judges
//! both: the denylist, asset rules and scope apply to the host asked for as well.

use std::error::Error;
use std::net::SocketAddr;

use domain::{BlobStore, EventBus, TrafficRecord, WorkspaceStore};
use policy::{AssetInterceptAction, AssetInterceptRule, AssetMatchKind, ScopePolicy};
use protect::{AccessBundle, AgentVaultBroker, SecretVault};
use proxy::{
    ProxyConfig, ProxyPipelineControls, ProxyStartOptions, RewriteAction, RewriteMatcher,
    RewritePhase, RewriteRule, RunningProxy, start_proxy_with_options,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

type TestResult = Result<(), Box<dyn Error>>;

/// An HTTP server that answers for any host, and the request heads it saw.
async fn server() -> Result<(SocketAddr, UnboundedReceiver<String>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (seen, heads) = unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0_u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let _ = seen.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    Ok((addr, heads))
}

struct Lab {
    proxy: RunningProxy,
    store: WorkspaceStore,
    _dir: tempfile::TempDir,
    addr: SocketAddr,
    heads: UnboundedReceiver<String>,
}

impl Lab {
    /// A proxy whose scope holds the hosts of `allow` and never `denied.example` or
    /// `port.example:8443`; an asset rule blocks `blocked.example`. `{addr}` in `allow` is the server's address.
    async fn start(
        tag: &str,
        allow: &[&str],
        passthrough: bool,
        options: ProxyStartOptions,
    ) -> Result<Self, Box<dyn Error>> {
        let pipeline = options.pipeline.clone();
        let (addr, heads) = server().await?;
        let allow = allow
            .iter()
            .map(|host| host.replace("{addr}", &addr.to_string()))
            .collect();
        let dir = tempfile::Builder::new().prefix(tag).tempdir()?;
        let store = WorkspaceStore::open_in_memory()?;
        let block = AssetInterceptRule {
            id: "block".to_string(),
            name: "Block".to_string(),
            enabled: true,
            match_kind: AssetMatchKind::Host,
            pattern: "blocked.example".to_string(),
            action: AssetInterceptAction::Block,
        };
        let pipeline = pipeline.with_intercept_rules(vec![block]);
        let proxy = start_proxy_with_options(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                ..ProxyConfig::default()
            },
            ScopePolicy::new(
                allow,
                vec![
                    "denied.example".to_string(),
                    "port.example:8443".to_string(),
                ],
                true,
            )
            .for_operator(),
            store.clone(),
            BlobStore::open(dir.path().join("blobs"))?,
            EventBus::new(),
            tag,
            options
                .with_passthrough_out_of_scope(passthrough)
                .with_pipeline(pipeline),
        )
        .await?;
        Ok(Self {
            proxy,
            store,
            _dir: dir,
            addr,
            heads,
        })
    }

    /// The answer to a request for `path` sent to the server with `lines` after its first line.
    async fn send(&self, path: &str, lines: &str) -> Result<String, std::io::Error> {
        let mut client = TcpStream::connect(self.proxy.addr).await?;
        let head = format!("GET http://{}{path} HTTP/1.1\r\n{lines}\r\n", self.addr);
        client.write_all(head.as_bytes()).await?;
        let mut answer = String::new();
        client.read_to_string(&mut answer).await?;
        Ok(answer)
    }

    fn row(&self, path: &str) -> Result<Option<TrafficRecord>, Box<dyn Error>> {
        Ok(self
            .store
            .list_traffic(50)?
            .into_iter()
            .find(|row| row.path == path))
    }
}

/// The header line of a client that gives the key of `proxy`'s vault.
pub(crate) fn key_line(proxy: &RunningProxy) -> String {
    let url = proxy.vault_url();
    let pair = url
        .trim_start_matches("http://")
        .split('@')
        .next()
        .unwrap_or_default();
    format!(
        "Proxy-Authorization: Basic {}\r\n",
        proxy::encode_body_b64(pair.as_bytes())
    )
}

const CLOSE: &str = "Connection: close\r\n";
const UPGRADE: &str = "Connection: Upgrade, close\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

/// With the server in scope, and outside it and passed through; for a page and a WebSocket.
#[tokio::test]
async fn a_denied_or_blocked_host_is_refused_on_every_path() -> TestResult {
    for (allow, passthrough) in [
        (&["{addr}", "also.example"][..], false),
        (&["{addr}", "also.example"], true),
        (&["elsewhere.example"], true),
    ] {
        let mut lab =
            Lab::start("refused", allow, passthrough, ProxyStartOptions::default()).await?;
        let own = lab.addr.to_string();
        for kind in [CLOSE, UPGRADE] {
            for host in [
                "denied.example".to_string(),
                "DENIED.example.:8080".to_string(),
                "port.example:8443".to_string(),
                "blocked.example".to_string(),
            ] {
                let answer = lab.send("/x", &format!("Host: {host}\r\n{kind}")).await?;
                assert!(answer.starts_with("HTTP/1.1 403"), "{host}: {answer}");
            }
            // A server may take either of two lines.
            let two = format!("Host: {own}\r\nHost: denied.example\r\n{kind}");
            let answer = lab.send("/x", &two).await?;
            assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
            let answer = lab
                .send("/x", &format!("Host: denied.example/a\r\n{kind}"))
                .await?;
            assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        }
        assert!(lab.heads.try_recv().is_err(), "nothing reached the server");
        assert!(lab.store.list_traffic(9)?.is_empty());

        for host in [own.as_str(), "127.0.0.1", "also.example"] {
            let answer = lab.send("/x", &format!("Host: {host}\r\n{CLOSE}")).await?;
            assert!(answer.starts_with("HTTP/1.1 200"), "{host}: {answer}");
            let head = lab.heads.recv().await.ok_or("no request")?;
            assert!(
                head.to_lowercase().contains(&format!("host: {host}\r\n")),
                "{head}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_host_outside_scope_is_treated_as_if_it_were_connected_to() -> TestResult {
    let other = |kind: &str| format!("Host: other.example\r\n{kind}");
    // Without pass-through it is refused.
    let mut lab = Lab::start("scope", &["{addr}"], false, ProxyStartOptions::default()).await?;
    for kind in [CLOSE, UPGRADE] {
        let answer = lab.send("/x", &other(kind)).await?;
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
        assert!(answer.contains("other.example"), "{answer}");
    }
    assert!(lab.heads.try_recv().is_err(), "nothing reached the server");

    // With it, it goes through unrecorded.
    let lab = Lab::start("scope", &["{addr}"], true, ProxyStartOptions::default()).await?;
    for (path, kind) in [("/page", CLOSE), ("/socket", UPGRADE)] {
        let answer = lab.send(path, &other(kind)).await?;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(lab.row(path)?.is_none(), "{path} was recorded");
        let path = format!("{path}-own");
        lab.send(&path, &format!("Host: {}\r\n{kind}", lab.addr))
            .await?;
        assert!(lab.row(&path)?.is_some(), "{path} was not recorded");
    }
    Ok(())
}

/// A response too large to be read whole takes its own way through; scope decides there too.
#[tokio::test]
async fn an_out_of_scope_host_is_passed_through_untouched_whatever_the_size() -> TestResult {
    const HUGE: usize = 33 * 1024 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let _ = socket.read(&mut [0; 4096]).await;
            let head = format!("HTTP/1.1 201 Created\r\nContent-Length: {HUGE}\r\n\r\n");
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(&vec![b'a'; HUGE]).await;
        }
    });
    let lab = Lab::start(
        "huge",
        &[&addr.to_string()],
        true,
        ProxyStartOptions::default(),
    )
    .await?;
    lab.proxy
        .rewrite
        .upsert_rule(mark(RewritePhase::Response, false, "rewritten"))?;
    for (host, touched) in [("other.example", false), (&*addr.to_string(), true)] {
        let mut client = TcpStream::connect(lab.proxy.addr).await?;
        let head = format!("GET http://{addr}/{host} HTTP/1.1\r\nHost: {host}\r\n{CLOSE}\r\n");
        client.write_all(head.as_bytes()).await?;
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await?;
        assert!(answer.len() > HUGE, "{}", answer.len());
        let head = String::from_utf8_lossy(&answer[..512]);
        assert_eq!(head.contains("rewritten"), touched, "{head}");
        assert_eq!(lab.row(&format!("/{host}"))?.is_some(), touched);
    }
    Ok(())
}

/// Sets a header to `value` in every message of `phase`.
fn mark(phase: RewritePhase, in_scope_only: bool, value: &str) -> RewriteRule {
    RewriteRule {
        id: format!("{phase:?}-{value}"),
        name: "mark".to_string(),
        enabled: true,
        priority: 1,
        phase,
        matcher: RewriteMatcher {
            in_scope_only,
            ..RewriteMatcher::default()
        },
        actions: vec![RewriteAction::SetHeader {
            name: format!("X-{value}"),
            value: value.to_string(),
        }],
    }
}

#[tokio::test]
async fn what_passes_through_is_neither_changed_nor_held() -> TestResult {
    let allow = ["{addr}", "also.example"];
    let mut lab = Lab::start("untouched", &allow, true, ProxyStartOptions::default()).await?;
    for rule in [
        mark(RewritePhase::Request, false, "every"),
        mark(RewritePhase::Request, true, "scoped"),
        mark(RewritePhase::Response, false, "answer"),
    ] {
        lab.proxy.rewrite.upsert_rule(rule)?;
    }
    for (host, marked) in [("also.example", true), ("other.example", false)] {
        let answer = lab.send("/x", &format!("Host: {host}\r\n{CLOSE}")).await?;
        assert_eq!(answer.contains("answer"), marked, "{host}: {answer}");
        let head = lab.heads.recv().await.ok_or("no request")?;
        assert_eq!(head.contains("every"), marked, "{host}: {head}");
        assert_eq!(head.contains("scoped"), marked, "{host}: {head}");
    }
    // Held requests would wait here without end.
    lab.proxy.intercept.set_enabled(true);
    lab.proxy
        .intercept
        .set_phase_enabled(proxy::InterceptPhase::Response, true);
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        lab.send("/x", &format!("Host: other.example\r\n{CLOSE}")),
    )
    .await??;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    Ok(())
}

#[tokio::test]
async fn saved_cookies_and_identity_stay_with_their_host() -> TestResult {
    let jar = proxy::SessionJarStore::new();
    let cookie = domain::HeaderList::from_iter([("Set-Cookie", "sid=mine; Path=/")]);
    assert_eq!(jar.ingest_set_cookie_headers("127.0.0.1", &cookie, 0), 1);
    let pipeline = ProxyPipelineControls::default().with_saved_session_jar(jar.into());
    let options = ProxyStartOptions::default().with_pipeline(pipeline);
    let mut lab = Lab::start("jar", &["{addr}", "also.example"], true, options).await?;
    let own = lab.addr.to_string();
    for (host, sent) in [
        (own.as_str(), true),
        ("also.example", false),
        ("other.example", false),
    ] {
        lab.send("/x", &format!("Host: {host}\r\n{CLOSE}")).await?;
        let head = lab.heads.recv().await.ok_or("no request")?;
        assert_eq!(head.contains("sid=mine"), sent, "{host}: {head}");
    }
    Ok(())
}

#[tokio::test]
async fn a_rule_that_changes_the_host_does_not_get_round_the_check() -> TestResult {
    let mut lab = Lab::start("rule", &["{addr}"], true, ProxyStartOptions::default()).await?;
    let own = format!("Host: {}\r\n{CLOSE}", lab.addr);
    let scoped = mark(RewritePhase::Response, true, "scoped");
    lab.proxy.rewrite.upsert_rule(scoped)?;
    assert!(lab.send("/own", &own).await?.contains("scoped"));
    lab.heads.recv().await.ok_or("no request")?;
    for (host, answered) in [
        ("denied.example", "HTTP/1.1 403"),
        ("other.example", "HTTP/1.1 200"),
    ] {
        lab.proxy.rewrite.upsert_rule(RewriteRule {
            id: "r".to_string(),
            name: "host".to_string(),
            enabled: true,
            priority: 1,
            phase: RewritePhase::Request,
            matcher: RewriteMatcher::default(),
            actions: vec![RewriteAction::SetHeader {
                name: "Host".to_string(),
                value: host.to_string(),
            }],
        })?;
        let answer = lab.send("/x", &own).await?;
        assert!(answer.starts_with(answered), "{host}: {answer}");
        assert!(!answer.contains("scoped"), "{host}: {answer}");
        assert!(lab.row("/x")?.is_none(), "{host} was recorded");
    }
    let head = lab.heads.recv().await.ok_or("no request")?;
    assert!(head.contains("other.example"), "{head}");
    assert!(lab.heads.try_recv().is_err(), "the denied one was sent");
    Ok(())
}

#[tokio::test]
async fn a_vault_secret_goes_only_to_the_host_it_was_asked_for() -> TestResult {
    let mut vault = SecretVault::generate_ephemeral();
    vault.put_secret(
        "e",
        "api",
        "key",
        "s3cretvalue",
        AccessBundle::for_http(
            vec!["127.0.0.1".to_string()],
            vec!["GET".to_string()],
            vec!["/".to_string()],
        ),
    )?;
    let options = ProxyStartOptions::default().with_vault(AgentVaultBroker::new(vault));
    let mut lab = Lab::start("vault", &["{addr}", "also.example"], false, options).await?;
    let own = lab.addr.to_string();
    let key = key_line(&lab.proxy);
    let keyed =
        |host: &str| format!("Host: {host}\r\n{key}X-Key: {{{{vault:e/api/key}}}}\r\n{CLOSE}");

    let answer = lab.send("/x", &keyed("also.example")).await?;
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("vault"), "{answer}");
    assert!(lab.heads.try_recv().is_err(), "nothing reached the server");

    lab.send("/x", &keyed(&own)).await?;
    let head = lab.heads.recv().await.ok_or("no request")?;
    assert!(head.contains("s3cretvalue"), "{head}");
    // Without a handle there is nothing to keep back.
    let answer = lab
        .send("/x", &format!("Host: also.example\r\n{CLOSE}"))
        .await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    Ok(())
}

/// A browser's cookies are what the target set: one that names a secret is never filled in.
#[tokio::test]
async fn a_cookie_naming_a_secret_leaves_the_proxy_without_it() -> TestResult {
    let mut vault = SecretVault::generate_ephemeral();
    vault.put_secret(
        "env",
        "api",
        "key",
        "s3cr3t-token",
        AccessBundle::for_http(
            vec!["127.0.0.1".to_string()],
            vec!["GET".to_string()],
            vec!["/".to_string()],
        ),
    )?;
    let mut lab = Lab::start(
        "cookie",
        &["{addr}"],
        false,
        ProxyStartOptions::default().with_vault(AgentVaultBroker::new(vault)),
    )
    .await?;
    let lines = format!(
        "Host: {}\r\nCookie: a={{{{vault:env/api/key}}}}; b=1\r\n{CLOSE}",
        lab.addr
    );
    let answer = lab.send("/a", &lines).await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let head = lab.heads.recv().await.ok_or("no request")?;
    assert!(
        head.to_ascii_lowercase().contains("cookie: b=1\r\n"),
        "{head}"
    );
    assert!(!head.contains("s3cr3t-token"), "{head}");

    // An upgrade neither sends nor records it: its row can be sent again with the vault.
    let upgrade = format!(
        "Host: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: a={{{{vault:env/api/key}}}}; b=1\r\n",
        lab.addr
    );
    lab.send("/ws", &upgrade).await?;
    let head = lab.heads.recv().await.ok_or("no upgrade")?;
    assert!(
        head.to_ascii_lowercase().contains("cookie: b=1\r\n"),
        "{head}"
    );
    for path in ["/a", "/ws"] {
        let row = lab.row(path)?.ok_or("no row")?;
        assert!(row.request_headers_json.contains("b=1"), "{path}: {row:?}");
        assert!(
            !row.request_headers_json.contains("vault:"),
            "{path}: {row:?}"
        );
    }
    Ok(())
}

/// A handle the person puts into the cookie by a match-and-replace rule is still filled.
#[tokio::test]
async fn a_rule_of_your_own_still_names_a_secret_in_a_cookie() -> TestResult {
    let mut vault = SecretVault::generate_ephemeral();
    vault.put_secret(
        "env",
        "api",
        "key",
        "s3cr3t-token",
        AccessBundle::for_http(
            vec!["127.0.0.1".to_string()],
            vec!["GET".to_string()],
            vec!["/".to_string()],
        ),
    )?;
    let mut lab = Lab::start(
        "rule",
        &["{addr}"],
        false,
        ProxyStartOptions::default().with_vault(AgentVaultBroker::new(vault)),
    )
    .await?;
    let mut rule = mark(RewritePhase::Request, false, "own");
    rule.actions = vec![RewriteAction::SetHeader {
        name: "Cookie".to_string(),
        value: "s={{vault:env/api/key}}".to_string(),
    }];
    lab.proxy.rewrite.upsert_rule(rule)?;
    let lines = format!("Host: {}\r\nCookie: b=1\r\n{CLOSE}", lab.addr);
    let answer = lab.send("/a", &lines).await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let head = lab.heads.recv().await.ok_or("no request")?;
    assert!(head.contains("s=s3cr3t-token"), "{head}");
    Ok(())
}

/// A vault with one secret for the lab's server, any path, GET and POST.
fn one_secret() -> Result<ProxyStartOptions, Box<dyn Error>> {
    let mut vault = SecretVault::generate_ephemeral();
    vault.put_secret(
        "env",
        "api",
        "key",
        "s3cr3t-token",
        AccessBundle::for_http(
            vec!["127.0.0.1".to_string()],
            vec!["GET".to_string(), "POST".to_string()],
            vec!["/".to_string()],
        ),
    )?;
    Ok(ProxyStartOptions::default().with_vault(AgentVaultBroker::new(vault)))
}

/// A page writes requests as freely as a client does; only the key tells them apart.
#[tokio::test]
async fn only_a_client_with_the_key_names_a_secret() -> TestResult {
    const HANDLE: &str = "{{vault:env/api/key}}";
    let mut lab = Lab::start("key", &["{addr}"], false, one_secret()?).await?;
    let own = lab.addr.to_string();
    let key = key_line(&lab.proxy);
    let length = HANDLE.len();
    let written = [
        ("/url?k={{vault:env/api/key}}", format!("{CLOSE}\r\n")),
        ("/header", format!("X-Key: {HANDLE}\r\n{CLOSE}\r\n")),
        (
            "/body",
            format!("Content-Length: {length}\r\n{CLOSE}\r\n{HANDLE}"),
        ),
    ];
    let wrong = "Proxy-Authorization: Basic cGVudGE6MDAwMA==\r\n";
    for (path, rest) in &written {
        for no_key in ["", wrong] {
            let answer = lab
                .send(path, &format!("Host: {own}\r\n{no_key}{rest}"))
                .await?;
            assert!(answer.starts_with("HTTP/1.1 403"), "{path}: {answer}");
            assert!(answer.contains("proxy --vault"), "{path}: {answer}");
        }
    }
    assert!(lab.heads.try_recv().is_err(), "nothing reached the server");

    for (path, rest) in &written {
        let answer = lab
            .send(path, &format!("Host: {own}\r\n{key}{rest}"))
            .await?;
        assert!(answer.starts_with("HTTP/1.1 200"), "{path}: {answer}");
        let head = lab.heads.recv().await.ok_or("no request")?;
        assert!(head.contains("s3cr3t-token"), "{path}: {head}");
        // The key is for the proxy alone.
        let lower = head.to_ascii_lowercase();
        assert!(!lower.contains("proxy-authorization"), "{path}: {head}");
    }
    for row in lab.store.list_traffic(9)? {
        let headers = row.request_headers_json.to_ascii_lowercase();
        assert!(!headers.contains("proxy-authorization"), "{headers}");
    }
    Ok(())
}

/// Turns what a request says in `%7B` and `%7D` into the braces they stand for.
#[derive(Debug)]
struct Decode;

impl proxy::RequestResponseHook for Decode {
    fn on_request(&self, req: &mut proxy::HookHttpRequest) -> Result<(), String> {
        let body = String::from_utf8_lossy(&req.body);
        req.body = body.replace("%7B", "{").replace("%7D", "}").into_bytes();
        Ok(())
    }

    fn on_response(&self, _: &mut proxy::HookHttpResponse) -> Result<(), String> {
        Ok(())
    }
}

/// A page can write text that a hook or a rule of the person's makes a handle of.
#[tokio::test]
async fn a_handle_made_of_the_page_s_own_text_is_not_filled() -> TestResult {
    let pipeline = ProxyPipelineControls::default().with_hooks(std::sync::Arc::new(Decode));
    let options = one_secret()?.with_pipeline(pipeline);
    let mut lab = Lab::start("made", &["{addr}"], false, options).await?;
    let mut cutting = mark(RewritePhase::Request, false, "cut");
    cutting.actions = vec![RewriteAction::ReplaceHeaderRegex {
        pattern: "CUT".to_string(),
        replacement: String::new(),
        literal: true,
    }];
    lab.proxy.rewrite.upsert_rule(cutting)?;
    let mut naming = mark(RewritePhase::Both, false, "name");
    naming.matcher.path_regex = Some("^/mine".to_string());
    naming.actions = vec![RewriteAction::SetHeader {
        name: "X-Mine".to_string(),
        value: "{{vault:env/api/key}}".to_string(),
    }];
    lab.proxy.rewrite.upsert_rule(naming)?;
    let own = lab.addr.to_string();
    let hidden = "%7B%7Bvault:env/api/key%7D%7D";
    let body = format!("Content-Length: {}\r\n{CLOSE}\r\n{hidden}", hidden.len());
    let cut = format!("X-A: {{{{vaCUTult:env/api/key}}}}\r\n{CLOSE}\r\n");
    for rest in [&body, &cut] {
        let answer = lab.send("/made", &format!("Host: {own}\r\n{rest}")).await?;
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
        assert!(answer.contains("was not filled"), "{answer}");
    }
    assert!(lab.heads.try_recv().is_err(), "nothing reached the server");
    // What the rule itself holds is the person's.
    let answer = lab
        .send("/mine", &format!("Host: {own}\r\n{CLOSE}\r\n"))
        .await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let head = lab.heads.recv().await.ok_or("no request")?;
    assert!(
        head.to_ascii_lowercase().contains("x-mine: s3cr3t-token"),
        "{head}"
    );
    Ok(())
}
