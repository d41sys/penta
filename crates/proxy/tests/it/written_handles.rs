//! The vault fills only the handles written in a request as it was asked for: not one that
//! appears once a session marker, a tab or an answer's redirect changes the text.

use std::net::SocketAddr;

use domain::{HeaderList, WorkspaceStore};
use policy::ScopePolicy;
use protect::{AccessBundle, AgentVaultBroker, SecretVault};
use proxy::group_send::{GroupRequest, GroupSendMode, send_group};
use proxy::replay::{RedirectMode, ReplayInput, replay_following_redirects};
use proxy::session_rules::{SessionAction, SessionRule, SessionRuleTool, save_session_rules};
use proxy::{LoginUse, ReplayOptions, ReplayRequest};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET: &str = "s3cretvalue";
const HANDLE: &str = "{{vault:e/api/key}}";
/// The handle with a session marker inside it.
const MARKED: &str = "{{va[SESSION:x]ult:e/api/key}}";
const MARKED_ENCODED: &str = "{{va%5Bsession:x%5Dult:e/api/key}}";
const TABBED: &str = "{\t{vault:e/api/key}}";

struct Lab {
    addr: SocketAddr,
    /// Every request the server read, whole.
    seen: mpsc::UnboundedReceiver<String>,
    policy: ScopePolicy,
    store: WorkspaceStore,
    broker: AgentVaultBroker,
}

/// A server that answers 200, and `/go` with a redirect to an address that names the secret.
async fn lab() -> Result<Lab, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (saw, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let saw = saw.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0; 8192];
                // Kept open, so that a group follows a redirect on the same connection.
                while let Ok(read @ 1..) = socket.read(&mut buffer).await {
                    let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                    let head = if request.starts_with("GET /go") {
                        format!("302 Found\r\nLocation: /next?k={HANDLE}")
                    } else {
                        "200 OK".to_string()
                    };
                    let _ = saw.send(request);
                    let answer = format!("HTTP/1.1 {head}\r\nContent-Length: 0\r\n\r\n");
                    let _ = socket.write_all(answer.as_bytes()).await;
                }
            });
        }
    });
    let mut vault = SecretVault::generate_ephemeral();
    vault.put_secret(
        "e",
        "api",
        "key",
        SECRET,
        AccessBundle::for_http(
            vec!["127.0.0.1".to_string()],
            vec!["GET".to_string(), "POST".to_string()],
            vec!["/".to_string()],
        ),
    )?;
    Ok(Lab {
        addr,
        seen,
        policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
        store: WorkspaceStore::open_in_memory()?,
        broker: AgentVaultBroker::new(vault),
    })
}

impl Lab {
    fn request(&self, target: &str, header: Option<&str>, body: &str) -> ReplayRequest {
        ReplayRequest {
            method: if body.is_empty() { "GET" } else { "POST" }.to_string(),
            url: format!("http://{}{target}", self.addr),
            headers: header
                .map(|value| ("X-Key", value))
                .into_iter()
                .collect::<HeaderList>(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn options(&self) -> ReplayOptions<'_> {
        ReplayOptions {
            vault_broker: Some(&self.broker),
            login: LoginUse::Rules,
            ..ReplayOptions::default()
        }
    }

    fn heads(&mut self) -> Vec<String> {
        std::iter::from_fn(|| self.seen.try_recv().ok()).collect()
    }
}

#[tokio::test]
async fn a_handle_that_only_appears_once_the_text_is_changed_is_refused() -> TestResult {
    let mut lab = lab().await?;
    let mut requests = Vec::new();
    for hidden in [MARKED, MARKED_ENCODED] {
        requests.push(lab.request(&format!("/a/{hidden}"), None, ""));
        requests.push(lab.request(&format!("/a?k={hidden}"), None, ""));
        requests.push(lab.request("/a", None, &format!("k={hidden}")));
    }
    requests.push(lab.request(&format!("/a?k={TABBED}"), None, ""));
    for request in &requests {
        let answer =
            proxy::replay_with_options(request, &lab.policy, &lab.store, lab.options()).await;
        // A handle in a path is encoded on the way and never filled; nothing else is sent.
        let heads = lab.heads();
        assert!(!heads.concat().contains(SECRET), "{request:?}: {heads:?}");
        if !request.url.contains("/a/{{") {
            let why = answer.err().map(|e| e.to_string()).unwrap_or_default();
            assert!(
                why.contains("not written in the request"),
                "{request:?}: {why}"
            );
            assert!(heads.is_empty(), "{request:?}: {heads:?}");
        }
        // A group on one connection goes its own way to the wire.
        send_group(
            &[GroupRequest {
                request: request.clone(),
                redirect: RedirectMode::Never,
                redirect_cookies: false,
            }],
            GroupSendMode::SingleConnection,
            &lab.policy,
            &lab.store,
            lab.options(),
        )
        .await;
        assert!(!lab.heads().concat().contains(SECRET), "{request:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_handle_the_person_wrote_or_a_rule_adds_is_still_filled() -> TestResult {
    let mut lab = lab().await?;
    for request in [
        lab.request(&format!("/a?k={HANDLE}"), None, ""),
        lab.request(&format!("/a?k={HANDLE}&s=[SESSION:x]"), None, ""),
        lab.request("/a", Some(HANDLE), ""),
        lab.request("/a", None, &format!("k={HANDLE}&s=[SESSION:x]")),
    ] {
        proxy::replay_with_options(&request, &lab.policy, &lab.store, lab.options()).await?;
        let heads = lab.heads().concat();
        assert!(heads.contains(SECRET), "{request:?}: {heads}");
    }
    save_session_rules(
        &lab.store,
        &[SessionRule {
            id: "key".to_string(),
            name: "key".to_string(),
            enabled: true,
            tools: vec![SessionRuleTool::Repeater],
            url_scope: String::new(),
            actions: vec![SessionAction::SetHeader {
                name: "X-Rule".to_string(),
                value: HANDLE.to_string(),
            }],
        }],
    )?;
    let plain = lab.request("/a", None, "");
    proxy::replay_with_options(&plain, &lab.policy, &lab.store, lab.options()).await?;
    let heads = lab.heads().concat().to_ascii_lowercase();
    assert!(heads.contains(&format!("x-rule: {SECRET}")), "{heads}");
    Ok(())
}

fn refused_at_the_redirect(said: &str, heads: &[String]) {
    assert!(said.contains("not written in the request"), "{said}");
    assert!(
        heads.len() == 1 && heads[0].starts_with("GET /go"),
        "{heads:?}"
    );
}

#[tokio::test]
async fn a_redirect_cannot_name_a_secret_to_be_filled() -> TestResult {
    let mut lab = lab().await?;
    // Also when the person wrote the same handle in the first address: the next one is the
    // server's choice.
    for target in ["/go".to_string(), format!("/go?k={HANDLE}")] {
        let request = lab.request(&target, None, "");
        let outcomes = send_group(
            &[GroupRequest {
                request: request.clone(),
                redirect: RedirectMode::InScope,
                redirect_cookies: true,
            }],
            GroupSendMode::SingleConnection,
            &lab.policy,
            &lab.store,
            lab.options(),
        )
        .await;
        refused_at_the_redirect(&format!("{outcomes:?}"), &lab.heads());
        let chain = replay_following_redirects(
            ReplayInput::Framed(&request),
            &lab.policy,
            &lab.store,
            lab.options(),
            RedirectMode::InScope,
            5,
        )
        .await?;
        refused_at_the_redirect(&format!("{chain:?}"), &lab.heads());
    }
    Ok(())
}

/// Text that was encoded in the address is recorded as it was, or sending the row again would
/// fill it.
#[tokio::test]
async fn an_encoded_handle_beside_a_filled_one_is_recorded_encoded() -> TestResult {
    let mut lab = lab().await?;
    let encoded = HANDLE.replace("{{", "%7B%7B").replace("}}", "%7D%7D");
    let inner = &HANDLE[2..];
    for (target, kept, live) in [
        (format!("/i/{encoded}?k={HANDLE}"), encoded.as_str(), 1),
        (format!("/i/{{%7B{inner}?k={HANDLE}"), encoded.as_str(), 1),
        (format!("/i/%7B{{{inner}?k={HANDLE}"), encoded.as_str(), 1),
        (
            format!("/i/%7B\t%7B{inner}?k={HANDLE}"),
            encoded.as_str(),
            1,
        ),
        (format!("/i/{HANDLE}"), HANDLE, 1),
        // A handle typed in the path stays one beside text that is not.
        (
            format!("/i/%7B%7Bvault:b%7D%7D/{HANDLE}"),
            "%7B%7Bvault:b%7D%7D/",
            1,
        ),
    ] {
        let request = lab.request(&target, None, "");
        proxy::replay_with_options(&request, &lab.policy, &lab.store, lab.options()).await?;
        let heads = lab.heads().concat();
        assert_eq!(heads.matches(SECRET).count(), 1, "{heads}");
        let rows = lab.store.list_traffic(10)?;
        let row = rows
            .iter()
            .max_by_key(|row| row.id)
            .ok_or("nothing recorded")?;
        assert!(row.path.contains(kept), "{}", row.path);
        assert_eq!(row.path.matches(HANDLE).count(), live, "{}", row.path);
        assert!(!row.path.contains(SECRET), "{}", row.path);
    }
    Ok(())
}

#[test]
fn a_cookie_a_server_set_names_no_secret() {
    let jar = proxy::SessionJarStore::default();
    let headers: HeaderList = [
        ("Set-Cookie", format!("planted={HANDLE}")),
        ("Set-Cookie", "kept=1".to_string()),
    ]
    .iter()
    .map(|(name, value)| (*name, value.as_str()))
    .collect();
    jar.ingest_set_cookie_headers("lab.test", &headers, 0);
    assert_eq!(
        jar.cookie_header_for_url("http://lab.test/").as_deref(),
        Some("kept=1")
    );
}

#[tokio::test]
async fn a_handle_you_saved_in_the_cookie_jar_is_filled() -> TestResult {
    let mut lab = lab().await?;
    let jar = proxy::SessionJarStore::with_cookies(vec![domain::SessionCookieRecord {
        id: "127.0.0.1:/:sid".to_string(),
        domain: "127.0.0.1".to_string(),
        path: "/".to_string(),
        name: "sid".to_string(),
        value: HANDLE.to_string(),
        secure: false,
        http_only: true,
        updated_at_ms: 0,
    }]);
    let pipeline = proxy::ProxyPipelineControls::default().with_saved_session_jar(jar.into());
    let options = ReplayOptions {
        pipeline: Some(&pipeline),
        ..lab.options()
    };
    let request = lab.request("/a", None, "");
    proxy::replay_with_options(&request, &lab.policy, &lab.store, options).await?;
    let heads = lab.heads().concat();
    assert!(heads.contains(&format!("sid={SECRET}")), "{heads}");
    let rows = lab.store.list_traffic(10)?;
    assert!(
        rows.iter()
            .all(|row| !row.request_headers_json.contains(SECRET))
    );
    Ok(())
}
