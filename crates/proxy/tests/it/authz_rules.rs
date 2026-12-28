//! Rules of the access check that the cases of `authz_cases` do not reach. Ann's request was
//! captured, bob is tested, and a visitor has no login.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use domain::{HeaderList, TryReason, Verdict, WorkspaceStore};
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use proxy::authz::{
    AuthzAccount, AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzResult, AuthzSessions,
    AuthzVerdict, check_authorization,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::replay::ReplayRequest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WORDS: &str = "home orders invoices settings profile security billing support help \
    privacy terms cookies language theme dark light compact wide notifications digest weekly";

const SHELL: &str = "<nav>home orders invoices settings profile security billing support help \
    privacy terms cookies language theme dark light compact wide notifications digest weekly \
    account overview reports exports imports members roles audit history search filters saved \
    views columns sorting</nav>";

const SIGN_IN: &str = r#"<form><input type="password"></form>Please log in"#;

/// Status, extra header and body for `path`, asked by ann (`a`), bob (`b`) or nobody.
fn answer(path: &str, cookie: &str) -> (u16, String, String) {
    let ok = |body: &str| (200, String::new(), body.to_string());
    match (path, cookie) {
        ("/public", _) => ok("<p>Opening hours: nine to five.</p>"),
        ("/contact", _) => ok("<p>Write to help@acme.test.</p>"),
        // Changing values the other side does not have.
        ("/token", "") => ok(r#"{"name":"ci","key":null}"#),
        ("/token", _) => ok(r#"{"name":"ci","key":"a8Fk2LmQ9xTz4PqR"}"#),
        ("/phone", "") => ok(r#"{"account":"main","phone":null}"#),
        ("/phone", "a") => ok(r#"{"account":"main","phone":4915012345}"#),
        ("/phone", _) => ok(r#"{"account":"main","phone":null}"#),
        // Nothing lasting in the original.
        ("/none", "a") => ok("[]"),
        ("/none", "") => ok(SIGN_IN),
        ("/none", _) => ok(r#"{"error":"unauthorized"}"#),
        // Ann has a balance; bob and a visitor get the same page without one.
        ("/blank", "a") => ok(&format!("{SHELL}<p>Balance 4210</p>")),
        ("/blank", _) => ok(&format!("{SHELL}<p></p>")),
        ("/footer-mail", "a") => ok("<p>Nothing here yet.</p><footer>support@acme.test</footer>"),
        ("/footer-mail", "") => (302, "Location: /login\r\n".to_string(), String::new()),
        ("/footer-mail", _) => ok("<p>Your drafts.</p><footer>support@acme.test</footer>"),
        ("/me-id", "a") => ok(r#"{"owner":"me","accountId":1,"items":["lamp"]}"#),
        ("/me-id", "b") => ok(r#"{"owner":"me","accountId":1,"items":[]}"#),
        ("/two", "a") => ok(r#"{"accountId":1,"owner":"ann.lee"}"#),
        ("/two", "b") => ok(r#"{"accountId":2,"owner":"ann.lee"}"#),
        // A visitor is shown the value under another key.
        ("/renamed", "a") => ok(r#"{"owner":"ann.lee","ref":"R-1"}"#),
        ("/renamed", "") => ok(r#"{"author":"ann.lee"}"#),
        ("/renamed", _) => ok(r#"{"note":"yours","owner":"ann.lee"}"#),
        ("/team", "") => ok("<p>Team page</p><p>Ask carl@acme.test</p>"),
        ("/team", _) => ok("<p>Team page</p>"),
        ("/to-login", "b") => (302, "Location: /login\r\n".to_string(), String::new()),
        ("/to-login", "a") => ok("<p>the record</p>"),
        ("/refused-401", "b") => (401, String::new(), "not yours".to_string()),
        ("/refused-401", "a") => ok("<p>the record</p>"),
        ("/invalid", "b") => (
            401,
            "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n".to_string(),
            String::new(),
        ),
        ("/held", "a") => ok("<p>the record</p>"),
        ("/held", "b") => (403, String::new(), "not yours".to_string()),
        ("/check", "b") => ok("<p>bob@acme.test</p>"),
        // A binary answer is held by the same bytes, whatever words it has.
        ("/binary", "a") => ok("\0\u{1} alpha beta"),
        ("/binary", _) => ok("\0\u{2} alpha beta"),
        ("/sent-on", "a") => ok("<p>Inbox of ann.lee@acme.test</p>"),
        ("/sent-on", "b") => (
            302,
            "Location: /inbox/ann.lee@acme.test\r\n".to_string(),
            String::new(),
        ),
        ("/other-owner-key", "a") => ok(r#"{"owner":"ann.lee","ref":"R-1"}"#),
        ("/other-owner-key", "b") => ok(r#"{"username":"ann.lee"}"#),
        ("/busy-visitor", "") => (429, String::new(), "slow down".to_string()),
        ("/busy-visitor", _) => ok(r#"{"owner":"ann.lee"}"#),
        ("/created", "") => (201, String::new(), "<p>Opening hours</p>".to_string()),
        ("/created", _) => ok("<p>Opening hours</p>"),
        ("/stamped", "a") => ok("<p>Opening hours</p> 1712345678"),
        ("/stamped", _) => ok("<p>Opening hours</p> 1712349999"),
        // Bob gets ann's key on a page that has lost her balance; a visitor gets another key.
        ("/own-key", "a") => ok(&format!("{SHELL} k7Qm2LxP9sTv4RzW Balance 4210")),
        ("/own-key", "b") => ok(&format!("{SHELL} k7Qm2LxP9sTv4RzW")),
        ("/own-key", "") => ok(&format!("{SHELL} n3Bw8HcY5dJf6GqK")),
        // A key of ann's, which bob is given and a visitor is not: he gets a new one.
        ("/demo-key", "") => ok(r#"{"key":"n3Bw8HcY5dJf6GqK"}"#),
        ("/demo-key", _) => ok(r#"{"key":"k7Qm2LxP9sTv4RzW"}"#),
        ("/write", "a") => ok("<p>saved</p>"),
        ("/write", "b") => (403, String::new(), "not yours".to_string()),
        ("/elsewhere", "a") => ok(WORDS),
        ("/elsewhere", "b") => ok("<p>Sign in again, bob@acme.test</p>"),
        ("/nothing-of-anyone", "a") => ok(WORDS),
        ("/nothing-of-anyone", "b") => ok("<p>Sign in again</p>"),
        ("/hang", "a") => ok("<p>the record</p>"),
        (_, "") => (401, String::new(), "login required".to_string()),
        ("/own", "a") => ok(r#"{"owner":"ann.lee","ref":"R-1"}"#),
        ("/own", _) => ok(r#"{"note":"yours","owner":"ann.lee"}"#),
        ("/short", "a") => ok("<p>ab7</p>"),
        ("/short", _) => ok("<p>ab7 and more of your own</p>"),
        ("/moved", "a") => ok("<p>the invoice</p>"),
        ("/moved", _) => (
            302,
            "Location: /files/INV%2D88213\r\n".to_string(),
            String::new(),
        ),
        ("/refused", "a") => ok("<p>the record</p>"),
        ("/refused", _) => (403, String::new(), "not yours".to_string()),
        ("/soft", "a") => ok(WORDS),
        ("/soft", _) => ok(&format!("{WORDS} denied")),
        ("/plain", _) => ok(WORDS),
        _ => (404, String::new(), String::new()),
    }
}

struct Rig {
    addr: SocketAddr,
    policy: ScopePolicy,
    pacer: EgressPacer,
    store: WorkspaceStore,
    sessions: AuthzSessions,
    server: Server,
}

/// What a test sees of the server, and holds it back with.
#[derive(Clone, Default)]
struct Server {
    /// `/held` was asked by bob, and waits for `release`.
    arrived: Arc<Notify>,
    release: Arc<Notify>,
    checks: Arc<AtomicUsize>,
    /// Bob's login has ended: his check page sends him to sign in.
    logged_out: Arc<AtomicBool>,
    /// The run to stop when the check page is asked, which then gets no answer.
    stop: Arc<Mutex<Option<Arc<AttackControl>>>>,
}

impl Server {
    async fn serve(&self, mut socket: tokio::net::TcpStream) {
        let mut buffer = vec![0_u8; 8192];
        let read = socket.read(&mut buffer).await.unwrap_or(0);
        let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
        let target = request.split(' ').nth(1).unwrap_or_default();
        let path = target.split('?').next().unwrap_or_default();
        let header = |wanted: &str| {
            request.lines().find_map(|line| {
                let (name, value) = line.split_once(": ")?;
                name.eq_ignore_ascii_case(wanted).then_some(value)
            })
        };
        let cookie = header("cookie")
            .and_then(|c| c.strip_prefix("sid="))
            .unwrap_or_default();
        if path == "/hang" && cookie == "b" {
            return;
        }
        if path == "/held" && cookie == "b" {
            self.arrived.notify_one();
            self.release.notified().await;
        }
        if path == "/check" {
            self.checks.fetch_add(1, Ordering::SeqCst);
            let stop = self
                .stop
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(control) = stop {
                // Hung up on, as a Global Stop leaves it.
                control.stop();
                return;
            }
        }
        let (status, extra, body) = if path == "/check" && self.logged_out.load(Ordering::SeqCst) {
            (302, "Location: /login\r\n".to_string(), String::new())
        } else if path == "/encoded" {
            // A server that compresses with whatever it is offered.
            if header("accept-encoding").is_some_and(|offered| offered.contains("zstd")) {
                (
                    200,
                    "Content-Encoding: zstd\r\n".to_string(),
                    "frame".to_string(),
                )
            } else if cookie.is_empty() {
                (401, String::new(), "login required".to_string())
            } else {
                (200, String::new(), r#"{"owner":"ann.lee"}"#.to_string())
            }
        } else {
            answer(path, cookie)
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
    }
}

impl Rig {
    async fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = Server::default();
        let serving = server.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let serving = serving.clone();
                tokio::spawn(async move { serving.serve(socket).await });
            }
        });
        Ok(Self {
            addr,
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            pacer: EgressPacer::new(PaceConfig {
                requests_per_second: 10_000.0,
                burst: 10_000.0,
            }),
            store: WorkspaceStore::open_in_memory()?,
            sessions: AuthzSessions::default(),
            server,
        })
    }

    async fn check(
        &self,
        path: &str,
        config: &AuthzConfig,
    ) -> Result<AuthzResult, Box<dyn std::error::Error>> {
        let target = path.split('?').next().unwrap_or_default();
        let captured = answer(target, "a").2;
        self.run(
            path,
            &[],
            captured.as_bytes(),
            config,
            &AttackControl::default(),
        )
        .await?
        .ok_or_else(|| "no result".into())
    }

    /// Check a `GET path` of ann's, captured with `headers` and answered with `body`.
    async fn run(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        config: &AuthzConfig,
        control: &AttackControl,
    ) -> Result<Option<AuthzResult>, Box<dyn std::error::Error>> {
        let mut request = ReplayRequest {
            method: if path == "/write" { "POST" } else { "GET" }.into(),
            url: format!("http://{}{path}", self.addr),
            headers: HeaderList::from_iter([("Cookie", "sid=a")]),
            body: Vec::new(),
        };
        for &(name, value) in headers {
            request.headers.push(name, value);
        }
        let bob = AuthzIdentity {
            name: "bob".into(),
            headers: BTreeMap::from([("Cookie".into(), "sid=b".into())]),
        };
        Ok(check_authorization(
            AuthzOriginal {
                request: &request,
                status: 200,
                body,
                traffic_id: None,
            },
            &[bob],
            None,
            &self.sessions,
            config,
            AttackContext {
                policy: &self.policy,
                pacer: &self.pacer,
                store: &self.store,
                blobs: None,
                bus: None,
                sessions: None,
            },
            control,
            proxy::authz::AccountUse {
                caller: proxy::Caller::Operator,
                sign_in: proxy::SignInMode::May,
            },
        )
        .await?)
    }

    async fn bob(
        &self,
        path: &str,
        config: &AuthzConfig,
    ) -> Result<(AuthzVerdict, String), Box<dyn std::error::Error>> {
        let row = self.check(path, config).await?.variants.remove(0);
        Ok((row.verdict, row.note.unwrap_or_default()))
    }
}

fn values(values: &[&str]) -> AuthzConfig {
    AuthzConfig {
        original_values: values.iter().map(ToString::to_string).collect(),
        ..AuthzConfig::default()
    }
}

#[tokio::test]
async fn a_named_value_takes_the_place_of_what_the_answer_says_of_its_owner() -> TestResult {
    let rig = Rig::new().await?;
    let (verdict, why) = rig.bob("/own", &AuthzConfig::default()).await?;
    assert_eq!(verdict, AuthzVerdict::Bypassed, "{why}");
    let (verdict, why) = rig.bob("/own", &values(&["INV-404"])).await?;
    assert_eq!(verdict, AuthzVerdict::Uncertain, "{why}");
    Ok(())
}

#[tokio::test]
async fn a_value_under_four_characters_is_ignored() -> TestResult {
    let rig = Rig::new().await?;
    let (verdict, why) = rig.bob("/short", &values(&[" ab7 "])).await?;
    assert_eq!(verdict, AuthzVerdict::Uncertain, "{why}");
    assert!(why.contains("differ"), "{why}");
    Ok(())
}

#[tokio::test]
async fn a_value_in_the_address_a_redirect_names_counts() -> TestResult {
    let rig = Rig::new().await?;
    let (verdict, why) = rig.bob("/moved", &values(&["INV-88213"])).await?;
    assert_eq!(verdict, AuthzVerdict::Bypassed, "{why}");
    Ok(())
}

/// A page anyone gets that says whose it is stays open for a person in the ledger; a plain one
/// does not.
#[tokio::test]
async fn the_ledger_keeps_a_public_answer_with_an_address_unclear() -> TestResult {
    let rig = Rig::new().await?;
    for (path, expected) in [
        ("/public", Verdict::NoIssue),
        ("/contact", Verdict::Unclear(TryReason::NeedsFollowup)),
    ] {
        let result = rig.check(path, &AuthzConfig::default()).await?;
        assert_eq!(result.worst(), Some(AuthzVerdict::Public), "{result:?}");
        let tries = rig.store.tries()?;
        let last: Vec<_> = tries.iter().rev().take(2).map(|t| &t.verdict).collect();
        assert_eq!(last, [&expected, &expected], "{path}");
    }
    Ok(())
}

/// A login seen to work is taken to work until the sessions are forgotten, and a soft refusal
/// is no sight of it.
#[tokio::test]
async fn only_a_real_answer_shows_a_login_at_work() -> TestResult {
    let config = AuthzConfig {
        enforced_markers: vec!["denied".into()],
        ..AuthzConfig::default()
    };
    let rig = Rig::new().await?;
    rig.bob("/soft", &config).await?;
    let (verdict, why) = rig.bob("/refused", &config).await?;
    assert_eq!(verdict, AuthzVerdict::Uncertain, "{why}");

    rig.bob("/plain", &config).await?;
    let (verdict, why) = rig.bob("/refused", &config).await?;
    assert_eq!(verdict, AuthzVerdict::Enforced, "{why}");
    assert!(why.contains("seen to work"), "{why}");

    rig.sessions.forget();
    let (verdict, why) = rig.bob("/refused", &config).await?;
    assert_eq!(verdict, AuthzVerdict::Uncertain, "{why}");
    Ok(())
}

#[test]
fn the_worst_verdict_comes_first() {
    use AuthzVerdict::{Bypassed, Enforced, Expired, NoAnswer, Public, Uncertain};
    let row = |verdict| proxy::authz::AuthzVariant {
        identity: String::new(),
        status: 0,
        length: 0,
        similarity: 0.0,
        verdict,
        traffic_id: None,
        note: None,
    };
    let mut ordered = vec![Enforced, Public, Expired, NoAnswer, Uncertain, Bypassed];
    while let Some(worst) = ordered.last().copied() {
        let result = AuthzResult {
            original_traffic_id: None,
            method: "GET".into(),
            url: String::new(),
            original_status: 200,
            original_length: 0,
            variants: ordered.iter().copied().map(row).collect(),
            checked_at_ms: 0,
            unrecorded: None,
        };
        assert_eq!(result.worst(), Some(worst));
        ordered.pop();
    }
}

/// Settings saved before values and check pages existed still load.
#[test]
fn settings_of_an_older_version_load() -> Result<(), serde_json::Error> {
    let config: AuthzConfig = serde_json::from_str(
        r#"{"identities":[{"name":"bob"}],"testUnauthenticated":false,"similarityThreshold":0.8}"#,
    )?;
    assert_eq!(config.accounts, BTreeMap::<String, AuthzAccount>::new());
    assert!(config.original_values.is_empty());
    assert!(!config.test_unauthenticated);
    Ok(())
}

/// The rows of bob and of the visitor, and what the ledger was left with.
async fn rows(
    rig: &Rig,
    path: &str,
) -> Result<[(AuthzVerdict, String); 2], Box<dyn std::error::Error>> {
    let result = rig.check(path, &AuthzConfig::default()).await?;
    let [bob, visitor] = result.variants.as_slice() else {
        return Err(format!("two rows: {result:?}").into());
    };
    let row = |v: &proxy::authz::AuthzVariant| (v.verdict, v.note.clone().unwrap_or_default());
    Ok([row(bob), row(visitor)])
}

/// A value that changes by itself may only be left out where the other answer has one in its
/// place: a key or a number a visitor gets `null` for is what the page holds.
#[tokio::test]
async fn a_key_a_visitor_does_not_get_is_not_public() -> TestResult {
    let rig = Rig::new().await?;
    for path in ["/token", "/phone"] {
        let [(bob, why), (visitor, visitor_why)] = rows(&rig, path).await?;
        assert_ne!(bob, AuthzVerdict::Public, "{path}: {why}");
        assert_ne!(visitor, AuthzVerdict::Public, "{path}: {visitor_why}");
    }
    Ok(())
}

#[tokio::test]
async fn an_answer_without_a_word_is_held_only_by_the_same_bytes() -> TestResult {
    let rig = Rig::new().await?;
    let [(bob, why), (visitor, visitor_why)] = rows(&rig, "/none").await?;
    assert_ne!(bob, AuthzVerdict::Public, "{why}");
    assert_ne!(visitor, AuthzVerdict::Public, "{visitor_why}");
    Ok(())
}

/// Through one account with nothing of its own the page reads public, and the ledger keeps it
/// open.
#[tokio::test]
async fn a_public_answer_without_the_private_text_stays_unclear() -> TestResult {
    let rig = Rig::new().await?;
    let [(bob, why), (visitor, visitor_why)] = rows(&rig, "/blank").await?;
    for (verdict, why) in [(bob, why), (visitor, visitor_why)] {
        assert_eq!(verdict, AuthzVerdict::Public, "{why}");
        assert!(why.contains("held text a visitor does not get"), "{why}");
    }
    let tries = rig.store.tries()?;
    assert_eq!(tries.len(), 2);
    for attempt in tries {
        assert_eq!(attempt.verdict, Verdict::Unclear(TryReason::NeedsFollowup));
    }
    Ok(())
}

#[tokio::test]
async fn a_footer_address_and_a_short_value_prove_nothing() -> TestResult {
    let rig = Rig::new().await?;
    for path in ["/footer-mail", "/me-id", "/two"] {
        let (verdict, why) = rig.bob(path, &AuthzConfig::default()).await?;
        assert_eq!(verdict, AuthzVerdict::Uncertain, "{path}: {why}");
    }
    let (_, why) = rig.bob("/me-id", &AuthzConfig::default()).await?;
    assert!(why.contains("too short"), "{why}");
    Ok(())
}

#[tokio::test]
async fn a_value_a_visitor_sees_under_another_key_is_no_bypass() -> TestResult {
    let rig = Rig::new().await?;
    let (verdict, why) = rig.bob("/renamed", &AuthzConfig::default()).await?;
    assert_ne!(verdict, AuthzVerdict::Bypassed, "{why}");
    Ok(())
}

/// Any person's address on a public page asks for a look, also one the captured page had not.
#[tokio::test]
async fn an_address_only_the_visitor_is_shown_is_flagged() -> TestResult {
    let rig = Rig::new().await?;
    let [_, (visitor, why)] = rows(&rig, "/team").await?;
    assert_eq!(visitor, AuthzVerdict::Public, "{why}");
    assert!(why.contains("should be open"), "{why}");
    Ok(())
}

#[tokio::test]
async fn a_named_value_the_request_sends_is_said_not_to_count() -> TestResult {
    let rig = Rig::new().await?;
    let (verdict, why) = rig
        .bob("/plain?ref=INV-88213", &values(&["INV-88213"]))
        .await?;
    assert_eq!(verdict, AuthzVerdict::Uncertain, "{why}");
    assert!(why.contains("a value you named is in the request"), "{why}");
    Ok(())
}

/// Sent to sign in, a login seen to work may since have ended; a 401 of it is a refusal.
#[tokio::test]
async fn a_redirect_to_sign_in_is_not_a_refusal_of_a_login_seen_earlier() -> TestResult {
    let rig = Rig::new().await?;
    rig.bob("/plain", &AuthzConfig::default()).await?;
    let (verdict, why) = rig.bob("/to-login", &AuthzConfig::default()).await?;
    assert_eq!(verdict, AuthzVerdict::Uncertain, "{why}");
    let (verdict, why) = rig.bob("/refused-401", &AuthzConfig::default()).await?;
    assert_eq!(verdict, AuthzVerdict::Enforced, "{why}");
    Ok(())
}

/// A check running beside this one has its token refused while this request is out.
#[tokio::test]
async fn a_token_refused_meanwhile_is_not_called_enforced() -> TestResult {
    let rig = Rig::new().await?;
    let config = AuthzConfig::default();
    rig.bob("/plain", &config).await?;
    let (held, other) = tokio::join!(rig.bob("/held", &config), async {
        rig.server.arrived.notified().await;
        let other = rig.bob("/invalid", &config).await;
        rig.server.release.notify_one();
        other
    });
    other?;
    let (verdict, why) = held?;
    assert_eq!(verdict, AuthzVerdict::Expired, "{why}");
    Ok(())
}

#[tokio::test]
async fn a_stop_during_the_check_page_is_not_kept_as_its_answer() -> TestResult {
    let rig = Rig::new().await?;
    let config = AuthzConfig {
        accounts: BTreeMap::from([(
            "bob".to_string(),
            AuthzAccount {
                values: vec!["bob@acme.test".to_string()],
                check_url: Some(format!("http://{}/check", rig.addr)),
            },
        )]),
        ..AuthzConfig::default()
    };
    let control = Arc::new(AttackControl::default());
    *rig.server
        .stop
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&control));
    rig.run("/refused", &[], b"<p>the record</p>", &config, &control)
        .await?;
    let (verdict, why) = rig.bob("/refused", &config).await?;
    assert_eq!(verdict, AuthzVerdict::Enforced, "{why}");
    assert_eq!(rig.server.checks.load(Ordering::SeqCst), 2);
    Ok(())
}

/// A browser offers zstd, which cannot be decoded here.
#[tokio::test]
async fn a_replay_offers_only_the_encodings_that_can_be_read() -> TestResult {
    let rig = Rig::new().await?;
    let offered = [("Accept-Encoding", "gzip, deflate, br, zstd")];
    let body = br#"{"owner":"ann.lee"}"#;
    let control = AttackControl::default();
    let result = rig
        .run(
            "/encoded",
            &offered,
            body,
            &AuthzConfig::default(),
            &control,
        )
        .await?
        .ok_or("no result")?;
    assert_eq!(
        result.variants[0].verdict,
        AuthzVerdict::Bypassed,
        "{result:?}"
    );

    // A captured answer that stayed compressed says so.
    let frame = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58];
    let result = rig
        .run(
            "/encoded",
            &offered,
            &frame,
            &AuthzConfig::default(),
            &control,
        )
        .await?
        .ok_or("no result")?;
    let why = result.variants[0].note.as_deref().unwrap_or_default();
    assert!(why.contains("zstd"), "{why}");
    Ok(())
}

#[tokio::test]
async fn what_is_not_the_same_answer_is_not_public() -> TestResult {
    let rig = Rig::new().await?;
    for path in ["/binary", "/created"] {
        let [_, (visitor, why)] = rows(&rig, path).await?;
        assert_ne!(visitor, AuthzVerdict::Public, "{path}: {why}");
    }
    let [_, (visitor, why)] = rows(&rig, "/stamped").await?;
    assert_eq!(visitor, AuthzVerdict::Public, "{why}");
    let [(bob, why), _] = rows(&rig, "/own-key").await?;
    assert_ne!(bob, AuthzVerdict::Public, "{why}");
    Ok(())
}

#[tokio::test]
async fn an_address_counts_where_it_is_and_an_owner_field_under_its_key() -> TestResult {
    let rig = Rig::new().await?;
    let (verdict, why) = rig.bob("/sent-on", &AuthzConfig::default()).await?;
    assert_eq!(verdict, AuthzVerdict::Bypassed, "{why}");
    let (verdict, why) = rig.bob("/other-owner-key", &AuthzConfig::default()).await?;
    assert_ne!(verdict, AuthzVerdict::Bypassed, "{why}");
    Ok(())
}

#[tokio::test]
async fn without_a_visitor_answer_what_was_held_is_still_said() -> TestResult {
    let rig = Rig::new().await?;
    let (verdict, why) = rig.bob("/busy-visitor", &AuthzConfig::default()).await?;
    assert_eq!(verdict, AuthzVerdict::Uncertain, "{why}");
    assert!(why.contains("holds the owner"), "{why}");
    Ok(())
}

#[tokio::test]
async fn a_write_refused_without_its_csrf_token_is_not_enforced() -> TestResult {
    let rig = Rig::new().await?;
    let config = AuthzConfig {
        include_unsafe_methods: true,
        ..AuthzConfig::default()
    };
    rig.bob("/plain", &config).await?;
    let result = rig
        .run(
            "/write",
            &[("X-CSRF-Token", "csrf-5Pw0")],
            b"<p>saved</p>",
            &config,
            &AttackControl::default(),
        )
        .await?
        .ok_or("no result")?;
    let why = result.variants[0].note.as_deref().unwrap_or_default();
    assert_eq!(result.variants[0].verdict, AuthzVerdict::Uncertain, "{why}");
    assert!(why.contains("CSRF"), "{why}");
    Ok(())
}

/// A login is at work when it was given the original's page or a value of its own; any other
/// 200 may be a sign-in page.
#[tokio::test]
async fn a_200_shows_a_login_at_work_only_with_something_to_show() -> TestResult {
    let config = AuthzConfig {
        accounts: BTreeMap::from([(
            "bob".to_string(),
            AuthzAccount {
                values: vec!["bob@acme.test".to_string()],
                check_url: None,
            },
        )]),
        ..AuthzConfig::default()
    };
    for (path, expected) in [
        ("/nothing-of-anyone", AuthzVerdict::Uncertain),
        ("/elsewhere", AuthzVerdict::Enforced),
    ] {
        let rig = Rig::new().await?;
        rig.bob(path, &config).await?;
        let (verdict, why) = rig.bob("/refused", &config).await?;
        assert_eq!(verdict, expected, "{path}: {why}");
    }
    Ok(())
}

#[tokio::test]
async fn no_answer_is_left_open_in_the_ledger() -> TestResult {
    let rig = Rig::new().await?;
    let (verdict, why) = rig.bob("/hang", &AuthzConfig::default()).await?;
    assert_eq!(verdict, AuthzVerdict::NoAnswer, "{why}");
    let left = rig
        .store
        .tries()?
        .into_iter()
        .any(|t| t.verdict == Verdict::Unclear(TryReason::NoAnswer));
    assert!(left);
    Ok(())
}

/// One answer cannot tell a nonce from a key; an account that is given ann's can.
#[tokio::test]
async fn an_account_given_the_originals_key_is_not_public() -> TestResult {
    let rig = Rig::new().await?;
    let [(bob, why), (visitor, visitor_why)] = rows(&rig, "/demo-key").await?;
    assert_eq!(bob, AuthzVerdict::Uncertain, "{why}");
    assert_eq!(visitor, AuthzVerdict::Public, "{visitor_why}");
    assert!(
        visitor_why.contains("held text a visitor does not get"),
        "{visitor_why}"
    );
    let open = rig
        .store
        .tries()?
        .into_iter()
        .filter(|t| t.verdict == Verdict::Unclear(TryReason::NeedsFollowup))
        .count();
    assert_eq!(open, 1);
    Ok(())
}

#[tokio::test]
async fn a_public_page_with_a_fresh_stamp_for_everybody_stays_public() -> TestResult {
    let rig = Rig::new().await?;
    let [(bob, why), (visitor, visitor_why)] = rows(&rig, "/stamped").await?;
    assert_eq!(bob, AuthzVerdict::Public, "{why}");
    assert_eq!(visitor, AuthzVerdict::Public, "{visitor_why}");
    for attempt in rig.store.tries()? {
        assert_eq!(attempt.verdict, Verdict::NoIssue);
    }
    Ok(())
}

/// The check page showed the login working, the login then ended, and the next request is sent
/// to sign in.
#[tokio::test]
async fn a_kept_check_page_answer_does_not_outlast_a_redirect_to_sign_in() -> TestResult {
    let rig = Rig::new().await?;
    let config = AuthzConfig {
        accounts: BTreeMap::from([(
            "bob".to_string(),
            AuthzAccount {
                values: vec!["bob@acme.test".to_string()],
                check_url: Some(format!("http://{}/check", rig.addr)),
            },
        )]),
        ..AuthzConfig::default()
    };
    let (verdict, why) = rig.bob("/refused", &config).await?;
    assert_eq!(verdict, AuthzVerdict::Enforced, "{why}");
    rig.server.logged_out.store(true, Ordering::SeqCst);
    let (verdict, why) = rig.bob("/to-login", &config).await?;
    assert_ne!(verdict, AuthzVerdict::Enforced, "{why}");
    Ok(())
}
