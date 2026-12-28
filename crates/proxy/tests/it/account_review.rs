//! What a review of the account rules found: when a passing check page says nothing, what is
//! kept of its answer, and what a login's names and hosts do to the access check.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::authz::{
    AccountUse, AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzResult, AuthzSessions,
    AuthzVerdict, check_authorization,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::session_rules::{SessionRule, save_session_rules};
use proxy::{
    AccountAnswer, AccountSend, Caller, LoginBudget, LoginContext, NotUsable, ReplayError,
    ReplayOptions, ReplayRequest, ReplayResponse, SessionRegistry, SignInMode, Standing,
    account_login, send_as,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const OBJECT: &str = r#"{"object":"1","email":"alice.lee@corp.test","total":975}"#;
const CSRF: &str = "PageCsrf-7Hq2kd9";
const API_KEY: &str = "PageApiKey-4Lm8sx1";
const NEW_COOKIE: &str = "PageFresh-2Vb6nt3";

/// How the app answers `/me` to a request without a session.
#[derive(Default, Clone, Copy, PartialEq)]
enum Anonymous {
    #[default]
    Refused,
    /// The page is public.
    Served,
    /// Public, and the first question without a session gets this status.
    First(u16),
    /// Public, and the first question without a session gets no answer.
    FirstSilent,
}

#[derive(Default)]
struct App {
    seen: Vec<String>,
    logins: usize,
    /// Sessions up to this login have ended.
    ended: usize,
    /// Tokens up to this login have run out, while their cookies work.
    expired: usize,
    anonymous: Anonymous,
    asked_anonymously: usize,
    /// `/me` holds tokens and sets a cookie nobody has seen.
    rich_page: bool,
}

type Shared = Arc<Mutex<App>>;

fn locked(app: &Shared) -> std::sync::MutexGuard<'_, App> {
    app.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Answer {
    status: u16,
    headers: String,
    body: String,
}

fn answer(status: u16, headers: &str, body: &str) -> Option<Answer> {
    Some(Answer {
        status,
        headers: headers.to_string(),
        body: body.to_string(),
    })
}

/// `None` closes the connection without an answer.
fn respond(app: &mut App, request: &str) -> Option<Answer> {
    if request.starts_with("POST /login ") {
        app.logins += 1;
        let n = app.logins;
        return answer(
            200,
            &format!("Set-Cookie: sid=sid-{n}-own; Path=/\r\n"),
            &format!(r#"{{"token":"bearer-{n}-own"}}"#),
        );
    }
    let live = |prefix: &str, ended: usize| {
        ((ended + 1)..=app.logins).any(|n| request.contains(&format!("{prefix}-{n}-own")))
    };
    let cookie = live("sid=sid", app.ended);
    let token = live("Bearer bearer", app.ended.max(app.expired));
    let target = request.split(' ').nth(1).unwrap_or_default();
    match target {
        "/me" if cookie => {
            if app.rich_page {
                answer(
                    200,
                    &format!("Set-Cookie: fresh={NEW_COOKIE}; Path=/\r\n"),
                    &format!(r#"{{"who":"alice","csrfToken":"{CSRF}","apiKey":"{API_KEY}"}}"#),
                )
            } else {
                answer(200, "", "signed in as alice")
            }
        }
        "/me" => {
            app.asked_anonymously += 1;
            match app.anonymous {
                Anonymous::Refused => answer(401, "", "Please sign in"),
                Anonymous::First(status) if app.asked_anonymously == 1 => {
                    answer(status, "", "later")
                }
                Anonymous::FirstSilent if app.asked_anonymously == 1 => None,
                _ => answer(200, "", "signed in as alice"),
            }
        }
        // Needs the token, and says nothing about why it turns a request away.
        "/bare" => answer(401, "", "no"),
        "/invalid" => answer(
            401,
            "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n",
            "no",
        ),
        "/write" => {
            app.ended = app.logins;
            answer(302, "Location: /login\r\n", "")
        }
        "/theirs" => answer(403, "", "this is not yours"),
        _ if cookie && token => answer(200, "", OBJECT),
        _ if cookie && request.contains("Bearer bearer-") => answer(
            401,
            "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n",
            "expired",
        ),
        _ if request.contains(": bearer-") && cookie => answer(200, "", OBJECT),
        _ => answer(403, "", "this is not yours"),
    }
}

async fn serve() -> TestResult<(SocketAddr, Shared)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = Shared::default();
    let serving = Arc::clone(&app);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let app = Arc::clone(&serving);
            tokio::spawn(async move {
                let mut request = vec![0_u8; 8192];
                let read = socket.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..read]).into_owned();
                let answered = {
                    let mut app = locked(&app);
                    app.seen.push(request.clone());
                    respond(&mut app, &request)
                };
                let Some(Answer {
                    status,
                    headers,
                    body,
                }) = answered
                else {
                    return;
                };
                let answer = format!(
                    "HTTP/1.1 {status} Status\r\n{headers}Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(answer.as_bytes()).await;
            });
        }
    });
    Ok((addr, app))
}

struct Rig {
    addr: SocketAddr,
    app: Shared,
    _dir: tempfile::TempDir,
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    policy: ScopePolicy,
    registry: SessionRegistry,
    now: Arc<AtomicI64>,
}

impl Rig {
    async fn new() -> TestResult<Self> {
        let (addr, app) = serve().await?;
        let dir = tempfile::tempdir()?;
        let now = Arc::new(AtomicI64::new(1_000_000));
        let clock = Arc::clone(&now);
        Ok(Self {
            store: WorkspaceStore::open(dir.path().join("workspace.sqlite"))?,
            blobs: BlobStore::open(dir.path().join("blobs"))?,
            bus: EventBus::new(),
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            registry: SessionRegistry::with_clock(move || clock.load(Ordering::SeqCst)),
            now,
            addr,
            app,
            _dir: dir,
        })
    }

    fn url(&self, target: &str) -> String {
        format!("http://{}{target}", self.addr)
    }

    /// A login that fills `header` with the token, for `account` on `hosts`.
    fn rule(
        &self,
        account: &str,
        header: &str,
        holds: &str,
        hosts: &str,
    ) -> TestResult<SessionRule> {
        let prefix = if header == "Authorization" {
            "Bearer "
        } else {
            ""
        };
        Ok(serde_json::from_value(json!({
            "id": "r-alice",
            "name": "alice login",
            "enabled": true,
            "tools": ["scanner"],
            "url_scope": "",
            "actions": [{
                "kind": "login_macro",
                "steps": [{
                    "method": "POST",
                    "url": self.url("/login"),
                    "headers": [],
                    "body": "",
                    "extractor": {
                        "kind": "json_pointer",
                        "pointer": "/token",
                        "header_name": header,
                        "value_prefix": prefix
                    }
                }],
                "check": {
                    "invalid_statuses": [],
                    "sign_in_redirect": true,
                    "page": { "url": format!("{hosts}/me"), "holds": holds }
                },
                "account": account,
                "hosts": [hosts]
            }]
        }))?)
    }

    fn sign_in_filling(&self, header: &str, holds: &str) -> TestResult {
        let rule = self.rule("alice", header, holds, &format!("http://{}", self.addr))?;
        Ok(save_session_rules(&self.store, &[rule])?)
    }

    fn sign_in(&self) -> TestResult {
        self.sign_in_filling("Authorization", "signed in as alice")
    }

    async fn send_by(
        &self,
        method: &str,
        target: &str,
        caller: Caller,
    ) -> TestResult<Result<AccountAnswer, ReplayError>> {
        let request = ReplayRequest {
            method: method.to_string(),
            url: self.url(target),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        let account = account_login(&self.store, "alice", &Url::parse(&request.url)?)
            .map_err(|why| why.to_string())?
            .ok_or("no login names alice")?;
        let refused = |answer: &ReplayResponse| matches!(answer.status_code, 401 | 403);
        let send = AccountSend {
            ctx: LoginContext {
                policy: &self.policy,
                store: &self.store,
                blobs: Some(&self.blobs),
                bus: Some(&self.bus),
                vault_broker: None,
            },
            sessions: &self.registry,
            caller,
            sign_in: SignInMode::May,
            refused: &refused,
            tested: &[],
        };
        let options = ReplayOptions {
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            ..ReplayOptions::default()
        };
        Ok(send_as(&account, &request, send, options).await)
    }

    async fn get(&self, target: &str) -> TestResult<AccountAnswer> {
        Ok(self.send_by("GET", target, Caller::Operator).await??)
    }

    fn logins(&self) -> usize {
        locked(&self.app).logins
    }

    async fn check(
        &self,
        headers: &[(&str, &str)],
        config: &AuthzConfig,
    ) -> TestResult<AuthzResult> {
        let pacer = EgressPacer::from_profile(NoiseProfile::Off);
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: self.url("/objects/1"),
            headers: headers.iter().copied().collect::<HeaderList>(),
            body: Vec::new(),
        };
        let identity = AuthzIdentity {
            name: "alice".to_string(),
            headers: Default::default(),
        };
        let checked = check_authorization(
            AuthzOriginal {
                request: &request,
                status: 200,
                body: OBJECT.as_bytes(),
                traffic_id: None,
            },
            std::slice::from_ref(&identity),
            None,
            &AuthzSessions::default(),
            config,
            AttackContext {
                policy: &self.policy,
                pacer: &pacer,
                store: &self.store,
                blobs: Some(&self.blobs),
                bus: Some(&self.bus),
                sessions: Some(&self.registry),
            },
            &AttackControl::default(),
            AccountUse {
                caller: Caller::Operator,
                sign_in: SignInMode::May,
            },
        )
        .await?;
        Ok(checked.ok_or("the check did not run")?)
    }

    /// Everything History holds: every row's headers and both bodies.
    fn history(&self) -> TestResult<String> {
        let mut all = String::new();
        let mut id = 1;
        while let Some(row) = self.store.get_traffic_by_id(id)? {
            all.push_str(&row.request_headers_json);
            all.push_str(&row.response_headers_json);
            for hash in [&row.request_blob_hash, &row.response_blob_hash]
                .into_iter()
                .flatten()
            {
                all.push_str(&String::from_utf8_lossy(&self.blobs.get(hash)?));
            }
            id += 1;
        }
        Ok(all)
    }
}

#[tokio::test]
async fn a_token_that_ran_out_while_the_cookie_lives_is_signed_in_again() -> TestResult {
    let rig = Rig::new().await?;
    rig.sign_in()?;
    assert_eq!(rig.get("/objects/1").await?.response.status_code, 200);
    locked(&rig.app).expired = 1;

    let answer = rig.get("/objects/1").await?;

    assert_eq!(answer.response.status_code, 200, "{answer:?}");
    assert_eq!(rig.logins(), 2);
    Ok(())
}

#[tokio::test]
async fn a_token_called_invalid_twice_is_unknown_and_asks_for_no_third_login() -> TestResult {
    let rig = Rig::new().await?;
    rig.sign_in()?;

    let first = rig.get("/invalid").await?;
    let second = rig.get("/invalid").await?;

    assert_eq!(first.standing, Some(Standing::Unknown));
    assert_eq!(second.standing, Some(Standing::Unknown));
    assert_eq!(rig.logins(), 2);
    Ok(())
}

#[tokio::test]
async fn a_bare_401_is_alive_only_on_a_session_under_a_minute_old() -> TestResult {
    for (age_ms, standing) in [(59_000, Standing::Alive), (61_000, Standing::Unknown)] {
        let rig = Rig::new().await?;
        rig.sign_in()?;
        rig.get("/objects/1").await?;
        rig.now.fetch_add(age_ms, Ordering::SeqCst);

        let answer = rig.get("/bare").await?;

        assert_eq!(answer.standing, Some(standing), "{age_ms}");
        assert_eq!(
            answer
                .doubt
                .is_some_and(|why| why.contains("needs the token")),
            standing == Standing::Unknown,
            "{answer:?}"
        );
        assert_eq!(rig.logins(), 1, "{age_ms}");
    }
    Ok(())
}

#[tokio::test]
async fn an_anti_forgery_header_beside_the_cookie_is_no_token() -> TestResult {
    let rig = Rig::new().await?;
    rig.sign_in_filling("X-CSRF-Token", "signed in as alice")?;
    rig.get("/objects/1").await?;
    rig.now.fetch_add(61_000, Ordering::SeqCst);

    let answer = rig.get("/bare").await?;

    assert_eq!(answer.standing, Some(Standing::Alive), "{answer:?}");
    Ok(())
}

#[tokio::test]
async fn a_public_page_never_seen_to_need_a_session_says_nothing() -> TestResult {
    for anonymous in [
        Anonymous::First(429),
        Anonymous::First(503),
        Anonymous::FirstSilent,
    ] {
        let rig = Rig::new().await?;
        rig.sign_in()?;
        locked(&rig.app).anonymous = anonymous;

        let answer = rig.get("/theirs").await?;

        assert_eq!(answer.standing, Some(Standing::Unknown), "{answer:?}");
        assert_eq!(rig.logins(), 1);
    }
    // Served to anyone from the start, it is not used at all.
    let rig = Rig::new().await?;
    rig.sign_in()?;
    locked(&rig.app).anonymous = Anonymous::Served;
    assert!(
        rig.send_by("GET", "/theirs", Caller::Operator)
            .await?
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn the_check_pages_tokens_are_not_in_history() -> TestResult {
    let rig = Rig::new().await?;
    // The text looked for is itself a value the record masks.
    rig.sign_in_filling("Authorization", API_KEY)?;
    locked(&rig.app).rich_page = true;
    let caller = Caller::Agent(Arc::new(LoginBudget::default()));

    let answer = rig.send_by("GET", "/theirs", caller).await??;

    assert_eq!(answer.standing, Some(Standing::Alive), "{answer:?}");
    let history = rig.history()?;
    assert!(history.contains("csrfToken"), "the page is in History");
    for secret in [CSRF, API_KEY, NEW_COOKIE] {
        assert!(!history.contains(secret), "{secret}");
    }
    Ok(())
}

#[tokio::test]
async fn a_write_that_ends_the_session_by_redirect_signs_in_once_more_only() -> TestResult {
    let rig = Rig::new().await?;
    rig.sign_in()?;

    for _ in 0..10 {
        let answer = rig.send_by("POST", "/write", Caller::Operator).await??;
        assert_eq!(answer.standing, Some(Standing::Dead));
    }

    assert_eq!(rig.logins(), 2);
    Ok(())
}

#[tokio::test]
async fn a_login_for_another_host_leaves_its_row_out() -> TestResult {
    let rig = Rig::new().await?;
    let rule = rig.rule(
        "alice",
        "Authorization",
        "signed in as alice",
        "http://elsewhere.test",
    )?;
    save_session_rules(&rig.store, &[rule])?;

    let result = rig.check(&[], &AuthzConfig::default()).await?;

    let row = &result.variants[0];
    assert_eq!(row.verdict, AuthzVerdict::Uncertain, "{row:?}");
    assert!(
        row.note
            .as_deref()
            .is_some_and(|note| note.contains("not for this host")),
        "{row:?}"
    );
    assert_eq!(rig.logins(), 0);
    Ok(())
}

#[tokio::test]
async fn no_login_may_sign_the_visitor_in() -> TestResult {
    let rig = Rig::new().await?;
    let rule = rig.rule(
        "Anon",
        "Authorization",
        "signed in as alice",
        &format!("http://{}", rig.addr),
    )?;

    assert!(save_session_rules(&rig.store, std::slice::from_ref(&rule)).is_err());
    // A rule that was stored some other way.
    let stored: Value = serde_json::to_value(&rule)?;
    rig.store
        .replace_session_rules_json(&[stored.to_string()])?;
    let url = Url::parse(&rig.url("/objects/1"))?;
    assert!(matches!(
        account_login(&rig.store, "anon", &url),
        Err(NotUsable::Invalid(_))
    ));
    Ok(())
}

#[tokio::test]
async fn a_header_a_login_fills_does_not_blind_the_visitor_check() -> TestResult {
    let rig = Rig::new().await?;
    // A name that says nothing of a credential: `X-App-Token` is taken off by its name.
    rig.sign_in_filling("X-App-Context", "signed in as alice")?;
    let config = AuthzConfig {
        test_unauthenticated: true,
        ..AuthzConfig::default()
    };

    let result = rig
        .check(&[("X-App-Context", "captured-app-context-91")], &config)
        .await?;

    let visitor = result.variants.last().ok_or("no visitor row")?;
    assert_eq!(visitor.verdict, AuthzVerdict::Enforced, "{visitor:?}");
    assert!(
        !visitor
            .note
            .as_deref()
            .is_some_and(|note| note.contains("also sent")),
        "{visitor:?}"
    );
    Ok(())
}
