//! `send_as` and the access check against a small app: what stays of a tested part, what holds
//! on a login's steps, and which of the rules for stored credentials an account is not held to.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use policy::stop;
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::authz::{
    AccountUse, AuthzAccount, AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzResult,
    AuthzSessions, AuthzVerdict, check_authorization,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::session_rules::{SessionRule, save_session_rules};
use proxy::{
    AccountAnswer, AccountSend, Caller, LoginContext, ReplayError, ReplayOptions, ReplayRequest,
    ReplayResponse, SessionRegistry, SignInMode, SignInWhy, Slot, account_login, send_as,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use crate::alone::alone;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PASSWORD: &str = "Own-Hunter2-Zq9-never-stored";
const STALE: &str = "Bearer stale-token-value";
const OBJECT: &str = r#"{"object":"1","email":"alice.lee@corp.test","total":975}"#;

#[derive(Default)]
struct App {
    /// Request heads with their bodies, as they came.
    seen: Vec<String>,
    /// `POST /login` is never answered.
    hold_login: bool,
}

type Shared = Arc<Mutex<App>>;

fn locked(app: &Shared) -> std::sync::MutexGuard<'_, App> {
    app.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `POST /login` signs in; `/me` says who; `/objects/…` is alice's; `/check` turns everyone away.
fn answer(request: &str) -> (u16, &'static str, String) {
    let signed_in = request.contains("sid=OwnSid1");
    let plain = |status, body: &str| (status, "", body.to_string());
    if request.starts_with("POST /login ") {
        return (
            200,
            "Set-Cookie: sid=OwnSid1; Path=/\r\n",
            r#"{"token":"OwnBearer1"}"#.to_string(),
        );
    }
    if request.contains(STALE) {
        return (
            401,
            "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n",
            "stale".to_string(),
        );
    }
    if request.starts_with("GET /check ") {
        return plain(401, "no");
    }
    if request.starts_with("GET /me ") {
        return if signed_in {
            plain(200, "signed in as alice")
        } else {
            plain(401, "Please sign in")
        };
    }
    if signed_in && !request.starts_with("GET /theirs/") {
        plain(200, OBJECT)
    } else {
        plain(403, "this is not yours")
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
                let held = {
                    let mut app = locked(&app);
                    app.seen.push(request.clone());
                    app.hold_login && request.starts_with("POST /login ")
                };
                if held {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                let (status, headers, body) = answer(&request);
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
    checks: AuthzSessions,
}

impl Rig {
    async fn new() -> TestResult<Self> {
        let (addr, app) = serve().await?;
        let dir = tempfile::tempdir()?;
        Ok(Self {
            store: WorkspaceStore::open(dir.path().join("workspace.sqlite"))?,
            blobs: BlobStore::open(dir.path().join("blobs"))?,
            bus: EventBus::new(),
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            registry: SessionRegistry::new(),
            checks: AuthzSessions::default(),
            addr,
            app,
            _dir: dir,
        })
    }

    fn url(&self, target: &str) -> String {
        format!("http://{}{target}", self.addr)
    }

    /// Alice's login, whose first step goes to `login`.
    fn sign_in_with(&self, login: &str, hosts: &[String]) -> TestResult {
        let rule: SessionRule = serde_json::from_value(json!({
            "id": "r-alice",
            "name": "alice login",
            "enabled": true,
            "tools": ["scanner"],
            "url_scope": "",
            "actions": [{
                "kind": "login_macro",
                "steps": [{
                    "method": "POST",
                    "url": login,
                    "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                    "body": format!("user=alice&password={PASSWORD}"),
                    "extractor": {
                        "kind": "json_pointer",
                        "pointer": "/token",
                        "header_name": "Authorization",
                        "value_prefix": "Bearer "
                    }
                }],
                "check": {
                    "invalid_statuses": [401],
                    "page": { "url": self.url("/me"), "holds": "signed in as alice" }
                },
                "account": "alice",
                "hosts": hosts
            }]
        }))?;
        Ok(save_session_rules(&self.store, &[rule])?)
    }

    fn sign_in(&self) -> TestResult {
        self.sign_in_with(&self.url("/login"), &[format!("http://{}", self.addr)])
    }

    async fn send(
        &self,
        target: &str,
        headers: &[(&str, &str)],
        tested: &[Slot],
    ) -> TestResult<Result<AccountAnswer, ReplayError>> {
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: self.url(target),
            headers: headers.iter().copied().collect::<HeaderList>(),
            body: Vec::new(),
        };
        let account = account_login(&self.store, "alice", &Url::parse(&request.url)?)
            .map_err(|why| why.to_string())?
            .ok_or("no login names alice")?;
        let refused = |answer: &ReplayResponse| answer.status_code == 403;
        let send = AccountSend {
            ctx: LoginContext {
                policy: &self.policy,
                store: &self.store,
                blobs: Some(&self.blobs),
                bus: Some(&self.bus),
                vault_broker: None,
            },
            sessions: &self.registry,
            caller: Caller::Operator,
            sign_in: SignInMode::May,
            refused: &refused,
            tested,
        };
        let options = ReplayOptions {
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            ..ReplayOptions::default()
        };
        Ok(send_as(&account, &request, send, options).await)
    }

    async fn check(
        &self,
        identity: &AuthzIdentity,
        config: &AuthzConfig,
        registry: bool,
    ) -> Result<Option<AuthzResult>, ReplayError> {
        self.check_target("/objects/1", identity, config, registry)
            .await
    }

    async fn check_target(
        &self,
        target: &str,
        identity: &AuthzIdentity,
        config: &AuthzConfig,
        registry: bool,
    ) -> Result<Option<AuthzResult>, ReplayError> {
        let pacer = EgressPacer::from_profile(NoiseProfile::Off);
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: self.url(target),
            headers: HeaderList::from_iter([("Cookie", "sid=CapturedSid99zz")]),
            body: Vec::new(),
        };
        check_authorization(
            AuthzOriginal {
                request: &request,
                status: 200,
                body: OBJECT.as_bytes(),
                traffic_id: None,
            },
            std::slice::from_ref(identity),
            None,
            &self.checks,
            config,
            AttackContext {
                policy: &self.policy,
                pacer: &pacer,
                store: &self.store,
                blobs: Some(&self.blobs),
                bus: Some(&self.bus),
                sessions: registry.then_some(&self.registry),
            },
            &AttackControl::default(),
            AccountUse {
                caller: Caller::Operator,
                sign_in: SignInMode::May,
            },
        )
        .await
    }

    fn seen(&self, start: &str) -> Vec<String> {
        locked(&self.app)
            .seen
            .iter()
            .filter(|request| request.starts_with(start))
            .cloned()
            .collect()
    }
}

fn alice(headers: &[(&str, &str)]) -> AuthzIdentity {
    AuthzIdentity {
        name: "alice".to_string(),
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect::<BTreeMap<_, _>>(),
    }
}

#[tokio::test]
async fn a_check_with_nowhere_to_keep_a_session_sends_nothing() -> TestResult {
    let rig = Rig::new().await?;
    rig.sign_in()?;

    let result = rig.check(&alice(&[]), &AuthzConfig::default(), false).await;

    assert!(result.is_err(), "{result:?}");
    assert!(rig.seen("").is_empty(), "{:?}", rig.seen(""));
    Ok(())
}

#[tokio::test]
async fn a_tested_cookie_and_header_keep_the_value_under_test() -> TestResult {
    let rig = Rig::new().await?;
    rig.sign_in()?;
    rig.send("/objects/1", &[], &[]).await??;

    let answer = rig
        .send(
            "/objects/1",
            &[
                ("Cookie", "sid=forged-sid; theme=dark"),
                ("Authorization", "Bearer forged-token"),
            ],
            &[
                Slot::Cookie("sid".to_string()),
                Slot::Header("Authorization".to_string()),
            ],
        )
        .await??;

    let sent = rig.seen("GET /objects/1 ").pop().ok_or("nothing sent")?;
    assert!(sent.contains("sid=forged-sid"), "{sent}");
    assert!(sent.contains("Bearer forged-token"), "{sent}");
    assert!(
        !sent.contains("OwnSid1") && !sent.contains("theme="),
        "{sent}"
    );
    // The refusal is of the forged values: no verdict on the session and no second login.
    assert_eq!(answer.standing, None);
    assert_eq!(rig.seen("POST /login ").len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_tested_query_and_body_value_goes_beside_the_session() -> TestResult {
    let rig = Rig::new().await?;
    rig.sign_in()?;

    rig.send(
        "/objects/1?api_key=under-test",
        &[],
        &[
            Slot::Query("api_key".to_string()),
            Slot::Body("token".to_string()),
        ],
    )
    .await??;

    let sent = rig.seen("GET /objects/1").pop().ok_or("nothing sent")?;
    assert!(sent.contains("api_key=under-test"), "{sent}");
    assert!(sent.contains("sid=OwnSid1"), "{sent}");
    Ok(())
}

#[tokio::test]
async fn a_step_outside_scope_is_not_sent() -> TestResult {
    let rig = Rig::new().await?;
    let (elsewhere, other) = serve().await?;
    rig.sign_in_with(
        &format!("http://{elsewhere}/login"),
        &[
            format!("http://{}", rig.addr),
            format!("http://{elsewhere}"),
        ],
    )?;

    let sent = rig.send("/objects/1", &[], &[]).await?;

    assert!(
        matches!(
            sent,
            Err(ReplayError::SignIn {
                why: SignInWhy::Policy,
                ..
            })
        ),
        "{sent:?}"
    );
    assert!(locked(&other).seen.is_empty());
    assert!(rig.seen("GET /objects/").is_empty());
    Ok(())
}

#[tokio::test]
async fn stop_ends_a_login_step_and_nothing_follows_it() -> TestResult {
    if !alone()? {
        return Ok(());
    }
    let rig = Arc::new(Rig::new().await?);
    rig.sign_in()?;
    locked(&rig.app).hold_login = true;
    let sending = Arc::clone(&rig);
    let run = tokio::spawn(async move {
        sending
            .send("/objects/1", &[], &[])
            .await
            .map(|sent| sent.is_err())
            .map_err(|e| e.to_string())
    });
    for _ in 0..400 {
        if !rig.seen("POST /login ").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rig.seen("POST /login ").len(), 1);

    let report = stop::stop_all(Duration::from_secs(3)).await;

    assert!(report.running.is_empty(), "{report:?}");
    assert!(tokio::time::timeout(Duration::from_secs(1), run).await???);
    assert!(rig.seen("GET /objects/").is_empty());
    Ok(())
}

#[tokio::test]
async fn a_saved_check_address_says_nothing_of_an_account() -> TestResult {
    let rig = Rig::new().await?;
    rig.sign_in()?;
    // Turns everyone away: asked for a stored credential, it would call the login dead.
    let config = AuthzConfig {
        accounts: BTreeMap::from([(
            "alice".to_string(),
            AuthzAccount {
                values: Vec::new(),
                check_url: Some(rig.url("/check")),
            },
        )]),
        ..AuthzConfig::default()
    };

    let result = rig
        .check_target("/theirs/1", &alice(&[]), &config, true)
        .await?
        .ok_or("the check did not run")?;

    let row = result
        .variants
        .iter()
        .find(|v| v.identity == "alice")
        .ok_or("no row")?;
    assert_eq!(row.verdict, AuthzVerdict::Enforced, "{row:?}");
    assert!(rig.seen("GET /check ").is_empty());
    Ok(())
}

#[tokio::test]
async fn an_answer_that_calls_a_token_invalid_bans_no_account() -> TestResult {
    let rig = Rig::new().await?;
    // Before the login: the stored token is turned away as invalid, and not tried again.
    let identity = alice(&[("Authorization", STALE)]);
    let config = AuthzConfig::default();
    rig.check(&identity, &config, true).await?;
    let stored = rig.seen("GET /objects/1 ").len();
    rig.check(&identity, &config, true).await?;
    let unsent = rig.seen("GET /objects/1 ").len() - stored;
    // The visitor still goes; the refused identity does not.
    assert_eq!(unsent, 1);

    rig.sign_in()?;
    let result = rig
        .check(&identity, &config, true)
        .await?
        .ok_or("the check did not run")?;

    let row = result
        .variants
        .iter()
        .find(|v| v.identity == "alice")
        .ok_or("no row")?;
    assert!(row.traffic_id.is_some(), "{row:?}");
    assert_ne!(row.verdict, AuthzVerdict::Expired, "{row:?}");
    Ok(())
}
