//! The `diff_auth_roles` tool: Authorization's check, with one role's answer as the original.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::verifier::{ProxyRoute, has_password_field};
use domain::{BlobStore, EventBus, HeaderList, TryReason, WorkspaceStore};
use policy::{EgressPacer, ScopePolicy};
use protect::AgentVaultBroker;
use proxy::authz::{
    AccountUse, AuthzAccount, AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzSessions,
    check_authorization, roles, saved_config, turns_away,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::traffic_schema::unanswered;
use proxy::{
    AccountLogin, AccountSend, Caller, LoginBudget, LoginContext, ReplayError, ReplayOptions,
    ReplayRequest, ReplayResponse, SessionRegistry, SignInMode, Standing, ToolSource,
    confirm_standing, replay_with_options, send_as, strip_all_sessions,
};
use serde_json::{Value, json};

/// What the tool is told it does.
pub(crate) const DESCRIPTION: &str = "Send a URL as baseline_role, take that answer as the \
    original, then check what test_role gets, and for GET, HEAD and OPTIONS what a visitor with \
    no login gets. Name both roles ('anon' is no login). Verdicts: 'bypassed' = the answer holds \
    the baseline account's data and should not; 'public' = anyone gets it without a login; \
    'enforced' = turned away with a login known to work; 'expired' = the login no longer works; \
    'no_answer' = the server gave none; 'uncertain' = NOT a finding: the reason says what could \
    not be told and what would settle it. Values and check pages are those the person saved in \
    Authorization under the role names.";

/// The sessions of the accounts that sign in by themselves, one set for the workspace, and
/// how often one run may still sign each in.
#[derive(Debug, Default)]
pub struct RunLogins {
    pub sessions: Arc<SessionRegistry>,
    pub budget: Arc<LoginBudget>,
}

/// The services a run sends with.
pub(crate) struct Services<'a> {
    pub policy: &'a ScopePolicy,
    pub pacer: &'a EgressPacer,
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    pub bus: &'a EventBus,
    pub vault: &'a AgentVaultBroker,
    pub sessions: &'a AuthzSessions,
    pub logins: &'a RunLogins,
    pub proxy: Option<ProxyRoute<'a>>,
}

/// Whether `request` sent with no session is turned away as one that needs a login: 401, 403
/// or a redirect to sign in. Another refusal may be the server's trouble, not the visitor's.
async fn visitor_refused(
    request: &ReplayRequest,
    policy: &ScopePolicy,
    pacer: &EgressPacer,
    store: &WorkspaceStore,
    blobs: Option<&BlobStore>,
    bus: &EventBus,
) -> Result<bool, String> {
    let mut visitor = request.clone();
    strip_all_sessions(store, &mut visitor)?;
    let options = ReplayOptions {
        blobs,
        bus: Some(bus),
        actor_label: "autonomous-agent",
        tool_source: ToolSource::Authz,
        ..ReplayOptions::default()
    };
    let host = reqwest::Url::parse(&visitor.url)
        .ok()
        .and_then(|url| url.host_str().map(ToString::to_string));
    let _slot = match &host {
        Some(host) => Some(pacer.acquire(host).await),
        None => None,
    };
    let answer = replay_with_options(&visitor, policy, store, options)
        .await
        .map_err(|e| e.to_string())?;
    let status = answer.status_code;
    if let Some(host) = &host {
        pacer.record_status(host, status, answer.headers.get("retry-after"));
    }
    let location = answer.headers.get("location").unwrap_or_default();
    Ok(status == 403
        || unanswered(&visitor.url, status, location) == Some(TryReason::SessionExpired))
}

/// One side of the comparison: an account that signs in by itself, or a role whose stored
/// credential is put on by hand.
enum Side {
    Account(Arc<AccountLogin>),
    Stored(roles::Applied),
}

impl Side {
    fn new(
        store: &WorkspaceStore,
        vault: &AgentVaultBroker,
        name: &str,
        url: &str,
    ) -> Result<Self, String> {
        let mut applied = roles::apply(store, vault, name, url)?;
        Ok(match applied.account.take() {
            Some(account) => Self::Account(account),
            None => Self::Stored(applied),
        })
    }

    fn name(&self) -> &str {
        match self {
            Self::Account(account) => account.name(),
            Self::Stored(applied) => &applied.name,
        }
    }

    /// The vault handles of its stored credential: an account has none.
    fn headers(&self) -> &[(String, String)] {
        match self {
            Self::Account(_) => &[],
            Self::Stored(applied) => &applied.headers,
        }
    }
}

/// What the call found, and the History records it shows.
pub(crate) struct Compared {
    pub answer: Value,
    pub shown: Vec<i64>,
}

fn role<'a>(arguments: &'a Value, key: &str) -> Result<&'a str, String> {
    arguments[key]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| format!("missing '{key}': name both roles ('anon' is no login)"))
}

pub(crate) async fn diff_auth_roles(
    arguments: &Value,
    services: Services<'_>,
) -> Result<Compared, String> {
    let Services {
        policy,
        pacer,
        store,
        blobs,
        bus,
        vault,
        sessions,
        logins,
        proxy,
    } = services;
    let url = arguments["url"].as_str().ok_or("missing 'url'")?;
    let method = arguments["method"].as_str().unwrap_or("GET");
    let baseline_role = role(arguments, "baseline_role")?;
    let test_role = role(arguments, "test_role")?;
    if baseline_role.eq_ignore_ascii_case(test_role) {
        return Err(format!(
            "baseline_role and test_role are both '{test_role}': name two different roles"
        ));
    }
    let saved = saved_config(store);
    if !saved.allows_method(method) {
        return Err(format!(
            "{method} may change data: it is compared only when the person allows such methods \
             in Authorization's options; nothing was sent"
        ));
    }
    // Both are made ready before anything is sent.
    let markers = saved.enforced_markers.clone();
    let baseline = Side::new(store, vault, baseline_role, url)?;
    let test = Side::new(store, vault, test_role, url)?;
    if matches!(proxy, Some(ProxyRoute::External(..)))
        && [&baseline, &test]
            .iter()
            .any(|side| matches!(side, Side::Account(_)))
    {
        return Err(
            "a role that signs in by itself is not sent while this run goes through another \
             proxy: its session is never given to one. Nothing was sent"
                .to_string(),
        );
    }
    let handles: Vec<&str> = baseline
        .headers()
        .iter()
        .chain(test.headers())
        .map(|(_, handle)| handle.as_str())
        .collect();
    let both = vault.granting(&handles);

    let mut request = ReplayRequest {
        method: method.to_string(),
        url: url.to_string(),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let host = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string));
    let mut slot = match &host {
        Some(host) => Some(pacer.acquire(host).await),
        None => None,
    };
    let options = ReplayOptions {
        blobs,
        bus: Some(bus),
        vault_broker: Some(&both),
        actor_label: "autonomous-agent",
        tool_source: ToolSource::Authz,
        ..ReplayOptions::default()
    };
    // Turned away: the account's check page was asked, so its answer is not one to compare.
    let mut turned_away = None;
    let original = match &baseline {
        Side::Account(account) => {
            // The access check's own reading; the baseline was answered well before.
            let refused = |answer: &ReplayResponse| {
                turns_away(url, answer, 200, &markers)
                    || has_password_field(answer.body_utf8.as_bytes())
            };
            let send = || AccountSend {
                ctx: LoginContext {
                    policy,
                    store,
                    blobs,
                    bus: Some(bus),
                    vault_broker: None,
                },
                sessions: &logins.sessions,
                caller: Caller::Agent(Arc::clone(&logins.budget)),
                sign_in: SignInMode::May,
                refused: &refused,
                tested: &[],
            };
            let answer =
                send_as(account, &request, send(), options)
                    .await
                    .map_err(|e| match e {
                        ReplayError::SignIn { .. } => format!(
                            "{e} (sign-ins of '{}' left to this run: {})",
                            account.name(),
                            logins.budget.left(account)
                        ),
                        _ => e.to_string(),
                    })?;
            // What follows takes its own room on the host.
            drop(slot.take());
            // A session can die without a word, and then the answer is the one anyone gets.
            turned_away = answer.standing.map(|standing| (standing, answer.doubt));
            if turned_away.is_none() && (200..300).contains(&answer.response.status_code) {
                let (standing, doubt) = match reqwest::Url::parse(url) {
                    Ok(parsed) => confirm_standing(account, answer.by, &parsed, &send()).await,
                    Err(_) => (Standing::Unknown, None),
                };
                // Not known is not signed out: an address that refuses a visitor was not
                // answered as one.
                // A write is not repeated without a login unless the person asked for that.
                let shown_by_a_visitor = standing == Standing::Unknown
                    && (saved.test_unauthenticated
                        || ["GET", "HEAD", "OPTIONS"]
                            .iter()
                            .any(|read| method.eq_ignore_ascii_case(read)))
                    && visitor_refused(&request, policy, pacer, store, blobs, bus).await?;
                if standing != Standing::Alive && !shown_by_a_visitor {
                    turned_away = Some((standing, doubt));
                }
            }
            answer.response
        }
        Side::Stored(applied) => {
            let mut as_baseline = request.clone();
            applied.put(&mut as_baseline.headers)?;
            replay_with_options(&as_baseline, policy, store, options)
                .await
                .map_err(|e| e.to_string())?
        }
    };
    drop(slot);
    if let Some(host) = &host {
        pacer.record_status(
            host,
            original.status_code,
            original.headers.get("retry-after"),
        );
    }
    if baseline.name() == roles::ANONYMOUS {
        vault.note_anonymous(original.traffic_id);
    }
    let body = proxy::decode_http_body(
        original.headers.get_joined("content-encoding").as_deref(),
        &original.body,
        proxy::DEFAULT_MAX_DECODED_BYTES,
    )
    .map(|decoded| decoded.bytes)
    .map_err(|e| format!("the baseline answer cannot be read: {e}"))?;
    let mut answer = json!({
        "baseline_role": baseline.name(),
        "baseline_status": original.status_code,
        "baseline_len": body.len(),
        "baseline_traffic_id": original.traffic_id,
        "test_role": test.name(),
    });
    let mut shown = vec![original.traffic_id];
    if !(200..300).contains(&original.status_code) {
        answer["reason"] = json!(format!(
            "the baseline role was answered {}, so there is nothing to compare: no verdict",
            original.status_code
        ));
        return Ok(Compared { answer, shown });
    }

    // A dead login is often answered with the sign-in page and 200.
    if let Some((Standing::Unknown, doubt)) = turned_away {
        answer["reason"] = json!(format!(
            "whether the baseline role was still signed in is not known ({}), so nothing shows \
             the answer is its own: no verdict",
            doubt.unwrap_or("its check page did not say")
        ));
        return Ok(Compared { answer, shown });
    }
    let signed_out = match &baseline {
        Side::Account(_) => turned_away.is_some() || has_password_field(&body),
        Side::Stored(applied) => {
            applied.looks_expired(original.status_code, &original.headers)
                || (!applied.headers.is_empty() && has_password_field(&body))
        }
    };
    if signed_out {
        answer["reason"] = json!(
            "the baseline role's answer looks signed out (its login has expired, or the page asks \
             for a password), so there is nothing to compare: no verdict"
        );
        return Ok(Compared { answer, shown });
    }

    let visitor_tests = test.name() == roles::ANONYMOUS;
    let identity = (!visitor_tests).then(|| AuthzIdentity {
        name: test.name().to_string(),
        headers: test.headers().iter().cloned().collect::<BTreeMap<_, _>>(),
    });
    let config = AuthzConfig {
        original_values: saved
            .accounts
            .get(baseline.name())
            .map(|account: &AuthzAccount| account.values.clone())
            .unwrap_or_default(),
        test_unauthenticated: visitor_tests || saved.test_unauthenticated,
        ..saved
    };
    request.headers = HeaderList::new();
    let result = check_authorization(
        AuthzOriginal {
            request: &request,
            status: original.status_code,
            body: &body,
            traffic_id: Some(original.traffic_id),
        },
        identity.as_slice(),
        Some(&both),
        sessions,
        &config,
        AttackContext {
            policy,
            pacer,
            store,
            blobs,
            bus: Some(bus),
            sessions: Some(&logins.sessions),
        },
        &AttackControl::default(),
        AccountUse {
            caller: Caller::Agent(Arc::clone(&logins.budget)),
            sign_in: SignInMode::May,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let row = result
        .and_then(|result| result.variants.into_iter().next())
        .ok_or("the check did not run: it was blocked by scope or stopped")?;
    if let Some(id) = row.traffic_id {
        if visitor_tests {
            vault.note_anonymous(id);
        }
        shown.push(id);
    }
    answer["test_status"] = json!(row.status);
    answer["test_len"] = json!(row.length);
    answer["test_traffic_id"] = json!(row.traffic_id);
    answer["verdict"] = json!(row.verdict);
    answer["reason"] = json!(row.note);
    Ok(Compared { answer, shown })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use protect::AuthRole;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// `/orders/7` answers any login with alice's order, `/gone` answers nobody, and a request
    /// with no login is refused. Every request line and its login is kept.
    async fn app() -> Result<(std::net::SocketAddr, Arc<Mutex<Vec<String>>>), std::io::Error> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0_u8; 8192];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                let login = request.contains("Bearer ");
                let (status, body) = if request.starts_with("GET /lapsed ") {
                    ("200 OK", r#"<form><input type="password"></form>"#)
                } else if request.starts_with("POST /search ") {
                    ("200 OK", r#"{"results":["lamp","desk"]}"#)
                } else if request.starts_with("GET /gone ") {
                    ("404 Not Found", "")
                } else if login {
                    ("200 OK", r#"{"id":7,"owner":"alice.lee","total":120}"#)
                } else {
                    ("401 Unauthorized", "login required")
                };
                log.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(request);
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        Ok((addr, seen))
    }

    #[tokio::test]
    async fn only_a_visitor_that_is_turned_away_is_refused() -> TestResult {
        // The path names the status, which is all the site answers.
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0_u8; 4096];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or_default();
                let (status, to) = match path {
                    "/sign-in" => ("302 Found", "Location: /login\r\n"),
                    "/language" => ("302 Found", "Location: /en/orders\r\n"),
                    "/401" => ("401 Unauthorized", ""),
                    "/403" => ("403 Forbidden", ""),
                    "/429" => ("429 Too Many Requests", ""),
                    _ => ("500 Internal Server Error", ""),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\n{to}Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let pacer = EgressPacer::from_profile(policy::NoiseProfile::Balanced);
        let bus = EventBus::new();
        for (path, refused) in [
            ("401", true),
            ("403", true),
            ("sign-in", true),
            ("language", false),
            ("500", false),
            ("429", false),
        ] {
            let request = ReplayRequest {
                method: "GET".to_string(),
                url: format!("http://{addr}/{path}"),
                headers: HeaderList::new(),
                body: Vec::new(),
            };
            let said = visitor_refused(&request, &policy, &pacer, &store, None, &bus).await?;
            assert_eq!(said, refused, "{path}");
        }
        Ok(())
    }

    struct Rig {
        base: String,
        seen: Arc<Mutex<Vec<String>>>,
        policy: ScopePolicy,
        pacer: EgressPacer,
        store: WorkspaceStore,
        bus: EventBus,
        vault: AgentVaultBroker,
        sessions: AuthzSessions,
        logins: RunLogins,
    }

    impl Rig {
        /// `user_a` and `user_b` have a login bound to the app, `admin` has none.
        async fn new(accounts: Value) -> Result<Self, Box<dyn std::error::Error>> {
            let (addr, seen) = app().await?;
            let store = WorkspaceStore::open_in_memory()?;
            let hosts = [format!("http://{addr}")];
            store.set_kv(
                domain::AUTHZ_SETTINGS_KEY,
                &json!({ "config": {
                    "roleHosts": { "user_a": hosts, "user_b": hosts, "admin": hosts },
                    "accounts": accounts,
                }})
                .to_string(),
                1,
            )?;
            let vault = AgentVaultBroker::ephemeral();
            vault.set_role_credential(AuthRole::UserA, "Authorization", "Bearer token-alice")?;
            vault.set_role_credential(AuthRole::UserB, "Authorization", "Bearer token-bob")?;
            Ok(Self {
                base: format!("http://{addr}"),
                seen,
                policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
                pacer: EgressPacer::from_profile(policy::NoiseProfile::Balanced),
                store,
                bus: EventBus::new(),
                vault,
                sessions: AuthzSessions::default(),
                logins: RunLogins::default(),
            })
        }

        async fn run(&self, arguments: Value) -> Result<Compared, String> {
            diff_auth_roles(
                &arguments,
                Services {
                    policy: &self.policy,
                    pacer: &self.pacer,
                    store: &self.store,
                    blobs: None,
                    bus: &self.bus,
                    vault: &self.vault,
                    sessions: &self.sessions,
                    logins: &self.logins,
                    proxy: None,
                },
            )
            .await
        }

        fn sent(&self) -> usize {
            self.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
        }
    }

    /// An app whose login hands out a new token each time, and the tokens it still takes.
    async fn account_app() -> std::io::Result<(std::net::SocketAddr, Arc<Mutex<Vec<String>>>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0_u8; 8192];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                let (status, body) = {
                    let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
                    log.push(request.clone());
                    // Only the token of the last login since "end" is taken.
                    let logins = log.iter().filter(|r| r.starts_with("POST ")).count();
                    let ended = log.iter().rposition(|r| r == "end");
                    let last = log.iter().rposition(|r| r.starts_with("POST "));
                    let live = last > ended
                        && request.contains(&format!("Bearer acct-token-{logins}\r\n"));
                    // After "down", the check page gives no verdict.
                    if request.starts_with("GET /me ") && log.iter().any(|r| r == "down") {
                        ("500 Internal Server Error", String::new())
                    } else if request.starts_with("POST ") {
                        ("200 OK", format!(r#"{{"token":"acct-token-{logins}"}}"#))
                    } else if !live && request.starts_with("GET /portal ") {
                        ("302 Found\r\nLocation: /login", String::new())
                    } else if !live {
                        ("401 Unauthorized", "Please sign in".to_string())
                    } else {
                        ("200 OK", "signed in as carol".to_string())
                    }
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        Ok((addr, seen))
    }

    /// A rig where `carol` signs in by itself.
    async fn account_rig() -> Result<Rig, Box<dyn std::error::Error>> {
        let (addr, seen) = account_app().await?;
        let mut rig = Rig::new(json!({})).await?;
        rig.base = format!("http://{addr}");
        rig.seen = seen;
        rig.policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let hosts = [rig.base.clone()];
        rig.store.set_kv(
            domain::AUTHZ_SETTINGS_KEY,
            &json!({ "config": { "identities": [{ "name": "carol", "headers": {} }] } })
                .to_string(),
            2,
        )?;
        let rule = serde_json::from_value(json!({
            "id": "r-carol",
            "name": "carol login",
            "enabled": true,
            "tools": ["scanner"],
            "url_scope": "",
            "actions": [{
                "kind": "login_macro",
                "steps": [{
                    "method": "POST",
                    "url": format!("{}/signin", rig.base),
                    "headers": [],
                    "body": "",
                    "extractor": {
                        "kind": "json_pointer",
                        "pointer": "/token",
                        "header_name": "Authorization",
                        "value_prefix": "Bearer "
                    }
                }],
                "check": {
                    "invalid_statuses": [401],
                    "page": { "url": format!("{}/me", rig.base), "holds": "signed in as carol" }
                },
                "account": "carol",
                "hosts": hosts
            }]
        }))?;
        proxy::session_rules::save_session_rules(&rig.store, &[rule])?;
        Ok(rig)
    }

    fn logins_sent(rig: &Rig) -> usize {
        rig.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|r| r.starts_with("POST "))
            .count()
    }

    #[tokio::test]
    async fn the_calls_of_a_run_share_three_sign_ins_of_an_account() -> TestResult {
        let rig = account_rig().await?;
        let arguments = json!({ "url": format!("{}/orders/7", rig.base),
                                "baseline_role": "carol", "test_role": "anon" });
        for _ in 0..5 {
            // The app ends every session between the calls.
            rig.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("end".to_string());
            // A call that may not sign in any more says so as its result.
            let _ = rig.run(arguments.clone()).await;
        }
        assert_eq!(logins_sent(&rig), 3);
        Ok(())
    }

    /// The login rule lists only 401, so only the access check's reading sees the redirect.
    #[tokio::test]
    async fn a_baseline_sent_to_sign_in_is_signed_in_again() -> TestResult {
        let rig = account_rig().await?;
        let arguments = json!({ "url": format!("{}/portal", rig.base),
                                "baseline_role": "carol", "test_role": "anon" });
        rig.run(arguments.clone()).await?;
        rig.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push("end".to_string());

        let again = rig.run(arguments).await?;

        assert_eq!(logins_sent(&rig), 2);
        assert_eq!(again.answer["baseline_status"], 200, "{}", again.answer);
        Ok(())
    }

    #[tokio::test]
    async fn a_write_of_unknown_standing_is_not_repeated_without_a_login() -> TestResult {
        let rig = account_rig().await?;
        rig.store.set_kv(
            domain::AUTHZ_SETTINGS_KEY,
            &json!({ "config": {
                "identities": [{ "name": "carol", "headers": {} }],
                "roleHosts": { "user_a": [rig.base] },
                "includeUnsafeMethods": true,
                "testUnauthenticated": false,
            }})
            .to_string(),
            3,
        )?;
        let arguments = |method: &str| {
            json!({ "url": format!("{}/orders/7", rig.base), "method": method,
                    "baseline_role": "carol", "test_role": "user_a" })
        };
        rig.run(arguments("GET")).await?;
        rig.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push("down".to_string());

        let said = rig.run(arguments("PUT")).await?;

        let seen = rig.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let writes: Vec<&String> = seen.iter().filter(|r| r.starts_with("PUT ")).collect();
        assert!(!writes.is_empty(), "{}", said.answer);
        assert!(
            writes
                .iter()
                .all(|r| r.to_ascii_lowercase().contains("\nauthorization:")),
            "{writes:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_account_is_not_sent_through_another_proxy() -> TestResult {
        let rig = account_rig().await?;
        let said = diff_auth_roles(
            &json!({ "url": format!("{}/orders/7", rig.base),
                     "baseline_role": "carol", "test_role": "anon" }),
            Services {
                policy: &rig.policy,
                pacer: &rig.pacer,
                store: &rig.store,
                blobs: None,
                bus: &rig.bus,
                vault: &rig.vault,
                sessions: &rig.sessions,
                logins: &rig.logins,
                proxy: Some(ProxyRoute::External(
                    "http://127.0.0.1:1",
                    &proxy::Upstream::direct(),
                )),
            },
        )
        .await
        .map(|_| ());
        assert!(said.is_err_and(|e| e.contains("proxy")));
        assert_eq!(rig.sent(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_call_that_cannot_be_compared_sends_nothing() -> TestResult {
        let rig = Rig::new(json!({})).await?;
        let url = format!("{}/orders/7", rig.base);
        for (arguments, said) in [
            (json!({ "url": url }), "baseline_role"),
            (
                json!({ "url": url, "baseline_role": "user_a" }),
                "test_role",
            ),
            (
                json!({ "url": url, "baseline_role": "user_a", "test_role": "USER_A" }),
                "two different roles",
            ),
            (
                json!({ "url": url, "baseline_role": "user_a", "test_role": "admin" }),
                "admin",
            ),
            (
                json!({ "url": url, "baseline_role": "admin", "test_role": "user_a" }),
                "admin",
            ),
            (
                json!({ "url": "http://elsewhere.test/", "baseline_role": "user_a",
                        "test_role": "user_b" }),
                "bound to",
            ),
            (
                json!({ "url": url, "method": "DELETE", "baseline_role": "user_a",
                        "test_role": "user_b" }),
                "may change data",
            ),
        ] {
            let why = rig.run(arguments.clone()).await.err().unwrap_or_default();
            assert!(why.contains(said), "{arguments}: {why}");
        }
        assert_eq!(rig.sent(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn the_verdict_and_reason_are_those_of_the_authorization_check() -> TestResult {
        // The owner comes back to the other role and not to a visitor.
        let rig = Rig::new(json!({})).await?;
        let url = format!("{}/orders/7", rig.base);
        let found = rig
            .run(json!({ "url": url, "baseline_role": "user_a", "test_role": "user_b" }))
            .await?;
        assert_eq!(found.answer["verdict"], "bypassed", "{}", found.answer);
        assert_eq!(found.answer["baseline_status"], 200);
        assert_eq!(found.answer["test_status"], 200);
        assert_eq!(found.shown.len(), 2);
        assert_eq!(rig.sent(), 3, "the visitor, then each role");

        // A value saved for the baseline role counts, under its name.
        let rig = Rig::new(json!({ "user_a": { "values": ["no-such-value"] } })).await?;
        let found = rig
            .run(json!({ "url": format!("{}/orders/7", rig.base),
                         "baseline_role": "user_a", "test_role": "user_b" }))
            .await?;
        assert_eq!(found.answer["verdict"], "uncertain", "{}", found.answer);

        // `anon` is the visitor.
        let rig = Rig::new(json!({})).await?;
        let found = rig
            .run(json!({ "url": format!("{}/orders/7", rig.base),
                         "baseline_role": "user_a", "test_role": "anon" }))
            .await?;
        assert_eq!(found.answer["verdict"], "enforced", "{}", found.answer);
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_baseline_gives_no_verdict() -> TestResult {
        let rig = Rig::new(json!({})).await?;
        let found = rig
            .run(json!({ "url": format!("{}/gone", rig.base),
                         "baseline_role": "user_a", "test_role": "user_b" }))
            .await?;
        assert_eq!(found.answer["verdict"], Value::Null);
        assert!(
            found.answer["reason"]
                .as_str()
                .is_some_and(|why| why.contains("no verdict")),
            "{}",
            found.answer
        );
        assert_eq!(rig.sent(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_baseline_that_looks_signed_out_gives_no_verdict() -> TestResult {
        let rig = Rig::new(json!({})).await?;
        let found = rig
            .run(json!({ "url": format!("{}/lapsed", rig.base),
                         "baseline_role": "user_a", "test_role": "user_b" }))
            .await?;
        assert_eq!(found.answer["verdict"], Value::Null, "{}", found.answer);
        assert!(
            found.answer["reason"]
                .as_str()
                .is_some_and(|why| why.contains("signed out")),
            "{}",
            found.answer
        );
        assert_eq!(rig.sent(), 1);
        Ok(())
    }

    /// An answer to a token that has run out is not the account's page.
    #[tokio::test]
    async fn a_baseline_whose_token_has_run_out_gives_no_verdict() -> TestResult {
        let rig = Rig::new(json!({})).await?;
        // `exp` is 1970.
        rig.vault.set_role_credential(
            AuthRole::UserA,
            "Authorization",
            "Bearer eyJhbGciOiJub25lIn0.eyJleHAiOjF9.c2ln",
        )?;
        let found = rig
            .run(json!({ "url": format!("{}/orders/7", rig.base),
                         "baseline_role": "user_a", "test_role": "user_b" }))
            .await?;
        assert_eq!(found.answer["verdict"], Value::Null, "{}", found.answer);
        Ok(())
    }

    /// The person's "also without a login" holds for a write too.
    #[tokio::test]
    async fn a_write_is_checked_without_a_login_when_the_person_allows_it() -> TestResult {
        let rig = Rig::new(json!({})).await?;
        rig.store.set_kv(
            domain::AUTHZ_SETTINGS_KEY,
            &json!({ "config": {
                "roleHosts": { "user_a": [rig.base], "user_b": [rig.base] },
                "includeUnsafeMethods": true,
                "testUnauthenticated": true,
            }})
            .to_string(),
            2,
        )?;
        let found = rig
            .run(
                json!({ "url": format!("{}/search", rig.base), "method": "POST",
                         "baseline_role": "user_a", "test_role": "user_b" }),
            )
            .await?;
        assert_eq!(
            rig.sent(),
            3,
            "each role, then the visitor: {}",
            found.answer
        );
        assert_eq!(found.answer["verdict"], "public", "{}", found.answer);
        Ok(())
    }
}
