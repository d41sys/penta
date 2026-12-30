//! Accounts that sign in by themselves: a login test against a check page that passes for
//! anyone, a comparison whose baseline is the page a visitor gets, and the control a proof
//! cites.

use std::sync::Arc;

use agent::{AgentMessage, AutonomousRunOptions, ProxyRoute, RetestCheck, run_retest};
use domain::{HeaderList, WorkspaceStore};
use policy::{EgressPacer, NoiseProfile, ScopePolicy};
use proxy::session_rules::{SessionRule, save_session_rules};
use proxy::{
    AccountSend, Caller, LoginContext, LoginUsers, ReplayOptions, ReplayRequest, ReplayResponse,
    SessionRegistry, SignInMode, SignInWhy, Standing, account_login, account_rules,
    confirm_standing, login_users, recorded_account, send_as, test_login,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use crate::account_server::{assert_no_secret, locked, login_rule, logins_of, requests, seed};
use crate::account_tools::{Env, Step, TestResult, Told, call, result_in};

const ATTACK: &str = "/leaky/bob-1";
const CONTROL: &str = "/leaky/alice-1";

#[tokio::test]
async fn a_login_test_does_not_pass_a_check_page_anyone_passes() -> TestResult {
    let env = Env::new().await?;
    locked(&env.app).soft = true;
    let mut rule = serde_json::to_value(login_rule(env.addr, "alice", "alice", true)?)?;
    // Both the account's answer and a visitor's hold this.
    rule["actions"][0]["check"]["page"] = json!({ "url": env.url("/data/1"), "holds": "a" });
    save_session_rules(&env.store, &[serde_json::from_value(rule)?])?;
    let sessions = SessionRegistry::new();
    let policy = env.policy();
    let ctx = LoginContext {
        policy: &policy,
        store: &env.store,
        blobs: Some(&env.blobs),
        bus: None,
        vault_broker: None,
    };

    let report = test_login(&ctx, &sessions, "r-alice").await;

    assert_eq!(report.outcome, Err(SignInWhy::PageProvesNothing));
    Ok(())
}

#[tokio::test]
async fn a_baseline_that_is_the_page_a_visitor_gets_gives_no_verdict() -> TestResult {
    let env = Env::new().await?;
    {
        let mut app = locked(&env.app);
        app.soft = true;
        // Alice's session ends as her request arrives, and the answer is a 200.
        app.ends.push((false, "/data/1", "alice"));
    }

    let told = env
        .run(vec![call(
            "diff_auth_roles",
            json!({ "url": env.url("/data/1"), "baseline_role": "alice", "test_role": "bob" }),
        )])
        .await?;

    let result = told.result(1)?;
    assert!(result.contains("no verdict"), "{result}");
    Ok(())
}

fn traffic_id(messages: &[AgentMessage], n: usize) -> i64 {
    result_in(messages, n)
        .and_then(|result| result.split_once("traffic_id="))
        .and_then(|(_, rest)| {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .unwrap_or(0)
}

/// Alice reads bob's record, with `cited` sent second and cited as the control.
async fn proof_citing(env: &Env, cited: Step) -> TestResult<Told> {
    proof_with(env, "bob", ATTACK, CONTROL, cited).await
}

/// `proof_citing`, of alice reading `attack` with `victim` named as whose it is.
async fn proof_with(
    env: &Env,
    victim: &'static str,
    attack: &str,
    control: &str,
    cited: Step,
) -> TestResult<Told> {
    // The address it reads names whose record it is.
    let owner = attack
        .rsplit('/')
        .next()
        .and_then(|name| name.split('-').next());
    let pattern = format!("{}\\.lee@corp\\.test", owner.unwrap_or_default());
    let first = env.get(attack, "alice");
    let attack = env.url(attack);
    let control = env.url(control);
    let submit: Step = Box::new(move |told| {
        (
            "verify_poc",
            json!({
                "finding_id": "F-1",
                "title": "alice reads bob's record",
                "cwe": "CWE-639",
                "summary": "The record is given to any signed-in user.",
                "cvss_metrics": {
                    "AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
                    "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
                },
                "attack": { "method": "GET", "url": attack, "role": "alice" },
                "control": { "method": "GET", "url": control, "role": "alice" },
                "victim_role": victim,
                "oracle": { "type": "body_regex", "pattern": pattern },
                "evidence": { "traffic_ids": [traffic_id(told, 1)] },
                "counterevidence": {
                    "control_traffic_id": traffic_id(told, 2),
                    "note": "alice's own record does not name bob"
                }
            }),
        )
    });
    env.run(vec![first, cited, submit]).await
}

fn status(env: &Env) -> TestResult<Vec<String>> {
    Ok(env
        .store
        .list_findings()?
        .into_iter()
        .map(|finding| finding.status)
        .collect())
}

#[tokio::test]
async fn a_control_another_account_sent_dismisses_the_finding() -> TestResult {
    let env = Env::new().await?;

    let told = proof_citing(&env, env.get(CONTROL, "bob")).await?;

    let result = told.result(3)?;
    assert!(result.contains("sent as somebody else"), "{result}");
    assert_eq!(status(&env)?, ["dismissed"], "{result}");
    Ok(())
}

#[tokio::test]
async fn a_control_whose_sender_is_not_known_holds_the_finding() -> TestResult {
    let env = Env::new().await?;
    let own_cookie = call(
        "http_request",
        json!({ "url": env.url(CONTROL), "headers": { "Cookie": "sid=typed-by-hand" } }),
    );

    let told = proof_citing(&env, own_cookie).await?;

    let result = told.result(3)?;
    assert!(result.contains("cannot say whose session"), "{result}");
    assert_eq!(status(&env)?, ["candidate"], "{result}");
    assert_eq!(logins_of(&env.app, "bob"), 0, "nothing was sent: {result}");
    Ok(())
}

#[tokio::test]
async fn a_proof_that_sets_its_own_credential_beside_a_role_sends_nothing() -> TestResult {
    let env = Env::new().await?;
    let side = |path: &str| {
        json!({
            "method": "GET", "url": env.url(path), "role": "alice",
            "headers": { "Authorization": "Bearer my-own-token" }
        })
    };
    let arguments: Value = json!({
        "finding_id": "F-1",
        "title": "t",
        "cwe": "CWE-639",
        "summary": "s",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
            "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"
        },
        "attack": side(ATTACK),
        "control": side(CONTROL),
        "oracle": { "type": "body_regex", "pattern": "access_token" },
        "evidence": { "traffic_ids": [1] },
        "counterevidence": { "control_traffic_id": 1, "note": "n" }
    });

    let told = env.run(vec![call("verify_poc", arguments)]).await?;

    let result = told.result(1)?;
    assert!(
        result.contains("also sets 'Authorization'") && result.contains("Nothing was sent"),
        "{result}"
    );
    assert!(requests(&env.app, "").is_empty(), "{result}");
    Ok(())
}

/// `rule` of the practice workspace, edited, as a rule of its own.
fn rule(env: &Env, id: &str, name: &str, account: Option<&str>) -> TestResult<SessionRule> {
    let mut rule = serde_json::to_value(login_rule(env.addr, "alice", "alice", true)?)?;
    rule["id"] = json!(id);
    rule["name"] = json!(name);
    rule["actions"][0]["account"] = json!(account);
    Ok(serde_json::from_value(rule)?)
}

fn marked(name: &str) -> HeaderList {
    [("Cookie".to_string(), format!("sid=[SESSION:{name}]"))]
        .into_iter()
        .collect()
}

#[tokio::test]
async fn a_recorded_session_is_refused_only_for_its_own_login() -> TestResult {
    let env = Env::new().await?;
    let url = Url::parse(&env.url("/data/1"))?;
    // An account that may not go to this server, listed before bob's.
    let mut far = serde_json::to_value(rule(&env, "r-far", "far login", Some("far"))?)?;
    far["actions"][0]["hosts"] = json!(["http://elsewhere.invalid"]);
    far["actions"][0]["check"]["page"]["url"] = json!("http://elsewhere.invalid/me");
    let plain = rule(&env, "r-plain", "plain login", None)?;
    let bob = login_rule(env.addr, "bob", "bob", true)?;
    save_session_rules(&env.store, &[serde_json::from_value(far)?, plain, bob])?;

    // A login without an account is sent the old way.
    assert!(recorded_account(&env.store, &url, &marked("plain login"))?.is_none());
    let found = recorded_account(&env.store, &url, &marked("bob login"))?;
    assert!(found.is_some(), "bob's row finds bob");
    let refused = recorded_account(&env.store, &url, &marked("far login"))
        .err()
        .unwrap_or_default();
    assert!(refused.contains("far"), "{refused}");

    // A disabled rule's session is still its account's: it is not sent as anyone else.
    let mut off = serde_json::to_value(login_rule(env.addr, "bob", "bob", true)?)?;
    off["enabled"] = json!(false);
    save_session_rules(&env.store, &[serde_json::from_value(off)?])?;
    let refused = recorded_account(&env.store, &url, &marked("bob login"))
        .err()
        .unwrap_or_default();
    assert!(refused.contains("bob"), "{refused}");
    Ok(())
}

#[tokio::test]
async fn a_marker_two_rules_write_is_nobodys() -> TestResult {
    let env = Env::new().await?;
    let url = Url::parse(&env.url("/data/1"))?;
    let alice = rule(&env, "r-alice", "Rule 2", Some("alice"))?;
    let mut bob = serde_json::to_value(login_rule(env.addr, "bob", "bob", true)?)?;
    bob["name"] = json!("Rule 2");
    save_session_rules(&env.store, &[alice, serde_json::from_value(bob)?])?;

    let refused = recorded_account(&env.store, &url, &marked("Rule 2"))
        .err()
        .unwrap_or_default();
    assert!(refused.contains("rename one"), "{refused}");

    // The gate, given bob's row as alice's control, holds the finding.
    let told = proof_citing(&env, env.get(CONTROL, "bob")).await?;
    let result = told.result(3)?;
    assert!(result.contains("rename one"), "{result}");
    assert_eq!(status(&env)?, ["candidate"], "{result}");
    Ok(())
}

/// Alice's session as `check page` sees it after one send to `url` of her account.
async fn standing_of(
    env: &Env,
    policy: &ScopePolicy,
    sessions: &SessionRegistry,
    url: &Url,
) -> TestResult<(ReplayResponse, Standing, Option<&'static str>)> {
    let account = account_login(&env.store, "alice", url)
        .map_err(|why| why.to_string())?
        .ok_or("no login")?;
    let request = ReplayRequest {
        method: "GET".to_string(),
        url: url.to_string(),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let send = || AccountSend {
        ctx: LoginContext {
            policy,
            store: &env.store,
            blobs: Some(&env.blobs),
            bus: None,
            vault_broker: None,
        },
        sessions,
        caller: Caller::Operator,
        sign_in: SignInMode::May,
        refused: &|_| false,
        tested: &[],
    };
    let answer = send_as(&account, &request, send(), ReplayOptions::default()).await?;
    let (standing, doubt) = confirm_standing(&account, answer.by, url, &send()).await;
    Ok((answer.response, standing, doubt))
}

/// A check page that passes for any session cookie, and for nobody without one.
async fn session_page() -> std::io::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut read = vec![0; 4096];
            let n = stream.read(&mut read).await.unwrap_or(0);
            let answer = if String::from_utf8_lossy(&read[..n]).contains("sid=") {
                "HTTP/1.1 200 OK\r\nContent-Length: 27\r\n\r\nyou are signed in as alice\n"
            } else {
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
            };
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn a_check_page_on_another_origin_is_named_as_the_reason() -> TestResult {
    let env = Env::new().await?;
    // Another port of the same host: the cookie goes there, the origin differs.
    let other = format!("http://{}", session_page().await?);
    let mut alice = serde_json::to_value(login_rule(env.addr, "alice", "alice", true)?)?;
    alice["actions"][0]["check"]["page"]["url"] = json!(format!("{other}/me"));
    alice["actions"][0]["hosts"] = json!([format!("http://{}", env.addr), other]);
    save_session_rules(&env.store, &[serde_json::from_value(alice)?])?;
    let settings = env
        .store
        .get_kv(domain::AUTHZ_SETTINGS_KEY)?
        .ok_or("no saved roles")?;
    let mut settings: Value = serde_json::from_str(&settings)?;
    settings["config"]["roleHosts"]["alice"] = json!([format!("http://{}", env.addr), other]);
    env.store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), 2)?;
    let policy = ScopePolicy::new(
        vec![
            env.addr.to_string(),
            other.trim_start_matches("http://").to_string(),
        ],
        vec![],
        true,
    );
    let url = Url::parse(&env.url("/data/1"))?;

    let (_, standing, doubt) = standing_of(&env, &policy, &SessionRegistry::new(), &url).await?;

    assert_eq!(standing, Standing::Unknown);
    let doubt = doubt.unwrap_or_default();
    assert!(doubt.contains("pick a check page"), "{doubt}");
    Ok(())
}

/// A diff of `/data/1` between alice and bob, both signed in, after the check page went down.
async fn diff_with_the_check_page_down(env: &Env) -> TestResult<String> {
    let app = env.app.clone();
    let url = env.url("/data/1");
    let diff: Step = Box::new(move |_| {
        locked(&app).page_down = true;
        (
            "diff_auth_roles",
            json!({ "url": url, "baseline_role": "alice", "test_role": "bob" }),
        )
    });
    let told = env
        .run(vec![
            env.get("/data/2", "alice"),
            env.get("/data/2", "bob"),
            diff,
        ])
        .await?;
    Ok(told.result(3)?.to_string())
}

#[tokio::test]
async fn an_answer_a_visitor_is_refused_needs_no_standing_to_be_compared() -> TestResult {
    let env = Env::new().await?;

    let result = diff_with_the_check_page_down(&env).await?;

    assert!(result.contains("baseline_status"), "{result}");
    assert!(!result.contains("baseline role"), "{result}");
    Ok(())
}

#[tokio::test]
async fn a_baseline_of_unknown_standing_is_not_called_signed_out() -> TestResult {
    let env = Env::new().await?;
    // A visitor gets a 200 here, so the status shows nothing.
    locked(&env.app).soft = true;

    let result = diff_with_the_check_page_down(&env).await?;

    assert!(result.contains("still signed in is not known"), "{result}");
    assert!(!result.contains("looks signed out"), "{result}");
    Ok(())
}

#[tokio::test]
async fn a_session_the_check_page_turns_away_is_signed_in_again_by_the_next_send() -> TestResult {
    let env = Env::new().await?;
    locked(&env.app).soft = true;
    let url = Url::parse(&env.url("/data/1"))?;
    let policy = env.policy();
    let sessions = SessionRegistry::new();
    standing_of(&env, &policy, &sessions, &url).await?;
    locked(&env.app).end("alice");

    let (_, standing, _) = standing_of(&env, &policy, &sessions, &url).await?;
    assert_eq!(standing, Standing::Dead);
    let (next, standing, _) = standing_of(&env, &policy, &sessions, &url).await?;

    assert_eq!(standing, Standing::Alive);
    assert_eq!(logins_of(&env.app, "alice"), 2);
    assert!(next.body_utf8.contains("data for alice"));
    Ok(())
}

#[tokio::test]
async fn an_answer_nobody_checked_says_so() -> TestResult {
    let env = Env::new().await?;

    let told = env.run(vec![env.get("/data/1", "alice")]).await?;

    let result = told.result(1)?;
    assert!(result.contains("session=not checked"), "{result}");
    Ok(())
}

#[tokio::test]
async fn a_retest_stores_no_secret_the_server_answered_with() -> TestResult {
    let env = Env::new().await?;
    let side = |path: &str| json!({ "method": "GET", "url": env.url(path), "account": "alice" });
    // `/api/token` answers with a new session and new tokens.
    let check: RetestCheck = serde_json::from_value(json!({
        "proof": {
            "attack": side("/api/token"),
            "control": side("/data/1"),
            "oracle": { "type": "body_regex", "pattern": "access_token" }
        },
        "control_then": { "status": 200, "body": "data for alice" }
    }))?;

    let report = run_retest(
        &env.policy(),
        &check,
        ProxyRoute::History {
            store: &env.store,
            blobs: Some(&env.blobs),
        },
        Some(&env.vault),
        None,
        &SessionRegistry::new(),
    )
    .await;

    assert!(report.attack.is_some(), "{}", report.summary);
    let evidence = String::from_utf8(report.evidence_json())?;
    assert!(
        locked(&env.app).issued.len() >= 5,
        "the tokens were handed out"
    );
    assert_no_secret(&env.app, env.dir.path(), &[evidence, report.summary])?;
    Ok(())
}

#[tokio::test]
async fn two_roles_of_one_user_prove_no_access_flaw() -> TestResult {
    let env = Env::new().await?;
    let settings = env
        .store
        .get_kv(domain::AUTHZ_SETTINGS_KEY)?
        .ok_or("no saved roles")?;
    let mut settings: Value = serde_json::from_str(&settings)?;
    let hosts = json!([format!("http://{}", env.addr)]);
    settings["config"]["roleHosts"]["alice-admin"] = hosts;
    env.store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), 2)?;
    let admin = rule(&env, "r-admin", "admin login", Some("alice-admin"))?;
    let alice = login_rule(env.addr, "alice", "alice", true)?;
    save_session_rules(&env.store, &[alice, admin])?;

    // Alice reads her own record; her other role must not stand for another person's.
    let control = env.get("/data/1", "alice");
    let told = proof_with(&env, "alice-admin", CONTROL, "/data/1", control).await?;

    let result = told.result(3)?;
    assert_ne!(status(&env)?, ["verified"], "{result}");
    assert!(
        result.contains("'alice' and 'alice-admin' sign in the same user"),
        "{result}"
    );

    // A login whose user name cannot be read is not known to be anybody else.
    let mut unread = serde_json::to_value(rule(&env, "r-admin", "admin login", Some("eve"))?)?;
    unread["actions"][0]["steps"][0]["body"] = json!("j_who=eve&password=x");
    let bob = login_rule(env.addr, "bob", "bob", true)?;
    save_session_rules(&env.store, &[serde_json::from_value(unread)?, bob])?;
    assert_eq!(login_users(&env.store, "bob", "eve")?, LoginUsers::Unknown);
    Ok(())
}

/// The saved authorization settings, changed.
fn settings(env: &Env, change: impl FnOnce(&mut Value)) -> TestResult<()> {
    let held = env
        .store
        .get_kv(domain::AUTHZ_SETTINGS_KEY)?
        .ok_or("no saved roles")?;
    let mut held: Value = serde_json::from_str(&held)?;
    change(&mut held["config"]);
    env.store
        .set_kv(domain::AUTHZ_SETTINGS_KEY, &held.to_string(), 2)?;
    Ok(())
}

#[test]
fn a_submit_button_does_not_make_two_users_one() -> TestResult<()> {
    let dir = tempfile::tempdir()?;
    let store = WorkspaceStore::open(dir.path().join("workspace.sqlite"))?;
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
    let typed = |account: &str| -> TestResult<SessionRule> {
        let mut rule = serde_json::to_value(login_rule(addr, account, account, true)?)?;
        rule["actions"][0]["steps"][0]["body"] = json!(format!("username={account}&login=Sign+in"));
        Ok(serde_json::from_value(rule)?)
    };
    save_session_rules(&store, &[typed("alice")?, typed("bob")?])?;

    assert_eq!(login_users(&store, "alice", "bob")?, LoginUsers::Different);
    // The pane's warning reads the logins the same way.
    let warned = account_rules(&store)?;
    assert!(
        warned.iter().all(|rule| rule.same_user_as.is_empty()),
        "{warned:?}"
    );
    Ok(())
}

/// The practice site behind a login whose user field is named `nick`.
async fn nick_login(site: std::net::SocketAddr) -> std::io::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut read = vec![0; 4096];
            let n = stream.read(&mut read).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&read[..n]).replace("nick=", "user=");
            let Ok(mut onward) = tokio::net::TcpStream::connect(site).await else {
                continue;
            };
            let _ = onward.write_all(request.as_bytes()).await;
            let mut answer = Vec::new();
            let _ = onward.read_to_end(&mut answer).await;
            let _ = stream.write_all(&answer).await;
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn logins_that_cannot_be_read_need_a_named_value_each() -> TestResult {
    // Nothing named; values the answer holds, under names in another case; values it does not.
    for named in [
        None,
        Some(("Alice", "Bob", ".lee@corp.test")),
        Some(("alice", "bob", "-only")),
    ] {
        let mut env = Env::new().await?;
        // Everything goes through the front, which the run's scope then names.
        env.addr = nick_login(env.addr).await?;
        seed(&env.store, env.addr)?;
        let mut bob = serde_json::to_value(login_rule(env.addr, "bob", "bob", true)?)?;
        let step = &mut bob["actions"][0]["steps"][0];
        let body = step["body"]
            .as_str()
            .ok_or("no body")?
            .replace("user=", "nick=");
        step["body"] = json!(body);
        let alice = login_rule(env.addr, "alice", "alice", true)?;
        save_session_rules(&env.store, &[alice, serde_json::from_value(bob)?])?;
        settings(&env, |config| {
            if let Some((alice, bob, value)) = named {
                config["accounts"] = json!({
                    alice: { "values": [format!("alice{value}")] },
                    bob: { "values": [format!("bob{value}")] },
                });
            }
        })?;
        assert_eq!(
            login_users(&env.store, "alice", "bob")?,
            LoginUsers::Unknown
        );

        let told = proof_citing(&env, env.get(CONTROL, "alice")).await?;

        let result = told.result(3)?;
        if named.is_some_and(|(_, _, value)| value == ".lee@corp.test") {
            assert_eq!(status(&env)?, ["verified"], "{result}");
            continue;
        }
        // The owner and e-mail of the victim's answer prove nothing here.
        assert_ne!(status(&env)?, ["verified"], "{result}");
        if named.is_some() {
            assert!(
                result.to_string().contains("Only the values named"),
                "{result}"
            );
        } else {
            assert!(
                result.contains("'alice' and 'bob' sign in different users"),
                "{result}"
            );
            assert!(result.contains("name a value"), "{result}");
        }
    }
    Ok(())
}

/// A site whose check page gives no verdict the first time and then turns everyone away, and
/// whose `/clear` takes the session cookie back.
async fn clearing_site() -> std::io::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let mut signed_in = false;
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut read = vec![0; 4096];
            let n = stream.read(&mut read).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&read[..n]).into_owned();
            let (status, cookie) = if request.starts_with("POST /login ") {
                signed_in = true;
                ("200 OK", "Set-Cookie: sid=unproven-Qx71; Path=/\r\n")
            } else if request.starts_with("GET /clear ") {
                ("200 OK", "Set-Cookie: sid=; Max-Age=0; Path=/\r\n")
            } else if !request.starts_with("GET /me ") {
                ("200 OK", "")
            } else if signed_in && request.contains("sid=") {
                // Only the look right after the login.
                signed_in = false;
                ("500 Internal Server Error", "")
            } else {
                ("401 Unauthorized", "")
            };
            let answer = format!(
                "HTTP/1.1 {status}\r\n{cookie}Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    Ok(addr)
}

fn failures(env: &Env) -> TestResult<u32> {
    Ok(env
        .store
        .login_record("account:alice", 0, 10)?
        .failures_in_a_row)
}

#[tokio::test]
async fn a_session_nothing_proved_is_counted_once_however_it_is_dropped() -> TestResult {
    // The check page ends it, or the server's answer clears it.
    for dropped in ["check page", "cleared"] {
        let env = Env::new().await?;
        let site = clearing_site().await?;
        let rule = login_rule(site, "alice", "alice", true)?;
        let mut rule = serde_json::to_value(rule)?;
        rule["actions"][0]["steps"][0]["extractor"] = json!({ "kind": "set_cookie_only" });
        save_session_rules(&env.store, &[serde_json::from_value(rule)?])?;
        settings(&env, |config| {
            config["roleHosts"]["alice"] = json!([format!("http://{site}")]);
        })?;
        let policy = ScopePolicy::new(vec![site.to_string()], vec![], true);
        let sessions = SessionRegistry::new();
        let ctx = || LoginContext {
            policy: &policy,
            store: &env.store,
            blobs: Some(&env.blobs),
            bus: None,
            vault_broker: None,
        };
        let path = if dropped == "cleared" {
            "clear"
        } else {
            "data"
        };
        let url = Url::parse(&format!("http://{site}/{path}"))?;
        let account = account_login(&env.store, "alice", &url)
            .map_err(|why| why.to_string())?
            .ok_or("no login")?;
        let request = ReplayRequest {
            method: "GET".to_string(),
            url: url.to_string(),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        let send = || AccountSend {
            ctx: ctx(),
            sessions: &sessions,
            caller: Caller::Operator,
            sign_in: SignInMode::May,
            refused: &|_| false,
            tested: &[],
        };
        let first = send_as(&account, &request, send(), ReplayOptions::default()).await?;
        for _ in 0..2 {
            confirm_standing(&account, first.by, &url, &send()).await;
        }
        assert_eq!(failures(&env)?, 1, "{dropped}");
    }
    Ok(())
}

/// Every request of a run takes one leave of its pacer, those of a sign-in too: none goes
/// without, and none takes a second while it holds one.
#[tokio::test]
async fn every_request_of_an_account_tool_takes_the_pace_once() -> TestResult {
    let calls = [
        ("http_request", json!({ "role": "alice" })),
        (
            "diff_auth_roles",
            json!({ "baseline_role": "alice", "test_role": "bob" }),
        ),
    ];
    for (name, mut arguments) in calls {
        let env = Env::new().await?;
        arguments["url"] = json!(env.url("/data/1"));
        let pacer = Arc::new(EgressPacer::from_profile(NoiseProfile::Balanced));
        let options = AutonomousRunOptions::default().with_pacer(Arc::clone(&pacer));

        env.run_as(vec![call(name, arguments)], None, &options)
            .await?;

        let leaves: u64 = pacer
            .host_stats()
            .iter()
            .map(|host| host.requests_total)
            .sum();
        let sent = requests(&env.app, "").len();
        assert!(logins_of(&env.app, "alice") > 0, "{name} signed in nobody");
        assert_eq!(leaves, sent as u64, "{name}");
    }
    Ok(())
}
