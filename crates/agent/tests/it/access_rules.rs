//! Rules of the access judgement that no proof case takes to a verdict of its own.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use agent::{
    GateContext, GateOutcome, ProxyRoute, RetestCheck, parse_submission, run_retest, submit_finding,
};
use domain::{BlobStore, RetestVerdict, TrafficRecord, WorkspaceStore};
use policy::ScopePolicy;
use protect::AgentVaultBroker;
use proxy::Upstream;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
/// Answers one request head, the nth the server got.
type Handler = Arc<dyn Fn(&str, usize) -> (u16, &'static str) + Send + Sync>;

const INVOICE: &str = r#"{"owner":"bob@corp.test","total":975}"#;
const PUBLIC: &str = "/api/invoices/102";

fn from(head: &str, who: &str) -> bool {
    head.contains(&format!("Bearer {who}-token"))
}

async fn serve(handler: Handler) -> TestResult<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let requests = AtomicUsize::new(0);
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut head = [0_u8; 4096];
            let Ok(n) = sock.read(&mut head).await else {
                continue;
            };
            let head = String::from_utf8_lossy(&head[..n]);
            let (status, body) = handler(&head, requests.fetch_add(1, Ordering::SeqCst));
            let answer = format!(
                "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(answer.as_bytes()).await;
        }
    });
    Ok(addr)
}

struct Run {
    note: Option<String>,
    store: WorkspaceStore,
    addr: SocketAddr,
    _dir: tempfile::TempDir,
}

impl Run {
    /// Retest the stored finding. The handles of the roles mean nothing to another broker, so
    /// the tokens are put back.
    async fn retest(&self, verdict: RetestVerdict) -> TestResult {
        let mut check: RetestCheck = serde_json::from_str(
            &self
                .store
                .finding_retest_check("F-A")?
                .ok_or("no retest check")?,
        )?;
        let token = |role: &str| ("Authorization".to_string(), format!("Bearer {role}-token"));
        check.proof.attack.headers.extend([token("ann")]);
        if let Some(victim) = &mut check.proof.victim {
            victim.headers.extend([token("bob")]);
        }
        let policy = ScopePolicy::new(vec![self.addr.to_string()], vec![], true);
        let report = run_retest(
            &policy,
            &check,
            ProxyRoute::Direct(&Upstream::direct()),
            Some(&AgentVaultBroker::ephemeral()),
            None,
            &proxy::SessionRegistry::new(),
        )
        .await;
        assert_eq!(report.verdict, verdict, "{}", report.summary);
        Ok(())
    }
}

/// Ann asks for Bob's invoice and submits it.
struct Setup {
    handler: Handler,
    /// The headers of the attack and the control; where they hold all of ann's, the attack is
    /// sent as ann by role.
    login: Value,
    path: &'static str,
    control: String,
    pattern: &'static str,
    /// The values the person saved.
    accounts: Value,
    /// The headers ann and bob send.
    identities: [Value; 2],
    victim: bool,
}

impl Setup {
    fn new(handler: Handler, login: Value, path: &'static str, pattern: &'static str) -> Self {
        Self {
            handler,
            login,
            path,
            // The other invoice, asked for with whatever else the attack sends.
            control: path.split_once('?').map_or_else(
                || "/api/invoices/101".to_string(),
                |(_, query)| format!("/api/invoices/101?{query}"),
            ),
            pattern,
            accounts: json!({}),
            identities: [
                json!({ "Authorization": "Bearer ann-token" }),
                json!({ "Authorization": "Bearer bob-token" }),
            ],
            victim: true,
        }
    }

    async fn submit(self) -> TestResult<Run> {
        let Self {
            handler,
            login,
            path,
            control,
            pattern,
            accounts,
            identities: [ann, bob],
            victim,
        } = self;
        let addr = serve(handler).await?;
        let dir = tempfile::tempdir()?;
        let blobs = BlobStore::open(dir.path().join("blobs"))?;
        let store = WorkspaceStore::open_in_memory()?;
        let hosts = [format!("http://{addr}")];
        store.set_kv(
            domain::AUTHZ_SETTINGS_KEY,
            &json!({ "config": {
                "identities": [
                    { "name": "ann", "headers": ann },
                    { "name": "bob", "headers": bob },
                ],
                "roleHosts": { "ann": hosts, "bob": hosts },
                "accounts": accounts,
            } })
            .to_string(),
            1,
        )?;
        let mut ids = Vec::new();
        for (path, status) in [(path, 200), (control.as_str(), 401)] {
            ids.push(store.record_traffic(&TrafficRecord {
                method: "GET".to_string(),
                host: addr.to_string(),
                path: path.to_string(),
                status_code: status,
                request_headers_json: serde_json::to_string(
                    &login.as_object().into_iter().flatten().collect::<Vec<_>>(),
                )?,
                scheme: domain::TrafficScheme::Http,
                ..TrafficRecord::default()
            })?);
        }
        let url = |path: &str| format!("http://{addr}{path}");
        let mut call = json!({
            "finding_id": "F-A", "title": "t", "cwe": "CWE-639", "summary": "s",
            "cvss_metrics": { "AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
                "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N" },
            "attack": { "method": "GET", "url": url(path), "headers": login },
            "control": { "method": "GET", "url": url(&control), "headers": login },
            "victim_role": "bob",
            "oracle": { "type": "body_regex", "pattern": pattern },
            "evidence": { "traffic_ids": [ids[0]] },
            "counterevidence": { "control_traffic_id": ids[1], "note": "n" }
        });
        // By role, so that the gate knows whose login the attack carries.
        let own = ann.as_object().ok_or("ann's headers")?;
        let mut rest = login.as_object().ok_or("headers")?.clone();
        if own
            .iter()
            .all(|(name, value)| rest.get(name) == Some(value))
        {
            rest.retain(|name, _| !own.contains_key(name));
            call["attack"]["headers"] = rest.into();
            call["attack"]["role"] = "ann".into();
        }
        if !victim && let Some(call) = call.as_object_mut() {
            call.remove("victim_role");
        }
        let mut parsed = parse_submission(&call)?;
        let vault = AgentVaultBroker::ephemeral();
        let applied = parsed.apply_roles(&store, &vault)?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            logins: &agent::RunLogins::default(),
            policy: &policy,
            store: &store,
            blobs: Some(&blobs),
            repo_root: None,
            proxy: None,
            vault: Some(&applied.vault),
            now_ms: 2,
        };
        let note =
            match submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await? {
                GateOutcome::Verified { .. } => None,
                GateOutcome::Open { note, .. } => Some(note.to_string()),
                GateOutcome::Dismissed { reason, .. } => Some(reason.note().to_string()),
            };
        Ok(Run {
            note,
            store,
            addr,
            _dir: dir,
        })
    }
}

async fn submit(
    handler: Handler,
    path: &'static str,
    pattern: &'static str,
    accounts: Value,
) -> TestResult<Run> {
    let ann = json!({ "Authorization": "Bearer ann-token" });
    submit_as(handler, ann, path, pattern, accounts).await
}

/// The same with `login` as the headers of the attack and the control.
async fn submit_as(
    handler: Handler,
    login: Value,
    path: &'static str,
    pattern: &'static str,
    accounts: Value,
) -> TestResult<Run> {
    Setup {
        accounts,
        ..Setup::new(handler, login, path, pattern)
    }
    .submit()
    .await
}

/// Signed-in accounts read any invoice.
fn shared(head: &str, _: usize) -> (u16, &'static str) {
    match () {
        () if !head.contains("Bearer ") => (401, "log in"),
        () if head.contains("/101") => (200, r#"{"owner":"ann@corp.test","total":40}"#),
        () => (200, INVOICE),
    }
}

const WHOSE: &str = "whose data came back is not shown";

#[tokio::test]
async fn each_rule_holds_a_proof_the_others_would_pass() -> TestResult {
    let owner = r#""owner":"bob@corp\.test""#;
    let nothing = json!({});
    let cases: [(&str, Handler, &str, &str, Value, &str); 5] = [
        (
            "the only value of the match is one the attack sent",
            Arc::new(shared),
            "/api/invoices/102?hint=bob@corp.test",
            r#""total":975|"owner":"[^"]*","total":975"#,
            json!({ "bob": { "values": ["bob@corp.test"] } }),
            WHOSE,
        ),
        (
            "the value is named for the attack's account too",
            Arc::new(shared),
            PUBLIC,
            owner,
            json!({ "ann": { "values": ["bob@corp.test"] }, "bob": { "values": ["bob@corp.test"] } }),
            WHOSE,
        ),
        (
            "the control's answer holds the owner too",
            Arc::new(|head, nth| match shared(head, nth) {
                (200, _) if head.contains("/101") => (200, r#"{"seen_by":"bob@corp.test"}"#),
                answer => answer,
            }),
            PUBLIC,
            owner,
            nothing.clone(),
            WHOSE,
        ),
        (
            "the victim is refused and the refusal names the owner",
            Arc::new(|head, nth| match shared(head, nth) {
                _ if from(head, "bob") => (403, INVOICE),
                answer => answer,
            }),
            PUBLIC,
            owner,
            nothing.clone(),
            WHOSE,
        ),
        (
            "the visitor is rate limited",
            Arc::new(|head, nth| match shared(head, nth) {
                (401, _) => (429, "slow down"),
                answer => answer,
            }),
            PUBLIC,
            owner,
            nothing.clone(),
            "what a visitor gets is not known",
        ),
    ];
    for (name, handler, path, pattern, accounts, expected) in cases {
        let note = submit(handler, path, pattern, accounts).await?.note;
        assert!(
            note.as_deref().is_some_and(|note| note.contains(expected)),
            "{name}: {note:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_attack_without_a_login_is_open_though_a_later_visitor_is_refused() -> TestResult {
    let run = submit_as(
        // Attack, control and replay are answered, whoever asks after them is not.
        Arc::new(|head, nth| match () {
            () if nth > 2 && !from(head, "bob") => (401, "log in"),
            () if head.contains("/101") => (200, "{}"),
            () => (200, INVOICE),
        }),
        json!({}),
        PUBLIC,
        r#""owner":"bob@corp\.test""#,
        json!({}),
    )
    .await?;
    let note = run.note.unwrap_or_default();
    assert!(note.contains("anyone gets this without a login"), "{note}");
    Ok(())
}

#[tokio::test]
async fn a_request_that_repeats_its_credential_is_not_sent_as_others() -> TestResult {
    let run = submit(
        Arc::new(shared),
        "/api/invoices/102?t=ann-token",
        r#""owner":"bob@corp\.test""#,
        json!({}),
    )
    .await?;
    let note = run.note.unwrap_or_default();
    assert!(note.contains("what a visitor gets is not known"), "{note}");
    Ok(())
}

#[tokio::test]
async fn the_exchanges_are_evidence_and_a_retest_asks_them_again() -> TestResult {
    let public = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let opened = Arc::clone(&public);
    let run = submit(
        Arc::new(move |head, nth| {
            if opened.load(Ordering::SeqCst) && !head.contains("/101") {
                (200, INVOICE)
            } else {
                shared(head, nth)
            }
        }),
        PUBLIC,
        r#""owner":"bob@corp\.test""#,
        json!({}),
    )
    .await?;
    assert_eq!(run.note, None);
    let notes: Vec<String> = run
        .store
        .list_finding_evidence(Some("F-A"))?
        .into_iter()
        .map(|row| row.note)
        .collect();
    for what in ["without a login", "sent as bob"] {
        assert!(notes.iter().any(|note| note.contains(what)), "{notes:?}");
    }

    for (open, verdict) in [
        (false, RetestVerdict::StillVulnerable),
        (true, RetestVerdict::Inconclusive),
    ] {
        public.store(open, Ordering::SeqCst);
        run.retest(verdict).await?;
    }
    Ok(())
}

const BOBS: &str = r#""owner":"bob@corp\.test""#;

#[tokio::test]
async fn what_a_visitor_reads_too_is_not_the_victims_alone() -> TestResult {
    // Anyone reads Bob's profile; only the flag differs for a signed-in account.
    let profile: Handler = Arc::new(|head, _| match () {
        () if head.contains("/101") => (200, r#"{"email":"ann@x.test","canFollow":true}"#),
        () if head.contains("Bearer ") => (200, r#"{"email":"bob@x.test","canFollow":true}"#),
        () => (200, r#"{"email":"bob@x.test","canFollow":false}"#),
    });
    let oracle = r#""email":"bob@x\.test","canFollow":true"#;
    let run = submit(Arc::clone(&profile), PUBLIC, oracle, json!({})).await?;
    let note = run.note.unwrap_or_default();
    assert!(note.contains("anyone gets this without a login"), "{note}");

    let named = json!({ "bob": { "values": ["bob@x.test"] } });
    let run = submit(profile, PUBLIC, oracle, named).await?;
    assert_eq!(run.note, None);
    let stored = run.store.list_finding_triages()?;
    assert!(
        stored[0].verification_note.contains("a leak to everyone"),
        "{stored:?}"
    );
    Ok(())
}

const BY_UUID: &str = "/invoice?invoice_id=9f8b2c1e-4d7a-4e21-9c3b-5a6d7e8f9012";
const OWN_UUID: &str = "/invoice?invoice_id=1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";

/// Bob's invoice under his number, to whoever is signed in or, with `public`, to anyone.
fn by_uuid(public: bool) -> Handler {
    Arc::new(move |head, _| match () {
        () if !public && !head.contains("Bearer ") => (401, "log in"),
        () if head.contains("9f8b2c1e") => (200, INVOICE),
        () if head.contains("1a2b3c4d") => (200, r#"{"owner":"ann@corp.test","total":40}"#),
        () => (400, "which one?"),
    })
}

#[tokio::test]
async fn an_id_the_control_differs_in_is_what_is_asked_for_not_a_login() -> TestResult {
    let ann = json!({ "Authorization": "Bearer ann-token" });
    let ask = |public| Setup {
        control: OWN_UUID.into(),
        ..Setup::new(by_uuid(public), ann.clone(), BY_UUID, BOBS)
    };
    assert_eq!(ask(false).submit().await?.note, None);
    let note = ask(true).submit().await?.note.unwrap_or_default();
    assert!(
        note.contains("does not show that anyone gets this"),
        "{note}"
    );

    // With no other credential the field may be the login: it is not sent on to others.
    let note = Setup {
        control: OWN_UUID.into(),
        ..Setup::new(by_uuid(true), json!({}), BY_UUID, BOBS)
    }
    .submit()
    .await?
    .note
    .unwrap_or_default();
    assert!(note.contains("may still carry a login"), "{note}");
    Ok(())
}

const SESSION: &str = "5c1d9e7a-3b2f-4a8c-9d6e-0f1a2b3c4d5e";
const APP_KEY: &str = "app-key-7f3a91c2";

/// Ann's session in the address is all it takes to read her record.
fn by_session() -> Handler {
    Arc::new(|head, _| match () {
        () if head.contains(SESSION) && !head.contains("n=2") => {
            (200, r#"{"owner":"ann@corp.test"}"#)
        }
        () => (200, "{}"),
    })
}

#[tokio::test]
async fn a_session_in_the_address_beside_a_shared_key_is_not_sent_as_others() -> TestResult {
    let key = json!({ "X-API-Key": APP_KEY });
    let named = json!({ "ann": { "values": ["ann@corp.test"] } });
    for (name, attack, control) in [
        (
            "the control lacks it",
            "/me?s=5c1d9e7a-3b2f-4a8c-9d6e-0f1a2b3c4d5e",
            "/me",
        ),
        (
            "the control's is no session, and `s` names no thing",
            "/me?s=5c1d9e7a-3b2f-4a8c-9d6e-0f1a2b3c4d5e",
            "/me?s=invalid",
        ),
        (
            "a name of a thing the control does not carry",
            "/me?visitor_id=5c1d9e7a-3b2f-4a8c-9d6e-0f1a2b3c4d5e",
            "/me",
        ),
        (
            "a name of a thing the control carries with the same value",
            "/me?visitor_id=5c1d9e7a-3b2f-4a8c-9d6e-0f1a2b3c4d5e&n=1",
            "/me?visitor_id=5c1d9e7a-3b2f-4a8c-9d6e-0f1a2b3c4d5e&n=2",
        ),
    ] {
        let note = Setup {
            control: control.into(),
            accounts: named.clone(),
            identities: [
                key.clone(),
                json!({ "X-API-Key": APP_KEY, "X-User": "bob" }),
            ],
            ..Setup::new(by_session(), key.clone(), attack, r#""owner":"[^"]*""#)
        }
        .submit()
        .await?
        .note
        .unwrap_or_default();
        assert!(note.contains("may still carry a login"), "{name}: {note}");
    }

    // An anti-forgery token both send is not the login that makes them one.
    let token = json!({ "X-CSRF-Token": "f3a9c1d7e5b24680" });
    let note = Setup {
        control: "/me?visitor_id=1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d".into(),
        accounts: named.clone(),
        ..Setup::new(
            by_session(),
            token,
            "/me?visitor_id=5c1d9e7a-3b2f-4a8c-9d6e-0f1a2b3c4d5e",
            r#""owner":"[^"]*""#,
        )
    }
    .submit()
    .await?
    .note
    .unwrap_or_default();
    assert!(note.contains("may still carry a login"), "token: {note}");

    // Taken for the thing asked for, it may still be Ann's session: her own value is no leak.
    let note = Setup {
        control: "/me?user_id=1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d".into(),
        accounts: named,
        identities: [
            key.clone(),
            json!({ "X-API-Key": APP_KEY, "X-User": "bob" }),
        ],
        ..Setup::new(
            by_session(),
            key,
            "/me?user_id=5c1d9e7a-3b2f-4a8c-9d6e-0f1a2b3c4d5e",
            r#""owner":"[^"]*""#,
        )
    }
    .submit()
    .await?
    .note
    .unwrap_or_default();
    assert!(
        note.contains("does not show that anyone gets this"),
        "own value: {note}"
    );
    Ok(())
}

#[tokio::test]
async fn accounts_that_share_a_header_or_a_key_are_still_two() -> TestResult {
    let ann = json!({ "Authorization": "Bearer ann-token" });
    // A tenant both send.
    let run = Setup {
        identities: [
            json!({ "Authorization": "Bearer ann-token", "X-Tenant": "acme" }),
            json!({ "Authorization": "Bearer bob-token", "X-Tenant": "acme" }),
        ],
        ..Setup::new(Arc::new(shared), ann, PUBLIC, BOBS)
    }
    .submit()
    .await?;
    assert_eq!(run.note, None);

    // A key in the address, and accounts told apart by a header no rule calls a credential.
    let run = Setup {
        identities: [json!({ "X-User": "ann" }), json!({ "X-User": "bob" })],
        ..Setup::new(
            Arc::new(|head, _| match () {
                () if !head.contains("X-User: ") && !head.contains("x-user: ") => (401, "log in"),
                () if head.contains("/101") => (200, "{}"),
                () => (200, INVOICE),
            }),
            json!({ "X-User": "ann" }),
            "/api/invoices/102?api_key=shared-key-123",
            BOBS,
        )
    }
    .submit()
    .await?;
    assert_eq!(run.note, None);
    Ok(())
}

#[tokio::test]
async fn a_read_turned_into_a_write_is_not_repeated() -> TestResult {
    let login = json!({
        "Authorization": "Bearer ann-token",
        "X-HTTP-Method-Override": "PUT",
    });
    let run = submit_as(Arc::new(shared), login, PUBLIC, BOBS, json!({})).await?;
    let note = run.note.unwrap_or_default();
    assert!(note.contains("a request that changes data"), "{note}");

    let attack = json!({ "method": "GET", "url": "http://127.0.0.1:1/a",
        "headers": { "X-HTTP-Method-Override": "PUT" } });
    let call = json!({ "cwe": "CWE-639", "victim_role": "bob", "attack": attack });
    assert!(agent::further_sends(&call).is_empty());
    let call = json!({ "cwe": "CWE-0639", "attack": { "url": "http://127.0.0.1:1/a" } });
    assert_eq!(agent::further_sends(&call), ["visitor"]);
    Ok(())
}

#[tokio::test]
async fn a_retest_of_a_leak_to_everyone_asks_a_visitor_again() -> TestResult {
    let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fixed = Arc::clone(&closed);
    let run = Setup {
        victim: false,
        accounts: json!({ "bob": { "values": ["bob@corp.test"] } }),
        ..Setup::new(
            // The fix asks for a login.
            Arc::new(move |head, nth| match () {
                () if !head.contains("Bearer ") && !fixed.load(Ordering::SeqCst) => (200, INVOICE),
                () => shared(head, nth),
            }),
            json!({ "Authorization": "Bearer ann-token" }),
            PUBLIC,
            BOBS,
        )
    }
    .submit()
    .await?;
    assert_eq!(run.note, None);
    for (login_required, verdict) in [
        (false, RetestVerdict::StillVulnerable),
        (true, RetestVerdict::Inconclusive),
    ] {
        closed.store(login_required, Ordering::SeqCst);
        run.retest(verdict).await?;
    }
    Ok(())
}

#[test]
fn a_victim_is_an_account_and_only_of_access_control() -> TestResult {
    let call = |cwe: &str| {
        json!({
            "finding_id": "F-A", "title": "t", "cwe": cwe, "summary": "s",
            "cvss_metrics": { "AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
                "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N" },
            "attack": { "method": "GET", "url": "http://127.0.0.1:1/a" },
            "control": { "method": "GET", "url": "http://127.0.0.1:1/b" },
            "victim_role": "anon",
            "oracle": { "type": "body_regex", "pattern": "x" },
            "evidence": { "traffic_ids": [1] },
            "counterevidence": { "control_traffic_id": 2, "note": "n" }
        })
    };
    assert_eq!(parse_submission(&call("CWE-79"))?.proof.victim, None);
    let store = WorkspaceStore::open_in_memory()?;
    let refused = parse_submission(&call("CWE-639"))?
        .apply_roles(&store, &AgentVaultBroker::ephemeral())
        .err()
        .unwrap_or_default();
    assert!(refused.contains("victim_role"), "{refused}");
    Ok(())
}
