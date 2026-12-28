//! Authorization testing against an app where one endpoint checks ownership and one does not.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use domain::{HeaderList, TrafficTool, WorkspaceStore};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use protect::{AgentVaultBroker, AuthRole};
use proxy::authz::{
    AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzSessions, AuthzVerdict, check_authorization,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::replay::ReplayRequest;
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALICE_ORDER: &str = r#"{"id":7,"owner":"alice","items":["lamp","desk"],"total":120}"#;

/// `/orders/7` belongs to alice but any logged-in user can read it (IDOR); `/admin/stats`
/// checks the role. Requests without a session get 401.
fn respond(path: &str, cookie: &str) -> (u16, String) {
    let user = cookie.strip_prefix("sid=").unwrap_or_default();
    match (path, user) {
        (_, "") => (401, "login required".into()),
        ("/orders/7", _) => (200, ALICE_ORDER.into()),
        ("/admin/stats", "admin") => (200, r#"{"users":12,"orders":340}"#.into()),
        ("/admin/stats", _) => (403, "forbidden".into()),
        ("/busy", "admin") => (200, "{}".into()),
        ("/busy", _) => (429, "slow down".into()),
        _ => (404, String::new()),
    }
}

async fn start_app() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let cookie = req
                        .headers()
                        .get("cookie")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    let (status, body) = respond(req.uri().path(), &cookie);
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(status)
                            .header("Content-Type", "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn idor_is_flagged_and_role_checks_count_as_enforced() -> TestResult {
    let addr = start_app().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 10_000.0,
        burst: 10_000.0,
    });
    let store = WorkspaceStore::open_in_memory()?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let bob = AuthzIdentity {
        name: "bob".into(),
        headers: BTreeMap::from([("Cookie".into(), "sid=bob".into())]),
    };
    let config = AuthzConfig::default();
    let control = AttackControl::default();
    // Shared, so that bob's login is seen to work before he is turned away.
    let sessions = AuthzSessions::default();
    let admin_request = |path: &str| ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}{path}"),
        headers: HeaderList::from_iter([("Cookie", "sid=admin"), ("Accept", "application/json")]),
        body: Vec::new(),
    };

    let order = admin_request("/orders/7");
    let result = check_authorization(
        AuthzOriginal {
            request: &order,
            status: 200,
            body: ALICE_ORDER.as_bytes(),
            traffic_id: Some(1),
        },
        std::slice::from_ref(&bob),
        None,
        &sessions,
        &config,
        ctx,
        &control,
        proxy::authz::AccountUse {
            caller: proxy::Caller::Operator,
            sign_in: proxy::SignInMode::May,
        },
    )
    .await?
    .ok_or("order check produced no result")?;
    let verdicts: Vec<_> = result
        .variants
        .iter()
        .map(|v| (v.identity.as_str(), v.status, v.verdict))
        .collect();
    assert_eq!(
        verdicts,
        vec![
            ("bob", 200, AuthzVerdict::Bypassed),
            ("Unauthenticated", 401, AuthzVerdict::Enforced),
        ]
    );
    assert_eq!(result.worst(), Some(AuthzVerdict::Bypassed));

    let stats = admin_request("/admin/stats");
    let result = check_authorization(
        AuthzOriginal {
            request: &stats,
            status: 200,
            body: br#"{"users":12,"orders":340}"#,
            traffic_id: Some(2),
        },
        std::slice::from_ref(&bob),
        None,
        &sessions,
        &config,
        ctx,
        &control,
        proxy::authz::AccountUse {
            caller: proxy::Caller::Operator,
            sign_in: proxy::SignInMode::May,
        },
    )
    .await?
    .ok_or("stats check produced no result")?;
    assert_eq!(result.worst(), Some(AuthzVerdict::Enforced));

    for variant in &result.variants {
        let record = store
            .get_traffic_by_id(variant.traffic_id.ok_or("nothing sent")?)?
            .ok_or("variant not recorded")?;
        assert_eq!(record.tool, TrafficTool::Authz);
    }

    let delete = ReplayRequest {
        method: "DELETE".into(),
        ..admin_request("/orders/7")
    };
    let skipped = check_authorization(
        AuthzOriginal {
            request: &delete,
            status: 200,
            body: b"",
            traffic_id: None,
        },
        std::slice::from_ref(&bob),
        None,
        &sessions,
        &config,
        ctx,
        &control,
        proxy::authz::AccountUse {
            caller: proxy::Caller::Operator,
            sign_in: proxy::SignInMode::May,
        },
    )
    .await?;
    assert!(skipped.is_none(), "unsafe methods are skipped by default");

    let mut ledger = Vec::new();
    for entry in store.ledger(None)? {
        let endpoint = entry.subject.endpoint.ok_or("endpoint")?;
        for cell in entry.cells {
            ledger.push(format!(
                "{} {} {} {}",
                endpoint.method(),
                endpoint.template(),
                cell.role,
                cell.standing.verdict.outcome()
            ));
        }
    }
    ledger.sort();
    assert_eq!(
        ledger,
        [
            "DELETE /orders/{id} anonymous not_run",
            "DELETE /orders/{id} bob not_run",
            "GET /admin/stats anonymous no_issue",
            "GET /admin/stats bob no_issue",
            "GET /orders/{id} anonymous no_issue",
            "GET /orders/{id} bob issue",
        ]
    );
    Ok(())
}

#[tokio::test]
async fn results_are_returned_when_the_ledger_refuses_what_was_tried() -> TestResult {
    let addr = start_app().await?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let pacer = EgressPacer::new(PaceConfig {
        requests_per_second: 10_000.0,
        burst: 10_000.0,
    });
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("workspace.sqlite");
    let store = WorkspaceStore::open(&db)?;
    rusqlite::Connection::open(&db)?.execute_batch(
        "CREATE TRIGGER no_tries BEFORE INSERT ON tries
         BEGIN SELECT RAISE(ABORT, 'refused'); END;",
    )?;
    let ctx = AttackContext {
        policy: &policy,
        pacer: &pacer,
        store: &store,
        blobs: None,
        bus: None,
        sessions: None,
    };
    let request = ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}/orders/7"),
        headers: HeaderList::from_iter([("Cookie", "sid=admin")]),
        body: Vec::new(),
    };
    let result = check_authorization(
        AuthzOriginal {
            request: &request,
            status: 200,
            body: ALICE_ORDER.as_bytes(),
            traffic_id: None,
        },
        &[identity("bob", "Cookie", "sid=bob")],
        None,
        &AuthzSessions::default(),
        &AuthzConfig::default(),
        ctx,
        &AttackControl::default(),
        proxy::authz::AccountUse {
            caller: proxy::Caller::Operator,
            sign_in: proxy::SignInMode::May,
        },
    )
    .await?
    .ok_or("no result")?;
    assert_eq!(result.worst(), Some(AuthzVerdict::Bypassed));
    let why = result.unrecorded.unwrap_or_default();
    assert!(why.contains("could not be recorded"), "{why}");
    Ok(())
}

/// What reached the server: one `name: value` block per request.
type Wire = Arc<Mutex<Vec<String>>>;

/// Every request is recorded and answered 200 with a session cookie of the administrator,
/// except: one with no login is refused, `/moved` redirects, and the token `stale` is refused
/// as no longer valid.
async fn start_recording_app() -> Result<(SocketAddr, Wire), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let wire = Wire::default();
    let seen = Arc::clone(&wire);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let lines: String = req
                            .headers()
                            .iter()
                            .map(|(n, v)| {
                                format!("{n}: {}\n", String::from_utf8_lossy(v.as_bytes()))
                            })
                            .collect();
                        let (head, body) = req.into_parts();
                        let body = body.collect().await?.to_bytes();
                        let path = head.uri.path();
                        let response = if let Some(code) = path
                            .strip_prefix("/status/")
                            .and_then(|c| c.parse::<u16>().ok())
                        {
                            Response::builder().status(code)
                        } else if let Some(target) = path.strip_prefix("/to/") {
                            let query = head.uri.query().map(|q| format!("?{q}"));
                            Response::builder().status(302).header(
                                "Location",
                                format!("/{target}{}", query.unwrap_or_default()),
                            )
                        } else if let Some(elsewhere) = path.strip_prefix("/abs/") {
                            let query = head.uri.query().map(|q| format!("?{q}"));
                            Response::builder().status(302).header(
                                "Location",
                                format!("http://{elsewhere}{}", query.unwrap_or_default()),
                            )
                        } else if lines.contains("Bearer stale") {
                            Response::builder().status(401).header(
                                "WWW-Authenticate",
                                "Bearer realm=\"app\", error=\"invalid_token\"",
                            )
                        } else if path == "/moved" {
                            Response::builder()
                                .status(302)
                                .header("Location", "/orders/7")
                        } else if !lines.contains("cookie:") && !lines.contains("authorization:") {
                            Response::builder().status(401)
                        } else {
                            Response::builder()
                                .status(200)
                                .header("Set-Cookie", "sid=admin-from-server; Path=/")
                        };
                        let refusal = ["/status/", "/to/", "/abs/"]
                            .iter()
                            .any(|start| path.starts_with(start))
                            || !(lines.contains("cookie:") || lines.contains("authorization:"));
                        let answer = if refusal { "no" } else { ALICE_ORDER };
                        seen.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(format!(
                                "{} {}\n{lines}\n{}",
                                head.method,
                                head.uri,
                                String::from_utf8_lossy(&body)
                            ));
                        Ok::<_, hyper::Error>(
                            response
                                .body(Full::new(Bytes::from(answer)))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok((addr, wire))
}

fn taken(wire: &Wire) -> Vec<String> {
    std::mem::take(
        &mut wire
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

#[tokio::test]
async fn an_identity_turned_away_for_too_many_requests_is_no_answer_on_access() -> TestResult {
    let addr = start_app().await?;
    let rig = Rig::new(addr)?;
    let request = ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}/busy"),
        headers: HeaderList::from_iter([("Cookie", "sid=admin")]),
        body: Vec::new(),
    };
    let config = AuthzConfig {
        test_unauthenticated: false,
        ..AuthzConfig::default()
    };
    let result = check_authorization(
        AuthzOriginal {
            request: &request,
            status: 200,
            body: b"{}",
            traffic_id: None,
        },
        &[identity("bob", "Cookie", "sid=bob")],
        None,
        &AuthzSessions::default(),
        &config,
        AttackContext {
            policy: &rig.policy,
            pacer: &rig.pacer,
            store: &rig.store,
            blobs: None,
            bus: None,
            sessions: None,
        },
        &AttackControl::default(),
        proxy::authz::AccountUse {
            caller: proxy::Caller::Operator,
            sign_in: proxy::SignInMode::May,
        },
    )
    .await?
    .ok_or("no result")?;
    assert_eq!(result.worst(), Some(AuthzVerdict::Uncertain));
    let tried = rig.store.tries()?.pop().ok_or("no try")?;
    assert_eq!(
        tried.verdict,
        domain::Verdict::Unclear(domain::TryReason::RateLimited)
    );
    Ok(())
}

fn identity(name: &str, header: &str, value: &str) -> AuthzIdentity {
    AuthzIdentity {
        name: name.into(),
        headers: BTreeMap::from([(header.to_string(), value.to_string())]),
    }
}

/// What the check needs, owned.
struct Rig {
    policy: ScopePolicy,
    pacer: EgressPacer,
    store: WorkspaceStore,
}

impl Rig {
    fn new(addr: SocketAddr) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            pacer: EgressPacer::new(PaceConfig {
                requests_per_second: 10_000.0,
                burst: 10_000.0,
            }),
            store: WorkspaceStore::open_in_memory()?,
        })
    }

    async fn check(
        &self,
        request: &ReplayRequest,
        identities: &[AuthzIdentity],
        vault: &AgentVaultBroker,
        sessions: &AuthzSessions,
        config: &AuthzConfig,
    ) -> Result<proxy::authz::AuthzResult, Box<dyn std::error::Error>> {
        let ctx = AttackContext {
            policy: &self.policy,
            pacer: &self.pacer,
            store: &self.store,
            blobs: None,
            bus: None,
            sessions: None,
        };
        Ok(check_authorization(
            AuthzOriginal {
                request,
                status: 200,
                body: ALICE_ORDER.as_bytes(),
                traffic_id: Some(1),
            },
            identities,
            // As the app runs a check: the person's own vault.
            Some(&vault.for_operator()),
            sessions,
            config,
            ctx,
            &AttackControl::default(),
            proxy::authz::AccountUse {
                caller: proxy::Caller::Operator,
                sign_in: proxy::SignInMode::May,
            },
        )
        .await?
        .ok_or("the check produced no result")?)
    }
}

fn admin_capture(addr: SocketAddr, path: &str) -> ReplayRequest {
    ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}{path}"),
        headers: HeaderList::from_iter([
            ("Cookie", "sid=admin"),
            ("Authorization", "Bearer admin"),
            ("X-API-Key", "admin-key"),
            ("X-Session", "admin-session"),
            ("X-Tenant-Secret", "admin-tenant"),
            ("Accept", "application/json"),
        ]),
        body: Vec::new(),
    }
}

/// While the administrator's vault credential is replaced over and over, no replay as another
/// identity, and none without a session, carries anything of the administrator's.
#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_session_never_reaches_another_identity_or_the_anonymous_check()
-> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    let vault = AgentVaultBroker::ephemeral();
    vault.set_role_credential(AuthRole::Admin, "Authorization", "Bearer admin-0")?;
    vault.set_role_credential(AuthRole::UserA, "Cookie", "sid=alice-low")?;
    let (header, handle) = vault.role_header(AuthRole::UserA).ok_or("no user_a")?;
    let identities = [
        identity("low", &header, &handle),
        // Its own header name: it is part of a session, so nobody else gets the capture's.
        identity("tenant", "X-Tenant-Secret", "tenant-low"),
    ];
    let config = AuthzConfig {
        // A custom list adds to Cookie and Authorization; it does not replace them.
        session_headers: vec!["X-Session".into()],
        ..AuthzConfig::default()
    };
    let refreshing = {
        let vault = vault.clone();
        tokio::task::spawn_blocking(move || {
            for n in 1..200 {
                vault.set_role_credential(
                    AuthRole::Admin,
                    "Authorization",
                    &format!("Bearer admin-{n}"),
                )?;
            }
            Ok::<_, protect::AgentVaultError>(())
        })
    };
    let sessions = AuthzSessions::default();
    let order = admin_capture(addr, "/orders/7");
    let moved = admin_capture(addr, "/moved");
    let (a, b, c) = tokio::join!(
        rig.check(&order, &identities, &vault, &sessions, &config),
        rig.check(&moved, &identities, &vault, &sessions, &config),
        rig.check(&order, &identities, &vault, &sessions, &config),
    );
    refreshing.await??;
    for result in [a?, b?, c?] {
        assert_eq!(result.variants.len(), 3, "{result:?}");
    }
    let sent = taken(&wire);
    // Nothing followed the redirect: one request per identity and check.
    assert_eq!(sent.len(), 9, "{sent:#?}");
    for request in &sent {
        assert!(!request.contains("admin"), "{request}");
    }
    let anonymous: Vec<_> = sent
        .iter()
        .filter(|r| !r.contains("sid=alice-low") && !r.contains("tenant-low"))
        .collect();
    assert_eq!(anonymous.len(), 3, "{sent:#?}");
    for request in anonymous {
        for header in ["cookie:", "authorization:", "x-api-key:", "x-session:"] {
            assert!(!request.contains(header), "{request}");
        }
        assert!(request.contains("accept: application/json"), "{request}");
    }
    assert_eq!(
        sent.iter().filter(|r| r.contains("sid=alice-low")).count(),
        3
    );
    Ok(())
}

/// An identity whose credential is known to be no good is reported as expired: not sent when
/// that is known beforehand, and never answered with another identity's credential.
#[tokio::test]
async fn an_expired_identity_is_marked_and_no_longer_sent() -> TestResult {
    // {"alg":"none"} . {"sub":"low","exp":1000}
    const EXPIRED_JWT: &str = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJsb3ciLCJleHAiOjEwMDB9.";
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    let vault = AgentVaultBroker::ephemeral();
    vault.set_role_credential(
        AuthRole::UserA,
        "Authorization",
        &format!("Bearer {EXPIRED_JWT}"),
    )?;
    let (header, handle) = vault.role_header(AuthRole::UserA).ok_or("no user_a")?;
    let sessions = AuthzSessions::default();
    let config = AuthzConfig {
        test_unauthenticated: false,
        ..AuthzConfig::default()
    };
    let identities = [
        identity("in-the-vault", &header, &handle),
        identity("typed", "Cookie", &format!("theme=dark; jwt={EXPIRED_JWT}")),
        identity("refused", "Authorization", "Bearer stale"),
        AuthzIdentity {
            name: "no-secret".into(),
            headers: BTreeMap::new(),
        },
        identity("good", "Authorization", "Bearer good"),
    ];
    let order = admin_capture(addr, "/orders/7");
    let verdicts = |r: &proxy::authz::AuthzResult| {
        r.variants
            .iter()
            .map(|v| (v.identity.clone(), v.verdict, v.traffic_id.is_some()))
            .collect::<Vec<_>>()
    };
    let expired = |name: &str, sent: bool| (name.to_string(), AuthzVerdict::Expired, sent);
    let good = ("good".to_string(), AuthzVerdict::Bypassed, true);

    let first = rig
        .check(&order, &identities, &vault, &sessions, &config)
        .await?;
    assert_eq!(
        verdicts(&first),
        [
            expired("in-the-vault", false),
            expired("typed", false),
            expired("refused", true),
            expired("no-secret", false),
            good.clone(),
        ]
    );
    assert!(
        first
            .variants
            .iter()
            .all(|v| v.identity == "good" || v.note.is_some())
    );
    assert_eq!(first.worst(), Some(AuthzVerdict::Bypassed));
    // The visitor, the refused token and the good one.
    let sent = taken(&wire);
    assert_eq!(sent.len(), 3, "{sent:#?}");

    // The server's word holds for that identity and that credential only.
    let again = rig
        .check(&order, &identities, &vault, &sessions, &config)
        .await?;
    assert_eq!(verdicts(&again)[2], expired("refused", false));
    assert_eq!(verdicts(&again)[4], good);
    assert_eq!(taken(&wire).len(), 2);

    let replaced = [identity("refused", "Authorization", "Bearer fresh")];
    let fresh = rig
        .check(&order, &replaced, &vault, &sessions, &config)
        .await?;
    assert_eq!(fresh.variants[0].verdict, AuthzVerdict::Bypassed);
    sessions.forget();
    let asked = rig
        .check(&order, &identities, &vault, &sessions, &config)
        .await?;
    assert_eq!(verdicts(&asked)[2], expired("refused", true));
    Ok(())
}

fn get(addr: SocketAddr, target: &str, headers: &[(&str, &str)]) -> ReplayRequest {
    ReplayRequest {
        method: "GET".into(),
        url: format!("http://{addr}{target}"),
        headers: headers.iter().copied().collect(),
        body: Vec::new(),
    }
}

/// Whatever a session is called, only its owner sends it: known authentication headers, CSRF
/// tokens and credential query parameters are all gone from every other replay.
#[tokio::test]
async fn no_kind_of_captured_credential_reaches_another_replay() -> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    let original = get(
        addr,
        "/orders/7?page=2&access_token=q-access-9Zk&api%5Fkey=q-key-4Rt&q=a%20b",
        &[
            ("Private-Token", "private-7Hd2"),
            ("X-Session-Token", "sesstok-8Jq1"),
            ("X-Amz-Security-Token", "amz-3Lm9"),
            ("X-CSRF-Token", "csrf-5Pw0"),
            ("X-Anti-CSRF", "anti-6Vn4"),
            ("Accept", "application/json"),
        ],
    );
    let result = rig
        .check(
            &original,
            &[identity("low", "Cookie", "sid=low")],
            &AgentVaultBroker::ephemeral(),
            &AuthzSessions::default(),
            &AuthzConfig::default(),
        )
        .await?;
    assert_eq!(result.variants.len(), 2);
    let sent = taken(&wire);
    assert_eq!(sent.len(), 2, "{sent:#?}");
    for request in &sent {
        for secret in [
            "private-7Hd2",
            "sesstok-8Jq1",
            "amz-3Lm9",
            "csrf-5Pw0",
            "anti-6Vn4",
            "q-access-9Zk",
            "q-key-4Rt",
        ] {
            assert!(!request.contains(secret), "{request}");
        }
        // The rest of the query is what was captured.
        assert!(
            request.starts_with("GET /orders/7?page=2&q=a%20b\n"),
            "{request}"
        );
    }
    Ok(())
}

/// A credential that cannot be taken out of the request keeps it from being sent as anyone
/// else, whatever form it is written in, and the result claims nothing about access.
#[tokio::test]
async fn a_request_that_still_carries_a_credential_is_not_sent_as_anyone_else() -> TestResult {
    const SECRET: &str = "Zq8vK3nT5wLp2m";
    let encoded = "WnE4dkszblQ1d0xwMm0="; // base64 of SECRET
    let hex = "5a7138764b336e543577 4c70326d".replace(' ', "");
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2lnbmF0dXJlc2ln";
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    let auth = format!("Bearer {SECRET}");
    let cookie = format!("theme=dark; sid={SECRET}");
    let with_body = |headers: &[(&str, &str)], body: String| ReplayRequest {
        body: body.into_bytes(),
        ..get(addr, "/orders/7", headers)
    };
    let carrying = [
        // Sent as a credential and repeated elsewhere.
        get(
            addr,
            &format!("/reset/{SECRET}"),
            &[("Authorization", &auth)],
        ),
        get(
            addr,
            "/orders/7",
            &[("Cookie", &cookie), ("X-Copy", encoded)],
        ),
        with_body(
            &[("Authorization", &auth)],
            format!("{{\"proof\":\"{hex}\"}}"),
        ),
        get(
            addr,
            &format!("/orders/7?sid={SECRET}&next=%5A%71%38%76%4B%33%6E%54%35%77%4C%70%32%6D"),
            &[],
        ),
        // Never in a credential header, but plainly one.
        get(addr, &format!("/orders/{jwt}"), &[]),
        with_body(&[], "user=a&password=hunter2hunter2".to_string()),
        with_body(&[], "{\"access_token\":\"9Qm2Lx7aaTk4\"}".to_string()),
        // A vault handle in the target or the body names somebody's credential.
        get(addr, "/orders/7?ref={{vault:identity/abc}}", &[]),
    ];
    for original in &carrying {
        let result = rig
            .check(
                original,
                &[identity("low", "Cookie", "sid=low")],
                &AgentVaultBroker::ephemeral(),
                &AuthzSessions::default(),
                &AuthzConfig::default(),
            )
            .await?;
        assert_eq!(result.variants.len(), 2, "{original:?}");
        for variant in &result.variants {
            assert_eq!(
                (variant.verdict, variant.traffic_id),
                (AuthzVerdict::Uncertain, None),
                "{original:?}"
            );
            assert!(variant.note.is_some());
        }
        assert_eq!(taken(&wire), Vec::<String>::new(), "{original:?}");
    }
    Ok(())
}

/// A header naming a vault handle is another credential: it is dropped, so the vault never fills
/// it in for this identity.
#[tokio::test]
async fn a_captured_vault_handle_header_is_not_sent_on() -> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    let vault = AgentVaultBroker::ephemeral();
    vault.set_role_credential(AuthRole::Admin, "X-Copy", "admin-copy-7Hd2")?;
    vault.set_role_credential(AuthRole::UserA, "Cookie", "sid=alice-low")?;
    let (_, admin) = vault.role_header(AuthRole::Admin).ok_or("no admin")?;
    let (header, handle) = vault.role_header(AuthRole::UserA).ok_or("no user_a")?;
    let original = get(addr, "/orders/7", &[("X-Copy", &admin)]);
    rig.check(
        &original,
        &[identity("low", &header, &handle)],
        &vault,
        &AuthzSessions::default(),
        &AuthzConfig::default(),
    )
    .await?;
    let sent = taken(&wire);
    assert_eq!(sent.len(), 2, "{sent:#?}");
    for request in &sent {
        assert!(!request.contains("x-copy"), "{request}");
    }
    Ok(())
}

/// An identity that sets a header saying how to read the body does not take the captured one
/// away from the others.
#[tokio::test]
async fn a_representation_header_of_one_identity_leaves_the_others_theirs() -> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    let mut with_accept = identity("xml", "Cookie", "sid=xml");
    with_accept
        .headers
        .insert("Accept".into(), "application/xml".into());
    let original = get(addr, "/orders/7", &[("Accept", "application/json")]);
    rig.check(
        &original,
        &[with_accept, identity("plain", "Cookie", "sid=plain")],
        &AgentVaultBroker::ephemeral(),
        &AuthzSessions::default(),
        &AuthzConfig::default(),
    )
    .await?;
    let sent = taken(&wire);
    assert_eq!(sent.len(), 3, "{sent:#?}");
    for request in sent.iter().filter(|r| !r.contains("sid=xml")) {
        assert!(request.contains("accept: application/json"), "{request}");
    }
    Ok(())
}

/// A refusal that may only mean the session is over is not proof the server guards anything.
/// A redirect to sign in is told apart from any other.
#[tokio::test]
async fn a_named_identity_turned_away_to_sign_in_is_not_enforced() -> TestResult {
    let (addr, _wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    for (path, signs_in) in [
        ("/status/401", true),
        ("/to/login?next=%2Forders", true),
        ("/to/users/sign_in", true),
        ("/to/wp-login.php?redirect_to=x", true),
        ("/to/Account/LogOn?ReturnUrl=%2Forders", true),
        ("/to/session/new", true),
        ("/to/sessions/new", true),
        ("/to/authorize?client_id=1", true),
        ("/to/signin", true),
        ("/to/sso", true),
        ("/to/oauth2/start", true),
        ("/abs/idp.test/start?returnUrl=%2Forders", true),
        ("/abs/cdn.test/file?name=a", false),
        ("/to/sessions/17", false),
        ("/to/bloginfo", false),
        ("/to/authors", false),
        ("/to/forbidden", false),
        ("/status/403", false),
    ] {
        let result = rig
            .check(
                &get(addr, path, &[("Cookie", "sid=owner")]),
                &[identity("low", "Cookie", "sid=low")],
                &AgentVaultBroker::ephemeral(),
                &AuthzSessions::default(),
                &AuthzConfig::default(),
            )
            .await?;
        let [low, anonymous] = result.variants.as_slice() else {
            return Err(format!("two variants: {result:?}").into());
        };
        // Nothing showed this login at work, so no refusal of it is called enforced.
        assert_eq!(low.verdict, AuthzVerdict::Uncertain, "{path}");
        let note = low.note.as_deref().unwrap_or_default();
        assert_eq!(
            note.contains("asked to sign in"),
            signs_in,
            "{path}: {note}"
        );
        // What a stranger could type is no login, whatever its parameter is called.
        assert_eq!(anonymous.verdict, AuthzVerdict::Enforced, "{path}");
    }
    // A write that lost the captured CSRF token may be refused for that alone.
    let mut write = get(addr, "/status/403", &[("X-CSRF-Token", "csrf-5Pw0")]);
    write.method = "POST".into();
    let result = rig
        .check(
            &write,
            &[identity("low", "Cookie", "sid=low")],
            &AgentVaultBroker::ephemeral(),
            &AuthzSessions::default(),
            &AuthzConfig {
                include_unsafe_methods: true,
                ..AuthzConfig::default()
            },
        )
        .await?;
    assert_eq!(result.variants[0].verdict, AuthzVerdict::Uncertain);
    assert_eq!(result.variants[1].verdict, AuthzVerdict::Enforced);
    Ok(())
}

/// One server rejecting a token says nothing about the same identity on another.
#[tokio::test]
async fn a_refused_token_is_still_sent_to_other_origins() -> TestResult {
    let (first, first_wire) = start_recording_app().await?;
    let (second, second_wire) = start_recording_app().await?;
    let mut rig = Rig::new(first)?;
    rig.policy = ScopePolicy::new(vec![first.to_string(), second.to_string()], vec![], true);
    let vault = AgentVaultBroker::ephemeral();
    let sessions = AuthzSessions::default();
    let identities = [identity("stale", "Authorization", "Bearer stale")];
    let config = AuthzConfig {
        test_unauthenticated: false,
        ..AuthzConfig::default()
    };
    for addr in [first, second, first] {
        rig.check(
            &get(addr, "/orders/7", &[]),
            &identities,
            &vault,
            &sessions,
            &config,
        )
        .await?;
    }
    for wire in [first_wire, second_wire] {
        let sent = taken(&wire);
        let refused = sent.iter().filter(|r| r.contains("Bearer stale")).count();
        assert_eq!(refused, 1, "{sent:#?}");
    }
    Ok(())
}

/// The anonymous check has no vault: a handle in the body is never filled in for it.
#[tokio::test]
async fn the_anonymous_check_never_has_a_vault_handle_filled_in() -> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    let vault = AgentVaultBroker::ephemeral();
    vault.set_role_credential(AuthRole::Admin, "X-Copy", "admin-copy-7Hd2")?;
    let (_, admin) = vault.role_header(AuthRole::Admin).ok_or("no admin")?;
    let original = ReplayRequest {
        body: format!("note={admin}").into_bytes(),
        ..get(addr, "/orders/7", &[])
    };
    let result = rig
        .check(
            &original,
            &[],
            &vault,
            &AuthzSessions::default(),
            &AuthzConfig::default(),
        )
        .await?;
    assert_eq!(result.variants[0].verdict, AuthzVerdict::Uncertain);
    assert_eq!(result.variants[0].traffic_id, None);
    assert_eq!(taken(&wire), Vec::<String>::new());
    Ok(())
}

/// What a request of a common stack puts on the wire when it is replayed as someone else.
struct Stack {
    name: &'static str,
    method: &'static str,
    target: &'static str,
    headers: &'static [(&'static str, &'static str)],
    body: &'static str,
    /// Nobody else may receive these.
    gone: &'static [&'static str],
    /// The request is still this one.
    kept: &'static [&'static str],
}

const STACKS: &[Stack] = &[
    Stack {
        name: "WordPress",
        method: "GET",
        target: "/wp-json/wp/v2/users/100245/posts?page=2",
        headers: &[
            (
                "Cookie",
                "wordpress_logged_in_9f=admin%7C1700%7Cq8ZkPw3nLr5tVx9bHs2dFg7j; userId=100245",
            ),
            ("X-WP-Nonce", "n0nce7Ha2b"),
        ],
        body: "",
        gone: &["q8ZkPw3nLr5tVx9bHs2dFg7j", "n0nce7Ha2b"],
        kept: &["/wp-json/wp/v2/users/100245/posts?page=2"],
    },
    Stack {
        name: "Rails",
        method: "GET",
        target: "/users/100245/orders",
        headers: &[
            (
                "Cookie",
                "_app_session=Zq8vK3nT5wLp2mRx7Hc4; userId=100245; theme=system",
            ),
            ("X-CSRF-Token", "railsCsrf9Qm2Lx7a"),
        ],
        body: "",
        gone: &["Zq8vK3nT5wLp2mRx7Hc4", "railsCsrf9Qm2Lx7a"],
        kept: &["/users/100245/orders"],
    },
    Stack {
        name: "Django",
        method: "GET",
        target: "/orgs/org_8aKd92/projects",
        headers: &[(
            "Cookie",
            "csrftoken=dj4Ngo9Qm2Lx7aaTk4; sessionid=s3ss1onDj4ng0Qm2; active_org=org_8aKd92",
        )],
        body: "",
        gone: &["dj4Ngo9Qm2Lx7aaTk4", "s3ss1onDj4ng0Qm2"],
        kept: &["/orgs/org_8aKd92/projects"],
    },
    Stack {
        name: "Laravel",
        method: "GET",
        target: "/api/users/alice.nguyen/orders",
        headers: &[
            (
                "Cookie",
                "laravel_session=Lar4velQm2Lx7aaTk4; XSRF-TOKEN=xsrf9Qm2Lx7a%3D; username=alice.nguyen",
            ),
            ("X-XSRF-TOKEN", "xsrf9Qm2Lx7a="),
        ],
        body: "",
        gone: &["Lar4velQm2Lx7aaTk4", "xsrf9Qm2Lx7a"],
        kept: &["/api/users/alice.nguyen/orders"],
    },
    Stack {
        name: "Spring",
        method: "GET",
        target: "/api/administrator/users;jsessionid=A1B2C3D4E5F6A7B8;v=2?locale=en-US",
        headers: &[(
            "Cookie",
            "JSESSIONID=A1B2C3D4E5F6A7B8; role=administrator; locale=en-US",
        )],
        body: "",
        gone: &["A1B2C3D4E5F6A7B8", "jsessionid"],
        kept: &["/api/administrator/users;v=2?locale=en-US"],
    },
    Stack {
        name: "ASP.NET",
        method: "GET",
        target: "/api/system/status?last_page=orders",
        headers: &[
            (
                "Cookie",
                ".AspNetCore.Cookies=CfDJ8Qm2Lx7aaTk4zz; theme=system; last_page=orders",
            ),
            ("RequestVerificationToken", "aspVerify9Qm2Lx7a"),
        ],
        body: "",
        gone: &["CfDJ8Qm2Lx7aaTk4zz", "aspVerify9Qm2Lx7a"],
        kept: &["/api/system/status?last_page=orders"],
    },
    Stack {
        name: "Express",
        method: "GET",
        target: "/api/items?pageToken=abc123XYZ789&sort_key=name&next_token=n9",
        headers: &[("Cookie", "connect.sid=s%3AExpr3ssQm2Lx7aaTk4.sig")],
        body: "",
        gone: &["Expr3ssQm2Lx7aaTk4"],
        kept: &["?pageToken=abc123XYZ789&sort_key=name&next_token=n9"],
    },
    Stack {
        name: "AWS",
        method: "GET",
        target: "/prod/items?limit=3&X-Amz-Signature=aws51gQm2Lx7a&X-Amz-Credential=AKcredQm2Lx7a",
        headers: &[("X-Amz-Security-Token", "awsSecTokQm2Lx7a")],
        body: "",
        gone: &["aws51gQm2Lx7a", "AKcredQm2Lx7a", "awsSecTokQm2Lx7a"],
        kept: &["/prod/items?limit=3 "],
    },
    Stack {
        name: "Azure",
        method: "GET",
        target: "/api/fn?code=aZ9fQm2Lx7aaTk4bN8vR3wYc6&subscription-key=azSubQm2Lx7a&id=4",
        headers: &[
            ("Ocp-Apim-Subscription-Key", "azHdrQm2Lx7a"),
            ("X-Functions-Key", "azFnQm2Lx7a"),
        ],
        body: "",
        gone: &[
            "aZ9fQm2Lx7aaTk4bN8vR3wYc6",
            "azSubQm2Lx7a",
            "azHdrQm2Lx7a",
            "azFnQm2Lx7a",
        ],
        kept: &["/api/fn?id=4 "],
    },
    Stack {
        name: "Stripe-like API",
        method: "GET",
        target: "/v1/charges?limit=3",
        headers: &[(
            "Authorization",
            concat!("Bearer sk_", "live_", "4eC39HqLyjWDarjtT1zdp7dc"),
        )],
        body: "",
        gone: &["4eC39HqLyjWDarjtT1zdp7dc"],
        kept: &["/v1/charges?limit=3"],
    },
    Stack {
        name: "Vendor keys and token parameters",
        method: "GET",
        target: "/q?api_token=qA11aaaa&apitoken=qB22bbbb&user_token=qC33cccc&authToken=qD44dddd\
                 &session_token=qE55eeee&sessionToken=qF66ffff&session-id=qG77gggg&n=1",
        headers: &[
            ("X-Access-Key", "hA11aaaa"),
            ("X-Parse-Master-Key", "hB22bbbb"),
            ("X-Sid", "hC33cccc"),
        ],
        body: "",
        gone: &[
            "qA11", "qB22", "qC33", "qD44", "qE55", "qF66", "qG77", "hA11", "hB22", "hC33",
        ],
        kept: &["/q?n=1 "],
    },
    Stack {
        name: "Rails form",
        method: "POST",
        target: "/posts",
        headers: &[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Cookie", "_app_session=Zq8vK3nT5wLp2mRx7Hc4"),
        ],
        body: "authenticity_token=formCsrf9Qm2Lx7a&title=hello",
        gone: &["formCsrf9Qm2Lx7a", "authenticity_token"],
        kept: &["title=hello"],
    },
    Stack {
        name: "a sentence about passwords",
        method: "POST",
        target: "/messages",
        headers: &[("Content-Type", "application/json")],
        body: r#"{"message":"click here to reset your password: https://app.test/reset"}"#,
        gone: &[],
        kept: &["click here to reset your password: https://app.test/reset"],
    },
];

fn capture(addr: SocketAddr, method: &str, target: &str) -> ReplayRequest {
    let mut request = get(addr, target, &[]);
    request.method = method.into();
    request
}

fn writes_allowed() -> AuthzConfig {
    AuthzConfig {
        include_unsafe_methods: true,
        ..AuthzConfig::default()
    }
}

#[tokio::test]
async fn requests_of_common_stacks_are_sent_without_the_captured_session() -> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    for stack in STACKS {
        let mut request = capture(addr, stack.method, stack.target);
        for (name, value) in stack.headers {
            request.headers.push(*name, *value);
        }
        request.body = stack.body.as_bytes().to_vec();
        let result = rig
            .check(
                &request,
                &[identity("low", "Cookie", "sid=low-own")],
                &AgentVaultBroker::ephemeral(),
                &AuthzSessions::default(),
                &writes_allowed(),
            )
            .await?;
        let sent = taken(&wire);
        assert_eq!(sent.len(), 2, "{}: {result:?}", stack.name);
        for wire in &sent {
            for gone in stack.gone {
                assert!(!wire.contains(gone), "{}: {gone} in {wire}", stack.name);
            }
            for kept in stack.kept {
                // The request line is followed by a newline; a trailing space stands for it.
                let kept = kept.replace(' ', if kept.ends_with(' ') { "\n" } else { " " });
                assert!(wire.contains(&kept), "{}: {kept} not in {wire}", stack.name);
            }
        }
        for variant in &result.variants {
            assert!(variant.traffic_id.is_some(), "{}: {variant:?}", stack.name);
        }
    }
    Ok(())
}

/// A name no rule knows is still sent and may be the login, so nothing is called a bypass, and
/// the reason names it.
#[tokio::test]
async fn a_bypass_names_what_was_sent_on_and_is_not_known() -> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    let request = get(
        addr,
        "/orders/7?acct_ref=r3f9Value1&page=2",
        &[("X-Key", "key-Value-2"), ("Accept", "application/json")],
    );
    let vault = AgentVaultBroker::ephemeral();
    let identities = [identity("low", "Cookie", "sid=low")];
    let result = rig
        .check(
            &request,
            &identities,
            &vault,
            &AuthzSessions::default(),
            &AuthzConfig::default(),
        )
        .await?;
    for variant in &result.variants {
        let note = variant.note.as_deref().ok_or("no note")?;
        assert_eq!(variant.verdict, AuthzVerdict::Uncertain);
        assert!(note.contains("acct_ref, x-key (2)"), "{note}");
        assert!(note.contains("Session headers"), "{note}");
        assert!(!note.contains("Value"), "{note}");
    }
    taken(&wire);
    // Listed by the operator, the name is removed as a header and as a parameter.
    let listed = AuthzConfig {
        session_headers: vec!["X-Key".into(), "acct_ref".into()],
        ..AuthzConfig::default()
    };
    let result = rig
        .check(
            &request,
            &identities,
            &vault,
            &AuthzSessions::default(),
            &listed,
        )
        .await?;
    for wire in taken(&wire) {
        assert!(!wire.contains("Value"), "{wire}");
        assert!(wire.starts_with("GET /orders/7?page=2\n"), "{wire}");
    }
    // What was taken off is named too.
    let note = result.variants[0].note.as_deref().unwrap_or_default();
    assert!(
        note.ends_with("; it was sent without acct_ref (1)"),
        "{note}"
    );
    Ok(())
}

mod planted {
    use super::*;
    use proptest::prelude::*;

    const NAMES: &[&str] = &[
        "api_token",
        "apiToken",
        "Api-Key",
        "apikey",
        "access_token",
        "auth",
        "authToken",
        "session-id",
        "sessionToken",
        "sid",
        "x-sid",
        "jsessionid",
        "connect.sid",
        "PHPSESSID",
        "jwt",
        "client_secret",
        "password",
        "csrf_token",
        "x-xsrf-token",
        "subscription-key",
        "x-functions-key",
        "x-access-key",
        "x-master-key",
        "sig",
    ];

    /// `secret` under `name`, in the header, cookie, query, path, form or JSON body.
    fn plant(addr: SocketAddr, position: u8, name: &str, secret: &str) -> ReplayRequest {
        let mut request = get(addr, "/orders/7", &[]);
        request.method = "POST".into();
        match position {
            0 => request.headers.push(name, secret),
            1 => request
                .headers
                .push("Cookie", format!("theme=dark; {name}={secret}")),
            2 => request.url = format!("{}?page=1&{name}={secret}", request.url),
            3 => request.url = format!("{};{name}={secret}", request.url),
            4 => {
                request
                    .headers
                    .push("Content-Type", "application/x-www-form-urlencoded");
                request.body = format!("title=a&{name}={secret}").into_bytes();
            }
            _ => {
                request.headers.push("Content-Type", "application/json");
                request.body = format!(r#"{{"data":{{"{name}":"{secret}"}}}}"#).into_bytes();
            }
        }
        request
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(192))]

        #[test]
        fn a_planted_secret_never_reaches_another_replay(
            position in 0u8..6,
            name in proptest::sample::select(NAMES),
            secret in "[A-Za-z0-9]{12,24}",
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let wire = runtime
                .block_on(async {
                    let (addr, wire) = start_recording_app().await?;
                    let rig = Rig::new(addr)?;
                    rig.check(
                        &plant(addr, position, name, &secret),
                        &[identity("low", "Cookie", "sid=low")],
                        &AgentVaultBroker::ephemeral(),
                        &AuthzSessions::default(),
                        &writes_allowed(),
                    )
                    .await?;
                    Ok::<_, Box<dyn std::error::Error>>(taken(&wire))
                })
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            for request in wire {
                prop_assert!(!request.contains(&secret), "{request}");
            }
        }
    }
}

/// Sends `request` as one identity with a cookie of its own, and without a session.
async fn check_as_low_and_nobody(
    rig: &Rig,
    request: &ReplayRequest,
) -> Result<proxy::authz::AuthzResult, Box<dyn std::error::Error>> {
    rig.check(
        request,
        &[identity("low", "Cookie", "sid=low-own")],
        &AgentVaultBroker::ephemeral(),
        &AuthzSessions::default(),
        &writes_allowed(),
    )
    .await
}

#[tokio::test]
async fn tenant_and_preference_cookies_do_not_stop_a_check() -> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    for (cookie, target) in [
        (
            "currentTenant=3f2b9c1e-7a4d-4e8f-9b21-6c5d0a8e4f17",
            "/tenants/3f2b9c1e-7a4d-4e8f-9b21-6c5d0a8e4f17/orders",
        ),
        (
            "workspace=9a1c7e3b-2d5f-4b8a-8c64-1f0e9d2b7a35",
            "/w/9a1c7e3b-2d5f-4b8a-8c64-1f0e9d2b7a35",
        ),
        (
            "currentOrg=org_8aKd92Qm2Lx7aaTk4bN8vR3wY",
            "/orgs/org_8aKd92Qm2Lx7aaTk4bN8vR3wY",
        ),
        ("cookieconsent_status=dismiss", "/api/dismiss"),
        ("last_auth_provider=google", "/integrations/google"),
    ] {
        let request = get(addr, target, &[("Cookie", cookie)]);
        let result = check_as_low_and_nobody(&rig, &request).await?;
        assert_eq!(taken(&wire).len(), 2, "{cookie}: {result:?}");
    }
    Ok(())
}

#[tokio::test]
async fn credentials_in_the_referer_are_removed_and_named() -> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    let referer = format!("http://{addr}/dash?access_token=Qm2Lx7aaTk4bN8vRzz&page=2");
    let request = get(
        addr,
        "/orders/7?sid=17",
        &[("Referer", &referer), ("Sec-GPC", "1")],
    );
    let result = check_as_low_and_nobody(&rig, &request).await?;
    let sent = taken(&wire);
    assert_eq!(sent.len(), 2, "{result:?}");
    for wire in &sent {
        assert!(!wire.contains("Qm2Lx7aaTk4bN8vRzz"), "{wire}");
        assert!(wire.contains("/dash?page=2\n"), "{wire}");
    }
    for variant in &result.variants {
        let note = variant.note.as_deref().unwrap_or_default();
        assert!(
            note.ends_with("; it was sent without access_token, sid (2)"),
            "{note}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_password_element_in_a_soap_body_is_not_sent_as_anyone_else() -> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    for body in [
        r#"<soap:Envelope><soap:Header><wsse:Security><wsse:UsernameToken><wsse:Username>admin</wsse:Username><wsse:Password Type="x">S3cretPw</wsse:Password></wsse:UsernameToken></wsse:Security></soap:Header></soap:Envelope>"#,
        "<Login>\n  <Password><![CDATA[S3cretPw]]></Password>\n</Login>",
    ] {
        let mut request = capture(addr, "POST", "/soap");
        request.headers.push("Content-Type", "text/xml");
        request.body = body.as_bytes().to_vec();
        let result = check_as_low_and_nobody(&rig, &request).await?;
        assert!(taken(&wire).is_empty(), "{result:?}");
        assert!(
            result
                .variants
                .iter()
                .all(|v| v.verdict == AuthzVerdict::Uncertain && v.note.is_some()),
            "{result:?}"
        );
    }
    Ok(())
}

/// A page address may name things the request then asks for: only a value there that could be
/// a secret is looked for in the rest of the request.
#[tokio::test]
async fn ordinary_values_of_the_referer_do_not_stop_a_check() -> TestResult {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    for (page, target) in [
        (
            "/reports?session=2024-fall-term",
            "/api/reports?term=2024-fall-term",
        ),
        ("/list?session_type=workshop", "/api/types/workshop"),
        (
            "/play?tokenizer=cl100k_base",
            "/api/count?model=cl100k_base",
        ),
        ("/login?authMethod=password", "/api/password/policy"),
        ("/schedule?session_id=104233", "/api/sessions/104233"),
    ] {
        let referer = format!("http://{addr}{page}");
        let request = get(addr, target, &[("Referer", &referer)]);
        let result = check_as_low_and_nobody(&rig, &request).await?;
        assert_eq!(taken(&wire).len(), 2, "{page}: {result:?}");
    }
    let referer = format!("http://{addr}/reset?token=Qm2Lx7aaTk4bN8vRzz9d");
    let request = get(
        addr,
        "/api/reset/Qm2Lx7aaTk4bN8vRzz9d",
        &[("Referer", &referer)],
    );
    let result = check_as_low_and_nobody(&rig, &request).await?;
    assert!(taken(&wire).is_empty(), "{result:?}");
    Ok(())
}

/// Sends `body` as XML or JSON and says how many replays left.
async fn replays_of(body: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let (addr, wire) = start_recording_app().await?;
    let rig = Rig::new(addr)?;
    let mut request = capture(addr, "POST", "/api");
    let kind = if body.trim_start().starts_with('{') {
        "application/json"
    } else {
        "text/xml"
    };
    request.headers.push("Content-Type", kind);
    request.body = body.as_bytes().to_vec();
    check_as_low_and_nobody(&rig, &request).await?;
    Ok(taken(&wire).len())
}

#[tokio::test]
async fn a_body_is_held_back_for_a_credential_and_not_for_a_flag_or_a_word() -> TestResult {
    for held in [
        r#"<login user="a" password="S3cretPw9"/>"#,
        r#"<login password='S3cretPw9'></login>"#,
        "\u{feff}<Envelope><wsse:Password>S3cretPw9</wsse:Password></Envelope>",
        "<Login><Password>letmein</Password></Login>",
        r#"{"new_password":"letmeinnow"}"#,
    ] {
        assert_eq!(replays_of(held).await?, 0, "{held}");
    }
    for sent in [
        "<Policy><PasswordRequired>false</PasswordRequired></Policy>",
        "<Course><SessionType>online-training</SessionType></Course>",
        r#"<c sessionType="online-training" tokenCount="12"/>"#,
        r#"<a:Envelope xmlns:auth="urn:example:authentication:v1"><q>1</q></a:Envelope>"#,
        r#"{"PasswordRequired":"false","SessionType":"online-training","has_password":"true"}"#,
    ] {
        assert_eq!(replays_of(sent).await?, 2, "{sent}");
    }
    Ok(())
}

/// Which body fields hold a request back: name, value, held. Each row is sent as a form and as
/// JSON.
const FIELDS: &[(&str, &str, bool)] = &[
    // Anything named for a password, however weak.
    ("password", "sunshine", true),
    ("user[password]", "sunshine", true),
    ("pass", "sunshine", true),
    ("pass", "abc123", true),
    ("password1", "sunshine", true),
    ("password2", "sunshine", true),
    ("passwordConfirm", "sunshine", true),
    ("user[pass]", "x", true),
    ("userPass", "sunshine", true),
    ("pass1", "sunshine", true),
    ("db_passwd", "1234", true),
    ("pwdOld", "sunshine", true),
    // One-time and numeric secrets.
    ("pin", "4821", true),
    ("user[pin]", "4821", true),
    ("cardPin", "4821", true),
    ("otp", "493021", true),
    ("otp_code", "493021", true),
    ("passcode", "493021", true),
    ("totpCode", "493021", true),
    // Names that hold a secret and nothing else.
    ("secret", "sunshine", true),
    ("token", "493021", true),
    ("client_secret", "letmein", true),
    ("user[token]", "sunshine", true),
    // Flags, and words that only look alike.
    ("PasswordRequired", "false", false),
    ("has_password", "true", false),
    ("password", "", false),
    ("compass", "north-east", false),
    ("bypass", "sunshine", false),
    ("passenger", "sunshine", false),
    ("shipping", "express", false),
    ("opinion", "sunshine", false),
    ("pinned", "yesterday", false),
    ("pin_id", "8841", false),
    ("pin_code", "560001", false),
    ("SessionType", "online-training", false),
    ("tokenCount", "1234567", false),
    ("secret", "abc", false),
];

#[tokio::test]
async fn a_body_field_holds_the_request_by_its_name_and_value() -> TestResult {
    for &(name, value, held) in FIELDS {
        let form: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("user", "admin")
            .append_pair(name, value)
            .finish();
        let json = format!(r#"{{"user":"admin","{name}":"{value}"}}"#);
        let expected = if held { 0 } else { 2 };
        for (kind, body) in [
            ("application/x-www-form-urlencoded", form),
            ("application/json", json),
        ] {
            let (addr, wire) = start_recording_app().await?;
            let rig = Rig::new(addr)?;
            let mut request = capture(addr, "POST", "/api");
            request.headers.push("Content-Type", kind);
            request.body = body.into_bytes();
            check_as_low_and_nobody(&rig, &request).await?;
            assert_eq!(taken(&wire).len(), expected, "{name}={value} as {kind}");
        }
    }
    // A number is a value too.
    assert_eq!(replays_of(r#"{"pin":4821}"#).await?, 0);
    assert_eq!(replays_of("<a><userPass>sunshine</userPass></a>").await?, 0);
    Ok(())
}
