//! What the access check says about each account. Ann's request was captured, bob is tested,
//! and a visitor has no login.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use flate2::{Compression, write::GzEncoder};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use protect::{AgentVaultBroker, AuthRole};
use proxy::authz::{
    AuthzAccount, AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzResult, AuthzSessions,
    AuthzVerdict, check_authorization,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::replay::ReplayRequest;
use tokio::net::TcpListener;

use AuthzVerdict::{Bypassed, Enforced, Expired, NoAnswer, Public, Uncertain};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ANN: &str = "sid=ann-7f3a";
const BOB: &str = "sid=bob-91c2";
const CAROL: &str = "sid=carol-33dd";
const VISITOR: &str = "Unauthenticated";

const ORDER: &str = r#"{"id":7,"owner":"ann.lee","items":["lamp","desk"],"total":120}"#;
const SIGN_IN: &str = r#"<form action="/login">Please sign in first <input name="user"></form>"#;
/// What only bob's own check page holds.
const BOB_HANDLE: &str = "BOB-HANDLE-42";
const DOCUMENT: &str = "9b1de4c2-6a57-4f0e-9c3b-2d8a1f5e7c40";

/// Enough words that two accounts' own profile pages are alike above the threshold.
const LAYOUT: &str = "home orders invoices settings profile security billing support help \
    privacy terms cookies language theme dark light compact wide notifications digest weekly \
    monthly export import devices sessions password change photo upload remove save cancel \
    close open search filter sort newest oldest page next previous first last items total \
    subtotal shipping delivery returns warranty gift cards vouchers points rewards level \
    member since joined updated today yesterday welcome back overview activity history";

#[derive(Clone, Copy, PartialEq)]
enum Who {
    Visitor,
    Ann,
    /// Any signed-in account that is not ann.
    Other,
}

struct Reply {
    status: u16,
    body: Vec<u8>,
    header: Option<(&'static str, &'static str)>,
}

fn reply(status: u16, body: impl Into<Vec<u8>>) -> Option<Reply> {
    Some(Reply {
        status,
        body: body.into(),
        header: None,
    })
}

fn ok(body: impl Into<Vec<u8>>) -> Option<Reply> {
    reply(200, body)
}

fn with_header(name: &'static str, value: &'static str, reply: Option<Reply>) -> Option<Reply> {
    reply.map(|reply| Reply {
        header: Some((name, value)),
        ..reply
    })
}

fn to_login(body: &str) -> Option<Reply> {
    with_header("location", "/login", reply(302, body))
}

fn gzipped(body: &str) -> Option<Reply> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body.as_bytes()).ok()?;
    with_header("content-encoding", "gzip", ok(encoder.finish().ok()?))
}

fn page(rest: &str) -> String {
    format!("<nav>{LAYOUT}</nav>{rest}")
}

fn profile(name: &str, email: &str) -> String {
    page(&format!("<h1>{name}</h1><p>{email}</p>"))
}

/// `None` closes the connection without an answer.
fn respond(path: &str, who: Who) -> Option<Reply> {
    use Who::{Ann, Other, Visitor};
    let login_required = || reply(401, "login required");
    let leaking = || format!(r#"{{"error":"forbidden","record":{ORDER}}}"#);
    let footer = "<footer>support@acme.test</footer>";
    match (path, who) {
        ("/f/everyone", _) => ok("<p>Shipment for passport X1234567</p>"),
        ("/f/forbidden-everyone" | "/t/forbidden-to-all", Ann) => ok(ORDER),
        ("/f/forbidden-everyone" | "/t/forbidden-to-all", _) => reply(403, leaking()),
        ("/t/public", _) => ok("<p>Open Monday to Friday, nine to five.</p>"),
        ("/t/contact", _) => ok("<p>Write to support@acme.test with any question.</p>"),
        ("/t/open-list", _) => ok(r#"{"people":[{"name":"Ann","email":"ann.lee@acme.test"}]}"#),
        ("/t/news", _) => ok(page("<h1>Bridge closed</h1>")),
        ("/t/statement", Visitor) => ok(page("")),
        ("/t/statement", _) => ok(page("<p>Balance 4210</p>")),
        ("/check/public", _) => ok("<p>Status: all systems normal.</p>"),
        ("/check/alive", Other) => ok(format!("<p>Drafts of {BOB_HANDLE}</p>")),
        ("/check/alive" | "/check/dead", _) => login_required(),
        ("/check/forbidden", _) => reply(403, "forbidden"),
        ("/check/busy", _) => reply(500, "something broke"),
        ("/check/redirect", _) => to_login(""),

        ("/t/visitor-silent", Visitor) => None,
        ("/t/visitor-busy", Visitor) => reply(429, "slow down"),
        ("/t/dead-page", Ann) => ok(ORDER),
        ("/t/dead-page", _) => ok(SIGN_IN),
        ("/f/redirect", Visitor) => to_login(""),
        (_, Visitor) => login_required(),

        ("/f/owner" | "/t/visitor-silent" | "/t/visitor-busy", _) => ok(ORDER),
        ("/f/email", Ann) => ok(r#"{"ticket":4,"reply_to":"ann.lee@acme.test"}"#),
        ("/f/email", _) => ok("<h1>Ticket 4</h1><p>Broken lamp, from ann.lee@acme.test</p>"),
        ("/f/named", _) => ok("<p>Invoice INV-88213, lamp and desk</p>"),
        ("/f/named-elsewhere", Ann) => ok("<p>Invoice INV-88213, lamp and desk</p>"),
        ("/f/named-elsewhere", _) => ok(r#"{"history":["paid inv-88213 in May"]}"#),
        ("/f/disposition", Ann) => ok("%PDF-1.7 lamp"),
        ("/f/disposition", _) => with_header(
            "content-disposition",
            "attachment; filename=\"INV-88213.pdf\"",
            ok("%PDF-1.7 lamp"),
        ),
        ("/f/customer-number", Ann) => ok(r#"{"customer_id":448213,"balance":19}"#),
        ("/f/customer-number", _) => ok(r#"{"statement":"March","customer_id":448213}"#),
        ("/f/nested-id", Ann) => ok(r#"{"user":{"id":448213},"total":19}"#),
        ("/f/nested-id", _) => ok(r#"{"reviews":[{"user":{"id":448213},"stars":4}]}"#),
        ("/f/phone", Ann) => ok(r#"{"phone":"+84 90 123 4567","city":"Hue"}"#),
        ("/f/phone", _) => ok(r#"{"delivery":{"phone":"+84 90 123 4567"}}"#),
        ("/f/username", Ann) => ok(r#"{"username":"annlee84","karma":3}"#),
        ("/f/username", _) => ok(r#"{"comments":[{"username":"annlee84","text":"hi"}]}"#),
        ("/f/forbidden" | "/f/redirect" | "/f/marker" | "/f/gzip" | "/f/etag", Ann) => ok(ORDER),
        ("/f/forbidden", _) => reply(403, leaking()),
        ("/f/redirect", _) => to_login(ORDER),
        ("/f/marker", _) => ok(r#"{"warning":"access denied","owner":"ann.lee"}"#),
        ("/f/gzip", _) => gzipped(ORDER),
        ("/f/etag", _) => ok(ORDER),
        ("/f/list", Ann) => ok(r#"{"orders":[{"id":7,"email":"ann.lee@acme.test"}]}"#),
        ("/f/list", _) => ok(
            r#"{"orders":[{"id":9,"email":"bob@acme.test"},{"id":7,"email":"ann.lee@acme.test"}]}"#,
        ),

        ("/t/me", Ann) => ok(profile("Ann", "ann.lee@acme.test")),
        ("/t/me", _) => ok(profile("Bob", "bob@acme.test")),
        ("/t/footer", Ann) => ok(profile("Ann", "ann.lee@acme.test") + footer),
        ("/t/footer", _) => ok(profile("Bob", "bob@acme.test") + footer),
        ("/t/org", Ann) => ok(r#"{"name":"Ann","email":"ann.lee@acme.test","orgId":7781}"#),
        ("/t/org", _) => ok(r#"{"name":"Bob","email":"bob@acme.test","orgId":7781}"#),
        ("/t/empty", _) => ok(r#"{"items":[],"total":0}"#),
        ("/t/settings", _) => ok(r#"{"theme":"dark","locale":"en-GB","page_size":20}"#),
        ("/t/role-words", _) => ok(
            r#"{"owner":null,"username":"","user_role":"user","account_status":"active","account_locked":false}"#,
        ),
        ("/t/login-only", _) => ok("<p>Members' handbook, chapter one.</p>"),
        ("/t/uuid", Ann) => ok(format!(r#"{{"owner_uuid":"{DOCUMENT}","title":"Lease"}}"#)),
        ("/t/uuid", _) => ok(format!("<h1>Templates</h1><p>Document {DOCUMENT}</p>")),
        (p, Ann) if p.starts_with("/t/records/") => {
            ok(format!(r#"{{"record":"{DOCUMENT}","title":"Lease"}}"#))
        }
        (p, _) if p.starts_with("/t/records/") => {
            ok(format!(r#"{{"error":"you have no record {DOCUMENT}"}}"#))
        }
        ("/t/quoted", Ann) => ok("<p>Inbox of ann.lee@acme.test, two unread.</p>"),
        ("/t/quoted", _) => reply(403, "<p>No inbox of ann.lee@acme.test for you</p>"),
        (
            "/t/refused" | "/t/dead-401" | "/t/dead-403" | "/t/hang-up" | "/t/busy" | "/t/gateway"
            | "/t/withheld" | "/t/not-modified" | "/t/unknown-header",
            Ann,
        ) => ok(ORDER),
        ("/t/refused", _) => reply(403, "that record is not yours"),
        ("/t/dead-401", _) => login_required(),
        ("/t/dead-403", _) => reply(403, "forbidden"),
        ("/t/unknown-header", _) => login_required(),
        ("/t/hang-up", _) => None,
        ("/t/busy", _) => reply(429, "slow down"),
        ("/t/gateway", _) => reply(502, "<h1>502 Bad Gateway</h1>"),
        ("/t/not-modified", _) => reply(304, ""),
        ("/t/withheld", _) => with_header("content-encoding", "br", ok("not brotli at all")),
        ("/t/longer-number", Ann) => ok("<p>Invoice INV-8821</p>"),
        ("/t/longer-number", _) => ok("<p>Your own invoice INV-88213, a chair.</p>"),
        ("/t/shared-value", _) => ok("<p>Roster of TEAM-NORTH-7 for this week.</p>"),
        ("/t/other-key", Ann) => ok(r#"{"owner":"sunshine-co","seats":4}"#),
        ("/t/other-key", _) => ok(r#"{"catalogue":["sunshine-co","moonlight-co"]}"#),
        _ => reply(404, ""),
    }
}

/// What reached the server, one entry per request.
type Wire = Arc<Mutex<Vec<Seen>>>;

#[derive(Debug, Clone)]
struct Seen {
    path: String,
    cookie: String,
    head: String,
}

async fn start_app() -> Result<(SocketAddr, Wire), Box<dyn std::error::Error>> {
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
                        let cookie = req
                            .headers()
                            .get("cookie")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let path = req.uri().path().to_string();
                        seen.lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(Seen {
                                path: path.clone(),
                                cookie: cookie.clone(),
                                head: format!("{} {:?}", req.uri(), req.headers()),
                            });
                        // `X-Key` is a login too, under a name no rule knows.
                        let who = match cookie.as_str() {
                            _ if req.headers().contains_key("x-key") => Who::Ann,
                            ANN => Who::Ann,
                            BOB | CAROL => Who::Other,
                            _ => Who::Visitor,
                        };
                        let unchanged = path == "/f/etag"
                            && (req.headers().contains_key("if-none-match")
                                || req.headers().contains_key("if-modified-since"));
                        let answer = if unchanged {
                            reply(304, "")
                        } else {
                            respond(&path, who)
                        };
                        let Some(reply) = answer else {
                            return Err(std::io::Error::other("hang up"));
                        };
                        let kind = if reply.body.starts_with(b"{") {
                            "application/json"
                        } else {
                            "text/html"
                        };
                        let mut response = Response::builder()
                            .status(reply.status)
                            .header("content-type", kind);
                        if let Some((name, value)) = reply.header {
                            response = response.header(name, value);
                        }
                        response
                            .body(Full::new(Bytes::from(reply.body)))
                            .map_err(std::io::Error::other)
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

fn seen(wire: &Wire) -> Vec<Seen> {
    wire.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

fn account(name: &str, cookie: &str) -> AuthzIdentity {
    AuthzIdentity {
        name: name.into(),
        headers: BTreeMap::from([("Cookie".into(), cookie.into())]),
    }
}

fn captured(addr: SocketAddr, method: &str, target: &str) -> ReplayRequest {
    ReplayRequest {
        method: method.into(),
        url: format!("http://{addr}{target}"),
        headers: HeaderList::from_iter([
            ("Cookie", ANN),
            ("Authorization", "Bearer ann-token-55d0"),
            ("Accept", "*/*"),
        ]),
        body: Vec::new(),
    }
}

/// What the check needs, owned.
struct Rig {
    addr: SocketAddr,
    wire: Wire,
    policy: ScopePolicy,
    pacer: EgressPacer,
    store: WorkspaceStore,
    vault: AgentVaultBroker,
    sessions: AuthzSessions,
    /// The original answer, when it is not what the app gives ann now.
    captured: Option<String>,
}

impl Rig {
    async fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let (addr, wire) = start_app().await?;
        Ok(Self {
            addr,
            wire,
            policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
            pacer: EgressPacer::new(PaceConfig {
                requests_per_second: 10_000.0,
                burst: 10_000.0,
            }),
            store: WorkspaceStore::open_in_memory()?,
            vault: AgentVaultBroker::ephemeral(),
            sessions: AuthzSessions::default(),
            captured: None,
        })
    }

    /// Checks `request`, whose original answer is what the app gives ann.
    async fn check(
        &self,
        request: &ReplayRequest,
        identities: &[AuthzIdentity],
        config: &AuthzConfig,
    ) -> Result<AuthzResult, Box<dyn std::error::Error>> {
        let path = url::Url::parse(&request.url)?.path().to_string();
        let original = respond(&path, Who::Ann).ok_or("ann gets no answer")?;
        let body = match &self.captured {
            Some(old) => old.clone().into_bytes(),
            None => original.body,
        };
        Ok(check_authorization(
            AuthzOriginal {
                request,
                status: original.status,
                body: &body,
                traffic_id: None,
            },
            identities,
            Some(&self.vault.for_operator()),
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
            &AttackControl::default(),
            proxy::authz::AccountUse {
                caller: proxy::Caller::Operator,
                sign_in: proxy::SignInMode::May,
            },
        )
        .await?
        .ok_or("the check produced no result")?)
    }

    async fn get(
        &self,
        target: &str,
        identities: &[AuthzIdentity],
        config: &AuthzConfig,
    ) -> Result<AuthzResult, Box<dyn std::error::Error>> {
        self.check(&captured(self.addr, "GET", target), identities, config)
            .await
    }
}

fn names(result: &AuthzResult) -> Vec<&str> {
    result
        .variants
        .iter()
        .map(|v| v.identity.as_str())
        .collect()
}

/// The verdict and a few words of the reason.
type Want = (AuthzVerdict, &'static str);

/// What is wrong with the row of `name`, if anything.
fn wrong(result: &AuthzResult, name: &str, (verdict, words): Want) -> Option<String> {
    let Some(row) = result.variants.iter().find(|v| v.identity == name) else {
        return Some(format!("{name} has no row"));
    };
    let note = row.note.as_deref().unwrap_or_default();
    let said = !note.is_empty() && note.to_lowercase().contains(words);
    (row.verdict != verdict || !said).then(|| {
        format!(
            "{name}: wanted {verdict:?} \"{words}\", got {:?} {} \"{note}\"",
            row.verdict, row.status
        )
    })
}

struct Case {
    target: &'static str,
    bob: Want,
    /// `None`: anything but a bypass.
    visitor: Option<Want>,
    ann_values: &'static [&'static str],
    bob_values: &'static [&'static str],
    /// Bob has a check page that holds a value named for him.
    check_page: bool,
    headers: &'static [(&'static str, &'static str)],
    /// The original answer, where the page has changed since.
    captured: Option<&'static str>,
    marker: Option<&'static str>,
    /// Bob's cookie comes from the vault.
    vaulted: bool,
}

const LEAK: Want = (Bypassed, "holds");
const LEAK_TO_ALL: Want = (Bypassed, "anyone gets");
const REFUSED: Want = (Enforced, "");
const ANYONE: Want = (Public, "without a login");
const CHECK_IT: Want = (Public, "should be open");
const LOOKS_ALIKE: Want = (Uncertain, "which a visitor does not get");
const DIFFERS: Want = (Uncertain, "the answers differ");
const UNCHECKED: Want = (Uncertain, "whether its login still works is not known");

const CASE: Case = Case {
    target: "",
    bob: LEAK,
    visitor: Some(REFUSED),
    ann_values: &[],
    bob_values: &[],
    check_page: false,
    headers: &[],
    captured: None,
    marker: None,
    vaulted: false,
};

const fn case(target: &'static str, bob: Want) -> Case {
    Case {
        target,
        bob,
        ..CASE
    }
}

const fn both(target: &'static str, want: Want) -> Case {
    Case {
        visitor: Some(want),
        ..case(target, want)
    }
}

const CASES: &[Case] = &[
    // Real flaws.
    case("/f/owner", LEAK),
    case("/f/email", LEAK),
    Case {
        ann_values: &["INV-88213"],
        ..case("/f/named", LEAK)
    },
    Case {
        ann_values: &["  INV-88213 "],
        ..case("/f/named-elsewhere", LEAK)
    },
    Case {
        ann_values: &["INV-88213"],
        ..case("/f/disposition", LEAK)
    },
    case("/f/customer-number", LEAK),
    case("/f/nested-id", LEAK),
    case("/f/phone", LEAK),
    case("/f/username", LEAK),
    case("/f/forbidden", LEAK),
    case("/f/list", LEAK),
    case("/f/redirect", LEAK),
    Case {
        marker: Some("access denied"),
        ..case("/f/marker", LEAK)
    },
    case("/f/gzip", LEAK),
    Case {
        headers: &[
            ("If-None-Match", "\"v1\""),
            ("If-Modified-Since", "Mon, 21 Dec 2026 10:00:00 GMT"),
        ],
        ..case("/f/etag", LEAK)
    },
    Case {
        ann_values: &["X1234567"],
        ..both("/f/everyone", LEAK_TO_ALL)
    },
    Case {
        ann_values: &["ann.lee"],
        ..both("/f/forbidden-everyone", LEAK_TO_ALL)
    },
    // Traps.
    both("/t/public", ANYONE),
    both("/t/contact", CHECK_IT),
    both("/t/open-list", CHECK_IT),
    Case {
        captured: Some("<h1>Harbour reopens</h1>"),
        ..both("/t/news", ANYONE)
    },
    case("/t/me", LOOKS_ALIKE),
    // Only the address every page carries comes back, not all of them.
    case("/t/footer", (Uncertain, "")),
    case("/t/org", (Uncertain, "")),
    case("/t/empty", LOOKS_ALIKE),
    case("/t/settings", LOOKS_ALIKE),
    case("/t/role-words", LOOKS_ALIKE),
    case("/t/login-only", LOOKS_ALIKE),
    // The visitor's page is nearly this one, but lacks the amounts.
    Case {
        visitor: None,
        ..case("/t/statement", LOOKS_ALIKE)
    },
    case("/t/uuid", DIFFERS),
    Case {
        ann_values: &[DOCUMENT],
        ..case("/t/records/9b1de4c2-6a57-4f0e-9c3b-2d8a1f5e7c40", DIFFERS)
    },
    Case {
        check_page: true,
        ..case("/t/quoted?q=ann.lee%40acme.test", REFUSED)
    },
    case("/t/refused", UNCHECKED),
    case("/t/dead-401", UNCHECKED),
    case("/t/dead-403", UNCHECKED),
    Case {
        visitor: None,
        ..case("/t/dead-page", DIFFERS)
    },
    Case {
        visitor: Some((Uncertain, "ann")),
        ..case("/t/forbidden-to-all", (Uncertain, "ann"))
    },
    case("/t/hang-up", (NoAnswer, "no answer")),
    case("/t/busy", (Uncertain, "too many requests")),
    case("/t/gateway", (Uncertain, "gateway")),
    case("/t/not-modified", (Uncertain, "body")),
    Case {
        vaulted: true,
        ..case("/t/withheld", (Uncertain, "withheld"))
    },
    Case {
        headers: &[("X-Key", "key-Value-2")],
        visitor: Some((Uncertain, "")),
        ..case("/t/unknown-header", (Uncertain, "x-key"))
    },
    Case {
        ann_values: &["INV-8821"],
        ..case("/t/longer-number", DIFFERS)
    },
    Case {
        ann_values: &["TEAM-NORTH-7"],
        bob_values: &["TEAM-NORTH-7"],
        ..case("/t/shared-value", LOOKS_ALIKE)
    },
    case("/t/other-key", DIFFERS),
    Case {
        visitor: Some((NoAnswer, "no answer")),
        ..case("/t/visitor-silent", (Uncertain, "not known"))
    },
    Case {
        visitor: Some((Uncertain, "too many requests")),
        ..case("/t/visitor-busy", (Uncertain, "not known"))
    },
];

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

/// Bob's saved values and check page.
fn saved(values: &[&str], check_url: Option<String>) -> BTreeMap<String, AuthzAccount> {
    BTreeMap::from([(
        "bob".to_string(),
        AuthzAccount {
            values: strings(values),
            check_url,
        },
    )])
}

#[tokio::test]
async fn each_account_gets_the_verdict_that_was_seen() -> TestResult {
    let mut failures = Vec::new();
    for case in CASES {
        let mut rig = Rig::new().await?;
        if let Some(old) = case.captured {
            rig.captured = Some(page(old));
        }
        let mut bob = account("bob", BOB);
        if case.vaulted {
            rig.vault
                .set_role_credential(AuthRole::UserA, "Cookie", BOB)?;
            let (header, handle) = rig.vault.role_header(AuthRole::UserA).ok_or("no user_a")?;
            bob.headers = BTreeMap::from([(header, handle)]);
        }
        let accounts = if case.check_page {
            saved(
                &[BOB_HANDLE],
                Some(format!("http://{}/check/alive", rig.addr)),
            )
        } else {
            saved(case.bob_values, None)
        };
        let config = AuthzConfig {
            accounts,
            original_values: strings(case.ann_values),
            enforced_markers: case.marker.iter().map(ToString::to_string).collect(),
            ..AuthzConfig::default()
        };
        let mut request = captured(rig.addr, "GET", case.target);
        for &(name, value) in case.headers {
            request.headers.push(name, value);
        }
        let result = rig.check(&request, &[bob], &config).await?;
        let mut problems: Vec<String> = [("bob", Some(case.bob)), (VISITOR, case.visitor)]
            .into_iter()
            .filter_map(|(name, want)| wrong(&result, name, want?))
            .collect();
        if names(&result) != ["bob", VISITOR] {
            problems.push(format!("rows: {:?}", names(&result)));
        }
        if case.visitor.is_none()
            && result
                .variants
                .iter()
                .any(|v| v.identity == VISITOR && v.verdict == Bypassed)
        {
            problems.push("the visitor is said to have bypassed".into());
        }
        for request in seen(&rig.wire) {
            if request.head.contains("ann-7f3a") || request.head.contains("ann-token") {
                problems.push(format!("ann's credential was sent: {}", request.head));
            }
        }
        if !problems.is_empty() {
            failures.push(format!("{}\n    {}", case.target, problems.join("\n    ")));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases are wrong:\n{}",
        failures.len(),
        CASES.len(),
        failures.join("\n")
    );
    Ok(())
}

/// Refused target, check page, whether a value is named for bob, what bob's row says.
const CHECK_PAGES: &[(&str, &str, bool, Want)] = &[
    ("/t/refused", "/check/alive", true, REFUSED),
    ("/t/dead-401", "/check/alive", true, REFUSED),
    ("/t/dead-403", "/check/alive", true, REFUSED),
    // Nothing named, or a page without it, does not show who is signed in.
    ("/t/refused", "/check/alive", false, UNCHECKED),
    ("/t/dead-403", "/check/public", true, UNCHECKED),
    ("/t/dead-403", "/check/busy", true, UNCHECKED),
    ("/t/dead-401", "/check/dead", true, (Expired, "")),
    ("/t/dead-403", "/check/forbidden", true, (Expired, "")),
    ("/t/dead-403", "/check/redirect", true, (Expired, "")),
];

#[tokio::test]
async fn a_check_page_tells_a_refusal_from_a_dead_session() -> TestResult {
    let mut failures = Vec::new();
    for &(target, check, named, want) in CHECK_PAGES {
        let rig = Rig::new().await?;
        let values: &[&str] = if named { &[BOB_HANDLE] } else { &[] };
        let config = AuthzConfig {
            accounts: saved(values, Some(format!("http://{}{check}", rig.addr))),
            ..AuthzConfig::default()
        };
        let result = rig.get(target, &[account("bob", BOB)], &config).await?;
        if let Some(problem) = wrong(&result, "bob", want) {
            failures.push(format!("{target} with {check}, named {named}: {problem}"));
        }
        if seen(&rig.wire).iter().any(|r| r.head.contains("ann-")) {
            failures.push(format!("{target} with {check}: ann's credential was sent"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

#[tokio::test]
async fn a_login_just_seen_to_work_makes_a_refusal_count() -> TestResult {
    let config = AuthzConfig::default();
    let bob = [account("bob", BOB)];
    let rig = Rig::new().await?;
    rig.get("/f/owner", &bob, &config).await?;
    let result = rig.get("/t/refused", &bob, &config).await?;
    assert_eq!(wrong(&result, "bob", REFUSED), None);
    // Another credential under the same name has not been seen.
    let result = rig
        .get("/t/refused", &[account("bob", CAROL)], &config)
        .await?;
    assert_eq!(wrong(&result, "bob", UNCHECKED), None);

    // A page anyone gets shows nothing about the login.
    let rig = Rig::new().await?;
    rig.get("/t/public", &bob, &config).await?;
    let result = rig.get("/t/refused", &bob, &config).await?;
    assert_eq!(wrong(&result, "bob", UNCHECKED), None);
    Ok(())
}

#[tokio::test]
async fn a_check_page_of_another_origin_is_not_used_and_said_so() -> TestResult {
    let rig = Rig::new().await?;
    let (elsewhere, other_wire) = start_app().await?;
    let config = AuthzConfig {
        accounts: saved(
            &[BOB_HANDLE],
            Some(format!("http://{elsewhere}/check/alive")),
        ),
        ..AuthzConfig::default()
    };
    let result = rig
        .get("/t/refused", &[account("bob", BOB)], &config)
        .await?;
    assert_eq!(wrong(&result, "bob", (Uncertain, "origin")), None);
    assert!(seen(&other_wire).is_empty(), "{:?}", seen(&other_wire));
    Ok(())
}

/// The requests for `path`, as the cookie each was sent with.
fn cookies(wire: &[Seen], path: &str) -> Vec<String> {
    wire.iter()
        .filter(|r| r.path == path)
        .map(|r| r.cookie.clone())
        .collect()
}

#[tokio::test]
async fn a_check_page_is_asked_only_when_a_refusal_needs_it() -> TestResult {
    let rig = Rig::new().await?;
    let config = AuthzConfig {
        accounts: saved(
            &[BOB_HANDLE],
            Some(format!("http://{}/check/alive", rig.addr)),
        ),
        ..AuthzConfig::default()
    };
    let bob = [account("bob", BOB)];

    // None of these needs it, and none shows bob signed in.
    for target in ["/f/forbidden", "/f/redirect", "/t/public"] {
        rig.get(target, &bob, &config).await?;
    }
    assert_eq!(
        cookies(&seen(&rig.wire), "/check/alive"),
        Vec::<String>::new()
    );

    rig.get("/t/refused", &bob, &config).await?;
    assert_eq!(cookies(&seen(&rig.wire), "/check/alive"), [BOB]);

    // The answer is kept for a minute.
    let again = rig.get("/t/dead-403", &bob, &config).await?;
    assert_eq!(wrong(&again, "bob", REFUSED), None);
    assert_eq!(cookies(&seen(&rig.wire), "/check/alive"), [BOB]);
    Ok(())
}

#[tokio::test]
async fn a_read_is_sent_once_as_a_visitor_and_first() -> TestResult {
    for test_unauthenticated in [true, false] {
        let rig = Rig::new().await?;
        let config = AuthzConfig {
            test_unauthenticated,
            ..AuthzConfig::default()
        };
        let identities = [account("bob", BOB), account("carol", CAROL)];
        let result = rig.get("/f/owner", &identities, &config).await?;
        assert_eq!(
            cookies(&seen(&rig.wire), "/f/owner"),
            ["", BOB, CAROL],
            "test_unauthenticated {test_unauthenticated}"
        );
        let rows: &[&str] = if test_unauthenticated {
            &["bob", "carol", VISITOR]
        } else {
            &["bob", "carol"]
        };
        assert_eq!(names(&result), rows);
        assert_eq!(wrong(&result, "bob", LEAK), None);
        assert_eq!(wrong(&result, "carol", LEAK), None);
        // All three are in History, with or without a row.
        for id in 1..=3 {
            assert!(rig.store.get_traffic_by_id(id)?.is_some(), "no record {id}");
        }
        let visitor_tries = rig
            .store
            .ledger(None)?
            .iter()
            .flat_map(|entry| &entry.cells)
            .filter(|cell| cell.role.to_string() == "anonymous")
            .count();
        assert_eq!(visitor_tries, usize::from(test_unauthenticated));
    }
    Ok(())
}

#[tokio::test]
async fn a_write_gets_no_request_nobody_asked_for() -> TestResult {
    let cases: [(bool, &[&str], Want); 2] = [
        (false, &[BOB, CAROL], (Uncertain, "not known")),
        // As asked for, the visitor goes last.
        (true, &[BOB, CAROL, ""], LEAK),
    ];
    for (test_unauthenticated, sent, want) in cases {
        let rig = Rig::new().await?;
        let config = AuthzConfig {
            test_unauthenticated,
            include_unsafe_methods: true,
            ..AuthzConfig::default()
        };
        let identities = [account("bob", BOB), account("carol", CAROL)];
        let delete = captured(rig.addr, "DELETE", "/f/owner");
        let result = rig.check(&delete, &identities, &config).await?;
        assert_eq!(cookies(&seen(&rig.wire), "/f/owner"), sent);
        assert_eq!(seen(&rig.wire).len(), sent.len());
        assert_eq!(wrong(&result, "bob", want), None);
        assert_eq!(wrong(&result, "carol", want), None);
    }
    Ok(())
}

#[tokio::test]
async fn a_server_that_answers_nobody_still_gives_every_account_a_row() -> TestResult {
    let rig = Rig::new().await?;
    let identities = [account("bob", BOB), account("carol", CAROL)];
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.local_addr()?
    };
    let rig = Rig {
        addr: closed,
        policy: ScopePolicy::new(vec![closed.to_string()], vec![], true),
        ..rig
    };
    let result = rig
        .get("/f/owner", &identities, &AuthzConfig::default())
        .await?;
    assert_eq!(names(&result), ["bob", "carol", VISITOR]);
    for name in ["bob", "carol", VISITOR] {
        assert_eq!(wrong(&result, name, (NoAnswer, "no answer")), None);
    }
    assert_eq!(result.worst(), Some(NoAnswer));
    Ok(())
}
