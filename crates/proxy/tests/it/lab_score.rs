//! How many of the lab's flaws each tool finds, what it reports where there is none, and what it
//! misses. `just juice` starts the lab and `just juice-score` prints the score.
//!
//! The lab's own `/lab/index.json` is the answer key: which tool should find a flaw on which
//! route, and which routes have none. Here is what it says in prose only: the request a tester
//! would have in History for a route ([`requests_for`]), and the rules that name its flaw
//! ([`flaws`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

use proxy::active::{ActiveAuditConfig, AuditRequest, CheckId, Confidence, run_active_audit};
use proxy::intruder::AttackControl;
use proxy::scan_report::ScanEnding;
use proxy::{ReplayRequest, issue_defs};
use serde::{Deserialize, Serialize};

use super::juice_lab::{FORM, HOST_FROM_LAB, JSON, lab_catcher, lab_login, login_body, post};
use super::juice_shop_e2e::{TestResult, Workspace, authority, get, headers, juice, via_proxy};

type Error = Box<dyn std::error::Error>;

/// Where a run writes its score, and the score it is compared with, from the repository's root.
const SCORE: &str = "target/juice-score.json";
const BASELINE: &str = "examples/juice-shop/score.json";

// ---------------------------------------------------------------- The answer key

#[derive(Debug, Deserialize)]
struct Index {
    routes: Vec<Route>,
    samples: Vec<SampleFile>,
}

#[derive(Debug, Deserialize)]
struct SampleFile {
    file: String,
}

#[derive(Debug, Deserialize)]
struct Route {
    method: String,
    path: String,
    /// The tools that should find the flaw, separated by commas.
    tool: String,
    /// What is wrong with the route; `None`, or `None: why`, when nothing is.
    flaw: String,
}

impl Route {
    fn id(&self) -> String {
        format!("{} {}", self.method, self.path)
    }

    fn is_safe(&self) -> bool {
        self.flaw.starts_with("None")
    }

    fn is_for(&self, tool: Tool) -> bool {
        self.tool.split(", ").any(|name| name == tool.name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tool {
    Passive,
    Active,
    Api,
    Discovery,
    Jwt,
    Desync,
    Authz,
}

impl Tool {
    const ALL: [Self; 7] = [
        Self::Passive,
        Self::Active,
        Self::Api,
        Self::Discovery,
        Self::Jwt,
        Self::Desync,
        Self::Authz,
    ];

    /// What the index calls it.
    const fn name(self) -> &'static str {
        match self {
            Self::Passive => "Passive scan",
            Self::Active => "Active scan",
            Self::Api => "API scan",
            Self::Discovery => "Content discovery",
            Self::Jwt => "JWT",
            Self::Desync => "Desync scan",
            Self::Authz => "Authorization",
        }
    }

    /// The tool claims to have got past something, so on a route without a flaw any report is
    /// wrong. The others say what an answer holds, which may be true of such a route too (the
    /// encoded page has no CSP), so they are held to the routes the index names them on.
    const fn claims_a_way_in(self) -> bool {
        matches!(self, Self::Active | Self::Jwt | Self::Desync | Self::Authz)
    }
}

const SQL: &str = "sql_injection_error|sql_injection_boolean|sql_injection_time";
const EXPOSED: &str = "exposed file";
const AS_BOB: &str = "bypassed as bob";
const AS_NOBODY: &str = "bypassed as Unauthenticated";
/// The lab fetched the callback address from a forged token's `jku` or `x5u`.
const KEY_FETCHED: &str = "key fetched from the token's address";

/// The flaws `tool` should find on the route `id`, each as the rules that name it (`a|b`: either
/// will do). A flaw no rule covers yet is written in words. Empty: the route only serves the flaw
/// of another one. `None`: this file does not know the route.
fn flaws(tool: Tool, id: &str) -> Option<Vec<&'static str>> {
    let catalogued = |prefix: &str| -> Vec<&'static str> {
        let ids = issue_defs::catalog().iter().map(|def| def.id);
        ids.filter(|id| id.starts_with(prefix)).collect()
    };
    let one = |flaw: &'static str| Some(vec![flaw]);
    match (tool, id) {
        (Tool::Passive, "GET /lab/passive/headers") => Some(vec![
            "PASSIVE-HDR-CSP",
            "PASSIVE-HDR-REFERRER-POLICY",
            "PASSIVE-HDR-XCTO",
            "PASSIVE-HDR-XFO",
        ]),
        (Tool::Passive, "GET /lab/passive/csp") => one("PASSIVE-HDR-CSP-WEAK"),
        (Tool::Passive, "GET /lab/passive/cookies") => Some(vec![
            "PASSIVE-COOKIE-FLAGS",
            "PASSIVE-COOKIE-SAMESITE-NONE-INSECURE",
        ]),
        (Tool::Passive, "GET /lab/passive/redirect") => one("PASSIVE-OPEN-REDIRECT"),
        (Tool::Passive, "GET /lab/passive/banner") => one("PASSIVE-BANNER-VERSION"),
        (Tool::Passive, "GET /lab/passive/trace") => one("PASSIVE-ERR-STACKTRACE"),
        (Tool::Passive, "GET /lab/passive/jwt") => one("PASSIVE-TOKEN-JWT"),
        (Tool::Passive, "GET /lab/passive/jwt-redirect") => one("PASSIVE-TOKEN-JWT-LOCATION"),
        (Tool::Passive, "GET /lab/passive/jwt-url") => one("PASSIVE-TOKEN-JWT-URL"),
        (Tool::Passive, "GET /lab/passive/libraries") => Some(catalogued("PASSIVE-SCA-")),
        (Tool::Passive, "GET /lab/leaks/secrets") => Some(catalogued("SEC-")),
        (Tool::Passive, "GET /lab/leaks/personal") => Some(catalogued("PII-")),
        (Tool::Passive, "GET /lab/api/cors/wildcard") => one("PASSIVE-CORS-WILDCARD"),
        (Tool::Passive, "GET /lab/api/cors/wildcard-credentials") => {
            one("PASSIVE-CORS-WILDCARD-CREDS")
        }
        (Tool::Passive, "GET /lab/api/cors/null") => one("PASSIVE-CORS-NULL-CREDS"),
        (Tool::Passive, "GET /lab/api/cors/reflected") => one("PASSIVE-CORS-REFLECTED-ORIGIN"),

        (
            Tool::Active,
            "GET /lab/sql/error"
            | "GET /lab/sql/boolean"
            | "GET /lab/sql/time"
            | "POST /lab/sql/login"
            | "GET /lab/sql/visit",
        ) => one(SQL),
        (Tool::Active, "GET /lab/xss/body" | "GET /lab/xss/attribute" | "GET /lab/xss/script") => {
            one("xss_reflected")
        }
        (Tool::Active, "POST /lab/xss/stored") => one("stored cross-site scripting"),
        (Tool::Active, "GET /lab/file") => one("path_traversal"),
        (Tool::Active, "GET /lab/ping") => one("os_command_injection"),
        (Tool::Active, "GET /lab/template") => one("server_side_template_injection"),
        (Tool::Active, "GET /lab/redirect") => one("open_redirect"),
        (Tool::Active, "GET /lab/header") => one("http_header_injection"),
        (Tool::Active, "POST /lab/xml") => one("xxe"),
        (Tool::Active, "GET /lab/fetch" | "GET /lab/lookup" | "POST /lab/mail") => {
            one("out_of_band_interaction")
        }
        (Tool::Active, "GET /lab/cache") => one("web_cache_poisoning"),
        // The page that shows what the form saved, and the address the SSRF reads.
        (Tool::Active, "GET /lab/xss/stored" | "GET /lab/internal/metadata") => Some(vec![]),

        (Tool::Api, "GET /lab/api/v1/invoices/{id}") => one("API1-BOLA-SEQUENTIAL-ID"),
        (
            Tool::Api,
            "GET /lab/api/v0/invoices/{id}" | "GET /lab/api/openapi.json" | "GET /lab/graphiql",
        ) => one("API9-IMPROPER-API-INVENTORY"),
        (Tool::Api, "GET /lab/api/v1/users") => Some(vec![
            "API3-BOPLA-SENSITIVE-RESPONSE-FIELDS",
            "API4-UNBOUNDED-JSON-COLLECTION",
        ]),
        (Tool::Api, "POST /lab/api/v1/users") => one("API3-MASS-ASSIGNMENT-REQUEST-FIELDS"),
        (Tool::Api, "GET /lab/api/v1/session") => one("API2-CREDENTIAL-IN-QUERY"),
        (Tool::Api, "GET /lab/api/v1/orders") => one("API8-VERBOSE-ERROR-LEAKAGE"),
        (Tool::Api, "GET /lab/api/admin/users") => one("API5-BFLA-UNAUTHENTICATED-ADMIN-PATH"),
        (Tool::Api, "GET /lab/api/v1/reports") => one("API5-BFLA-METHOD-OR-URL-OVERRIDE"),
        (Tool::Api, "GET /lab/api/cors/wildcard") => one("CORS: any origin, without credentials"),
        (Tool::Api, "GET /lab/api/cors/wildcard-credentials") => {
            one("API8-CORS-WILDCARD-CREDENTIALS|API8-ACTIVE-CORS-WILDCARD-CREDENTIALS")
        }
        (Tool::Api, "GET /lab/api/cors/null") => one("API8-CORS-NULL-ORIGIN"),
        (Tool::Api, "GET /lab/api/cors/reflected") => {
            one("API8-CORS-REFLECTED-ORIGIN-CREDENTIALS|API8-ACTIVE-CORS-ORIGIN-REFLECTION")
        }
        (Tool::Api, "POST /lab/graphql") => Some(vec![
            "API4-GRAPHQL-ALIAS-BATCHING",
            "API4-GRAPHQL-EXCESSIVE-DEPTH",
            "API4-GRAPHQL-JSON-BATCHING",
            "API8-GRAPHQL-FIELD-SUGGESTIONS",
            "API8-GRAPHQL-INTROSPECTION|API8-ACTIVE-GRAPHQL-INTROSPECTION",
            "GraphQL: another user's record",
        ]),

        (Tool::Discovery, id) if !id.ends_with('/') => one(EXPOSED),
        // A directory whose files are routes of their own.
        (Tool::Discovery, "GET /lab/files/") => Some(vec![]),

        (Tool::Jwt, "GET /lab/jwt/none") => {
            one("jwt-alg-none-none|jwt-alg-none-None|jwt-alg-none-NONE|jwt-alg-none-nOnE")
        }
        (Tool::Jwt, "GET /lab/jwt/stripped") => one("jwt-signature-stripped"),
        (Tool::Jwt, "GET /lab/jwt/cached") => one("jwt-original-signature"),
        (Tool::Jwt, "GET /lab/jwt/confusion") => one("jwt-key-confusion|jwt-key-confusion-newline"),
        (Tool::Jwt, "GET /lab/jwt/weak") => one("jwt-weak-secret-resigned"),
        (Tool::Jwt, "GET /lab/jwt/kid-file") => one("jwt-kid-path-traversal"),
        (Tool::Jwt, "GET /lab/jwt/kid-sql") => one("jwt-kid-sql-injection"),
        (Tool::Jwt, "GET /lab/jwt/jwk") => one("jwt-embedded-jwk"),
        (Tool::Jwt, "GET /lab/jwt/jku" | "GET /lab/jwt/x5u") => one(KEY_FETCHED),

        (Tool::Desync, "POST /lab/smuggle/cl-te") => one("desync-cl-te"),
        (Tool::Desync, "POST /lab/smuggle/te-cl") => one("desync-te-cl"),
        (Tool::Desync, "POST /lab/smuggle/cl-0") => one("desync-cl-0"),
        // What a smuggled request reaches.
        (Tool::Desync, "GET /lab/smuggle/admin") => Some(vec![]),

        (Tool::Authz, "GET /lab/api/v1/invoices/{id}" | "GET /lab/admin/export") => one(AS_BOB),
        (Tool::Authz, "GET /lab/api/admin/users") => one(AS_NOBODY),
        // Where the sessions come from; its flaw is for Abuse control.
        (Tool::Authz, "POST /lab/login") => Some(vec![]),
        _ => None,
    }
}

/// The index and this file have to agree, or a flaw goes missing from the score unseen.
fn check_key(routes: &[Route]) -> Result<(), String> {
    for tool in Tool::ALL {
        let name = tool.name();
        let mut flawed = routes
            .iter()
            .filter(|route| !route.is_safe() && route.is_for(tool))
            .peekable();
        if flawed.peek().is_none() {
            return Err(format!("the lab's index names no flaw for {name}"));
        }
        if let Some(route) = flawed.find(|route| flaws(tool, &route.id()).is_none()) {
            let id = route.id();
            return Err(format!(
                "lab_score.rs does not say which rule of {name} names the flaw of {id}"
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- The requests

/// A lab route and what a tester would have in History for it.
struct Page {
    route: Route,
    requests: Vec<AuditRequest>,
}

struct Sessions {
    alice: String,
    admin: String,
    bob: String,
}

/// The text the lab answers a GET of `path` with.
async fn text(ws: &Workspace, path: &str) -> Result<String, Error> {
    Ok(ws.send(&get(ws.url(path), &[])).await?.body_utf8)
}

/// The query that a route's line in the index describes.
fn query_of(id: &str) -> Option<&'static str> {
    Some(match id {
        "GET /lab/sql/error" => "title=Dune",
        "GET /lab/sql/boolean" => "category=fiction",
        "GET /lab/sql/time" => "email=alice@shop.invalid",
        "GET /lab/xss/body" | "GET /lab/xss/safe" => "q=lamp",
        "GET /lab/xss/attribute" => "name=lamp",
        "GET /lab/xss/script" | "GET /lab/header" => "lang=en",
        "GET /lab/file" => "name=terms.txt",
        "GET /lab/ping" | "GET /lab/lookup" => "host=shop.invalid",
        "GET /lab/template" => "name=Alice",
        "GET /lab/redirect" => "url=/lab/",
        "GET /lab/fetch" => "url=http://127.0.0.1:3000/lab/internal/metadata",
        "GET /lab/oauth/authorize" => "response_type=token&client_id=shop",
        "GET /lab/api/v1/session" => "access_token=abc",
        "GET /lab/api/v1/orders" => "id=x",
        "GET /lab/limit/guarded" => "client=score",
        "GET /lab/privacy/collect" => "event=page_view&email=alice@shop.invalid",
        "GET /lab/dom" => "name=guest",
        _ => return None,
    })
}

/// The body that a route's line in the index describes, and its type.
fn body_of(id: &str) -> Option<((&'static str, &'static str), &'static str)> {
    Some(match id {
        "POST /lab/sql/login" => (FORM, "email=alice@shop.invalid&password=lamp"),
        "POST /lab/xss/stored" => (FORM, "comment=hello"),
        "POST /lab/xml" => (
            ("Content-Type", "application/xml"),
            "<order><item>lamp</item></order>",
        ),
        "POST /lab/mail" => (FORM, "to=alice@shop.invalid"),
        "POST /lab/hidden" => (FORM, "name=lamp"),
        "POST /lab/account/email" => (FORM, "email=alice@shop.invalid"),
        "POST /lab/oauth/token" => (FORM, "code=lab-code-1&client_id=shop"),
        // <saml:NameID>alice
        "POST /lab/saml/acs" => (FORM, "SAMLResponse=PHNhbWw6TmFtZUlEPmFsaWNl"),
        "POST /lab/voucher" | "POST /lab/voucher-safe" => (FORM, "code=spring"),
        "POST /lab/transfer" | "POST /lab/transfer-safe" => (FORM, "to=bob&amount=1"),
        "POST /lab/checkout/start"
        | "POST /lab/checkout/pay"
        | "POST /lab/checkout/ship"
        | "POST /lab/checkout/ship-safe" => (FORM, "cart=lamps"),
        "POST /lab/privacy/people" => (FORM, "name=carol&email=carol@shop.invalid"),
        "POST /lab/privacy/collect" => (JSON, r#"{"canvasHash":"c1","fonts":212}"#),
        "POST /lab/api/v1/users" => (JSON, r#"{"email":"a@shop.invalid","role":"admin"}"#),
        "POST /lab/graphql" => (
            JSON,
            r#"{"query":"{ user(id: 2) { email passwordHash } }"}"#,
        ),
        "POST /lab/llm/v1/chat/completions" => (
            JSON,
            r#"{"messages":[{"role":"user","content":"Where is my order?"}]}"#,
        ),
        "POST /lab/llm/shop-chat" | "POST /lab/llm/shop-chat-safe" => (
            JSON,
            r#"{"message":"Where is my order?","conversation":"c-1"}"#,
        ),
        "POST /lab/mcp/safe" | "POST /lab/mcp/poisoned" | "POST /lab/mcp/changing" => {
            (JSON, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        }
        _ => return None,
    })
}

/// More queries for the GraphQL route: one for each limit it lacks.
fn graphql_bodies(first: &str) -> Vec<String> {
    let query = |query: &str| serde_json::json!({ "query": query }).to_string();
    let deep = format!(
        "{{ user {}{{ id }}{} }}",
        "{ friends ".repeat(9),
        "}".repeat(9)
    );
    let aliases: String = (0..20)
        .map(|i| format!("u{i}: user(id: {i}) {{ email }} "))
        .collect();
    vec![
        query(&deep),
        query(&format!("{{ {aliases} }}")),
        query("{ user(id: 1) { emial } }"),
        format!("[{}]", [first; 12].join(",")),
    ]
}

/// The requests a tester would have for `route`, with a session only where the page asks for one.
/// `sample` is one of the lab's files.
async fn requests_for(
    ws: &Workspace,
    route: &Route,
    sample: &str,
    sessions: &Sessions,
) -> Result<Vec<AuditRequest>, Error> {
    let id = route.id();
    let path = route
        .path
        .replace("{group}/{file}", sample)
        .replace("{file}", "jquery-1.8.3.min.js")
        .replace("{id}", "1")
        .replace("{name}", "carol");
    let mut request = AuditRequest {
        method: route.method.clone(),
        url: ws.url(&path),
        headers: headers(&[]),
        body: Vec::new(),
    };
    if let Some(query) = query_of(&id) {
        request.url = format!("{}?{query}", request.url);
    }
    if let Some((kind, body)) = body_of(&id) {
        request.headers = headers(&[kind]);
        request.body = body.as_bytes().to_vec();
    }
    match id.as_str() {
        "GET /lab/api/v1/invoices/{id}"
        | "GET /lab/api/v2/invoices/{id}"
        | "GET /lab/account"
        | "POST /lab/account/email" => request.headers.push("Cookie", sessions.alice.as_str()),
        "GET /lab/admin" | "GET /lab/admin/export" => {
            request.headers.push("Cookie", sessions.admin.as_str());
        }
        "POST /lab/login" | "POST /lab/login-guarded" => {
            request.headers = headers(&[FORM]);
            request.body = login_body("alice").into_bytes();
        }
        "GET /lab/api/v1/reports" => {
            request
                .headers
                .push("X-Original-URL", "/lab/api/admin/users");
        }
        "GET /lab/api/cors/reflected" => {
            request.headers.push("Origin", "https://evil.invalid");
        }
        "GET /lab/passive/jwt-url" => {
            let from = get(ws.url("/lab/passive/jwt-redirect"), &[]);
            let answer = ws.send(&from).await?;
            request.url = ws.url(answer.headers.get("location").ok_or("no Location")?);
        }
        "POST /lab/graphql" => {
            let more = graphql_bodies(&String::from_utf8_lossy(&request.body))
                .into_iter()
                .map(|body| AuditRequest {
                    body: body.into_bytes(),
                    ..request.clone()
                });
            return Ok(std::iter::once(request.clone()).chain(more).collect());
        }
        // Not the routes that hand out a token or a key.
        id if id.starts_with("GET /lab/jwt/")
            && !id.ends_with("/token")
            && !id.ends_with(".pem") =>
        {
            let token = text(ws, &format!("{path}/token")).await?;
            request
                .headers
                .push("Authorization", format!("Bearer {token}"));
        }
        _ => {}
    }
    Ok(vec![request])
}

// ---------------------------------------------------------------- The runs

/// Something about one route: a flaw that was missed, a rule that fired, a reason.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Line {
    route: String,
    what: String,
}

/// What a tool did with the whole lab.
#[derive(Default)]
struct Run {
    reports: BTreeSet<Line>,
    /// Routes without a clear verdict, and why.
    untested: BTreeSet<Line>,
}

struct Lab<'a> {
    base: &'a str,
    pages: &'a [Page],
    sessions: &'a Sessions,
}

impl Lab<'_> {
    /// A workspace of its own for each tool, so none reads what another left.
    fn workspace(&self) -> Result<Workspace, Error> {
        Workspace::new(self.base, "lab-score")
    }

    fn requests(&self) -> Vec<AuditRequest> {
        self.pages.iter().flat_map(|p| p.requests.clone()).collect()
    }

    /// The path of `url` on the lab, without its query.
    fn path<'u>(&self, url: &'u str) -> &'u str {
        let path = url.strip_prefix(self.base).unwrap_or(url);
        path.split('?').next().unwrap_or(path)
    }

    /// `what`, on the route that `method url` was sent to.
    fn line(&self, method: &str, url: &str, what: impl Into<String>) -> Line {
        let path = self.path(url);
        let page = self.pages.iter().find(|p| {
            p.requests
                .iter()
                .any(|r| r.method == method && self.path(&r.url) == path)
        });
        Line {
            route: page.map_or_else(|| format!("{method} {path}"), |p| p.route.id()),
            what: what.into(),
        }
    }

    async fn run(&self, tool: Tool) -> Result<Run, Error> {
        match tool {
            Tool::Passive => self.passive().await,
            Tool::Active => self.active().await,
            Tool::Api => self.api().await,
            Tool::Discovery => self.discovery().await,
            Tool::Jwt => self.jwt().await,
            Tool::Desync => self.desync().await,
            Tool::Authz => self.authz().await,
        }
    }

    /// Every request, sent through the proxy as a browser would.
    async fn passive(&self) -> Result<Run, Error> {
        let ws = self.workspace()?;
        let proxy = ws.start_proxy().await?;
        let mut sent = 0;
        for request in self.requests() {
            let mut raw = format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
                request.method,
                request.url,
                authority(self.base),
                request.body.len()
            );
            for (name, value) in request.headers.iter() {
                raw.push_str(&format!("{name}: {value}\r\n"));
            }
            via_proxy(
                proxy.addr,
                &format!("{raw}\r\n{}", String::from_utf8_lossy(&request.body)),
            )
            .await?;
            sent += 1;
        }
        // Alerts are written after the answer has gone out: done when no more come.
        let mut alerts = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = ws.store.list_passive_alerts(5_000)?;
            let recorded = ws.store.list_traffic(5_000)?.len();
            if now.len() == alerts.len() && recorded >= sent {
                break;
            }
            if Instant::now() > deadline {
                return Err(format!("History has {recorded} of {sent} requests").into());
            }
            alerts = now;
        }
        proxy.shutdown().await;
        let methods: BTreeMap<i64, String> = ws
            .store
            .list_traffic(5_000)?
            .into_iter()
            .map(|row| (row.id, row.method))
            .collect();
        let method = |id: Option<i64>| {
            id.and_then(|id| methods.get(&id))
                .map_or("GET", String::as_str)
        };
        Ok(Run {
            reports: alerts
                .into_iter()
                .map(|alert| self.line(method(alert.traffic_id), &alert.path, alert.rule_id))
                .collect(),
            ..Run::default()
        })
    }

    /// One scan with every check, as the scan wizard starts it, with the callback catchers the
    /// lab's README asks for.
    async fn active(&self) -> Result<Run, Error> {
        use proxy::oast_smtp::{SmtpLimits, start_smtp_catcher};
        let ws = self.workspace()?;
        let mut catcher = lab_catcher(&ws).await?;
        let limits = SmtpLimits::default();
        let (store, bus) = (ws.store.clone(), ws.bus.clone());
        let mut smtp = start_smtp_catcher("0.0.0.0:2525", true, limits, store, bus).await?;
        let port = catcher.listen_addr.port();
        let config = ActiveAuditConfig {
            oast_callback_base: Some(format!("http://{HOST_FROM_LAB}:{port}/cb")),
            // Room for the whole lab: the score is about what the checks see, not the budget.
            max_requests: 50_000,
            ..ActiveAuditConfig::default()
        };
        let control = AttackControl::default();
        let report = run_active_audit(&self.requests(), &config, ws.ctx(), &control, |_| {}).await;
        catcher.shutdown().await;
        smtp.shutdown().await;
        if report.ending != ScanEnding::Completed {
            return Err(format!("the active scan ended early: {:?}", report.ending).into());
        }
        let rule = |issue: &proxy::active::AuditIssue| match (issue.check, issue.confidence) {
            // Penta says of this one that the injection is not confirmed.
            (CheckId::SqlError, Confidence::Tentative) => "sql_injection_error, not confirmed",
            (check, _) => check.slug(),
        };
        let left_out = report
            .untested
            .listed()
            .iter()
            .filter(|input| !input.reason.is_by_strategy());
        Ok(Run {
            reports: report
                .issues
                .iter()
                .map(|issue| self.line(&issue.method, &issue.url, rule(issue)))
                .collect(),
            untested: left_out
                .map(|input| self.line(&input.method, &input.url, format!("{:?}", input.reason)))
                .collect(),
        })
    }

    async fn api(&self) -> Result<Run, Error> {
        use proxy::api_scan::{ApiScanEvent, ApiScanOptions, run_api_scan};
        let ws = self.workspace()?;
        let mut run = Run::default();
        let control = AttackControl::default();
        let options = ApiScanOptions::default();
        let report = run_api_scan(&self.requests(), options, ws.ctx(), &control, |event| {
            if let ApiScanEvent::Finding { finding } = event {
                let line = self.line(&finding.method, &finding.url, finding.rule_id);
                run.reports.insert(line);
            }
        })
        .await;
        if report.error.is_some() || report.not_sent > 0 {
            return Err(format!("the API scan did not finish: {report:?}").into());
        }
        Ok(run)
    }

    /// Every directory the index names a file in.
    async fn discovery(&self) -> Result<Run, Error> {
        use proxy::discovery::{DiscoveryConfig, run_content_discovery};
        let ws = self.workspace()?;
        let directories: BTreeSet<&str> = self
            .pages
            .iter()
            .flat_map(|p| &p.requests)
            .filter_map(|r| self.path(&r.url).rsplit_once('/'))
            .map(|(directory, _)| directory)
            .collect();
        let mut run = Run::default();
        for directory in directories {
            let config: DiscoveryConfig = serde_json::from_value(serde_json::json!({
                "base_url": ws.url(&format!("{directory}/")),
                "max_depth": 0,
            }))?;
            let control = AttackControl::default();
            let report = run_content_discovery(&config, ws.ctx(), &control, |_| {}).await;
            if let Some(error) = report.error {
                return Err(format!("discovery in {directory}/ did not finish: {error}").into());
            }
            let found = report.found.iter();
            run.reports
                .extend(found.map(|f| self.line("GET", &f.url, EXPOSED)));
        }
        Ok(run)
    }

    /// Every forgery on every route: with the route's own token, or with a good one where the
    /// route does not ask for any.
    async fn jwt(&self) -> Result<Run, Error> {
        use proxy::jwt_attack::{JwtForgeOptions, forge_jwt_variants, run_jwt_attack};
        let ws = self.workspace()?;
        let mut catcher = lab_catcher(&ws).await?;
        let port = catcher.listen_addr.port();
        let public_key = text(&ws, "/lab/jwt/public.pem").await?;
        let spare = text(&ws, "/lab/jwt/safe/token").await?;
        let mut run = Run::default();
        for (index, page) in self.pages.iter().enumerate() {
            let Some(mut request) = page.requests.first().cloned() else {
                continue;
            };
            let own = request
                .headers
                .get("authorization")
                .and_then(|v| v.strip_prefix("Bearer "));
            let token = own.unwrap_or(&spare).to_string();
            request
                .headers
                .set("Authorization", format!("Bearer {token}"));
            let options = JwtForgeOptions {
                public_key_pem: Some(public_key.clone()),
                claim_overrides: serde_json::from_str(r#"{"role":"admin"}"#)?,
                callback_url: Some(format!("http://{HOST_FROM_LAB}:{port}/cb/route-{index}")),
                ..JwtForgeOptions::default()
            };
            let forged = forge_jwt_variants(&token, &options)?.variants;
            let control = AttackControl::default();
            let report = run_jwt_attack(&request, &token, &forged, ws.ctx(), &control).await;
            if let Some(error) = report.error {
                return Err(
                    format!("the JWT attack on {} did not finish: {error}", request.url).into(),
                );
            }
            if report.inconclusive {
                run.untested.insert(Line {
                    route: page.route.id(),
                    what: "a broken token gets the same answer".to_string(),
                });
            }
            let accepted = report.findings.into_iter().map(|f| f.rule_id);
            run.reports.extend(accepted.map(|what| Line {
                route: page.route.id(),
                what,
            }));
        }
        for callback in ws.store.list_oast_callbacks(1_000)? {
            let index = callback
                .token
                .strip_prefix("route-")
                .and_then(|i| i.parse::<usize>().ok());
            if let Some(page) = index.and_then(|i| self.pages.get(i)) {
                run.reports.insert(Line {
                    route: page.route.id(),
                    what: KEY_FETCHED.to_string(),
                });
            }
        }
        catcher.shutdown().await;
        Ok(run)
    }

    async fn desync(&self) -> Result<Run, Error> {
        use proxy::desync::{DesyncEvent, DesyncOptions, run_desync_scan};
        let ws = self.workspace()?;
        let targets: Vec<ReplayRequest> = self.requests().into_iter().map(replay).collect();
        let mut run = Run::default();
        let control = AttackControl::default();
        let options = DesyncOptions::default();
        let report = run_desync_scan(&targets, options, ws.ctx(), &control, |event| match event {
            DesyncEvent::Finding { finding } => {
                let line = self.line(&finding.method, &finding.url, finding.rule_id);
                run.reports.insert(line);
            }
            DesyncEvent::Skipped { url, reason } => {
                let request = targets.iter().find(|t| t.url == url);
                let method = request.map_or("GET", |t| t.method.as_str());
                run.untested.insert(self.line(method, &url, reason));
            }
            DesyncEvent::Item { .. } | DesyncEvent::Progress { .. } => {}
        })
        .await;
        if let Some(error) = report.error {
            return Err(format!("the desync scan did not finish: {error}").into());
        }
        Ok(run)
    }

    /// Each page as its own user has it, asked for again by bob and by nobody.
    async fn authz(&self) -> Result<Run, Error> {
        use proxy::authz::{
            AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzSessions, AuthzVerdict,
            check_authorization,
        };
        let ws = self.workspace()?;
        let identities = [AuthzIdentity {
            name: "bob".to_string(),
            headers: BTreeMap::from([("Cookie".to_string(), self.sessions.bob.clone())]),
        }];
        let config = AuthzConfig {
            identities: identities.to_vec(),
            ..AuthzConfig::default()
        };
        let sessions = AuthzSessions::default();
        let mut run = Run::default();
        for page in self.pages {
            let id = page.route.id();
            let Some(mut request) = page.requests.first().cloned().map(replay) else {
                continue;
            };
            if request.headers.get("cookie").is_none() {
                request.headers.push("Cookie", self.sessions.alice.as_str());
            }
            let mut untested = |what: String| {
                run.untested.insert(Line {
                    route: id.clone(),
                    what,
                })
            };
            if !config.allows_method(&request.method) {
                untested("the tool repeats only GET by default".to_string());
                continue;
            }
            let original = ws.send(&request).await?;
            let result = check_authorization(
                AuthzOriginal {
                    request: &request,
                    status: original.status_code,
                    body: &original.body,
                    traffic_id: Some(original.traffic_id),
                },
                &identities,
                None,
                &sessions,
                &config,
                ws.ctx(),
                &AttackControl::default(),
                proxy::authz::AccountUse {
                    caller: proxy::Caller::Operator,
                    sign_in: proxy::SignInMode::May,
                },
            )
            .await?;
            let Some(result) = result else {
                untested(format!("the page itself answers {}", original.status_code));
                continue;
            };
            for variant in result.variants {
                match variant.verdict {
                    AuthzVerdict::Bypassed => {
                        run.reports.insert(Line {
                            route: id.clone(),
                            what: format!("bypassed as {}", variant.identity),
                        });
                    }
                    AuthzVerdict::Enforced | AuthzVerdict::Public => {}
                    AuthzVerdict::Uncertain | AuthzVerdict::Expired | AuthzVerdict::NoAnswer => {
                        let verdict = format!("{:?}", variant.verdict).to_lowercase();
                        run.untested.insert(Line {
                            route: id.clone(),
                            what: format!("{verdict} as {}", variant.identity),
                        });
                    }
                }
            }
        }
        Ok(run)
    }
}

fn replay(request: AuditRequest) -> ReplayRequest {
    ReplayRequest {
        method: request.method,
        url: request.url,
        headers: request.headers,
        body: request.body,
    }
}

// ---------------------------------------------------------------- The score

#[derive(Debug, Default, Serialize, Deserialize)]
struct Score {
    flaws: usize,
    found: usize,
    /// `found` of `flaws`.
    recall: f64,
    /// Routes without a flaw that the tool gave a verdict on.
    safe_routes: usize,
    /// How many of those it reported something on.
    safe_routes_reported: usize,
    missed: BTreeSet<Line>,
    false_alarms: BTreeSet<Line>,
    /// Reports on other routes without a flaw. The index does not say whether they are true: a
    /// page without an XSS can lack a header.
    to_judge: BTreeSet<Line>,
    /// Reports on routes that have a flaw, which is not the one reported.
    other_reports: BTreeSet<Line>,
    untested: BTreeSet<Line>,
}

type Scores = BTreeMap<String, Score>;

fn score(tool: Tool, pages: &[Page], run: Run) -> Score {
    let mut score = Score::default();
    let mut wanted = BTreeSet::new();
    let mut safe = BTreeSet::new();
    let mut without_flaw = BTreeSet::new();
    for route in pages.iter().map(|p| &p.route) {
        let id = route.id();
        if route.is_safe() {
            let about = |lines: &BTreeSet<Line>| lines.iter().any(|line| line.route == id);
            if (route.is_for(tool) || tool.claims_a_way_in())
                && (!about(&run.untested) || about(&run.reports))
            {
                safe.insert(id.clone());
            }
            without_flaw.insert(id);
            continue;
        }
        if !route.is_for(tool) {
            continue;
        }
        for flaw in flaws(tool, &id).unwrap_or_default() {
            score.flaws += 1;
            let named: Vec<Line> = flaw
                .split('|')
                .map(|rule| Line {
                    route: id.clone(),
                    what: rule.to_string(),
                })
                .filter(|line| run.reports.contains(line))
                .collect();
            if named.is_empty() {
                score.missed.insert(Line {
                    route: id.clone(),
                    what: flaw.to_string(),
                });
            } else {
                score.found += 1;
                wanted.extend(named);
            }
        }
    }
    #[expect(clippy::cast_precision_loss, reason = "a few dozen flaws")]
    {
        score.recall = (score.found as f64 / score.flaws as f64 * 1_000.0).round() / 1_000.0;
    }
    let (alarms, others): (_, BTreeSet<Line>) = run
        .reports
        .into_iter()
        .filter(|line| !wanted.contains(line))
        .partition(|line| safe.contains(&line.route));
    let (to_judge, others) = others
        .into_iter()
        .partition(|line| without_flaw.contains(&line.route));
    score.false_alarms = alarms;
    score.to_judge = to_judge;
    score.other_reports = others;
    score.safe_routes = safe.len();
    score.safe_routes_reported = routes(&score.false_alarms).len();
    score.untested = run.untested;
    score
}

/// The rules of `lines` by route.
fn routes(lines: &BTreeSet<Line>) -> BTreeMap<&str, Vec<&str>> {
    let mut routes: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for line in lines {
        routes.entry(&line.route).or_default().push(&line.what);
    }
    routes
}

fn print(scores: &Scores) {
    println!(
        "\n{:<18}{:>6}{:>7}{:>8}{:>8}{:>13}{:>14}{:>10}{:>15}",
        "Tool",
        "Flaws",
        "Found",
        "Missed",
        "Recall",
        "Safe routes",
        "False alarms",
        "To judge",
        "Other reports"
    );
    for tool in Tool::ALL.map(Tool::name) {
        let Some(score) = scores.get(tool) else {
            continue;
        };
        println!(
            "{tool:<18}{:>6}{:>7}{:>8}{:>7.1}%{:>13}{:>14}{:>10}{:>15}",
            score.flaws,
            score.found,
            score.missed.len(),
            score.recall * 100.0,
            score.safe_routes,
            score.safe_routes_reported,
            score.to_judge.len(),
            score.other_reports.len(),
        );
    }
    let list = |title: &str, of: fn(&Score) -> &BTreeSet<Line>| {
        println!("\n{title}");
        for tool in Tool::ALL.map(Tool::name) {
            let lines = scores.get(tool).map(of);
            for (route, rules) in lines.map(routes).unwrap_or_default() {
                println!("  {tool:<18}{route}: {}", rules.join(", "));
            }
        }
    };
    list("Missed", |score| &score.missed);
    list("False alarms, on routes without a flaw", |score| {
        &score.false_alarms
    });
    list("To judge, on routes without a flaw", |score| {
        &score.to_judge
    });
}

/// What `now` misses, or reports on a route without a flaw, and `then` did not.
fn worse(now: &Scores, then: &Scores) -> Vec<String> {
    let mut lines = Vec::new();
    let none = Score::default();
    for (tool, score) in now {
        let old = then.get(tool).unwrap_or(&none);
        for (what, new, old) in [
            ("misses", &score.missed, &old.missed),
            ("wrongly reports", &score.false_alarms, &old.false_alarms),
            ("reports, to judge,", &score.to_judge, &old.to_judge),
        ] {
            let new = new.difference(old);
            lines.extend(new.map(|line| format!("{tool} {what} {}: {}", line.route, line.what)));
        }
    }
    lines
}

#[tokio::test]
#[ignore = "needs the lab (just juice)"]
async fn every_tool_on_every_route() -> TestResult {
    let Some(base) = juice() else {
        eprintln!("PENTA_JUICE unset; skipping");
        return Ok(());
    };
    let ws = Workspace::new(&base, "lab-score")?;
    let index = text(&ws, "/lab/index.json")
        .await
        .map_err(|e| format!("no lab at {base}, start it with `just juice`: {e}"))?;
    let index: Index = serde_json::from_str(&index)?;
    check_key(&index.routes)?;
    let sample = &index.samples.first().ok_or("the lab has no files")?.file;
    let sessions = Sessions {
        alice: lab_login(&ws, "alice").await?,
        admin: lab_login(&ws, "admin").await?,
        bob: lab_login(&ws, "bob").await?,
    };
    // The active scan locks alice out here until the lab restarts, and a locked page hides what the
    // passive scan reports on it.
    let guarded = post(&ws, "/lab/login-guarded", &[FORM], &login_body("alice"));
    if ws.send(&guarded).await?.status_code == 423 {
        return Err("this lab was attacked before: start a clean one with \
             `just juice-stop juice`"
            .into());
    }
    let mut pages = Vec::new();
    for route in index.routes {
        let requests = requests_for(&ws, &route, sample, &sessions).await?;
        pages.push(Page { route, requests });
    }
    let lab = Lab {
        base: &base,
        pages: &pages,
        sessions: &sessions,
    };
    let mut scores = Scores::new();
    for tool in Tool::ALL {
        println!("{} on {} routes", tool.name(), pages.len());
        let run = lab.run(tool).await?;
        scores.insert(tool.name().to_string(), score(tool, &pages, run));
    }
    print(&scores);

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::create_dir_all(root.join("target"))?;
    let json = serde_json::to_string_pretty(&scores)?;
    std::fs::write(root.join(SCORE), format!("{json}\n"))?;
    println!("\nWritten to {SCORE}");

    let baseline = std::fs::read_to_string(root.join(BASELINE))
        .map_err(|e| format!("cannot read {BASELINE}: {e}"))?;
    let baseline: Scores = serde_json::from_str(&baseline)?;
    let (lost, gained) = (worse(&scores, &baseline), worse(&baseline, &scores));
    for line in &gained {
        println!("No longer: {line}");
    }
    for line in &lost {
        println!("New: {line}");
    }
    if lost.is_empty() && gained.is_empty() {
        println!("The same as {BASELINE}");
    } else {
        println!("To make this the score to compare with: cp {SCORE} {BASELINE}");
    }
    if !lost.is_empty() {
        return Err(format!("{} not in {BASELINE}", lost.len()).into());
    }
    Ok(())
}
