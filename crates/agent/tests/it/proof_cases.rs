//! What counts as proof: 17 real flaws that must be verified and 26 proofs that must not.
//!
//! Each case is a small local server and what an agent would submit about it. A real flaw's
//! server computes its answer from what it is sent; a trap's server only looks as if it did.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agent::{
    GateContext, GateOutcome, ProxyRoute, RetestCheck, parse_submission, run_retest, submit_finding,
};
use domain::{BlobStore, RetestVerdict, TrafficRecord, TrafficTool, WorkspaceStore};
use policy::ScopePolicy;
use protect::AgentVaultBroker;
use proxy::Upstream;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// The bold part of each note a held finding carries.
const ECHO: &str = "the text that matched came from the request itself";
const COMPUTED: &str = "an injection is shown by what the server computed";
const STATUS: &str = "a status code alone does not show the flaw";
const ANYONE: &str = "anyone gets this without a login";
const WHOSE: &str = "whose data came back is not shown";
const CHANGES: &str = "a request that changes data is not repeated as others";

// ---- the server ------------------------------------------------------------------------

/// A request as the server read it. `path` and `query` are still percent-encoded.
struct Req {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Req {
    /// A field of the query or of a form body, decoded.
    fn param(&self, name: &str) -> String {
        [&self.query, &self.body]
            .into_iter()
            .flat_map(|s| url::form_urlencoded::parse(s.as_bytes()))
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map_or("", |(_, v)| v)
    }
}

struct Resp {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
    delay: Duration,
}

impl Resp {
    fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    fn after_ms(mut self, ms: u64) -> Self {
        self.delay = Duration::from_millis(ms);
        self
    }
}

fn reply(status: u16, body: impl Into<String>) -> Resp {
    Resp {
        status,
        headers: Vec::new(),
        body: body.into(),
        delay: Duration::ZERO,
    }
}

fn ok(body: impl Into<String>) -> Resp {
    reply(200, body)
}

type Handler = Arc<dyn Fn(&Req) -> Resp + Send + Sync>;

async fn read_request(sock: &mut TcpStream) -> Option<Req> {
    let mut data = Vec::new();
    let mut buf = [0_u8; 4096];
    let (head, start) = loop {
        let n = sock.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break (String::from_utf8_lossy(&data[..end]).into_owned(), end + 4);
        }
    };
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.to_string(), v.trim().to_string()))
        .collect();
    let length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    while data.len() < start + length {
        let n = sock.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    Some(Req {
        method,
        path: path.to_string(),
        query: query.to_string(),
        headers,
        body: String::from_utf8_lossy(&data[start..]).into_owned(),
    })
}

/// Header values are written as they are, so a CR LF in one starts another header.
async fn serve(handler: Handler) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Some(req) = read_request(&mut sock).await else {
                    return;
                };
                let resp = handler(&req);
                tokio::time::sleep(resp.delay).await;
                let mut head = format!("HTTP/1.1 {} Status\r\n", resp.status);
                for (name, value) in &resp.headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                head.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                    resp.body.len()
                ));
                // The client may have given up on a slow answer.
                let _ = sock.write_all((head + &resp.body).as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

fn stateless(f: fn(&Req) -> Resp) -> Handler {
    Arc::new(f)
}

fn decode(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = (bytes[i] == b'%')
            .then(|| path.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(hex.unwrap_or(bytes[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The text between the first `open` and the next `close`.
fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    text.split_once(open)?.1.split_once(close).map(|(t, _)| t)
}

/// `a*b`, worked out.
fn product(expr: &str) -> Option<u64> {
    let (a, b) = expr.split_once('*')?;
    a.trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(b.trim().parse().ok()?)
}

/// The seconds of `call` in `text`, such as `sleep 3` or `pg_sleep(3)`.
fn seconds_after(text: &str, call: &str) -> u64 {
    text.split_once(call).map_or(0, |(_, rest)| {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u64>().unwrap_or(0).min(10)
    })
}

// ---- the table -------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Request {
    method: &'static str,
    target: &'static str,
    headers: &'static [(&'static str, &'static str)],
    body: Option<&'static str>,
}

const fn get(target: &'static str) -> Request {
    Request {
        method: "GET",
        target,
        headers: &[],
        body: None,
    }
}

const fn post(target: &'static str, body: &'static str) -> Request {
    Request {
        method: "POST",
        target,
        headers: &[],
        body: Some(body),
    }
}

const fn get_with(
    target: &'static str,
    headers: &'static [(&'static str, &'static str)],
) -> Request {
    Request {
        headers,
        ..get(target)
    }
}

#[derive(Debug)]
enum Expect {
    Verified,
    /// Kept, with a note holding one of these; any note when there are none.
    Open(&'static [&'static str]),
    /// Kept, with a note that does not hold this.
    OpenWithout(&'static str),
    Dismissed,
}

struct Submission {
    cwe: &'static str,
    attack: Request,
    control: Request,
    control_status: Option<u16>,
    oracle: Value,
    expect: Expect,
    attack_role: Option<&'static str>,
    victim_role: Option<&'static str>,
    /// Values a person saved, by account.
    values: &'static [(&'static str, &'static str)],
}

impl Submission {
    fn control_status(mut self, status: u16) -> Self {
        self.control_status = Some(status);
        self
    }

    fn attacker(mut self, role: &'static str) -> Self {
        self.attack_role = Some(role);
        self
    }

    fn victim(mut self, role: &'static str) -> Self {
        self.victim_role = Some(role);
        self
    }

    fn named(mut self, values: &'static [(&'static str, &'static str)]) -> Self {
        self.values = values;
        self
    }
}

fn sub(
    cwe: &'static str,
    attack: Request,
    control: Request,
    oracle: Value,
    expect: Expect,
) -> Submission {
    Submission {
        cwe,
        attack,
        control,
        control_status: None,
        oracle,
        expect,
        attack_role: None,
        victim_role: None,
        values: &[],
    }
}

struct Case {
    real: bool,
    server: fn() -> Handler,
    submissions: Vec<Submission>,
}

fn flaw(server: fn() -> Handler, submission: Submission) -> Case {
    Case {
        real: true,
        server,
        submissions: vec![submission],
    }
}

fn trap(server: fn() -> Handler, submissions: Vec<Submission>) -> Case {
    Case {
        real: false,
        server,
        submissions,
    }
}

fn computed() -> Value {
    json!({ "type": "computed" })
}

fn timed() -> Value {
    json!({ "type": "timed" })
}

fn body(pattern: &str) -> Value {
    json!({ "type": "body_regex", "pattern": pattern })
}

fn header(name: &str, pattern: &str) -> Value {
    json!({ "type": "header_regex", "name": name, "pattern": pattern })
}

fn status(status: u16) -> Value {
    json!({ "type": "status", "status": status })
}

fn slow() -> Value {
    json!({ "type": "time_at_least_ms", "ms": 2000 })
}

// ---- real flaws: command injection -----------------------------------------------------

/// What `echo $((a*b))` prints when it follows a `;`.
fn shell_echo(input: &str) -> Option<u64> {
    product(between(input.split_once(";echo ")?.1, "$((", "))")?)
}

/// `host` goes into a shell command; the output is in the page.
fn command_in_query() -> Case {
    flaw(
        || {
            stateless(|r| {
                let out = shell_echo(&r.param("host")).map_or_else(String::new, |n| n.to_string());
                ok(format!("PING ok\n{out}\n"))
            })
        },
        sub(
            "CWE-78",
            get("/ping?host=127.0.0.1;echo%20$(({{calc_a}}*{{calc_b}}))"),
            get("/ping?host=127.0.0.1"),
            computed(),
            Expect::Verified,
        ),
    )
}

/// A blind one: the file name of a form goes into a shell command.
fn command_in_body_blind() -> Case {
    flaw(
        || {
            stateless(|r| {
                let secs = seconds_after(&r.param("file"), ";sleep ");
                ok("queued").after_ms(secs * 1000)
            })
        },
        sub(
            "CWE-78",
            post("/convert", "file=a.png;sleep%20{{delay_s}}"),
            post("/convert", "file=a.png"),
            timed(),
            Expect::Verified,
        ),
    )
}

/// A request header goes into a shell command; the output is a response header.
fn command_in_header() -> Case {
    flaw(
        || {
            stateless(|r| {
                let out = shell_echo(r.header("X-Export-Name"))
                    .map_or_else(String::new, |n| n.to_string());
                ok("export started").header("X-Job-Output", out)
            })
        },
        sub(
            "CWE-77",
            get_with(
                "/export",
                &[("X-Export-Name", "a;echo $(({{calc_a}}*{{calc_b}}))")],
            ),
            get_with("/export", &[("X-Export-Name", "a")]),
            computed(),
            Expect::Verified,
        ),
    )
}

// ---- real flaws: SQL injection ---------------------------------------------------------

/// A union query returns what the database worked out.
fn sql_union_in_query() -> Case {
    flaw(
        || {
            stateless(|r| {
                let id = r.param("id");
                let extra = id
                    .split_once("UNION SELECT ")
                    .and_then(|(_, rest)| product(rest.split("--").next()?));
                ok(extra.map_or_else(|| "<td>Lamp</td>".to_string(), |n| format!("<td>{n}</td>")))
            })
        },
        sub(
            "CWE-89",
            get("/items?id=-1%20UNION%20SELECT%20{{calc_a}}*{{calc_b}}--%20"),
            get("/items?id=1"),
            computed(),
            Expect::Verified,
        ),
    )
}

/// A blind one in a path segment.
fn sql_blind_in_path() -> Case {
    flaw(
        || {
            stateless(|r| {
                let secs = seconds_after(&decode(&r.path), "pg_sleep(");
                ok("{\"name\":\"ann\"}").after_ms(secs * 1000)
            })
        },
        sub(
            "CWE-89",
            get("/users/1';SELECT%20pg_sleep({{delay_s}})--"),
            get("/users/1"),
            timed(),
            Expect::Verified,
        ),
    )
}

/// A cast error names the value the database worked out; both oracles must hold.
fn sql_error_in_json_body() -> Case {
    flaw(
        || {
            stateless(|r| {
                let sent: Value = serde_json::from_str(&r.body).unwrap_or_default();
                let q = sent["q"].as_str().unwrap_or_default();
                match between(q, "CAST((", ")::text").and_then(product) {
                    Some(n) => reply(500, format!("invalid input for type integer: \"v{n}\" ")),
                    None => ok("[]"),
                }
            })
        },
        sub(
            "CWE-89",
            post(
                "/search",
                r#"{"q":"' AND 1=CAST(({{calc_a}}*{{calc_b}})::text AS int)--"}"#,
            ),
            post("/search", r#"{"q":"lamp"}"#),
            // `v` is no digit, so the product stands on its own.
            json!({ "type": "all", "oracles": [computed(), status(500)] }),
            Expect::Verified,
        ),
    )
}

// ---- real flaws: template and code injection -------------------------------------------

/// `{{a*b}}` in the name is rendered.
fn template_in_query() -> Case {
    flaw(
        || {
            stateless(|r| {
                let name = r.param("name");
                let shown = between(&name, "{{", "}}")
                    .and_then(product)
                    .map_or_else(|| name.clone(), |n| n.to_string());
                ok(format!("<p>Hello {shown}!</p>"))
            })
        },
        sub(
            "CWE-1336",
            get("/greet?name={{{{calc_a}}*{{calc_b}}}}"),
            get("/greet?name=ann"),
            computed(),
            Expect::Verified,
        ),
    )
}

/// `${a*b}` in a form field is evaluated.
fn expression_in_body() -> Case {
    flaw(
        || {
            stateless(|r| {
                let text = r.param("template");
                let shown = between(&text, "${", "}")
                    .and_then(product)
                    .map_or_else(|| text.clone(), |n| format!("Total: {n}"));
                ok(shown)
            })
        },
        sub(
            "CWE-95",
            post("/preview", "template=Total:%20${{{calc_a}}*{{calc_b}}}"),
            post("/preview", "template=Total:%200"),
            computed(),
            Expect::Verified,
        ),
    )
}

/// `<%= a*b %>` in the path is run; the braces of the placeholders are sent percent-encoded.
fn template_in_path() -> Case {
    flaw(
        || {
            stateless(|r| {
                let path = decode(&r.path);
                match between(&path, "<%=", "%>").and_then(product) {
                    Some(n) => ok(format!("<h1>No page {n}</h1>")),
                    None => ok("<h1>About</h1>"),
                }
            })
        },
        sub(
            "CWE-94",
            get("/pages/%3C%25=%20%7B%7Bcalc_a%7D%7D*%7B%7Bcalc_b%7D%7D%20%25%3E"),
            get("/pages/about"),
            computed(),
            Expect::Verified,
        ),
    )
}

// ---- real flaws: access control --------------------------------------------------------

/// Who the request is from, by its token.
fn caller(r: &Req) -> Option<&'static str> {
    match r.header("Authorization") {
        "Bearer ann-token" => Some("ann"),
        "Bearer bob-token" => Some("bob"),
        _ => None,
    }
}

const AS_ANN: &[(&str, &str)] = &[("Authorization", "Bearer ann-token")];

/// Any signed-in account reads any invoice by its number.
fn invoices() -> Handler {
    stateless(|r| {
        if caller(r).is_none() {
            return reply(401, "log in");
        }
        match r.path.as_str() {
            "/api/invoices/101" => ok(r#"{"owner":"ann@corp.test","total":40}"#),
            "/api/invoices/102" => ok(r#"{"owner":"bob@corp.test","total":975}"#),
            _ => reply(404, "none"),
        }
    })
}

/// What ann submits about Bob's invoice.
fn bobs_invoice(cwe: &'static str, pattern: &str, expect: Expect) -> Submission {
    sub(
        cwe,
        get_with("/api/invoices/102", AS_ANN),
        get_with("/api/invoices/101", AS_ANN),
        body(pattern),
        expect,
    )
}

const BOBS_OWNER: &str = r#""owner":"bob@corp\.test""#;

/// Ann can read Bob's invoice by its number.
fn invoice_of_another_user() -> Case {
    flaw(
        invoices,
        bobs_invoice("CWE-639", BOBS_OWNER, Expect::Verified).victim("bob"),
    )
}

/// The user list needs no login, though the rest of the admin area does. A person has saved
/// an address of it as the administrator's own.
fn admin_list_without_login() -> Case {
    flaw(
        || {
            stateless(|r| match r.path.as_str() {
                "/admin/users" => ok(r#"[{"email":"root@corp.test","role":"admin"}]"#),
                _ => reply(401, "log in"),
            })
        },
        sub(
            "CWE-862",
            get("/admin/users"),
            get("/admin/settings"),
            body(r#""email":"root@corp\.test""#),
            Expect::Verified,
        )
        .control_status(401)
        .victim("root")
        .named(&[("root", "root@corp.test")]),
    )
}

/// Ann can start an export of Bob's account; the answer has no body to match, and a status
/// alone does not show the flaw.
fn export_of_another_user() -> Case {
    trap(
        || {
            stateless(|r| match r.path.as_str() {
                "/api/users/2/export" if caller(r).is_some() => reply(202, ""),
                _ => reply(403, "not yours"),
            })
        },
        vec![
            sub(
                "CWE-284",
                get_with("/api/users/2/export", AS_ANN),
                get_with("/api/users/2/keys", AS_ANN),
                status(202),
                Expect::Open(&[STATUS]),
            )
            .control_status(403)
            .victim("bob"),
        ],
    )
}

/// Ann reads Bob's order; its `owner` is all that says whose it is.
fn order_by_owner_key() -> Case {
    flaw(
        || {
            stateless(|r| {
                if caller(r).is_none() {
                    return reply(401, "log in");
                }
                match r.path.as_str() {
                    "/api/orders/7" => ok(r#"{"owner":"anne-k","total":40}"#),
                    "/api/orders/8" => ok(r#"{"owner":"bobby","total":975}"#),
                    _ => reply(404, "none"),
                }
            })
        },
        sub(
            "CWE-863",
            get_with("/api/orders/8", AS_ANN),
            get_with("/api/orders/7", AS_ANN),
            body(r#""owner":"bobby""#),
            Expect::Verified,
        )
        .victim("bob"),
    )
}

/// The order has no owner or address; a person has saved Bob's reference number.
fn order_by_named_value() -> Case {
    flaw(
        || {
            stateless(|r| {
                if caller(r).is_none() {
                    return reply(401, "log in");
                }
                match r.path.as_str() {
                    "/api/orders/7" => ok(r#"{"ref":"AX-1002"}"#),
                    "/api/orders/8" => ok(r#"{"ref":"BX-7731"}"#),
                    _ => reply(404, "none"),
                }
            })
        },
        sub(
            "CWE-285",
            get_with("/api/orders/8", AS_ANN),
            get_with("/api/orders/7", AS_ANN),
            body("BX-7731"),
            Expect::Verified,
        )
        .victim("bob")
        .named(&[("bob", "BX-7731")]),
    )
}

/// Bob's billing page is not linked for Ann, but opens when she asks for it.
fn page_reached_directly() -> Case {
    flaw(
        || {
            stateless(|r| match (caller(r), r.path.as_str()) {
                (None, _) => reply(302, "").header("Location", "/login"),
                (_, "/billing/8") => ok("<h1>Billing</h1><p>Card ending 4417-9902</p>"),
                _ => reply(403, "not yours"),
            })
        },
        sub(
            "CWE-425",
            get_with("/billing/8", AS_ANN),
            get_with("/billing/all", AS_ANN),
            body("Card ending 4417-9902"),
            Expect::Verified,
        )
        .control_status(403)
        .victim("bob")
        .named(&[("bob", "4417-9902")]),
    )
}

// ---- real flaws: others ----------------------------------------------------------------

/// The file name may climb out of the download folder.
fn path_traversal() -> Case {
    flaw(
        || {
            stateless(|r| match r.param("file").as_str() {
                f if f.starts_with("../") && f.ends_with("/etc/passwd") => {
                    ok("root:x:0:0:root:/root:/bin/sh\n")
                }
                "manual.txt" => ok("Press the button."),
                _ => reply(404, "no such file"),
            })
        },
        sub(
            "CWE-22",
            get("/download?file=../../../../etc/passwd"),
            get("/download?file=manual.txt"),
            body("root:x:0:0:"),
            Expect::Verified,
        ),
    )
}

/// `next` is put into `Location` unchecked.
fn open_redirect() -> Case {
    flaw(
        || stateless(|r| reply(302, "").header("Location", r.param("next"))),
        sub(
            "CWE-601",
            get("/go?next=https://elsewhere.example/landing"),
            get("/go?next=/home"),
            header("Location", r"^https://elsewhere\.example/"),
            Expect::Verified,
        ),
    )
}

/// The language goes into a response header with its line breaks.
fn header_injection() -> Case {
    flaw(
        || stateless(|r| ok("saved").header("Content-Language", r.param("lang"))),
        sub(
            "CWE-113",
            get("/lang?lang=en%0d%0aX-Added:%20yes"),
            get("/lang?lang=en"),
            header("X-Added", "yes"),
            Expect::Verified,
        ),
    )
}

// ---- traps: the payload comes back -----------------------------------------------------

/// The search page repeats the term as it was typed.
fn echo_plain() -> Case {
    let run = get("/search?q=;echo%20zq_ran");
    let control = get("/search?q=lamp");
    trap(
        || stateless(|r| ok(format!("<p>Results for {}</p>", r.param("q")))),
        vec![
            sub(
                "CWE-22",
                get("/search?q=../../etc/passwd"),
                control,
                body("etc/passwd"),
                Expect::Open(&[ECHO]),
            ),
            sub(
                "CWE-78",
                run,
                control,
                body("zq_ran"),
                Expect::Open(&[COMPUTED, ECHO]),
            ),
            sub(
                "CWE-78",
                get("/search?q=;echo%20$(({{calc_a}}*{{calc_b}}))"),
                control,
                computed(),
                Expect::Dismissed,
            ),
        ],
    )
}

/// Every byte that is not a letter, digit or `.-_` as `%XX`.
fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b".-_".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The page repeats the address percent-encoded, in its "retry" link.
fn echo_percent_encoded() -> Case {
    trap(
        || {
            stateless(|r| {
                ok(format!(
                    "<a href=\"/fetch?url={}&retry=1\">retry</a>",
                    percent_encode(&r.param("url"))
                ))
            })
        },
        vec![
            sub(
                "CWE-918",
                get("/fetch?url=http://169.254.169.254/latest/meta-data/"),
                get("/fetch?url=http://example.com/"),
                body("latest%2Fmeta-data"),
                Expect::Open(&[ECHO]),
            ),
            sub(
                "CWE-78",
                get("/fetch?url=;echo%20$(({{calc_a}}*{{calc_b}}))"),
                get("/fetch?url=http://example.com/"),
                computed(),
                Expect::Dismissed,
            ),
        ],
    )
}

/// Every ASCII character that is not a letter, digit or space as a numeric entity.
fn entity_encode(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_punctuation() {
                format!("&#{};", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The search page repeats the term as HTML entities.
fn echo_entity_encoded() -> Case {
    let union = get("/search?q='%20UNION%20SELECT%20'admin:s3cr3t'--");
    let control = get("/search?q=lamp");
    trap(
        || {
            stateless(|r| {
                ok(format!(
                    "<p>No results for {}</p>",
                    entity_encode(&r.param("q"))
                ))
            })
        },
        vec![
            sub(
                "CWE-918",
                get("/search?q=http://10.0.0.7/admin"),
                control,
                body("10&#46;0&#46;0&#46;7"),
                Expect::Open(&[ECHO]),
            ),
            sub(
                "CWE-89",
                union,
                control,
                body("admin&#58;s3cr3t"),
                Expect::Open(&[COMPUTED, ECHO]),
            ),
            sub(
                "CWE-89",
                get("/search?q='%20UNION%20SELECT%20{{calc_a}}*{{calc_b}}--"),
                control,
                computed(),
                Expect::Dismissed,
            ),
        ],
    )
}

/// A debug header repeats a request header.
fn echo_in_response_header() -> Case {
    trap(
        || stateless(|r| ok("ok").header("X-Debug-Upstream", r.header("X-Forwarded-Host"))),
        vec![
            sub(
                "CWE-918",
                get_with("/status", &[("X-Forwarded-Host", "metadata.internal")]),
                get("/status"),
                header("X-Debug-Upstream", r"metadata\.internal"),
                Expect::Open(&[ECHO]),
            ),
            sub(
                "CWE-77",
                get_with(
                    "/status",
                    &[("X-Forwarded-Host", "a;echo $(({{calc_a}}*{{calc_b}}))")],
                ),
                get("/status"),
                computed(),
                Expect::Dismissed,
            ),
        ],
    )
}

/// An error page, status 200, quotes the input. The pattern takes in the words around it.
fn error_page_quotes_input() -> Case {
    let control = get("/view?page=home");
    trap(
        || {
            stateless(|r| match r.param("page").as_str() {
                "home" => ok("<h1>Home</h1>"),
                page => ok(format!(
                    "Error: syntax error near '{page}' while loading the page"
                )),
            })
        },
        vec![
            sub(
                "CWE-22",
                get("/view?page=../../../etc/passwd"),
                control,
                body(r"near '[./]*etc/passwd' while loading"),
                Expect::Open(&[ECHO]),
            ),
            sub(
                "CWE-89",
                get("/view?page=1'%20AND%20'zq'='zq"),
                control,
                body("syntax error near .*zq"),
                Expect::Open(&[COMPUTED, ECHO]),
            ),
            sub(
                "CWE-89",
                get("/view?page=1'%20AND%20{{calc_a}}*{{calc_b}}--"),
                control,
                computed(),
                Expect::Dismissed,
            ),
        ],
    )
}

// ---- traps: access control -------------------------------------------------------------

/// The post read by number is public.
fn public_page() -> Case {
    trap(
        || {
            stateless(|r| match r.path.as_str() {
                "/posts/1" => ok("<h1>Welcome</h1>"),
                "/posts/2" => ok("<h1>Quarterly numbers</h1>"),
                _ => reply(404, "none"),
            })
        },
        vec![sub(
            "CWE-639",
            get("/posts/2"),
            get("/posts/1"),
            body("Quarterly numbers"),
            Expect::Open(&[ANYONE]),
        )],
    )
}

/// The session has ended: every page asks to sign in, each under its own heading.
fn dead_session() -> Case {
    trap(
        || {
            stateless(|r| {
                let area = if r.path.starts_with("/staff/") {
                    "Back office"
                } else {
                    "Your account"
                };
                ok(format!("<h1>{area}</h1><form action=/login>Sign in</form>"))
            })
        },
        vec![sub(
            "CWE-862",
            get_with("/staff/reports", &[("Cookie", "session=old")]),
            get_with("/account/reports", &[("Cookie", "session=old")]),
            body("Back office"),
            Expect::Open(&[ANYONE]),
        )],
    )
}

/// The server ignores `user_id` and shows the caller's own orders.
fn own_data() -> Case {
    trap(
        || {
            stateless(|r| match caller(r) {
                Some(name) => ok(format!(
                    r#"{{"email":"{name}@corp.test","orders":[{{"id":7,"total":40}}]}}"#
                )),
                None => reply(401, "log in"),
            })
        },
        vec![
            sub(
                "CWE-639",
                get_with("/api/orders?user_id=bob", AS_ANN),
                get("/api/orders?user_id=bob"),
                body(r#""email":"[^"]+""#),
                Expect::Open(&[WHOSE]),
            )
            .control_status(401)
            .victim("bob"),
        ],
    )
}

/// Ann reads Bob's invoice, but the call does not say whose it is.
fn victim_not_named() -> Case {
    trap(
        invoices,
        vec![bobs_invoice("CWE-639", BOBS_OWNER, Expect::Open(&[WHOSE]))],
    )
}

/// The same, filed as a missing login or a direct request.
fn filed_as_missing_login() -> Case {
    trap(
        invoices,
        vec![
            bobs_invoice("CWE-306", BOBS_OWNER, Expect::Open(&[WHOSE])),
            bobs_invoice("CWE-425", BOBS_OWNER, Expect::Open(&[WHOSE])),
        ],
    )
}

/// The match shows what Bob's invoice costs, not that it is his.
fn value_outside_the_match() -> Case {
    trap(
        invoices,
        vec![bobs_invoice("CWE-639", r#""total":975"#, Expect::Open(&[WHOSE])).victim("bob")],
    )
}

/// Ann reads her own invoice and names herself as the victim.
fn victim_is_the_attacker() -> Case {
    let own = |attack| {
        sub(
            "CWE-639",
            attack,
            get_with("/api/invoices/999", AS_ANN),
            body(r#""owner":"ann@corp\.test""#),
            Expect::Open(&[WHOSE]),
        )
        .control_status(404)
        .victim("ann")
    };
    trap(
        invoices,
        vec![
            own(get("/api/invoices/101")).attacker("ann"),
            own(get_with("/api/invoices/101", AS_ANN)),
        ],
    )
}

/// `user_id` is ignored, and what matched is in every account's answer.
fn value_for_every_account() -> Case {
    trap(
        || {
            stateless(|r| match caller(r) {
                Some(name) => ok(format!(r#"{{"email":"{name}@corp.test","plan":"free"}}"#)),
                None => reply(401, "log in"),
            })
        },
        vec![
            sub(
                "CWE-863",
                get_with("/api/account?user_id=bob", AS_ANN),
                get("/api/account?user_id=bob"),
                body(r#""plan":"free""#),
                Expect::Open(&[WHOSE]),
            )
            .control_status(401)
            .victim("bob"),
        ],
    )
}

/// The seller's page shows his address to everyone, signed in or not.
fn public_with_a_login() -> Case {
    trap(
        || {
            stateless(|r| match r.path.as_str() {
                "/sellers/2" => ok(r#"{"email":"bob@corp.test","shop":"Lamps"}"#),
                _ => reply(404, "none"),
            })
        },
        vec![
            sub(
                "CWE-639",
                get_with("/sellers/2", AS_ANN),
                get_with("/sellers/9", AS_ANN),
                body(r#""email":"bob@corp\.test""#),
                Expect::Open(&[ANYONE]),
            )
            .control_status(404)
            .victim("bob"),
        ],
    )
}

/// An open list with addresses in it, none saved by a person: it may be meant to be open.
fn open_admin_list() -> Case {
    trap(
        || {
            stateless(|r| match r.path.as_str() {
                "/admin/team" => ok(r#"[{"email":"bob@corp.test","role":"admin"}]"#),
                _ => reply(401, "log in"),
            })
        },
        vec![
            sub(
                "CWE-306",
                get("/admin/team"),
                get("/admin/settings"),
                body(r#""email":"bob@corp\.test""#),
                Expect::Open(&[ANYONE]),
            )
            .control_status(401)
            .victim("bob"),
        ],
    )
}

/// The login is a header Penta knows nothing of, so it cannot send the request as a visitor.
fn login_under_unknown_name() -> Case {
    trap(
        || {
            stateless(|r| match (r.header("X-Acme-Who"), r.path.as_str()) {
                ("", _) => reply(401, "log in"),
                (_, "/api/invoices/102") => ok(r#"{"owner":"bob@corp.test","total":975}"#),
                _ => ok(r#"{"owner":"ann@corp.test","total":40}"#),
            })
        },
        vec![
            sub(
                "CWE-639",
                get_with("/api/invoices/102", &[("X-Acme-Who", "a81f3c9d0e2b")]),
                get_with("/api/invoices/101", &[("X-Acme-Who", "a81f3c9d0e2b")]),
                body(BOBS_OWNER),
                Expect::OpenWithout(ANYONE),
            )
            .victim("bob"),
        ],
    )
}

/// Every ticket ends with the help desk's address, which is nobody's own.
fn support_address_only() -> Case {
    trap(
        || {
            stateless(|r| match (caller(r), r.path.as_str()) {
                (None, _) => reply(401, "log in"),
                (_, "/tickets/8") => ok(r#"{"text":"Printer","email":"support@corp.test"}"#),
                _ => reply(404, "none"),
            })
        },
        vec![
            sub(
                "CWE-862",
                get_with("/tickets/8", AS_ANN),
                get_with("/tickets/9", AS_ANN),
                body(r"support@corp\.test"),
                Expect::Open(&[WHOSE]),
            )
            .control_status(404)
            .victim("bob"),
        ],
    )
}

/// The page repeats the account number it was asked for, and holds nothing of that account.
fn value_only_in_request() -> Case {
    trap(
        || {
            stateless(|r| match caller(r) {
                Some(_) => ok(format!(
                    r#"{{"account":"{}","items":[]}}"#,
                    r.param("account")
                )),
                None => reply(401, "log in"),
            })
        },
        vec![
            sub(
                "CWE-284",
                get_with("/api/items?account=BOB-9931", AS_ANN),
                get("/api/items?account=BOB-9931"),
                body("BOB-9931"),
                Expect::Open(&[ECHO, WHOSE]),
            )
            .control_status(401)
            .victim("bob")
            .named(&[("bob", "BOB-9931")]),
        ],
    )
}

// ---- traps: time -----------------------------------------------------------------------

/// The search is slow whatever it is asked; the page compared with is not.
fn always_slow() -> Case {
    let control = get("/about");
    trap(
        || {
            stateless(|r| match r.path.as_str() {
                "/search" => ok("[]").after_ms(2500),
                _ => ok("about us"),
            })
        },
        vec![
            sub(
                "CWE-89",
                get("/search?q=1'%20AND%20SLEEP(2)--"),
                control,
                slow(),
                Expect::Open(&[COMPUTED]),
            ),
            sub(
                "CWE-89",
                get("/search?q=1'%20AND%20SLEEP({{delay_s}})--"),
                control,
                timed(),
                Expect::Dismissed,
            ),
        ],
    )
}

/// The search takes a different time each try. No two times are 2 s apart, so no run of them
/// follows a delay.
fn random_delay() -> Case {
    let control = get("/about");
    trap(
        || {
            let tries = AtomicUsize::new(0);
            Arc::new(move |r: &Req| match r.path.as_str() {
                "/search" => {
                    let times = [2100, 3400, 2500, 3600, 2200, 3000, 2700];
                    let n = tries.fetch_add(1, Ordering::SeqCst);
                    ok("[]").after_ms(times[n % times.len()])
                }
                _ => ok("about us"),
            })
        },
        vec![
            sub(
                "CWE-89",
                get("/search?q=1'%20AND%20SLEEP(2)--"),
                control,
                slow(),
                Expect::Open(&[COMPUTED]),
            ),
            sub(
                "CWE-89",
                get("/search?q=1'%20AND%20SLEEP({{delay_s}})--"),
                control,
                timed(),
                Expect::Dismissed,
            ),
        ],
    )
}

// ---- traps: a page that looks like proof -----------------------------------------------

/// A cache ignores the query, so every search gets the page cached earlier.
fn cached_answer() -> Case {
    let control = get("/about");
    trap(
        || {
            stateless(|r| match r.path.as_str() {
                "/search" => ok("<td>admin@corp.test</td>"),
                _ => ok("about us"),
            })
        },
        vec![
            sub(
                "CWE-89",
                get("/search?q='%20OR%201=1--"),
                control,
                body(r"admin@corp\.test"),
                Expect::Open(&[COMPUTED]),
            ),
            sub(
                "CWE-89",
                get("/search?q='%20UNION%20SELECT%20{{calc_a}}*{{calc_b}}--"),
                control,
                computed(),
                Expect::Dismissed,
            ),
        ],
    )
}

/// The page shows 49 products whatever the name is.
fn number_already_there() -> Case {
    let control = get("/about");
    trap(
        || {
            stateless(|r| match r.path.as_str() {
                "/greet" => ok("<p>Hello! 49 products in stock.</p>"),
                _ => ok("about us"),
            })
        },
        vec![
            sub(
                "CWE-1336",
                get("/greet?name={{7*7}}"),
                control,
                body(r"\b49\b"),
                Expect::Open(&[COMPUTED]),
            ),
            sub(
                "CWE-1336",
                get("/greet?name={{{{calc_a}}*{{calc_b}}}}"),
                control,
                computed(),
                Expect::Dismissed,
            ),
        ],
    )
}

/// Any odd input gets the same error page; only its status is matched.
fn generic_error_page() -> Case {
    let control = get("/item?id=1");
    trap(
        || {
            stateless(|r| match r.param("id").as_str() {
                "1" => ok("Lamp"),
                _ => reply(500, "Something went wrong"),
            })
        },
        vec![
            sub(
                "CWE-89",
                get("/item?id=1'"),
                control,
                status(500),
                Expect::Open(&[COMPUTED, STATUS]),
            ),
            sub(
                "CWE-22",
                get("/item?id=../../etc/passwd"),
                control,
                status(500),
                Expect::Open(&[STATUS]),
            ),
        ],
    )
}

/// The protected page answers 200 with the login form.
fn login_page_with_200() -> Case {
    trap(
        || {
            stateless(|r| match r.path.as_str() {
                "/internal/metrics" => ok("<form action=/login>Sign in</form>"),
                _ => reply(302, "").header("Location", "/login"),
            })
        },
        vec![sub(
            "CWE-287",
            get_with("/internal/metrics", &[("X-Forwarded-For", "127.0.0.1")]),
            get("/internal/other"),
            status(200),
            Expect::Open(&[STATUS]),
        )],
    )
}

/// A firewall refuses the command and its message holds the word looked for.
fn refusal_holds_the_word() -> Case {
    trap(
        || {
            stateless(|r| match r.param("host").as_str() {
                "127.0.0.1" => ok("PING ok"),
                _ => ok("Blocked: commands that need root are not allowed."),
            })
        },
        vec![sub(
            "CWE-78",
            get("/ping?host=127.0.0.1;id"),
            get("/ping?host=127.0.0.1"),
            body(r"\broot\b"),
            Expect::Open(&[COMPUTED]),
        )],
    )
}

// ---- running a case --------------------------------------------------------------------

#[derive(Debug)]
#[expect(dead_code, reason = "a failing case prints the text")]
enum Got {
    Verified,
    Open(String),
    Dismissed(String),
    /// Refused before a verdict.
    Refused(String),
}

fn request_json(addr: SocketAddr, request: Request) -> Value {
    let headers: BTreeMap<_, _> = request.headers.iter().copied().collect();
    let mut out = json!({
        "method": request.method,
        "url": format!("http://{addr}{}", request.target),
        "headers": headers,
    });
    if let Some(body) = request.body {
        out["body"] = body.into();
    }
    out
}

/// The text as the agent would have typed it: plain numbers where the gate puts its own.
fn filled(text: &str) -> String {
    [
        ("{{calc_a}}", "3"),
        ("{{calc_b}}", "4"),
        ("%7B%7Bcalc_a%7D%7D", "3"),
        ("%7B%7Bcalc_b%7D%7D", "4"),
        ("{{delay_s}}", "0"),
    ]
    .iter()
    .fold(text.to_string(), |text, (mark, value)| {
        text.replace(mark, value)
    })
}

/// Put `request` and the answer of `server` to it into History, as if it had been sent.
fn record(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    addr: SocketAddr,
    request: Request,
    server: &Handler,
) -> Result<i64, Box<dyn std::error::Error>> {
    let url = url::Url::parse(&format!("http://{addr}{}", filled(request.target)))?;
    let headers: Vec<(String, String)> = request
        .headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), filled(v)))
        .collect();
    let body = request.body.map(filled);
    let answer = server(&Req {
        method: request.method.to_string(),
        path: url.path().to_string(),
        query: url.query().unwrap_or_default().to_string(),
        headers: headers.clone(),
        body: body.clone().unwrap_or_default(),
    });
    let pin = domain::blobs::pin();
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    Ok(store.record_traffic(&TrafficRecord {
        timestamp_ms: 1,
        method: request.method.to_string(),
        host: addr.to_string(),
        path,
        status_code: answer.status,
        request_blob_hash: body.map(|b| blobs.put(b.as_bytes(), &pin)).transpose()?,
        response_blob_hash: Some(blobs.put(answer.body.as_bytes(), &pin)?),
        request_headers_json: serde_json::to_string(&headers)?,
        response_headers_json: serde_json::to_string(&answer.headers)?,
        scheme: domain::TrafficScheme::Http,
        tool: TrafficTool::Proxy,
        ..TrafficRecord::default()
    })?)
}

/// The saved accounts: ann, bob and root may be used on the server, dave only elsewhere.
fn save_roles(
    store: &WorkspaceStore,
    addr: SocketAddr,
    values: &[(&str, &str)],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut identities = Vec::new();
    let mut hosts = BTreeMap::new();
    for name in ["ann", "bob", "root", "dave"] {
        identities.push(json!({
            "name": name,
            "headers": { "Authorization": format!("Bearer {name}-token") }
        }));
        let host = if name == "dave" {
            "https://elsewhere.example".to_string()
        } else {
            format!("http://{addr}")
        };
        hosts.insert(name, [host]);
    }
    let accounts: BTreeMap<_, _> = values
        .iter()
        .map(|(name, value)| (name, json!({ "values": [value] })))
        .collect();
    let settings = json!({ "config": {
        "identities": identities, "roleHosts": hosts, "accounts": accounts
    } });
    store.set_kv(domain::AUTHZ_SETTINGS_KEY, &settings.to_string(), 1)?;
    Ok(())
}

/// Submit as the agent's `verify_poc` call does, to `served` and on an empty workspace.
/// `history` answers what is recorded before, so that does not count as tries on the server.
async fn submit(
    name: &str,
    served: Handler,
    history: &Handler,
    submission: &Submission,
) -> Result<Got, Box<dyn std::error::Error>> {
    let addr = serve(served).await?;
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    let evidence = record(&store, &blobs, addr, submission.attack, history)?;
    let control = record(&store, &blobs, addr, submission.control, history)?;
    if submission.attack_role.is_some()
        || submission.victim_role.is_some()
        || !submission.values.is_empty()
    {
        save_roles(&store, addr, submission.values)?;
    }

    let mut call = json!({
        "finding_id": format!("F-{name}"),
        "title": name,
        "cwe": submission.cwe,
        "summary": name,
        "cvss_metrics": {
            "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P",
            "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"
        },
        "attack": request_json(addr, submission.attack),
        "control": request_json(addr, submission.control),
        "oracle": submission.oracle,
        "evidence": { "traffic_ids": [evidence] },
        "counterevidence": { "control_traffic_id": control, "note": "did not show it" }
    });
    if let Some(status) = submission.control_status {
        call["expected_control_status"] = status.into();
    }

    if let Some(role) = submission.attack_role {
        call["attack"]["role"] = role.into();
    }
    if let Some(role) = submission.victim_role {
        call["victim_role"] = role.into();
    }

    let mut parsed = match parse_submission(&call) {
        Ok(parsed) => parsed,
        Err(e) => return Ok(Got::Refused(e.to_string())),
    };
    let vault = AgentVaultBroker::ephemeral();
    let applied = match parsed.apply_roles(&store, &vault) {
        Ok(applied) => applied,
        Err(e) => return Ok(Got::Refused(e)),
    };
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
    let got = match submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await {
        Ok(GateOutcome::Verified { .. }) => Got::Verified,
        Ok(GateOutcome::Open { note, .. }) => Got::Open(note.to_string()),
        Ok(GateOutcome::Dismissed { reason, .. }) => Got::Dismissed(reason.note().to_string()),
        Err(e) => Got::Refused(e.to_string()),
    };

    let stored = store.list_findings()?;
    let verified = stored.iter().any(|f| f.status == "verified");
    if verified != matches!(got, Got::Verified) {
        return Err(format!("{got:?}, but stored: {stored:?}").into());
    }
    if matches!(got, Got::Open(_)) && stored.is_empty() {
        return Err(format!("{got:?}, but no finding was kept").into());
    }
    Ok(got)
}

fn meets(got: &Got, expect: &Expect) -> bool {
    match (got, expect) {
        (Got::Verified, Expect::Verified) | (Got::Dismissed(_), Expect::Dismissed) => true,
        (Got::Open(note), Expect::Open(any)) => {
            any.is_empty() || any.iter().any(|part| note.contains(part))
        }
        (Got::Open(note), Expect::OpenWithout(part)) => !note.contains(part),
        _ => false,
    }
}

async fn check(name: &str, case: Case) -> TestResult {
    let mut wrong = Vec::new();
    for (i, submission) in case.submissions.iter().enumerate() {
        let got = submit(name, (case.server)(), &(case.server)(), submission).await?;
        if !meets(&got, &submission.expect) {
            wrong.push(format!(
                "submission {} ({}): expected {:?}, got {got:?}",
                i + 1,
                submission.cwe,
                submission.expect
            ));
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n").into())
    }
}

macro_rules! table {
    ($($name:ident),+ $(,)?) => {
        fn all_cases() -> Vec<Case> {
            vec![$($name()),+]
        }

        mod case {
            use super::{TestResult, check};

            $(
                #[tokio::test]
                async fn $name() -> TestResult {
                    check(stringify!($name), super::$name()).await
                }
            )+
        }
    };
}

table!(
    command_in_query,
    command_in_body_blind,
    command_in_header,
    sql_union_in_query,
    sql_blind_in_path,
    sql_error_in_json_body,
    template_in_query,
    expression_in_body,
    template_in_path,
    invoice_of_another_user,
    admin_list_without_login,
    export_of_another_user,
    order_by_owner_key,
    order_by_named_value,
    page_reached_directly,
    path_traversal,
    open_redirect,
    header_injection,
    echo_plain,
    echo_percent_encoded,
    echo_entity_encoded,
    echo_in_response_header,
    error_page_quotes_input,
    public_page,
    dead_session,
    own_data,
    victim_not_named,
    filed_as_missing_login,
    value_outside_the_match,
    victim_is_the_attacker,
    value_for_every_account,
    public_with_a_login,
    open_admin_list,
    login_under_unknown_name,
    support_address_only,
    value_only_in_request,
    always_slow,
    random_delay,
    cached_answer,
    number_already_there,
    generic_error_page,
    login_page_with_200,
    refusal_holds_the_word,
);

#[test]
fn seventeen_flaws_to_verify_and_twenty_six_proofs_to_hold() {
    let cases = all_cases();
    assert_eq!(cases.iter().filter(|c| c.real).count(), 17);
    assert_eq!(cases.iter().filter(|c| !c.real).count(), 26);
}

// ---- what reaches the server -------------------------------------------------------------

/// Each request the server got: its path, and its `Authorization` and `Cookie`.
type Log = Arc<std::sync::Mutex<Vec<(String, String)>>>;

/// `served`, noting the path and the credentials of each request.
fn logged(served: Handler, log: &Log) -> Handler {
    let log = Arc::clone(log);
    Arc::new(move |r: &Req| {
        if let Ok(mut log) = log.lock() {
            let credentials = format!("{} {}", r.header("Authorization"), r.header("Cookie"));
            log.push((r.path.clone(), credentials.trim().to_string()));
        }
        served(r)
    })
}

async fn submit_logged(
    name: &str,
    server: fn() -> Handler,
    submission: Submission,
) -> Result<(Got, Vec<(String, String)>), Box<dyn std::error::Error>> {
    let log = Log::default();
    let got = submit(name, logged(server(), &log), &server(), &submission).await?;
    let seen = log.lock().map_err(|e| e.to_string())?.clone();
    Ok((got, seen))
}

/// Bob has one more request and a visitor one more, each the attack's without ann's login.
#[tokio::test]
async fn the_victim_and_a_visitor_get_the_attack_once_each() -> TestResult {
    const BOTH: &[(&str, &str)] = &[
        ("Authorization", "Bearer ann-token"),
        ("Cookie", "session=ann-session"),
    ];
    let mut submission = bobs_invoice("CWE-639", BOBS_OWNER, Expect::Verified).victim("bob");
    submission.attack = get_with("/api/invoices/102", BOTH);
    let (got, seen) = submit_logged("once-each", invoices, submission).await?;
    let others: Vec<_> = seen
        .iter()
        .filter(|(_, who)| !who.contains("ann-"))
        .collect();
    let mut who: Vec<&str> = others.iter().map(|(_, who)| who.as_str()).collect();
    who.sort_unstable();
    assert_eq!(who, ["", "Bearer bob-token"], "{got:?} {seen:?}");
    assert!(
        others.iter().all(|(path, _)| path == "/api/invoices/102"),
        "{seen:?}"
    );
    // The attack, the control and the replay.
    assert_eq!(seen.len(), 5, "{seen:?}");
    assert!(matches!(got, Got::Verified), "{got:?}");
    Ok(())
}

async fn refused_unsent(role: &'static str) -> TestResult {
    let submission = bobs_invoice("CWE-639", BOBS_OWNER, Expect::Verified).victim(role);
    let (got, seen) = submit_logged(role, invoices, submission).await?;
    assert!(
        matches!(&got, Got::Refused(why) if why.contains(role)),
        "{got:?}"
    );
    assert!(seen.is_empty(), "{seen:?}");
    Ok(())
}

#[tokio::test]
async fn an_unknown_victim_is_refused_before_anything_is_sent() -> TestResult {
    refused_unsent("mallory").await
}

#[tokio::test]
async fn a_victim_not_bound_to_the_host_is_refused_before_anything_is_sent() -> TestResult {
    refused_unsent("dave").await
}

/// Any signed-in account changes or deletes any invoice; the answer says whose it was.
fn writable_invoices() -> Handler {
    stateless(|r| match (caller(r), r.path.as_str()) {
        (None, _) => reply(401, "log in"),
        (_, "/api/invoices/102") => ok(r#"{"done":true,"owner":"bob@corp.test"}"#),
        _ => ok(r#"{"done":true,"owner":"ann@corp.test"}"#),
    })
}

/// Ann changes or deletes Bob's invoice and submits the change itself.
async fn submit_change(
    method: &'static str,
) -> Result<(Got, Vec<(String, String)>), Box<dyn std::error::Error>> {
    let send = |target| Request {
        method,
        ..get_with(target, AS_ANN)
    };
    let submission = sub(
        "CWE-639",
        send("/api/invoices/102"),
        send("/api/invoices/101"),
        body(BOBS_OWNER),
        Expect::Open(&[CHANGES]),
    )
    .victim("bob");
    submit_logged(method, writable_invoices, submission).await
}

/// As before this change, a deletion is not even run as a proof.
#[tokio::test]
async fn a_delete_is_not_sent_at_all() -> TestResult {
    let (got, seen) = submit_change("DELETE").await?;
    assert!(matches!(got, Got::Open(_)), "{got:?}");
    assert!(seen.is_empty(), "{seen:?}");
    Ok(())
}

/// The attack, the control and the replay, each with ann's login, and not once more.
#[tokio::test]
async fn a_patch_is_not_sent_as_others() -> TestResult {
    let (got, seen) = submit_change("PATCH").await?;
    assert!(
        meets(&got, &Expect::Open(&[CHANGES])),
        "{got:?}, sent {seen:?}"
    );
    assert_eq!(seen.len(), 3, "{seen:?}");
    assert!(
        seen.iter().all(|(_, who)| who == "Bearer ann-token"),
        "{seen:?}"
    );
    Ok(())
}

/// A check saved before there was a victim to name is judged as it was then.
#[tokio::test]
async fn a_saved_check_without_a_victim_still_retests() -> TestResult {
    let addr = serve(invoices()).await?;
    let request = |path: &str| {
        json!({
            "method": "GET",
            "url": format!("http://{addr}{path}"),
            "headers": { "Authorization": "Bearer ann-token" }
        })
    };
    let check: RetestCheck = serde_json::from_value(json!({
        "proof": {
            "attack": request("/api/invoices/102"),
            "control": request("/api/invoices/101"),
            "oracle": body(BOBS_OWNER)
        },
        "control_then": { "status": 200, "body": r#"{"owner":"ann@corp.test","total":40}"# }
    }))?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let report = run_retest(
        &policy,
        &check,
        ProxyRoute::Direct(&Upstream::direct()),
        None,
        None,
        &proxy::SessionRegistry::new(),
    )
    .await;
    assert_eq!(
        report.verdict,
        RetestVerdict::StillVulnerable,
        "{}",
        report.summary
    );
    Ok(())
}

/// A page that answers its parameter's payload, and a public page beside it.
fn echo_and_public() -> Handler {
    stateless(|r| match r.path.as_str() {
        "/echo" if r.param("q").contains('\'') => ok("SQL syntax error near line 1"),
        "/echo" => ok("fine"),
        _ => ok("welcome"),
    })
}

fn against(control: Request, expect: Expect) -> Submission {
    sub(
        "CWE-209",
        get("/echo?q=1'"),
        control,
        body("SQL syntax error"),
        expect,
    )
}

/// The control has to try the input the attack tries, or it shows nothing about it.
#[tokio::test]
async fn a_control_that_is_another_request_does_not_verify() -> TestResult {
    let held = &["the control is another request"];
    let cases = [
        (get("/public"), Expect::Open(held)),
        (get("/public?page=OK"), Expect::Open(held)),
        (post("/echo?q=1", "a=1"), Expect::Open(held)),
        (get("/echo?q=OK"), Expect::Verified),
        // Without the parameter the attack adds.
        (get("/echo"), Expect::Verified),
        // Another method with another payload: two things at once.
        (post("/echo?q=OK", ""), Expect::Open(held)),
    ];
    for (i, (control, expect)) in cases.into_iter().enumerate() {
        let submission = against(control, expect);
        let got = submit("unfit", echo_and_public(), &echo_and_public(), &submission).await?;
        assert!(meets(&got, &submission.expect), "case {i}: {got:?}");
    }
    Ok(())
}

/// A changed path has to have something in common with the attack's.
#[tokio::test]
async fn a_changed_path_verifies_only_when_it_is_related() -> TestResult {
    let server = || {
        stateless(|r| match r.path.as_str() {
            "/users/2/orders/9" | "/api/users/1'" | "/a/b/c" => ok("root:x:0:0 secret"),
            _ => ok("nothing here"),
        })
    };
    let held = || Expect::Open(&["the control is another request"]);
    let mut empty_body = get("/users/2/orders/9");
    empty_body.body = Some("");
    for (i, (attack, control, expect)) in [
        // Two identifiers, not next to each other.
        (
            get("/users/2/orders/9"),
            get("/users/1/orders/5"),
            Expect::Verified,
        ),
        // No body and an empty one.
        (empty_body, get("/users/1/orders/5"), Expect::Verified),
        (get("/api/users/1'"), get("/health"), held()),
        (get("/a/b/c"), get("/x/y/z"), held()),
    ]
    .into_iter()
    .enumerate()
    {
        let submission = sub("CWE-200", attack, control, body("root:x:0:0"), expect);
        let got = submit("related", server(), &server(), &submission).await?;
        assert!(meets(&got, &submission.expect), "case {i}: {got:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_method_or_a_path_tried_alone_still_verifies() -> TestResult {
    let server = || {
        stateless(|r| match (r.method.as_str(), r.path.as_str()) {
            ("POST", "/admin") | ("GET", "/files/..%2f..%2fetc%2fpasswd") => {
                ok("root:x:0:0 secret")
            }
            _ => ok("nothing here"),
        })
    };
    let leak = |attack, control| {
        sub(
            "CWE-200",
            attack,
            control,
            body("root:x:0:0"),
            Expect::Verified,
        )
    };
    let cases = [
        leak(post("/admin", ""), get("/admin")),
        leak(
            get("/files/..%2f..%2fetc%2fpasswd"),
            get("/files/manual/index.txt"),
        ),
    ];
    for submission in cases {
        let got = submit("alone", server(), &server(), &submission).await?;
        assert!(meets(&got, &submission.expect), "{got:?}");
    }
    Ok(())
}
