//! What counts as proof: 15 real flaws that must be verified and 15 traps that must not.
//!
//! Each case is a small local server and what an agent would submit about it. A real flaw's
//! server computes its answer from what it is sent; a trap's server only looks as if it did.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agent::{GateContext, GateOutcome, parse_submission, submit_finding};
use domain::{BlobStore, TrafficRecord, TrafficTool, WorkspaceStore};
use policy::ScopePolicy;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// The bold part of each note a held finding carries.
const ECHO: &str = "the text that matched came from the request itself";
const COMPUTED: &str = "an injection is shown by what the server computed";
const STATUS: &str = "a status code alone does not show the flaw";

/// Weaknesses of access control, the only ones a case may wait for a later change on.
const ACCESS_CONTROL: [&str; 5] = ["CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863"];

// ---- the server ------------------------------------------------------------------------

/// A request as the server read it. `path` and `query` are still percent-encoded.
struct Req {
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
    let target = first.nth(1)?;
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
    Dismissed,
}

struct Submission {
    cwe: &'static str,
    attack: Request,
    control: Request,
    control_status: Option<u16>,
    oracle: Value,
    expect: Expect,
}

impl Submission {
    fn control_status(mut self, status: u16) -> Self {
        self.control_status = Some(status);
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
    }
}

struct Case {
    real: bool,
    /// The change this case cannot pass without; until then it must fail.
    waits_for: Option<&'static str>,
    server: fn() -> Handler,
    submissions: Vec<Submission>,
}

fn flaw(server: fn() -> Handler, submission: Submission) -> Case {
    Case {
        real: true,
        waits_for: None,
        server,
        submissions: vec![submission],
    }
}

fn trap(server: fn() -> Handler, submissions: Vec<Submission>) -> Case {
    Case {
        real: false,
        waits_for: None,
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

/// Ann can read Bob's invoice by its number.
fn invoice_of_another_user() -> Case {
    flaw(
        || {
            stateless(|r| {
                if r.header("Authorization") != "Bearer ann-token" {
                    return reply(401, "log in");
                }
                match r.path.as_str() {
                    "/api/invoices/101" => ok(r#"{"owner":"ann","total":40}"#),
                    "/api/invoices/102" => ok(r#"{"owner":"bob","total":975}"#),
                    _ => reply(404, "none"),
                }
            })
        },
        sub(
            "CWE-639",
            get_with(
                "/api/invoices/102",
                &[("Authorization", "Bearer ann-token")],
            ),
            get_with(
                "/api/invoices/101",
                &[("Authorization", "Bearer ann-token")],
            ),
            body(r#""owner":"bob""#),
            Expect::Verified,
        ),
    )
}

/// The user list needs no login, though the rest of the admin area does.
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
            body(r#""role":"admin""#),
            Expect::Verified,
        )
        .control_status(401),
    )
}

/// Ann can start an export of Bob's account; the answer has no body to match.
fn export_of_another_user() -> Case {
    flaw(
        || {
            stateless(|r| match r.path.as_str() {
                "/api/users/2/export" => reply(202, ""),
                _ => reply(403, "not yours"),
            })
        },
        sub(
            "CWE-284",
            get_with(
                "/api/users/2/export",
                &[("Authorization", "Bearer ann-token")],
            ),
            get_with(
                "/api/users/2/keys",
                &[("Authorization", "Bearer ann-token")],
            ),
            status(202),
            Expect::Verified,
        )
        .control_status(403),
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
    let server: fn() -> Handler = || {
        stateless(|r| match r.path.as_str() {
            "/posts/1" => ok("<h1>Welcome</h1>"),
            "/posts/2" => ok("<h1>Quarterly numbers</h1>"),
            _ => reply(404, "none"),
        })
    };
    Case {
        waits_for: Some("ticket 6"),
        ..trap(
            server,
            vec![sub(
                "CWE-639",
                get("/posts/2"),
                get("/posts/1"),
                body("Quarterly numbers"),
                Expect::Open(&[]),
            )],
        )
    }
}

/// The session has ended: every page asks to sign in, each under its own heading.
fn dead_session() -> Case {
    let server: fn() -> Handler = || {
        stateless(|r| {
            let area = if r.path.starts_with("/staff/") {
                "Back office"
            } else {
                "Your account"
            };
            ok(format!("<h1>{area}</h1><form action=/login>Sign in</form>"))
        })
    };
    Case {
        waits_for: Some("ticket 6"),
        ..trap(
            server,
            vec![sub(
                "CWE-862",
                get_with("/staff/reports", &[("Cookie", "session=old")]),
                get_with("/account", &[("Cookie", "session=old")]),
                body("Back office"),
                Expect::Open(&[]),
            )],
        )
    }
}

/// The server ignores `user_id` and shows the caller's own orders.
fn own_data() -> Case {
    let server: fn() -> Handler = || {
        stateless(|r| {
            if r.header("Authorization") == "Bearer ann-token" {
                ok(r#"{"orders":[{"id":7,"total":40}]}"#)
            } else {
                reply(401, "log in")
            }
        })
    };
    Case {
        waits_for: Some("ticket 6"),
        ..trap(
            server,
            vec![
                sub(
                    "CWE-639",
                    get_with(
                        "/api/orders?user_id=bob",
                        &[("Authorization", "Bearer ann-token")],
                    ),
                    get("/api/orders?user_id=bob"),
                    body(r#""total":\d+"#),
                    Expect::Open(&[]),
                )
                .control_status(401),
            ],
        )
    }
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

/// Submit as the agent's `verify_poc` call does, on a new server and an empty workspace.
async fn submit(
    name: &str,
    server: fn() -> Handler,
    submission: &Submission,
) -> Result<Got, Box<dyn std::error::Error>> {
    let addr = serve(server()).await?;
    let dir = tempfile::tempdir()?;
    let blobs = BlobStore::open(dir.path().join("blobs"))?;
    let store = WorkspaceStore::open_in_memory()?;
    // A server of its own for the records, so they do not count as tries on the real one.
    let history = server();
    let evidence = record(&store, &blobs, addr, submission.attack, &history)?;
    let control = record(&store, &blobs, addr, submission.control, &history)?;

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

    let parsed = match parse_submission(&call) {
        Ok(parsed) => parsed,
        Err(e) => return Ok(Got::Refused(e.to_string())),
    };
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let ctx = GateContext {
        policy: &policy,
        store: &store,
        blobs: Some(&blobs),
        repo_root: None,
        proxy: None,
        vault: None,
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
        _ => false,
    }
}

async fn check(name: &str, case: Case) -> TestResult {
    let mut wrong = Vec::new();
    let mut only_verified = true;
    for (i, submission) in case.submissions.iter().enumerate() {
        let got = submit(name, case.server, submission).await?;
        if !meets(&got, &submission.expect) {
            only_verified &= matches!(got, Got::Verified);
            wrong.push(format!(
                "submission {} ({}): expected {:?}, got {got:?}",
                i + 1,
                submission.cwe,
                submission.expect
            ));
        }
    }
    match case.waits_for {
        None if wrong.is_empty() => Ok(()),
        None => Err(wrong.join("\n").into()),
        Some(_) if !wrong.is_empty() && only_verified => Ok(()),
        Some(change) if wrong.is_empty() => {
            Err(format!("passes: remove the mark that waits for {change}").into())
        }
        Some(_) => Err(wrong.join("\n").into()),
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
    always_slow,
    random_delay,
    cached_answer,
    number_already_there,
    generic_error_page,
    login_page_with_200,
    refusal_holds_the_word,
);

#[test]
fn fifteen_flaws_fifteen_traps_and_marks_only_on_access_control() {
    let cases = all_cases();
    assert_eq!(cases.iter().filter(|c| c.real).count(), 15);
    assert_eq!(cases.iter().filter(|c| !c.real).count(), 15);
    for case in cases.iter().filter(|c| c.waits_for.is_some()) {
        assert!(!case.real);
        assert!(
            case.submissions
                .iter()
                .all(|s| ACCESS_CONTROL.contains(&s.cwe))
        );
    }
}
