//! An in-process app with a login: it counts what reached it on the wire, ends sessions, and
//! locks the account at the fourth wrong password.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Letters, digits and `-` only, so it reads the same in a form, in JSON and in a URL.
pub const PASSWORD: &str = "Hunter2-Zq9-never-stored";

/// How a protected page answers without a live session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dead {
    Unauthorized,
    Forbidden,
    /// 200 with a sign-in page.
    SignInPage,
    /// 302 to the sign-in page.
    Redirect,
}

/// How the check page `/me` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Normal,
    /// This status whatever the session.
    Status(u16),
    /// The connection is closed without an answer.
    Silent,
    /// Never says the person is signed in.
    NeverSignedIn,
}

/// What the password step does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Login {
    Normal,
    /// The connection is closed without an answer.
    Silent,
    /// 200, no token, no cookie.
    NoToken,
    /// As `Normal`, with the token also in the `X-Auth-Token` response header.
    TokenInHeader,
    /// A right password is answered 401 with the token and the cookie all the same.
    Status401,
    /// 200 and the cookie that was already there is now signed in; no new cookie.
    UpgradesCookie,
}

#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    /// Path and query as they came.
    pub target: String,
    pub cookie: String,
    pub authorization: String,
    /// Request line, header lines and body.
    pub raw: String,
}

impl Seen {
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }

    /// The value of cookie `name` in this request.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        cookie_of(&self.cookie, name)
    }
}

fn cookie_of<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v)
}

struct State {
    password: String,
    wrong: u32,
    locked: bool,
    seen: Vec<Seen>,
    /// Signed-in session cookie → protected requests it has answered.
    live: HashMap<String, usize>,
    /// Session cookie → the bearer token issued with it.
    bearer: HashMap<String, String>,
    /// Every secret the app ever handed out.
    issued: Vec<String>,
    sessions: usize,
    lifetime: usize,
    created: usize,
    needs_bearer: bool,
    cookie_path: &'static str,
    dead: Dead,
    page: Page,
    login: Login,
    /// Requests to this path wait for [`App::release`].
    hold: Option<(String, String)>,
    /// Set by [`App::two_accounts`]: the app then answers as [`respond_accounts`] says.
    accounts: Option<Accounts>,
}

struct Shared {
    state: Mutex<State>,
    arrived: Semaphore,
    release: Semaphore,
}

impl Shared {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub struct App {
    pub addr: SocketAddr,
    shared: Arc<Shared>,
}

/// No case may lock the account, and no marker may ever reach a server.
impl Drop for App {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        let state = self.shared.state();
        assert!(!state.locked, "the account was locked");
        for seen in &state.seen {
            let raw = seen.raw.to_ascii_lowercase();
            assert!(
                !raw.contains("[session:") && !raw.contains("%5bsession"),
                "a session marker went on the wire: {}",
                seen.raw
            );
        }
    }
}

impl App {
    pub async fn start() -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                password: PASSWORD.to_string(),
                wrong: 0,
                locked: false,
                seen: Vec::new(),
                live: HashMap::new(),
                bearer: HashMap::new(),
                issued: Vec::new(),
                sessions: 0,
                lifetime: usize::MAX,
                created: 0,
                needs_bearer: false,
                cookie_path: "/",
                dead: Dead::Unauthorized,
                page: Page::Normal,
                login: Login::Normal,
                hold: None,
                accounts: None,
            }),
            arrived: Semaphore::new(0),
            release: Semaphore::new(0),
        });
        let serving = Arc::clone(&shared);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let shared = Arc::clone(&serving);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| serve(Arc::clone(&shared), req));
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Ok(Self { addr, shared })
    }

    pub fn url(&self, target: &str) -> String {
        format!("http://{}{target}", self.addr)
    }

    pub fn origin(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The person's password is no longer the one the server takes.
    pub fn change_password(&self) {
        self.shared.state().password = "another-one-entirely".to_string();
    }

    pub fn restore_password(&self) {
        let mut state = self.shared.state();
        state.password = PASSWORD.to_string();
        state.wrong = 0;
    }

    /// Each new or running session answers this many protected requests.
    pub fn lifetime(&self, requests: usize) {
        self.shared.state().lifetime = requests;
    }

    pub fn end_sessions(&self) {
        self.shared.state().live.clear();
    }

    pub fn needs_bearer(&self) {
        self.shared.state().needs_bearer = true;
    }

    /// The path the session cookie of a login is set for.
    pub fn cookie_path(&self, path: &'static str) {
        self.shared.state().cookie_path = path;
    }

    pub fn dead(&self, dead: Dead) {
        self.shared.state().dead = dead;
    }

    pub fn page(&self, page: Page) {
        self.shared.state().page = page;
    }

    pub fn login(&self, login: Login) {
        self.shared.state().login = login;
    }

    /// Requests `method path` are read and counted, then wait for [`Self::release`].
    pub fn hold(&self, method: &str, path: &str) {
        self.shared.state().hold = Some((method.to_string(), path.to_string()));
    }

    /// One held request has arrived.
    pub async fn held(&self) {
        if let Ok(permit) = self.shared.arrived.acquire().await {
            permit.forget();
        }
    }

    pub fn stop_holding(&self) {
        self.shared.state().hold = None;
    }

    pub fn release(&self) {
        self.shared.release.add_permits(1);
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.shared.state().seen.clone()
    }

    pub fn requests(&self, method: &str, path: &str) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|s| s.method == method && s.path() == path)
            .collect()
    }

    pub fn count(&self, method: &str, path: &str) -> usize {
        self.requests(method, path).len()
    }

    /// How often a password reached the server.
    pub fn logins(&self) -> usize {
        self.count("POST", "/login")
    }

    /// Records `/api/create` really made.
    pub fn created(&self) -> usize {
        self.shared.state().created
    }

    /// Every session cookie, token and refresh token handed out so far.
    pub fn issued(&self) -> Vec<String> {
        self.shared.state().issued.clone()
    }

    /// The session cookie of the `n`th login or rotation, from 1.
    pub fn sid(n: usize) -> String {
        format!("SidValue{n}x7Qm")
    }

    pub fn token(n: usize) -> String {
        format!("BearerValue{n}k2Wd")
    }
}

type Reply = (u16, Vec<(&'static str, String)>, String);

fn reply(status: u16, body: impl Into<String>) -> Reply {
    (status, Vec::new(), body.into())
}

async fn serve(
    shared: Arc<Shared>,
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, std::io::Error> {
    let method = req.method().to_string();
    let target = req.uri().to_string();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(n, v)| {
            (
                n.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>()
            .join("; ")
    };
    let body = req
        .into_body()
        .collect()
        .await
        .map_err(std::io::Error::other)?
        .to_bytes();
    let body = String::from_utf8_lossy(&body).into_owned();
    let mut raw = format!("{method} {target}\n");
    for (name, value) in &headers {
        raw.push_str(&format!("{name}: {value}\n"));
    }
    raw.push_str(&body);
    let seen = Seen {
        method,
        target,
        cookie: header("cookie"),
        authorization: header("authorization"),
        raw,
    };
    let csrf = header("x-csrf-token");
    // Judged as it arrives; a held answer is sent later.
    let (answer, held) = {
        let mut state = shared.state();
        state.seen.push(seen.clone());
        let held = state
            .hold
            .as_ref()
            .is_some_and(|(m, p)| *m == seen.method && p == seen.path());
        (respond(&mut state, &seen, &body, &csrf), held)
    };
    if held {
        shared.arrived.add_permits(1);
        if let Ok(permit) = shared.release.acquire().await {
            permit.forget();
        }
    }
    let Some((status, headers, body)) = answer else {
        return Err(std::io::Error::other("hang up"));
    };
    let mut response = Response::builder().status(status);
    for (name, value) in headers {
        response = response.header(name, value);
    }
    response
        .body(Full::new(Bytes::from(body)))
        .map_err(std::io::Error::other)
}

/// `None` closes the connection without an answer.
fn respond(state: &mut State, seen: &Seen, body: &str, csrf: &str) -> Option<Reply> {
    if state.accounts.is_some() {
        return respond_accounts(state, seen, body, csrf);
    }
    let path = seen.path();
    let query = seen.target.split_once('?').map_or("", |(_, q)| q);
    let param = |text: &str, name: &str| {
        url::form_urlencoded::parse(text.as_bytes())
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.into_owned())
    };
    let sid = seen.cookie("sid").unwrap_or_default().to_string();
    let bearer_fits = !state.needs_bearer
        || state
            .bearer
            .get(&sid)
            .is_some_and(|token| seen.authorization == format!("Bearer {token}"));
    // A cookie from before the login that the login signed in.
    let upgraded = seen
        .cookie("pre")
        .is_some_and(|pre| state.live.contains_key(&format!("pre:{pre}")));
    let signed_in = upgraded
        || (bearer_fits
            && state
                .live
                .get(&sid)
                .is_some_and(|used| *used < state.lifetime));
    Some(match (seen.method.as_str(), path) {
        ("GET", "/login/form") => (
            200,
            vec![("set-cookie", "pre=PreCookie4410; Path=/".to_string())],
            r#"<form><input name="csrf" value="CsrfValue881"></form>"#.to_string(),
        ),
        ("POST", "/login") => {
            if state.login == Login::Silent {
                return None;
            }
            if state.locked {
                return Some(reply(423, "locked"));
            }
            let password = param(body, "password").or_else(|| {
                serde_json::from_str::<serde_json::Value>(body)
                    .ok()?
                    .get("password")?
                    .as_str()
                    .map(str::to_string)
            });
            if csrf != "CsrfValue881" {
                return Some(reply(419, "bad form token"));
            }
            if password.as_deref() != Some(state.password.as_str()) {
                state.wrong += 1;
                state.locked = state.wrong >= 4;
                return Some(reply(401, "wrong password"));
            }
            state.wrong = 0;
            match state.login {
                Login::NoToken => return Some(reply(200, "{}")),
                Login::UpgradesCookie => {
                    let pre = seen.cookie("pre").unwrap_or_default().to_string();
                    state.live.insert(format!("pre:{pre}"), 0);
                    return Some(reply(200, r#"{"token":"unused-by-this-app"}"#));
                }
                _ => {}
            }
            state.sessions += 1;
            let n = state.sessions;
            let (sid, token) = (App::sid(n), App::token(n));
            let refresh = format!("RefreshValue{n}zz9P");
            state.live.insert(sid.clone(), 0);
            state.bearer.insert(sid.clone(), token.clone());
            state
                .issued
                .extend([sid.clone(), token.clone(), refresh.clone()]);
            let status = if state.login == Login::Status401 {
                401
            } else {
                200
            };
            let mut headers = vec![
                ("content-type", "application/json".to_string()),
                (
                    "set-cookie",
                    format!("sid={sid}; Path={}", state.cookie_path),
                ),
            ];
            if state.login == Login::TokenInHeader {
                headers.push(("x-auth-token", token.clone()));
            }
            (
                status,
                headers,
                format!(r#"{{"token":"{token}","refresh_token":"{refresh}"}}"#),
            )
        }
        (_, "/me") => match state.page {
            Page::Silent => return None,
            Page::Status(status) => reply(status, "busy"),
            Page::NeverSignedIn => reply(200, "please sign in"),
            Page::Normal if signed_in => reply(200, "you are signed in as alice"),
            Page::Normal => reply(401, "Please sign in"),
        },
        (_, "/public") => reply(200, "welcome, visitor"),
        (_, path) if path.starts_with("/forbidden") => reply(403, "not for you"),
        _ => {
            if !signed_in {
                state.live.remove(&sid);
                return Some(match state.dead {
                    Dead::Unauthorized => reply(401, "no session"),
                    Dead::Forbidden => reply(403, "no session"),
                    Dead::SignInPage => reply(200, "<h1>Please sign in</h1>"),
                    Dead::Redirect => {
                        (302, vec![("location", "/login".to_string())], String::new())
                    }
                });
            }
            if let Some(used) = state.live.get_mut(&sid) {
                *used += 1;
            }
            match path {
                "/api/create" => {
                    state.created += 1;
                    reply(201, "created")
                }
                "/api/echo" => reply(200, seen.raw.clone()),
                "/api/redirect" => (
                    302,
                    vec![("location", param(query, "to").unwrap_or_default())],
                    String::new(),
                ),
                "/api/rotate" => {
                    state.sessions += 1;
                    let next = App::sid(state.sessions);
                    state.live.remove(&sid);
                    state.live.insert(next.clone(), 0);
                    if let Some(token) = state.bearer.get(&sid).cloned() {
                        state.bearer.insert(next.clone(), token);
                    }
                    state.issued.push(next.clone());
                    (
                        200,
                        vec![("set-cookie", format!("sid={next}; Path=/"))],
                        "rotated".to_string(),
                    )
                }
                _ => (
                    200,
                    vec![("content-type", "text/html".to_string())],
                    format!("<p>item list {}</p>", param(query, "q").unwrap_or_default()),
                ),
            }
        }
    })
}

// ---------------------------------------------------------------------------------------------
// The same app with two accounts, objects that belong to one of them, and an admin bearer
// ---------------------------------------------------------------------------------------------

pub const BOB_PASSWORD: &str = "Tr0mbone-Xk4-also-secret";

/// A bearer the server takes over any cookie.
pub const ADMIN_BEARER: &str = "Bearer AdminBearerNobodyElse77";

/// The cookie `/set-admin-cookie` hands out, for a cookie jar to pick up.
pub const JAR_COOKIE: &str = "AdminJarCookie5150";

#[derive(Default)]
struct Accounts {
    /// Session cookie → who it signs in.
    owner: HashMap<String, String>,
    wrong: HashMap<String, u32>,
    one_per_user: bool,
    /// The session of the next requests to this path ends right after the answer: how many
    /// times this still happens.
    dies_after: Option<(String, usize)>,
    /// The check page holds its text for any session cookie, as the page of another origin
    /// that shares nothing but the cookie jar might.
    trusts_any_cookie: bool,
    /// The check page says signed out for this session cookie.
    denied: Option<String>,
    refreshed: usize,
}

impl App {
    /// Users `alice` and `bob`; see [`respond_accounts`].
    pub async fn two_accounts() -> std::io::Result<Self> {
        let app = Self::start().await?;
        app.shared.state().accounts = Some(Accounts::default());
        Ok(app)
    }

    fn with_accounts(&self, change: impl FnOnce(&mut Accounts)) {
        if let Some(accounts) = self.shared.state().accounts.as_mut() {
            change(accounts);
        }
    }

    /// A login ends the other sessions of that user.
    pub fn one_session_per_user(&self) {
        self.with_accounts(|a| a.one_per_user = true);
    }

    /// The next `times` answers to `path` end the session they were given to.
    pub fn session_dies_after(&self, path: &str, times: usize) {
        self.with_accounts(|a| a.dies_after = Some((path.to_string(), times)));
    }

    pub fn trusts_any_cookie(&self) {
        self.with_accounts(|a| a.trusts_any_cookie = true);
    }

    pub fn check_page_denies(&self, sid: String) {
        self.with_accounts(|a| a.denied = Some(sid));
    }

    /// How often a password for `user` reached the server.
    pub fn logins_of(&self, user: &str) -> usize {
        self.requests("POST", "/login")
            .iter()
            .filter(|seen| seen.raw.contains(&format!("user={user}&")))
            .count()
    }

    /// The session cookies `user`'s logins were given.
    pub fn sids_of(&self, user: &str) -> Vec<String> {
        self.shared
            .state()
            .accounts
            .iter()
            .flat_map(|a| &a.owner)
            .filter(|(_, owner)| *owner == user)
            .map(|(sid, _)| sid.clone())
            .collect()
    }
}

/// `/objects/<user>-<n>` is that user's (403 for the other), `/leaky/…` is anybody's who is
/// signed in, `/soft/<user>-<n>` answers others a sign-in page with 200, `/forbidden…` answers
/// 403 to all, `/api/echo` prints the request, `/api/refresh` gives new tokens.
fn respond_accounts(state: &mut State, seen: &Seen, body: &str, csrf: &str) -> Option<Reply> {
    let path = seen.path();
    let field = |name: &str| {
        url::form_urlencoded::parse(body.as_bytes())
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.into_owned())
    };
    let sid = seen.cookie("sid").unwrap_or_default().to_string();
    let accounts = state.accounts.as_mut()?;
    let user = if seen.authorization == ADMIN_BEARER {
        Some("admin".to_string())
    } else if state
        .live
        .get(&sid)
        .is_some_and(|used| *used < state.lifetime)
    {
        accounts.owner.get(&sid).cloned()
    } else {
        None
    };
    let dead = || match state.dead {
        Dead::Unauthorized => reply(401, "no session"),
        Dead::Forbidden => reply(403, "no session"),
        Dead::SignInPage => reply(200, "<h1>Please sign in</h1>"),
        Dead::Redirect => (302, vec![("location", "/login".to_string())], String::new()),
    };
    let answer = match (seen.method.as_str(), path) {
        ("GET", "/login/form") => (
            200,
            vec![("set-cookie", "pre=PreCookie4410; Path=/".to_string())],
            r#"<form><input name="csrf" value="CsrfValue881"></form>"#.to_string(),
        ),
        ("GET", "/login") => reply(200, "<h1>the sign-in form</h1>"),
        ("POST", "/login") => {
            if state.login == Login::Silent {
                return None;
            }
            let name = field("user").unwrap_or_default();
            let wrong = accounts.wrong.entry(name.clone()).or_default();
            if *wrong >= 4 {
                return Some(reply(423, "locked"));
            }
            if csrf != "CsrfValue881" {
                return Some(reply(419, "bad form token"));
            }
            let right = match name.as_str() {
                "alice" => state.password.clone(),
                "bob" => BOB_PASSWORD.to_string(),
                _ => return Some(reply(401, "no such user")),
            };
            if field("password") != Some(right) {
                *wrong += 1;
                state.locked |= *wrong >= 4;
                return Some(reply(401, "wrong password"));
            }
            *wrong = 0;
            state.sessions += 1;
            let n = state.sessions;
            let (sid, token) = (App::sid(n), App::token(n));
            let refresh = format!("RefreshValue{n}zz9P");
            if accounts.one_per_user {
                for (old, owner) in &accounts.owner {
                    if *owner == name {
                        state.live.remove(old);
                    }
                }
            }
            state.live.insert(sid.clone(), 0);
            accounts.owner.insert(sid.clone(), name);
            state
                .issued
                .extend([sid.clone(), token.clone(), refresh.clone()]);
            (
                200,
                vec![
                    ("content-type", "application/json".to_string()),
                    ("set-cookie", format!("sid={sid}; Path=/")),
                ],
                format!(r#"{{"token":"{token}","refresh_token":"{refresh}"}}"#),
            )
        }
        (_, "/me") => match state.page {
            Page::Silent => return None,
            Page::Status(status) => reply(status, "busy"),
            Page::NeverSignedIn => reply(200, "please sign in"),
            Page::Normal if accounts.denied.as_deref() == Some(sid.as_str()) => {
                reply(401, "Please sign in")
            }
            Page::Normal if accounts.trusts_any_cookie && !sid.is_empty() => {
                reply(200, "you are signed in as alice")
            }
            Page::Normal => match &user {
                Some(user) => reply(200, format!("you are signed in as {user}")),
                None => reply(401, "Please sign in"),
            },
        },
        (_, "/public") => reply(200, "welcome, visitor"),
        ("GET", "/set-admin-cookie") => (
            200,
            vec![("set-cookie", format!("jarred={JAR_COOKIE}; Path=/"))],
            "set".to_string(),
        ),
        (_, path) if path.starts_with("/forbidden") => reply(403, "not for you"),
        (method, path) => match &user {
            None if path.starts_with("/soft/") => reply(200, "<h1>Please sign in</h1>"),
            None => {
                state.live.remove(&sid);
                dead()
            }
            Some(user) => {
                if let Some(used) = state.live.get_mut(&sid) {
                    *used += 1;
                }
                let object = |name: &str| {
                    let owner = name.split('-').next().unwrap_or_default();
                    format!(r#"{{"object":"{name}","email":"{owner}.lee@corp.test","total":975}}"#)
                };
                let owns =
                    |name: &str| user == "admin" || name.split('-').next() == Some(user.as_str());
                if let Some(name) = path.strip_prefix("/objects/") {
                    if owns(name) {
                        reply(200, object(name))
                    } else {
                        reply(403, "<h1>403 this is not yours</h1>")
                    }
                } else if let Some(name) = path.strip_prefix("/leaky/") {
                    reply(200, object(name))
                } else if let Some(name) = path.strip_prefix("/soft/") {
                    if owns(name) {
                        reply(200, object(name))
                    } else {
                        reply(200, "<h1>Please sign in</h1>")
                    }
                } else {
                    match (method, path) {
                        ("POST", "/api/create") => {
                            state.created += 1;
                            reply(201, "created")
                        }
                        (_, "/api/echo") => reply(200, seen.raw.clone()),
                        ("POST", "/api/refresh") => {
                            accounts.refreshed += 1;
                            let n = accounts.refreshed;
                            let token = format!("NewAccess{n}Qq7Lm2");
                            let cookie = format!("NewCookie{n}Zt4Rw9");
                            state.issued.extend([token.clone(), cookie.clone()]);
                            (
                                200,
                                vec![
                                    ("content-type", "application/json".to_string()),
                                    ("set-cookie", format!("rt={cookie}; Path=/")),
                                ],
                                format!(r#"{{"access_token":"{token}"}}"#),
                            )
                        }
                        _ => reply(200, format!("<p>page {path}</p>")),
                    }
                }
            }
        },
    };
    if let Some((doomed, times)) = accounts.dies_after.as_mut()
        && doomed == path
        && *times > 0
        && user.is_some()
    {
        *times -= 1;
        state.live.remove(&sid);
    }
    Some(answer)
}
