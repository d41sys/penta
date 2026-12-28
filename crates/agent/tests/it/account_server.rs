//! A site with accounts that sign in by themselves, for the tests of the agent's and the MCP
//! server's tools (S18, part B2). The test drives it through its fields; every item here is used
//! by both crates.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use domain::WorkspaceStore;
use proxy::session_rules::{SessionRule, save_session_rules};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const PASSWORD: &str = "Agent-Hunter2-Zq9-never-stored";
pub const CAROL: &str = "Bearer carol-stored-token";
/// Stored on alice and dave, whose logins make it no credential of theirs any more.
pub const STALE: &str = "stale-token-Jm4-never-sent";
pub const SIGN_IN_PAGE: &str = "SIGN-IN-PAGE-7f3a please sign in";
pub const SECRETS_FILE: &str = ".penta-vault-logins.json";

#[derive(Default)]
pub struct App {
    /// Session cookie → who it signs in.
    pub sessions: HashMap<String, String>,
    /// Request heads with their bodies, as they came.
    pub seen: Vec<String>,
    /// Every session cookie and token handed out.
    pub issued: Vec<String>,
    /// Users whose password no longer works.
    pub locked_out: HashSet<String>,
    /// A login ends every other session of its user.
    pub single_session: bool,
    /// A request without a session gets a 200 sign-in page instead of a 401. `/me` still says
    /// 401, so only the check page shows that a session is over.
    pub soft: bool,
    /// `/leaky/…` is now its owner's only.
    pub fixed: bool,
    /// The check page answers 500 to everybody.
    pub page_down: bool,
    /// Once each: `(after the answer, path, user)`. When that user's session asks for that
    /// path, the session ends and the password stops working.
    pub ends: Vec<(bool, &'static str, &'static str)>,
    pub created: usize,
    next: usize,
}

impl App {
    /// Every session of `user` is over.
    pub fn end(&mut self, user: &str) {
        self.sessions.retain(|_, held| held != user);
    }

    pub fn lock_out(&mut self, user: &str) {
        self.end(user);
        self.locked_out.insert(user.to_string());
    }

    fn issue(&mut self, kind: &str) -> String {
        self.next += 1;
        let value = format!("{kind}{}x7Qm", self.next);
        self.issued.push(value.clone());
        value
    }

    fn fire(&mut self, after: bool, path: &str, user: Option<&str>) {
        let Some(at) = self
            .ends
            .iter()
            .position(|(a, p, u)| *a == after && *p == path && Some(*u) == user)
        else {
            return;
        };
        let (_, _, user) = self.ends.remove(at);
        self.lock_out(user);
    }
}

pub type Shared = Arc<Mutex<App>>;

pub fn locked(app: &Shared) -> MutexGuard<'_, App> {
    app.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

/// The session cookie a request carried.
pub fn sid(request: &str) -> Option<&str> {
    header(request, "cookie")?
        .split(';')
        .find_map(|pair| pair.trim().strip_prefix("sid="))
}

fn respond(app: &mut App, request: &str) -> (u16, String, String) {
    let mut line = request.split_whitespace();
    let method = line.next().unwrap_or_default();
    let path = line.next().unwrap_or_default();
    let user = if header(request, "authorization") == Some(CAROL) {
        Some("carol".to_string())
    } else {
        sid(request).and_then(|sid| app.sessions.get(sid).cloned())
    };
    let plain = |status: u16, body: &str| (status, String::new(), body.to_string());
    if (method, path) == ("POST", "/login") {
        let body = request.split_once("\r\n\r\n").map_or("", |(_, body)| body);
        let field = |name: &str| {
            url::form_urlencoded::parse(body.as_bytes())
                .find(|(n, _)| n == name)
                .map(|(_, value)| value.into_owned())
        };
        let Some(name) = field("user").filter(|name| {
            field("password").as_deref() == Some(PASSWORD) && !app.locked_out.contains(name)
        }) else {
            return plain(401, "wrong password");
        };
        if app.single_session {
            app.end(&name);
        }
        let (sid, token) = (app.issue("AgentSid"), app.issue("AgentBearer"));
        app.sessions.insert(sid.clone(), name);
        return (
            200,
            format!("Set-Cookie: sid={sid}; Path=/\r\n"),
            format!(r#"{{"token":"{token}"}}"#),
        );
    }
    if path == "/me" && app.page_down {
        return plain(500, "down");
    }
    app.fire(false, path, user.as_deref());
    // The session may just have ended.
    let user = user.filter(|user| user == "carol" || app.sessions.values().any(|u| u == user));
    let Some(user) = user else {
        let status = if app.soft && path != "/me" { 200 } else { 401 };
        return plain(status, SIGN_IN_PAGE);
    };
    let object = |name: &str| {
        let owner = name.split('-').next().unwrap_or_default();
        format!(r#"{{"object":"{name}","email":"{owner}.lee@corp.test","total":975}}"#)
    };
    let answer = if path == "/me" {
        plain(200, &format!("you are signed in as {user}"))
    } else if let Some(name) = path.strip_prefix("/leaky/") {
        if app.fixed && name.split('-').next() != Some(user.as_str()) {
            plain(403, "this is not yours")
        } else {
            plain(200, &object(name))
        }
    } else if path.starts_with("/data/") || path == "/logout" || path.ends_with("/delete") {
        plain(200, &format!("data for {user}"))
    } else if path == "/api/echo" {
        plain(200, request)
    } else if path == "/api/token" {
        let rotated = app.issue("AgentRotated");
        app.sessions.insert(rotated.clone(), user.clone());
        let (access, refresh) = (app.issue("AgentAccess"), app.issue("AgentRefresh"));
        (
            200,
            format!("Set-Cookie: sid={rotated}; Path=/\r\nContent-Type: application/json\r\n"),
            format!(r#"{{"access_token":"{access}","refresh_token":"{refresh}"}}"#),
        )
    } else if path == "/api/kill" {
        app.end(&user);
        plain(401, SIGN_IN_PAGE)
    } else if (method, path) == ("POST", "/items") {
        app.created += 1;
        plain(201, "created")
    } else {
        plain(404, "nothing here")
    };
    app.fire(true, path, Some(&user));
    answer
}

pub async fn serve() -> std::io::Result<(SocketAddr, Shared)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = Shared::default();
    let serving = Arc::clone(&app);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let app = Arc::clone(&serving);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    let Ok(read @ 1..) = socket.read(&mut chunk).await else {
                        return;
                    };
                    request.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&request);
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = header(head, "content-length")
                            .and_then(|n| n.parse::<usize>().ok())
                            .unwrap_or(0);
                        if body.len() >= length {
                            break;
                        }
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let (status, headers, body) = {
                    let mut app = locked(&app);
                    app.seen.push(request.clone());
                    respond(&mut app, &request)
                };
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

/// The login of `account`, which types `user`. Without `page` it has no check page, so the
/// account cannot be used.
pub fn login_rule(
    addr: SocketAddr,
    account: &str,
    user: &str,
    page: bool,
) -> serde_json::Result<SessionRule> {
    let check_page = page.then(
        || json!({ "url": format!("http://{addr}/me"), "holds": format!("signed in as {user}") }),
    );
    serde_json::from_value(json!({
        "id": format!("r-{account}"),
        "name": format!("{account} login"),
        "enabled": true,
        "tools": ["scanner"],
        "url_scope": "",
        "actions": [{
            "kind": "login_macro",
            "steps": [{
                "method": "POST",
                "url": format!("http://{addr}/login"),
                "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
                "body": format!("user={user}&password={PASSWORD}"),
                "extractor": {
                    "kind": "json_pointer",
                    "pointer": "/token",
                    "header_name": "Authorization",
                    "value_prefix": "Bearer "
                }
            }],
            "check": { "invalid_statuses": [401], "page": check_page },
            "account": account,
            "hosts": [format!("http://{addr}")]
        }]
    }))
}

/// Alice and bob sign in by themselves; alice also has a stored header that is no credential and
/// a stored token that no longer counts. Carol has a stored token and no login. Dave has a
/// stored token and a login without a check page.
pub fn seed(store: &WorkspaceStore, addr: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    let hosts = [format!("http://{addr}")];
    let stale = format!("Bearer {STALE}");
    store.set_kv(
        domain::AUTHZ_SETTINGS_KEY,
        &json!({ "config": {
            "identities": [
                { "name": "alice", "headers": { "X-Tenant": "acme-7", "Authorization": stale } },
                { "name": "bob", "headers": {} },
                { "name": "carol", "headers": { "Authorization": CAROL } },
                { "name": "dave", "headers": { "Authorization": stale } },
            ],
            "roleHosts": { "alice": hosts, "bob": hosts, "carol": hosts, "dave": hosts },
        } })
        .to_string(),
        1,
    )?;
    save_session_rules(
        store,
        &[
            login_rule(addr, "alice", "alice", true)?,
            login_rule(addr, "bob", "bob", true)?,
            login_rule(addr, "dave", "dave", false)?,
        ],
    )?;
    Ok(())
}

/// The requests whose first line starts with `start`.
pub fn requests(app: &Shared, start: &str) -> Vec<String> {
    locked(app)
        .seen
        .iter()
        .filter(|request| request.starts_with(start))
        .cloned()
        .collect()
}

pub fn logins_of(app: &Shared, user: &str) -> usize {
    requests(app, "POST /login ")
        .iter()
        .filter(|request| request.contains(&format!("user={user}&")))
        .count()
}

fn files(folder: &Path, out: &mut Vec<(String, Vec<u8>)>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            files(&path, out)?;
        } else if path.file_name().is_none_or(|n| n != SECRETS_FILE) {
            out.push((path.display().to_string(), std::fs::read(path)?));
        }
    }
    Ok(())
}

/// Neither any of `texts` nor any file under `folder` (database, blobs, audit log, transcript)
/// holds the password or a session value. The secrets file is the one place for the password.
pub fn assert_no_secret(app: &Shared, folder: &Path, texts: &[String]) -> std::io::Result<()> {
    let mut secrets = locked(app).issued.clone();
    secrets.push(PASSWORD.to_string());
    let mut kept: Vec<(String, Vec<u8>)> = texts
        .iter()
        .enumerate()
        .map(|(n, text)| (format!("text {n}: {text}"), text.clone().into_bytes()))
        .collect();
    files(folder, &mut kept)?;
    for (place, bytes) in &kept {
        for secret in &secrets {
            assert!(
                !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "{secret} in {place}"
            );
        }
    }
    Ok(())
}
