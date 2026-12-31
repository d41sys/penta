//! Session handling rules: ordered, workspace-persisted rules that keep replayed requests
//! authenticated.
//!
//! A rule applies to the tools it names (scanner, intruder, repeater, sequencer) and to URLs
//! matching its scope regex. Before a send its actions add cookies seen on recorded traffic of
//! the same host and set header or cookie values. Its login macro is the rule's login, which
//! [`crate::SessionRegistry`] runs and keeps signed in.

use protect::WrittenHandles;
use std::collections::{BTreeMap, BTreeSet};

use domain::{HeaderList, SessionCookieRecord, WorkspaceStore};
use hyper::header::HeaderValue;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::audit_config::{MAX_AUTH_MACRO_STEPS, TokenExtractor, validate_custom_header_name};
use crate::authz::roles::{ANONYMOUS, fits, parse_binding};
use crate::login::{Slot, drop_unused, keep, login_key, seal_rule};
use crate::replay::{ReplayError, ReplayRequest};
use crate::session::{build_cookie_header_for_url, parse_set_cookie};
use crate::suite::ToolSource;

const REGEX_SIZE_LIMIT: usize = 256 * 1024;

/// Tools a session handling rule can be bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionRuleTool {
    Scanner,
    Intruder,
    Repeater,
    Sequencer,
}

impl SessionRuleTool {
    /// The rule tool a replay source corresponds to; other sources never get session rules.
    #[must_use]
    pub const fn of(source: &ToolSource) -> Option<Self> {
        match source {
            ToolSource::Scanner => Some(Self::Scanner),
            ToolSource::Intruder => Some(Self::Intruder),
            ToolSource::Repeater => Some(Self::Repeater),
            ToolSource::Sequencer => Some(Self::Sequencer),
            _ => None,
        }
    }
}

/// When the session behind a response counts as lost.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCheck {
    /// The session is lost when the response has one of these status codes.
    #[serde(default)]
    pub invalid_statuses: Vec<u16>,
    /// The session is lost when the response body matches this regex (empty: not checked).
    #[serde(default)]
    pub invalid_body_regex: String,
    /// The session is lost when the response redirects to signing in.
    #[serde(default)]
    pub sign_in_redirect: bool,
    /// A page that shows whether the session still works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<CheckPage>,
}

/// A page on a host the login covers, and the text it holds only while signed in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckPage {
    pub url: String,
    #[serde(default)]
    pub holds: String,
}

/// Logins an hour a rule allows unless it says otherwise.
pub const DEFAULT_LOGINS_PER_HOUR: u32 = 10;
/// The most logins an hour a rule may allow.
pub const MAX_LOGINS_PER_HOUR: u32 = 60;

const fn default_logins_per_hour() -> u32 {
    DEFAULT_LOGINS_PER_HOUR
}

/// One request of a login macro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginStep {
    pub method: String,
    /// Absolute `http`/`https` URL.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
    pub extractor: TokenExtractor,
    /// The statuses that accept the step; empty means any below 400.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accept_statuses: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionAction {
    /// Add the latest cookies set by recorded responses from the request's host.
    UseCookieJar,
    SetHeader {
        name: String,
        value: String,
    },
    SetCookie {
        name: String,
        value: String,
    },
    /// The rule's login: `steps` sign in, `check` says when the session is gone.
    LoginMacro {
        steps: Vec<LoginStep>,
        check: SessionCheck,
        /// The identity or role it signs in; one enabled login per account.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        /// Where the session may go, written as a role's hosts are. Required with an account;
        /// empty means the origin that asks and the steps' own.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        hosts: Vec<String>,
        /// Logins an hour at most.
        #[serde(default = "default_logins_per_hour")]
        max_per_hour: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRule {
    pub id: String,
    pub name: String,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    pub tools: Vec<SessionRuleTool>,
    /// Regex matched against the full request URL; empty matches every URL.
    #[serde(default)]
    pub url_scope: String,
    pub actions: Vec<SessionAction>,
}

const fn enabled_by_default() -> bool {
    true
}

pub(crate) fn build_regex(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("invalid regex '{pattern}': {e}"))
}

fn validate_header(name: &str, value: &str) -> Result<(), String> {
    validate_custom_header_name(name).map_err(|e| e.to_string())?;
    HeaderValue::from_str(value)
        .map(|_| ())
        .map_err(|_| format!("header '{name}' has a value that is not allowed in HTTP"))
}

fn validate_cookie_part(part: &str, what: &str) -> Result<(), String> {
    if part.is_empty() && what == "name" {
        return Err("cookie name must not be empty".to_string());
    }
    if part
        .chars()
        .any(|c| c.is_control() || matches!(c, ';' | ',' | ' ' | '"' | '\\'))
        || (what == "name" && part.contains('='))
    {
        return Err(format!(
            "cookie {what} '{part}' contains characters cookies cannot carry"
        ));
    }
    Ok(())
}

impl SessionRule {
    /// Check that the rule can run: names tools and actions, regexes compile, headers and
    /// cookies are well-formed, and login macros have 1..=8 absolute-URL steps and a check.
    pub fn validate(&self) -> Result<(), String> {
        let label = if self.name.trim().is_empty() {
            self.id.as_str()
        } else {
            self.name.as_str()
        };
        let fail = |msg: String| format!("session rule '{label}': {msg}");
        if self.tools.is_empty() {
            return Err(fail("choose at least one tool".to_string()));
        }
        if self.actions.is_empty() {
            return Err(fail("add at least one action".to_string()));
        }
        if !self.url_scope.is_empty() {
            build_regex(&self.url_scope).map_err(fail)?;
        }
        for action in &self.actions {
            match action {
                SessionAction::UseCookieJar => {}
                SessionAction::SetHeader { name, value } => {
                    validate_header(name, value).map_err(fail)?;
                }
                SessionAction::SetCookie { name, value } => {
                    validate_cookie_part(name, "name").map_err(fail)?;
                    validate_cookie_part(value, "value").map_err(fail)?;
                }
                SessionAction::LoginMacro {
                    steps,
                    check,
                    account,
                    hosts,
                    max_per_hour,
                } => {
                    if steps.is_empty() || steps.len() > MAX_AUTH_MACRO_STEPS {
                        return Err(fail(format!(
                            "a login macro needs 1 to {MAX_AUTH_MACRO_STEPS} steps"
                        )));
                    }
                    if check.invalid_statuses.is_empty()
                        && check.invalid_body_regex.is_empty()
                        && !check.sign_in_redirect
                    {
                        return Err(fail(
                            "a login macro needs a session check (status codes, body regex or a \
                             redirect to sign-in)"
                                .to_string(),
                        ));
                    }
                    if !(1..=MAX_LOGINS_PER_HOUR).contains(max_per_hour) {
                        return Err(fail(format!(
                            "logins per hour must be 1 to {MAX_LOGINS_PER_HOUR}"
                        )));
                    }
                    for entry in hosts {
                        parse_binding(entry).map_err(fail)?;
                    }
                    if account.as_ref().is_some_and(|a| a.trim().is_empty()) {
                        return Err(fail("the account name must not be empty".to_string()));
                    }
                    if account
                        .as_ref()
                        .is_some_and(|a| a.trim().eq_ignore_ascii_case(ANONYMOUS))
                    {
                        return Err(fail(format!(
                            "'{ANONYMOUS}' is no login, so no login may sign it in"
                        )));
                    }
                    if account.is_some() && hosts.is_empty() {
                        return Err(fail(
                            "a login for an account needs the hosts it may go to".to_string(),
                        ));
                    }
                    if let Some(page) = &check.page {
                        let url = Url::parse(&page.url)
                            .map_err(|e| fail(format!("check page '{}': {e}", page.url)))?;
                        let covered = if hosts.is_empty() {
                            steps.iter().any(|step| {
                                Url::parse(&step.url).is_ok_and(|s| s.origin() == url.origin())
                            })
                        } else {
                            fits(hosts, &url).is_some()
                        };
                        if !covered {
                            return Err(fail(format!(
                                "the check page '{}' must be on a host the login covers",
                                page.url
                            )));
                        }
                    }
                    if !check.invalid_body_regex.is_empty() {
                        build_regex(&check.invalid_body_regex).map_err(fail)?;
                    }
                    for step in steps {
                        let url = Url::parse(&step.url)
                            .map_err(|e| fail(format!("step URL '{}': {e}", step.url)))?;
                        if !matches!(url.scheme(), "http" | "https") {
                            return Err(fail(format!(
                                "step URL '{}' must use http or https",
                                step.url
                            )));
                        }
                        if step.method.trim().is_empty()
                            || !step.method.bytes().all(|b| b.is_ascii_alphabetic())
                        {
                            return Err(fail(format!("step method '{}' is invalid", step.method)));
                        }
                        for (name, value) in &step.headers {
                            validate_header(name, value).map_err(fail)?;
                        }
                        step.extractor.validate().map_err(|e| fail(e.to_string()))?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn applies_to(&self, tool: SessionRuleTool, url: &str) -> Result<bool, String> {
        if !self.tools.contains(&tool) {
            return Ok(false);
        }
        self.matches(url)
    }

    /// Whether the rule is on and its scope matches `url`.
    pub(crate) fn matches(&self, url: &str) -> Result<bool, String> {
        if !self.enabled {
            return Ok(false);
        }
        Ok(self.url_scope.is_empty() || build_regex(&self.url_scope)?.is_match(url))
    }
}

/// Load the workspace's session rules in order.
pub fn load_session_rules(store: &WorkspaceStore) -> Result<Vec<SessionRule>, String> {
    store
        .session_rules_json()
        .map_err(|e| e.to_string())?
        .iter()
        .map(|json| serde_json::from_str(json).map_err(|e| format!("stored session rule: {e}")))
        .collect()
}

/// Validate and persist `rules`, replacing the stored ones and keeping their order. Secrets
/// typed into login steps are moved beside the workspace first, and a changed login starts
/// with no failures.
pub fn save_session_rules(store: &WorkspaceStore, rules: &[SessionRule]) -> Result<(), String> {
    let mut accounts = BTreeSet::new();
    for rule in rules {
        rule.validate()?;
        if rule.enabled
            && let Some(account) = rule.actions.iter().find_map(|action| match action {
                SessionAction::LoginMacro { account, .. } => account.as_deref(),
                _ => None,
            })
            && !accounts.insert(account.trim().to_lowercase())
        {
            return Err(format!(
                "session rule '{}': another enabled rule already signs in '{account}'",
                rule.name
            ));
        }
    }
    let mut rules = rules.to_vec();
    let sealed: Vec<_> = rules
        .iter_mut()
        .map(|rule| (rule.id.clone(), seal_rule(rule)))
        .filter(|(_, taken)| !taken.is_empty())
        .collect();
    let old = load_session_rules(store).unwrap_or_default();
    keep(store, &sealed)?;
    let json = rules
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    store
        .replace_session_rules_json(&json)
        .map_err(|e| e.to_string())?;
    drop_unused(store, &rules)?;
    let login = |rule: &SessionRule| {
        rule.actions
            .iter()
            .find(|action| matches!(action, SessionAction::LoginMacro { .. }))
            .cloned()
    };
    for rule in &rules {
        let Some(new) = login(rule) else {
            continue;
        };
        let before = old.iter().find(|r| r.id == rule.id).and_then(login);
        if before.as_ref() != Some(&new) || sealed.iter().any(|(id, _)| *id == rule.id) {
            store
                .reset_login(&login_key(rule))
                .map_err(|e| e.to_string())?;
        }
    }
    if !sealed.is_empty() {
        store.empty_log().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Enabled rules bound to `source` whose URL scope matches `url`, in order. Sources that
/// session rules never cover return early without reading the store.
pub fn rules_for(
    store: &WorkspaceStore,
    source: &ToolSource,
    url: &str,
) -> Result<Vec<SessionRule>, ReplayError> {
    let Some(tool) = SessionRuleTool::of(source) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for rule in load_session_rules(store).map_err(ReplayError::Store)? {
        if rule
            .applies_to(tool, url)
            .map_err(|e| ReplayError::Store(format!("session rule '{}': {e}", rule.name)))?
        {
            out.push(rule);
        }
    }
    Ok(out)
}

fn set_header_ci(headers: &mut HeaderList, name: &str, value: &str) {
    headers.remove(name);
    headers.push(name, value);
}

/// Set cookie `name` in the request's `Cookie` header, replacing a cookie of the same name.
pub(crate) fn set_request_cookie(headers: &mut HeaderList, name: &str, value: &str) {
    let existing = headers.get("cookie").unwrap_or_default().to_string();
    let mut pairs: Vec<String> = existing
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.split_once('=').map_or(*p, |(n, _)| n.trim()) != name)
        .map(str::to_string)
        .collect();
    pairs.push(format!("{name}={value}"));
    set_header_ci(headers, "Cookie", &pairs.join("; "));
}

/// Fold raw `Set-Cookie` values (oldest first) into the latest cookie per domain/path/name.
/// A cookie the server expired, that no longer parses or whose value was masked removes earlier
/// values of its name.
fn fold_set_cookies<'a>(
    host: &str,
    raw: impl IntoIterator<Item = &'a str>,
    jar: &mut BTreeMap<String, SessionCookieRecord>,
) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    for value in raw {
        let masked = value
            .split(';')
            .next()
            .is_some_and(|pair| pair.contains("[SESSION:"));
        match parse_set_cookie(host, value, now).filter(|_| !masked) {
            Some(cookie) => {
                jar.insert(cookie.id.clone(), cookie);
            }
            None => {
                if let Some((name, _)) = value.split(';').next().and_then(|p| p.split_once('=')) {
                    let name = name.trim();
                    jar.retain(|_, c| c.name != name);
                }
            }
        }
    }
}

fn cookie_pairs(header: &str) -> impl Iterator<Item = (&str, &str)> {
    header
        .split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(n, v)| (n.trim(), v.trim()))
}

fn apply_cookie_jar(
    store: &WorkspaceStore,
    req: &mut ReplayRequest,
    tested: &[Slot],
) -> Result<(), ReplayError> {
    let Some(host) = Url::parse(&req.url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
    else {
        return Ok(());
    };
    let raw = store
        .recorded_set_cookies_for_host(&host)
        .map_err(|e| ReplayError::Store(e.to_string()))?;
    let mut jar = BTreeMap::new();
    fold_set_cookies(&host, raw.iter().map(String::as_str), &mut jar);
    let cookies: Vec<SessionCookieRecord> = jar.into_values().collect();
    if let Some(header) = build_cookie_header_for_url(&cookies, &req.url) {
        for (name, value) in cookie_pairs(&header) {
            if !cookie_tested(tested, name) {
                set_request_cookie(&mut req.headers, name, value);
            }
        }
    }
    Ok(())
}

fn cookie_tested(tested: &[Slot], cookie: &str) -> bool {
    tested.iter().any(|slot| match slot {
        Slot::Cookie(name) => name == cookie,
        Slot::Header(name) => name.eq_ignore_ascii_case("cookie"),
        Slot::Query(_) | Slot::Body(_) => false,
    })
}

/// Apply the pre-send actions of `rules` to `req`, in rule and action order, leaving what is
/// tested as it is.
pub(crate) fn apply_pre_send(
    store: &WorkspaceStore,
    rules: &[SessionRule],
    req: &mut ReplayRequest,
    tested: &[Slot],
    written: &mut WrittenHandles,
) -> Result<(), ReplayError> {
    for action in rules.iter().flat_map(|r| &r.actions) {
        match action {
            SessionAction::UseCookieJar => apply_cookie_jar(store, req, tested)?,
            SessionAction::SetHeader { name, value } => {
                if !tested
                    .iter()
                    .any(|slot| matches!(slot, Slot::Header(t) if t.eq_ignore_ascii_case(name)))
                {
                    written.add_header(value);
                    set_header_ci(&mut req.headers, name, value);
                }
            }
            SessionAction::SetCookie { name, value } => {
                if !cookie_tested(tested, name) {
                    written.add_header(value);
                    set_request_cookie(&mut req.headers, name, value);
                }
            }
            SessionAction::LoginMacro { .. } => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::LoginUse;
    use crate::replay::{ReplayOptions, ReplayResponse, replay_with_options};
    use domain::TrafficRecord;
    use policy::ScopePolicy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const TOKEN: &str = "fresh-7f3a";

    /// `/login` returns a JSON token and sets `sid=after-login`; `/api` answers 401 unless the
    /// request carries `Authorization: Bearer <TOKEN>`; every other path echoes the request.
    async fn start_app() -> std::io::Result<std::net::SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 16 * 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let (status, extra, body) = match path.as_str() {
                        "/login" => (
                            "200 OK",
                            "Set-Cookie: sid=after-login; Path=/\r\n",
                            format!("{{\"token\":\"{TOKEN}\"}}"),
                        ),
                        "/api" if req.contains(&format!("authorization: bearer {TOKEN}")) => {
                            ("200 OK", "", "welcome back".to_string())
                        }
                        "/api" => ("401 Unauthorized", "", "please log in".to_string()),
                        _ => ("200 OK", "", req.clone()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        Ok(addr)
    }

    fn rule(tools: Vec<SessionRuleTool>, actions: Vec<SessionAction>) -> SessionRule {
        SessionRule {
            id: "r1".to_string(),
            name: "test rule".to_string(),
            enabled: true,
            tools,
            url_scope: String::new(),
            actions,
        }
    }

    async fn send(
        addr: std::net::SocketAddr,
        store: &WorkspaceStore,
        path: &str,
        tool: ToolSource,
    ) -> Result<ReplayResponse, ReplayError> {
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let req = ReplayRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}{path}"),
            headers: HeaderList::new(),
            body: Vec::new(),
        };
        let options = ReplayOptions {
            tool_source: tool,
            login: LoginUse::Rules,
            ..ReplayOptions::default()
        };
        replay_with_options(&req, &policy, store, options).await
    }

    fn record_set_cookie(
        store: &WorkspaceStore,
        host: &str,
        set_cookie: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        store.record_traffic(&TrafficRecord {
            method: "GET".to_string(),
            host: host.to_string(),
            path: "/".to_string(),
            status_code: 200,
            request_headers_json: HeaderList::new().to_json(),
            response_headers_json: set_cookie
                .lines()
                .map(|line| ("set-cookie", line))
                .collect::<HeaderList>()
                .to_json(),
            ..TrafficRecord::default()
        })?;
        Ok(())
    }

    #[tokio::test]
    async fn cookie_jar_adds_the_latest_cookie_for_the_host()
    -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_app().await?;
        let store = WorkspaceStore::open_in_memory()?;
        record_set_cookie(&store, &addr.to_string(), "sid=old; Path=/")?;
        record_set_cookie(&store, "elsewhere.test", "sid=foreign; Path=/")?;
        record_set_cookie(&store, &addr.to_string(), "sid=newest; Path=/\ntheme=dark")?;
        save_session_rules(
            &store,
            &[rule(
                vec![SessionRuleTool::Repeater],
                vec![SessionAction::UseCookieJar],
            )],
        )?;

        let resp = send(addr, &store, "/echo", ToolSource::Repeater).await?;
        let cookie_line = resp
            .body_utf8
            .lines()
            .find(|l| l.starts_with("cookie:"))
            .ok_or("request carried no Cookie header")?;
        assert!(cookie_line.contains("sid=newest"), "{cookie_line}");
        assert!(cookie_line.contains("theme=dark"), "{cookie_line}");
        assert!(!cookie_line.contains("sid=old"), "{cookie_line}");
        assert!(!cookie_line.contains("foreign"), "{cookie_line}");
        Ok(())
    }

    #[tokio::test]
    async fn failed_session_check_runs_the_macro_and_retries_with_the_new_token()
    -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_app().await?;
        let store = WorkspaceStore::open_in_memory()?;
        save_session_rules(
            &store,
            &[rule(
                vec![SessionRuleTool::Scanner],
                vec![SessionAction::LoginMacro {
                    steps: vec![LoginStep {
                        method: "POST".to_string(),
                        url: format!("http://{addr}/login"),
                        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                        body: "{}".to_string(),
                        extractor: TokenExtractor::JsonPointer {
                            pointer: "/token".to_string(),
                            header_name: "Authorization".to_string(),
                            value_prefix: "Bearer ".to_string(),
                        },
                        accept_statuses: Vec::new(),
                    }],
                    check: SessionCheck {
                        invalid_statuses: vec![401],
                        ..SessionCheck::default()
                    },
                    account: None,
                    hosts: Vec::new(),
                    max_per_hour: DEFAULT_LOGINS_PER_HOUR,
                }],
            )],
        )?;

        let resp = send(addr, &store, "/api", ToolSource::Scanner).await?;
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body_utf8, "welcome back");

        let sent = store.list_traffic(10)?;
        let paths: Vec<(&str, u16)> = sent
            .iter()
            .map(|r| (r.path.as_str(), r.status_code))
            .collect();
        assert_eq!(sent.len(), 3, "first try, login, retry: {paths:?}");
        let retry = sent
            .iter()
            .find(|r| r.path == "/api" && r.status_code == 200)
            .ok_or("no successful retry recorded")?;
        let headers = HeaderList::from_json(&retry.request_headers_json)?;
        // The server took the token; History holds the marker in its place.
        assert_eq!(headers.get("Authorization"), Some("[SESSION:test rule]"));
        assert_eq!(headers.get("Cookie"), Some("sid=[SESSION:test rule]"));
        Ok(())
    }

    #[tokio::test]
    async fn a_jar_cookie_naming_a_secret_is_never_sent() -> Result<(), Box<dyn std::error::Error>>
    {
        let addr = start_app().await?;
        let store = WorkspaceStore::open_in_memory()?;
        record_set_cookie(
            &store,
            &addr.to_string(),
            "a={{vault:prod/api/key}}\nb={{secret:password}}\n{{vault:prod/x}}=1\ntheme=dark",
        )?;
        save_session_rules(
            &store,
            &[rule(
                vec![SessionRuleTool::Repeater],
                vec![SessionAction::UseCookieJar],
            )],
        )?;
        // With no vault, a handle left in the request would refuse the send.
        let resp = send(addr, &store, "/echo", ToolSource::Repeater).await?;
        let cookie_line = resp
            .body_utf8
            .lines()
            .find(|l| l.starts_with("cookie:"))
            .ok_or("request carried no Cookie header")?;
        assert_eq!(cookie_line.trim(), "cookie: theme=dark");
        Ok(())
    }

    #[tokio::test]
    async fn rules_apply_only_to_their_tools() -> Result<(), Box<dyn std::error::Error>> {
        let addr = start_app().await?;
        let store = WorkspaceStore::open_in_memory()?;
        save_session_rules(
            &store,
            &[rule(
                vec![SessionRuleTool::Scanner, SessionRuleTool::Intruder],
                vec![SessionAction::SetHeader {
                    name: "X-Session".to_string(),
                    value: "s-42".to_string(),
                }],
            )],
        )?;

        for tool in [
            ToolSource::Repeater,
            ToolSource::Sequencer,
            ToolSource::Proxy,
        ] {
            let resp = send(addr, &store, "/echo", tool.clone()).await?;
            assert!(
                !resp.body_utf8.contains("x-session"),
                "{tool:?} got the header"
            );
        }
        for tool in [ToolSource::Scanner, ToolSource::Intruder] {
            let resp = send(addr, &store, "/echo", tool.clone()).await?;
            assert!(
                resp.body_utf8.contains("x-session: s-42"),
                "{tool:?} lacked the header"
            );
        }
        Ok(())
    }

    #[test]
    fn url_scope_and_disabled_rules_are_respected() {
        let mut r = rule(
            vec![SessionRuleTool::Repeater],
            vec![SessionAction::UseCookieJar],
        );
        r.url_scope = r"^https://app\.test/api/".to_string();
        assert_eq!(
            r.applies_to(SessionRuleTool::Repeater, "https://app.test/api/x"),
            Ok(true)
        );
        assert_eq!(
            r.applies_to(SessionRuleTool::Repeater, "https://app.test/static/x"),
            Ok(false)
        );
        r.enabled = false;
        assert_eq!(
            r.applies_to(SessionRuleTool::Repeater, "https://app.test/api/x"),
            Ok(false)
        );
    }

    #[test]
    fn invalid_rules_are_rejected_before_saving() {
        let bad_header = rule(
            vec![SessionRuleTool::Repeater],
            vec![SessionAction::SetHeader {
                name: "X-Bad".to_string(),
                value: "a\r\nInjected: 1".to_string(),
            }],
        );
        assert!(bad_header.validate().is_err());
        let no_check = rule(
            vec![SessionRuleTool::Repeater],
            vec![SessionAction::LoginMacro {
                steps: vec![LoginStep {
                    method: "GET".to_string(),
                    url: "https://app.test/login".to_string(),
                    headers: Vec::new(),
                    body: String::new(),
                    extractor: TokenExtractor::SetCookieOnly,
                    accept_statuses: Vec::new(),
                }],
                check: SessionCheck::default(),
                account: None,
                hosts: Vec::new(),
                max_per_hour: DEFAULT_LOGINS_PER_HOUR,
            }],
        );
        assert!(no_check.validate().is_err());
        let no_tools = rule(Vec::new(), vec![SessionAction::UseCookieJar]);
        assert!(no_tools.validate().is_err());
    }
}
