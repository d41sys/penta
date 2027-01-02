//! What one "Always allow" answer covers: one actor of one workspace, one resource and one
//! action on it, for as long as one chat. A request is described the same way, and a saved scope
//! covers it only where both say the same. What cannot be described exactly gets no scope, so it
//! is asked about every time.

use std::borrow::Cow;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::approval_rules::validate_always_allow_prefix;
use crate::effect::OVERRIDE_FIELDS;

/// The request headers a scope may be offered with, `content-type` aside: none of them makes a
/// server take the request for another one. Any other header could, so it leaves no scope.
const ORDINARY_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "authorization",
    "cache-control",
    "cookie",
    "dnt",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-unmodified-since",
    "origin",
    "pragma",
    "priority",
    "range",
    "referer",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "user-agent",
    "x-api-key",
    "x-correlation-id",
    "x-csrf-token",
    "x-request-id",
    "x-requested-with",
    "x-xsrf-token",
];

/// Rounds of escapes undone before a text counts as one that cannot be read.
const MAX_ESCAPE_ROUNDS: usize = 8;

/// How long a saved scope lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifetime {
    /// Until the chat with this number is deleted; no other chat has it.
    Chat(u64),
}

/// Who was granted something, and for how long.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grantee {
    pub workspace_id: String,
    /// Penta's own agent, or the external agent that asked.
    pub actor: String,
    pub lifetime: Lifetime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodClass {
    /// GET, HEAD, OPTIONS.
    Read,
    /// POST, PUT, PATCH.
    Write,
    Delete,
}

impl MethodClass {
    /// The class of `method`; `None` for a method that is none of these.
    #[must_use]
    pub fn of(method: &str) -> Option<Self> {
        match method.to_ascii_uppercase().as_str() {
            "GET" | "HEAD" | "OPTIONS" => Some(Self::Read),
            "POST" | "PUT" | "PATCH" => Some(Self::Write),
            "DELETE" => Some(Self::Delete),
            _ => None,
        }
    }

    const fn words(self) -> &'static str {
        match self {
            Self::Read => "GET, HEAD and OPTIONS",
            Self::Write => "POST, PUT and PATCH",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileAccess {
    Read,
    Write,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReWriteKind {
    Rename,
    Comment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resource {
    /// `scheme://host[:port]`.
    Http(String),
    /// A resolved path inside the chat's folder.
    File(PathBuf),
    /// The first words of a shell command.
    Shell(Vec<String>),
    /// A reverse engineering project, by its id.
    ReProject(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Http {
        /// The tool that sends the request.
        tool: String,
        methods: MethodClass,
        /// The stored credentials it is sent with.
        roles: Vec<String>,
    },
    File(FileAccess),
    Run,
    ReWrite(ReWriteKind),
}

/// The scope of a request, or of the answer that allowed one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalScope {
    who: Grantee,
    resource: Resource,
    action: Action,
}

impl ApprovalScope {
    /// An HTTP request by `tool`. `None` unless all of it is understood: a plain http(s) URL
    /// without user info, a known method, ordinary headers, a body that is empty, JSON or a
    /// form, and neither a query nor a body that names a method override in any reading.
    #[must_use]
    pub fn http<'a>(
        who: Grantee,
        tool: &str,
        method: &str,
        url: &str,
        roles: Vec<String>,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
        body: &[u8],
    ) -> Option<Self> {
        let ordinary = headers
            .into_iter()
            .all(|(name, value)| is_ordinary_header(name, value));
        let url = Url::parse(url).ok()?;
        if !ordinary
            || !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some_and(names_method_override)
            || !is_plain_body(body)
        {
            return None;
        }
        Some(Self {
            who,
            resource: Resource::Http(url.origin().ascii_serialization()),
            action: Action::Http {
                tool: tool.to_string(),
                methods: MethodClass::of(method)?,
                roles,
            },
        })
    }

    /// Reading or writing the file `path` names, relative to `root` or absolute. `None` when it
    /// does not resolve to a place inside `root`. Touches the filesystem.
    #[must_use]
    pub fn file(who: Grantee, root: &Path, path: &str, access: FileAccess) -> Option<Self> {
        Some(Self {
            who,
            resource: Resource::File(confined(root, path)?),
            action: Action::File(access),
        })
    }

    /// A shell command that may be allowed for good: one plain command, not on the
    /// always-allow denylist, whose words are the ones written.
    #[must_use]
    pub fn shell(who: Grantee, command: &str) -> Option<Self> {
        // A variable stands for another word each time.
        if command.contains('$') {
            return None;
        }
        let argv = validate_always_allow_prefix(command).ok()?;
        // The parser looks through some wrappers; a grant must not be shorter than what was
        // shown.
        if shell_words::split(command).ok()? != argv {
            return None;
        }
        Some(Self {
            who,
            resource: Resource::Shell(argv),
            action: Action::Run,
        })
    }

    /// A rename or comment saved in the reverse engineering project `project_id`.
    #[must_use]
    pub fn re_project(who: Grantee, project_id: &str, kind: ReWriteKind) -> Option<Self> {
        (!project_id.is_empty()).then(|| Self {
            who,
            resource: Resource::ReProject(project_id.to_string()),
            action: Action::ReWrite(kind),
        })
    }

    /// Whether this saved scope allows `request`.
    #[must_use]
    pub fn covers(&self, request: &Self) -> bool {
        self.who == request.who
            && self.action == request.action
            && match (&self.resource, &request.resource) {
                (Resource::Shell(prefix), Resource::Shell(argv)) => argv.starts_with(prefix),
                (saved, asked) => saved == asked,
            }
    }
}

/// What the operator is shown an "Always allow" answer covers.
impl fmt::Display for ApprovalScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.resource, &self.action) {
            (
                Resource::Http(origin),
                Action::Http {
                    tool,
                    methods,
                    roles,
                },
            ) => {
                write!(f, "{tool}: {} requests to {origin}, ", methods.words())?;
                if roles.is_empty() {
                    f.write_str("with no stored credential")
                } else {
                    write!(f, "as {}", roles.join(" and "))
                }
            }
            (Resource::File(path), Action::File(access)) => {
                let verb = match access {
                    FileAccess::Read => "reading",
                    FileAccess::Write => "writing",
                };
                write!(f, "{verb} {}", path.display())
            }
            (Resource::Shell(argv), _) => write!(
                f,
                "commands starting with: {}",
                shell_words::join(argv.iter().map(String::as_str))
            ),
            (Resource::ReProject(id), Action::ReWrite(kind)) => {
                let what = match kind {
                    ReWriteKind::Rename => "renames",
                    ReWriteKind::Comment => "comments",
                };
                write!(f, "{what} in the reverse engineering project {id}")
            }
            // The constructors pair each resource with its own action.
            (resource, action) => write!(f, "{action:?} on {resource:?}"),
        }
    }
}

fn is_ordinary_header(name: &str, value: &str) -> bool {
    if value.chars().any(char::is_control) {
        return false;
    }
    if !name.eq_ignore_ascii_case("content-type") {
        return ORDINARY_HEADERS
            .iter()
            .any(|h| name.eq_ignore_ascii_case(h));
    }
    let mut parts = value.split(';').map(|p| p.trim().to_ascii_lowercase());
    let kind = parts.next().unwrap_or_default();
    let known = matches!(
        kind.as_str(),
        "application/json" | "application/x-www-form-urlencoded" | "text/plain"
    ) || (kind.starts_with("application/") && kind.ends_with("+json"));
    // Another charset would have the server read other words than the ones checked.
    known && parts.all(|p| matches!(p.as_str(), "" | "charset=utf-8" | "charset=\"utf-8\""))
}

/// Whether `body` is one whose words are all read: empty, JSON, or a form written without
/// spaces or line breaks (so never multipart), and naming no method override.
fn is_plain_body(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let shaped = serde_json::from_str::<serde_json::Value>(text).is_ok()
        || (!text.starts_with('{') && text.bytes().all(|b| b.is_ascii_graphic()));
    shaped && !names_method_override(text)
}

/// Whether a method override is named anywhere in `text`, however it is written. A name that
/// only ends another word (`payment_method`) is that word, not the override.
fn names_method_override(text: &str) -> bool {
    any_reading(text, &|read| {
        // PHP reads `.`, ` ` and an unclosed `[` in a name as `_`.
        let folded: String = read
            .chars()
            .map(|c| match c {
                '.' | ' ' | '[' => '_',
                c => c.to_ascii_lowercase(),
            })
            .collect();
        OVERRIDE_FIELDS.iter().any(|name| {
            folded.match_indices(name).any(|(at, _)| {
                !read.as_bytes()[..at]
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
            })
        })
    })
}

/// Whether a `{{vault:…}}` handle is named anywhere in the arguments of a call, however it is
/// written. The stored credential behind it is sent in its place, so no grant covers it.
#[must_use]
pub fn holds_vault_handle(arguments: &serde_json::Value) -> bool {
    use serde_json::Value;
    let named =
        |text: &str| any_reading(text, &|read| read.to_ascii_lowercase().contains("{{vault:"));
    match arguments {
        Value::String(text) => named(text),
        Value::Array(items) => items.iter().any(holds_vault_handle),
        Value::Object(map) => map
            .iter()
            .any(|(key, value)| named(key) || holds_vault_handle(value)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Whether `found` holds for any way `text` may be read: as written, with `+`, percent and
/// backslash escapes undone, and with base64 in it decoded. A text escaped deeper than is
/// undone here counts as one that does.
fn any_reading(text: &str, found: &dyn Fn(&str) -> bool) -> bool {
    fn read(text: &str, nesting: u8, found: &dyn Fn(&str) -> bool) -> bool {
        let mut current = Cow::Borrowed(text);
        for _ in 0..MAX_ESCAPE_ROUNDS {
            if found(&current) || (current.contains('+') && found(&current.replace('+', " "))) {
                return true;
            }
            if nesting > 0 && base64_texts(&current).any(|inner| read(&inner, nesting - 1, found)) {
                return true;
            }
            match unescape(&current) {
                Some(next) => current = Cow::Owned(next),
                None => return false,
            }
        }
        true
    }
    read(text, 2, found)
}

/// `text` with one layer of `%XX`, `%uXXXX` and backslash escapes undone; `None` when it has
/// none.
fn unescape(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let hex = |from: usize, len: usize| {
        let digits = bytes.get(from..from + len)?;
        digits.iter().try_fold(0_u32, |sum, d| {
            Some(sum * 16 + char::from(*d).to_digit(16)?)
        })
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut at = 0;
    while at < bytes.len() {
        let next = bytes.get(at + 1).copied();
        let (byte, used) = match (bytes[at], next) {
            (b'%' | b'\\', Some(b'u')) if hex(at + 2, 4).is_some() => {
                let c = hex(at + 2, 4)
                    .and_then(char::from_u32)
                    .unwrap_or('\u{fffd}');
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                changed = true;
                at += 6;
                continue;
            }
            (b'%', _) => match hex(at + 1, 2).and_then(|v| u8::try_from(v).ok()) {
                Some(byte) => (byte, 3),
                None => (b'%', 1),
            },
            (b'\\', Some(b'n' | b'r' | b't' | b'b' | b'f')) => (b'\n', 2),
            (b'\\', Some(escaped)) => (escaped, 2),
            (byte, _) => (byte, 1),
        };
        changed |= used > 1;
        out.push(byte);
        at += used;
    }
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

/// What the base64 runs in `text` decode to, from each of the four places one may start.
fn base64_texts(text: &str) -> impl Iterator<Item = String> + '_ {
    const LENIENT: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "+/-_".contains(c)))
        // Shorter runs cannot hold any of the names looked for.
        .filter(|run| run.len() >= 8)
        .flat_map(|run| {
            let run = run.replace('-', "+").replace('_', "/");
            (0..4).filter_map(move |start| {
                let rest = &run[start..];
                let whole = rest.len() - usize::from(rest.len() % 4 == 1);
                let decoded = LENIENT.decode(&rest[..whole]).ok()?;
                Some(String::from_utf8_lossy(&decoded).into_owned())
            })
        })
}

/// `path` resolved (links followed) inside `root`; a file not yet there resolves through its
/// folder.
fn confined(root: &Path, path: &str) -> Option<PathBuf> {
    let asked = Path::new(path);
    if path.is_empty() || asked.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    let full = root.join(asked);
    let resolved = match full.canonicalize() {
        Ok(found) => found,
        Err(_) if full.symlink_metadata().is_err() => {
            full.parent()?.canonicalize().ok()?.join(full.file_name()?)
        }
        // A link that leads nowhere.
        Err(_) => return None,
    };
    resolved
        .starts_with(root.canonicalize().ok()?)
        .then_some(resolved)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn who(actor: &str, chat: u64) -> Grantee {
        Grantee {
            workspace_id: "ws".into(),
            actor: actor.into(),
            lifetime: Lifetime::Chat(chat),
        }
    }

    fn get(method: &str, url: &str) -> Option<ApprovalScope> {
        ApprovalScope::http(
            who("agent", 1),
            "http_request",
            method,
            url,
            vec![],
            [],
            b"",
        )
    }

    #[test]
    fn an_http_grant_is_one_method_class_on_one_origin() {
        let grant = get("GET", "http://api.example.test/users").unwrap();
        for (method, url) in [
            ("GET", "http://api.example.test/other?id=1"),
            ("head", "http://API.example.test:80/"),
        ] {
            assert!(grant.covers(&get(method, url).unwrap()), "{method} {url}");
        }
        for (method, url) in [
            ("DELETE", "http://api.example.test/users"),
            ("POST", "http://api.example.test/users"),
            ("GET", "http://other.example.test/users"),
            ("GET", "https://api.example.test/users"),
            ("GET", "http://api.example.test:8080/users"),
        ] {
            assert!(!grant.covers(&get(method, url).unwrap()), "{method} {url}");
        }
        assert_eq!(
            grant.to_string(),
            "http_request: GET, HEAD and OPTIONS requests to http://api.example.test, with no \
             stored credential"
        );
    }

    #[test]
    fn a_grant_is_for_its_own_workspace_actor_chat_tool_and_credential() {
        let url = "http://a.test/";
        let grant = get("GET", url).unwrap();
        let mut elsewhere = who("agent", 1);
        elsewhere.workspace_id = "other".into();
        for (who, tool, roles) in [
            (elsewhere, "http_request", vec![]),
            (who("acp:x", 1), "http_request", vec![]),
            (who("agent", 2), "http_request", vec![]),
            (who("agent", 1), "diff_auth_roles", vec![]),
            (who("agent", 1), "http_request", vec!["admin".to_string()]),
        ] {
            let asked = ApprovalScope::http(who, tool, "GET", url, roles, [], b"").unwrap();
            assert!(!grant.covers(&asked), "{asked:?}");
        }
    }

    #[test]
    fn a_request_that_is_not_what_its_url_says_gets_no_scope() {
        for (method, url, header) in [
            ("GET", "http://a.test/?a=1;_method=DELETE", "accept"),
            (
                "GET",
                "http://a.test/?q=x%255Fmethod&%5Bmethod]=DELETE",
                "accept",
            ),
            ("GET", "http://a.test/", "X-Forwarded-For"),
            ("GET", "http://a.test/", "Transfer-Encoding"),
            ("GET", "http://a.test/", "Host"),
            ("GET", "http://a.test/", "Forwarded"),
            ("GET", "http://a.test/", "X-HTTP-Method-Override"),
            ("GET", "http://user:pw@a.test/", "accept"),
            ("GET", "http://a.test/?_method=DELETE", "accept"),
            ("GET", "http://a.test/?_HttpMethod=DELETE", "accept"),
            ("PURGE", "http://a.test/", "accept"),
            ("GET", "file:///etc/passwd", "accept"),
        ] {
            let scope = ApprovalScope::http(
                who("agent", 1),
                "http_request",
                method,
                url,
                vec![],
                [(header, "x")],
                b"",
            );
            assert_eq!(scope, None, "{method} {url} {header}");
        }
        let form = ApprovalScope::http(
            who("agent", 1),
            "http_request",
            "POST",
            "http://a.test/",
            vec![],
            [("Content-Type", "application/x-www-form-urlencoded")],
            b"a=1&_httpmethod=DELETE",
        );
        assert_eq!(form, None);
    }

    #[test]
    fn a_content_type_is_ordinary_only_when_its_body_is_read_as_written() {
        let scope = |value: &str| {
            ApprovalScope::http(
                who("agent", 1),
                "http_request",
                "POST",
                "http://a.test/",
                vec![],
                [("Content-Type", value)],
                b"a=1",
            )
        };
        for ordinary in [
            "application/json",
            "application/problem+json; charset=UTF-8",
            "application/x-www-form-urlencoded",
            "text/plain;charset=utf-8",
        ] {
            assert!(scope(ordinary).is_some(), "{ordinary}");
        }
        for doubtful in [
            "multipart/form-data; boundary=x",
            "application/json; charset=utf-7",
            "text/xml",
            "",
        ] {
            assert_eq!(scope(doubtful), None, "{doubtful}");
        }
    }

    #[test]
    fn a_file_grant_is_one_file_and_one_access_inside_the_folder() {
        let dir = std::env::temp_dir().join(format!("penta-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("work/src")).unwrap();
        std::fs::write(dir.join("work/src/a.rs"), "a").unwrap();
        std::fs::write(dir.join("work/src/b.rs"), "b").unwrap();
        std::fs::write(dir.join("secret"), "s").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("secret"), dir.join("work/link")).unwrap();
        let root = dir.join("work");
        let file = |path: &str, access| ApprovalScope::file(who("agent", 1), &root, path, access);
        let grant = file("src/a.rs", FileAccess::Read).unwrap();
        let absolute = root.join("src/a.rs").display().to_string();
        assert!(grant.covers(&file(&absolute, FileAccess::Read).unwrap()));
        assert!(!grant.covers(&file("src/a.rs", FileAccess::Write).unwrap()));
        assert!(!grant.covers(&file("src/b.rs", FileAccess::Read).unwrap()));
        assert!(!grant.covers(&file("src", FileAccess::Read).unwrap()));
        assert!(file("src/new.rs", FileAccess::Write).is_some());
        // A link that leads nowhere would have a write create its target outside.
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("not-there"), dir.join("work/dangling")).unwrap();
        for outside in [
            "../secret",
            "src/../../secret",
            "link",
            "dangling",
            "/etc/passwd",
            "",
        ] {
            #[cfg(unix)]
            assert_eq!(file(outside, FileAccess::Write), None, "{outside}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_shell_grant_is_the_words_shown_as_a_prefix() {
        let shell = |command: &str| ApprovalScope::shell(who("agent", 1), command);
        let grant = shell("git log --oneline").unwrap();
        assert!(grant.covers(&shell("git log --oneline -5").unwrap()));
        assert!(!grant.covers(&shell("git log").unwrap()));
        assert!(!grant.covers(&shell("git push --oneline").unwrap()));
        assert!(!grant.covers(&shell("/tmp/x/git log --oneline").unwrap()));
        assert_eq!(
            grant.to_string(),
            "commands starting with: git log --oneline"
        );
        for refused in [
            "bash -c ls",
            "rm a",
            "ls | sh",
            "ls; id",
            "ls > out",
            "PATH=. ls",
            "cat $FILE",
            "env git log",
            "time git log",
        ] {
            assert_eq!(shell(refused), None, "{refused}");
        }
    }

    #[test]
    fn a_re_grant_is_one_project_and_one_kind_of_write() {
        let re = |id: &str, kind| ApprovalScope::re_project(who("agent", 1), id, kind);
        let grant = re("aaaa", ReWriteKind::Rename).unwrap();
        assert!(grant.covers(&re("aaaa", ReWriteKind::Rename).unwrap()));
        assert!(!grant.covers(&re("aaaa", ReWriteKind::Comment).unwrap()));
        assert!(!grant.covers(&re("bbbb", ReWriteKind::Rename).unwrap()));
        assert_eq!(re("", ReWriteKind::Rename), None);
    }
}
