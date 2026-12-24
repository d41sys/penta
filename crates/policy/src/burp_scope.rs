//! Burp Suite target scope (the `target.scope` object of a project or user options JSON file)
//! read as advanced scope rules.
//!
//! A translation is never wider than what Burp had: an include that cannot be said exactly is
//! left out or narrowed, an exclude refuses at least what Burp's does, and when an exclude cannot
//! be said at all no include is taken. Nothing here changes a scope: the rules are for the
//! operator to confirm.
//!
//! Burp finds a regex anywhere in its part of the URL and reads `file` as the path with its
//! query. Penta matches the whole host and the path from its start, without the query.

use regex::Regex;
use serde::Deserialize;

use crate::scope::{RulePath, RuleTarget, ScopeProtocol, ScopeRule, ScopeRuleKind, ScopeRuleSpec};

/// Largest options file read.
pub const MAX_BURP_SCOPE_BYTES: u64 = 8 * 1024 * 1024;
/// Most rules taken from one file.
const MAX_BURP_SCOPE_RULES: usize = 1_000;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BurpScopeError {
    #[error("not a Burp options file with a target scope: {0}")]
    Format(String),
    #[error("the scope has more than {MAX_BURP_SCOPE_RULES} entries")]
    TooManyRules,
}

/// The rules a Burp scope stands for, and what of it was left out or changed.
#[derive(Debug, Clone, Default)]
pub struct BurpScope {
    /// Which rules block every host, to be read before `rules`.
    pub warnings: Vec<String>,
    pub rules: Vec<ScopeRule>,
    pub notes: Vec<String>,
}

#[derive(Deserialize)]
struct Options {
    target: Target,
}

#[derive(Deserialize)]
struct Target {
    scope: Scope,
}

#[derive(Deserialize)]
struct Scope {
    #[serde(default)]
    include: Vec<Entry>,
    #[serde(default)]
    exclude: Vec<Entry>,
}

/// One scope line: a URL `prefix` (simple mode), or regexes (advanced mode).
#[derive(Deserialize)]
struct Entry {
    #[serde(default)]
    enabled: bool,
    prefix: Option<String>,
    #[serde(default)]
    include_subdomains: bool,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: String,
    #[serde(default)]
    file: String,
}

/// Read the target scope of a Burp options file.
pub fn parse_burp_scope(json: &str) -> Result<BurpScope, BurpScopeError> {
    let options: Options = serde_json::from_str(json.trim_start_matches('\u{feff}'))
        .map_err(|e| BurpScopeError::Format(e.to_string()))?;
    let scope = options.target.scope;
    if scope.include.len() + scope.exclude.len() > MAX_BURP_SCOPE_RULES {
        return Err(BurpScopeError::TooManyRules);
    }
    let mut out = BurpScope::default();
    let mut lost_exclude = false;
    for (kind, entries) in [
        (ScopeRuleKind::Exclude, scope.exclude),
        (ScopeRuleKind::Include, scope.include),
    ] {
        for (i, entry) in entries.into_iter().enumerate() {
            let exclude = kind == ScopeRuleKind::Exclude;
            let name = format!("{} {}", if exclude { "exclude" } else { "include" }, i + 1);
            if !exclude && lost_exclude {
                out.notes.push(format!(
                    "{name} left out: an exclude could not be imported, so no include is"
                ));
                continue;
            }
            let enabled = entry.enabled;
            let rule = translate(kind, entry, &name, &mut out.notes).and_then(|spec| {
                ScopeRule::try_from(spec).map_err(|e| format!("{name} left out: {e}"))
            });
            match rule {
                Ok(rule) => {
                    if let Some(limit) = blocks_every_host(&rule) {
                        out.warnings.push(format!(
                            "{name} covers every host and path: it blocks every host{limit}"
                        ));
                    }
                    out.rules.push(rule);
                }
                Err(why) => {
                    out.notes.push(why);
                    lost_exclude |= exclude && enabled;
                }
            }
        }
    }
    Ok(out)
}

fn translate(
    kind: ScopeRuleKind,
    entry: Entry,
    name: &str,
    notes: &mut Vec<String>,
) -> Result<ScopeRuleSpec, String> {
    let exclude = kind == ScopeRuleKind::Exclude;
    let mut spec = ScopeRuleSpec {
        kind,
        enabled: entry.enabled,
        protocol: ScopeProtocol::Any,
        host: String::new(),
        host_regex: false,
        port: None,
        path: String::new(),
    };
    if let Some(prefix) = entry.prefix {
        return from_prefix(spec, &prefix, entry.include_subdomains, name, notes);
    }
    spec.protocol = match entry.protocol.to_ascii_lowercase().as_str() {
        "" | "any" => ScopeProtocol::Any,
        "http" => ScopeProtocol::Http,
        "https" => ScopeProtocol::Https,
        other if exclude => {
            notes.push(format!(
                "{name}: protocol '{other}' excluded for any protocol"
            ));
            ScopeProtocol::Any
        }
        other => return Err(format!("{name} left out: unknown protocol '{other}'")),
    };

    let host = entry.host.trim();
    // Burp also takes IP ranges here ("10.1.1.1/24", "10.1.1-20.1-127").
    let range = host.contains('/')
        || (host.contains('-')
            && host
                .bytes()
                .all(|b| b.is_ascii_digit() || b"-.".contains(&b)));
    if range {
        return Err(format!(
            "{name} left out: IP range '{host}' is not supported"
        ));
    }
    if host.is_empty() && !exclude {
        return Err(format!(
            "{name} left out: it names no host, so it covers every host"
        ));
    }
    spec.host_regex = true;
    spec.host = if host.is_empty() {
        ".*".to_string()
    } else {
        // Checked alone: inside a rule's group, "a)|(b" would be a different pattern.
        check_regex(host, "host", name)?;
        if !exclude {
            host.to_string()
        } else if host.is_ascii() {
            // Found anywhere in the host, whatever anchors and alternatives it has.
            format!(".*(?:{host}).*")
        } else {
            return Err(format!(
                "{name} left out: host '{host}' is not ASCII, and Penta matches punycode"
            ));
        }
    };

    let port = entry.port.trim();
    if !port.is_empty() {
        let digits = port.strip_prefix('^').unwrap_or(port);
        let digits = digits.strip_suffix('$').unwrap_or(digits);
        let anchored = port.starts_with('^') && port.ends_with('$');
        let plain = !digits.starts_with(['0', '+']);
        match digits.parse::<u16>() {
            // An unanchored exclude of "443" also excludes 4430.
            Ok(number) if plain && (anchored || !exclude) => spec.port = Some(number),
            _ if exclude => notes.push(format!("{name}: port '{port}' excluded on every port")),
            _ => return Err(format!("{name} left out: port '{port}' is not one port")),
        }
    }

    let file = entry.file.trim();
    if !file.is_empty() {
        check_regex(file, "file", name)?;
        if exclude {
            if ends_before_query(file) {
                spec.path = format!("(?i){file}");
            } else {
                notes.push(format!(
                    "{name}: file '{file}' can match the query, which rules do not see: \
                     excluded on every path"
                ));
            }
        } else if file.contains("\\?") {
            return Err(format!(
                "{name} left out: file '{file}' matches on the query"
            ));
        } else {
            // A final ".*$" covers any query, so it says nothing.
            let path = file
                .strip_suffix('$')
                .filter(|head| head.ends_with(".*") && !ends_escaped(&head[..head.len() - 2]))
                .unwrap_or(file);
            if has_end_anchor(path) {
                return Err(format!(
                    "{name} left out: file '{file}' ends where the query would begin, and \
                     rules do not see the query"
                ));
            }
            spec.path = path.to_string();
        }
    }
    Ok(spec)
}

/// Whether `rule` is an exclude that refuses every path of every host, found by asking the
/// compiled rule about unlike ones; if so, the protocol and port it is limited to, in words.
fn blocks_every_host(rule: &ScopeRule) -> Option<String> {
    // Names, a single label, punycode, IPv4 and IPv6.
    const HOSTS: [&str; 6] = [
        "a.example",
        "localhost",
        "zz-9.test",
        "xn--bcher-kva.de",
        "192.0.2.7",
        "2001:db8::1",
    ];
    const PATHS: [&str; 3] = ["/", "/q", "/Zz/9_-.~x"];
    let spec = rule.spec();
    let (scheme, default_port, mut limit) = match spec.protocol {
        ScopeProtocol::Any => ("http", 80, String::new()),
        ScopeProtocol::Http => ("http", 80, " over http".to_string()),
        ScopeProtocol::Https => ("https", 443, " over https".to_string()),
    };
    let every = spec.kind == ScopeRuleKind::Exclude
        && HOSTS.iter().all(|&host| {
            PATHS.iter().all(|&path| {
                rule.matches(&RuleTarget {
                    scheme: Some(scheme),
                    host,
                    port: Some(spec.port.unwrap_or(default_port)),
                    path: Some(&RulePath::plain(path)),
                })
            })
        });
    if let Some(port) = spec.port {
        limit.push_str(&format!(" on port {port}"));
    }
    every.then_some(limit)
}

fn check_regex(pattern: &str, part: &str, name: &str) -> Result<(), String> {
    Regex::new(pattern)
        .map(drop)
        .map_err(|e| format!("{name} left out: invalid {part} regex: {e}"))
}

/// Whether every match of `file` on a path and query has a match on the path alone: each
/// alternative is `^` and literal path text, with at most `.*` and `$` after it.
fn ends_before_query(file: &str) -> bool {
    file.split('|').all(|branch| {
        let Some(rest) = branch.strip_prefix('^') else {
            return false;
        };
        let rest = rest.strip_suffix('$').unwrap_or(rest);
        let mut chars = rest.strip_suffix(".*").unwrap_or(rest).chars();
        while let Some(c) = chars.next() {
            let literal = match c {
                '\\' => matches!(chars.next(), Some('.' | '-' | '/' | '_' | '~')),
                c => c.is_ascii_alphanumeric() || "/_-~%=&,;:@!'".contains(c),
            };
            if !literal {
                return false;
            }
        }
        true
    })
}

/// Whether a character after `head` would be escaped.
fn ends_escaped(head: &str) -> bool {
    head.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1
}

/// Whether the pattern asserts the end of the text (`$` or `\z`).
fn has_end_anchor(pattern: &str) -> bool {
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '$' => return true,
            '\\' if chars.next() == Some('z') => return true,
            _ => {}
        }
    }
    false
}

/// A simple-mode URL prefix.
fn from_prefix(
    mut spec: ScopeRuleSpec,
    prefix: &str,
    include_subdomains: bool,
    name: &str,
    notes: &mut Vec<String>,
) -> Result<ScopeRuleSpec, String> {
    let exclude = spec.kind == ScopeRuleKind::Exclude;
    let prefix = prefix.trim();
    let (scheme, rest) = match prefix.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
        None => (None, prefix),
    };
    let default_port = match scheme.as_deref() {
        Some("http") => {
            spec.protocol = ScopeProtocol::Http;
            Some(80)
        }
        Some("https") => {
            spec.protocol = ScopeProtocol::Https;
            Some(443)
        }
        None => None,
        Some(other) => return Err(format!("{name} left out: unknown scheme '{other}'")),
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if authority.contains(['@', '*']) {
        return Err(format!(
            "{name} left out: '{prefix}' is not a plain URL prefix"
        ));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (
            host,
            Some(
                port.parse::<u16>()
                    .map_err(|_| format!("{name} left out: '{prefix}' has a bad port"))?,
            ),
        ),
        _ => (authority, None),
    };
    // A prefix without a port means the scheme's own port; an exclude stays on every port.
    spec.port = port.or(if exclude { None } else { default_port });
    // An exclude's host is written as the URL it must refuse will be: punycode, short IPv6.
    let host = if exclude {
        url::Host::parse(host)
            .map_err(|e| format!("{name} left out: '{prefix}' has a bad host: {e}"))?
            .to_string()
    } else {
        host.to_string()
    };
    // An IPv6 address has no subdomains.
    spec.host = if include_subdomains && !host.is_empty() && !host.starts_with('[') {
        format!("*.{host}")
    } else {
        host
    };
    if path.len() > 1 {
        if !exclude {
            if path.contains(['?', '#']) {
                return Err(format!("{name} left out: '{prefix}' matches on the query"));
            }
            spec.path = regex::escape(path);
        } else if is_sent_as_written(path) {
            spec.path = format!("(?i){}", regex::escape(path));
        } else {
            notes.push(format!(
                "{name}: the path of '{prefix}' is not one Penta can match: excluded on every path"
            ));
        }
    }
    Ok(spec)
}

/// Whether a URL keeps this path as it is, so a rule can match it: no query or fragment, nothing
/// that is percent-encoded on the way and no dot segment.
fn is_sent_as_written(path: &str) -> bool {
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/_.~%-=&,;:@!'$()*+".contains(&b))
        && !path.split('/').any(|seg| seg == "." || seg == "..")
}
