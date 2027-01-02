//! Whether the `if:` of a job or a step keeps out what someone without write access starts. Only
//! comparisons that are known to are trusted, each for the event it is asked about: what an
//! event does not carry is empty, and an empty value passes some tests and fails others.

use std::sync::LazyLock;

use regex::Regex;

/// What a condition has to keep out.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Of {
    /// Every run an outsider causes.
    Runs,
    /// Runs that an outsider starts, whatever text or code they then work on.
    Start,
    /// Runs that would take an outsider's code; one that somebody merged is reviewed.
    Code,
}

/// Whether no run of `event` that an outsider causes gets past `cond`.
pub(super) fn keeps_out(cond: &str, event: &str, of: Of) -> bool {
    // Anything around an expression, a line break too, makes the whole a text, and a text is
    // always true.
    let inner = if cond.contains("${{") {
        cond.strip_prefix("${{").and_then(|c| c.strip_suffix("}}"))
    } else {
        Some(cond)
    };
    let Some(cond) = inner.filter(|c| !c.contains("${{") && !c.contains("}}")) else {
        return false;
    };
    let plain: String = super::workflows::dotted(cond)
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    holds(&plain, event, of, 0)
}

fn holds(cond: &str, event: &str, of: Of, depth: usize) -> bool {
    if depth > 20 {
        return false;
    }
    let either = split_outside(cond, "||");
    if either.len() > 1 {
        return either.iter().all(|c| holds(c, event, of, depth + 1));
    }
    let both = split_outside(cond, "&&");
    if both.len() > 1 {
        return both.iter().any(|c| holds(c, event, of, depth + 1));
    }
    match in_brackets(cond) {
        Some(inner) => holds(inner, event, of, depth + 1),
        None => {
            comparison(cond, event, of).unwrap_or(false)
                || of == Of::Code && MERGED.as_ref().is_some_and(|re| re.is_match(cond))
        }
    }
}

/// What is in the brackets when one pair holds all of `cond`.
fn in_brackets(cond: &str) -> Option<&str> {
    let inner = cond.strip_prefix('(')?.strip_suffix(')')?;
    let (mut depth, mut quoted) = (0_i32, false);
    for byte in inner.bytes() {
        match byte {
            b'\'' => quoted = !quoted,
            b'(' if !quoted => depth += 1,
            b')' if !quoted => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return None;
        }
    }
    Some(inner)
}

/// `cond` cut at each `op` that is in no bracket and no quotes.
fn split_outside<'a>(cond: &'a str, op: &str) -> Vec<&'a str> {
    let (mut out, mut from, mut depth, mut quoted) = (Vec::new(), 0, 0_i32, false);
    for (at, byte) in cond.bytes().enumerate() {
        match byte {
            b'\'' => quoted = !quoted,
            _ if quoted => {}
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ if depth == 0 && at >= from && cond.as_bytes()[at..].starts_with(op.as_bytes()) => {
                out.push(&cond[from..at]);
                from = at + op.len();
            }
            _ => {}
        }
    }
    out.push(&cond[from..]);
    out
}

fn re(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

static OWN_CODE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let head = r"github\.event\.(?:pull_request\.head\.repo|workflow_run\.head_repository)";
    let own = r"github\.(?:repository|event\.repository\.full_name)";
    re(&format!(
        r"^(?:{head}\.full_name==(?:{own}|'[^']+')|{own}=={head}\.full_name|{head}\.owner\.login==github\.repository_owner|github\.repository_owner=={head}\.owner\.login)$"
    ))
});
/// Two values of the pull request: where there is none, both are empty, and so the same.
static OWN_BASE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let [head, base] = ["head", "base"]
        .map(|side| format!(r"github\.event\.pull_request\.{side}\.repo\.full_name"));
    re(&format!(r"^(?:{head}=={base}|{base}=={head})$"))
});
static MERGED: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r"^github\.event\.pull_request\.merged(?:==true)?$"));
static NOT_A_FORK: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let fork = r"github\.event\.(?:pull_request\.head\.repo|workflow_run\.head_repository)\.fork";
    re(&format!(r"^(?:!{fork}|{fork}==false|{fork}!=true)$"))
});
static ROLE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let role = r"(?:owner|member|collaborator)";
    re(&format!(
        r#"^(?:github\.event\.(?P<a>\w+)\.author_association=='{role}'|contains\(fromjson\('\["{role}"(?:,"{role}")*\]'\),github\.event\.(?P<b>\w+)\.author_association\))$"#
    ))
});
/// One name, the owner's, or a list of them, also one kept in the settings, compared with who wrote what the event carries.
static AUTHOR: LazyLock<Option<Regex>> =
    LazyLock::new(|| named(r"event\.(?P<what>\w+)\.user\.login"));
/// The same with who caused the event last.
static SENDER: LazyLock<Option<Regex>> =
    LazyLock::new(|| named(r"(?:actor|triggering_actor|event\.sender\.login)"));

fn named(who: &str) -> Option<Regex> {
    re(&format!(
        r#"^(?:github\.{who}==(?:'[^']+'|github\.repository_owner)|contains\(fromjson\((?:'\[[^']+\]'|vars\.\w+)\),github\.{}\))$"#,
        who.replace("<what>", "<listed>")
    ))
}
static EVENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r"^github\.event_name(==|!=)'([^']*)'$"));
static EVENTS: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r#"^contains\(fromjson\('\[([a-z_",]*)\]'\),github\.event_name\)$"#));
/// Only what nobody from outside causes.
static RUN_EVENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(
        r"^github\.event\.workflow_run\.event=='(?:push|schedule|workflow_dispatch|repository_dispatch|release|create|merge_group)'$",
    )
});

/// What an event carries that has an author, the one who caused it last.
fn carries(event: &str) -> &'static [&'static str] {
    match event {
        "pull_request" | "pull_request_target" => &["pull_request"],
        "pull_request_review" => &["pull_request", "review"],
        "pull_request_review_comment" | "pull_request_comment" => &["pull_request", "comment"],
        "issue_comment" => &["issue", "comment"],
        "discussion_comment" => &["discussion", "comment"],
        "issues" => &["issue"],
        "discussion" => &["discussion"],
        _ => &[],
    }
}

/// Whether one comparison, in lower case and without spaces, is false for every run of `event`
/// that an outsider causes; `None` when it is not one of those known.
fn comparison(c: &str, event: &str, of: Of) -> Option<bool> {
    let matches = |re: &Option<Regex>| re.as_ref().is_some_and(|re| re.is_match(c));
    let find = |re: &'static Option<Regex>| re.as_ref().and_then(|re| re.captures(c));
    // What the event does not carry is empty, and equals no name.
    let theirs = |what: &str| {
        let carried = carries(event);
        carried.last() == Some(&what) || !carried.contains(&what)
    };
    if c == "false" {
        return Some(true);
    }
    if matches(&OWN_CODE) {
        // A stranger can review, or comment on, a pull request of the repository itself.
        return Some(!event.starts_with("pull_request_review"));
    }
    let has_pull_request = matches!(event, "pull_request" | "pull_request_target");
    if matches(&OWN_BASE) {
        return Some(has_pull_request);
    }
    if matches(&NOT_A_FORK) {
        // Where there is no such thing it is empty, and so "no fork".
        return Some(if c.contains("workflow_run") {
            event == "workflow_run"
        } else {
            has_pull_request
        });
    }
    if let Some(found) = find(&ROLE) {
        let what = found.name("a").or_else(|| found.name("b"))?;
        return Some(theirs(what.as_str()));
    }
    // A bot comments on, or touches, what strangers send.
    let bot = c.contains("[bot]");
    if let Some(found) = find(&AUTHOR) {
        let what = found
            .name("what")
            .or_else(|| found.name("listed"))?
            .as_str();
        return Some(theirs(what) && (!bot || what == "pull_request"));
    }
    if matches(&SENDER) {
        // Otherwise only for what a person writes: someone with rights can touch, or label,
        // a stranger's pull request.
        let wrote = event.ends_with("comment") || event.ends_with("review");
        return Some(!bot && (wrote || of == Of::Start));
    }
    if let Some(found) = find(&EVENT) {
        let named = found.get(2)?.as_str() == event;
        return Some(named == (found.get(1)?.as_str() == "!="));
    }
    if let Some(found) = find(&EVENTS) {
        let mut named = found.get(1)?.as_str().split(',');
        return Some(!named.any(|name| name.trim_matches('"') == event));
    }
    matches(&RUN_EVENT).then_some(true)
}
