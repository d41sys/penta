//! Dockerfile rules. A file is read into instructions (with `\` continuations joined and the
//! lines each covers) grouped in build stages; the rules look at the stage that ships (the last
//! one) for run-time settings and at every stage for build-time ones.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use super::{Sink, is_secret_name};

struct Instruction {
    keyword: String,
    args: String,
    start: u32,
    end: u32,
}

struct Stage {
    start: u32,
    name: String,
    index: usize,
    instructions: Vec<Instruction>,
}

fn parse(text: &str) -> Vec<Stage> {
    let mut stages: Vec<Stage> = Vec::new();
    let mut pending: Option<(String, u32)> = None;
    let mut escape = '\\';
    for (i, raw) in text.lines().enumerate() {
        let line_no = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let trimmed = raw.trim();
        if pending.is_none() {
            if let Some(directive) = trimmed.strip_prefix('#') {
                if let Some(v) = directive.trim().strip_prefix("escape=") {
                    escape = v.trim().chars().next().unwrap_or('\\');
                }
                continue;
            }
            if trimmed.is_empty() {
                continue;
            }
        } else if trimmed.starts_with('#') {
            // A comment line inside a continued instruction is dropped.
            continue;
        }
        let (mut joined, start) = pending.take().unwrap_or((String::new(), line_no));
        let continued = trimmed.ends_with(escape);
        let body = trimmed.strip_suffix(escape).unwrap_or(trimmed).trim_end();
        if !joined.is_empty() && !body.is_empty() {
            joined.push(' ');
        }
        joined.push_str(body);
        if continued {
            pending = Some((joined, start));
            continue;
        }
        finish(&mut stages, &joined, start, line_no);
    }
    if let Some((joined, start)) = pending {
        let end = u32::try_from(text.lines().count()).unwrap_or(start);
        finish(&mut stages, &joined, start, end);
    }
    stages
}

fn finish(stages: &mut Vec<Stage>, joined: &str, start: u32, end: u32) {
    let (keyword, args) = joined
        .split_once(char::is_whitespace)
        .map_or((joined, ""), |(k, a)| (k, a.trim()));
    let keyword = keyword.to_ascii_uppercase();
    if keyword == "FROM" {
        let name = args
            .to_ascii_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|w| w[0] == "as")
            .map_or(String::new(), |w| w[1].to_string());
        let index = stages.len();
        stages.push(Stage {
            start,
            name,
            index,
            instructions: Vec::new(),
        });
    }
    let instruction = Instruction {
        keyword,
        args: args.to_string(),
        start,
        end,
    };
    match stages.last_mut() {
        Some(stage) => stage.instructions.push(instruction),
        // Instructions before the first FROM (ARG) belong to no stage.
        None => stages.push(Stage {
            start,
            name: String::new(),
            index: 0,
            instructions: vec![instruction],
        }),
    }
}

static PIPE_TO_SHELL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b").ok());
static CHMOD_WORLD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bchmod\s+(-[A-Za-z]+\s+)*(0?777|a\+rwx|ugo\+rwx|o\+w)\b").ok());
static NO_VERIFY: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(\bcurl\b[^|;&]*\s(-[A-Za-z]*k[A-Za-z]*|--insecure)\b|--no-check-certificate|--trusted-host|strict-ssl\s+false|GIT_SSL_NO_VERIFY|NODE_TLS_REJECT_UNAUTHORIZED=0|PYTHONHTTPSVERIFY=0)",
    )
    .ok()
});
static SUDO: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(^|[\s;&|(])sudo\s").ok());

fn is_match(re: &LazyLock<Option<Regex>>, s: &str) -> bool {
    re.as_ref().is_some_and(|r| r.is_match(s))
}

/// The image of a `FROM` argument: its flags and `AS` clause removed.
fn from_image(args: &str) -> &str {
    args.split_whitespace()
        .find(|w| !w.starts_with("--"))
        .unwrap_or("")
}

fn unpinned(image: &str, aliases: &BTreeSet<String>) -> Option<&'static str> {
    if image.is_empty()
        || image.eq_ignore_ascii_case("scratch")
        || image.contains('$')
        || aliases.contains(&image.to_ascii_lowercase())
        || image.contains("@sha256:")
    {
        return None;
    }
    // The tag is after the last `:` that comes after the last `/` (a registry may have a port).
    let name = image.rsplit('/').next().unwrap_or(image);
    match name.split_once(':') {
        None => Some("has no tag"),
        Some((_, "latest")) => Some("uses the `latest` tag"),
        Some(_) => None,
    }
}

/// `KEY=value KEY2=value2` and the legacy `KEY value` of `ENV`, and `KEY=value` of `ARG`.
fn assignments(args: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if args.contains('=') {
        for tok in args.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                out.push((k.to_string(), v.trim_matches(['"', '\'']).to_string()));
            }
        }
    } else if let Some((k, v)) = args.split_once(char::is_whitespace) {
        out.push((
            k.to_string(),
            v.trim().trim_matches(['"', '\'']).to_string(),
        ));
    }
    out
}

pub(super) fn check(sink: &mut Sink<'_>, text: &str) {
    let stages = parse(text);
    let aliases: BTreeSet<String> = stages
        .iter()
        .filter(|s| !s.name.is_empty())
        .map(|s| s.name.clone())
        .collect();
    let last_from = stages
        .iter()
        .rev()
        .find(|s| s.instructions.first().is_some_and(|i| i.keyword == "FROM"));
    for stage in &stages {
        let label = if stage.name.is_empty() {
            format!("stage {}", stage.index)
        } else {
            format!("stage {} ({})", stage.index, stage.name)
        };
        for ins in &stage.instructions {
            let span = (ins.start, ins.end);
            match ins.keyword.as_str() {
                "FROM" => {
                    let image = from_image(&ins.args);
                    if let Some(why) = unpinned(image, &aliases) {
                        sink.push(
                            "IAC-DOCKER-001",
                            &label,
                            span,
                            stage.start,
                            format!("Base image `{image}` {why}."),
                            None,
                        );
                    }
                }
                "ADD" => {
                    let sources: Vec<&str> = ins
                        .args
                        .split_whitespace()
                        .filter(|w| !w.starts_with("--"))
                        .collect();
                    let sources = sources
                        .get(..sources.len().saturating_sub(1))
                        .unwrap_or(&[]);
                    if sources
                        .iter()
                        .any(|s| s.starts_with("http://") || s.starts_with("https://"))
                    {
                        sink.push(
                            "IAC-DOCKER-003",
                            &label,
                            span,
                            stage.start,
                            "ADD fetches a remote URL at build time, with no integrity check.",
                            None,
                        );
                    } else if !sources.iter().any(|s| {
                        let s = s.to_ascii_lowercase();
                        s.ends_with(".tar")
                            || s.ends_with(".tar.gz")
                            || s.ends_with(".tgz")
                            || s.ends_with(".tar.bz2")
                            || s.ends_with(".tar.xz")
                    }) {
                        sink.push(
                            "IAC-DOCKER-004",
                            &label,
                            span,
                            stage.start,
                            "ADD copies local files that need no unpacking; use COPY.",
                            None,
                        );
                    }
                }
                "RUN" => check_run(sink, &label, ins, stage.start),
                "ENV" | "ARG" => {
                    for (key, value) in assignments(&ins.args) {
                        if is_secret_name(&key) && !value.is_empty() && !value.starts_with('$') {
                            sink.push(
                                "IAC-DOCKER-007",
                                &label,
                                span,
                                stage.start,
                                format!("`{key}` is set to a literal value in the image."),
                                Some(format!("{} {key}=***", ins.keyword)),
                            );
                        }
                    }
                }
                "EXPOSE"
                    if ins
                        .args
                        .split_whitespace()
                        .any(|p| p.split('/').next().unwrap_or(p) == "22") =>
                {
                    sink.push(
                        "IAC-DOCKER-009",
                        &label,
                        span,
                        stage.start,
                        "Port 22 is exposed.",
                        None,
                    );
                }
                _ => {}
            }
        }
    }
    // Run-time settings are checked on the stage that ships.
    if let Some(stage) = last_from {
        let label = if stage.name.is_empty() {
            format!("stage {}", stage.index)
        } else {
            format!("stage {} ({})", stage.index, stage.name)
        };
        let last_user = stage
            .instructions
            .iter()
            .rev()
            .find(|i| i.keyword == "USER");
        match last_user {
            None => sink.push(
                "IAC-DOCKER-002",
                &label,
                (stage.start, stage.start),
                stage.start,
                "The final stage never sets USER, so the process runs as root.",
                None,
            ),
            Some(u) => {
                let name = u.args.split([':', ' ']).next().unwrap_or("");
                if name == "root" || name == "0" {
                    sink.push(
                        "IAC-DOCKER-002",
                        &label,
                        (u.start, u.end),
                        stage.start,
                        "The final USER is root.",
                        None,
                    );
                }
            }
        }
        let has_health = stage
            .instructions
            .iter()
            .any(|i| i.keyword == "HEALTHCHECK" && !i.args.trim().eq_ignore_ascii_case("NONE"));
        if !has_health {
            sink.push(
                "IAC-DOCKER-006",
                &label,
                (stage.start, stage.start),
                stage.start,
                "The final stage defines no HEALTHCHECK.",
                None,
            );
        }
    }
}

fn check_run(sink: &mut Sink<'_>, label: &str, ins: &Instruction, scope: u32) {
    let span = (ins.start, ins.end);
    let cmd = &ins.args;
    if is_match(&PIPE_TO_SHELL, cmd) {
        sink.push(
            "IAC-DOCKER-005",
            label,
            span,
            scope,
            "A download is piped straight into a shell.",
            None,
        );
    }
    if is_match(&CHMOD_WORLD, cmd) {
        sink.push(
            "IAC-DOCKER-008",
            label,
            span,
            scope,
            "chmod makes files writable by everyone.",
            None,
        );
    }
    if is_match(&SUDO, cmd) {
        sink.push(
            "IAC-DOCKER-010",
            label,
            span,
            scope,
            "RUN calls sudo.",
            None,
        );
    }
    if is_match(&NO_VERIFY, cmd) {
        sink.push(
            "IAC-DOCKER-012",
            label,
            span,
            scope,
            "A download or install step skips TLS certificate verification.",
            None,
        );
    }
    if cmd.contains("apt-get install") || cmd.contains("apt install") {
        if !cmd.contains("/var/lib/apt/lists") {
            sink.push(
                "IAC-DOCKER-011",
                label,
                span,
                scope,
                "apt package lists are left in the layer.",
                None,
            );
        }
    } else if cmd.contains("apk add")
        && !cmd.contains("--no-cache")
        && !cmd.contains("/var/cache/apk")
    {
        sink.push(
            "IAC-DOCKER-011",
            label,
            span,
            scope,
            "apk caches the package index in the layer; add --no-cache.",
            None,
        );
    }
}
