//! GitHub Actions workflows and composite actions: what someone without write access can make a
//! run do, and what an AI agent in a workflow can be talked into. The checks read the parsed
//! file, so a pattern in a comment or a step's name is not a finding; positions come from a
//! second look at the text, because the YAML reader keeps none.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use serde_yaml_ng::{Mapping, Value};

use super::guard::{Of, keeps_out};
use super::rules::{Span, builtin};
use super::{Analysis, Level, ReviewFinding};

const INJECTION: &str = "penta.ci.expression-injection";
const CHECKOUT: &str = "penta.ci.untrusted-checkout";
const ENV_FILE: &str = "penta.ci.env-injection";
const PERMISSIONS: &str = "penta.ci.broad-permissions";
const UNPINNED: &str = "penta.ci.unpinned-action";
const SECRETS: &str = "penta.ci.secrets-exposed";
const ARTIFACT: &str = "penta.ci.untrusted-artifact";
const ACTOR: &str = "penta.ci.spoofable-actor";
const SELF_HOSTED: &str = "penta.ci.self-hosted-runner";
const AGENT_PROMPT: &str = "penta.ci.agent-untrusted-prompt";
const AGENT_OPEN: &str = "penta.ci.agent-open-to-anyone";
const AGENT_TOOLS: &str = "penta.ci.agent-broad-tools";
const AGENT_LEAK: &str = "penta.ci.agent-leaks-secrets";

/// Events anyone can cause that run with the repository's secrets and its own token. A review or
/// a comment on code does when the pull request comes from the repository itself.
const OUTSIDE_WITH_SECRETS: [&str; 9] = [
    "pull_request_target",
    "workflow_run",
    "issue_comment",
    "issues",
    "discussion",
    "discussion_comment",
    "pull_request_comment",
    "pull_request_review",
    "pull_request_review_comment",
];
/// The ones among them where the code of a pull request is a step away.
const OUTSIDE_CODE: [&str; 3] = ["pull_request_target", "workflow_run", "issue_comment"];
/// The events of a caller that hand the code of a pull request on.
const CALLER_EVENTS: [(&str, Access); 3] = [
    ("pull_request_target", Access::Unknown),
    ("workflow_run", Access::Unknown),
    ("issue_comment", Access::Unknown),
];
/// The event a fork can cause that runs with a read-only token and no secrets.
const OUTSIDE_LIMITED: [&str; 1] = ["pull_request"];

/// Bounds past which a file is not checked: each step is looked for in the lines.
const MAX_LINES: usize = 50_000;
const MAX_JOBS: usize = 500;
const MAX_STEPS: usize = 2_000;
const MAX_ENV: usize = 2_000;
/// The most findings told of one file.
const MAX_TOLD: usize = 500;

/// Actions that start an AI agent.
const AGENT_ACTIONS: [&str; 7] = [
    "anthropics/claude-code-action",
    "anthropics/claude-code-base-action",
    "openai/codex-action",
    "google-github-actions/run-gemini-cli",
    "google-gemini/gemini-cli-action",
    "sst/opencode/github",
    "anomalyco/opencode/github",
];
/// The ones that refuse whoever has no write access, unless told otherwise.
const AGENTS_WITH_A_GATE: [&str; 2] = ["anthropics/claude-code-action", "openai/codex-action"];

fn re(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

static EXPRESSION: LazyLock<Option<Regex>> = LazyLock::new(|| re(r"(?s)\$\{\{(.*?)\}\}"));
/// Text an outsider writes. Numbers, ids, shas and states are not in it.
static UNTRUSTED: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(concat!(
        r"(?i)\bgithub\.(?:head_ref\b|event\.(?:",
        r"(?:issue|discussion|pull_request)\.(?:title|body)\b",
        r"|(?:comment|review|review_comment)\.body\b",
        r"|pull_request\.head\.(?:ref|label|repo\.(?:default_branch|description|homepage))\b",
        r"|pages(?:\.\*|\[\d+\])\.page_name\b",
        r"|(?:head_commit|commits(?:\.\*|\[\d+\]))\.(?:message|author\.(?:name|email)|committer\.(?:name|email))\b",
        r"|workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:name|email))|head_repository\.description)\b",
        r"))|(?i)\btojson\(\s*github(?:\.event(?:\.(?:issue|discussion|pull_request|comment|review|head_commit|commits|workflow_run))?)?\s*\)",
    ))
});
/// Parts of an expression whose result is true or false, or a hash, whatever they compare.
static HARMLESS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(
        r"(?i)\b(?:contains|startswith|endswith|hashfiles)\([^()]*\)|[\w.*\[\]-]+\s*(?:==|!=)\s*(?:'[^']*'|[\w.*\[\]-]+)",
    )
});
static INDEXED: LazyLock<Option<Regex>> = LazyLock::new(|| re(r"\[\s*'([\w-]+)'\s*\]"));
static ENV_REF: LazyLock<Option<Regex>> = LazyLock::new(|| re(r"(?i)\benv\.([A-Za-z_]\w*)"));
static STEP_OUTPUT: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r"(?i)\bsteps\.([\w-]+)\.outputs\.[\w-]+"));
/// Commands that run code or settings found in the folder.
static RUNS_FOLDER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(concat!(
        r"(?m)(?:^|[\s;&|(])(?:",
        r"(?:npm|pnpm|yarn|bun)(?:\s+(?:ci|i|install|run|test|start|exec|build)\b|\s*$)|npx\s|bunx\s",
        r"|pip3?\s+install\b|python3?\s|pytest\b|tox\b|poetry\s|uv\s|pre-commit\s",
        r"|make\b|just\b|cmake\b|ninja\b|cargo\s|go\s+(?:build|test|run|generate|install)\b",
        r"|mvnw?\b|gradlew?\b|sbt\s|bundle\s|rake\b|composer\s|dotnet\s|swift\s+(?:build|test)\b",
        r"|docker\s+(?:build|compose)\b|docker-compose\b|terraform\s|node\s|deno\s|ruby\s|perl\s",
        r"|(?:ba|z)?sh\s+[^-\s]|source\s|\./\S)",
    ))
});
static PINNED: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r"@(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})$"));
static BOT_ACTOR: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r"(?i)github\.(?:actor|triggering_actor)\s*==\s*'[^']*\[bot\]'"));
static AGENT_CLI: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(concat!(
        r"(?m)(?:^|[\s;&|(/])(?:claude\s+(?:[^\n]*\s)?(?:-p|--print|--dangerously-skip-permissions)\b",
        r"|codex\s+(?:[^\n]*\s)?exec\b|gemini\s+(?:[^\n]*\s)?(?:-p|--prompt|--yolo|-y)\b",
        r"|opencode\s+run\b|cursor-agent\s+(?:[^\n]*\s)?(?:-p|--print|-f|--force)\b",
        r"|aider\s+(?:[^\n]*\s)?(?:-m|--message|--yes)\b)",
    ))
});
static REFUSED_TOOLS: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r#"(?i)--?disallowed-?tools?[=\s]+(?:"[^"]*"|'[^']*'|\S+)"#));
static BROAD_TOOLS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(concat!(
        r"--dangerously-skip-permissions|bypassPermissions|--dangerously-bypass-approvals-and-sandbox",
        r"|danger-full-access|--yolo\b|approval-mode[=\s]+yolo",
        r#"|\bBash\((?:\*|(?:git|gh|npm|npx|node|python3?|curl|wget|bash|sh|docker):?\s?\*)\)|\bBash(?:[\s,"'\]]|$)"#,
    ))
});
static ENV_FILES: LazyLock<Option<Regex>> = LazyLock::new(|| re(r"GITHUB_(?:ENV|PATH)\b"));
static ALL_SECRETS: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r"(?i)\btojson\(\s*secrets\s*\)"));

fn hits(re: &Option<Regex>, text: &str) -> bool {
    re.as_ref().is_some_and(|re| re.is_match(text))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Workflow,
    Action,
}

fn kind_of(path: &str) -> Option<FileKind> {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let yaml = name.ends_with(".yml") || name.ends_with(".yaml");
    if yaml && (dir == ".github/workflows" || dir.ends_with("/.github/workflows")) {
        Some(FileKind::Workflow)
    } else if matches!(name, "action.yml" | "action.yaml") {
        Some(FileKind::Action)
    } else {
        None
    }
}

/// Whether the file is a workflow or an action.
pub(super) fn reads(file: &str) -> bool {
    kind_of(file).is_some()
}

/// Whether the file is larger than any written by hand.
fn too_large(root: &Mapping, text: &str) -> bool {
    let (mut jobs, mut steps, mut env) = (0, 0, env_len(root));
    let owners = child(root, "jobs")
        .into_iter()
        .flatten()
        .filter_map(|(_, job)| job.as_mapping())
        .chain(child(root, "runs"));
    for owner in owners {
        jobs += 1;
        env += env_len(owner);
        for step in owner
            .get("steps")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            steps += 1;
            env += step.as_mapping().map_or(0, env_len);
        }
    }
    jobs > MAX_JOBS || steps > MAX_STEPS || env > MAX_ENV || text.lines().nth(MAX_LINES).is_some()
}

fn env_len(map: &Mapping) -> usize {
    child(map, "env").map_or(0, Mapping::len)
}

/// The findings on a workflow or a composite action; none for any other file.
pub(super) fn analyze(file: &str, text: &str) -> Analysis {
    let Some(kind) = kind_of(file) else {
        return (Vec::new(), None);
    };
    let root = match super::yaml::read(text) {
        Some(Value::Mapping(root)) => root,
        Some(_) => return (Vec::new(), None),
        // GitHub may take what this reader does not.
        None => {
            return (
                Vec::new(),
                Some("not valid YAML, or too large, so it was not checked"),
            );
        }
    };
    if too_large(&root, text) {
        return (Vec::new(), Some("has too many lines or steps to check"));
    }
    let mut audit = Audit {
        file,
        lines: text.lines().collect(),
        out: Vec::new(),
    };
    match kind {
        FileKind::Workflow => audit.workflow(&root),
        FileKind::Action => audit.composite(&root),
    }
    let full = audit.full().then_some("has more findings than are told");
    (audit.out, full)
}

/// Lines `from..to` of the file, counted from 0.
#[derive(Clone, Copy)]
struct Range {
    from: usize,
    to: usize,
}

struct Step<'a> {
    map: &'a Mapping,
    at: Range,
    uses: &'a str,
    run: &'a str,
}

impl<'a> Step<'a> {
    fn with(&self) -> Option<&'a Mapping> {
        child(self.map, "with")
    }

    fn input(&self, name: &str) -> String {
        self.with().map(|w| text_of(w, name)).unwrap_or_default()
    }

    fn is_action(&self, name: &str) -> bool {
        self.uses
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(['@', '/']))
    }

    /// The code this step runs: a shell script, or the one given to `github-script`.
    fn script(&self) -> Option<String> {
        if !self.run.is_empty() {
            return Some(self.run.to_string());
        }
        self.is_action("actions/github-script")
            .then(|| self.input("script"))
            .filter(|s| !s.is_empty())
    }

    fn agent(&self) -> Option<&'static str> {
        AGENT_ACTIONS
            .into_iter()
            .find(|a| self.is_action(a))
            .or_else(|| hits(&AGENT_CLI, self.run).then_some("command line"))
    }
}

/// Who can start the workflow, in words for a finding.
struct Triggers {
    names: Vec<String>,
}

impl Triggers {
    fn read(root: &Mapping) -> Self {
        // YAML 1.1 reads a bare `on` as true; this reader keeps the word, others' files may not.
        let on = root.get("on").or_else(|| root.get(Value::Bool(true)));
        let names = match on {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Sequence(s)) => s
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect(),
            Some(Value::Mapping(m)) => m
                .keys()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        };
        Self { names }
    }

    fn first(&self, of: &[&str]) -> Option<&str> {
        self.names
            .iter()
            .map(String::as_str)
            .find(|n| of.contains(n))
    }
}

fn child<'a>(map: &'a Mapping, key: &str) -> Option<&'a Mapping> {
    map.get(key).and_then(Value::as_mapping)
}

fn str_of<'a>(map: &'a Mapping, key: &str) -> &'a str {
    map.get(key).and_then(Value::as_str).unwrap_or("")
}

/// A scalar as text: `true` and `0` are written without quotes in workflows.
fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn text_of(map: &Mapping, key: &str) -> String {
    map.get(key).and_then(scalar).unwrap_or_default()
}

pub(super) fn dotted(expr: &str) -> String {
    INDEXED.as_ref().map_or_else(
        || expr.to_string(),
        |re| re.replace_all(expr, ".$1").into_owned(),
    )
}

/// What outsiders write in `expr`, if its value can carry it.
fn all_untrusted(expr: &str) -> Vec<String> {
    let plain = dotted(expr);
    let plain = HARMLESS
        .as_ref()
        .map_or(plain.clone(), |re| re.replace_all(&plain, "0").into_owned());
    UNTRUSTED.as_ref().map_or_else(Vec::new, |re| {
        re.find_iter(&plain)
            .map(|m| m.as_str().to_string())
            .collect()
    })
}

fn untrusted(expr: &str) -> Option<String> {
    all_untrusted(expr).into_iter().next()
}

fn expressions(text: &str) -> Vec<String> {
    EXPRESSION.as_ref().map_or_else(Vec::new, |re| {
        re.captures_iter(text)
            .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
            .collect()
    })
}

fn first_untrusted(text: &str) -> Option<(String, String)> {
    expressions(text)
        .into_iter()
        .find_map(|e| untrusted(&e).map(|u| (e, u)))
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// The conditions that have to hold before job `id` runs, its own and those of the jobs it needs,
/// and whether one of them names an environment, whose reviewer may have to approve each run.
fn before(jobs: Option<&Mapping>, id: &str) -> (Vec<String>, bool) {
    let (mut conditions, mut reviewed) = (Vec::new(), false);
    let (mut seen, mut next) = (vec![id.to_string()], 0);
    while let Some(id) = seen.get(next).filter(|_| next < 50) {
        next += 1;
        let Some(job) = jobs.and_then(|jobs| child(jobs, id)) else {
            continue;
        };
        let own = text_of(job, "if");
        // These run a job although one it needs was skipped. GitHub reads them in any case.
        let plain: String = own.to_ascii_lowercase().split_whitespace().collect();
        let waits = !["always(", "cancelled(", "failure("]
            .iter()
            .any(|f| plain.contains(f));
        conditions.push(own);
        reviewed |= job.contains_key("environment");
        if !waits {
            continue;
        }
        let needs: Vec<String> = match job.get("needs") {
            Some(Value::Sequence(many)) => many.iter().filter_map(scalar).collect(),
            Some(one) => scalar(one).into_iter().collect(),
            None => Vec::new(),
        };
        for need in needs {
            if !seen.contains(&need) {
                seen.push(need);
            }
        }
    }
    (conditions, reviewed)
}

/// How far a text that an outsider writes gets, and who can write it.
struct Reach {
    level: Level,
    who: String,
}

/// What an event that outsiders cause hands to the run.
#[derive(Clone, Copy)]
enum Access {
    Secrets,
    ReadOnly,
    /// The events are those of a caller, which this file does not show.
    Unknown,
}

/// The events outsiders can start a job through, the most harmful first, and the job's own
/// condition.
struct Outside<'a> {
    events: Vec<(&'a str, Access)>,
    /// The conditions of the job and of the jobs it waits for.
    conditions: Vec<String>,
    of: Of,
}

impl Outside<'_> {
    /// The first event that gets to `step`.
    fn event(&self, step: Option<&Step<'_>>) -> Option<(&str, Access)> {
        let step_if = step.map(|s| text_of(s.map, "if")).unwrap_or_default();
        let all = || self.conditions.iter().chain([&step_if]);
        self.events
            .iter()
            .copied()
            .find(|(event, _)| !all().any(|c| keeps_out(c, event, self.of)))
    }

    fn of(&self, of: Of) -> Self {
        Self {
            events: self.events.clone(),
            conditions: self.conditions.clone(),
            of,
        }
    }

    /// Only the events where the code of a pull request is a step away.
    fn with_code(&self) -> Self {
        let code = |(event, access): &(&str, Access)| match access {
            Access::Secrets => OUTSIDE_CODE.contains(event),
            Access::ReadOnly => false,
            Access::Unknown => true,
        };
        Self {
            events: self.events.iter().copied().filter(code).collect(),
            conditions: self.conditions.clone(),
            of: Of::Code,
        }
    }

    fn reach(&self, step: &Step<'_>) -> Reach {
        let (level, who) = match self.event(Some(step)) {
            Some((event, Access::Secrets)) => (
                Level::Error,
                format!("anyone, through `{event}`, which can run with the repository's secrets"),
            ),
            Some((event, Access::ReadOnly)) => (
                Level::Warning,
                format!("anyone who opens a pull request (`{event}`)"),
            ),
            Some((_, Access::Unknown)) => (Level::Warning, "whoever calls it".to_string()),
            None => (
                Level::Warning,
                "whoever wrote that text, once it is merged or passed in".to_string(),
            ),
        };
        Reach { level, who }
    }
}

struct Audit<'a> {
    file: &'a str,
    lines: Vec<&'a str>,
    out: Vec<ReviewFinding>,
}

impl<'a> Audit<'a> {
    fn full(&self) -> bool {
        self.out.len() >= MAX_TOLD
    }

    fn push(&mut self, rule: &str, level: Level, span: Span, message: String) {
        if self.full() {
            return;
        }
        if let Some(mut f) = builtin(rule, self.file, span, message) {
            f.level = level;
            self.out.push(f);
        }
    }

    /// Where `needle`'s first line is in `range`, or the range's first line.
    fn find(&self, range: Range, needle: &str) -> Span {
        let needle = needle.lines().map(str::trim).find(|l| !l.is_empty());
        let to = range.to.min(self.lines.len());
        if let Some(needle) = needle {
            for (n, line) in self.lines.iter().enumerate().take(to).skip(range.from) {
                if let Some(at) = line.find(needle) {
                    let col = line[..at].chars().count();
                    return Span::on_line(n + 1, col + 1, needle.chars().count());
                }
            }
        }
        let line = self.lines.get(range.from).copied().unwrap_or("");
        Span::on_line(
            range.from + 1,
            line.chars().count() - line.trim_start().chars().count() + 1,
            line.trim().chars().count(),
        )
    }

    /// The lines of the block whose first line is `from`: up to the next line that is not
    /// indented deeper.
    fn block(&self, from: usize) -> Range {
        let depth = self.lines.get(from).map_or(0, |l| indent(l));
        let to = self
            .lines
            .iter()
            .enumerate()
            .skip(from + 1)
            .find(|(_, l)| {
                let t = l.trim_start();
                !t.is_empty() && !t.starts_with('#') && indent(l) <= depth
            })
            .map_or(self.lines.len(), |(n, _)| n);
        Range { from, to }
    }

    /// The block under `key:` in `range`, the first one written there.
    fn key(&self, range: Range, key: &str) -> Option<Range> {
        (range.from..range.to.min(self.lines.len()))
            .find(|n| {
                let t = self.lines[*n].trim_start();
                let t = t.strip_prefix("- ").map_or(t, str::trim_start);
                let t = t.trim_start_matches(['"', '\'']);
                t.strip_prefix(key).is_some_and(|rest| {
                    rest.trim_start_matches(['"', '\''])
                        .trim_start()
                        .starts_with(':')
                })
            })
            .map(|n| self.block(n))
    }

    /// The steps with the lines each is written on. They are in the file's order, so each is
    /// looked for after the one before it.
    fn steps(&self, owner: &'a Mapping, within: Range) -> Vec<Step<'a>> {
        let mut from = self.key(within, "steps").map_or(within.from, |r| r.from);
        let mut out = Vec::new();
        for item in owner
            .get("steps")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            let Some(map) = item.as_mapping() else {
                continue;
            };
            let (uses, run) = (str_of(map, "uses"), str_of(map, "run"));
            let anchor = [uses, run, str_of(map, "name")]
                .into_iter()
                .flat_map(str::lines)
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("");
            let found = (from..within.to.min(self.lines.len()))
                .find(|n| !anchor.is_empty() && self.lines[*n].contains(anchor));
            let at = match found {
                Some(n) => {
                    // The list item the line belongs to starts at the nearest dash at or
                    // above it that is not deeper.
                    let depth = indent(self.lines[n]);
                    let start = (from..=n)
                        .rev()
                        .find(|k| {
                            let l = self.lines[*k];
                            let dash = l.trim_start().starts_with("- ");
                            dash && (*k == n || indent(l) < depth)
                        })
                        .unwrap_or(n);
                    self.block(start)
                }
                None => Range {
                    from,
                    to: within.to,
                },
            };
            if found.is_some() {
                from = at.to.max(at.from + 1);
            }
            out.push(Step { map, at, uses, run });
        }
        out
    }

    fn composite(&mut self, root: &'a Mapping) {
        let Some(runs) = child(root, "runs") else {
            return;
        };
        let all = Range {
            from: 0,
            to: self.lines.len(),
        };
        let steps = self.steps(runs, all);
        let mut seen = Vec::new();
        for step in &steps {
            self.unpinned(step.uses, step.at, &mut seen);
        }
        let outside = Outside {
            events: CALLER_EVENTS.to_vec(),
            conditions: Vec::new(),
            of: Of::Runs,
        };
        let none = HashMap::new();
        self.injection(&steps, &none, &outside);
        self.env_files(&steps, &none, &outside);
        self.checkout(false, &steps, &none, &outside);
    }

    fn workflow(&mut self, root: &'a Mapping) {
        let all = Range {
            from: 0,
            to: self.lines.len(),
        };
        let triggers = Triggers::read(root);
        let secret = triggers.first(&OUTSIDE_WITH_SECRETS).map(str::to_string);
        let among = |of: &'static [&'static str], access| {
            of.iter()
                .filter(|event| triggers.names.iter().any(|n| n == *event))
                .map(move |event| (*event, access))
        };
        let mut events: Vec<(&str, Access)> = among(&OUTSIDE_WITH_SECRETS, Access::Secrets)
            .chain(among(&OUTSIDE_LIMITED, Access::ReadOnly))
            .collect();
        if triggers.names.iter().any(|n| n == "workflow_call") {
            events.extend(CALLER_EVENTS);
        }
        let workflow_env = env_of(root);
        self.permissions(root, all, secret.as_deref());
        if hits(&ALL_SECRETS, &self.lines.join("\n")) {
            let at = (0..self.lines.len())
                .find(|n| hits(&ALL_SECRETS, self.lines[*n]) && !comment(self.lines[*n]))
                .map(|n| Range { from: n, to: n + 1 });
            if let Some(at) = at {
                self.push(
                    SECRETS,
                    Level::Warning,
                    self.find(at, "${{"),
                    "toJSON(secrets) hands every secret of the repository to this step, not only the ones it needs.".into(),
                );
            }
        }
        let mut seen = Vec::new();
        let mut from = self.key(all, "jobs").map_or(all, |r| Range {
            from: r.from + 1,
            to: r.to,
        });
        for (id, job) in child(root, "jobs").into_iter().flatten() {
            let (Some(id), Some(job)) = (id.as_str(), job.as_mapping()) else {
                continue;
            };
            let at = self.key(from, id).unwrap_or(from);
            from.from = at.to.min(from.to);
            let steps = self.steps(job, at);
            let mut env = workflow_env.clone();
            env.extend(env_of(job));

            self.unpinned(str_of(job, "uses"), at, &mut seen);
            for step in &steps {
                self.unpinned(step.uses, step.at, &mut seen);
            }
            let (conditions, reviewed) = before(child(root, "jobs"), id);
            let outside = Outside {
                events: events.clone(),
                conditions,
                of: Of::Runs,
            };
            self.injection(&steps, &env, &outside);
            self.env_files(&steps, &env, &outside);
            self.job_trust(job, at, &outside, secret.as_deref());
            self.checkout(reviewed, &steps, &env, &outside);
            if triggers.names.iter().any(|n| n == "workflow_run") {
                self.artifacts(&steps);
            }
            self.agents(reviewed, &steps, &outside);
        }
    }

    fn permissions(&mut self, root: &Mapping, all: Range, outside: Option<&str>) {
        let jobs = || {
            child(root, "jobs")
                .into_iter()
                .flatten()
                .filter_map(|(_, j)| j.as_mapping())
        };
        let write_all = |m: &Mapping| str_of(m, "permissions") == "write-all";
        if write_all(root) || jobs().any(write_all) {
            self.push(
                PERMISSIONS,
                Level::Warning,
                self.find(all, "write-all"),
                "The run's token may write everything in the repository. Name only the permissions the job needs.".into(),
            );
        }
        let unsaid = !root.contains_key("permissions")
            && jobs().any(|j| !j.contains_key("permissions") && !j.contains_key("uses"));
        if let (Some(trigger), true) = (outside, unsaid) {
            let at = self.key(all, "on").unwrap_or(all);
            self.push(
                PERMISSIONS,
                Level::Warning,
                self.find(at, trigger),
                format!(
                    "`{trigger}` can be caused by anyone and a job names no permissions, so its token has the repository's default, which may be write. Set `permissions:`."
                ),
            );
        }
    }

    fn unpinned(&mut self, uses: &str, at: Range, seen: &mut Vec<String>) {
        let own = uses.is_empty()
            || uses.starts_with("./")
            || uses.starts_with("actions/")
            || uses.starts_with("github/")
            || uses.contains("${{");
        if own || hits(&PINNED, uses) || seen.iter().any(|s| s == uses) {
            return;
        }
        seen.push(uses.to_string());
        self.push(
            UNPINNED,
            Level::Note,
            self.find(at, uses),
            format!(
                "`{uses}` can be moved to other code by whoever controls it, and then runs here with this job's token and secrets. Pin it to a full commit hash or image digest."
            ),
        );
    }

    /// An outsider's text written into code by `${{ }}`, before any quoting applies.
    fn injection(
        &mut self,
        steps: &[Step<'_>],
        outer: &HashMap<String, String>,
        outside: &Outside<'_>,
    ) {
        let mut agents: Vec<&str> = Vec::new();
        for step in steps {
            if self.full() {
                return;
            }
            if let Some(script) = step.script() {
                let own = env_of(step.map);
                let reach = outside.reach(step);
                let mut told: Vec<String> = Vec::new();
                for expr in expressions(&script) {
                    let named = untrusted(&expr).or_else(|| {
                        let name = ENV_REF.as_ref()?.captures(&expr)?.get(1)?.as_str();
                        let (_, u) = first_untrusted(own.get(name).or_else(|| outer.get(name))?)?;
                        Some(format!("{u} (through env.{name})"))
                    });
                    let agent = || {
                        let id = STEP_OUTPUT.as_ref()?.captures(&expr)?.get(1)?.as_str();
                        agents.contains(&id).then(|| id.to_string())
                    };
                    let (level, message) = if let Some(named) = named {
                        (
                            reach.level,
                            format!(
                                "`{named}` is written into this script before it runs, so its text can be a command. It is written by {}. Put it in `env:` and use the variable in quotes.",
                                reach.who
                            ),
                        )
                    } else if let Some(id) = agent() {
                        (
                            Level::Warning,
                            format!(
                                "What the agent in step `{id}` answered is written into this script before it runs, so whoever steers the agent runs a command. Put it in `env:` and use the variable in quotes."
                            ),
                        )
                    } else {
                        continue;
                    };
                    if told.contains(&expr) {
                        continue;
                    }
                    self.push(INJECTION, level, self.find(step.at, expr.trim()), message);
                    told.push(expr);
                }
            }
            if step.agent().is_some() {
                let id = str_of(step.map, "id");
                if !id.is_empty() {
                    agents.push(id);
                }
            }
        }
    }

    /// An outsider's text written to the file that sets variables for every later step.
    fn env_files(
        &mut self,
        steps: &[Step<'_>],
        outer: &HashMap<String, String>,
        outside: &Outside<'_>,
    ) {
        let tainted = |env: &HashMap<String, String>| -> Vec<(String, Vec<String>)> {
            env.iter()
                .map(|(name, value)| {
                    let written = expressions(value)
                        .into_iter()
                        .flat_map(|e| all_untrusted(&e));
                    (name.clone(), written.collect::<Vec<_>>())
                })
                .filter(|(_, written)| !written.is_empty())
                .collect()
        };
        // Git allows no line break in the name of a branch, so as a value it stays one.
        let harmless = |line: &str, name: &str, written: &[String]| {
            written.iter().all(|w| {
                ["ref", "branch", "label"]
                    .iter()
                    .any(|end| w.ends_with(end))
            }) && !uses_variable_as(line, name, |before| {
                // `NAME=` stands before it in the same word.
                let word = before.rsplit(|c: char| c.is_whitespace() || "\"'".contains(c));
                !word.take(1).any(|w| w.contains('='))
            })
        };
        let inherited = tainted(outer);
        for step in steps {
            if self.full() {
                return;
            }
            if !hits(&ENV_FILES, step.run) {
                continue;
            }
            let own = env_of(step.map);
            let level = outside.reach(step).level;
            let mine = tainted(&own);
            for line in step.run.lines().filter(|l| hits(&ENV_FILES, l)) {
                let used = mine
                    .iter()
                    .chain(inherited.iter().filter(|(k, _)| !own.contains_key(k)))
                    .find(|(k, w)| uses_variable(line, k) && !harmless(line, k, w));
                let Some((name, written)) = used else {
                    continue;
                };
                let source = written.join("`, `");
                self.push(
                    ENV_FILE,
                    level,
                    self.find(step.at, line),
                    format!(
                        "`{name}` holds `{source}`, which an outsider writes. It can set any variable for the steps that follow, such as one that makes them run other code."
                    ),
                );
            }
        }
    }

    fn job_trust(&mut self, job: &Mapping, at: Range, outside: &Outside<'_>, secret: Option<&str>) {
        if let Some(trigger) = secret {
            if str_of(job, "secrets") == "inherit" {
                self.push(
                    SECRETS,
                    Level::Warning,
                    self.find(at, "inherit"),
                    format!(
                        "`{trigger}` can be caused by anyone, and the called workflow gets every secret of the repository. Pass only the ones it needs."
                    ),
                );
            }
            let found = BOT_ACTOR.as_ref().and_then(|re| {
                (at.from..at.to.min(self.lines.len()))
                    .filter(|n| !comment(self.lines[*n]))
                    .find_map(|n| re.find(self.lines[n]).map(|m| (n, m.as_str().to_string())))
            });
            if let Some((n, text)) = found {
                self.push(
                    ACTOR,
                    Level::Warning,
                    self.find(Range { from: n, to: n + 1 }, &text),
                    "`github.actor` is who caused this event last, not who wrote the code: someone can make a bot touch their own pull request and pass this test. Compare `github.event.pull_request.user.login` and the head repository instead.".into(),
                );
            }
        }
        let Some((trigger, Access::Secrets | Access::ReadOnly)) = outside.event(None) else {
            return;
        };
        let labels: Vec<String> = match job.get("runs-on") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Sequence(s)) => s.iter().filter_map(scalar).collect(),
            Some(Value::Mapping(m)) => match m.get("labels") {
                Some(Value::Sequence(s)) => s.iter().filter_map(scalar).collect(),
                Some(v) => scalar(v).into_iter().collect(),
                None => Vec::new(),
            },
            _ => Vec::new(),
        };
        if labels.iter().any(|l| l == "self-hosted") {
            self.push(
                SELF_HOSTED,
                Level::Warning,
                self.find(at, "self-hosted"),
                format!(
                    "`{trigger}` lets a fork start a job on your own machine. If the repository is public, a stranger's code can stay on it and reach what it can reach."
                ),
            );
        }
    }

    fn checkout(
        &mut self,
        reviewed: bool,
        steps: &[Step<'_>],
        outer: &HashMap<String, String>,
        outside: &Outside<'_>,
    ) {
        let outside = outside.with_code();
        for (i, step) in steps.iter().enumerate() {
            let Some(anchor) = head_checkout(step, outer) else {
                continue;
            };
            let Some((event, access)) = outside.event(Some(step)) else {
                continue;
            };
            let folder = step.input("path");
            let folder = folder.trim_matches(['.', '/']);
            let runs = steps[i..].iter().find(|s| {
                // Code put in a folder of its own runs when a step goes there.
                let reached = folder.is_empty()
                    || s.run.contains(folder)
                    || str_of(s.map, "working-directory").contains(folder)
                    || s.uses.contains(folder);
                let agent = s.agent().is_some() && folder.is_empty();
                agent || (reached && (s.uses.starts_with("./") || hits(&RUNS_FOLDER, s.run)))
            });
            let Some(runs) = runs else { continue };
            let what = if runs.agent().is_some() {
                "an agent then starts in that folder and may follow its instructions, settings and hooks"
            } else {
                "a later step runs what is in that folder"
            };
            let note = if reviewed {
                " The job names an environment: this is safe only if it asks a reviewer each time."
            } else {
                ""
            };
            let (level, runs_with) = match access {
                Access::Unknown => (
                    Level::Warning,
                    format!("A caller such as `{event}` runs this with the repository's secrets"),
                ),
                _ => (
                    if reviewed {
                        Level::Warning
                    } else {
                        Level::Error
                    },
                    format!("`{event}` runs with the repository's secrets"),
                ),
            };
            let ran = self.find(
                runs.at,
                if runs.run.is_empty() {
                    runs.uses
                } else {
                    runs.run
                },
            );
            self.push(
                CHECKOUT,
                level,
                self.find(step.at, &anchor),
                format!(
                    "{runs_with}, this step fetches the code of a pull request, and {what} (line {}). Anyone who opens a pull request can take the secrets.{note}",
                    ran.line
                ),
            );
        }
    }

    fn artifacts(&mut self, steps: &[Step<'_>]) {
        let Some(i) = steps.iter().position(|s| {
            s.is_action("actions/download-artifact") && !s.input("run-id").is_empty()
                || s.is_action("dawidd6/action-download-artifact")
                || s.run.contains("gh run download")
                || s.script().is_some_and(|c| c.contains("downloadArtifact"))
        }) else {
            return;
        };
        let used = steps[i..].iter().find(|s| {
            hits(&RUNS_FOLDER, s.run)
                || s.run.lines().any(|l| {
                    l.contains("GITHUB_") && (l.contains("$(cat") || l.trim().starts_with("cat "))
                })
        });
        let Some(used) = used else { return };
        let line = self.find(used.at, used.run).line;
        let step = &steps[i];
        let anchor = if step.uses.is_empty() {
            "download"
        } else {
            step.uses
        };
        self.push(
            ARTIFACT,
            Level::Warning,
            self.find(step.at, anchor),
            format!(
                "The run that made this artifact may have been a stranger's pull request, so every file in it is theirs. A later step runs it or reads it into the job's variables (line {line}). Unpack it outside the work folder and check each value."
            ),
        );
    }

    fn agents(&mut self, reviewed: bool, steps: &[Step<'_>], outside: &Outside<'_>) {
        for (i, step) in steps.iter().enumerate() {
            let Some(agent) = step.agent() else { continue };
            let asked = [
                "prompt",
                "direct_prompt",
                "override_prompt",
                "custom_instructions",
                "claude_args",
                "codex-args",
                "system_prompt",
                "append_system_prompt",
            ];
            if let Some((expr, named)) = asked
                .iter()
                .find_map(|field| first_untrusted(&step.input(field)))
            {
                self.push(
                    AGENT_PROMPT,
                    Level::Warning,
                    self.find(step.at, expr.trim()),
                    format!(
                        "`{named}` is part of what the agent is told, so whoever writes it can give the agent orders. Let the agent read it as data, and give it no tool that could do harm."
                    ),
                );
            }
            self.agent_leaks(step);
            let Some((trigger, Access::Secrets)) = outside.events.first() else {
                continue;
            };

            let opened = [
                ("allowed_non_write_users", ""),
                ("allowed_bots", "*"),
                ("allow-users", "*"),
                ("allow-bot-users", "*"),
                ("allow_fork_prs", "true"),
                ("restrict_untrusted_prs", "false"),
            ]
            .into_iter()
            .find(|(field, value)| {
                let set = step.input(field);
                let set = set.trim();
                !set.is_empty() && (value.is_empty() || set == *value)
            });
            let started = outside.of(Of::Start);
            let asks = |c: &String| c.contains("permission");
            let gated = started.event(Some(step)).is_none()
                || outside.conditions.iter().any(asks)
                || asks(&text_of(step.map, "if"))
                || reviewed
                || steps[..i].iter().any(|s| {
                    s.script().is_some_and(|c| {
                        [
                            "author_association",
                            "/permission",
                            "getCollaboratorPermission",
                        ]
                        .iter()
                        .any(|w| c.contains(w))
                    })
                });
            let open = if let Some((field, _)) = opened {
                self.push(
                    AGENT_OPEN,
                    Level::Warning,
                    self.find(step.at, field),
                    format!(
                        "`{field}` lets people or bots without write access start this agent, or has it work on their code, with the job's token and secrets."
                    ),
                );
                true
            } else if !gated && !AGENTS_WITH_A_GATE.contains(&agent) {
                self.push(
                    AGENT_OPEN,
                    Level::Warning,
                    self.find(step.at, if step.uses.is_empty() { step.run } else { step.uses }),
                    format!(
                        "Anyone can cause `{trigger}`, and nothing before this agent checks who did. Test `author_association` or the person's permission first."
                    ),
                );
                true
            } else {
                false
            };

            let rights: String = [
                step.run.to_string(),
                step.input("claude_args"),
                step.input("allowed_tools"),
                step.input("settings"),
                step.input("codex-args"),
                step.input("sandbox"),
            ]
            .join("\n");
            let rights = REFUSED_TOOLS.as_ref().map_or(rights.clone(), |re| {
                re.replace_all(&rights, "").into_owned()
            });
            if let Some(tool) = BROAD_TOOLS.as_ref().and_then(|re| re.find(&rights)) {
                let tool = tool
                    .as_str()
                    .trim_matches(|c: char| c.is_whitespace() || ",\"']".contains(c));
                self.push(
                    AGENT_TOOLS,
                    if open { Level::Error } else { Level::Warning },
                    self.find(step.at, tool),
                    format!(
                        "On `{trigger}` the agent reads text strangers wrote, and `{tool}` lets it run nearly any command. One hidden instruction is enough to use the job's token and secrets. Allow exact commands only."
                    ),
                );
            }
        }
    }

    fn agent_leaks(&mut self, step: &Step<'_>) {
        if step.input("show_full_output") == "true" {
            self.push(
                AGENT_LEAK,
                Level::Warning,
                self.find(step.at, "show_full_output"),
                "Everything the agent reads and every tool result goes to the run's log, which anyone can read in a public repository.".into(),
            );
        }
        let scrub = child(step.map, "env")
            .map(|e| text_of(e, "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"))
            .unwrap_or_default();
        if matches!(scrub.as_str(), "0" | "false") {
            self.push(
                AGENT_LEAK,
                Level::Warning,
                self.find(step.at, "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"),
                "Commands the agent runs can read the model key and the other secrets of this step.".into(),
            );
        }
    }
}

fn comment(line: &str) -> bool {
    line.trim_start().starts_with('#')
}

fn env_of(map: &Mapping) -> HashMap<String, String> {
    child(map, "env")
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.as_str()?.to_string(), scalar(v)?)))
        .collect()
}

/// Whether a shell line expands the variable `name`.
fn uses_variable(line: &str, name: &str) -> bool {
    uses_variable_as(line, name, |_| true)
}

/// [`uses_variable`], where what stands before it on the line is as `place` says.
fn uses_variable_as(line: &str, name: &str, place: impl Fn(&str) -> bool) -> bool {
    line.match_indices(name).any(|(at, _)| {
        let before = &line[..at];
        let before = before.strip_suffix('{').unwrap_or(before);
        let after = line[at + name.len()..].chars().next();
        before.strip_suffix('$').is_some_and(&place)
            && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// What in a step fetches the code of a pull request, if it does.
fn head_checkout(step: &Step<'_>, outer: &HashMap<String, String>) -> Option<String> {
    const HEAD: [&str; 6] = [
        "github.event.pull_request.head.",
        "github.head_ref",
        "refs/pull/",
        "github.event.workflow_run.head_",
        "github.event.pull_request.merge_commit_sha",
        "github.event.workflow_run.pull_requests",
    ];
    let names_head = |text: &str| {
        let text = dotted(text);
        HEAD.iter().any(|h| text.contains(h))
    };
    let own = env_of(step.map);
    let heads: Vec<&String> = own
        .iter()
        .chain(outer.iter().filter(|(k, _)| !own.contains_key(*k)))
        .filter(|(_, v)| names_head(v))
        .map(|(k, _)| k)
        .collect();
    if step.is_action("actions/checkout") {
        let through_env = |v: &str| {
            let name = ENV_REF.as_ref().and_then(|re| re.captures(v)?.get(1));
            name.is_some_and(|name| heads.iter().any(|k| *k == name.as_str()))
        };
        return ["ref", "repository"]
            .iter()
            .map(|f| step.input(f))
            .find(|v| names_head(v) || through_env(v));
    }
    const FETCHES: [&str; 5] = [
        "git fetch",
        "git checkout",
        "git switch",
        "git pull",
        "git clone",
    ];
    step.run
        .lines()
        .find(|l| {
            !comment(l)
                && (l.contains("gh pr checkout")
                    || FETCHES.iter().any(|f| l.contains(f))
                        && (l.contains("pull/")
                            || names_head(l)
                            || heads.iter().any(|k| uses_variable(l, k))))
        })
        .map(|l| l.trim().to_string())
}
