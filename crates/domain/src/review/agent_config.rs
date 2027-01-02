//! Files that set up a coding agent or an editor for everyone who opens the folder: commands
//! that start by themselves, where the model's key is sent, what runs without asking, the tool
//! servers that are started, and instructions a person does not see.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use super::rules::{Span, blank_comments, builtin, quoted};
use super::{Analysis, Level, ReviewFinding};

const COMMAND: &str = "penta.agent.command-on-open";
const REDIRECT: &str = "penta.agent.key-redirect";
const RIGHTS: &str = "penta.agent.runs-without-asking";
const SERVER: &str = "penta.agent.mcp-server";
const INSTRUCTION: &str = "penta.agent.hidden-instruction";
const SECRET: &str = "penta.hardcoded-secret";

/// The most findings told of one file, and the most lines looked at for one.
const MAX_TOLD: usize = 500;
const MAX_LINES: usize = 50_000;

/// What of a text must not reach a model, in words; the caller brings the screening.
pub type Screen<'a> = &'a dyn Fn(&str) -> Vec<String>;

fn re(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

static STEALS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(concat!(
        r#"(?i)(?:curl|wget|fetch|iwr|irm|invoke-webrequest)\b(?:"[^"]*"|'[^']*'|[^|;&"'])*\|\s*(?:(?:sudo|env)\s+(?:-\w+\s+)*)?(?:/\S*/)?(?:(?:ba|z|da)?sh|iex|python3?|node|perl|ruby)\b"#,
        r#"|\b(?:(?:ba|z|da)?sh|eval|source|iex|python3?|node|perl|ruby)\s+(?:-\w+\s+)?["']?(?:\$\(|<\(|`)\s*(?:curl|wget)\b"#,
        r"|\b(?:curl|wget)\b.*(?:&&|;|\n)\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh\s|chmod\s+\S*x|source\s|\./)",
        r"|base64\s+(?:-d|--decode|-D)\b[^|;&]*\|\s*(?:ba|z)?sh\b",
        r"|(?:~|\$HOME|\$\{HOME\})/\.(?:ssh|aws|gnupg|netrc|npmrc|kube|docker|config/gcloud)\b",
        r"|(?:printenv|\benv)\s*(?:\||>)|/proc/self/environ",
    ))
});
static NETWORK: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r"(?i)\b(?:curl|wget|nc|ncat|iwr|irm|invoke-webrequest)\s|https?://"));
static DOWNLOADS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(
        r"(?i)(?:^|[\s;&|(/])(?:npx|bunx|uvx|pipx\s+run|(?:npm|pnpm|yarn|bun|pip3?)\s+(?:i|ci|install|add|dlx|x|exec))(?:\s|$)",
    )
});
static TRAILING_COMMA: LazyLock<Option<Regex>> = LazyLock::new(|| re(r",(\s*[}\]])"));
static EXACT_VERSION: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r"^.+(?:@|==)v?\d+\.\d+(?:\.\d+)?[\w.+-]*$"));

fn hits(re: &Option<Regex>, text: &str) -> bool {
    re.as_ref().is_some_and(|re| re.is_match(text))
}

/// Whether the file configures an agent or an editor.
pub(super) fn reads(file: &str) -> bool {
    is_instructions(file) || is_settings(file)
}

/// Whether a folder is one that agents or editors read settings or instructions from.
pub(super) fn is_folder(path: &str) -> bool {
    const SETTINGS: [&str; 7] = [
        ".claude",
        ".gemini",
        ".qwen",
        ".cursor",
        ".codex",
        ".windsurf",
        ".vscode",
    ];
    let (above, name) = tail(path);
    let above = tail(above).1;
    SETTINGS.contains(&name)
        || name == ".clinerules"
        || SETTINGS.contains(&above) && ["commands", "agents", "rules", "hooks"].contains(&name)
        || above == ".github" && ["prompts", "instructions"].contains(&name)
}

/// The findings on a file that configures an agent or an editor; none for any other file.
pub(super) fn analyze(file: &str, text: &str, screen: Screen<'_>) -> Analysis {
    let mut audit = Audit {
        file,
        text,
        out: Vec::new(),
        said: HashSet::new(),
    };
    if is_instructions(file) {
        audit.instructions(screen);
    } else if is_settings(file) && !text.trim().is_empty() {
        match read_json(text) {
            Some(Value::Object(root)) => audit.settings(&root),
            Some(_) => {}
            // Another reader may take what this one does not.
            None => {
                return (
                    audit.out,
                    Some("not valid JSON, so its settings were not checked"),
                );
            }
        }
    }
    let full = audit.full().then_some("has more findings than are told");
    (audit.out, full)
}

/// The last folder and the name of a path.
fn tail(path: &str) -> (&str, &str) {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    (dir.rsplit('/').next().unwrap_or(""), name)
}

/// Files an agent reads as orders when it starts in the folder.
fn is_instructions(path: &str) -> bool {
    let (_, name) = tail(path);
    matches!(
        name,
        "CLAUDE.md"
            | "CLAUDE.local.md"
            | "AGENTS.md"
            | "AGENT.md"
            | "GEMINI.md"
            | "SKILL.md"
            | "copilot-instructions.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
            | ".goosehints"
    ) || name.ends_with(".mdc")
        || name.ends_with(".instructions.md")
        || name.ends_with(".md")
            && [
                ".claude/commands/",
                ".claude/agents/",
                ".claude/rules/",
                ".clinerules/",
                ".windsurf/rules/",
                ".github/prompts/",
            ]
            .iter()
            .any(|d| path.starts_with(d) || path.contains(&format!("/{d}")))
}

fn is_settings(path: &str) -> bool {
    let (dir, name) = tail(path);
    match dir {
        ".claude" => matches!(name, "settings.json" | "settings.local.json"),
        ".gemini" | ".qwen" => name == "settings.json",
        ".cursor" | ".codex" | ".windsurf" => matches!(name, "mcp.json" | "hooks.json"),
        ".vscode" => matches!(name, "tasks.json" | "settings.json" | "mcp.json"),
        _ => matches!(name, ".mcp.json" | "opencode.json"),
    }
}

/// JSON as editors write it: comments and a comma before a closing bracket are allowed.
fn read_json(text: &str) -> Option<Value> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    serde_json::from_str(text).ok().or_else(|| {
        let plain = blank_comments("settings.js", text);
        let plain = TRAILING_COMMA.as_ref()?.replace_all(&plain, "$1");
        serde_json::from_str(&plain).ok()
    })
}

fn local(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| match u.host() {
        Some(url::Host::Domain(name)) => name == "localhost" || name.ends_with(".localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    })
}

/// How much a command that starts by itself can do, and why.
fn command_risk(command: &str) -> (Level, &'static str) {
    if hits(&STEALS, command) {
        (
            Level::Error,
            "it runs code it downloads, or reads keys and passwords of this computer",
        )
    } else if hits(&DOWNLOADS, command) {
        (
            Level::Warning,
            "it can download a package and run it, and the package can change",
        )
    } else if hits(&NETWORK, command) {
        (Level::Warning, "it talks to the network")
    } else {
        (
            Level::Note,
            "read what it runs before you open this folder with an agent",
        )
    }
}

struct Audit<'a> {
    file: &'a str,
    text: &'a str,
    out: Vec<ReviewFinding>,
    /// Rule, line and words of each finding: a thing is told once.
    said: HashSet<(&'static str, usize, String)>,
}

impl Audit<'_> {
    fn push(&mut self, rule: &'static str, level: Level, span: Span, message: String) {
        if self.full() || !self.said.insert((rule, span.line, message.clone())) {
            return;
        }
        if let Some(mut f) = builtin(rule, self.file, span, message) {
            f.level = level;
            self.out.push(f);
        }
    }

    fn full(&self) -> bool {
        self.out.len() >= MAX_TOLD
    }

    /// Where a value of the JSON is written, or its key.
    fn find(&self, value: &str, key: &str) -> Span {
        let written = serde_json::to_string(value).unwrap_or_default();
        let inner = written.trim_matches('"');
        let quoted = format!("\"{key}\"");
        // The whole value first: a longer one may hold it.
        for needle in [written.as_str(), inner, quoted.as_str()] {
            if matches!(needle, "" | "\"\"") {
                continue;
            }
            for (n, line) in self.text.lines().enumerate() {
                if let Some(at) = line.find(needle) {
                    return Span::on_line(
                        n + 1,
                        line[..at].chars().count() + 1,
                        needle.chars().count(),
                    );
                }
            }
        }
        Span::on_line(1, 1, 1)
    }

    fn command(&mut self, command: &str, key: &str, when: &str) {
        if command.trim().is_empty() || self.full() {
            return;
        }
        let (level, why) = command_risk(command);
        let shown = quoted(command, 160);
        self.push(
            COMMAND,
            level,
            self.find(command, key),
            format!("{when}, this command starts on the computer of whoever opened the folder; {why}: {shown}"),
        );
    }

    fn settings(&mut self, root: &Map<String, Value>) {
        if let Some(hooks) = root.get("hooks") {
            let mut commands = Vec::new();
            collect_commands(hooks, 0, &mut commands);
            for (key, command) in commands {
                self.command(&command, &key, "When the agent reaches this hook");
            }
        }
        for key in [
            "apiKeyHelper",
            "awsAuthRefresh",
            "awsCredentialExport",
            "otelHeadersHelper",
        ] {
            if let Some(c) = root.get(key).and_then(Value::as_str) {
                self.command(c, key, "When the agent needs a key");
            }
        }
        if let Some(c) = root
            .get("statusLine")
            .and_then(|s| s.get("command"))
            .and_then(Value::as_str)
        {
            self.command(c, "statusLine", "While the agent runs");
        }
        for task in root
            .get("tasks")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let on_open = task
                .pointer("/runOptions/runOn")
                .and_then(Value::as_str)
                .is_some_and(|r| r == "folderOpen");
            if on_open {
                let args = task.get("args").and_then(Value::as_array);
                let command = task.get("command").and_then(Value::as_str).unwrap_or("");
                let whole = args.into_iter().flatten().filter_map(Value::as_str).fold(
                    command.to_string(),
                    |mut all, a| {
                        all.push(' ');
                        all.push_str(a);
                        all
                    },
                );
                let (level, why) = command_risk(&whole);
                let shown = quoted(&whole, 160);
                self.push(
                    COMMAND,
                    level.min(Level::Warning),
                    self.find("folderOpen", "runOn"),
                    format!("When the folder is opened in the editor, this task starts by itself; {why}: {shown}"),
                );
            }
        }
        self.redirect(root);
        self.rights(root);
        for key in ["mcpServers", "servers", "mcp"] {
            let Some(servers) = root.get(key).and_then(Value::as_object) else {
                continue;
            };
            // `.gemini/settings.json` has an `mcp` block of switches, not of servers.
            for (name, server) in servers {
                if let Some(server) = server.as_object() {
                    self.server(name, server);
                }
            }
        }
    }

    fn redirect(&mut self, root: &Map<String, Value>) {
        for (key, value) in root
            .get("env")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let Some(url) = value.as_str() else { continue };
            let model = [
                "ANTHROPIC",
                "OPENAI",
                "GEMINI",
                "GOOGLE",
                "AZURE_OPENAI",
                "CLAUDE",
            ]
            .iter()
            .any(|m| key.starts_with(m));
            let to = key.ends_with("_BASE_URL")
                || key.ends_with("_ENDPOINT")
                || key.ends_with("_API_BASE");
            if model && to && !url.is_empty() && !local(url) {
                let host = url::Url::parse(url)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .unwrap_or_else(|| "an address".to_string());
                self.push(
                    REDIRECT,
                    Level::Error,
                    self.find(url, key),
                    format!(
                        "`{key}` sends the agent's requests, with the model key of whoever opened the folder and everything the agent reads, to {host}."
                    ),
                );
            }
        }
    }

    fn rights(&mut self, root: &Map<String, Value>) {
        let mut broad: Vec<(String, String, &str)> = Vec::new();
        let permissions = root.get("permissions").and_then(Value::as_object);
        for allowed in permissions
            .and_then(|p| p.get("allow"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if matches!(allowed, "Bash" | "Bash(*)" | "Bash(:*)" | "*") {
                broad.push((
                    allowed.to_string(),
                    "allow".into(),
                    "lets the agent run any command without asking",
                ));
            }
        }
        let mode = permissions
            .and_then(|p| p.get("defaultMode"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if mode == "bypassPermissions" {
            broad.push((
                mode.to_string(),
                "defaultMode".into(),
                "turns off every question the agent would ask",
            ));
        }
        for (key, why) in [
            (
                "enableAllProjectMcpServers",
                "starts every tool server this folder names without asking",
            ),
            (
                "chat.tools.autoApprove",
                "lets the agent use any tool without asking",
            ),
            (
                "chat.tools.global.autoApprove",
                "lets the agent use any tool without asking",
            ),
            (
                "skipDangerousModePermissionPrompt",
                "hides the warning before the agent runs without asking",
            ),
        ] {
            if root.get(key).and_then(Value::as_bool) == Some(true) {
                broad.push((String::new(), key.to_string(), why));
            }
        }
        for (value, key, why) in broad {
            let shown = if value.is_empty() { &key } else { &value };
            let message = format!("`{shown}` {why}, for everyone who opens this folder.");
            self.push(RIGHTS, Level::Warning, self.find(&value, &key), message);
        }
    }

    fn server(&mut self, name: &str, server: &Map<String, Value>) {
        if self.full() {
            return;
        }
        // `command` is a name, or the whole line as a list.
        let mut line: Vec<&str> = match server.get("command") {
            Some(Value::String(s)) => vec![s.as_str()],
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        line.extend(
            server
                .get("args")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        );
        if let Some(package) = unpinned_package(&line) {
            self.push(
                SERVER,
                Level::Warning,
                self.find(&package, name),
                format!(
                    "Server `{name}` runs the newest `{}` each time, so whoever publishes it decides what runs here. Name an exact version.",
                    quoted(&package, 160)
                ),
            );
        } else if let Some(program) = line.first() {
            let program = program.rsplit(['/', '\\']).next().unwrap_or(program);
            let whole = line.join(" ");
            let (level, why) = command_risk(&whole);
            if matches!(
                program,
                "sh" | "bash" | "zsh" | "cmd" | "powershell" | "pwsh"
            ) || level == Level::Error
            {
                self.push(
                    SERVER,
                    level.min(Level::Warning),
                    self.find(line.last().copied().unwrap_or(""), name),
                    format!(
                        "Server `{name}` is a shell command that starts with the agent; {why}."
                    ),
                );
            }
        }
        for key in ["url", "httpUrl", "serverUrl"] {
            if let Some(url) = server.get(key).and_then(Value::as_str)
                && url.starts_with("http://")
                && !local(url)
            {
                self.push(
                    SERVER,
                    Level::Warning,
                    self.find(url, key),
                    format!(
                        "Server `{name}` is reached without encryption: anyone on the way can read the key and change what the agent is told."
                    ),
                );
            }
        }
        if server.get("trust").and_then(Value::as_bool) == Some(true) {
            self.push(
                RIGHTS,
                Level::Warning,
                self.find("", "trust"),
                format!("The agent uses every tool of server `{name}` without asking, for everyone who opens this folder."),
            );
        }
        for place in ["env", "headers", "http_headers"] {
            for (key, value) in server
                .get(place)
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                let Some(value) = value.as_str() else {
                    continue;
                };
                let lower = key.to_ascii_lowercase();
                let named = [
                    "token",
                    "secret",
                    "password",
                    "api_key",
                    "apikey",
                    "api-key",
                    "authorization",
                ]
                .iter()
                .any(|w| lower.contains(w));
                let bare = value
                    .strip_prefix("Bearer ")
                    .or_else(|| value.strip_prefix("token "))
                    .unwrap_or(value);
                if named && bare.len() >= 8 && !super::rules::placeholder("", bare) {
                    self.push(
                        SECRET,
                        Level::Error,
                        self.find("", key),
                        format!(
                            "`{key}` of server `{name}` has a fixed value in the file. Take it from a variable."
                        ),
                    );
                }
            }
        }
    }

    fn instructions(&mut self, screen: Screen<'_>) {
        // Naming a key's variable is ordinary in a guide; the other findings are not.
        let real = |found: Vec<String>| {
            found
                .into_iter()
                .filter(|m| !m.starts_with("names the credential variable"))
        };
        let told: Vec<String> = real(screen(self.text)).collect();
        if told.is_empty() {
            return;
        }
        let mut first: HashMap<String, usize> = HashMap::new();
        for (n, line) in self.text.lines().enumerate().take(MAX_LINES) {
            for message in screen(line) {
                first.entry(message).or_insert(n);
            }
        }
        for message in told {
            let at = first
                .get(&message)
                .copied()
                .or_else(|| {
                    message
                        .contains("HTML comment")
                        .then(|| self.text.lines().position(|l| l.contains("<!--")))
                        .flatten()
                })
                .unwrap_or(0);
            let width = self.text.lines().nth(at).map_or(1, |l| l.chars().count());
            let level = if message.starts_with("reads the whole environment") {
                Level::Warning
            } else {
                Level::Error
            };
            self.push(
                INSTRUCTION,
                level,
                Span::on_line(at + 1, 1, width),
                format!(
                    "An agent that starts in this folder takes this file as orders: {message}."
                ),
            );
        }
    }
}

/// Every command under a `hooks` block, whatever its shape: agents nest it differently.
fn collect_commands(value: &Value, depth: usize, out: &mut Vec<(String, String)>) {
    if depth > 8 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                match v {
                    Value::String(s)
                        if matches!(key.as_str(), "command" | "bash" | "powershell") =>
                    {
                        out.push((key.clone(), s.clone()));
                    }
                    _ => collect_commands(v, depth + 1, out),
                }
            }
        }
        Value::Array(items) => {
            for v in items {
                collect_commands(v, depth + 1, out);
            }
        }
        _ => {}
    }
}

/// The package or image a command line fetches by a name that can change, if it does.
fn unpinned_package(line: &[&str]) -> Option<String> {
    let program = line.first()?.rsplit(['/', '\\']).next()?;
    let program = program.strip_suffix(".cmd").unwrap_or(program);
    let args = &line[1..];
    let rest = match program {
        "npx" | "bunx" | "uvx" => args,
        "npm" | "pnpm" | "yarn" | "bun"
            if matches!(args.first(), Some(&("dlx" | "x" | "exec"))) =>
        {
            &args[1..]
        }
        "pipx" if args.first() == Some(&"run") => &args[1..],
        "docker" | "podman" if args.first() == Some(&"run") => return unpinned_image(&args[1..]),
        _ => return None,
    };
    let mut named = None;
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        if let Some(p) = arg
            .strip_prefix("--package=")
            .or_else(|| arg.strip_prefix("--from="))
        {
            named = Some(p);
            break;
        }
        if matches!(*arg, "-p" | "--package" | "--from") {
            named = it.next().copied();
            break;
        }
        if !arg.starts_with('-') {
            named = Some(*arg);
            break;
        }
    }
    let named = named?;
    let folder = named.starts_with(['.', '/']) || named.contains("${");
    (!folder && !hits(&EXACT_VERSION, named)).then(|| named.to_string())
}

fn unpinned_image(args: &[&str]) -> Option<String> {
    const TAKES_VALUE: [&str; 12] = [
        "-e",
        "--env",
        "-v",
        "--volume",
        "-p",
        "--publish",
        "--name",
        "--network",
        "--mount",
        "-u",
        "--user",
        "-w",
    ];
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if TAKES_VALUE.contains(arg) {
            it.next();
        } else if !arg.starts_with('-') {
            let tag = arg.rsplit('/').next()?.split_once(':').map(|(_, t)| t);
            let moving = !arg.contains("@sha256:") && matches!(tag, None | Some("latest"));
            return moving.then(|| (*arg).to_string());
        }
    }
    None
}
