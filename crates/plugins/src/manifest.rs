//! Declarative `plugin.yaml` schema, validation, and `GUIDE.md` loader.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Maximum accepted byte size for a `plugin.yaml` manifest (1 MiB).
pub const MAX_PLUGIN_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Maximum accepted byte size for a plugin `GUIDE.md` file (2 MiB).
pub const MAX_PLUGIN_GUIDE_BYTES: u64 = 2 * 1024 * 1024;

use policy::ActionRisk;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

const ALLOWED_NETWORK_MODES: &[&str] = &["proxy_required", "none"];
/// Tier 3 host processes may also reach the network directly (shown in the approval dialog).
const HOST_NETWORK_MODES: &[&str] = &["proxy_required", "none", "direct"];

/// Placeholders the runner fills itself; a parameter must not take one of these names.
pub const BUILTIN_PLACEHOLDERS: &[&str] = &["run_dir", "plugin_dir", "source_dir", "skill_dir"];

/// The address of the Penta proxy, filled for a tier 1 plugin with `network: proxy_required`.
/// For tools that ignore `HTTP_PROXY`, or (Go programs) ignore it for a loopback target.
pub const PROXY_PLACEHOLDER: &str = "proxy_url";

/// Parameter types a manifest may declare.
const PARAM_TYPES: &[&str] = &[
    "string", "integer", "url", "host", "path", "bool", "enum", "list",
];

/// Environment names the runner sets itself or that steer the loader; a manifest cannot declare them.
const RESERVED_ENV_NAMES: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5LIB",
    "PYTHONHOME",
    "NODE_PATH",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_COUNT",
    "CURL_HOME",
    "WGETRC",
    "SYSTEMWGETRC",
];

/// Prefixes of environment names a manifest cannot declare (`GIT_CONFIG_KEY_0`, …). The
/// `DOCKER_`, `BUILDKIT_` and `COMPOSE_` ones steer the docker client Penta itself runs for a
/// container tool (its daemon, config folder, CLI plugins and hooks); `XDG_` ones move where
/// tools look for their config files (a planted curlrc).
const RESERVED_ENV_PREFIXES: &[&str] = &[
    "PENTA_",
    "GIT_CONFIG_KEY_",
    "GIT_CONFIG_VALUE_",
    "DOCKER_",
    "BUILDKIT_",
    "COMPOSE_",
    "XDG_",
];

/// Programs a host command may not start: shells and wrappers that would run a second command.
const BLOCKED_HOST_PROGRAMS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
    "env",
    "sudo",
    "doas",
    "su",
    "xargs",
    "eval",
    "exec",
    "nohup",
    "osascript",
];

const MAX_HOST_COMMAND_ARGS: usize = 64;
const MAX_ENV_VARS: usize = 32;
/// How many extra files a bundle may ship beside its manifest and guide.
const MAX_BUNDLE_FILES: usize = 16;
const MAX_ACTION_OUTPUTS: usize = 16;
const MAX_ENUM_VALUES: usize = 64;
const MAX_LITERAL_ENV_BYTES: usize = 4096;
const ALLOWED_FILESYSTEM_MODES: &[&str] = &["workspace_ro", "workspace_rw", "none"];
const ALLOWED_MCP_TRANSPORTS: &[&str] = &["stdio", "streamable-http", "sse"];

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("manifest I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("manifest YAML parse error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("invalid plugin manifest '{id}': {reason}")]
    Invalid { id: String, reason: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestTriggers {
    #[serde(default)]
    pub tech: Vec<String>,
    #[serde(default)]
    pub asset_types: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryArtifact {
    pub url: String,
    pub sha256: String,
    /// Who signed the bytes at `url`; an artifact without one is installed only when the
    /// caller allows unsigned content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<crate::provenance::PluginSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryRuntime {
    pub entrypoint: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, BinaryArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRuntime {
    pub transport: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerRuntime {
    pub image: String,
    /// Program and fixed leading arguments, run instead of the image's own entrypoint.
    #[serde(default)]
    pub entrypoint: Vec<String>,
    /// Numeric `uid[:gid]` the container runs as. For an image whose files only one non-root
    /// user can read: `--cap-drop=ALL` takes root's override away, so root cannot read them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Absolute directory the container starts in (`--workdir`). For a tool that writes into
    /// its working directory while the root filesystem is read-only: point it at `/tmp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
}

fn is_valid_container_workdir(dir: &str) -> bool {
    dir.starts_with('/')
        && dir.len() <= 128
        && dir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
        && !dir.split('/').any(|seg| seg == "..")
}

fn is_valid_container_user(user: &str) -> bool {
    let numeric = |s: &str| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit());
    match user.split_once(':') {
        Some((uid, gid)) => numeric(uid) && numeric(gid),
        None => numeric(user),
    }
}

/// Where a host process starts. Every choice is a directory inside the workspace, and the
/// only one the OS sandbox lets it write to. The plugin's own folder (with its `plugin.yaml`)
/// is never a choice, so a run cannot rewrite the manifest its approval was given for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostCwd {
    /// The run's own directory (`<workspace>/runs/<plugin>/<run>`).
    #[default]
    Run,
    /// The cloned source (`<workspace>/plugins/<id>/src`); needs `source`. A tool that
    /// writes into this folder changes the plugin's fingerprint, so its next run asks for
    /// approval again. Penta sets `PYTHONDONTWRITEBYTECODE=1` so Python's `__pycache__` does
    /// not; write anything else under `{{run_dir}}`.
    Source,
}

/// Tier 3: a process started on the host, with approval, outside any container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRuntime {
    /// Program and fixed leading arguments. `command[0]` is a bare program name found on `PATH`
    /// or `{{source_dir}}/…`, `{{plugin_dir}}/…`, `{{skill_dir}}/…`.
    pub command: Vec<String>,
    /// Tools probed before the first run: `docker`, `git`, `node>=N`, `python>=N[.M]`.
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub cwd: HostCwd,
}

/// A coding-agent skill folder copied into `<workspace>/skills/<id>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillRuntime {
    /// The folder holding the skill, relative to the source (or the plugin directory).
    pub dir: String,
    #[serde(default = "default_skill_entry")]
    pub entry: String,
}

fn default_skill_entry() -> String {
    "SKILL.md".to_string()
}

/// A Git repository the plugin is built from, pinned to one commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSource {
    pub git: String,
    pub commit: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvSource {
    /// A secret the operator stores in the vault under the variable's name.
    Vault,
    /// A fixed value written in the manifest. It is public: anyone with the plugin reads it,
    /// the approval dialog shows it, a container run passes it on the `docker` command line
    /// (which other local users can see), so never put a secret here; use `vault`.
    Literal,
}

/// One environment variable a plugin receives. Nothing else from the host environment reaches it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVar {
    pub from: EnvSource,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    Sarif,
    Json,
    Jsonl,
    Md,
    Pdf,
    Csv,
}

impl OutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sarif => "sarif",
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Md => "md",
            Self::Pdf => "pdf",
            Self::Csv => "csv",
        }
    }
}

/// A file an action writes, matched after the run inside its working directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOutputFile {
    /// Relative glob: `*` and `?` inside one path segment, no `**`.
    pub path_glob: String,
    pub format: OutputFormat,
    /// `finding_candidate` (Findings), `asset_<kind>` (asset graph) or `artifact` (kept with the run).
    pub ingest_as: String,
}

/// Where an action's output goes once the run ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestTarget {
    Findings,
    Assets(String),
    Artifact,
}

impl ActionOutputFile {
    /// The sink of this output, from `ingest_as` and `format`.
    #[must_use]
    pub fn target(&self) -> IngestTarget {
        ingest_target(&self.ingest_as)
    }
}

/// The sink an `ingest_as` value names (`finding_candidate`, `sarif`, `asset_<kind>` or anything
/// else, which is kept with the run).
#[must_use]
pub fn ingest_target(ingest_as: &str) -> IngestTarget {
    match ingest_as {
        "finding_candidate" | "sarif" => IngestTarget::Findings,
        other => match other.strip_prefix("asset_") {
            Some(kind) => IngestTarget::Assets(kind.to_string()),
            None => IngestTarget::Artifact,
        },
    }
}

/// The asset kind an `asset_<kind>` output lands as: a snake_case `AssetKind` name, or one of
/// the short forms `identity`, `secret`, `package`, `binary`, `service`.
#[must_use]
pub fn asset_kind_for(suffix: &str) -> Option<domain::AssetKind> {
    use domain::AssetKind;
    let alias = match suffix {
        "identity" => Some(AssetKind::IdentityPrincipal),
        "secret" => Some(AssetKind::ExposedSecret),
        "package" => Some(AssetKind::PackageDependency),
        "binary" => Some(AssetKind::BinaryArtifact),
        "service" => Some(AssetKind::Origin),
        _ => None,
    };
    alias.or_else(|| serde_json::from_value(serde_json::Value::String(suffix.to_string())).ok())
}

/// How a licence lets Penta's users use a tool, from its SPDX expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseClass {
    Permissive,
    Copyleft,
    Unknown,
    NonCommercial,
}

impl LicenseClass {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Permissive => "Permissive",
            Self::Copyleft => "Copyleft",
            Self::Unknown => "Unknown licence",
            Self::NonCommercial => "Non-commercial",
        }
    }
}

/// Classify an SPDX licence expression. `OR` takes the most permissive choice, `AND` the most
/// restrictive part; `WITH` exceptions and parentheses are ignored.
#[must_use]
pub fn classify_license(spdx: &str) -> LicenseClass {
    let cleaned: String = spdx
        .chars()
        .map(|c| if matches!(c, '(' | ')') { ' ' } else { c })
        .collect();
    let mut best: Option<LicenseClass> = None;
    for alternative in cleaned.split(" OR ") {
        let mut worst: Option<LicenseClass> = None;
        for part in alternative.split(" AND ") {
            let id = part.split(" WITH ").next().unwrap_or("").trim();
            let class = classify_license_id(id);
            worst = Some(worst.map_or(class, |w| w.max(class)));
        }
        if let Some(w) = worst {
            best = Some(best.map_or(w, |b| b.min(w)));
        }
    }
    best.unwrap_or(LicenseClass::Unknown)
}

fn classify_license_id(id: &str) -> LicenseClass {
    let up = id.trim().trim_end_matches('+').to_ascii_uppercase();
    if up.is_empty() {
        return LicenseClass::Unknown;
    }
    if up.contains("-NC") || up.contains("NONCOMMERCIAL") || up.starts_with("NCSA-NC") {
        return LicenseClass::NonCommercial;
    }
    const PERMISSIVE: &[&str] = &[
        "MIT",
        "MIT-0",
        "APACHE-2.0",
        "BSD-2-CLAUSE",
        "BSD-3-CLAUSE",
        "0BSD",
        "ISC",
        "ZLIB",
        "UNLICENSE",
        "CC0-1.0",
        "BSL-1.0",
        "PSF-2.0",
        "PYTHON-2.0",
        "CC-BY-4.0",
        "NCSA",
        "X11",
    ];
    if PERMISSIVE.contains(&up.as_str()) {
        return LicenseClass::Permissive;
    }
    const COPYLEFT_PREFIXES: &[&str] = &[
        "GPL-",
        "AGPL-",
        "LGPL-",
        "MPL-",
        "EPL-",
        "EUPL-",
        "CDDL-",
        "OSL-",
        "CC-BY-SA-",
        "CPL-",
        "APSL-",
        "SSPL-",
    ];
    if COPYLEFT_PREFIXES.iter().any(|p| up.starts_with(p)) {
        return LicenseClass::Copyleft;
    }
    LicenseClass::Unknown
}

/// A tool a host plugin needs on the machine, with an optional minimum version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    pub tool: RequiredTool,
    /// `(major, minor)`.
    pub min: Option<(u32, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredTool {
    Docker,
    Git,
    Node,
    Python,
}

impl RequiredTool {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Git => "git",
            Self::Node => "node",
            Self::Python => "python",
        }
    }
}

impl Requirement {
    /// Parse `docker`, `git`, `node>=22` or `python>=3.9`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        let (name, min) = match raw.split_once(">=") {
            Some((n, v)) => (n.trim(), Some(parse_min_version(v.trim(), raw)?)),
            None => (raw, None),
        };
        let tool = match name {
            "docker" => RequiredTool::Docker,
            "git" => RequiredTool::Git,
            "node" => RequiredTool::Node,
            "python" => RequiredTool::Python,
            _ => {
                return Err(format!(
                    "unsupported requirement '{raw}' (expected docker, git, node>=N or python>=N.M)"
                ));
            }
        };
        if min.is_some() && matches!(tool, RequiredTool::Docker | RequiredTool::Git) {
            return Err(format!("requirement '{raw}' does not take a version"));
        }
        Ok(Self { tool, min })
    }

    /// The requirement as written back for display.
    #[must_use]
    pub fn label(&self) -> String {
        match self.min {
            Some((major, 0)) if self.tool == RequiredTool::Node => {
                format!("{} {major} or newer", self.tool.name())
            }
            Some((major, minor)) => format!("{} {major}.{minor} or newer", self.tool.name()),
            None => self.tool.name().to_string(),
        }
    }
}

fn parse_min_version(v: &str, raw: &str) -> Result<(u32, u32), String> {
    let bad = || format!("requirement '{raw}' has an invalid version");
    let mut parts = v.split('.');
    let major = parts
        .next()
        .filter(|s| !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    let minor = match parts.next() {
        Some(s) if !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().map_err(|_| bad())?
        }
        Some(_) => return Err(bad()),
        None => 0,
    };
    if parts.next().is_some() {
        return Err(bad());
    }
    Ok((major, minor))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRuntime {
    pub tier: u8,
    #[serde(default = "default_true")]
    pub ephemeral_supported: bool,
    #[serde(default = "default_network")]
    pub network: String,
    /// `workspace_ro` or `workspace_rw`: the tool may read this workspace's data (a container
    /// gets it mounted read-only at `/workspace`); `none` (the default): it may not. No tool
    /// writes outside its run or working folder either way.
    #[serde(default = "default_fs")]
    pub filesystem: String,
    #[serde(default)]
    pub binary: Option<BinaryRuntime>,
    #[serde(default)]
    pub mcp: Option<McpRuntime>,
    #[serde(default)]
    pub container: Option<ContainerRuntime>,
    #[serde(default)]
    pub host: Option<HostRuntime>,
    #[serde(default)]
    pub skill: Option<SkillRuntime>,
}

const fn default_true() -> bool {
    true
}

fn default_network() -> String {
    "proxy_required".to_string()
}

/// A manifest that does not ask for the workspace data does not get it.
fn default_fs() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionParam {
    #[serde(rename = "type")]
    pub param_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub scope_checked: bool,
    /// The choices of an `enum` parameter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// Rendered before the value (`--flag value`); a `bool` renders the flag alone when true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// The declared type of an action parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamKind {
    String,
    Integer,
    Url,
    Host,
    Path,
    Bool,
    Enum,
    List,
}

impl ActionParam {
    /// The parameter's type; an unknown type name is rejected by [`PluginManifest::validate`].
    #[must_use]
    pub fn kind(&self) -> ParamKind {
        match self.param_type.as_str() {
            "integer" => ParamKind::Integer,
            "url" => ParamKind::Url,
            "host" => ParamKind::Host,
            "path" => ParamKind::Path,
            "bool" => ParamKind::Bool,
            "enum" => ParamKind::Enum,
            "list" => ParamKind::List,
            _ => ParamKind::String,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionOutput {
    pub format: String,
    pub ingest_as: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginAction {
    pub name: String,
    pub description: String,
    pub risk: ActionRisk,
    #[serde(default)]
    pub args_template: Vec<String>,
    #[serde(default)]
    pub params: BTreeMap<String, ActionParam>,
    #[serde(default)]
    pub output: Option<ActionOutput>,
    /// Files the action writes, ingested or kept once it ends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<ActionOutputFile>,
    /// Runs as a job with a live output tail and cancel.
    #[serde(default)]
    pub long_running: bool,
    /// Tier 3 only: replaces `runtime.host.command` for this action (a setup step, say).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// Tier 3 with a `source` only: a step that prepares the tool, such as `pip install`. It
    /// runs in the source folder and downloads packages directly, because their hosts are not
    /// in the engagement's scope. So it takes only fixed choices and gets no secret.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub setup: bool,
}

/// Full declarative plugin manifest (`plugin.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: String,
    #[serde(default)]
    pub suite: Option<String>,
    pub license: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub suggest_when: SuggestTriggers,
    pub risk: ActionRisk,
    pub runtime: PluginRuntime,
    /// A Luau file of the bundle whose `parse(output)` turns what an action printed into the
    /// result its run shows ([`crate::luau::run_output_parser`]).
    #[serde(default)]
    pub parser: Option<String>,
    #[serde(default)]
    pub actions: Vec<PluginAction>,
    pub guide: String,
    /// Other files of the bundle an install copies next to the manifest, such as a tool's
    /// config; `{{plugin_dir}}` or `/workspace/plugins/<id>` is where the plugin finds them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// Environment variables the plugin receives.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, EnvVar>,
    /// The Git repository this plugin is built from, pinned to a commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<GitSource>,
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn extract_template_placeholders(arg: &str) -> Result<Vec<&str>, String> {
    let mut placeholders = Vec::new();
    let mut rest = arg;
    while let Some(start) = rest.find("{{") {
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err(format!("unclosed template placeholder in '{arg}'"));
        };
        let name = after_open[..end].trim();
        if name.is_empty() {
            return Err(format!("empty template placeholder in '{arg}'"));
        }
        placeholders.push(name);
        rest = &after_open[end + 2..];
    }
    Ok(placeholders)
}

fn has_unsupported_archive_ext(url: &str) -> bool {
    let lower = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .to_ascii_lowercase();
    [
        ".dmg", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".pkg", ".msi", ".deb", ".rpm",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// The one rule for a plugin id: install (the manifest check) and remove share it.
#[must_use]
pub fn is_valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_strict_relative_path(raw: &str, field: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if raw != raw.trim() {
        return Err(format!(
            "{field} must not have leading or trailing whitespace"
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(format!(
            "{field} must not contain control characters or NUL bytes"
        ));
    }
    if raw.contains('\\') {
        return Err(format!("{field} must not contain backslashes"));
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(format!(
            "{field} must be a relative file path without leading or trailing '/'"
        ));
    }
    if has_windows_drive_prefix(raw) {
        return Err(format!("{field} must not contain a drive prefix"));
    }
    if raw.split('/').any(str::is_empty) {
        return Err(format!("{field} must not contain empty path segments"));
    }

    let mut has_normal = false;
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "{field} must be a strict relative path without '..' or root/prefix components"
                ));
            }
        }
    }
    if !has_normal {
        return Err(format!("{field} must reference a file path"));
    }
    Ok(())
}

fn validate_binary_entrypoint(entrypoint: &str) -> Result<(), String> {
    validate_strict_relative_path(entrypoint, "runtime.binary.entrypoint")?;
    if !entrypoint
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        return Err(
            "runtime.binary.entrypoint may only contain ASCII letters, digits, '/', '.', '_', and '-'"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_artifact_url(plat: &str, raw_url: &str) -> Result<(), String> {
    if raw_url.trim().is_empty()
        || raw_url != raw_url.trim()
        || raw_url.chars().any(char::is_control)
    {
        return Err(format!(
            "platform '{plat}' archive URL must be a valid HTTPS URL without whitespace or control characters"
        ));
    }
    let Some(after_scheme) = raw_url.strip_prefix("https://") else {
        return Err(format!(
            "platform '{plat}' archive URL '{raw_url}' must use the https:// scheme"
        ));
    };
    if after_scheme.is_empty() || after_scheme.starts_with(['/', '\\']) {
        return Err(format!(
            "platform '{plat}' archive URL '{raw_url}' must include a non-empty host"
        ));
    }
    let parsed = Url::parse(raw_url).map_err(|e| {
        format!("platform '{plat}' archive URL '{raw_url}' is not a valid URL: {e}")
    })?;
    if parsed.scheme() != "https" {
        return Err(format!(
            "platform '{plat}' archive URL '{raw_url}' must use the https scheme"
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(format!(
            "platform '{plat}' archive URL '{raw_url}' must include a non-empty host"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "platform '{plat}' archive URL must not embed credentials"
        ));
    }
    Ok(())
}

fn resolve_contained_guide_path(
    canonical_dir: &Path,
    manifest: &PluginManifest,
) -> Result<PathBuf, ManifestError> {
    let mut current = canonical_dir.to_path_buf();
    for comp in Path::new(&manifest.guide).components() {
        match comp {
            Component::Normal(part) => {
                current.push(part);
                let meta = fs::symlink_metadata(&current)?;
                if meta.file_type().is_symlink() {
                    return Err(ManifestError::Invalid {
                        id: manifest.id.clone(),
                        reason: format!(
                            "guide path '{}' must not traverse or point through a symlink",
                            manifest.guide
                        ),
                    });
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ManifestError::Invalid {
                    id: manifest.id.clone(),
                    reason: format!("guide path '{}' escapes plugin directory", manifest.guide),
                });
            }
        }
    }

    let canonical_guide = fs::canonicalize(&current)?;
    if !canonical_guide.starts_with(canonical_dir) || canonical_guide == canonical_dir {
        return Err(ManifestError::Invalid {
            id: manifest.id.clone(),
            reason: format!(
                "guide path '{}' resolves outside plugin directory",
                manifest.guide
            ),
        });
    }
    if !canonical_guide.is_file() {
        return Err(ManifestError::Invalid {
            id: manifest.id.clone(),
            reason: format!("guide path '{}' must be a regular file", manifest.guide),
        });
    }
    Ok(canonical_guide)
}

fn resolve_contained_manifest_path(canonical_dir: &Path) -> Result<PathBuf, ManifestError> {
    let candidate = canonical_dir.join("plugin.yaml");
    let meta = fs::symlink_metadata(&candidate)?;
    if meta.file_type().is_symlink() {
        return Err(ManifestError::Invalid {
            id: "<unknown>".to_string(),
            reason: "plugin.yaml must not traverse or point through a symlink".to_string(),
        });
    }
    let canonical_manifest = fs::canonicalize(&candidate)?;
    if !canonical_manifest.starts_with(canonical_dir) || canonical_manifest == canonical_dir {
        return Err(ManifestError::Invalid {
            id: "<unknown>".to_string(),
            reason: "plugin.yaml resolves outside plugin directory".to_string(),
        });
    }
    if !canonical_manifest.is_file() {
        return Err(ManifestError::Invalid {
            id: "<unknown>".to_string(),
            reason: "plugin.yaml must be a regular file".to_string(),
        });
    }
    Ok(canonical_manifest)
}

fn read_bounded_utf8_file(
    path: &Path,
    max_bytes: u64,
    id: &str,
    label: &str,
) -> Result<String, ManifestError> {
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(ManifestError::Invalid {
            id: id.to_string(),
            reason: format!("{label} exceeds maximum size of {max_bytes} bytes"),
        });
    }
    String::from_utf8(buf)
        .map_err(|err| ManifestError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, err)))
}

/// Check a Git source: an https URL without credentials, query or fragment, and a full commit.
pub fn validate_git_source(src: &GitSource) -> Result<(), String> {
    let url = src.git.as_str();
    if url.len() > 512 || url != url.trim() || url.chars().any(char::is_control) {
        return Err("source.git must be an https URL without whitespace".to_string());
    }
    let parsed = Url::parse(url).map_err(|e| format!("source.git is not a valid URL: {e}"))?;
    if parsed.scheme() != "https" || parsed.host_str().is_none_or(str::is_empty) {
        return Err("source.git must be an https URL with a host".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("source.git must not embed credentials".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("source.git must not have a query or fragment".to_string());
    }
    if src.commit.len() != 40
        || !src
            .commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(
            "The commit (source.commit) must be the full 40-character hash, in lowercase."
                .to_string(),
        );
    }
    Ok(())
}

/// Whether the host of `url` is a name or address on this machine or a private network:
/// `localhost` (and `*.localhost`), loopback, unspecified, RFC 1918, link-local and unique-local
/// literals. A name that merely resolves to such an address is not seen here.
#[must_use]
pub fn git_host_is_private(url: &str) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let v4 = |a: Ipv4Addr| {
        let o = a.octets();
        a.is_loopback()
            || a.is_private()
            || a.is_link_local()
            || a.is_unspecified()
            || o[0] == 0
            // 192.0.0.0/24 (IETF protocol assignments) and 198.18.0.0/15 (benchmarking).
            || (o[0] == 192 && o[1] == 0 && o[2] == 0)
            || (o[0] == 198 && o[1] & 0xfe == 18)
            // 100.64.0.0/10, shared address space (carrier-grade NAT).
            || (o[0] == 100 && o[1] & 0xc0 == 64)
    };
    let v6 = |a: Ipv6Addr| {
        let s = a.segments();
        let embedded = |hi: u16, lo: u16| {
            let [a, b] = hi.to_be_bytes();
            let [c, d] = lo.to_be_bytes();
            Ipv4Addr::new(a, b, c, d)
        };
        a.is_loopback()
            || a.is_unspecified()
            || s[0] & 0xfe00 == 0xfc00
            || s[0] & 0xffc0 == 0xfe80
            // fec0::/10 (site-local) and 2001::/32 (Teredo, which embeds an IPv4 address).
            || s[0] & 0xffc0 == 0xfec0
            || (s[0] == 0x2001 && s[1] == 0)
            || a.to_ipv4_mapped().is_some_and(v4)
            // 64:ff9b::/96 (NAT64) carries an IPv4 address in its last 32 bits.
            || (s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && v4(embedded(s[6], s[7])))
            // 2002::/16 (6to4) carries one right after the prefix.
            || (s[0] == 0x2002 && v4(embedded(s[1], s[2])))
    };
    match Url::parse(url)
        .ok()
        .and_then(|u| u.host().map(|h| h.to_owned()))
    {
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            // A name with no dot only resolves on a local network; so do these suffixes.
            !d.contains('.')
                || [".localhost", ".local", ".lan", ".internal", ".home.arpa"]
                    .iter()
                    .any(|suffix| d.ends_with(suffix))
        }
        Some(url::Host::Ipv4(a)) => v4(a),
        Some(url::Host::Ipv6(a)) => v6(a),
        None => false,
    }
}

fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && matches!(bytes[0], b'A'..=b'Z' | b'_')
        && bytes
            .iter()
            .all(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9' | b'_'))
}

fn is_valid_param_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && matches!(bytes[0], b'a'..=b'z' | b'A'..=b'Z' | b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_valid_flag(flag: &str) -> bool {
    let body = flag
        .strip_prefix("--")
        .or_else(|| flag.strip_prefix('-'))
        .unwrap_or("");
    (1..=64).contains(&body.len())
        && body.as_bytes()[0].is_ascii_alphanumeric()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_plain_token(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

/// `command[0]`: a bare program name, or a path under one of the plugin's own directories.
fn validate_host_program(program: &str) -> Result<(), String> {
    for base in ["{{source_dir}}/", "{{plugin_dir}}/", "{{skill_dir}}/"] {
        if let Some(rest) = program.strip_prefix(base) {
            return validate_strict_relative_path(rest, "runtime.host.command[0]");
        }
    }
    if program.is_empty()
        || program.len() > 64
        || !program.as_bytes()[0].is_ascii_alphanumeric()
        || !program
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(format!(
            "runtime.host.command[0] '{program}' must be a bare program name or a path under {{{{source_dir}}}}, {{{{plugin_dir}}}} or {{{{skill_dir}}}}"
        ));
    }
    if BLOCKED_HOST_PROGRAMS.contains(&program.to_ascii_lowercase().as_str()) {
        return Err(format!(
            "runtime.host.command[0] '{program}' is a shell or wrapper; name the tool itself"
        ));
    }
    Ok(())
}

fn validate_host_command(command: &[String], field: &str) -> Result<(), String> {
    let Some(program) = command.first() else {
        return Err(format!("{field} must not be empty"));
    };
    if command.len() > MAX_HOST_COMMAND_ARGS {
        return Err(format!(
            "{field} has more than {MAX_HOST_COMMAND_ARGS} entries"
        ));
    }
    validate_host_program(program).map_err(|e| e.replace("runtime.host.command", field))?;
    for arg in command {
        if !is_plain_token(arg, 4096) {
            return Err(format!(
                "{field} entries must be 1..=4096 bytes without control characters"
            ));
        }
        for name in extract_template_placeholders(arg)? {
            if !BUILTIN_PLACEHOLDERS.contains(&name) {
                return Err(format!(
                    "{field} may only use {{{{run_dir}}}}, {{{{plugin_dir}}}}, {{{{source_dir}}}} and {{{{skill_dir}}}}, not '{{{{{name}}}}}'"
                ));
            }
        }
    }
    Ok(())
}

/// A relative glob: no `**`, no control characters, no `..` or absolute paths.
fn validate_output_glob(glob: &str) -> Result<(), String> {
    if glob.contains("**") {
        return Err(format!("outputs path_glob '{glob}' must not use '**'"));
    }
    if glob.contains("{{") || glob.contains('[') || glob.contains('{') {
        return Err(format!(
            "outputs path_glob '{glob}' may only use '*' and '?' wildcards"
        ));
    }
    validate_strict_relative_path(glob, "outputs path_glob")?;
    if glob.split('/').any(|seg| seg == ".") {
        return Err(format!(
            "outputs path_glob '{glob}' must not contain '.' segments"
        ));
    }
    Ok(())
}

impl PluginManifest {
    /// Where this plugin's skill is inside its installed folder `plugin_dir`, if it has one.
    #[must_use]
    pub fn skill_folder(&self, plugin_dir: &Path) -> Option<std::path::PathBuf> {
        let skill = self.runtime.skill.as_ref()?;
        let base = if self.source.is_some() {
            plugin_dir.join("src")
        } else {
            plugin_dir.to_path_buf()
        };
        Some(if skill.dir == "." {
            base
        } else {
            base.join(&skill.dir)
        })
    }

    /// SHA-256 (hex) of the whole manifest as parsed, `source` commit included. An approval
    /// is bound to it, so any change to what runs (command, requirements, cwd, env values,
    /// parameters, outputs, risk, source) asks again.
    #[must_use]
    pub fn digest(&self) -> String {
        use sha2::{Digest, Sha256};
        // Serializing a parsed manifest (plain structs and BTreeMaps) cannot fail; an
        // empty input would still give a digest that matches no real manifest's.
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        hex::encode(Sha256::digest(&bytes))
    }

    /// Licence class from the manifest's SPDX `license` text.
    #[must_use]
    pub fn license_class(&self) -> LicenseClass {
        classify_license(&self.license)
    }

    /// The network an action gets: `direct` for a setup step, else the plugin's.
    #[must_use]
    pub fn network_for(&self, action_name: &str) -> &str {
        if self.is_setup(action_name) {
            "direct"
        } else {
            &self.runtime.network
        }
    }

    /// The environment variables an action gets. A setup step runs code it downloaded, so it
    /// gets no vault value.
    pub fn env_for(&self, action_name: &str) -> impl Iterator<Item = (&String, &EnvVar)> {
        let setup = self.is_setup(action_name);
        self.env
            .iter()
            .filter(move |(_, var)| var.from == EnvSource::Literal || !setup)
    }

    /// Whether `action_name` is one of the plugin's setup steps.
    #[must_use]
    pub fn is_setup(&self, action_name: &str) -> bool {
        self.actions
            .iter()
            .any(|a| a.name == action_name && a.setup)
    }

    /// The host command an action runs (its own `command`, else `runtime.host.command`).
    #[must_use]
    pub fn host_command<'a>(&'a self, action: &'a PluginAction) -> Option<&'a [String]> {
        action
            .command
            .as_deref()
            .or_else(|| self.runtime.host.as_ref().map(|h| h.command.as_slice()))
    }

    /// Parsed `runtime.host.requires`.
    pub fn requirements(&self) -> Result<Vec<Requirement>, String> {
        self.runtime
            .host
            .iter()
            .flat_map(|h| h.requires.iter())
            .map(|r| Requirement::parse(r))
            .collect()
    }

    /// The files an install copies besides the manifest and the guide.
    pub fn extra_files(&self) -> impl Iterator<Item = &String> {
        self.files
            .iter()
            .chain(self.parser.iter().filter(|p| !self.files.contains(p)))
    }

    /// Checks of the tier 3, env, outputs, typed-parameter and source fields.
    fn validate_extensions(&self) -> Result<(), String> {
        if self.files.len() > MAX_BUNDLE_FILES {
            return Err(format!("files lists more than {MAX_BUNDLE_FILES} files"));
        }
        for file in self.extra_files() {
            validate_strict_relative_path(file, "files and parser")?;
            // Names an install writes itself. The macOS disk ignores letter case.
            let top = file.split('/').next().unwrap_or_default();
            if top.starts_with('.')
                || [
                    "plugin.yaml",
                    "src",
                    "program",
                    crate::provenance::SIGNATURE_FILE,
                ]
                .iter()
                .any(|name| name.eq_ignore_ascii_case(top))
                || file.eq_ignore_ascii_case(&self.guide)
            {
                return Err(format!(
                    "files must not list '{file}', which Penta writes itself"
                ));
            }
        }
        if let Some(src) = &self.source {
            validate_git_source(src)?;
        }
        if let Some(host) = &self.runtime.host {
            validate_host_command(&host.command, "runtime.host.command")?;
            if host.requires.len() > 8 {
                return Err("runtime.host.requires lists more than 8 tools".to_string());
            }
            self.requirements()?;
            if host.cwd == HostCwd::Source && self.source.is_none() {
                return Err("runtime.host.cwd 'source' needs a source".to_string());
            }
        }
        if let Some(skill) = &self.runtime.skill {
            // `.` is the root of the source: a repository whose SKILL.md is at the top.
            if skill.dir != "." {
                validate_strict_relative_path(&skill.dir, "runtime.skill.dir")?;
            }
            validate_strict_relative_path(&skill.entry, "runtime.skill.entry")?;
            if skill.entry.contains('/') || !skill.entry.ends_with(".md") {
                return Err("runtime.skill.entry must be a Markdown file name".to_string());
            }
            let id_ok = (2..=48).contains(&self.id.len())
                && self
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !self.id.ends_with('-');
            if !id_ok {
                return Err(
                    "a plugin with runtime.skill needs an id of 2..=48 lowercase letters, digits and hyphens"
                        .to_string(),
                );
            }
        }
        if self.env.len() > MAX_ENV_VARS {
            return Err(format!("env declares more than {MAX_ENV_VARS} variables"));
        }
        for (name, var) in &self.env {
            if !is_valid_env_name(name) {
                return Err(format!(
                    "env name '{name}' must be 1..=64 of A-Z, 0-9 and '_', not starting with a digit"
                ));
            }
            // A container's read-only root filesystem leaves a tool with no writable home:
            // tier 2 may point `HOME` at its tmpfs. A host process keeps the real one.
            let container_home = name == "HOME" && self.runtime.tier == 2;
            if (RESERVED_ENV_NAMES.contains(&name.as_str()) && !container_home)
                || policy::sandbox::is_forbidden_env_key(name)
                || RESERVED_ENV_PREFIXES.iter().any(|p| name.starts_with(p))
            {
                return Err(format!(
                    "env name '{name}' is reserved and cannot be declared"
                ));
            }
            match (var.from, &var.value) {
                (EnvSource::Literal, Some(v))
                    if v.len() <= MAX_LITERAL_ENV_BYTES && !v.chars().any(char::is_control) => {}
                (EnvSource::Literal, _) => {
                    return Err(format!(
                        "env '{name}' from literal needs a value of at most {MAX_LITERAL_ENV_BYTES} bytes without control characters"
                    ));
                }
                (EnvSource::Vault, Some(_)) => {
                    return Err(format!(
                        "env '{name}' comes from the vault and must not carry a value in the manifest"
                    ));
                }
                (EnvSource::Vault, None) => {}
            }
        }
        // A run looks its action up by name.
        let mut names = std::collections::BTreeSet::new();
        for action in &self.actions {
            let ctx = |reason: String| format!("action '{}': {reason}", action.name);
            if !names.insert(action.name.as_str()) {
                return Err(ctx("is declared twice".to_string()));
            }
            if let Some(cmd) = &action.command {
                validate_host_command(cmd, "command").map_err(ctx)?;
            }
            if action.setup {
                if self.runtime.tier != 3 || self.source.is_none() {
                    return Err(ctx("setup needs a tier 3 plugin with a source".to_string()));
                }
                if action
                    .params
                    .values()
                    .any(|p| !matches!(p.kind(), ParamKind::Enum | ParamKind::Bool))
                {
                    return Err(ctx(
                        "a setup action takes only enum and bool parameters".to_string()
                    ));
                }
            }
            if self.runtime.tier == 3 && self.host_command(action).is_none() {
                return Err(ctx(
                    "a tier 3 action needs runtime.host or its own command".to_string()
                ));
            }
            if action.outputs.len() > MAX_ACTION_OUTPUTS {
                return Err(ctx(format!(
                    "declares more than {MAX_ACTION_OUTPUTS} outputs"
                )));
            }
            for out in &action.outputs {
                validate_output_glob(&out.path_glob).map_err(ctx)?;
                let ingest = out.ingest_as.as_str();
                let known = matches!(ingest, "finding_candidate" | "sarif" | "artifact")
                    || ingest
                        .strip_prefix("asset_")
                        .is_some_and(|k| asset_kind_for(k).is_some());
                if !known {
                    return Err(ctx(format!(
                        "unsupported ingest_as '{ingest}' (expected finding_candidate, asset_<kind> or artifact)"
                    )));
                }
                let fits = match out.target() {
                    IngestTarget::Findings => matches!(
                        out.format,
                        OutputFormat::Sarif | OutputFormat::Json | OutputFormat::Jsonl
                    ),
                    IngestTarget::Assets(_) => {
                        matches!(out.format, OutputFormat::Json | OutputFormat::Jsonl)
                    }
                    IngestTarget::Artifact => true,
                };
                if !fits {
                    return Err(ctx(format!(
                        "format '{}' cannot be ingested as '{ingest}'",
                        out.format.as_str()
                    )));
                }
            }
            for (name, param) in &action.params {
                let pctx = |reason: &str| ctx(format!("parameter '{name}' {reason}"));
                if !is_valid_param_name(name) {
                    return Err(pctx("has an invalid name"));
                }
                if BUILTIN_PLACEHOLDERS.contains(&name.as_str()) || name == PROXY_PLACEHOLDER {
                    return Err(pctx("uses a name the runner reserves"));
                }
                if !PARAM_TYPES.contains(&param.param_type.as_str()) {
                    return Err(pctx(&format!(
                        "has unsupported type '{}' (expected one of: {})",
                        param.param_type,
                        PARAM_TYPES.join(", ")
                    )));
                }
                let kind = param.kind();
                if kind == ParamKind::Enum {
                    if param.values.is_empty() || param.values.len() > MAX_ENUM_VALUES {
                        return Err(pctx("of type enum needs 1..=64 values"));
                    }
                    if param.values.iter().any(|v| !is_plain_token(v, 256)) {
                        return Err(pctx(
                            "has an enum value that is empty, too long or has control characters",
                        ));
                    }
                } else if !param.values.is_empty() {
                    return Err(pctx("declares values but is not an enum"));
                }
                if let Some(flag) = &param.flag
                    && !is_valid_flag(flag)
                {
                    return Err(pctx("has a flag that is not -x or --name"));
                }
                if kind == ParamKind::Bool && param.flag.is_none() {
                    return Err(pctx("of type bool needs a flag"));
                }
                if kind == ParamKind::Bool && param.scope_checked {
                    return Err(pctx("of type bool cannot be scope_checked"));
                }
                let whole = format!("{{{{{name}}}}}");
                let referenced_inline = action
                    .args_template
                    .iter()
                    .any(|a| a != &whole && a.contains(&whole));
                let expands =
                    matches!(kind, ParamKind::Bool | ParamKind::List) || param.flag.is_some();
                if expands
                    && (referenced_inline || !action.args_template.iter().any(|a| a == &whole))
                {
                    return Err(pctx(
                        "is a bool, a list or has a flag, so args_template must hold it as a whole argument: \"{{name}}\"",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn load_from_dir(dir: impl AsRef<Path>) -> Result<(Self, String), ManifestError> {
        let dir = dir.as_ref();
        let canonical_dir = fs::canonicalize(dir)?;
        let canonical_manifest = resolve_contained_manifest_path(&canonical_dir)?;
        let raw = read_bounded_utf8_file(
            &canonical_manifest,
            MAX_PLUGIN_MANIFEST_BYTES,
            "<unknown>",
            "plugin.yaml",
        )?;
        let manifest: Self = serde_yaml_ng::from_str(&raw)?;
        manifest.validate()?;
        let canonical_guide = resolve_contained_guide_path(&canonical_dir, &manifest)?;
        let guide = read_bounded_utf8_file(
            &canonical_guide,
            MAX_PLUGIN_GUIDE_BYTES,
            &manifest.id,
            "guide",
        )?;
        Ok((manifest, guide))
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.api_version != "penta/v1" {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: format!("unsupported apiVersion '{}'", self.api_version),
            });
        }
        if !is_valid_plugin_id(&self.id) {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "id must be 1..=64 ASCII characters starting with [a-z0-9] and containing only [a-z0-9_-]".to_string(),
            });
        }
        if self.name.trim().is_empty() {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "name is required".to_string(),
            });
        }
        if self.summary.chars().count() > 120 {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "summary must be concise (<= 120 chars)".to_string(),
            });
        }
        let network_modes = if self.runtime.tier == 3 {
            HOST_NETWORK_MODES
        } else {
            ALLOWED_NETWORK_MODES
        };
        if !network_modes.contains(&self.runtime.network.as_str()) {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: format!(
                    "unsupported runtime.network '{}' (expected one of: {})",
                    self.runtime.network,
                    network_modes.join(", ")
                ),
            });
        }
        if !ALLOWED_FILESYSTEM_MODES.contains(&self.runtime.filesystem.as_str()) {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: format!(
                    "unsupported runtime.filesystem '{}' (expected one of: {})",
                    self.runtime.filesystem,
                    ALLOWED_FILESYSTEM_MODES.join(", ")
                ),
            });
        }
        match self.runtime.tier {
            1 => {
                if self.runtime.binary.is_none() && self.runtime.mcp.is_none() {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: "tier 1 plugin must declare either runtime.binary or runtime.mcp"
                            .to_string(),
                    });
                }
            }
            2 => {
                let Some(container) = &self.runtime.container else {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: "tier 2 plugin must declare runtime.container".to_string(),
                    });
                };
                let valid_pin =
                    container
                        .image
                        .split_once("@sha256:")
                        .is_some_and(|(img, digest)| {
                            !img.trim().is_empty() && is_valid_sha256_hex(digest)
                        });
                if !valid_pin {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason:
                            "tier 2 container image must be pinned with @sha256:<64-lowercase-hex>"
                                .to_string(),
                    });
                }
                if container
                    .user
                    .as_deref()
                    .is_some_and(|u| !is_valid_container_user(u))
                {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: "runtime.container.user must be a numeric uid or uid:gid"
                            .to_string(),
                    });
                }
                if container.entrypoint.iter().any(|tok| {
                    tok.is_empty()
                        || tok.chars().any(char::is_control)
                        || tok.split('/').any(|seg| seg == "..")
                }) {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: "runtime.container.entrypoint tokens must be non-empty, free of control characters and of '..' segments"
                            .to_string(),
                    });
                }
                if container
                    .workdir
                    .as_deref()
                    .is_some_and(|d| !is_valid_container_workdir(d))
                {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: "runtime.container.workdir must be an absolute path of letters, digits, '/', '.', '_' and '-'"
                            .to_string(),
                    });
                }
            }
            3 => {
                if self.runtime.host.is_none() && self.runtime.skill.is_none() {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: "tier 3 plugin must declare runtime.host or runtime.skill"
                            .to_string(),
                    });
                }
                if self.runtime.binary.is_some()
                    || self.runtime.mcp.is_some()
                    || self.runtime.container.is_some()
                {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: "tier 3 plugin must not declare runtime.binary, runtime.mcp or runtime.container".to_string(),
                    });
                }
            }
            other => {
                return Err(ManifestError::Invalid {
                    id: self.id.clone(),
                    reason: format!("unsupported runtime.tier {other} (expected 1, 2 or 3)"),
                });
            }
        }
        if self.runtime.tier != 3
            && (self.runtime.host.is_some()
                || self.runtime.skill.is_some()
                || self.actions.iter().any(|a| a.command.is_some()))
        {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: "runtime.host, runtime.skill and actions[].command need tier 3".to_string(),
            });
        }
        self.validate_extensions()
            .map_err(|reason| ManifestError::Invalid {
                id: self.id.clone(),
                reason,
            })?;
        if let Some(bin) = &self.runtime.binary {
            validate_binary_entrypoint(&bin.entrypoint).map_err(|reason| {
                ManifestError::Invalid {
                    id: self.id.clone(),
                    reason,
                }
            })?;
            for (plat, art) in &bin.artifacts {
                if !is_valid_sha256_hex(&art.sha256) {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: format!(
                            "platform '{plat}' sha256 must be a 64-character lowercase hex digest"
                        ),
                    });
                }
                validate_artifact_url(plat, &art.url).map_err(|reason| ManifestError::Invalid {
                    id: self.id.clone(),
                    reason,
                })?;
                if has_unsupported_archive_ext(&art.url) {
                    return Err(ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: format!(
                            "platform '{plat}' archive URL '{}' uses an unsupported installer format (use .tar.gz, .tgz, .zip, raw binary, or Tier 2 container)",
                            art.url
                        ),
                    });
                }
            }
        }
        if let Some(mcp) = &self.runtime.mcp
            && !ALLOWED_MCP_TRANSPORTS.contains(&mcp.transport.as_str())
        {
            return Err(ManifestError::Invalid {
                id: self.id.clone(),
                reason: format!(
                    "unsupported runtime.mcp.transport '{}' (expected one of: {})",
                    mcp.transport,
                    ALLOWED_MCP_TRANSPORTS.join(", ")
                ),
            });
        }
        for action in &self.actions {
            for arg in &action.args_template {
                let placeholders = extract_template_placeholders(arg).map_err(|reason| {
                    ManifestError::Invalid {
                        id: self.id.clone(),
                        reason: format!("action '{}': {reason}", action.name),
                    }
                })?;
                for param in placeholders {
                    let builtin = match self.runtime.tier {
                        3 => BUILTIN_PLACEHOLDERS.contains(&param),
                        1 => param == PROXY_PLACEHOLDER && self.runtime.network == "proxy_required",
                        _ => false,
                    };
                    if !builtin && !action.params.contains_key(param) {
                        return Err(ManifestError::Invalid {
                            id: self.id.clone(),
                            reason: format!(
                                "action '{}' references undeclared parameter '{{{{{param}}}}}'",
                                action.name
                            ),
                        });
                    }
                }
            }
        }
        validate_strict_relative_path(&self.guide, "guide").map_err(|reason| {
            ManifestError::Invalid {
                id: self.id.clone(),
                reason,
            }
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn git_hosts_on_this_machine_or_a_private_network_are_named_private() {
        for url in [
            "https://localhost/o/r",
            "https://app.localhost/o/r",
            "https://127.0.0.1:8443/o/r",
            "https://10.1.2.3/o/r",
            "https://172.16.0.9/o/r",
            "https://192.168.1.1/o/r",
            "https://169.254.169.254/o/r",
            "https://0.0.0.0/o/r",
            "https://[::1]/o/r",
            "https://[fd12:3456::1]/o/r",
            "https://[fe80::1]/o/r",
            "https://[::ffff:10.0.0.1]/o/r",
            "https://100.64.0.1/o/r",
            "https://100.127.255.254/o/r",
            "https://0.1.2.3/o/r",
            "https://[64:ff9b::a00:1]/o/r",
            "https://[64:ff9b::7f00:1]/o/r",
            "https://[2002:c0a8:101::1]/o/r",
            "https://gitlab/o/r",
            "https://git.local/o/r",
            "https://git.corp.lan./o/r",
            "https://git.internal/o/r",
            "https://git.home.arpa/o/r",
            "https://192.0.0.8/o/r",
            "https://198.18.0.1/o/r",
            "https://198.19.255.1/o/r",
            "https://[2001::1]/o/r",
            "https://[fec0::1]/o/r",
        ] {
            assert!(git_host_is_private(url), "{url}");
        }
        for url in [
            "https://github.com/o/r",
            "https://172.32.0.1/o/r",
            "https://8.8.8.8/o/r",
            "https://[2606:4700::1]/o/r",
            "https://100.128.0.1/o/r",
            "https://[64:ff9b::808:808]/o/r",
            "https://[2002:0808:0808::1]/o/r",
            "https://198.20.0.1/o/r",
            "https://192.0.2.1/o/r",
            "https://[2001:db8::1]/o/r",
            "https://git.example.com/o/r",
            "https://notlocal.com/o/r",
        ] {
            assert!(!git_host_is_private(url), "{url}");
        }
    }

    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_tmp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("penta-manifest-{label}-{nanos}-{seq}"))
    }

    const VALID_PLUGIN_YAML: &str = r#"apiVersion: penta/v1
id: sample-tool
name: Sample Tool
version: 1.0.0
summary: Minimal test plugin manifest
license: MIT
risk: passive
runtime:
  tier: 1
  network: proxy_required
  filesystem: workspace_ro
  binary:
    entrypoint: sample-tool
    artifacts:
      linux-amd64:
        url: https://example.com/releases/sample-tool.tar.gz
        sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
guide: GUIDE.md
"#;

    #[cfg(unix)]
    #[test]
    fn load_from_dir_rejects_symlink_escaping_plugin_yaml() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp("symlink-manifest");
        let outside = unique_tmp("symlink-manifest-outside");
        fs::create_dir_all(&dir)?;
        fs::create_dir_all(&outside)?;

        let outside_yaml = outside.join("plugin.yaml");
        fs::write(&outside_yaml, VALID_PLUGIN_YAML)?;
        fs::write(dir.join("GUIDE.md"), "# Guide\n")?;
        symlink(&outside_yaml, dir.join("plugin.yaml"))?;

        let res = PluginManifest::load_from_dir(&dir);
        assert!(
            matches!(res, Err(ManifestError::Invalid { .. })),
            "symlinked plugin.yaml escaping plugin dir must be rejected, got: {res:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }

    #[test]
    fn load_from_dir_rejects_oversized_manifest_and_guide() -> Result<(), Box<dyn std::error::Error>>
    {
        // Oversized plugin.yaml (> 1 MiB)
        let manifest_dir = unique_tmp("oversized-manifest");
        fs::create_dir_all(&manifest_dir)?;
        let mut big_yaml = VALID_PLUGIN_YAML.as_bytes().to_vec();
        big_yaml.resize(usize::try_from(MAX_PLUGIN_MANIFEST_BYTES)? + 16, b' ');
        fs::write(manifest_dir.join("plugin.yaml"), big_yaml)?;
        fs::write(manifest_dir.join("GUIDE.md"), "# Guide\n")?;
        let res = PluginManifest::load_from_dir(&manifest_dir);
        assert!(
            matches!(res, Err(ManifestError::Invalid { .. })),
            "oversized plugin.yaml must be rejected, got: {res:?}"
        );

        // Oversized GUIDE.md (> 2 MiB)
        let guide_dir = unique_tmp("oversized-guide");
        fs::create_dir_all(&guide_dir)?;
        fs::write(guide_dir.join("plugin.yaml"), VALID_PLUGIN_YAML)?;
        let big_guide = vec![b'A'; usize::try_from(MAX_PLUGIN_GUIDE_BYTES)? + 16];
        fs::write(guide_dir.join("GUIDE.md"), big_guide)?;
        let guide_res = PluginManifest::load_from_dir(&guide_dir);
        assert!(
            matches!(guide_res, Err(ManifestError::Invalid { .. })),
            "oversized GUIDE.md must be rejected, got: {guide_res:?}"
        );

        let _ = fs::remove_dir_all(&manifest_dir);
        let _ = fs::remove_dir_all(&guide_dir);
        Ok(())
    }
}
