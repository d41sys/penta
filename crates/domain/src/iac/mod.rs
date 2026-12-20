//! Infrastructure-as-code rule engine: Dockerfiles, Kubernetes manifests and Terraform (HCL).
//!
//! Each file kind is parsed into its own structure (instructions, YAML documents with line
//! positions, HCL blocks), and a catalogue of rules ([`RULES`]) checks that structure, not the
//! raw text: a rule reads `securityContext.privileged` of a container, the `ingress` blocks of a
//! security group, the last `USER` of a build stage. A finding names the resource, the file and
//! the line range of the offending setting, and a fix. Nothing is run or rendered; a Helm
//! template or a Terraform module is read as the text it is.
//!
//! A finding can be silenced where it is raised with a comment, `penta:ignore=<rule-id>[,…]`,
//! optionally `exp=YYYY-MM-DD` (after which it no longer silences):
//!
//! - on the line above the setting or at the end of its line, for that setting;
//! - on the line above the resource, document or build stage (`resource "…" "…" {`, a YAML
//!   document's first key, `FROM`), for everything in it;
//! - `penta:ignore-file=<rule-id>` anywhere, for the whole file.

mod dockerfile;
mod hcl;
mod k8s;
mod terraform;
mod yamlpos;

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::code_review::{CodeReviewError, ConfinedRepo};
use crate::review::{Engine, Level, ReviewFinding, fingerprint_for, is_vendored};

/// Largest file read, in bytes.
pub const MAX_IAC_FILE_BYTES: u64 = 1024 * 1024;
/// Most findings one scan keeps.
pub const MAX_IAC_FINDINGS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IacSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl IacSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The SARIF level the severity maps to.
    #[must_use]
    pub const fn level(self) -> Level {
        match self {
            Self::Critical | Self::High => Level::Error,
            Self::Medium => Level::Warning,
            Self::Low => Level::Note,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IacKind {
    Dockerfile,
    Kubernetes,
    Terraform,
}

impl IacKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dockerfile => "dockerfile",
            Self::Kubernetes => "kubernetes",
            Self::Terraform => "terraform",
        }
    }
}

/// One rule of the catalogue.
#[derive(Debug, Clone, Copy)]
pub struct IacRule {
    pub id: &'static str,
    pub kind: IacKind,
    pub severity: IacSeverity,
    pub title: &'static str,
    pub cwe: &'static str,
    /// What to change.
    pub resolution: &'static str,
}

macro_rules! rule {
    ($id:literal, $kind:ident, $sev:ident, $cwe:literal, $title:literal, $fix:literal) => {
        IacRule {
            id: $id,
            kind: IacKind::$kind,
            severity: IacSeverity::$sev,
            title: $title,
            cwe: $cwe,
            resolution: $fix,
        }
    };
}

/// Every rule the engine checks.
pub const RULES: &[IacRule] = &[
    rule!(
        "IAC-DOCKER-001",
        Dockerfile,
        Medium,
        "CWE-1357",
        "Base image is not pinned to a version",
        "Name a specific tag or, better, a digest: `FROM image:1.2.3@sha256:…`."
    ),
    rule!(
        "IAC-DOCKER-002",
        Dockerfile,
        High,
        "CWE-250",
        "Container runs as root",
        "Add a `USER` instruction naming an unprivileged user before the entrypoint."
    ),
    rule!(
        "IAC-DOCKER-003",
        Dockerfile,
        Medium,
        "CWE-494",
        "ADD downloads from a URL",
        "Download with `curl` in a `RUN` step, verify a checksum, or `COPY` a file from the build context."
    ),
    rule!(
        "IAC-DOCKER-004",
        Dockerfile,
        Low,
        "CWE-710",
        "ADD used where COPY is enough",
        "Use `COPY` for local files; `ADD` also unpacks archives and fetches URLs."
    ),
    rule!(
        "IAC-DOCKER-005",
        Dockerfile,
        High,
        "CWE-494",
        "Script downloaded and piped into a shell",
        "Download to a file, verify its checksum or signature, then run it."
    ),
    rule!(
        "IAC-DOCKER-006",
        Dockerfile,
        Low,
        "CWE-693",
        "No HEALTHCHECK in the final stage",
        "Add a `HEALTHCHECK` so the platform can detect a hung container."
    ),
    rule!(
        "IAC-DOCKER-007",
        Dockerfile,
        High,
        "CWE-798",
        "Secret set with ENV or ARG",
        "Pass secrets at run time or with BuildKit `--mount=type=secret`; never bake them into a layer."
    ),
    rule!(
        "IAC-DOCKER-008",
        Dockerfile,
        Medium,
        "CWE-732",
        "Files made world-writable",
        "Grant the narrowest mode (`chmod 750`), and own files by the runtime user."
    ),
    rule!(
        "IAC-DOCKER-009",
        Dockerfile,
        Low,
        "CWE-284",
        "SSH port exposed",
        "Remove `EXPOSE 22`; use `docker exec` or the platform's shell access instead."
    ),
    rule!(
        "IAC-DOCKER-010",
        Dockerfile,
        Medium,
        "CWE-250",
        "sudo used in a RUN step",
        "Build as root where needed and drop to an unprivileged `USER`; do not install or call sudo."
    ),
    rule!(
        "IAC-DOCKER-011",
        Dockerfile,
        Low,
        "CWE-1357",
        "Package cache left in the image layer",
        "Use `apt-get install --no-install-recommends … && rm -rf /var/lib/apt/lists/*` or `apk add --no-cache`."
    ),
    rule!(
        "IAC-DOCKER-012",
        Dockerfile,
        Medium,
        "CWE-295",
        "TLS certificate verification disabled",
        "Remove `-k`, `--insecure`, `--no-check-certificate` and `--trusted-host`; install the CA instead."
    ),
    rule!(
        "IAC-K8S-001",
        Kubernetes,
        Critical,
        "CWE-250",
        "Privileged container",
        "Set `securityContext.privileged: false`."
    ),
    rule!(
        "IAC-K8S-002",
        Kubernetes,
        Medium,
        "CWE-269",
        "Privilege escalation allowed",
        "Set `securityContext.allowPrivilegeEscalation: false`."
    ),
    rule!(
        "IAC-K8S-003",
        Kubernetes,
        Medium,
        "CWE-250",
        "Container may run as root",
        "Set `securityContext.runAsNonRoot: true` and a non-zero `runAsUser`."
    ),
    rule!(
        "IAC-K8S-004",
        Kubernetes,
        High,
        "CWE-668",
        "Pod shares the host network",
        "Remove `hostNetwork: true`."
    ),
    rule!(
        "IAC-K8S-005",
        Kubernetes,
        High,
        "CWE-668",
        "Pod shares the host PID namespace",
        "Remove `hostPID: true`."
    ),
    rule!(
        "IAC-K8S-006",
        Kubernetes,
        High,
        "CWE-668",
        "Pod shares the host IPC namespace",
        "Remove `hostIPC: true`."
    ),
    rule!(
        "IAC-K8S-007",
        Kubernetes,
        High,
        "CWE-668",
        "hostPath volume mounted",
        "Use a PersistentVolumeClaim, `emptyDir` or a ConfigMap instead of a node path."
    ),
    rule!(
        "IAC-K8S-008",
        Kubernetes,
        Critical,
        "CWE-668",
        "Sensitive node path mounted",
        "Never mount the container runtime socket, `/`, `/etc`, `/proc`, `/sys` or `/var/lib/kubelet`."
    ),
    rule!(
        "IAC-K8S-009",
        Kubernetes,
        High,
        "CWE-250",
        "Dangerous Linux capability added",
        "Remove `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_READ_SEARCH` and `ALL` from `capabilities.add`."
    ),
    rule!(
        "IAC-K8S-010",
        Kubernetes,
        Low,
        "CWE-250",
        "Capabilities are not dropped",
        "Set `securityContext.capabilities.drop: [ALL]` and add back only what the process needs."
    ),
    rule!(
        "IAC-K8S-011",
        Kubernetes,
        Medium,
        "CWE-770",
        "No CPU or memory limit",
        "Set `resources.limits.cpu` and `resources.limits.memory`."
    ),
    rule!(
        "IAC-K8S-012",
        Kubernetes,
        Low,
        "CWE-732",
        "Root filesystem is writable",
        "Set `securityContext.readOnlyRootFilesystem: true` and mount writable volumes where needed."
    ),
    rule!(
        "IAC-K8S-013",
        Kubernetes,
        Medium,
        "CWE-1357",
        "Image is not pinned to a version",
        "Use a specific tag or a digest, not `latest` or no tag."
    ),
    rule!(
        "IAC-K8S-014",
        Kubernetes,
        High,
        "CWE-798",
        "Secret value written in an environment variable",
        "Reference a Secret with `valueFrom.secretKeyRef`."
    ),
    rule!(
        "IAC-K8S-015",
        Kubernetes,
        Medium,
        "CWE-668",
        "hostPort used",
        "Expose the workload with a Service instead of binding a node port."
    ),
    rule!(
        "IAC-K8S-016",
        Kubernetes,
        Low,
        "CWE-1188",
        "Workload in the default namespace",
        "Create a namespace for the application and set `metadata.namespace`."
    ),
    rule!(
        "IAC-K8S-017",
        Kubernetes,
        Medium,
        "CWE-693",
        "No seccomp profile",
        "Set `securityContext.seccompProfile.type: RuntimeDefault`."
    ),
    rule!(
        "IAC-K8S-018",
        Kubernetes,
        High,
        "CWE-269",
        "Role grants wildcard permissions",
        "List the verbs, resources and API groups the subject needs; do not use `*`."
    ),
    rule!(
        "IAC-K8S-019",
        Kubernetes,
        Critical,
        "CWE-269",
        "cluster-admin bound to a non-system subject",
        "Bind a role limited to what the subject does."
    ),
    rule!(
        "IAC-TF-001",
        Terraform,
        High,
        "CWE-284",
        "Security group open to the internet",
        "Restrict `cidr_blocks` to the networks that need access."
    ),
    rule!(
        "IAC-TF-002",
        Terraform,
        High,
        "CWE-732",
        "S3 bucket ACL is public",
        "Use `acl = \"private\"` and a bucket policy for the access that is needed."
    ),
    rule!(
        "IAC-TF-003",
        Terraform,
        High,
        "CWE-732",
        "S3 public access block is off",
        "Set `block_public_acls`, `block_public_policy`, `ignore_public_acls` and `restrict_public_buckets` to true."
    ),
    rule!(
        "IAC-TF-004",
        Terraform,
        High,
        "CWE-284",
        "Database is publicly accessible",
        "Set `publicly_accessible = false` and reach the database from inside the VPC."
    ),
    rule!(
        "IAC-TF-005",
        Terraform,
        Medium,
        "CWE-311",
        "Storage is not encrypted",
        "Set `storage_encrypted = true` (databases) or `encrypted = true` (volumes)."
    ),
    rule!(
        "IAC-TF-006",
        Terraform,
        High,
        "CWE-269",
        "IAM policy allows every action on every resource",
        "Name the actions and resources the principal needs."
    ),
    rule!(
        "IAC-TF-007",
        Terraform,
        Medium,
        "CWE-918",
        "Instance metadata service allows IMDSv1",
        "Add `metadata_options { http_tokens = \"required\" }`."
    ),
    rule!(
        "IAC-TF-008",
        Terraform,
        Medium,
        "CWE-319",
        "Load balancer listener uses plain HTTP",
        "Use `protocol = \"HTTPS\"` with a certificate, or redirect HTTP to HTTPS."
    ),
    rule!(
        "IAC-TF-009",
        Terraform,
        Medium,
        "CWE-320",
        "KMS key rotation is off",
        "Set `enable_key_rotation = true`."
    ),
    rule!(
        "IAC-TF-010",
        Terraform,
        High,
        "CWE-319",
        "Storage account allows plain HTTP",
        "Set `enable_https_traffic_only = true`."
    ),
    rule!(
        "IAC-TF-011",
        Terraform,
        High,
        "CWE-284",
        "Firewall rule open to the internet",
        "Restrict `source_ranges` to the networks that need access."
    ),
    rule!(
        "IAC-TF-012",
        Terraform,
        Critical,
        "CWE-798",
        "Credential written in the configuration",
        "Read the credential from a variable, a secret manager or the environment."
    ),
    rule!(
        "IAC-TF-013",
        Terraform,
        Medium,
        "CWE-319",
        "CloudFront allows plain HTTP",
        "Set `viewer_protocol_policy` to `redirect-to-https` or `https-only`."
    ),
    rule!(
        "IAC-TF-014",
        Terraform,
        Medium,
        "CWE-284",
        "Kubernetes API endpoint is public",
        "Set `endpoint_public_access = false`, or limit `public_access_cidrs`."
    ),
];

#[must_use]
pub fn rule(id: &str) -> Option<&'static IacRule> {
    RULES.iter().find(|r| r.id == id)
}

/// One misconfiguration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacFinding {
    pub rule_id: String,
    pub kind: IacKind,
    pub severity: IacSeverity,
    pub title: String,
    pub message: String,
    pub resolution: String,
    pub cwe: String,
    pub file: String,
    pub start_line: u32,
    pub end_line: u32,
    /// What the setting belongs to: `Deployment/web`, `aws_s3_bucket.logs`, `stage 2 (runtime)`.
    pub resource: String,
    /// The offending line; the value of a secret is replaced.
    pub snippet: String,
    /// First line of the resource, document or build stage: where a block-wide ignore sits.
    pub scope_line: u32,
    /// Line of the `penta:ignore` comment that silenced it; `None` for a finding that stands.
    pub ignored_by: Option<u32>,
}

impl IacFinding {
    /// The finding as the code review engine carries it, for SARIF export and the review list.
    #[must_use]
    pub fn to_review_finding(&self) -> ReviewFinding {
        let mut f = ReviewFinding {
            fingerprint: String::new(),
            rule_id: self.rule_id.clone(),
            level: self.severity.level(),
            cwe: Some(self.cwe.clone()),
            message: format!("{} ({})", self.message, self.resource),
            file: self.file.clone(),
            line: self.start_line,
            col: 1,
            end_line: self.end_line,
            end_col: 1,
            trace: Vec::new(),
            engine: Engine::Builtin,
            tool: String::new(),
            in_diff: false,
            partial_fingerprints: std::collections::BTreeMap::new(),
            suppression: None,
        };
        f.fingerprint = fingerprint_for(&f.rule_id, &f.file, &self.snippet, 0);
        f
    }
}

/// Where [`scan_text`] gets today's date, for ignores that expire.
#[derive(Debug, Clone, Copy)]
pub struct IacOptions<'a> {
    /// `YYYY-MM-DD`; an ignore with a smaller `exp=` no longer silences.
    pub today: &'a str,
}

/// One `penta:ignore` comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoreNote {
    pub file: String,
    pub line: u32,
    /// The rule ids it names (`*` is every rule).
    pub ids: Vec<String>,
    /// It covers the whole file.
    pub whole_file: bool,
    pub silenced: usize,
}

impl IgnoreNote {
    /// An ignore of every rule, or of a whole file: it hides more than one setting, so a
    /// change that adds one deserves a look of its own.
    #[must_use]
    pub fn is_broad(&self) -> bool {
        self.whole_file || self.ids.iter().any(|id| id == "*")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IacReport {
    pub findings: Vec<IacFinding>,
    /// Findings an ignore comment silenced.
    pub suppressed: Vec<IacFinding>,
    /// Every `penta:ignore` comment read, with how many findings it silenced.
    pub ignores: Vec<IgnoreNote>,
    pub scanned: usize,
    pub skipped: Vec<(String, String)>,
    pub truncated: bool,
    pub cancelled: bool,
}

/// The kind of IaC file a path names, from its name alone. A YAML file is a candidate; the
/// content decides whether it is a Kubernetes manifest.
#[must_use]
pub fn kind_of_path(path: &str) -> Option<IacKind> {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    if name == "dockerfile"
        || name == "containerfile"
        || name.starts_with("dockerfile.")
        || name.ends_with(".dockerfile")
    {
        return Some(IacKind::Dockerfile);
    }
    if name.ends_with(".tf") {
        return Some(IacKind::Terraform);
    }
    if name.ends_with(".yaml") || name.ends_with(".yml") {
        return Some(IacKind::Kubernetes);
    }
    None
}

/// A directive of a `penta:ignore` comment.
struct Ignore {
    line: u32,
    ids: Vec<String>,
    expires: Option<String>,
    whole_file: bool,
}

static IGNORE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"penta:ignore(-file)?=([A-Za-z0-9_,*\-]+)(?:\s+exp=(\d{4}-\d{2}-\d{2}))?").ok()
});

fn collect_ignores(kind: IacKind, text: &str) -> Vec<Ignore> {
    let Some(re) = IGNORE_RE.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if !line.contains("penta:ignore") {
            continue;
        }
        let trimmed = line.trim_start();
        let full_comment = trimmed.starts_with('#') || trimmed.starts_with("//");
        // A Dockerfile has no trailing comments: `#` inside an instruction is text.
        if !full_comment
            && (kind == IacKind::Dockerfile || !(line.contains(" #") || line.contains(" //")))
        {
            continue;
        }
        let Some(c) = re.captures(line) else { continue };
        out.push(Ignore {
            line: u32::try_from(i + 1).unwrap_or(u32::MAX),
            ids: c[2].split(',').map(|s| s.trim().to_string()).collect(),
            expires: c.get(3).map(|m| m.as_str().to_string()),
            whole_file: c.get(1).is_some(),
        });
    }
    out
}

enum Silenced {
    No,
    /// Silenced by the ignore at this index.
    Yes(usize),
    /// An ignore names the finding but its date has passed.
    Expired(String),
}

fn silenced(f: &IacFinding, ignores: &[Ignore], today: &str) -> Silenced {
    let mut expired = None;
    for (idx, ig) in ignores.iter().enumerate() {
        if !ig.ids.iter().any(|id| id == "*" || *id == f.rule_id) {
            continue;
        }
        let applies = ig.whole_file
            || (ig.line + 1 >= f.start_line && ig.line <= f.start_line)
            || (ig.line + 1 >= f.scope_line && ig.line <= f.scope_line);
        if !applies {
            continue;
        }
        match &ig.expires {
            Some(exp) if exp.as_str() < today => expired = Some(exp.clone()),
            _ => return Silenced::Yes(idx),
        }
    }
    expired.map_or(Silenced::No, Silenced::Expired)
}

/// Collects findings of one file.
pub(crate) struct Sink<'a> {
    file: &'a str,
    lines: Vec<&'a str>,
    pub(crate) out: Vec<IacFinding>,
}

impl<'a> Sink<'a> {
    pub(crate) fn new(file: &'a str, text: &'a str) -> Self {
        Self {
            file,
            lines: text.lines().collect(),
            out: Vec::new(),
        }
    }

    pub(crate) fn line_text(&self, line: u32) -> &'a str {
        self.lines
            .get((line as usize).saturating_sub(1))
            .copied()
            .unwrap_or("")
    }

    /// Record a finding of `rule_id` on `start..=end`. `snippet` replaces the line's text
    /// where the line holds a secret.
    pub(crate) fn push(
        &mut self,
        rule_id: &'static str,
        resource: &str,
        (start, end): (u32, u32),
        scope_line: u32,
        message: impl Into<String>,
        snippet: Option<String>,
    ) {
        let Some(rule) = rule(rule_id) else { return };
        let start = start.max(1);
        let snippet =
            snippet.unwrap_or_else(|| self.line_text(start).trim().chars().take(200).collect());
        self.out.push(IacFinding {
            rule_id: rule_id.to_string(),
            kind: rule.kind,
            severity: rule.severity,
            title: rule.title.to_string(),
            message: message.into(),
            resolution: rule.resolution.to_string(),
            cwe: rule.cwe.to_string(),
            file: self.file.to_string(),
            start_line: start,
            end_line: end.max(start),
            resource: resource.to_string(),
            snippet,
            scope_line: scope_line.max(1),
            ignored_by: None,
        });
    }
}

/// Whether a name looks like it holds a credential: it ends in a word that names one
/// (`DB_PASSWORD`, `githubToken`, `AWS_SECRET_ACCESS_KEY`). A word inside a longer one
/// (`TOKENIZERS_PARALLELISM`, `PASSENGER_ENV`) or a pointer to a secret (`SECRET_NAME`,
/// `PASSWORD_FILE`) is not.
pub(crate) fn is_secret_name(name: &str) -> bool {
    let mut spaced = String::with_capacity(name.len() + 4);
    let mut prev_lower = false;
    for c in name.chars() {
        if c.is_ascii_uppercase() && prev_lower {
            spaced.push('_');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        spaced.push(c.to_ascii_lowercase());
    }
    let words: Vec<&str> = spaced
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let Some((&last, before)) = words.split_last() else {
        return false;
    };
    match last {
        "password" | "passwd" | "pass" | "passphrase" | "secret" | "secrets" | "token"
        | "tokens" | "credential" | "credentials" | "apikey" | "accesskey" | "privatekey" => true,
        "key" => matches!(
            before.last().copied(),
            Some("api" | "access" | "private" | "secret" | "auth" | "signing" | "encryption")
        ),
        _ => false,
    }
}

/// Check one file's text. `file` is its path (it picks the rule set); nothing is read from disk.
#[must_use]
pub fn scan_text(file: &str, text: &str, options: IacOptions<'_>) -> IacReport {
    let mut report = IacReport::default();
    let Some(kind) = kind_of_path(file) else {
        return report;
    };
    let mut sink = Sink::new(file, text);
    match kind {
        IacKind::Dockerfile => dockerfile::check(&mut sink, text),
        IacKind::Kubernetes => k8s::check(&mut sink, text),
        IacKind::Terraform => terraform::check(&mut sink, text),
    }
    report.scanned = 1;
    let ignores = collect_ignores(kind, text);
    let mut findings = sink.out;
    findings.sort_by(|a, b| {
        (a.start_line, a.rule_id.as_str(), a.resource.as_str()).cmp(&(
            b.start_line,
            b.rule_id.as_str(),
            b.resource.as_str(),
        ))
    });
    findings.dedup_by(|a, b| {
        a.rule_id == b.rule_id && a.start_line == b.start_line && a.resource == b.resource
    });
    let mut silenced_by = vec![0_usize; ignores.len()];
    for mut f in findings {
        match silenced(&f, &ignores, options.today) {
            Silenced::Yes(idx) => {
                silenced_by[idx] += 1;
                f.ignored_by = ignores.get(idx).map(|ig| ig.line);
                report.suppressed.push(f);
            }
            Silenced::Expired(date) => {
                f.message = format!("{} (the ignore for it expired on {date})", f.message);
                report.findings.push(f);
            }
            Silenced::No => report.findings.push(f),
        }
    }
    report.ignores = ignores
        .iter()
        .zip(silenced_by)
        .map(|(ig, silenced)| IgnoreNote {
            file: file.to_string(),
            line: ig.line,
            ids: ig.ids.clone(),
            whole_file: ig.whole_file,
            silenced,
        })
        .collect();
    report
}

/// Whether the file may be IaC, and so is worth reading. A YAML file with no `apiVersion` is
/// not a manifest.
fn worth_scanning(kind: IacKind, text: &str) -> bool {
    kind != IacKind::Kubernetes || (text.contains("apiVersion") && text.contains("kind"))
}

/// Read and check `files` (relative paths) under `repo`. Vendored folders, binary and oversized
/// files are skipped. `cancelled` is asked between files.
#[must_use]
pub fn scan_files(
    repo: &ConfinedRepo,
    files: &[String],
    cancelled: &dyn Fn() -> bool,
    options: IacOptions<'_>,
) -> IacReport {
    let mut report = IacReport::default();
    for file in files {
        if cancelled() {
            report.cancelled = true;
            break;
        }
        let Some(kind) = kind_of_path(file) else {
            continue;
        };
        if is_vendored(file) {
            continue;
        }
        match repo.read_file_to_string_with_limit(file, MAX_IAC_FILE_BYTES) {
            Ok(text) if text.contains('\0') => {
                report.skipped.push((file.clone(), "binary file".into()))
            }
            Ok(text) => {
                if !worth_scanning(kind, &text) {
                    continue;
                }
                let one = scan_text(file, &text, options);
                report.scanned += 1;
                for f in one.findings {
                    if report.findings.len() >= MAX_IAC_FINDINGS {
                        report.truncated = true;
                        break;
                    }
                    report.findings.push(f);
                }
                report.suppressed.extend(one.suppressed);
                report.ignores.extend(one.ignores);
            }
            Err(CodeReviewError::FileTooLarge { limit, .. }) => report
                .skipped
                .push((file.clone(), format!("larger than {} KiB", limit / 1024))),
            Err(e) => report.skipped.push((file.clone(), e.to_string())),
        }
        if report.truncated {
            break;
        }
    }
    report
}

/// `scan_text` with no expiry, for hotspot ranking: an ignore always counts there, and the
/// report says which ones were used.
#[must_use]
pub fn hotspot_scan(file: &str, text: &str) -> IacReport {
    scan_text(
        file,
        text,
        IacOptions {
            today: "0000-00-00",
        },
    )
}

#[cfg(test)]
mod tests;
