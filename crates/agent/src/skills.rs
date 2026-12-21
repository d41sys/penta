//! Built-in and workspace-confined Markdown security review playbooks (`skills/<id>/SKILL.md`).
//! The built-in texts live in `crates/agent/playbooks/<id>.md` and are compiled in.

use std::path::Path;

use policy::WorkspaceRoot;
use serde::{Deserialize, Serialize};

/// Maximum permitted size of a custom playbook Markdown file (256 KiB).
pub const MAX_SKILL_MARKDOWN_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookSkill {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub category: String,
    pub builtin: bool,
    pub markdown: String,
}

const BUILTIN_SKILLS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "api-surface-review",
        "API Surface & Endpoint Review",
        "Structured checklist for mapping in-scope origins, REST/GraphQL routes, and auth boundaries.",
        "Recon",
        include_str!("../playbooks/api-surface-review.md"),
    ),
    (
        "authorization-role-diff",
        "Role & Object Authorization Audit",
        "Systematic OWASP WSTG-ATHZ-04 workflow using sealed Vault credentials and Repeater Role Diff.",
        "Authorization",
        include_str!("../playbooks/authorization-role-diff.md"),
    ),
    (
        "jwt-session-hardening",
        "JWT & Session Hardening Review",
        "OWASP WSTG-SESS-10 verification steps for token signatures, claims, and cookie flags.",
        "Authentication",
        include_str!("../playbooks/jwt-session-hardening.md"),
    ),
    (
        "ssrf-redirect-guard",
        "Outbound Fetch & Redirect Boundary Check",
        "Verify URL-fetching endpoints enforce destination allowlists and dial-time IP validation.",
        "Network",
        include_str!("../playbooks/ssrf-redirect-guard.md"),
    ),
    (
        "source-code-sink-review",
        "Source Code Sink Review",
        "Trace untrusted input to dangerous sinks in a repository and cite the exact lines.",
        "Code",
        include_str!("../playbooks/source-code-sink-review.md"),
    ),
    (
        "binary-triage-checklist",
        "Binary & Firmware Triage",
        "First-pass triage of a binary: protections, strings, secrets, update path and risky imports.",
        "Binary",
        include_str!("../playbooks/binary-triage-checklist.md"),
    ),
    (
        "cloud-config-review",
        "Cloud & Infrastructure Configuration Review",
        "Review identity, network exposure and secret handling of a cloud or infrastructure setup.",
        "Cloud",
        include_str!("../playbooks/cloud-config-review.md"),
    ),
    (
        "ai-feature-abuse-review",
        "AI Feature Abuse Review",
        "Review LLM-backed features for prompt injection, tool abuse and unsafe output handling.",
        "AI",
        include_str!("../playbooks/ai-feature-abuse-review.md"),
    ),
    (
        "finding-retest-closure",
        "Finding Retest & Remediation Verification",
        "Re-verify remediated issues without overwriting original proof-of-concept evidence.",
        "Verification",
        include_str!("../playbooks/finding-retest-closure.md"),
    ),
    (
        "ad-kerberos-assessment",
        "Active Directory & Kerberos Assessment",
        "Assess a Windows domain's Kerberos, delegation, certificate and signing posture from exposure and exported configuration, without guessing or cracking credentials.",
        "Active Directory",
        include_str!("../playbooks/ad-kerberos-assessment.md"),
    ),
    (
        "oauth-oidc-flow-review",
        "OAuth 2.0 & OpenID Connect Flow Review",
        "Test authorization-code, implicit and device flows for redirect, state, PKCE, scope and token-binding weaknesses.",
        "Authentication",
        include_str!("../playbooks/oauth-oidc-flow-review.md"),
    ),
    (
        "saml-sso-review",
        "SAML Single Sign-On Review",
        "Check SAML service providers for signature wrapping, assertion replay, audience and XML parsing flaws.",
        "Authentication",
        include_str!("../playbooks/saml-sso-review.md"),
    ),
    (
        "jwt-key-confusion-forgery",
        "JWT Forgery & Key-Handling Attacks",
        "Try algorithm confusion, weak secrets, header-injected keys and key-id abuse against token verification.",
        "Authentication",
        include_str!("../playbooks/jwt-key-confusion-forgery.md"),
    ),
    (
        "k8s-rbac-escape-review",
        "Kubernetes RBAC & Container Escape Review",
        "Review cluster roles, service-account reach, pod security and node exposure for privilege escalation paths.",
        "Cloud",
        include_str!("../playbooks/k8s-rbac-escape-review.md"),
    ),
    (
        "cicd-pipeline-review",
        "CI/CD Pipeline Security Review",
        "Review build pipelines for injectable workflows, over-broad tokens, unpinned actions and secret exposure.",
        "Supply Chain",
        include_str!("../playbooks/cicd-pipeline-review.md"),
    ),
    (
        "android-app-review",
        "Android App Review",
        "Decompile and test an Android app for exported components, insecure storage, weak transport and embedded secrets.",
        "Mobile",
        include_str!("../playbooks/android-app-review.md"),
    ),
    (
        "ios-app-review",
        "iOS App Review",
        "Test an iOS app's storage, transport, URL handling and entitlements from a decrypted bundle and its traffic.",
        "Mobile",
        include_str!("../playbooks/ios-app-review.md"),
    ),
    (
        "request-smuggling-review",
        "HTTP Request Smuggling & Desync Review",
        "Probe front-end and back-end disagreement over message framing: length headers, chunking, HTTP/2 downgrade.",
        "Network",
        include_str!("../playbooks/request-smuggling-review.md"),
    ),
    (
        "web-cache-poisoning-review",
        "Web Cache Poisoning & Deception Review",
        "Find unkeyed inputs that change a cached response, and paths that make private pages cacheable.",
        "Web",
        include_str!("../playbooks/web-cache-poisoning-review.md"),
    ),
    (
        "graphql-security-review",
        "GraphQL API Security Review",
        "Test introspection, authorization per resolver, query cost, batching and injection in GraphQL endpoints.",
        "API",
        include_str!("../playbooks/graphql-security-review.md"),
    ),
    (
        "grpc-security-review",
        "gRPC Service Security Review",
        "Enumerate services through reflection or definitions and test authentication, authorization and input handling per method.",
        "API",
        include_str!("../playbooks/grpc-security-review.md"),
    ),
    (
        "websocket-security-review",
        "WebSocket Security Review",
        "Test handshake origin checks, per-message authorization, injection and cross-site hijacking of WebSocket channels.",
        "Web",
        include_str!("../playbooks/websocket-security-review.md"),
    ),
    (
        "ssrf-cloud-metadata",
        "SSRF & Cloud Metadata Exposure",
        "Prove whether server-side fetches can reach instance metadata, internal services and link-local addresses.",
        "Network",
        include_str!("../playbooks/ssrf-cloud-metadata.md"),
    ),
    (
        "deserialization-review",
        "Insecure Deserialization Review",
        "Find where untrusted bytes become objects, and show reachability of dangerous classes without running payloads that harm the target.",
        "Code",
        include_str!("../playbooks/deserialization-review.md"),
    ),
    (
        "race-condition-testing",
        "Race Condition & Limit-Overrun Testing",
        "Find time-of-check/time-of-use gaps in redeem, transfer, vote and rate-limited flows with synchronized request bursts.",
        "Web",
        include_str!("../playbooks/race-condition-testing.md"),
    ),
    (
        "supply-chain-dependency-review",
        "Software Supply Chain & Dependency Review",
        "Inventory dependencies, find known-vulnerable and confusable packages, and check lockfile, registry and build integrity.",
        "Supply Chain",
        include_str!("../playbooks/supply-chain-dependency-review.md"),
    ),
    (
        "llm-agent-tool-abuse",
        "LLM Agent & Tool-Calling Abuse Review",
        "Test agents that call tools for indirect prompt injection, confused-deputy actions, memory poisoning and data exfiltration channels.",
        "AI",
        include_str!("../playbooks/llm-agent-tool-abuse.md"),
    ),
    (
        "firmware-extraction-analysis",
        "Firmware Extraction & Analysis",
        "Unpack a firmware image, inventory its contents, and look for credentials, update-path weaknesses and risky services.",
        "Binary",
        include_str!("../playbooks/firmware-extraction-analysis.md"),
    ),
    (
        "smart-contract-audit",
        "Smart Contract Audit",
        "Review Solidity contracts for access control, reentrancy, arithmetic and oracle flaws; use static analysis and property fuzzing.",
        "Blockchain",
        include_str!("../playbooks/smart-contract-audit.md"),
    ),
    (
        "tls-pki-review",
        "TLS & PKI Review",
        "Grade a service's protocol versions, ciphers and certificates, and review how certificates are issued, pinned and renewed.",
        "Network",
        include_str!("../playbooks/tls-pki-review.md"),
    ),
    (
        "aws-iam-review",
        "AWS Identity & Access Review",
        "Review IAM policies, trust relationships, public resources and logging for privilege escalation and exposure.",
        "Cloud",
        include_str!("../playbooks/aws-iam-review.md"),
    ),
    (
        "azure-entra-review",
        "Azure & Entra ID Review",
        "Review Entra ID roles, app registrations, conditional access and Azure resource exposure.",
        "Cloud",
        include_str!("../playbooks/azure-entra-review.md"),
    ),
    (
        "gcp-iam-review",
        "Google Cloud IAM Review",
        "Review GCP IAM bindings, service accounts, project exposure and organization policy.",
        "Cloud",
        include_str!("../playbooks/gcp-iam-review.md"),
    ),
    (
        "container-image-review",
        "Container Image Review",
        "Inspect images for vulnerable packages, baked-in secrets, root users, and risky layers before deployment.",
        "Infrastructure",
        include_str!("../playbooks/container-image-review.md"),
    ),
    (
        "iac-misconfiguration-review",
        "Infrastructure-as-Code Misconfiguration Review",
        "Review Terraform, CloudFormation and Kubernetes manifests for exposure and weak defaults before they are applied.",
        "Infrastructure",
        include_str!("../playbooks/iac-misconfiguration-review.md"),
    ),
    (
        "secrets-exposure-hunt",
        "Secrets Exposure Hunt",
        "Find credentials in repositories, history, artifacts and responses, then check whether they still work within scope.",
        "Code",
        include_str!("../playbooks/secrets-exposure-hunt.md"),
    ),
    (
        "business-logic-abuse",
        "Business Logic Abuse Review",
        "Test workflows for step skipping, price and quantity tampering, state confusion and abuse of legitimate features.",
        "Web",
        include_str!("../playbooks/business-logic-abuse.md"),
    ),
    (
        "file-upload-review",
        "File Upload Security Review",
        "Test upload handlers for type confusion, executable content, path traversal, size abuse and stored script execution.",
        "Web",
        include_str!("../playbooks/file-upload-review.md"),
    ),
    (
        "xxe-injection-review",
        "XML External Entity Review",
        "Test every XML-consuming feature for external entity, DTD and entity-expansion handling.",
        "Web",
        include_str!("../playbooks/xxe-injection-review.md"),
    ),
    (
        "ssti-review",
        "Server-Side Template Injection Review",
        "Detect template engines that evaluate user input, identify the engine, and show impact safely.",
        "Web",
        include_str!("../playbooks/ssti-review.md"),
    ),
    (
        "sql-injection-review",
        "SQL & NoSQL Injection Review",
        "Find injectable parameters by response differences, confirm with safe payloads, and trace them in source.",
        "Web",
        include_str!("../playbooks/sql-injection-review.md"),
    ),
    (
        "xss-csrf-cors-review",
        "XSS, CSRF & CORS Review",
        "Test browser-side trust: script injection, request forgery protections and cross-origin resource sharing.",
        "Web",
        include_str!("../playbooks/xss-csrf-cors-review.md"),
    ),
    (
        "password-reset-mfa-review",
        "Password Reset & MFA Flow Review",
        "Test account recovery and second-factor flows for takeover, enumeration and bypass.",
        "Authentication",
        include_str!("../playbooks/password-reset-mfa-review.md"),
    ),
    (
        "open-redirect-path-traversal-review",
        "Open Redirect & Path Traversal Review",
        "Test redirect targets and file-path parameters for escapes, encodings and normalization differences.",
        "Web",
        include_str!("../playbooks/open-redirect-path-traversal-review.md"),
    ),
    (
        "api-rate-limit-mass-assignment",
        "API Rate Limit & Mass Assignment Review",
        "Check API resource limits, object property handling and excessive data exposure.",
        "API",
        include_str!("../playbooks/api-rate-limit-mass-assignment.md"),
    ),
    (
        "subdomain-takeover-exposure-review",
        "External Exposure & Subdomain Takeover Review",
        "Enumerate in-scope names, find dangling records and forgotten services, and check what each exposes.",
        "Recon",
        include_str!("../playbooks/subdomain-takeover-exposure-review.md"),
    ),
    (
        "log-monitoring-detection-review",
        "Detection & Logging Coverage Review",
        "Check that the attacks tested here would have been seen: log sources, alert rules and response paths.",
        "Verification",
        include_str!("../playbooks/log-monitoring-detection-review.md"),
    ),
    (
        "memory-forensics-triage",
        "Memory & Artifact Forensics Triage",
        "Triage a memory image or suspicious artifact for processes, network use, persistence and known malicious patterns.",
        "Binary",
        include_str!("../playbooks/memory-forensics-triage.md"),
    ),
    (
        "fuzzing-harness-triage",
        "Fuzzing & Crash Triage",
        "Plan a bounded fuzzing run for a parser or binary, then triage crashes into reachable, exploitable and noise.",
        "Binary",
        include_str!("../playbooks/fuzzing-harness-triage.md"),
    ),
];

/// Return all built-in playbooks merged with any custom workspace `skills/<id>/SKILL.md` files,
/// strictly confined inside `workspace_dir` (refusing symlinks) and sorted deterministically by `id`.
#[must_use]
pub fn list_playbook_skills(workspace_dir: Option<&Path>) -> Vec<PlaybookSkill> {
    let mut skills: Vec<PlaybookSkill> = BUILTIN_SKILLS
        .iter()
        .map(|(id, name, summary, category, md)| PlaybookSkill {
            id: (*id).to_string(),
            name: (*name).to_string(),
            summary: (*summary).to_string(),
            category: (*category).to_string(),
            builtin: true,
            markdown: (*md).to_string(),
        })
        .collect();

    let Some(ws) = workspace_dir else {
        return skills;
    };
    for (package, id, markdown) in crate::skill_packages::enabled_package_skills(ws) {
        if skills.iter().any(|s| s.id == id) {
            continue;
        }
        let name = skill_title(&markdown).unwrap_or(&id).to_string();
        skills.push(PlaybookSkill {
            id,
            name,
            summary: format!("From playbook package {package}"),
            category: "Package".to_string(),
            builtin: false,
            markdown,
        });
    }
    let Ok(root) = WorkspaceRoot::open(ws) else {
        return skills;
    };
    let Ok(canon_ws) = std::fs::canonicalize(ws) else {
        return skills;
    };
    let skills_dir = ws.join("skills");
    let Ok(skills_meta) = std::fs::symlink_metadata(&skills_dir) else {
        return skills;
    };
    if skills_meta.file_type().is_symlink() || !skills_meta.file_type().is_dir() {
        return skills;
    }
    let Ok(canon_skills) = std::fs::canonicalize(&skills_dir) else {
        return skills;
    };
    if !canon_skills.starts_with(&canon_ws) {
        return skills;
    }

    let Ok(entries) = std::fs::read_dir(&skills_dir) else {
        return skills;
    };

    let mut candidate_ids: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        let name_os = entry.file_name();
        let Some(id) = name_os.to_str() else {
            continue;
        };
        if !is_safe_skill_id(id) {
            continue;
        }
        let skill_file = entry.path().join("SKILL.md");
        let Ok(file_meta) = std::fs::symlink_metadata(&skill_file) else {
            continue;
        };
        if file_meta.file_type().is_symlink()
            || !file_meta.file_type().is_file()
            || file_meta.len() > MAX_SKILL_MARKDOWN_BYTES as u64
        {
            continue;
        }
        candidate_ids.push(id.to_string());
    }
    candidate_ids.sort();

    for id in candidate_ids {
        let rel = format!("skills/{id}/SKILL.md");
        if let Ok(markdown) = root.read_to_string(&rel) {
            if markdown.trim().is_empty() || markdown.len() > MAX_SKILL_MARKDOWN_BYTES {
                continue;
            }
            let title = markdown
                .lines()
                .find_map(|l| l.strip_prefix("# ").map(str::trim))
                .filter(|t| !t.is_empty())
                .unwrap_or(&id)
                .to_string();
            let custom = PlaybookSkill {
                id: id.clone(),
                name: title,
                summary: "Custom workspace methodology playbook".to_string(),
                category: "Custom".to_string(),
                builtin: false,
                markdown,
            };
            if let Some(existing) = skills.iter_mut().find(|s| s.id == id) {
                *existing = custom;
            } else {
                skills.push(custom);
            }
        }
    }

    skills
}

/// Lower-case words of `text`, stemmed alike on both sides of a match (a plural and its singular
/// compare equal), without short words and the most common English ones.
fn match_words(text: &str) -> std::collections::BTreeSet<String> {
    const STOP: &[&str] = &[
        "the", "and", "for", "with", "that", "this", "from", "into", "are", "was", "all", "any",
        "can", "not", "but", "its", "has", "have", "use", "using", "test", "tests", "check",
        "find", "review", "each", "than", "then", "when", "which", "what", "how", "our", "you",
        "your", "does", "should", "must", "only", "also", "may", "one", "per", "see", "app",
        "please", "need", "want", "run", "look", "here", "there", "been", "would", "were", "will",
        "about", "over", "them", "they", "their", "some", "more", "most", "just", "like", "very",
        "nothing", "match", "matches", "who", "why", "where", "make", "made", "get", "got", "too",
    ];
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 3)
        .map(str::to_ascii_lowercase)
        .filter(|w| !STOP.contains(&w.as_str()))
        .map(|w| {
            if let Some(stem) = w.strip_suffix("ies").filter(|s| s.len() >= 3) {
                format!("{stem}y")
            } else if let Some(stem) = w.strip_suffix('s').filter(|s| s.len() >= 4) {
                stem.to_string()
            } else {
                w
            }
        })
        .collect()
}

/// Lowest [`rank_playbooks`] score that counts as a match: one distinctive word in a playbook's
/// name or summary, or several in its body.
pub const MIN_PLAYBOOK_MATCH: f32 = 5.0;

/// The playbooks whose id, name, summary and text best match `text` (a goal, objective or
/// question), best first, at most `limit`, each scoring at least `min_score`.
///
/// Every distinct word of `text` scores by how rare it is among the playbooks (a word in every
/// playbook scores nothing), three times as much in the id, name or summary as in the body.
/// Ties go to the smaller id, so the order is stable.
#[must_use]
pub fn rank_playbooks<'a>(
    skills: &'a [PlaybookSkill],
    text: &str,
    limit: usize,
    min_score: f32,
) -> Vec<&'a PlaybookSkill> {
    let query = match_words(text);
    if query.is_empty() || skills.is_empty() || limit == 0 {
        return Vec::new();
    }
    let docs: Vec<(
        std::collections::BTreeSet<String>,
        std::collections::BTreeSet<String>,
    )> = skills
        .iter()
        .map(|s| {
            (
                match_words(&format!("{} {} {}", s.id, s.name, s.summary)),
                match_words(&s.markdown),
            )
        })
        .collect();
    let total = skills.len() as f32;
    let mut scored: Vec<(f32, &PlaybookSkill)> = Vec::new();
    for (skill, (head, body)) in skills.iter().zip(&docs) {
        let mut score = 0.0_f32;
        for word in &query {
            let in_head = head.contains(word);
            let in_body = in_head || body.contains(word);
            if !in_body {
                continue;
            }
            let df = docs
                .iter()
                .filter(|(h, b)| h.contains(word) || b.contains(word))
                .count() as f32;
            score += (total / df).ln() * if in_head { 3.0 } else { 1.0 };
        }
        if score >= min_score {
            scored.push((score, skill));
        }
    }
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
    scored.into_iter().take(limit).map(|(_, s)| s).collect()
}

fn skill_title(markdown: &str) -> Option<&str> {
    markdown
        .lines()
        .find_map(|l| l.strip_prefix("# ").map(str::trim))
        .filter(|t| !t.is_empty())
}

/// Save a custom Markdown playbook under `<workspace>/skills/<id>/SKILL.md` confined by `WorkspaceRoot`.
pub fn save_playbook_skill(
    workspace_dir: &Path,
    id: &str,
    markdown: &str,
) -> Result<PlaybookSkill, String> {
    let clean_id = id.trim().to_ascii_lowercase();
    if !is_safe_skill_id(&clean_id) {
        return Err(
            "skill id must be 2..48 lowercase letters, digits, or hyphens (no path separators)"
                .to_string(),
        );
    }
    if markdown.trim().is_empty() {
        return Err("skill markdown must not be empty".to_string());
    }
    if markdown.len() > MAX_SKILL_MARKDOWN_BYTES {
        return Err(format!(
            "skill markdown exceeds maximum size of {MAX_SKILL_MARKDOWN_BYTES} bytes"
        ));
    }

    let skills_dir = workspace_dir.join("skills");
    if let Ok(meta) = std::fs::symlink_metadata(&skills_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err("workspace skills directory must not be a symlink".to_string());
    }

    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    let rel = format!("skills/{clean_id}/SKILL.md");
    root.write_bytes(&rel, markdown.as_bytes())
        .map_err(|e| e.to_string())?;

    let title = markdown
        .lines()
        .find_map(|l| l.strip_prefix("# ").map(str::trim))
        .filter(|t| !t.is_empty())
        .unwrap_or(&clean_id)
        .to_string();
    Ok(PlaybookSkill {
        id: clean_id,
        name: title,
        summary: "Custom workspace methodology playbook".to_string(),
        category: "Custom".to_string(),
        builtin: false,
        markdown: markdown.to_string(),
    })
}

/// Most files, total bytes, bytes per file and directory depth of an installed skill folder.
pub const MAX_SKILL_FILES: usize = 512;
pub const MAX_SKILL_TOTAL_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_SKILL_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_SKILL_DEPTH: usize = 8;
/// File extensions a skill folder may carry (documents, data and helper scripts).
pub const SKILL_FILE_EXTENSIONS: &[&str] = &[
    "md", "txt", "json", "yml", "yaml", "toml", "csv", "js", "cjs", "mjs", "py",
];

/// What [`install_skill_folder`] copied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSkillFolder {
    pub id: String,
    pub files: usize,
    pub bytes: u64,
    /// Files left out because their extension is not allowed or they are hidden.
    pub skipped: Vec<String>,
}

pub(crate) fn allowed_skill_file(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    !name.starts_with('.')
        && name.rsplit_once('.').is_some_and(|(_, ext)| {
            SKILL_FILE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
        })
}

pub(crate) fn safe_rel_component(part: &str) -> bool {
    !part.is_empty()
        && part != "."
        && part != ".."
        && part.len() <= 128
        && !part
            .chars()
            .any(|c| c.is_control() || c == '\\' || c == ':')
}

/// Copy a whole skill folder (its `SKILL.md` and companion files) into
/// `<workspace>/skills/<id>/` through [`WorkspaceRoot`], replacing an earlier copy.
///
/// Refused: a symlink anywhere, more than [`MAX_SKILL_FILES`] files or
/// [`MAX_SKILL_TOTAL_BYTES`] bytes, a file over [`MAX_SKILL_FILE_BYTES`], deeper than
/// [`MAX_SKILL_DEPTH`], or no `SKILL.md`. Hidden files and other extensions are skipped.
pub fn install_skill_folder(
    workspace_dir: &Path,
    id: &str,
    source_dir: &Path,
) -> Result<InstalledSkillFolder, String> {
    if !is_safe_skill_id(id) {
        return Err(format!("'{id}' is not a valid skill id"));
    }
    if is_builtin_skill_id(id) {
        return Err(format!(
            "'{id}' is a built-in playbook; an installed skill cannot replace it"
        ));
    }
    let meta = std::fs::symlink_metadata(source_dir).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("the skill folder must be a directory, not a symlink".to_string());
    }
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    let mut skipped = Vec::new();
    let mut total: u64 = 0;
    let mut stack = vec![(source_dir.to_path_buf(), String::new(), 0usize)];
    while let Some((dir, rel_dir, depth)) = stack.pop() {
        if depth > MAX_SKILL_DEPTH {
            return Err(format!(
                "the skill folder is deeper than {MAX_SKILL_DEPTH} levels"
            ));
        }
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .map_err(|e| e.to_string())?
            .flatten()
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let Ok(name) = entry.file_name().into_string() else {
                return Err("the skill folder has a file name that is not UTF-8".to_string());
            };
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            if !safe_rel_component(&name) {
                return Err(format!("unsafe file name in the skill folder: {rel:?}"));
            }
            let m = std::fs::symlink_metadata(entry.path()).map_err(|e| e.to_string())?;
            if m.file_type().is_symlink() {
                return Err(format!("the skill folder contains a symlink: {rel}"));
            }
            if m.is_dir() {
                if name.starts_with('.') {
                    skipped.push(rel);
                } else {
                    stack.push((entry.path(), rel, depth + 1));
                }
                continue;
            }
            if !m.is_file() || !allowed_skill_file(&rel) {
                skipped.push(rel);
                continue;
            }
            if m.len() > MAX_SKILL_FILE_BYTES {
                return Err(format!(
                    "{rel} is larger than {} KiB",
                    MAX_SKILL_FILE_BYTES / 1024
                ));
            }
            total += m.len();
            if total > MAX_SKILL_TOTAL_BYTES {
                return Err(format!(
                    "the skill folder is larger than {} MiB",
                    MAX_SKILL_TOTAL_BYTES / (1024 * 1024)
                ));
            }
            files.push((rel, entry.path()));
            if files.len() > MAX_SKILL_FILES {
                return Err(format!(
                    "the skill folder has more than {MAX_SKILL_FILES} files"
                ));
            }
        }
    }
    if !files.iter().any(|(rel, _)| rel == "SKILL.md") {
        return Err("the skill folder has no SKILL.md".to_string());
    }

    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    let canon_ws = std::fs::canonicalize(workspace_dir).map_err(|e| e.to_string())?;
    let staging_rel = format!("skills/.incoming-{id}");
    let staging = canon_ws.join(&staging_rel);
    if std::fs::symlink_metadata(&staging).is_ok() {
        remove_confined_dir(&canon_ws, &staging)?;
    }
    for (rel, path) in &files {
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        if bytes.len() as u64 > MAX_SKILL_FILE_BYTES {
            return Err(format!("{rel} grew while it was copied"));
        }
        root.write_bytes(format!("{staging_rel}/{rel}"), &bytes)
            .map_err(|e| e.to_string())?;
    }
    let target = canon_ws.join("skills").join(id);
    if std::fs::symlink_metadata(&target).is_ok() {
        remove_confined_dir(&canon_ws, &target)?;
    }
    std::fs::rename(&staging, &target).map_err(|e| e.to_string())?;
    Ok(InstalledSkillFolder {
        id: id.to_string(),
        files: files.len(),
        bytes: total,
        skipped,
    })
}

/// Remove the skill folder `skills/<id>` an installed plugin copied there; no folder is fine.
/// An id no skill can have (install refuses it) has no folder to remove.
pub fn remove_skill_folder(workspace_dir: &Path, id: &str) -> Result<(), String> {
    if !is_safe_skill_id(id) {
        return Ok(());
    }
    let canon_ws = std::fs::canonicalize(workspace_dir).map_err(|e| e.to_string())?;
    let target = canon_ws.join("skills").join(id);
    match std::fs::symlink_metadata(&target) {
        Ok(_) => remove_confined_dir(&canon_ws, &target),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Remove `dir` when it is a real directory inside `canon_ws/skills` (never a symlink).
fn remove_confined_dir(canon_ws: &Path, dir: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return Err(format!("{} is a symlink", dir.display()));
    }
    let canon = std::fs::canonicalize(dir).map_err(|e| e.to_string())?;
    if !canon.starts_with(canon_ws.join("skills")) || canon == canon_ws.join("skills") {
        return Err("refusing to remove a directory outside skills/".to_string());
    }
    std::fs::remove_dir_all(&canon).map_err(|e| e.to_string())
}

/// Checked path of `skills/<id>/<rel>`: no `..`, no symlink on the way, allowed extension.
fn skill_companion_path(workspace_dir: &Path, id: &str, rel: &str) -> Result<String, String> {
    if !is_safe_skill_id(id) {
        return Err(format!("'{id}' is not a valid skill id"));
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() > MAX_SKILL_DEPTH + 1 || !parts.iter().all(|p| safe_rel_component(p)) {
        return Err(format!("'{rel}' is not a file inside the skill"));
    }
    if !allowed_skill_file(rel) {
        return Err(format!("'{rel}' is not a skill document or script"));
    }
    let mut cur = workspace_dir.join("skills").join(id);
    for part in std::iter::once("").chain(parts.iter().copied()) {
        if !part.is_empty() {
            cur.push(part);
        }
        let meta = std::fs::symlink_metadata(&cur).map_err(|_| format!("'{rel}' was not found"))?;
        if meta.file_type().is_symlink() {
            return Err(format!("'{rel}' goes through a symlink"));
        }
    }
    Ok(format!("skills/{id}/{rel}"))
}

/// Read one companion file of an installed skill (referenced from its `SKILL.md`), on demand.
pub fn read_skill_companion(workspace_dir: &Path, id: &str, rel: &str) -> Result<String, String> {
    let path = skill_companion_path(workspace_dir, id, rel)?;
    let meta = std::fs::symlink_metadata(workspace_dir.join(&path)).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > MAX_SKILL_FILE_BYTES {
        return Err(format!("'{rel}' is not a file of at most 1 MiB"));
    }
    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    root.read_to_string(&path).map_err(|e| e.to_string())
}

/// Relative paths of every allowed file in an installed skill, sorted.
#[must_use]
pub fn list_skill_files(workspace_dir: &Path, id: &str) -> Vec<String> {
    if !is_safe_skill_id(id) {
        return Vec::new();
    }
    let base = workspace_dir.join("skills").join(id);
    if std::fs::symlink_metadata(&base).map_or(true, |m| m.file_type().is_symlink() || !m.is_dir())
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut stack = vec![(base, String::new(), 0usize)];
    while let Some((dir, rel_dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let Ok(m) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() && depth < MAX_SKILL_DEPTH && !name.starts_with('.') {
                stack.push((entry.path(), rel, depth + 1));
            } else if m.is_file() && allowed_skill_file(&rel) && out.len() < MAX_SKILL_FILES {
                out.push(rel);
            }
        }
    }
    out.sort();
    out
}

/// Whether `id` names a built-in playbook.
#[must_use]
pub fn is_builtin_skill_id(id: &str) -> bool {
    BUILTIN_SKILLS.iter().any(|(b, ..)| *b == id)
}

pub(crate) fn is_safe_skill_id(id: &str) -> bool {
    (2..=48).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    fn builtin() -> Vec<PlaybookSkill> {
        list_playbook_skills(None)
    }

    #[test]
    fn there_are_many_builtin_playbooks_each_complete() {
        let all = builtin();
        assert!(all.len() >= 39, "{} playbooks", all.len());
        let ids: BTreeSet<_> = all.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids.len(), all.len(), "ids are unique");
        for skill in &all {
            assert!(is_safe_skill_id(&skill.id), "{}", skill.id);
            assert!(!skill.summary.trim().is_empty(), "{}", skill.id);
            assert!(
                skill.markdown.starts_with(&format!("# {}\n", skill.name)),
                "{} starts with its name",
                skill.id
            );
            for part in ["## Objective", "## Checklist", "## Penta tools"] {
                assert!(skill.markdown.contains(part), "{} lacks {part}", skill.id);
            }
            assert!(
                skill.markdown.len() < 16 * 1024,
                "{} fits the prompt cap",
                skill.id
            );
        }
    }

    /// Names of every tool, plugin and plugin action a playbook may point to.
    fn known_tool_names() -> (
        BTreeSet<String>,
        std::collections::BTreeMap<String, BTreeSet<String>>,
    ) {
        let mut tools: BTreeSet<String> = crate::autonomous::agent_tool_schemas()
            .into_iter()
            .map(|t| t.name)
            .collect();
        tools.extend(
            [
                "active_scan",
                "browser_xss_check",
                "code_review",
                "cve_lookup",
                "desync_probe",
                "intruder_attack",
                "oast_create_payload",
                "oast_poll",
                "race_burst",
                "secret_scan",
                "tls_grade",
                "read_repo_file",
                "list_repo_files",
                "exploit_search",
            ]
            .map(String::from),
        );
        let plugins_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
        let mut plugins = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(plugins_dir).expect("examples/plugins") {
            let entry = entry.expect("entry");
            let id = entry.file_name().to_string_lossy().into_owned();
            let yaml = std::fs::read_to_string(entry.path().join("plugin.yaml")).expect("manifest");
            let actions = yaml
                .lines()
                .filter_map(|l| l.strip_prefix("  - name: "))
                .map(|a| a.trim().to_string())
                .collect();
            plugins.insert(id, actions);
        }
        (tools, plugins)
    }

    #[test]
    fn every_tool_a_playbook_names_exists() {
        let (tools, plugins) = known_tool_names();
        let backticked = |line: &str| -> Vec<String> {
            line.split('`')
                .skip(1)
                .step_by(2)
                .map(String::from)
                .collect()
        };
        for skill in builtin() {
            let section = skill
                .markdown
                .split("## Penta tools\n")
                .nth(1)
                .expect("tools section");
            assert!(
                section.lines().filter(|l| l.starts_with("- ")).count() >= 3
                    || skill.id == "finding-retest-closure"
                    || skill.id == "jwt-session-hardening",
                "{}",
                skill.id
            );
            for line in section.lines().filter(|l| l.starts_with("- ")) {
                let names = backticked(line);
                if let Some(rest) = line.strip_prefix("- plugin ") {
                    let (ids, action) = rest.split_once(", action ").expect("plugin line shape");
                    let action = action.split('`').nth(1).expect("action");
                    let ids = backticked(ids);
                    assert!(!ids.is_empty());
                    assert!(
                        ids.iter()
                            .any(|id| plugins.get(id).is_some_and(|a| a.contains(action))),
                        "{}: no plugin among {ids:?} has action {action}",
                        skill.id
                    );
                } else {
                    assert_eq!(names.len(), 1, "{}: {line}", skill.id);
                    assert!(
                        tools.contains(&names[0]),
                        "{}: unknown tool {}",
                        skill.id,
                        names[0]
                    );
                }
            }
        }
    }

    #[test]
    fn no_playbook_recommends_guessing_passwords() {
        for skill in builtin() {
            let text = skill.markdown.to_ascii_lowercase();
            for banned in [
                "hydra",
                "password spray",
                "brute-force login",
                "kerberoast ",
                "use the key",
                "use a found",
                "call the provider with",
                "identity call",
                "ask the provider",
            ] {
                assert!(!text.contains(banned), "{} mentions {banned}", skill.id);
            }
        }
    }

    #[test]
    fn ranking_finds_the_playbook_that_fits_the_words() {
        let all = builtin();
        let top = |q: &str| {
            rank_playbooks(&all, q, 3, MIN_PLAYBOOK_MATCH)
                .first()
                .map(|s| s.id.clone())
        };
        assert_eq!(
            top("Kerberos service tickets in the domain").as_deref(),
            Some("ad-kerberos-assessment")
        );
        assert_eq!(
            top("smuggling via Transfer-Encoding and Content-Length").as_deref(),
            Some("request-smuggling-review")
        );
        assert_eq!(
            top("GraphQL introspection and query depth").as_deref(),
            Some("graphql-security-review")
        );
        assert_eq!(
            top("audit the Solidity reentrancy in our vault contract").as_deref(),
            Some("smart-contract-audit")
        );
        assert_eq!(
            top("S3 bucket policy and IAM PassRole escalation").as_deref(),
            Some("aws-iam-review")
        );
        assert_eq!(top("zzzz qqqq nothing matches here"), None);
        assert!(rank_playbooks(&all, "", 3, 0.0).is_empty());
    }

    #[test]
    fn ranking_is_stable_and_bounded() {
        let all = builtin();
        let a = rank_playbooks(&all, "token signature oauth redirect", 4, 1.0);
        let b = rank_playbooks(&all, "token signature oauth redirect", 4, 1.0);
        assert_eq!(a, b);
        assert!(a.len() <= 4);
        assert!(rank_playbooks(&all, "token oauth", 0, 0.0).is_empty());
    }
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn skill_source(label: &str) -> std::io::Result<std::path::PathBuf> {
        let src = unique_temp_dir(label);
        std::fs::create_dir_all(src.join("unit-review"))?;
        std::fs::write(src.join("SKILL.md"), "# Audit\nSee unit-review/plan.md\n")?;
        std::fs::write(src.join("unit-review/plan.md"), "plan")?;
        std::fs::write(src.join("advise.cjs"), "console.log(1)")?;
        std::fs::write(src.join("logo.png"), [0u8, 1, 2])?;
        std::fs::write(src.join(".env"), "SECRET=1")?;
        Ok(src)
    }

    #[test]
    fn a_skill_folder_removes_once_and_a_second_removal_is_fine()
    -> Result<(), Box<dyn std::error::Error>> {
        let ws = unique_temp_dir("remove-ws");
        std::fs::create_dir_all(&ws)?;
        let src = skill_source("remove-src")?;
        install_skill_folder(&ws, "security-audit", &src)?;
        remove_skill_folder(&ws, "security-audit")?;
        assert!(!ws.join("skills/security-audit").exists());
        remove_skill_folder(&ws, "security-audit")?;
        // An id no skill can have names no folder; it is not an error and removes nothing.
        std::fs::create_dir_all(ws.join("skills/keep"))?;
        remove_skill_folder(&ws, "foo_bar")?;
        remove_skill_folder(&ws, "../keep")?;
        assert!(ws.join("skills/keep").exists());
        Ok(())
    }

    #[test]
    fn skill_folder_is_copied_whole_with_companions_read_on_demand()
    -> Result<(), Box<dyn std::error::Error>> {
        let ws = unique_temp_dir("folder-ws");
        std::fs::create_dir_all(&ws)?;
        let src = skill_source("folder-src")?;
        let done = install_skill_folder(&ws, "security-audit", &src)?;
        assert_eq!(done.files, 3);
        assert!(done.skipped.contains(&"logo.png".to_string()));
        assert!(done.skipped.contains(&".env".to_string()));
        assert_eq!(
            list_skill_files(&ws, "security-audit"),
            vec!["SKILL.md", "advise.cjs", "unit-review/plan.md"]
        );
        assert_eq!(
            read_skill_companion(&ws, "security-audit", "unit-review/plan.md")?,
            "plan"
        );
        assert!(
            list_playbook_skills(Some(&ws))
                .iter()
                .any(|s| s.id == "security-audit")
        );
        // A second install replaces the first, leaving no staging directory behind.
        std::fs::remove_file(src.join("advise.cjs"))?;
        install_skill_folder(&ws, "security-audit", &src)?;
        assert!(!ws.join("skills/security-audit/advise.cjs").exists());
        assert!(!ws.join("skills/.incoming-security-audit").exists());
        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&src);
        Ok(())
    }

    #[test]
    fn hostile_skill_folders_and_paths_are_refused() -> Result<(), Box<dyn std::error::Error>> {
        let ws = unique_temp_dir("hostile-ws");
        std::fs::create_dir_all(&ws)?;
        let src = skill_source("hostile-src")?;
        install_skill_folder(&ws, "audit", &src)?;
        for rel in [
            "../../etc/passwd",
            "unit-review/../SKILL.md",
            "/etc/hosts",
            "a\nb.md",
            "logo.png",
            "",
        ] {
            assert!(
                read_skill_companion(&ws, "audit", rel).is_err(),
                "{rel:?} must be refused"
            );
        }
        assert!(read_skill_companion(&ws, "../x", "SKILL.md").is_err());
        assert!(install_skill_folder(&ws, "../escape", &src).is_err());
        // A repository cannot claim a built-in playbook's id.
        let builtin = BUILTIN_SKILLS[0].0;
        assert!(install_skill_folder(&ws, builtin, &src).is_err_and(|e| e.contains("built-in")));
        assert!(!ws.join("skills").join(builtin).exists());

        let big = skill_source("hostile-big")?;
        std::fs::write(
            big.join("huge.md"),
            vec![b'a'; MAX_SKILL_FILE_BYTES as usize + 1],
        )?;
        assert!(install_skill_folder(&ws, "big", &big).is_err_and(|e| e.contains("larger")));

        let none = unique_temp_dir("hostile-none");
        std::fs::create_dir_all(&none)?;
        std::fs::write(none.join("README.md"), "x")?;
        assert!(install_skill_folder(&ws, "none", &none).is_err_and(|e| e.contains("SKILL.md")));

        #[cfg(unix)]
        {
            let linked = skill_source("hostile-link")?;
            std::os::unix::fs::symlink("/etc/hosts", linked.join("hosts.md"))?;
            assert!(
                install_skill_folder(&ws, "linked", &linked).is_err_and(|e| e.contains("symlink"))
            );
            assert!(!ws.join("skills/linked").exists());
            // A symlink planted inside an installed skill is not followed.
            std::os::unix::fs::symlink("/etc/hosts", ws.join("skills/audit/hosts.md"))?;
            assert!(read_skill_companion(&ws, "audit", "hosts.md").is_err());
            let _ = std::fs::remove_dir_all(&linked);
        }
        for d in [&ws, &src, &big, &none] {
            let _ = std::fs::remove_dir_all(d);
        }
        Ok(())
    }

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("penta-skills-{label}-{nanos}"))
    }

    #[test]
    fn lists_builtin_skills_and_saves_custom_skill_safely() -> Result<(), Box<dyn std::error::Error>>
    {
        let builtins = list_playbook_skills(None);
        assert!(builtins.len() >= 5);

        let dir = unique_temp_dir("basic");
        std::fs::create_dir_all(&dir)?;

        assert!(save_playbook_skill(&dir, "../escape", "# Bad").is_err());
        let saved = save_playbook_skill(
            &dir,
            "custom-graphql",
            "# GraphQL Review\n\nCheck depth limits.",
        )?;
        assert_eq!(saved.id, "custom-graphql");
        assert!(!saved.builtin);

        let all = list_playbook_skills(Some(&dir));
        assert!(all.iter().any(|s| s.id == "custom-graphql"));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn rejects_empty_and_oversized_markdown_and_sorts_custom_skills_deterministically()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("bounds-order");
        std::fs::create_dir_all(&dir)?;

        assert!(save_playbook_skill(&dir, "empty-md", "").is_err());
        assert!(save_playbook_skill(&dir, "ws-md", "   \n\t  ").is_err());

        let too_large = "a".repeat(MAX_SKILL_MARKDOWN_BYTES + 1);
        assert!(save_playbook_skill(&dir, "too-large", &too_large).is_err());

        save_playbook_skill(&dir, "zeta-check", "# Zeta")?;
        save_playbook_skill(&dir, "alpha-check", "# Alpha")?;
        save_playbook_skill(&dir, "mid-check", "# Mid")?;

        let custom_ids: Vec<String> = list_playbook_skills(Some(&dir))
            .into_iter()
            .filter(|s| !s.builtin)
            .map(|s| s.id)
            .collect();
        assert_eq!(custom_ids, vec!["alpha-check", "mid-check", "zeta-check"]);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_skills_dir_and_skill_entries() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let outside = unique_temp_dir("outside");
        let outside_skill = outside.join("escaped-skill");
        std::fs::create_dir_all(&outside_skill)?;
        std::fs::write(outside_skill.join("SKILL.md"), "# Escaped Skill\n\nSecret")?;

        // Case 1: <ws>/skills is a symlink pointing outside the workspace
        let ws1 = unique_temp_dir("ws-symlink-dir");
        std::fs::create_dir_all(&ws1)?;
        symlink(&outside, ws1.join("skills"))?;
        let list1 = list_playbook_skills(Some(&ws1));
        assert!(!list1.iter().any(|s| s.id == "escaped-skill"));
        assert!(save_playbook_skill(&ws1, "new-skill", "# Blocked").is_err());

        // Case 2: <ws>/skills/<id> is a symlink pointing outside the workspace
        let ws2 = unique_temp_dir("ws-symlink-entry");
        std::fs::create_dir_all(ws2.join("skills"))?;
        symlink(&outside_skill, ws2.join("skills").join("escaped-skill"))?;
        let list2 = list_playbook_skills(Some(&ws2));
        assert!(!list2.iter().any(|s| s.id == "escaped-skill"));

        let _ = std::fs::remove_dir_all(&outside);
        let _ = std::fs::remove_dir_all(&ws1);
        let _ = std::fs::remove_dir_all(&ws2);
        Ok(())
    }
}
