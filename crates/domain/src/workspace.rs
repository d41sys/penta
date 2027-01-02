//! Portable engagement workspace folder management (`penta.yaml`, `notes.md`, `findings/*.md`).

use std::fs;
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};

/// Maximum accepted byte size for a workspace `penta.yaml` manifest (1 MiB).
pub const MAX_WORKSPACE_MANIFEST_BYTES: u64 = 1024 * 1024;

use serde::{Deserialize, Serialize};

use crate::events::OperatingMode;
use crate::export::{ExportRedactor, lookup_living_remediation, markdown};
use crate::store::FindingRecord;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceScopeConfig {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub allow_loopback_lab: bool,
    /// Hard NIST SP 800-82 Rev. 3 passive-only safety lock persisted in `penta.yaml`.
    #[serde(default)]
    pub passive_only_lock: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub name: String,
    pub mode: OperatingMode,
    pub scope: WorkspaceScopeConfig,
    #[serde(default)]
    pub plugins: Vec<String>,
    #[serde(default, skip_serializing_if = "WorkspaceStorageConfig::is_unbounded")]
    pub storage: WorkspaceStorageConfig,
}

/// Bounds on what the workspace keeps on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceStorageConfig {
    /// Most bytes all stored bodies and proofs may take; unbounded when absent. A write that
    /// would pass it fails, and nothing already stored is removed. Each process counts what it
    /// writes itself: a helper (`penta-cli mcp serve`, which an agent session starts) does not see
    /// the app's writes made since its count, so the limit can be overshot while one runs.
    #[serde(default)]
    pub max_blob_bytes: Option<u64>,
}

impl WorkspaceStorageConfig {
    fn is_unbounded(&self) -> bool {
        self.max_blob_bytes.is_none()
    }
}

/// Portable engagement folder layout (`penta.yaml`, `workspace.sqlite`, `blobs/`, `findings/`, `plugins/`, `notes.md`).
/// The database is the one [`crate::workspace_database`] names when the layout is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLayout {
    pub root: PathBuf,
    pub config_file: PathBuf,
    pub db_file: PathBuf,
    pub notes_file: PathBuf,
    pub blobs_dir: PathBuf,
    pub findings_dir: PathBuf,
    pub plugins_dir: PathBuf,
}

impl WorkspaceLayout {
    #[must_use]
    pub fn from_root(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        Self {
            config_file: root.join("penta.yaml"),
            db_file: crate::workspace_database(&root),
            notes_file: root.join("notes.md"),
            blobs_dir: root.join("blobs"),
            findings_dir: root.join("findings"),
            plugins_dir: root.join("plugins"),
            root,
        }
    }
}

/// Initialize a portable, zero-bloat Penta engagement workspace on disk.
pub fn init_workspace(
    root: &Path,
    name: &str,
    scope_hosts: &[String],
) -> io::Result<WorkspaceLayout> {
    init_workspace_with_passive_lock(root, name, scope_hosts, false)
}

/// Initialize a portable Penta engagement workspace on disk with an explicit NIST SP 800-82
/// `passive_only_lock` setting persisted into `penta.yaml`.
pub fn init_workspace_with_passive_lock(
    root: &Path,
    name: &str,
    scope_hosts: &[String],
    passive_only_lock: bool,
) -> io::Result<WorkspaceLayout> {
    let layout = WorkspaceLayout::from_root(root);

    fs::create_dir_all(&layout.blobs_dir)?;
    fs::create_dir_all(&layout.findings_dir)?;
    fs::create_dir_all(&layout.plugins_dir)?;

    if !layout.config_file.exists() {
        // In the database as well as the person's record, so that it is still on when the
        // folder is moved or copied. Before the manifest, so that a failure is tried again.
        if crate::new_workspaces_local_only() {
            crate::WorkspaceStore::open(&layout.db_file)
                .and_then(|store| store.set_local_only(true))
                .map_err(io::Error::other)?;
        }
        let allow_loopback_lab = scope_hosts
            .iter()
            .any(|h| h.starts_with("127.0.0.1") || h.starts_with("localhost"));
        let manifest = WorkspaceManifest {
            api_version: "penta/v1".to_string(),
            name: name.to_string(),
            mode: OperatingMode::GuidedLearn,
            scope: WorkspaceScopeConfig {
                allow: scope_hosts.to_vec(),
                deny: Vec::new(),
                allow_loopback_lab,
                passive_only_lock,
            },
            plugins: Vec::new(),
            storage: WorkspaceStorageConfig::default(),
        };
        let yaml = serde_yaml_ng::to_string(&manifest).map_err(io::Error::other)?;
        fs::write(&layout.config_file, yaml)?;
    }

    if !layout.notes_file.exists() {
        let notes = format!(
            "# {name} — Engagement Notes\n\n## Scope\n\n- Target hosts configured in `penta.yaml`.\n\n## Observations\n\n- Capture manual terminal observations, interesting headers, and hypotheses here.\n"
        );
        fs::write(&layout.notes_file, notes)?;
    }

    Ok(layout)
}

pub fn load_manifest(layout: &WorkspaceLayout) -> io::Result<WorkspaceManifest> {
    serde_yaml_ng::from_str(&read_manifest(layout)?).map_err(io::Error::other)
}

/// Replace the `scope` of `penta.yaml` with `scope`, leaving every other line as it is. A
/// passive-only lock the file already has stays on.
pub fn set_manifest_scope(
    layout: &WorkspaceLayout,
    scope: &WorkspaceScopeConfig,
) -> io::Result<()> {
    #[derive(Serialize)]
    struct Block<'a> {
        scope: &'a WorkspaceScopeConfig,
    }
    let raw = read_manifest(layout)?;
    let mut wanted: WorkspaceManifest = serde_yaml_ng::from_str(&raw).map_err(io::Error::other)?;
    wanted.scope = WorkspaceScopeConfig {
        passive_only_lock: scope.passive_only_lock || wanted.scope.passive_only_lock,
        ..scope.clone()
    };
    let block = serde_yaml_ng::to_string(&Block {
        scope: &wanted.scope,
    })
    .map_err(io::Error::other)?;

    let mut text = String::with_capacity(raw.len() + block.len());
    let mut in_scope = false;
    for line in raw.split_inclusive('\n') {
        if line.starts_with("scope:") {
            in_scope = true;
            text.push_str(&block);
        } else if in_scope && line.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '#') {
            in_scope = false;
        }
        if !in_scope {
            text.push_str(line);
        }
    }
    // A file laid out in a way the lines above do not cover is not guessed at.
    if serde_yaml_ng::from_str::<WorkspaceManifest>(&text)
        .ok()
        .as_ref()
        != Some(&wanted)
    {
        return Err(io::Error::other(format!(
            "the scope in '{}' is laid out in a way Penta cannot replace; write it as a \
             `scope:` block",
            layout.config_file.display()
        )));
    }
    // What lies at the temporary name came with the folder or from a write that broke off. It is
    // removed, never written through: it may be a link to a file outside the workspace.
    let tmp = layout.root.join(".penta.yaml.tmp");
    match fs::remove_file(&tmp) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    file.write_all(text.as_bytes())?;
    drop(file);
    fs::rename(tmp, &layout.config_file)
}

fn read_manifest(layout: &WorkspaceLayout) -> io::Result<String> {
    let meta = fs::symlink_metadata(&layout.config_file)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "workspace manifest '{}' must not be a symlink",
                layout.config_file.display()
            ),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "workspace manifest '{}' must be a regular file",
                layout.config_file.display()
            ),
        ));
    }
    let file = fs::File::open(&layout.config_file)?;
    let mut buf = Vec::new();
    file.take(MAX_WORKSPACE_MANIFEST_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_WORKSPACE_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "workspace manifest '{}' exceeds maximum size of {MAX_WORKSPACE_MANIFEST_BYTES} bytes",
                layout.config_file.display()
            ),
        ));
    }
    String::from_utf8(buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

pub fn export_finding_markdown(
    layout: &WorkspaceLayout,
    finding: &FindingRecord,
) -> io::Result<PathBuf> {
    let (path, content) = render_finding_markdown_file(layout, finding);
    fs::write(&path, content)?;
    Ok(path)
}

/// Export a single finding to `findings/<slug>.md`, passing all rendered text through
/// the provided [`ExportRedactor`] so secrets and PII never land on disk.
pub fn export_finding_markdown_redacted<R: ExportRedactor + ?Sized>(
    layout: &WorkspaceLayout,
    finding: &FindingRecord,
    redactor: &R,
) -> io::Result<(PathBuf, usize)> {
    // The fields are masked first: the escapes of Markdown would hide a secret afterwards.
    let mut masked = finding.clone();
    let mut in_fields = 0;
    let mut mask = |field: &mut String| {
        let (next, count) = redactor.redact(field);
        *field = next;
        in_fields += count;
    };
    mask(&mut masked.title);
    mask(&mut masked.summary);
    if let Some(poc) = masked.poc_script.as_mut() {
        mask(poc);
    }
    let (path, raw_content) = render_finding_markdown_file(layout, &masked);
    let (redacted, count) = redactor.redact(&raw_content);
    fs::write(&path, redacted)?;
    Ok((path, in_fields + count))
}

fn render_finding_markdown_file(
    layout: &WorkspaceLayout,
    finding: &FindingRecord,
) -> (PathBuf, String) {
    let slug: String = finding
        .id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let path = layout.findings_dir.join(format!("{slug}.md"));
    let mut poc_block = String::new();
    if let Some(poc) = finding.poc_script.as_deref() {
        poc_block.push_str("\n## Replayable Proof-of-Concept\n\n");
        markdown::fenced(&mut poc_block, "bash", poc);
    }
    let rem = lookup_living_remediation(&finding.vuln_class);
    let content = format!(
        "# {} — {}\n\n- **Severity:** {}\n- **Class:** {}\n- **Status:** {}\n- **Asset Anchor:** {}\n- **Traffic Receipt ID:** {}\n\n## Summary\n\n{}\n{}\n## Remediation ({})\n\n{}\n\n- **Verification:** {}\n- **Standards:** {}\n",
        markdown::line(&finding.id),
        markdown::line(&finding.title),
        markdown::line(&finding.severity),
        markdown::line(&finding.vuln_class),
        markdown::line(&finding.status),
        markdown::line(finding.asset_id.as_deref().unwrap_or("unassigned")),
        finding
            .traffic_id
            .map_or_else(|| "none".to_string(), |id| format!("#{id}")),
        markdown::block(&finding.summary),
        poc_block,
        rem.vuln_class,
        rem.remediation,
        rem.verification_step,
        rem.standard_refs.join(", "),
    );
    (path, content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::ExportRedactionGate;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn export_finding_markdown_redacted_scrubs_secrets_and_pii_before_writing()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-ws-md-{nanos}"));
        let layout = init_workspace(&dir, "redact-lab", &["127.0.0.1:3000".to_string()])?;

        let vault_secret = "vlt_finding/secret=777";
        let aws_key = format!("AKIA{}", "Z9Q2M8K7P4W1X6R3");
        let finding = FindingRecord {
            id: "F-REDACT".to_string(),
            title: "Leaked Secrets".to_string(),
            severity: "critical".to_string(),
            vuln_class: "CWE-798".to_string(),
            status: "verified".to_string(),
            asset_id: Some("endpoint:/api/debug".to_string()),
            traffic_id: Some(3),
            summary: format!("Found secret {vault_secret} and key {aws_key}"),
            poc_script: Some(format!(
                "curl -H 'Authorization: Bearer {vault_secret}' http://127.0.0.1/debug"
            )),
            created_at_ms: 1000,
        };

        let gate = ExportRedactionGate::with_known_secrets([vault_secret.to_string()]);
        let (path, count) = export_finding_markdown_redacted(&layout, &finding, &gate)?;
        assert!(count >= 2);
        let disk = fs::read_to_string(&path)?;
        assert!(!disk.contains(vault_secret));
        assert!(!disk.contains(&aws_key));
        assert!(disk.contains("Remediation (CWE-798)"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn legacy_manifest_without_passive_only_lock_defaults_to_false()
    -> Result<(), Box<dyn std::error::Error>> {
        let legacy_yaml = r#"
apiVersion: penta/v1
name: legacy-ws
mode: guided_learn
scope:
  allow:
    - example.com
  deny: []
  allow_loopback_lab: false
plugins: []
"#;
        let manifest: WorkspaceManifest = serde_yaml_ng::from_str(legacy_yaml)?;
        assert!(!manifest.scope.passive_only_lock);
        assert_eq!(manifest.scope.allow, vec!["example.com".to_string()]);
        Ok(())
    }

    #[test]
    fn init_workspace_with_passive_lock_persists_flag_in_manifest()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-ws-passive-{nanos}"));
        let layout = init_workspace_with_passive_lock(
            &dir,
            "ot-plant",
            &["127.0.0.1:502".to_string()],
            true,
        )?;
        let raw = fs::read_to_string(&layout.config_file)?;
        assert!(raw.contains("passive_only_lock: true"));
        let manifest = load_manifest(&layout)?;
        assert!(manifest.scope.passive_only_lock);
        assert!(manifest.scope.allow_loopback_lab);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn load_manifest_rejects_oversized_file() -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-ws-oversized-{nanos}"));
        let layout = init_workspace(&dir, "oversized-lab", &["127.0.0.1:8080".to_string()])?;

        let oversized = vec![b'#'; usize::try_from(MAX_WORKSPACE_MANIFEST_BYTES)? + 16];
        fs::write(&layout.config_file, oversized)?;
        let err = load_manifest(&layout);
        assert!(
            matches!(err, Err(ref e) if e.kind() == io::ErrorKind::InvalidData),
            "expected InvalidData for oversized penta.yaml, got: {err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn load_manifest_rejects_symlink() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-ws-symlink-{nanos}"));
        let outside = std::env::temp_dir().join(format!("penta-ws-symlink-out-{nanos}"));
        fs::create_dir_all(&outside)?;
        let layout = init_workspace(&dir, "symlink-lab", &["127.0.0.1:8080".to_string()])?;

        let outside_yaml = outside.join("external-penta.yaml");
        fs::copy(&layout.config_file, &outside_yaml)?;
        fs::remove_file(&layout.config_file)?;
        symlink(&outside_yaml, &layout.config_file)?;

        let err = load_manifest(&layout);
        assert!(
            matches!(err, Err(ref e) if e.kind() == io::ErrorKind::InvalidData),
            "expected InvalidData for symlinked penta.yaml, got: {err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }

    /// Two writers of a workspace folder may be two people: a link left at the temporary name
    /// must not turn a scope change into a write somewhere else.
    #[cfg(unix)]
    #[test]
    fn changing_the_scope_never_writes_through_a_planted_link()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let layout = init_workspace(&dir.path().join("ws"), "lab", &["old.example".to_string()])?;
        let outside = dir.path().join("outside");
        fs::write(&outside, "untouched")?;
        std::os::unix::fs::symlink(&outside, layout.root.join(".penta.yaml.tmp"))?;

        let scope = WorkspaceScopeConfig {
            allow: vec!["new.example".to_string()],
            ..load_manifest(&layout)?.scope
        };
        set_manifest_scope(&layout, &scope)?;
        assert_eq!(fs::read_to_string(&outside)?, "untouched");
        assert_eq!(load_manifest(&layout)?.scope.allow, ["new.example"]);
        Ok(())
    }
}
