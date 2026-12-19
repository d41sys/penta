//! Portable engagement workspace folder management (`penta.yaml`, `notes.md`, `findings/*.md`).

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Maximum accepted byte size for a workspace `penta.yaml` manifest (1 MiB).
pub const MAX_WORKSPACE_MANIFEST_BYTES: u64 = 1024 * 1024;

use policy::{Engagement, ScopePolicy};
use serde::{Deserialize, Serialize};

use crate::events::OperatingMode;
use crate::export::{ExportRedactor, lookup_living_remediation};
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
    /// Who authorized testing of what, until when. When present it is the scope: `scope` above
    /// is then ignored. Without it the agent does not run; manual operator traffic still uses
    /// `scope`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement: Option<Engagement>,
    #[serde(default)]
    pub plugins: Vec<String>,
}

impl WorkspaceManifest {
    /// The scope tools run under: derived from the engagement record when there is one,
    /// else the legacy `scope` block.
    #[must_use]
    pub fn scope_policy(&self) -> ScopePolicy {
        match &self.engagement {
            Some(engagement) => engagement.to_scope_policy(),
            None => ScopePolicy::new(
                self.scope.allow.clone(),
                self.scope.deny.clone(),
                self.scope.allow_loopback_lab,
            )
            .with_passive_only_lock(self.scope.passive_only_lock),
        }
    }
}

/// Write `manifest` to `penta.yaml`, refusing an invalid engagement record (a bare wildcard
/// target, no targets, a reversed or missing expiry, a range broader than the record allows).
pub fn save_manifest(layout: &WorkspaceLayout, manifest: &WorkspaceManifest) -> io::Result<()> {
    if let Some(engagement) = &manifest.engagement {
        engagement
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    let yaml = serde_yaml_ng::to_string(manifest).map_err(io::Error::other)?;
    fs::write(&layout.config_file, yaml)
}

/// Portable engagement folder layout (`penta.yaml`, `workspace.sqlite`, `blobs/`, `findings/`, `plugins/`, `notes.md`).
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
            db_file: root.join("workspace.sqlite"),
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
            engagement: None,
            plugins: Vec::new(),
        };
        save_manifest(&layout, &manifest)?;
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
    let raw =
        String::from_utf8(buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let manifest: WorkspaceManifest = serde_yaml_ng::from_str(&raw).map_err(io::Error::other)?;
    // A hand-edited record is held to the same rules as a saved one.
    if let Some(record) = &manifest.engagement {
        record.validate().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the engagement record in '{}' is invalid: {e}",
                    layout.config_file.display()
                ),
            )
        })?;
    }
    Ok(manifest)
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
    let (path, raw_content) = render_finding_markdown_file(layout, finding);
    let (redacted, count) = redactor.redact(&raw_content);
    fs::write(&path, redacted)?;
    Ok((path, count))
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
    let poc_block = finding
        .poc_script
        .as_deref()
        .map(|s| format!("\n## Replayable Proof-of-Concept\n\n```bash\n{s}\n```\n"))
        .unwrap_or_default();
    let rem = lookup_living_remediation(&finding.vuln_class);
    let content = format!(
        "# {} — {}\n\n- **Severity:** {}\n- **Class:** {}\n- **Status:** {}\n- **Asset Anchor:** {}\n- **Traffic Receipt ID:** {}\n\n## Summary\n\n{}\n{}\n## Remediation ({})\n\n{}\n\n- **Verification:** {}\n- **Standards:** {}\n",
        finding.id,
        finding.title,
        finding.severity,
        finding.vuln_class,
        finding.status,
        finding.asset_id.as_deref().unwrap_or("unassigned"),
        finding
            .traffic_id
            .map_or_else(|| "none".to_string(), |id| format!("#{id}")),
        finding.summary,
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

    fn engagement_manifest_dir(label: &str) -> std::io::Result<(PathBuf, WorkspaceLayout)> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-ws-eng-{label}-{nanos}"));
        let layout = init_workspace(&dir, "eng-lab", &["lab.example".to_string()])?;
        Ok((dir, layout))
    }

    fn sample_engagement(targets: Vec<policy::Target>) -> Engagement {
        Engagement {
            id: "ENG-1".to_string(),
            authorizer: policy::Authorizer {
                name: "Ada".to_string(),
                organization: "Acme".to_string(),
                contact: "ada@acme.example".to_string(),
                reference: None,
            },
            targets,
            rules: policy::Rules::default(),
            not_before_ms: 1,
            not_after_ms: i64::MAX / 2,
            signature: None,
        }
    }

    #[test]
    fn saving_an_engagement_with_a_bare_wildcard_is_refused()
    -> Result<(), Box<dyn std::error::Error>> {
        let (dir, layout) = engagement_manifest_dir("wild")?;
        let mut manifest = load_manifest(&layout)?;
        manifest.engagement = Some(sample_engagement(vec![policy::Target::Host(
            "*".to_string(),
        )]));
        let refused = save_manifest(&layout, &manifest);
        assert_eq!(
            refused.map_err(|e| e.kind()),
            Err(io::ErrorKind::InvalidInput)
        );
        assert!(
            load_manifest(&layout)?.engagement.is_none(),
            "nothing was written"
        );

        // A hand-edited file cannot smuggle one in either.
        let yaml = fs::read_to_string(&layout.config_file)?
            + "engagement:\n  id: e\n  authorizer: {name: a}\n  targets: ['*']\n  not_before_ms: 1\n  not_after_ms: 2\n";
        fs::write(&layout.config_file, yaml)?;
        assert!(load_manifest(&layout).is_err());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn engagement_round_trips_and_derives_the_scope() -> Result<(), Box<dyn std::error::Error>> {
        let (dir, layout) = engagement_manifest_dir("scope")?;
        let mut manifest = load_manifest(&layout)?;
        manifest.engagement = Some(sample_engagement(vec![policy::Target::parse(
            "app.acme.example",
        )?]));
        save_manifest(&layout, &manifest)?;
        let loaded = load_manifest(&layout)?;
        assert_eq!(loaded.engagement, manifest.engagement);
        let scope = loaded.scope_policy();
        assert!(scope.in_scope("app.acme.example"));
        assert!(
            !scope.in_scope("lab.example"),
            "the legacy scope block no longer applies"
        );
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

    #[test]
    fn a_hand_edited_engagement_that_breaks_the_rules_does_not_load()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-ws-badeng-{}", std::process::id()));
        let layout = init_workspace(&dir, "bad-engagement", &["lab.example".to_string()])?;
        let mut manifest = load_manifest(&layout)?;
        let mut record = policy::engagement::Engagement::new(
            "ENG-1",
            policy::engagement::Authorizer {
                name: "Ada".into(),
                organization: String::new(),
                contact: String::new(),
                reference: None,
            },
            vec![policy::engagement::Target::Cidr("10.0.0.0/8".into())],
            0,
            1_000,
        );
        record.rules.min_cidr_prefix_v4 = 0;
        manifest.engagement = Some(record);
        // `save_manifest` refuses it, so write the YAML the way a text editor would.
        fs::write(&layout.config_file, serde_yaml_ng::to_string(&manifest)?)?;
        let err = load_manifest(&layout).err().ok_or("loaded")?;
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
