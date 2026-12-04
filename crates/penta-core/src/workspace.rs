//! Portable engagement workspace folder management (`penta.yaml`, `notes.md`, `findings/*.md`).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::events::OperatingMode;
use crate::store::FindingRecord;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceScopeConfig {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub allow_loopback_lab: bool,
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
            },
            plugins: Vec::new(),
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
    let raw = fs::read_to_string(&layout.config_file)?;
    serde_yaml_ng::from_str(&raw).map_err(io::Error::other)
}

pub fn export_finding_markdown(
    layout: &WorkspaceLayout,
    finding: &FindingRecord,
) -> io::Result<PathBuf> {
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
    let content = format!(
        "# {} — {}\n\n- **Severity:** {}\n- **Class:** {}\n- **Status:** {}\n- **Asset Anchor:** {}\n- **Traffic Receipt ID:** {}\n\n## Summary\n\n{}\n{}",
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
        poc_block
    );
    fs::write(&path, content)?;
    Ok(path)
}
