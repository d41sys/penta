//! Plugin SDK Conformance & Supply-Chain Verification Harness.
//!
//! Performs fail-closed structural, security, and deterministic supply-chain
//! verification over individual plugin bundles (`plugin.yaml` + `GUIDE.md` +
//! optional local assets) and plugin collections paired with `registry.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::manifest::PluginManifest;
use crate::registry::PluginRegistry;

/// Maximum number of regular files permitted inside a single plugin bundle.
pub const MAX_BUNDLE_FILES: usize = 128;

/// Maximum size in bytes permitted for any single file inside a plugin bundle (512 KiB).
pub const MAX_BUNDLE_FILE_BYTES: usize = 512 * 1024;

/// Maximum directory nesting depth permitted inside a plugin bundle.
pub const MAX_BUNDLE_DEPTH: usize = 8;

/// Maximum number of plugin subdirectories permitted in a plugin collection.
pub const MAX_COLLECTION_PLUGINS: usize = 256;

/// Maximum size in bytes permitted for `registry.json` (1 MiB).
const MAX_REGISTRY_FILE_BYTES: usize = 1024 * 1024;

/// Minimum non-whitespace character count required for a plugin `GUIDE.md`.
const MIN_GUIDE_CHARS: usize = 32;

const UNIX_SHELL_BINARIES: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "ash", "fish"];
const WINDOWS_CMD_BINARIES: &[&str] = &["cmd", "cmd.exe"];
const POWERSHELL_BINARIES: &[&str] = &["powershell", "powershell.exe", "pwsh"];

/// Severity level for a conformance finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConformanceSeverity {
    Error,
    Warning,
}

/// Single conformance issue detected during bundle or collection verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceIssue {
    pub code: String,
    pub severity: ConformanceSeverity,
    pub path: Option<String>,
    pub message: String,
}

/// Conformance verification report for a single plugin bundle directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginConformanceReport {
    pub plugin_dir: String,
    pub plugin_id: Option<String>,
    pub version: Option<String>,
    pub passed: bool,
    pub bundle_sha256: Option<String>,
    pub file_count: usize,
    pub issues: Vec<ConformanceIssue>,
}

/// Conformance verification report for an entire plugins directory and optional `registry.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionConformanceReport {
    pub passed: bool,
    pub plugin_reports: Vec<PluginConformanceReport>,
    pub duplicate_ids: Vec<String>,
    pub registry_issues: Vec<ConformanceIssue>,
}

#[derive(Debug, Error)]
enum RelativePathError {
    #[error("path must not be empty")]
    Empty,
    #[error("path contains a NUL byte")]
    NullByte,
    #[error("absolute path is forbidden")]
    Absolute,
    #[error("backslash path separators ('\\\\') are forbidden")]
    Backslash,
    #[error("parent-directory traversal ('..') is forbidden")]
    ParentTraversal,
    #[error("path does not resolve to a file inside the bundle")]
    NoNormalComponent,
}

#[derive(Debug, Error)]
enum BoundedReadError {
    #[error("file exceeds maximum allowed size of {limit} bytes")]
    TooLarge { limit: usize },
    #[error("symlink rejected during read")]
    Symlink,
    #[error("non-regular file rejected during read")]
    NotRegularFile,
    #[cfg(unix)]
    #[error("file identity changed between metadata inspection and open")]
    FileChanged,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ConformanceIssue {
    fn error(code: &str, path: Option<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            severity: ConformanceSeverity::Error,
            path,
            message: message.into(),
        }
    }

    fn warning(code: &str, path: Option<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            severity: ConformanceSeverity::Warning,
            path,
            message: message.into(),
        }
    }
}

/// Verify a single plugin bundle directory for symlink confinement, manifest & guide
/// conformance, command-template safety, secret hygiene, and deterministic supply-chain digest.
#[must_use]
pub fn verify_plugin_bundle(bundle_dir: &Path) -> PluginConformanceReport {
    let plugin_dir = bundle_dir.display().to_string();
    let mut issues = Vec::new();

    let root_meta = match fs::symlink_metadata(bundle_dir) {
        Ok(meta) => meta,
        Err(err) => {
            issues.push(ConformanceIssue::error(
                "BUNDLE_DIR_UNREADABLE",
                None,
                format!("failed to inspect bundle directory: {err}"),
            ));
            return finalize_bundle_report(plugin_dir, None, None, None, 0, issues);
        }
    };

    if root_meta.file_type().is_symlink() {
        issues.push(ConformanceIssue::error(
            "SYMLINK_FORBIDDEN",
            None,
            "plugin bundle root directory must not be a symlink",
        ));
        return finalize_bundle_report(plugin_dir, None, None, None, 0, issues);
    }

    if !root_meta.file_type().is_dir() {
        issues.push(ConformanceIssue::error(
            "BUNDLE_NOT_DIRECTORY",
            None,
            "plugin bundle path must be a regular directory",
        ));
        return finalize_bundle_report(plugin_dir, None, None, None, 0, issues);
    }

    let walk = walk_bundle_confined(bundle_dir, &mut issues);
    let bundle_sha256 = if walk.clean && !walk.files.is_empty() {
        Some(compute_bundle_sha256(&walk.files))
    } else {
        None
    };

    let (plugin_id, version, declared_guide) =
        audit_manifest_and_references(bundle_dir, &walk, &mut issues);

    audit_guide(
        bundle_dir,
        declared_guide.as_deref().unwrap_or("GUIDE.md"),
        &walk,
        &mut issues,
    );

    finalize_bundle_report(
        plugin_dir,
        plugin_id,
        version,
        bundle_sha256,
        walk.file_count,
        issues,
    )
}

/// Verify a directory of plugin bundles, checking for duplicate IDs and optional
/// `registry.json` parity.
#[must_use]
pub fn verify_plugin_collection(
    plugins_dir: &Path,
    registry_json: Option<&Path>,
) -> CollectionConformanceReport {
    let mut plugin_reports = Vec::new();
    let mut registry_issues = Vec::new();
    let mut duplicate_ids = Vec::new();

    let dir_meta = match fs::symlink_metadata(plugins_dir) {
        Ok(meta) => meta,
        Err(err) => {
            registry_issues.push(ConformanceIssue::error(
                "COLLECTION_DIR_UNREADABLE",
                Some(plugins_dir.display().to_string()),
                format!("failed to inspect plugins directory: {err}"),
            ));
            return CollectionConformanceReport {
                passed: false,
                plugin_reports,
                duplicate_ids,
                registry_issues,
            };
        }
    };

    if dir_meta.file_type().is_symlink() {
        registry_issues.push(ConformanceIssue::error(
            "SYMLINK_FORBIDDEN",
            Some(plugins_dir.display().to_string()),
            "plugins collection directory must not be a symlink",
        ));
        return CollectionConformanceReport {
            passed: false,
            plugin_reports,
            duplicate_ids,
            registry_issues,
        };
    }

    if !dir_meta.file_type().is_dir() {
        registry_issues.push(ConformanceIssue::error(
            "COLLECTION_NOT_DIRECTORY",
            Some(plugins_dir.display().to_string()),
            "plugins collection path must be a regular directory",
        ));
        return CollectionConformanceReport {
            passed: false,
            plugin_reports,
            duplicate_ids,
            registry_issues,
        };
    }

    let mut entries = match read_sorted_dir_entries(plugins_dir) {
        Ok(entries) => entries,
        Err(err) => {
            registry_issues.push(ConformanceIssue::error(
                "COLLECTION_DIR_UNREADABLE",
                Some(plugins_dir.display().to_string()),
                format!("failed to read plugins directory: {err}"),
            ));
            return CollectionConformanceReport {
                passed: false,
                plugin_reports,
                duplicate_ids,
                registry_issues,
            };
        }
    };

    let mut scanned = 0usize;
    for entry_path in entries.drain(..) {
        let meta = match fs::symlink_metadata(&entry_path) {
            Ok(meta) => meta,
            Err(err) => {
                registry_issues.push(ConformanceIssue::error(
                    "COLLECTION_ENTRY_UNREADABLE",
                    Some(entry_path.display().to_string()),
                    format!("failed to inspect plugin entry: {err}"),
                ));
                continue;
            }
        };

        let ft = meta.file_type();
        if !ft.is_dir() && !ft.is_symlink() {
            continue;
        }

        scanned += 1;
        if scanned > MAX_COLLECTION_PLUGINS {
            registry_issues.push(ConformanceIssue::error(
                "COLLECTION_TOO_MANY_PLUGINS",
                Some(plugins_dir.display().to_string()),
                format!("plugins directory exceeds maximum of {MAX_COLLECTION_PLUGINS} plugins"),
            ));
            break;
        }

        plugin_reports.push(verify_plugin_bundle(&entry_path));
    }

    let mut id_counts: BTreeMap<String, usize> = BTreeMap::new();
    for report in &plugin_reports {
        if let Some(id) = &report.plugin_id {
            *id_counts.entry(id.clone()).or_insert(0) += 1;
        }
    }

    for (id, count) in &id_counts {
        if *count > 1 {
            duplicate_ids.push(id.clone());
            registry_issues.push(ConformanceIssue::error(
                "DUPLICATE_PLUGIN_ID",
                None,
                format!("duplicate plugin id '{id}' found in {count} bundles"),
            ));
        }
    }

    if let Some(reg_path) = registry_json {
        verify_registry_parity(reg_path, &plugin_reports, &mut registry_issues);
    }

    let all_plugins_passed = plugin_reports.iter().all(|r| r.passed);
    let no_registry_errors = !registry_issues
        .iter()
        .any(|i| i.severity == ConformanceSeverity::Error);
    let passed = all_plugins_passed && duplicate_ids.is_empty() && no_registry_errors;

    CollectionConformanceReport {
        passed,
        plugin_reports,
        duplicate_ids,
        registry_issues,
    }
}

fn finalize_bundle_report(
    plugin_dir: String,
    plugin_id: Option<String>,
    version: Option<String>,
    bundle_sha256: Option<String>,
    file_count: usize,
    issues: Vec<ConformanceIssue>,
) -> PluginConformanceReport {
    let passed = !issues
        .iter()
        .any(|i| i.severity == ConformanceSeverity::Error);
    PluginConformanceReport {
        plugin_dir,
        plugin_id,
        version,
        passed,
        bundle_sha256,
        file_count,
        issues,
    }
}

struct BundleWalk {
    files: BTreeMap<String, Vec<u8>>,
    symlink_paths: BTreeSet<String>,
    oversized_paths: BTreeSet<String>,
    file_count: usize,
    clean: bool,
}

fn walk_bundle_confined(bundle_dir: &Path, issues: &mut Vec<ConformanceIssue>) -> BundleWalk {
    let mut walk = BundleWalk {
        files: BTreeMap::new(),
        symlink_paths: BTreeSet::new(),
        oversized_paths: BTreeSet::new(),
        file_count: 0,
        clean: true,
    };

    let mut stack: Vec<(PathBuf, PathBuf, usize)> =
        vec![(bundle_dir.to_path_buf(), PathBuf::new(), 0)];
    let mut reported_too_many_files = false;

    while let Some((current_abs, current_rel, depth)) = stack.pop() {
        let entries = match read_sorted_dir_entries(&current_abs) {
            Ok(entries) => entries,
            Err(err) => {
                walk.clean = false;
                let rel_opt = if current_rel.as_os_str().is_empty() {
                    None
                } else {
                    Some(format_rel_path(&current_rel))
                };
                issues.push(ConformanceIssue::error(
                    "BUNDLE_IO_ERROR",
                    rel_opt,
                    format!("failed to read directory: {err}"),
                ));
                continue;
            }
        };

        // Collect child subdirectories in sorted order and push in reverse so LIFO pops in sorted order.
        let mut child_dirs = Vec::new();

        for child_abs in entries {
            let Some(file_name) = child_abs.file_name() else {
                continue;
            };
            let child_rel = current_rel.join(file_name);
            let rel_key = format_rel_path(&child_rel);

            let meta = match fs::symlink_metadata(&child_abs) {
                Ok(meta) => meta,
                Err(err) => {
                    walk.clean = false;
                    issues.push(ConformanceIssue::error(
                        "BUNDLE_IO_ERROR",
                        Some(rel_key),
                        format!("failed to inspect entry metadata: {err}"),
                    ));
                    continue;
                }
            };

            let ft = meta.file_type();
            if ft.is_symlink() {
                walk.clean = false;
                walk.symlink_paths.insert(rel_key.clone());
                issues.push(ConformanceIssue::error(
                    "SYMLINK_FORBIDDEN",
                    Some(rel_key),
                    "symlinks are forbidden inside plugin bundles",
                ));
                continue;
            }

            if ft.is_dir() {
                let next_depth = depth + 1;
                if next_depth > MAX_BUNDLE_DEPTH {
                    walk.clean = false;
                    issues.push(ConformanceIssue::error(
                        "BUNDLE_DEPTH_EXCEEDED",
                        Some(rel_key),
                        format!("directory nesting exceeds maximum depth of {MAX_BUNDLE_DEPTH}"),
                    ));
                    continue;
                }
                child_dirs.push((child_abs, child_rel, next_depth));
                continue;
            }

            if ft.is_file() {
                walk.file_count += 1;
                if walk.file_count > MAX_BUNDLE_FILES {
                    walk.clean = false;
                    if !reported_too_many_files {
                        reported_too_many_files = true;
                        issues.push(ConformanceIssue::error(
                            "BUNDLE_TOO_MANY_FILES",
                            Some(rel_key),
                            format!(
                                "bundle exceeds maximum allowed file count of {MAX_BUNDLE_FILES}"
                            ),
                        ));
                    }
                    continue;
                }

                if meta.len() > MAX_BUNDLE_FILE_BYTES as u64 {
                    walk.clean = false;
                    walk.oversized_paths.insert(rel_key.clone());
                    issues.push(ConformanceIssue::error(
                        "FILE_TOO_LARGE",
                        Some(rel_key),
                        format!(
                            "file size {} bytes exceeds maximum allowed {} bytes",
                            meta.len(),
                            MAX_BUNDLE_FILE_BYTES
                        ),
                    ));
                    continue;
                }

                match read_regular_file_bounded(&child_abs, MAX_BUNDLE_FILE_BYTES) {
                    Ok(bytes) => {
                        walk.files.insert(rel_key, bytes);
                    }
                    Err(BoundedReadError::TooLarge { limit }) => {
                        walk.clean = false;
                        walk.oversized_paths.insert(rel_key.clone());
                        issues.push(ConformanceIssue::error(
                            "FILE_TOO_LARGE",
                            Some(rel_key),
                            format!("file size exceeds maximum allowed {limit} bytes"),
                        ));
                    }
                    Err(BoundedReadError::Symlink) => {
                        walk.clean = false;
                        walk.symlink_paths.insert(rel_key.clone());
                        issues.push(ConformanceIssue::error(
                            "SYMLINK_FORBIDDEN",
                            Some(rel_key),
                            "symlinks are forbidden inside plugin bundles",
                        ));
                    }
                    Err(err) => {
                        walk.clean = false;
                        issues.push(ConformanceIssue::error(
                            "BUNDLE_IO_ERROR",
                            Some(rel_key),
                            format!("failed to read bundle file: {err}"),
                        ));
                    }
                }
                continue;
            }

            walk.clean = false;
            issues.push(ConformanceIssue::error(
                "UNSUPPORTED_FILE_TYPE",
                Some(rel_key),
                "bundle contains an unsupported special file type",
            ));
        }

        for dir_item in child_dirs.into_iter().rev() {
            stack.push(dir_item);
        }
    }

    walk
}

/// The digest `bundle_sha256` of a registry entry holds for the folder `bundle_dir`; `None`
/// when a file of it cannot be read or is a link.
#[must_use]
pub fn bundle_sha256(bundle_dir: &Path) -> Option<String> {
    let walk = walk_bundle_confined(bundle_dir, &mut Vec::new());
    (walk.clean && !walk.files.is_empty()).then(|| compute_bundle_sha256(&walk.files))
}

fn compute_bundle_sha256(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut hasher = Sha256::new();
    for (rel_path, bytes) in files {
        hasher.update(rel_path.as_bytes());
        hasher.update([0u8]);
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }
    hex::encode(hasher.finalize())
}

fn audit_manifest_and_references(
    bundle_dir: &Path,
    walk: &BundleWalk,
    issues: &mut Vec<ConformanceIssue>,
) -> (Option<String>, Option<String>, Option<String>) {
    let manifest_key = "plugin.yaml";

    if walk.symlink_paths.contains(manifest_key) || walk.oversized_paths.contains(manifest_key) {
        return (None, None, None);
    }

    let Some(raw_bytes) = walk.files.get(manifest_key) else {
        issues.push(ConformanceIssue::error(
            "MANIFEST_MISSING",
            Some(manifest_key.to_string()),
            "required regular file 'plugin.yaml' is missing from bundle",
        ));
        return (None, None, None);
    };

    let raw_yaml = match std::str::from_utf8(raw_bytes) {
        Ok(text) => text,
        Err(err) => {
            issues.push(ConformanceIssue::error(
                "MANIFEST_INVALID",
                Some(manifest_key.to_string()),
                format!("plugin.yaml is not valid UTF-8: {err}"),
            ));
            return (None, None, None);
        }
    };

    scan_credential_literals(raw_yaml, manifest_key, issues);

    let raw_value = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(raw_yaml).ok();

    let manifest = match serde_yaml_ng::from_str::<PluginManifest>(raw_yaml) {
        Ok(manifest) => manifest,
        Err(err) => {
            issues.push(ConformanceIssue::error(
                "MANIFEST_INVALID",
                Some(manifest_key.to_string()),
                format!("failed to parse plugin.yaml: {err}"),
            ));
            return (None, None, None);
        }
    };

    let plugin_id = Some(manifest.id.clone());
    let version = Some(manifest.version.clone());
    let declared_guide = Some(manifest.guide.clone());

    if let Err(err) = manifest.validate() {
        issues.push(ConformanceIssue::error(
            "MANIFEST_INVALID",
            Some(manifest_key.to_string()),
            format!("manifest validation failed: {err}"),
        ));
    }

    if !is_valid_plugin_id(&manifest.id) {
        issues.push(ConformanceIssue::error(
            "INVALID_PLUGIN_ID",
            Some(manifest_key.to_string()),
            format!(
                "plugin id '{}' must match lowercase [a-z0-9][a-z0-9_-]{{0,63}}",
                manifest.id
            ),
        ));
    }

    if !is_valid_semver(&manifest.version) {
        issues.push(ConformanceIssue::error(
            "INVALID_VERSION",
            Some(manifest_key.to_string()),
            format!(
                "plugin version '{}' must be a valid SemVer (X.Y.Z with optional pre-release/build)",
                manifest.version
            ),
        ));
    }

    if manifest.name.trim().is_empty() {
        issues.push(ConformanceIssue::error(
            "EMPTY_FIELD",
            Some(manifest_key.to_string()),
            "manifest 'name' must not be empty",
        ));
    }

    if manifest.summary.trim().is_empty() {
        issues.push(ConformanceIssue::error(
            "EMPTY_FIELD",
            Some(manifest_key.to_string()),
            "manifest 'summary' description must not be empty",
        ));
    }

    if let Some(parser_path) = &manifest.parser {
        audit_referenced_local_file(bundle_dir, parser_path, "parser", true, walk, issues);
    }

    if let Some(bin) = &manifest.runtime.binary {
        audit_entrypoint_reference(
            bundle_dir,
            &bin.entrypoint,
            "runtime.binary.entrypoint",
            walk,
            issues,
        );
        if is_shell_binary(&bin.entrypoint) {
            issues.push(ConformanceIssue::error(
                "UNSAFE_SHELL_WRAPPER",
                Some(manifest_key.to_string()),
                "runtime.binary.entrypoint must not invoke an interactive shell wrapper",
            ));
        }

        for (platform, artifact) in &bin.artifacts {
            if !is_valid_sha256_hex(&artifact.sha256) {
                issues.push(ConformanceIssue::warning(
                    "PLACEHOLDER_ARTIFACT_SHA256",
                    Some(manifest_key.to_string()),
                    format!(
                        "binary artifact for platform '{platform}' does not pin a 64-char hex SHA-256 digest"
                    ),
                ));
            }
        }
    }

    if let Some(mcp) = &manifest.runtime.mcp {
        audit_command_tokens(&mcp.command, "runtime.mcp.command", issues);
        for token in &mcp.command {
            if token_looks_like_path(token) {
                audit_entrypoint_reference(bundle_dir, token, "runtime.mcp.command", walk, issues);
            }
        }
    }

    if let Some(container) = &manifest.runtime.container {
        audit_command_tokens(
            &container.entrypoint,
            "runtime.container.entrypoint",
            issues,
        );
        // Paths here name files inside the image, not in the bundle, so they are not
        // checked against the bundle's files.
    }

    if let Some(host) = &manifest.runtime.host {
        audit_command_tokens(&host.command, "runtime.host.command", issues);
    }
    if let Some(skill) = &manifest.runtime.skill
        && manifest.source.is_none()
    {
        audit_referenced_local_file(
            bundle_dir,
            &format!("{}/{}", skill.dir, skill.entry),
            "runtime.skill",
            true,
            walk,
            issues,
        );
    }

    for action in &manifest.actions {
        if action.name.trim().is_empty() {
            issues.push(ConformanceIssue::error(
                "EMPTY_FIELD",
                Some(manifest_key.to_string()),
                "action 'name' must not be empty",
            ));
        }
        if action.description.trim().is_empty() {
            issues.push(ConformanceIssue::error(
                "EMPTY_FIELD",
                Some(manifest_key.to_string()),
                format!("action '{}' description must not be empty", action.name),
            ));
        }

        let context = format!("actions.{}.args_template", action.name);
        let mut combined_tokens = Vec::new();
        if let Some(bin) = &manifest.runtime.binary {
            combined_tokens.push(bin.entrypoint.clone());
        } else if let Some(container) = &manifest.runtime.container {
            combined_tokens.extend(container.entrypoint.iter().cloned());
        } else if let Some(cmd) = manifest.host_command(action) {
            combined_tokens.extend(cmd.iter().cloned());
        }
        combined_tokens.extend(action.args_template.iter().cloned());

        audit_command_tokens(&combined_tokens, &context, issues);
    }

    if let Some(yaml_val) = &raw_value {
        audit_extra_yaml_fields(bundle_dir, yaml_val, walk, issues);
    }

    (plugin_id, version, declared_guide)
}

fn audit_extra_yaml_fields(
    bundle_dir: &Path,
    value: &serde_yaml_ng::Value,
    walk: &BundleWalk,
    issues: &mut Vec<ConformanceIssue>,
) {
    let mut stack = vec![value];
    while let Some(current) = stack.pop() {
        match current {
            serde_yaml_ng::Value::Mapping(map) => {
                for (k, v) in map {
                    let key_str = k.as_str().unwrap_or("");
                    if matches!(key_str, "script" | "scripts") {
                        match v {
                            serde_yaml_ng::Value::String(s) => {
                                audit_referenced_local_file(
                                    bundle_dir, s, key_str, false, walk, issues,
                                );
                            }
                            serde_yaml_ng::Value::Sequence(seq) => {
                                for item in seq {
                                    if let Some(s) = item.as_str() {
                                        audit_referenced_local_file(
                                            bundle_dir, s, key_str, false, walk, issues,
                                        );
                                    }
                                }
                            }
                            _ => {}
                        }
                    } else if matches!(key_str, "command_template" | "commandTemplate") {
                        if let Some(s) = v.as_str() {
                            audit_command_tokens(&[s.to_string()], key_str, issues);
                        } else if let Some(seq) = v.as_sequence() {
                            let tokens: Vec<String> = seq
                                .iter()
                                .filter_map(|item| item.as_str().map(ToString::to_string))
                                .collect();
                            audit_command_tokens(&tokens, key_str, issues);
                        }
                    }
                    stack.push(v);
                }
            }
            serde_yaml_ng::Value::Sequence(seq) => {
                for item in seq {
                    stack.push(item);
                }
            }
            _ => {}
        }
    }
}

fn audit_guide(
    bundle_dir: &Path,
    guide_spec: &str,
    walk: &BundleWalk,
    issues: &mut Vec<ConformanceIssue>,
) {
    let normalized = match validate_safe_relative_path(guide_spec) {
        Ok(rel) => rel,
        Err(err) => {
            issues.push(ConformanceIssue::error(
                "PATH_TRAVERSAL",
                Some("plugin.yaml".to_string()),
                format!("manifest guide path '{guide_spec}' is invalid: {err}"),
            ));
            return;
        }
    };

    if has_symlink_in_path(bundle_dir, &normalized) || walk.symlink_paths.contains(&normalized) {
        if !walk.symlink_paths.contains(&normalized) {
            issues.push(ConformanceIssue::error(
                "SYMLINK_FORBIDDEN",
                Some(normalized),
                "guide path traverses or targets a symlink",
            ));
        }
        return;
    }

    if walk.oversized_paths.contains(&normalized) {
        return;
    }

    let Some(raw_bytes) = walk.files.get(&normalized) else {
        issues.push(ConformanceIssue::error(
            "GUIDE_MISSING",
            Some(normalized),
            "required plugin guide file is missing from bundle",
        ));
        return;
    };

    let text = match std::str::from_utf8(raw_bytes) {
        Ok(text) => text,
        Err(err) => {
            issues.push(ConformanceIssue::error(
                "GUIDE_INVALID",
                Some(normalized),
                format!("guide file is not valid UTF-8: {err}"),
            ));
            return;
        }
    };

    let char_count = text.trim().chars().count();
    if char_count < MIN_GUIDE_CHARS {
        issues.push(ConformanceIssue::error(
            "GUIDE_INVALID",
            Some(normalized.clone()),
            format!(
                "guide file must contain at least {MIN_GUIDE_CHARS} characters (found {char_count})"
            ),
        ));
    }

    if !has_markdown_heading(text) {
        issues.push(ConformanceIssue::error(
            "GUIDE_INVALID",
            Some(normalized.clone()),
            "guide file must contain at least one Markdown heading ('# ...')",
        ));
    }

    scan_credential_literals(text, &normalized, issues);
}

fn audit_entrypoint_reference(
    bundle_dir: &Path,
    raw_ref: &str,
    field_name: &str,
    walk: &BundleWalk,
    issues: &mut Vec<ConformanceIssue>,
) {
    let trimmed = raw_ref.trim();
    if trimmed.is_empty() {
        issues.push(ConformanceIssue::error(
            "EMPTY_FIELD",
            Some("plugin.yaml".to_string()),
            format!("manifest '{field_name}' must not be empty"),
        ));
        return;
    }

    let normalized = match validate_safe_relative_path(trimmed) {
        Ok(rel) => rel,
        Err(err) => {
            issues.push(ConformanceIssue::error(
                "PATH_TRAVERSAL",
                Some("plugin.yaml".to_string()),
                format!("manifest '{field_name}' path '{trimmed}' is invalid: {err}"),
            ));
            return;
        }
    };

    if has_symlink_in_path(bundle_dir, &normalized) && !walk.symlink_paths.contains(&normalized) {
        issues.push(ConformanceIssue::error(
            "SYMLINK_FORBIDDEN",
            Some(normalized),
            format!("manifest '{field_name}' targets or traverses a symlink"),
        ));
    }
}

fn audit_referenced_local_file(
    bundle_dir: &Path,
    raw_path: &str,
    field_name: &str,
    must_exist: bool,
    walk: &BundleWalk,
    issues: &mut Vec<ConformanceIssue>,
) {
    let normalized = match validate_safe_relative_path(raw_path) {
        Ok(rel) => rel,
        Err(err) => {
            issues.push(ConformanceIssue::error(
                "PATH_TRAVERSAL",
                Some("plugin.yaml".to_string()),
                format!("manifest '{field_name}' path '{raw_path}' is invalid: {err}"),
            ));
            return;
        }
    };

    if has_symlink_in_path(bundle_dir, &normalized) || walk.symlink_paths.contains(&normalized) {
        if !walk.symlink_paths.contains(&normalized) {
            issues.push(ConformanceIssue::error(
                "SYMLINK_FORBIDDEN",
                Some(normalized),
                format!("manifest '{field_name}' targets or traverses a symlink"),
            ));
        }
        return;
    }

    if walk.oversized_paths.contains(&normalized) {
        return;
    }

    if must_exist && !walk.files.contains_key(&normalized) {
        issues.push(ConformanceIssue::error(
            "REFERENCED_FILE_MISSING",
            Some(normalized),
            format!("manifest '{field_name}' references a file not present in the bundle"),
        ));
    } else if let Some(bytes) = walk.files.get(&normalized)
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        scan_credential_literals(text, &normalized, issues);
    }
}

fn audit_command_tokens(tokens: &[String], context: &str, issues: &mut Vec<ConformanceIssue>) {
    if tokens.is_empty() {
        return;
    }

    let mut flagged_shell = false;
    let mut flagged_pipe = false;
    let mut flagged_subst = false;
    let mut flagged_nul = false;

    // 1. Check direct argv sequences (e.g. ["bash", "-e", "-c", "..."], ["cmd", "/Q", "/C", "..."]).
    if detect_shell_wrapper_in_tokens(tokens) {
        flagged_shell = true;
    }

    // 2. Check each individual token (handles embedded commands inside a single template string).
    for token in tokens {
        if !flagged_nul && token.contains('\0') {
            flagged_nul = true;
        }
        if !flagged_subst && contains_command_substitution(token) {
            flagged_subst = true;
        }
        if !flagged_pipe && contains_pipe_to_shell(token) {
            flagged_pipe = true;
        }
        if !flagged_shell {
            for segment in split_command_segments(token) {
                if detect_shell_wrapper_in_tokens(&segment) {
                    flagged_shell = true;
                    break;
                }
            }
        }
    }

    // 3. Check joined command string for pipe-to-shell spanning tokens (e.g. ["curl", "x", "|", "sh"]).
    let joined = tokens.join(" ");
    if !flagged_pipe && contains_pipe_to_shell(&joined) {
        flagged_pipe = true;
    }

    if flagged_nul {
        issues.push(ConformanceIssue::error(
            "INVALID_COMMAND_TOKEN",
            Some("plugin.yaml".to_string()),
            format!("NUL byte detected in command token in {context}"),
        ));
    }
    if flagged_shell {
        issues.push(ConformanceIssue::error(
            "UNSAFE_SHELL_WRAPPER",
            Some("plugin.yaml".to_string()),
            format!("unsafe shell wrapper invocation detected in {context}"),
        ));
    }
    if flagged_pipe {
        issues.push(ConformanceIssue::error(
            "PIPE_TO_SHELL",
            Some("plugin.yaml".to_string()),
            format!("pipe-to-shell pattern detected in {context}"),
        ));
    }
    if flagged_subst {
        issues.push(ConformanceIssue::error(
            "COMMAND_SUBSTITUTION",
            Some("plugin.yaml".to_string()),
            format!("shell command substitution ('$()' or backticks) detected in {context}"),
        ));
    }
}

fn detect_shell_wrapper_in_tokens(tokens: &[String]) -> bool {
    for (idx, raw_tok) in tokens.iter().enumerate() {
        let bin = extract_command_basename(raw_tok);
        let rest = &tokens[idx + 1..];

        if UNIX_SHELL_BINARIES.contains(&bin.as_str()) {
            let mut skip_next = false;
            for arg in rest {
                if is_command_separator(arg) {
                    break;
                }
                let clean = trim_shell_quotes(arg);
                if clean == "--" {
                    break;
                }
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if is_unix_shell_exec_flag(&clean) {
                    return true;
                }
                if clean == "-o" || clean == "+o" {
                    skip_next = true;
                    continue;
                }
                if clean.starts_with('-') || clean.starts_with('+') {
                    continue;
                }
                break;
            }
        } else if WINDOWS_CMD_BINARIES.contains(&bin.as_str()) {
            for arg in rest {
                if is_command_separator(arg) {
                    break;
                }
                let clean = trim_shell_quotes(arg);
                if clean.eq_ignore_ascii_case("/c") || clean.eq_ignore_ascii_case("/k") {
                    return true;
                }
                if clean.starts_with('/') {
                    continue;
                }
                break;
            }
        } else if POWERSHELL_BINARIES.contains(&bin.as_str()) {
            let mut skip_next = false;
            for arg in rest {
                if is_command_separator(arg) {
                    break;
                }
                let clean = trim_shell_quotes(arg);
                if clean == "--" {
                    break;
                }
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if is_powershell_exec_flag(&clean) {
                    return true;
                }
                if is_powershell_value_flag(&clean) {
                    skip_next = true;
                    continue;
                }
                if clean.starts_with('-') || clean.starts_with('/') {
                    continue;
                }
                break;
            }
        }
    }
    false
}

fn is_command_separator(token: &str) -> bool {
    matches!(token.trim(), ";" | "|" | "||" | "&&" | "&")
}

fn is_powershell_value_flag(flag: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    let stripped = lower
        .strip_prefix('-')
        .or_else(|| lower.strip_prefix('/'))
        .unwrap_or("");
    matches!(
        stripped,
        "executionpolicy"
            | "ep"
            | "windowstyle"
            | "w"
            | "inputformat"
            | "if"
            | "outputformat"
            | "of"
            | "version"
            | "v"
            | "configurationname"
            | "settingsfile"
            | "workingdirectory"
            | "wd"
            | "custompipename"
    )
}

fn is_shell_binary(token: &str) -> bool {
    let base = extract_command_basename(token);
    UNIX_SHELL_BINARIES.contains(&base.as_str())
        || WINDOWS_CMD_BINARIES.contains(&base.as_str())
        || POWERSHELL_BINARIES.contains(&base.as_str())
}

fn extract_command_basename(token: &str) -> String {
    let clean = trim_shell_quotes(token);
    let base = clean.rsplit(['/', '\\']).next().unwrap_or(&clean);
    base.to_ascii_lowercase()
}

fn trim_shell_quotes(token: &str) -> String {
    token
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | ';' | '(' | ')'))
        .to_string()
}

fn is_unix_shell_exec_flag(flag: &str) -> bool {
    if flag == "--command" {
        return true;
    }
    if let Some(short) = flag.strip_prefix('-')
        && !short.starts_with('-')
        && !short.is_empty()
        && short.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return short.bytes().any(|b| b == b'c');
    }
    false
}

fn is_powershell_exec_flag(flag: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "-c" | "/c" | "-cmd" | "-command" | "-enc" | "-encodedcommand" | "-e"
    )
}

fn split_command_segments(input: &str) -> Vec<Vec<String>> {
    input
        .split([';', '|', '&'])
        .map(|seg| {
            seg.split_whitespace()
                .map(trim_shell_quotes)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|seg| !seg.is_empty())
        .collect()
}

fn contains_pipe_to_shell(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'|' {
            // Skip logical OR `||`.
            if idx + 1 < bytes.len() && bytes[idx + 1] == b'|' {
                idx += 2;
                continue;
            }
            let after_pipe = &text[idx + 1..];
            let mut parts = after_pipe
                .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | ')'))
                .map(trim_shell_quotes)
                .filter(|s| !s.is_empty());

            // Allow up to two leading wrappers like `sudo` or `env` before the shell name.
            for _ in 0..3 {
                let Some(part) = parts.next() else {
                    break;
                };
                if part.eq_ignore_ascii_case("sudo") || part.eq_ignore_ascii_case("env") {
                    continue;
                }
                if is_shell_binary(&part) {
                    return true;
                }
                break;
            }
        }
        idx += 1;
    }
    false
}

fn contains_command_substitution(text: &str) -> bool {
    text.contains("$(") || text.contains('`')
}

/// Scan UTF-8 text for hardcoded credential literals without ever echoing raw secret values.
fn scan_credential_literals(text: &str, rel_path: &str, issues: &mut Vec<ConformanceIssue>) {
    let mut detected_kinds: BTreeSet<&'static str> = BTreeSet::new();

    if has_aws_access_key_literal(text) {
        detected_kinds.insert("AWS access key");
    }
    if has_prefixed_token(
        text,
        &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
        8,
        |b| b.is_ascii_alphanumeric() || b == b'_',
    ) {
        detected_kinds.insert("GitHub access token");
    }
    if has_prefixed_token(text, &["sk_live_", "rk_live_"], 8, |b| {
        b.is_ascii_alphanumeric()
    }) {
        detected_kinds.insert("Stripe live secret key");
    }
    if has_prefixed_token(text, &["sk-ant-", "sk-proj-"], 12, |b| {
        b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
    }) {
        detected_kinds.insert("LLM provider API key");
    }
    if has_prefixed_token(text, &["xoxb-", "xoxp-"], 10, |b| {
        b.is_ascii_alphanumeric() || b == b'-'
    }) {
        detected_kinds.insert("Slack token");
    }
    if has_private_key_header(text) {
        detected_kinds.insert("PEM private key block");
    }

    for kind in detected_kinds {
        issues.push(ConformanceIssue::error(
            "CREDENTIAL_LITERAL_DETECTED",
            Some(rel_path.to_string()),
            format!("suspected plaintext {kind} literal detected (redacted)"),
        ));
    }
}

fn has_aws_access_key_literal(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    for i in 0..=bytes.len() - 20 {
        let prefix = &bytes[i..i + 4];
        if prefix != b"AKIA" && prefix != b"ASIA" {
            continue;
        }
        if i > 0 && is_ident_byte(bytes[i - 1]) {
            continue;
        }
        let body = &bytes[i + 4..i + 20];
        if !body
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            continue;
        }
        if i + 20 < bytes.len() && is_ident_byte(bytes[i + 20]) {
            continue;
        }
        return true;
    }
    false
}

fn has_prefixed_token(
    text: &str,
    prefixes: &[&str],
    min_tail_len: usize,
    is_tail_byte: impl Fn(u8) -> bool,
) -> bool {
    let bytes = text.as_bytes();
    for prefix in prefixes {
        let pbytes = prefix.as_bytes();
        let min_total = pbytes.len() + min_tail_len;
        if bytes.len() < min_total {
            continue;
        }
        let mut i = 0usize;
        while i + min_total <= bytes.len() {
            if &bytes[i..i + pbytes.len()] == pbytes {
                let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
                if left_ok {
                    let mut tail_len = 0usize;
                    while i + pbytes.len() + tail_len < bytes.len()
                        && is_tail_byte(bytes[i + pbytes.len() + tail_len])
                    {
                        tail_len += 1;
                    }
                    if tail_len >= min_tail_len {
                        return true;
                    }
                }
            }
            i += 1;
        }
    }
    false
}

fn has_private_key_header(text: &str) -> bool {
    const HEADERS: &[&str] = &[
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
    ];
    HEADERS.iter().any(|h| text.contains(h))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn verify_registry_parity(
    reg_path: &Path,
    plugin_reports: &[PluginConformanceReport],
    registry_issues: &mut Vec<ConformanceIssue>,
) {
    let reg_display = reg_path.display().to_string();

    let meta = match fs::symlink_metadata(reg_path) {
        Ok(meta) => meta,
        Err(err) => {
            registry_issues.push(ConformanceIssue::error(
                "REGISTRY_INVALID",
                Some(reg_display),
                format!("failed to inspect registry.json: {err}"),
            ));
            return;
        }
    };

    if meta.file_type().is_symlink() {
        registry_issues.push(ConformanceIssue::error(
            "SYMLINK_FORBIDDEN",
            Some(reg_display),
            "registry.json must not be a symlink",
        ));
        return;
    }

    if !meta.file_type().is_file() {
        registry_issues.push(ConformanceIssue::error(
            "REGISTRY_INVALID",
            Some(reg_display),
            "registry.json path must be a regular file",
        ));
        return;
    }

    if meta.len() > MAX_REGISTRY_FILE_BYTES as u64 {
        registry_issues.push(ConformanceIssue::error(
            "FILE_TOO_LARGE",
            Some(reg_display),
            format!(
                "registry.json size {} bytes exceeds maximum allowed {} bytes",
                meta.len(),
                MAX_REGISTRY_FILE_BYTES
            ),
        ));
        return;
    }

    let raw_bytes = match read_regular_file_bounded(reg_path, MAX_REGISTRY_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(BoundedReadError::TooLarge { limit }) => {
            registry_issues.push(ConformanceIssue::error(
                "FILE_TOO_LARGE",
                Some(reg_display),
                format!("registry.json exceeds maximum allowed {limit} bytes"),
            ));
            return;
        }
        Err(BoundedReadError::Symlink) => {
            registry_issues.push(ConformanceIssue::error(
                "SYMLINK_FORBIDDEN",
                Some(reg_display),
                "registry.json must not be a symlink",
            ));
            return;
        }
        Err(err) => {
            registry_issues.push(ConformanceIssue::error(
                "REGISTRY_INVALID",
                Some(reg_display),
                format!("failed to read registry.json: {err}"),
            ));
            return;
        }
    };

    let registry: PluginRegistry = match serde_json::from_slice(&raw_bytes) {
        Ok(reg) => reg,
        Err(err) => {
            registry_issues.push(ConformanceIssue::error(
                "REGISTRY_INVALID",
                Some(reg_display),
                format!("failed to parse registry.json: {err}"),
            ));
            return;
        }
    };

    let mut registry_by_id = BTreeMap::new();
    for entry in &registry.plugins {
        if registry_by_id.insert(entry.id.as_str(), entry).is_some() {
            registry_issues.push(ConformanceIssue::error(
                "DUPLICATE_REGISTRY_PLUGIN_ID",
                Some(reg_display.clone()),
                format!("duplicate plugin id '{}' in registry.json", entry.id),
            ));
        }
        if !entry.manifest_path.starts_with("http://")
            && !entry.manifest_path.starts_with("https://")
            && let Err(err) = validate_safe_relative_path(&entry.manifest_path)
        {
            registry_issues.push(ConformanceIssue::error(
                "PATH_TRAVERSAL",
                Some(reg_display.clone()),
                format!(
                    "registry entry '{}' has invalid manifest_path '{}': {err}",
                    entry.id, entry.manifest_path
                ),
            ));
        }
    }

    let mut shipped_by_id = BTreeMap::new();
    for report in plugin_reports {
        if let Some(id) = &report.plugin_id {
            shipped_by_id.entry(id.as_str()).or_insert(report);
        }
    }

    for (id, report) in &shipped_by_id {
        let Some(entry) = registry_by_id.get(id) else {
            registry_issues.push(ConformanceIssue::error(
                "REGISTRY_PARITY_MISMATCH",
                Some(reg_display.clone()),
                format!("shipped plugin '{id}' is missing from registry.json"),
            ));
            continue;
        };
        if let Some(bundle_version) = &report.version
            && entry.version != *bundle_version
        {
            registry_issues.push(ConformanceIssue::error(
                "REGISTRY_VERSION_MISMATCH",
                Some(reg_display.clone()),
                format!(
                    "plugin '{id}' version mismatch: bundle has '{bundle_version}', registry.json has '{}'",
                    entry.version
                ),
            ));
        }
    }

    for entry in &registry.plugins {
        let is_remote = entry.manifest_path.starts_with("http://")
            || entry.manifest_path.starts_with("https://");
        if !is_remote && !shipped_by_id.contains_key(entry.id.as_str()) {
            registry_issues.push(ConformanceIssue::error(
                "REGISTRY_PARITY_MISMATCH",
                Some(reg_display.clone()),
                format!(
                    "local registry entry '{}' has no corresponding plugin bundle in plugins directory",
                    entry.id
                ),
            ));
        }
    }
}

fn validate_safe_relative_path(raw: &str) -> Result<String, RelativePathError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RelativePathError::Empty);
    }
    if trimmed.contains('\0') {
        return Err(RelativePathError::NullByte);
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(RelativePathError::Absolute);
    }
    if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        return Err(RelativePathError::Absolute);
    }
    if trimmed.contains('\\') {
        return Err(RelativePathError::Backslash);
    }

    let mut normalized_parts = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(RelativePathError::ParentTraversal);
        }
        normalized_parts.push(segment);
    }

    let candidate = Path::new(trimmed);
    if candidate.is_absolute() {
        return Err(RelativePathError::Absolute);
    }
    for comp in candidate.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => return Err(RelativePathError::Absolute),
            Component::ParentDir => return Err(RelativePathError::ParentTraversal),
            Component::CurDir | Component::Normal(_) => {}
        }
    }

    if normalized_parts.is_empty() {
        return Err(RelativePathError::NoNormalComponent);
    }

    Ok(normalized_parts.join("/"))
}

fn has_symlink_in_path(root: &Path, normalized_rel: &str) -> bool {
    let mut current = root.to_path_buf();
    for part in normalized_rel.split('/') {
        current.push(part);
        if let Ok(meta) = fs::symlink_metadata(&current)
            && meta.file_type().is_symlink()
        {
            return true;
        }
    }
    false
}

fn token_looks_like_path(token: &str) -> bool {
    token.contains('/')
        || token.contains('\\')
        || token.contains("..")
        || token.starts_with('.')
        || (token.len() >= 2
            && token.as_bytes()[0].is_ascii_alphabetic()
            && token.as_bytes()[1] == b':')
}

fn is_valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn is_valid_semver(version: &str) -> bool {
    if version.is_empty() || version.trim() != version {
        return false;
    }

    let (without_build, build) = match version.split_once('+') {
        Some((before, after)) => (before, Some(after)),
        None => (version, None),
    };

    if let Some(build_meta) = build {
        if build_meta.is_empty() {
            return false;
        }
        for ident in build_meta.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return false;
            }
        }
    }

    let (core, pre) = match without_build.split_once('-') {
        Some((before, after)) => (before, Some(after)),
        None => (without_build, None),
    };

    if let Some(pre_release) = pre {
        if pre_release.is_empty() {
            return false;
        }
        for ident in pre_release.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return false;
            }
            if ident.bytes().all(|b| b.is_ascii_digit())
                && ident.len() > 1
                && ident.starts_with('0')
            {
                return false;
            }
        }
    }

    let mut core_parts = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) = (
        core_parts.next(),
        core_parts.next(),
        core_parts.next(),
        core_parts.next(),
    ) else {
        return false;
    };

    [major, minor, patch].iter().all(|part| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && !(part.len() > 1 && part.starts_with('0'))
    })
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    let trimmed = digest.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn has_markdown_heading(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim_start();
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if !(1..=6).contains(&hashes) {
            return false;
        }
        let rest = &trimmed[hashes..];
        rest.starts_with(char::is_whitespace) && !rest.trim().is_empty()
    })
}

fn read_sorted_dir_entries(dir: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir)? {
        paths.push(entry?.path());
    }
    paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(paths)
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004;

#[cfg(all(target_os = "linux", any(target_arch = "arm", target_arch = "aarch64")))]
const UNIX_O_NOFOLLOW_NONBLOCK: i32 = 0x10000 | 0x0800;

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "arm", target_arch = "aarch64"))
))]
const UNIX_O_NOFOLLOW_NONBLOCK: i32 = 0x20000 | 0x0800;

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW_NONBLOCK: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_ELOOP: i32 = 62;

#[cfg(target_os = "linux")]
const UNIX_ELOOP: i32 = 40;

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_ELOOP: i32 = -1;

fn read_regular_file_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, BoundedReadError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(BoundedReadError::Symlink);
    }
    if !meta.file_type().is_file() {
        return Err(BoundedReadError::NotRegularFile);
    }
    if meta.len() > limit as u64 {
        return Err(BoundedReadError::TooLarge { limit });
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    if UNIX_O_NOFOLLOW_NONBLOCK != 0 {
        opts.custom_flags(UNIX_O_NOFOLLOW_NONBLOCK);
    }

    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) => {
            #[cfg(unix)]
            if UNIX_ELOOP >= 0 && err.raw_os_error() == Some(UNIX_ELOOP) {
                return Err(BoundedReadError::Symlink);
            }
            return Err(BoundedReadError::Io(err));
        }
    };

    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(BoundedReadError::NotRegularFile);
    }
    #[cfg(unix)]
    if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
        return Err(BoundedReadError::FileChanged);
    }
    if fmeta.len() > limit as u64 {
        return Err(BoundedReadError::TooLarge { limit });
    }

    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    let mut reader = file.take((limit as u64) + 1);
    reader.read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(BoundedReadError::TooLarge { limit });
    }
    Ok(buf)
}

fn format_rel_path(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}
