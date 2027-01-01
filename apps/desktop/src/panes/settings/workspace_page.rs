//! Workspace services Settings shows in its sections: the loopback REST API and storage
//! (Advanced), the credential vault, noise governor and approval rules (Agents), and the
//! loopback SOCKS5 proxy and the Assessment identity (Proxy and TLS).

use std::sync::atomic::Ordering;

use domain::{ApprovalRuleRecord, export_workspace_archive};
use policy::{AssessmentIdentity, NoiseProfile};
use protect::AuthRole;
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, col, row};

use crate::App;
use crate::backend::approval_gate;
use crate::backend::rest_api::RestApiStatus;
use crate::host::{VaultRoleSummary, load_noise_profile, now_ms};
use crate::panes::files::size_words;
use ui::{self, Kind, Size, Tokens, space, text};

use super::prefs::{
    load_assessment_identity, parse_origins, save_assessment_identity, save_noise_profile,
};
use settings_ui::page::{Row, controls};

#[derive(Debug, Default)]
pub(super) struct WorkspacePageState {
    pub loaded: bool,

    // Loopback REST API
    pub rest_status: Option<RestApiStatus>,
    pub rest_port_input: String,
    pub rest_busy: bool,
    /// Shown once after key generation or rotation until dismissed.
    pub generated_api_key: Option<String>,

    // Credential Vault
    pub vault_roles: Vec<VaultRoleSummary>,
    pub vault_id: String,
    pub vault_role_idx: usize,
    pub vault_role_open: bool,
    pub vault_header: String,
    pub vault_secret: String,
    pub vault_busy: bool,

    // Storage & Integrity
    pub integrity_summary: Option<(Tone, String)>,
    pub gc_summary: Option<(Tone, String)>,
    pub archive_summary: Option<(Tone, String)>,
    pub storage_busy: bool,
    /// What the recorded bodies take and hold, once counted.
    usage: Option<domain::BlobUsage>,
    /// The bodies are being counted.
    counting: bool,
    /// They changed since that count began.
    count_again: bool,

    // Database backups
    pub backup: Option<domain::BackupSettings>,

    pub trust: super::trust::State,
    pub local_only: super::local_only::State,

    // Noise Governor
    pub noise_profile: NoiseProfile,
    pub noise_busy: bool,
    /// What was sent to each host, busiest first.
    host_figures: Vec<policy::HostPaceStats>,

    pub host_rules: super::host_rules::State,

    // Approval Rules
    pub approval_rules: Vec<ApprovalRuleRecord>,
    pub rule_name: String,
    pub rule_kind_idx: usize,
    pub rule_kind_open: bool,
    pub rule_pattern: String,
    pub rule_action_idx: usize,
    pub rule_action_open: bool,
    pub rule_busy: bool,

    // Loopback SOCKS5 Proxy
    pub socks5_addr: Option<String>,
    pub socks5_conns: u64,
    pub socks5_port_input: String,
    pub socks5_busy: bool,

    // Assessment identity
    pub identity_enabled: bool,
    pub identity_ref: String,
    pub identity_origins: String,
    pub identity_saved: Option<AssessmentIdentity>,
    pub identity_saving: bool,
}

impl WorkspacePageState {
    fn identity_draft(&self) -> AssessmentIdentity {
        AssessmentIdentity {
            enabled: self.identity_enabled,
            engagement_ref: self.identity_ref.trim().to_string(),
            allowed_origins: parse_origins(&self.identity_origins),
        }
    }

    pub fn identity_dirty(&self) -> bool {
        self.identity_saved
            .as_ref()
            .is_some_and(|saved| *saved != self.identity_draft())
    }
}

const VAULT_ROLES: [(AuthRole, &str); 4] = [
    (AuthRole::Anon, "anon"),
    (AuthRole::UserA, "user_a"),
    (AuthRole::UserB, "user_b"),
    (AuthRole::Admin, "admin"),
];

const NOISE_CHOICES: [(NoiseProfile, &str); 4] = [
    (NoiseProfile::Off, "settings.workspace_page.noise_off"),
    (NoiseProfile::Quiet, "settings.workspace_page.noise_stealth"),
    (
        NoiseProfile::Balanced,
        "settings.workspace_page.noise_balanced",
    ),
    (
        NoiseProfile::Aggressive,
        "settings.workspace_page.noise_aggressive",
    ),
];

const APPROVAL_KINDS: [(&str, &str); 3] = [
    ("string", "settings.workspace_page.rule_kind_substring"),
    ("regex", "settings.workspace_page.rule_kind_regex"),
    (
        "argv_prefix",
        "settings.workspace_page.rule_kind_argv_prefix",
    ),
];

const APPROVAL_ACTIONS: [(&str, &str); 3] = [
    ("allow", "settings.workspace_page.action_allow"),
    ("ask", "settings.workspace_page.action_ask"),
    ("deny", "settings.workspace_page.action_deny"),
];

/// How many hosts the noise governor lists.
const HOSTS_SHOWN: usize = 12;

struct WorkspaceSnapshot {
    rest: RestApiStatus,
    vault_roles: Vec<VaultRoleSummary>,
    noise: NoiseProfile,
    rules: Vec<ApprovalRuleRecord>,
    socks5: Option<(String, u64)>,
    identity: AssessmentIdentity,
}

// ---- Loaders & Actions --------------------------------------------------------------------

/// Reads the workspace services (REST API, vault, rules, noise, identity) once.
pub(super) fn load(app: &mut App) {
    load_host_figures(app);
    if !app.scope.workspace_page.loaded {
        read(app);
    }
}

fn load_host_figures(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.host_figures(), |app, _, mut figures| {
        figures.sort_by_key(|f| std::cmp::Reverse(f.requests_total));
        app.scope.workspace_page.host_figures = figures;
    });
}

/// Counts what the recorded bodies take and hold, which opens every one of them: one count at a
/// time, and none for each letter typed in the search.
pub(super) fn load_usage(app: &mut App) {
    let page = &app.scope.workspace_page;
    if page.counting || (app.scope.searching() && page.usage.is_some()) {
        return;
    }
    let Some(host) = app.host.clone() else { return };
    app.scope.workspace_page.counting = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || host.blobs.usage())
                .await
                .ok()?
                .ok()
        },
        |app, _, usage| {
            let page = &mut app.scope.workspace_page;
            page.counting = false;
            if std::mem::take(&mut page.count_again) {
                load_usage(app);
            } else {
                page.usage = usage;
            }
        },
    );
}

fn read(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.workspace_page.loaded = true;
    super::trust::load(app);
    super::host_rules::load(app);
    super::local_only::load(app);
    app.spawn(
        async move {
            let vault_roles = host.vault_roles.lock().await.clone();
            let socks5 = host.active_socks5.lock().await.as_ref().map(|s| {
                (
                    s.listen_addr.to_string(),
                    s.connections_total.load(Ordering::Relaxed),
                )
            });
            let rest = host.get_rest_api_status();
            let store = host.store.clone();
            let (noise, rules, identity) = tokio::task::spawn_blocking(move || {
                let noise = load_noise_profile(&store);
                let rules = store.list_approval_rules().map_err(|e| e.to_string())?;
                let identity = load_assessment_identity(&store)?;
                Ok::<_, String>((noise, rules, identity))
            })
            .await
            .map_err(|e| e.to_string())??;
            Ok::<_, String>(WorkspaceSnapshot {
                rest,
                vault_roles,
                noise,
                rules,
                socks5,
                identity,
            })
        },
        |app, _, res| match res {
            Ok(snap) => {
                let s = &mut app.scope.workspace_page;
                s.rest_port_input = snap.rest.port.to_string();
                s.rest_status = Some(snap.rest);
                s.vault_roles = snap.vault_roles;
                if s.vault_header.is_empty() {
                    s.vault_header = "Authorization".to_string();
                }
                s.noise_profile = snap.noise;
                s.approval_rules = snap.rules;
                s.identity_enabled = snap.identity.enabled;
                s.identity_ref = snap.identity.engagement_ref.clone();
                s.identity_origins = snap.identity.allowed_origins.join(", ");
                s.identity_saved = Some(snap.identity);
                match snap.socks5 {
                    Some((addr, conns)) => {
                        s.socks5_addr = Some(addr);
                        s.socks5_conns = conns;
                    }
                    None => {
                        s.socks5_addr = None;
                        s.socks5_conns = 0;
                    }
                }
                if s.socks5_port_input.is_empty() {
                    s.socks5_port_input = "1080".to_string();
                }
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("settings.workspace_page.workspace_settings", &[("e", &e)]),
            ),
        },
    );
}

fn toggle_rest_api(app: &mut App, enabled: bool) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workspace_page.rest_busy {
        return;
    }
    let port_raw = app.scope.workspace_page.rest_port_input.trim().to_string();
    let port = if port_raw.is_empty() {
        None
    } else {
        match port_raw.parse::<u16>() {
            Ok(p) if p >= 1024 => Some(p),
            _ => {
                app.toast(
                    Tone::Danger,
                    app.text("settings.workspace_page.choose_rest_api_port_between"),
                );
                return;
            }
        }
    };
    app.scope.workspace_page.rest_busy = true;
    app.spawn(
        host.set_rest_api_enabled(enabled, port),
        move |app, _, res| {
            app.scope.workspace_page.rest_busy = false;
            match res {
                Ok(update) => {
                    app.scope.workspace_page.rest_port_input = update.status.port.to_string();
                    app.scope.workspace_page.rest_status = Some(update.status);
                    if let Some(key) = update.api_key {
                        app.scope.workspace_page.generated_api_key = Some(key);
                    }
                    app.toast(
                        Tone::Success,
                        if enabled {
                            app.text("settings.workspace_page.loopback_rest_api_started")
                        } else {
                            app.text("settings.workspace_page.loopback_rest_api_stopped")
                        },
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("settings.workspace_page.rest_api_error", &[("e", &e)]),
                ),
            }
        },
    );
}

fn regenerate_rest_key(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workspace_page.rest_busy {
        return;
    }
    app.scope.workspace_page.rest_busy = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || host.regenerate_rest_api_key())
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.workspace_page.rest_busy = false;
            match res {
                Ok(update) => {
                    app.scope.workspace_page.rest_status = Some(update.status);
                    app.scope.workspace_page.generated_api_key = update.api_key;
                    app.toast(
                        Tone::Success,
                        app.text("settings.workspace_page.api_key_rotated_copy_it"),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("settings.workspace_page.key_rotation_failed", &[("e", &e)]),
                ),
            }
        },
    );
}

fn store_vault_secret(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workspace_page.vault_busy {
        return;
    }
    let s = &app.scope.workspace_page;
    let role = VAULT_ROLES
        .get(s.vault_role_idx)
        .map_or(AuthRole::UserA, |(r, _)| *r);
    let id = {
        let trimmed = s.vault_id.trim();
        if trimmed.is_empty() {
            format!("vault-{}", role.as_str())
        } else {
            trimmed.to_string()
        }
    };
    let header = s.vault_header.trim().to_string();
    let secret = s.vault_secret.trim().to_string();
    if header.is_empty() || secret.is_empty() {
        app.toast(
            Tone::Danger,
            app.text("settings.workspace_page.enter_both_header_name_and"),
        );
        return;
    }
    app.scope.workspace_page.vault_busy = true;
    app.spawn(
        async move {
            host.vault
                .set_role_credential(role, &header, &secret)
                .map_err(|e| e.to_string())?;
            let summary = VaultRoleSummary {
                id,
                role: role.as_str().to_string(),
                header_name: header,
            };
            let mut roles = host.vault_roles.lock().await;
            roles.retain(|r| r.role != summary.role && r.id != summary.id);
            roles.push(summary);
            Ok::<_, String>(roles.clone())
        },
        |app, _, res| {
            app.scope.workspace_page.vault_busy = false;
            match res {
                Ok(roles) => {
                    app.scope.workspace_page.vault_roles = roles;
                    app.scope.workspace_page.vault_id.clear();
                    app.scope.workspace_page.vault_secret.clear();
                    app.toast(
                        Tone::Success,
                        app.text("settings.workspace_page.role_secret_sealed_in_credential"),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("settings.workspace_page.vault_seal_failed", &[("e", &e)]),
                ),
            }
        },
    );
}

fn verify_integrity(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workspace_page.storage_busy {
        return;
    }
    app.scope.workspace_page.storage_busy = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                host.store
                    .verify_workspace_integrity(&host.blobs)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.workspace_page.storage_busy = false;
            match res {
                Ok(report) => {
                    if report.missing_or_corrupt.is_empty() {
                        let msg = app.format(
                            "settings.workspace_page.blobs_verified",
                            &[("count", &report.checked_blobs)],
                        );
                        app.scope.workspace_page.integrity_summary = Some((Tone::Success, msg));
                        app.toast(
                            Tone::Success,
                            app.text("settings.workspace_page.workspace_integrity_verified"),
                        );
                    } else {
                        let named = report
                            .missing_or_corrupt
                            .iter()
                            .take(3)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ");
                        let msg = app.format(
                            "settings.workspace_page.blob_issues",
                            &[
                                ("issues", &report.missing_or_corrupt.len()),
                                ("checked", &report.checked_blobs),
                                ("named", &named),
                            ],
                        );
                        app.scope.workspace_page.integrity_summary = Some((Tone::Danger, msg));
                        app.toast(
                            Tone::Danger,
                            app.text(
                                "settings.workspace_page.workspace_integrity_check_reported_i",
                            ),
                        );
                    }
                }
                Err(e) => {
                    app.scope.workspace_page.integrity_summary = Some((
                        Tone::Danger,
                        app.format("settings.workspace_page.check_failed", &[("e", &e)]),
                    ));
                    app.toast(
                        Tone::Danger,
                        app.format(
                            "settings.workspace_page.integrity_check_failed",
                            &[("e", &e)],
                        ),
                    );
                }
            }
        },
    );
}

fn compact_and_gc(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workspace_page.storage_busy {
        return;
    }
    app.scope.workspace_page.storage_busy = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                // Before the gate: it takes the gate itself.
                host.store
                    .finish_blob_removals(&host.blobs)
                    .map_err(|e| e.to_string())?;
                // Held only while the references are read: pinned capture waits for that, and
                // the walk after it keeps any blob written within the grace window.
                let gate = domain::blobs::removal_gate();
                let referenced = host
                    .store
                    .referenced_blob_hashes(&host.blobs)
                    .map_err(|e| e.to_string())?;
                let gc = host
                    .blobs
                    .gc_unreferenced(&referenced, gate.release())
                    .map_err(|e| e.to_string())?;
                host.store.compact_storage().map_err(|e| e.to_string())?;
                Ok::<_, String>(gc)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.workspace_page.storage_busy = false;
            match res {
                Ok(gc) => {
                    let msg = app.format(
                        "settings.workspace_page.gc_done",
                        &[
                            ("removed", &gc.files_removed),
                            ("freed", &gc.bytes_freed),
                            ("retained", &gc.files_retained),
                        ],
                    );
                    app.scope.workspace_page.gc_summary = Some((Tone::Success, msg));
                    let page = &mut app.scope.workspace_page;
                    page.usage = None;
                    page.count_again = page.counting;
                    load_usage(app);
                    app.toast(
                        Tone::Success,
                        app.text("settings.workspace_page.storage_compacted_and_unreferenced_b"),
                    );
                }
                Err(e) => {
                    app.scope.workspace_page.gc_summary = Some((
                        Tone::Danger,
                        app.format("settings.workspace_page.gc_failed", &[("e", &e)]),
                    ));
                    app.toast(
                        Tone::Danger,
                        app.format("settings.workspace_page.compact_gc_failed", &[("e", &e)]),
                    );
                }
            }
        },
    );
}

fn export_archive(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workspace_page.storage_busy {
        return;
    }
    app.scope.workspace_page.storage_busy = true;
    let words = crate::i18n::words();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let ts = now_ms();
                let exports_dir = host.workspace_dir.join("exports");
                if let Ok(meta) = std::fs::symlink_metadata(&exports_dir)
                    && meta.file_type().is_symlink()
                {
                    return Err(words
                        .get("settings.workspace_page.exports_symlink")
                        .to_string());
                }
                std::fs::create_dir_all(&exports_dir).map_err(|e| e.to_string())?;
                let archive_path = exports_dir.join(format!("workspace-{ts}.tar.gz"));
                let summary = export_workspace_archive(&host.workspace_dir, &archive_path, ts)
                    .map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&archive_path, std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| {
                            words.format("settings.workspace_page.harden_failed", &[("e", &e)])
                        })?;
                }
                Ok::<_, String>(summary)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.workspace_page.storage_busy = false;
            match res {
                Ok(summary) => {
                    let msg = app.format(
                        "settings.workspace_page.exported",
                        &[
                            ("files", &summary.file_count),
                            ("bytes", &summary.total_bytes),
                            ("path", &summary.archive_path),
                        ],
                    );
                    app.scope.workspace_page.archive_summary = Some((Tone::Success, msg));
                    app.toast(
                        Tone::Success,
                        app.text("settings.workspace_page.workspace_archive_exported"),
                    );
                }
                Err(e) => {
                    app.scope.workspace_page.archive_summary = Some((
                        Tone::Danger,
                        app.format("settings.workspace_page.export_failed", &[("e", &e)]),
                    ));
                    app.toast(
                        Tone::Danger,
                        app.format(
                            "settings.workspace_page.archive_export_failed",
                            &[("e", &e)],
                        ),
                    );
                }
            }
        },
    );
}

pub(super) fn save_identity(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &mut app.scope.workspace_page;
    if s.identity_saving || !s.identity_dirty() {
        return;
    }
    let identity = s.identity_draft();
    s.identity_saving = true;
    app.spawn(
        async move {
            let traffic = host.traffic();
            let identity = tokio::task::spawn_blocking(move || {
                save_assessment_identity(&host.store, &identity)?;
                Ok::<_, String>(identity)
            })
            .await
            .map_err(|e| e.to_string())??;
            traffic.reapply().await?;
            Ok::<_, String>(identity)
        },
        |app, _, res| {
            app.scope.workspace_page.identity_saving = false;
            match res {
                Ok(identity) => {
                    app.scope.workspace_page.identity_origins = identity.allowed_origins.join(", ");
                    app.scope.workspace_page.identity_saved = Some(identity);
                    app.toast(
                        Tone::Success,
                        app.text("settings.workspace_page.assessment_identity_saved"),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format(
                        "settings.workspace_page.assessment_identity_not_saved",
                        &[("e", &e)],
                    ),
                ),
            }
        },
    );
}

fn set_noise_profile(app: &mut App, profile: NoiseProfile) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workspace_page.noise_busy {
        return;
    }
    app.scope.workspace_page.noise_busy = true;
    app.spawn(
        async move {
            let store = host.store.clone();
            tokio::task::spawn_blocking(move || save_noise_profile(&store, profile))
                .await
                .map_err(|e| e.to_string())??;
            host.traffic().reapply().await?;
            Ok::<_, String>(profile)
        },
        |app, _, res| {
            app.scope.workspace_page.noise_busy = false;
            match res {
                Ok(profile) => {
                    app.scope.workspace_page.noise_profile = profile;
                    load_host_figures(app);
                    app.toast(
                        Tone::Success,
                        app.format(
                            "settings.workspace_page.noise_governor_set_to",
                            &[("as_str", &(profile.as_str()))],
                        ),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format(
                        "settings.workspace_page.noise_profile_not_saved",
                        &[("e", &e)],
                    ),
                ),
            }
        },
    );
}

fn add_approval_rule(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workspace_page.rule_busy {
        return;
    }
    let s = &app.scope.workspace_page;
    let name = s.rule_name.trim().to_string();
    let pattern = s.rule_pattern.trim().to_string();
    let kind = APPROVAL_KINDS
        .get(s.rule_kind_idx)
        .map_or("string", |(k, _)| *k);
    let action = APPROVAL_ACTIONS
        .get(s.rule_action_idx)
        .map_or("ask", |(a, _)| *a);
    let id = format!("rule-{}", now_ms());
    app.scope.workspace_page.rule_busy = true;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                approval_gate::save_rule(&host.store, id, name, true, kind, pattern, action)?;
                host.store.list_approval_rules().map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.workspace_page.rule_busy = false;
            match res {
                Ok(rules) => {
                    app.scope.workspace_page.approval_rules = rules;
                    app.scope.workspace_page.rule_name.clear();
                    app.scope.workspace_page.rule_pattern.clear();
                    app.toast(
                        Tone::Success,
                        app.text("settings.workspace_page.approval_rule_saved"),
                    );
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format(
                        "settings.workspace_page.approval_rule_rejected",
                        &[("e", &e)],
                    ),
                ),
            }
        },
    );
}

fn delete_approval_rule(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                host.store
                    .delete_approval_rule(&id)
                    .map_err(|e| e.to_string())?;
                host.store.list_approval_rules().map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok(rules) => {
                app.scope.workspace_page.approval_rules = rules;
                app.toast(
                    Tone::Success,
                    app.text("settings.workspace_page.approval_rule_deleted"),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format(
                    "settings.workspace_page.delete_approval_rule_failed",
                    &[("e", &e)],
                ),
            ),
        },
    );
}

fn toggle_socks5(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.scope.workspace_page.socks5_busy {
        return;
    }
    let currently_running = app.scope.workspace_page.socks5_addr.is_some();
    if currently_running {
        app.scope.workspace_page.socks5_busy = true;
        app.spawn(
            async move {
                if let Some(mut running) = host.active_socks5.lock().await.take() {
                    running.shutdown().await;
                }
            },
            |app, _, ()| {
                app.scope.workspace_page.socks5_busy = false;
                app.scope.workspace_page.socks5_addr = None;
                app.scope.workspace_page.socks5_conns = 0;
                app.toast(
                    Tone::Success,
                    app.text("settings.workspace_page.loopback_socks5_proxy_stopped"),
                );
            },
        );
        return;
    }

    let Ok(port) = app
        .scope
        .workspace_page
        .socks5_port_input
        .trim()
        .parse::<u16>()
    else {
        app.toast(
            Tone::Danger,
            app.text("settings.workspace_page.choose_socks5_port_between_1024"),
        );
        return;
    };
    if port < 1024 {
        app.toast(
            Tone::Danger,
            app.text("settings.workspace_page.choose_socks5_port_between_1024"),
        );
        return;
    }
    app.scope.workspace_page.socks5_busy = true;
    app.spawn(host.start_socks5(port), |app, _, res| {
        app.scope.workspace_page.socks5_busy = false;
        match res {
            Ok(addr) => {
                app.scope.workspace_page.socks5_addr = Some(addr.clone());
                app.scope.workspace_page.socks5_conns = 0;
                app.toast(
                    Tone::Success,
                    app.format(
                        "settings.workspace_page.loopback_socks5_listening_on",
                        &[("addr", &addr)],
                    ),
                );
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format(
                    "settings.workspace_page.socks5_failed_to_start",
                    &[("e", &e)],
                ),
            ),
        }
    });
}

// ---- Sections -----------------------------------------------------------------------------

pub(super) fn rest_api_row(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.workspace_page;

    let (running, addr_text, key_badge) = match &s.rest_status {
        Some(st) => (
            st.running,
            st.address
                .clone()
                .unwrap_or_else(|| format!("http://127.0.0.1:{}", st.port)),
            if st.has_key {
                (cx.text("settings.workspace_page.key_set"), Tone::Success)
            } else {
                (cx.text("settings.workspace_page.no_key"), Tone::Neutral)
            },
        ),
        None => (
            false,
            "http://127.0.0.1:8790".to_string(),
            (cx.text("settings.workspace_page.no_key"), Tone::Neutral),
        ),
    };

    let mut body = col().w_full().gap(tk.gap).child(
        controls(cx)
            .child(ui::tag(
                cx,
                if running {
                    cx.text("settings.workspace_page.running")
                } else {
                    cx.text("settings.workspace_page.stopped")
                },
                if running {
                    Tone::Success
                } else {
                    Tone::Neutral
                },
            ))
            .child(ui::tag(cx, key_badge.0, key_badge.1))
            .child(
                text::data_muted(t, addr_text.clone())
                    .key("settings-rest-addr")
                    .tooltip(addr_text),
            ),
    );

    body = body.child(
        controls(cx)
            .child(
                ui::field(
                    cx,
                    "settings-rest-port",
                    cx.text("settings.workspace_page.rest_port"),
                    s.rest_port_input.clone(),
                )
                .placeholder("8790")
                .on_change(|app: &mut App, _, v| {
                    app.scope.workspace_page.rest_port_input = v.trim().to_string();
                })
                .build(cx)
                .w(space::XXL * 2.0 + space::LG),
            )
            .child(
                ui::switch(
                    "settings-rest-enable",
                    cx.text("settings.workspace_page.enable_rest_api"),
                )
                .on(running)
                .disabled(s.rest_busy)
                .on_change(|app: &mut App, _, on| toggle_rest_api(app, on))
                .build(cx),
            )
            .child(
                ui::button(
                    cx,
                    "settings-rest-regen",
                    cx.text("settings.workspace_page.regenerate_api_key"),
                    Kind::Quiet,
                )
                .icon(Builtin::Refresh)
                .loading(s.rest_busy)
                .on_press(|app: &mut App, _| regenerate_rest_key(app))
                .build(cx),
            ),
    );

    if let Some(key) = &s.generated_api_key {
        let copy_key = key.clone();
        body = body.child(
            col()
                .key("settings-rest-new-key-box")
                .w_full()
                .pad(tk.block)
                .gap(space::SM)
                .radius(tk.radius.control)
                .border(1.0, t.colors.accent)
                .child(text::body_strong(
                    t,
                    cx.text("settings.workspace_page.new_api_key_shown_once"),
                ))
                .child(
                    row()
                        .w_full()
                        .gap(tk.gap)
                        .align(Align::Center)
                        .child(
                            text::data(t, key.as_str())
                                .key("settings-rest-new-key")
                                .tooltip(key.as_str())
                                .selectable()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            ui::button(
                                cx,
                                "settings-rest-copy-key",
                                cx.text("settings.workspace_page.copy"),
                                Kind::Quiet,
                            )
                            .icon(Builtin::Copy)
                            .on_press(move |app: &mut App, act| {
                                act.copy(copy_key.clone());
                                app.toast(
                                    Tone::Success,
                                    app.text("settings.workspace_page.copied_rest_api_key"),
                                );
                            })
                            .build(cx),
                        )
                        .child(
                            ui::button(
                                cx,
                                "settings-rest-dismiss-key",
                                cx.text("settings.workspace_page.dismiss"),
                                Kind::Ghost,
                            )
                            .on_press(|app: &mut App, _| {
                                app.scope.workspace_page.generated_api_key = None;
                            })
                            .build(cx),
                        ),
                ),
        );
    }

    Row::stacked(
        cx,
        "settings-row-workspace-rest",
        cx.text("settings.workspace_page.local_rest_api"),
        cx.text("settings.workspace_page.local_json_api_for_scripts"),
        body,
    )
}

pub(super) fn vault_row(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.workspace_page;

    let mut body = col().w_full().gap(tk.gap);
    if s.vault_roles.is_empty() {
        body = body.child(
            text::body(
                t,
                cx.text("settings.workspace_page.no_sealed_role_credentials_in"),
            )
            .color(t.colors.text_muted),
        );
    } else {
        for (i, role) in s.vault_roles.iter().enumerate() {
            let detail = cx.format(
                "settings.workspace_page.header",
                &[("id", &role.id), ("header_name", &role.header_name)],
            );
            body = body.child(
                row()
                    .key(format!("settings-vault-role-{i}"))
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::tag(cx, &role.role, Tone::Accent))
                    .child(
                        text::data(t, detail.clone())
                            .tooltip(detail)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(ui::tag(
                        cx,
                        cx.text("settings.workspace_page.aes_256_gcm"),
                        Tone::Success,
                    )),
            );
        }
    }

    body = body.child(
        controls(cx)
            .child(
                ui::select(
                    "settings-vault-role",
                    cx.text("settings.workspace_page.auth_role"),
                )
                .options(VAULT_ROLES.iter().map(|(_, l)| *l))
                .selected(Some(s.vault_role_idx))
                .open(s.vault_role_open)
                .on_open(|app: &mut App, open| app.scope.workspace_page.vault_role_open = open)
                .on_choose(|app: &mut App, i| app.scope.workspace_page.vault_role_idx = i)
                .build(cx),
            )
            .child(
                ui::field(
                    cx,
                    "settings-vault-id",
                    cx.text("settings.workspace_page.credential_id"),
                    s.vault_id.clone(),
                )
                .placeholder("user-a-jwt")
                .on_change(|app: &mut App, _, v| app.scope.workspace_page.vault_id = v)
                .build(cx)
                .w(150.0),
            )
            .child(
                ui::field(
                    cx,
                    "settings-vault-header",
                    cx.text("settings.workspace_page.header_name"),
                    s.vault_header.clone(),
                )
                .placeholder(cx.text("settings.workspace_page.authorization"))
                .on_change(|app: &mut App, _, v| app.scope.workspace_page.vault_header = v)
                .build(cx)
                .w(160.0),
            ),
    );
    body = body.child(
        controls(cx)
            .child(
                ui::field(
                    cx,
                    "settings-vault-secret",
                    cx.text("settings.workspace_page.secret_header_value"),
                    s.vault_secret.clone(),
                )
                .placeholder(cx.text("settings.workspace_page.bearer_eyj"))
                .on_change(|app: &mut App, _, v| app.scope.workspace_page.vault_secret = v)
                .on_submit(|app: &mut App, _| store_vault_secret(app))
                .build(cx)
                .grow(1.0)
                .min_w(200.0),
            )
            .child(
                ui::button(
                    cx,
                    "settings-vault-store",
                    cx.text("settings.workspace_page.seal_in_vault"),
                    Kind::Quiet,
                )
                .icon(Builtin::Lock)
                .loading(s.vault_busy)
                .on_press(|app: &mut App, _| store_vault_secret(app))
                .build(cx),
            ),
    );

    Row::stacked(
        cx,
        "settings-row-workspace-vault",
        cx.text("settings.workspace_page.credential_vault"),
        cx.text("settings.workspace_page.credentials_for_authorization_tests"),
        body,
    )
}

pub(super) fn storage_row(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.workspace_page;

    let mut body = col().w_full().gap(tk.gap).child(
        controls(cx)
            .child(
                ui::button(
                    cx,
                    "settings-storage-verify",
                    cx.text("settings.workspace_page.verify_blake3_integrity"),
                    Kind::Quiet,
                )
                .icon(Builtin::Shield)
                .loading(s.storage_busy)
                .on_press(|app: &mut App, _| verify_integrity(app))
                .build(cx),
            )
            .child(
                ui::button(
                    cx,
                    "settings-storage-gc",
                    cx.text("settings.workspace_page.compact_gc_blobs"),
                    Kind::Quiet,
                )
                .icon(Builtin::Refresh)
                .loading(s.storage_busy)
                .on_press(|app: &mut App, _| compact_and_gc(app))
                .build(cx),
            )
            .child(
                ui::button(
                    cx,
                    "settings-storage-export",
                    cx.text("settings.workspace_page.export_archive"),
                    Kind::Quiet,
                )
                .icon(Builtin::Download)
                .loading(s.storage_busy)
                .on_press(|app: &mut App, _| export_archive(app))
                .build(cx),
            ),
    );

    if let Some(usage) = s.usage.filter(|usage| usage.held > 0) {
        body = body.child(
            text::label(
                t,
                cx.format(
                    "settings.workspace_page.storage_usage",
                    &[
                        ("taken", &size_words(usage.on_disk)),
                        ("held", &size_words(usage.held)),
                    ],
                ),
            )
            .max_lines(2)
            .key("settings-storage-usage"),
        );
    }

    for (key, item) in [
        ("settings-storage-integrity-out", &s.integrity_summary),
        ("settings-storage-gc-out", &s.gc_summary),
        ("settings-storage-archive-out", &s.archive_summary),
    ] {
        if let Some((tone, msg)) = item {
            body = body.child(
                row()
                    .key(key)
                    .w_full()
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(ui::tag(
                        cx,
                        if *tone == Tone::Success {
                            cx.text("settings.workspace_page.ok")
                        } else {
                            cx.text("settings.workspace_page.error")
                        },
                        *tone,
                    ))
                    .child(
                        text::data_muted(t, msg.clone())
                            .tooltip(msg.clone())
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            );
        }
    }

    Row::stacked(
        cx,
        "settings-row-workspace-storage",
        cx.text("settings.workspace_page.storage_and_integrity"),
        cx.text("settings.workspace_page.check_that_stored_evidence_is"),
        body,
    )
}

pub(super) fn noise_row(app: &App, cx: &Cx, size: Size) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.workspace_page;
    let spec = s.noise_profile.spec();
    let open = app.shell.overflow.as_deref() == Some("settings-noise-profile");

    let picker = ui::segmented(
        "settings-noise-profile",
        cx.text("settings.workspace_page.noise_profile"),
        NOISE_CHOICES.iter().map(|(_, l)| cx.text(l)),
    )
    .selected(
        NOISE_CHOICES
            .iter()
            .position(|(p, _)| *p == s.noise_profile),
    )
    .fold(size, open, |app: &mut App, o| {
        app.shell.overflow = o.then(|| "settings-noise-profile".to_string());
    })
    .on_select(|app: &mut App, _, i| {
        if let Some(&(profile, _)) = NOISE_CHOICES.get(i) {
            set_noise_profile(app, profile);
        }
    })
    .build(cx);

    let summary = cx.format(
        "settings.workspace_page.noise_summary",
        &[
            ("rate", &format!("{:.1}", spec.requests_per_second)),
            ("burst", &format!("{:.0}", spec.burst)),
            ("concurrency", &spec.max_concurrency),
            ("jitter", &spec.jitter_ms),
            ("backoff", &spec.backoff_on_429_ms),
        ],
    );

    let mut body = col().w_full().gap(tk.gap).child(picker).child(
        text::data_muted(t, summary.clone())
            .key("settings-noise-spec")
            .tooltip(summary),
    );
    if !s.host_figures.is_empty() {
        body = body.child(
            row()
                .key("settings-host-figures")
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(text::label(t, cx.text("settings.workspace_page.sent_per_host")).grow(1.0))
                .child(
                    ui::icon_button(
                        cx,
                        "settings-host-figures-refresh",
                        cx.text("ui.refresh"),
                        Builtin::Refresh,
                    )
                    .on_press(|app: &mut App, _| load_host_figures(app))
                    .build(cx),
                ),
        );
    }
    for (i, host) in s.host_figures.iter().take(HOSTS_SHOWN).enumerate() {
        let figures = cx.format(
            "settings.workspace_page.host_figures",
            &[
                ("sent", &host.requests_total),
                ("slowed", &host.throttle_events),
            ],
        );
        body = body.child(
            row()
                .key(format!("settings-host-figure-{i}"))
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    text::data(t, host.host.clone())
                        .grow(1.0)
                        .min_w(0.0)
                        .tooltip(host.host.clone()),
                )
                .child(text::data_muted(t, figures)),
        );
    }

    Row::stacked(
        cx,
        "settings-row-workspace-noise",
        cx.text("settings.workspace_page.noise_governor"),
        cx.text("settings.workspace_page.how_fast_agent_and_tools"),
        body,
    )
}

pub(super) fn approval_rules_row(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.workspace_page;

    let mut body = col().w_full().gap(space::SM);
    if s.approval_rules.is_empty() {
        body = body.child(
            text::label(
                t,
                cx.text("settings.workspace_page.no_custom_approval_rules_saved"),
            )
            .max_lines(3),
        );
    } else {
        for (i, rule) in s.approval_rules.iter().enumerate() {
            let tone = match rule.action.as_str() {
                "allow" => Tone::Success,
                "deny" => Tone::Danger,
                _ => Tone::Warning,
            };
            let del_id = rule.id.clone();
            let detail = format!("[{}] {}", rule.match_kind, rule.pattern);
            body = body.child(
                row()
                    .key(format!("settings-approval-rule-{i}"))
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::tag(cx, &rule.action, tone))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(space::XXS)
                            .child(text::body_strong(t, &rule.name).tooltip(&rule.name))
                            .child(text::data_muted(t, detail.clone()).tooltip(detail)),
                    )
                    .child(
                        ui::icon_button(
                            cx,
                            &format!("settings-approval-del-{i}"),
                            cx.text("settings.workspace_page.delete_approval_rule"),
                            Builtin::Trash,
                        )
                        .on_press(move |app: &mut App, _| {
                            delete_approval_rule(app, del_id.clone());
                        })
                        .build(cx),
                    ),
            );
        }
    }

    body = body.child(
        controls(cx)
            .child(
                ui::field(
                    cx,
                    "settings-rule-name",
                    cx.text("settings.workspace_page.rule_name"),
                    s.rule_name.clone(),
                )
                .placeholder(cx.text("settings.workspace_page.block_delete"))
                .on_change(|app: &mut App, _, v| app.scope.workspace_page.rule_name = v)
                .build(cx)
                .w(150.0),
            )
            .child(
                ui::select(
                    "settings-rule-kind",
                    cx.text("settings.workspace_page.match_kind"),
                )
                .options(APPROVAL_KINDS.iter().map(|(_, l)| cx.text(l)))
                .selected(Some(s.rule_kind_idx))
                .open(s.rule_kind_open)
                .on_open(|app: &mut App, open| app.scope.workspace_page.rule_kind_open = open)
                .on_choose(|app: &mut App, i| app.scope.workspace_page.rule_kind_idx = i)
                .build(cx),
            )
            .child(
                ui::select(
                    "settings-rule-action",
                    cx.text("settings.workspace_page.action"),
                )
                .options(APPROVAL_ACTIONS.iter().map(|(_, l)| cx.text(l)))
                .selected(Some(s.rule_action_idx))
                .open(s.rule_action_open)
                .on_open(|app: &mut App, open| {
                    app.scope.workspace_page.rule_action_open = open;
                })
                .on_choose(|app: &mut App, i| app.scope.workspace_page.rule_action_idx = i)
                .build(cx),
            ),
    );
    body = body.child(
        controls(cx)
            .child(
                ui::field(
                    cx,
                    "settings-rule-pattern",
                    cx.text("settings.workspace_page.pattern"),
                    s.rule_pattern.clone(),
                )
                .placeholder(cx.text("settings.workspace_page.httpx_silent"))
                .on_change(|app: &mut App, _, v| app.scope.workspace_page.rule_pattern = v)
                .on_submit(|app: &mut App, _| add_approval_rule(app))
                .build(cx)
                .grow(1.0)
                .min_w(200.0),
            )
            .child(
                ui::button(
                    cx,
                    "settings-rule-add",
                    cx.text("settings.workspace_page.add_rule"),
                    Kind::Quiet,
                )
                .icon(Builtin::Plus)
                .loading(s.rule_busy)
                .on_press(|app: &mut App, _| add_approval_rule(app))
                .build(cx),
            ),
    );

    Row::stacked(
        cx,
        "settings-row-workspace-approvals",
        cx.text("settings.workspace_page.approval_rules"),
        cx.text("settings.workspace_page.rules_that_allow_ask_about"),
        body,
    )
}

/// The Assessment User-Agent, sent to the allowed origins by the proxy, Repeater and the agent.
pub(super) fn identity_row(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.workspace_page;
    let draft = s.identity_draft();
    let preview = draft
        .allowed_origins
        .first()
        .and_then(|o| draft.user_agent_for(o))
        .unwrap_or_else(|| {
            cx.text("settings.workspace_page.off_or_no_allowed_origins")
                .to_string()
        });
    let body = col()
        .w_full()
        .gap(tk.gap)
        .child(
            controls(cx)
                .child(
                    ui::switch(
                        "settings-identity-enable",
                        cx.text("settings.workspace_page.send_assessment_user_agent"),
                    )
                    .on(s.identity_enabled)
                    .disabled(s.identity_saved.is_none())
                    .on_change(|app: &mut App, _, on| {
                        app.scope.workspace_page.identity_enabled = on;
                    })
                    .build(cx),
                )
                .child(
                    ui::field(
                        cx,
                        "settings-identity-ref",
                        cx.text("settings.workspace_page.engagement_ref"),
                        s.identity_ref.clone(),
                    )
                    .placeholder(cx.text("settings.workspace_page.eng_2026_01"))
                    .on_change(|app: &mut App, _, v| app.scope.workspace_page.identity_ref = v)
                    .build(cx)
                    .w(space::XXL * 4.0),
                ),
        )
        .child(
            ui::field(
                cx,
                "settings-identity-origins",
                cx.text("settings.workspace_page.allowed_origins"),
                s.identity_origins.clone(),
            )
            .placeholder(cx.text("settings.workspace_page.https_app_target_local_http"))
            .on_change(|app: &mut App, _, v| app.scope.workspace_page.identity_origins = v)
            .on_submit(|app: &mut App, _| save_identity(app))
            .build(cx)
            .w_full(),
        )
        .child(
            text::data_muted(t, preview.clone())
                .key("settings-identity-preview")
                .tooltip(preview)
                .max_lines(1),
        );
    Row::stacked(
        cx,
        "settings-row-identity",
        cx.text("settings.workspace_page.assessment_user_agent"),
        cx.text("settings.workspace_page.user_agent_per_allowed_origin"),
        body,
    )
}

pub(super) fn socks5_row(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let s = &app.scope.workspace_page;
    let running = s.socks5_addr.is_some();

    let status_text_str = match &s.socks5_addr {
        Some(addr) => cx.format(
            "settings.workspace_page.connections",
            &[("addr", &addr), ("socks5_conns", &s.socks5_conns)],
        ),
        None => cx
            .text("settings.workspace_page.stopped_loopback_127_0_0")
            .to_string(),
    };

    let control_row = controls(cx)
        .child(ui::tag(
            cx,
            if running {
                cx.text("settings.workspace_page.running")
            } else {
                cx.text("settings.workspace_page.stopped")
            },
            if running {
                Tone::Success
            } else {
                Tone::Neutral
            },
        ))
        .child(
            ui::field(
                cx,
                "settings-socks5-port",
                cx.text("settings.workspace_page.socks5_port"),
                s.socks5_port_input.clone(),
            )
            .placeholder("1080")
            .on_change(|app: &mut App, _, v| {
                app.scope.workspace_page.socks5_port_input = v.trim().to_string();
            })
            .build(cx)
            .w(space::XXL * 2.0 + space::LG),
        )
        .child(
            ui::button(
                cx,
                "settings-socks5-toggle",
                if running {
                    cx.text("settings.workspace_page.stop_socks5")
                } else {
                    cx.text("settings.workspace_page.start_socks5")
                },
                if running { Kind::Danger } else { Kind::Quiet },
            )
            .icon(if running {
                Builtin::Stop
            } else {
                Builtin::Play
            })
            .loading(s.socks5_busy)
            .on_press(|app: &mut App, _| toggle_socks5(app))
            .build(cx),
        );

    let body = col().w_full().gap(space::SM).child(control_row).child(
        text::data_muted(t, status_text_str.clone())
            .key("settings-socks5-status")
            .tooltip(status_text_str),
    );

    Row::stacked(
        cx,
        "settings-row-workspace-socks5",
        cx.text("settings.workspace_page.socks5_listener"),
        cx.text("settings.workspace_page.socks5_proxy_on_127_0"),
        body,
    )
}
