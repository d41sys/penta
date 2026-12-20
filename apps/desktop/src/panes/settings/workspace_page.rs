//! Workspace services Settings shows in its sections: the loopback REST API and storage
//! (Advanced), the credential vault, noise governor and approval rules (Agents), and the
//! loopback SOCKS5 proxy and the Assessment identity (Proxy and TLS).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use agent::AuthRole;
use domain::{ApprovalRuleRecord, export_workspace_archive};
use policy::{AssessmentIdentity, EgressPacer, NoiseProfile};
use weft::kit::Tone;
use weft::{Align, Builtin, Cx, col, row};

use crate::App;
use crate::backend::approval_gate;
use crate::backend::rest_api::RestApiStatus;
use crate::host::{VaultRoleSummary, now_ms};
use ui::{self, Kind, Size, Tokens, space, text};

use super::prefs::{
    load_assessment_identity, load_noise_profile, parse_origins, save_assessment_identity,
    save_noise_profile,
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

    // Noise Governor
    pub noise_profile: NoiseProfile,
    pub noise_busy: bool,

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
    (NoiseProfile::Off, "Off"),
    (NoiseProfile::Quiet, "Stealth"),
    (NoiseProfile::Balanced, "Balanced"),
    (NoiseProfile::Aggressive, "Aggressive"),
];

const APPROVAL_KINDS: [(&str, &str); 3] = [
    ("string", "Substring"),
    ("regex", "Regex"),
    ("argv_prefix", "Argv prefix"),
];

const APPROVAL_ACTIONS: [(&str, &str); 3] = [("allow", "Allow"), ("ask", "Ask"), ("deny", "Deny")];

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
    if !app.scope.workspace_page.loaded {
        read(app);
    }
}

fn read(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.scope.workspace_page.loaded = true;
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
            Err(e) => app.toast(Tone::Danger, format!("Workspace settings: {e}")),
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
                    "Choose a REST API port between 1024 and 65535.",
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
                            "Loopback REST API started."
                        } else {
                            "Loopback REST API stopped."
                        },
                    );
                }
                Err(e) => app.toast(Tone::Danger, format!("REST API error: {e}")),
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
                        "API key rotated. Copy it now; it will not be shown again.",
                    );
                }
                Err(e) => app.toast(Tone::Danger, format!("Key rotation failed: {e}")),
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
            "Enter both a header name and secret value to seal in the vault.",
        );
        return;
    }
    app.scope.workspace_page.vault_busy = true;
    app.spawn(
        async move {
            {
                let mut vault = host.vault.lock().await;
                vault
                    .store_role_secret(id.clone(), role, header.clone(), &secret)
                    .map_err(|e| e.to_string())?;
            }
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
                    app.toast(Tone::Success, "Role secret sealed in Credential Vault.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Vault seal failed: {e}")),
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
                        let msg = format!(
                            "{} referenced BLAKE3 blobs verified; the SQLite quick check and foreign keys are clean.",
                            report.checked_blobs
                        );
                        app.scope.workspace_page.integrity_summary = Some((Tone::Success, msg));
                        app.toast(Tone::Success, "Workspace integrity verified.");
                    } else {
                        let msg = format!(
                            "{} issue(s) across {} checked blob(s): {}",
                            report.missing_or_corrupt.len(),
                            report.checked_blobs,
                            report
                                .missing_or_corrupt
                                .iter()
                                .take(3)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        app.scope.workspace_page.integrity_summary = Some((Tone::Danger, msg));
                        app.toast(Tone::Danger, "Workspace integrity check reported issues.");
                    }
                }
                Err(e) => {
                    app.scope.workspace_page.integrity_summary =
                        Some((Tone::Danger, format!("Check failed: {e}")));
                    app.toast(Tone::Danger, format!("Integrity check failed: {e}"));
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
                    .referenced_blob_hashes()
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
                    let msg = format!(
                        "Removed {} unreferenced blob(s) ({} bytes freed, {} retained) and compacted SQLite.",
                        gc.files_removed, gc.bytes_freed, gc.files_retained
                    );
                    app.scope.workspace_page.gc_summary = Some((Tone::Success, msg));
                    app.toast(Tone::Success, "Storage compacted and unreferenced blobs GC'd.");
                }
                Err(e) => {
                    app.scope.workspace_page.gc_summary =
                        Some((Tone::Danger, format!("GC failed: {e}")));
                    app.toast(Tone::Danger, format!("Compact & GC failed: {e}"));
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
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let ts = now_ms();
                let exports_dir = host.workspace_dir.join("exports");
                if let Ok(meta) = std::fs::symlink_metadata(&exports_dir)
                    && meta.file_type().is_symlink()
                {
                    return Err("exports directory cannot be a symlink".to_string());
                }
                std::fs::create_dir_all(&exports_dir).map_err(|e| e.to_string())?;
                let archive_path = exports_dir.join(format!("workspace-{ts}.tar.gz"));
                let summary = export_workspace_archive(&host.workspace_dir, &archive_path, ts)
                    .map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&archive_path, std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| format!("harden archive permissions: {e}"))?;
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
                    let msg = format!(
                        "Exported {} files ({} bytes) to {}",
                        summary.file_count, summary.total_bytes, summary.archive_path
                    );
                    app.scope.workspace_page.archive_summary = Some((Tone::Success, msg));
                    app.toast(Tone::Success, "Workspace archive exported.");
                }
                Err(e) => {
                    app.scope.workspace_page.archive_summary =
                        Some((Tone::Danger, format!("Export failed: {e}")));
                    app.toast(Tone::Danger, format!("Archive export failed: {e}"));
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
            tokio::task::spawn_blocking(move || {
                save_assessment_identity(&host.store, &identity)?;
                Ok::<_, String>(identity)
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.scope.workspace_page.identity_saving = false;
            match res {
                Ok(identity) => {
                    app.scope.workspace_page.identity_origins = identity.allowed_origins.join(", ");
                    app.scope.workspace_page.identity_saved = Some(identity);
                    app.toast(Tone::Success, "Assessment identity saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Assessment identity not saved: {e}")),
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
            *host.pacer.lock().await = EgressPacer::from_profile(profile);
            Ok::<_, String>(profile)
        },
        |app, _, res| {
            app.scope.workspace_page.noise_busy = false;
            match res {
                Ok(profile) => {
                    app.scope.workspace_page.noise_profile = profile;
                    app.toast(
                        Tone::Success,
                        format!("Noise governor set to {}.", profile.as_str()),
                    );
                }
                Err(e) => app.toast(Tone::Danger, format!("Noise profile not saved: {e}")),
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
                    app.toast(Tone::Success, "Approval rule saved.");
                }
                Err(e) => app.toast(Tone::Danger, format!("Approval rule rejected: {e}")),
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
                app.toast(Tone::Success, "Approval rule deleted.");
            }
            Err(e) => app.toast(Tone::Danger, format!("Delete approval rule failed: {e}")),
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
                    running.shutdown();
                }
            },
            |app, _, ()| {
                app.scope.workspace_page.socks5_busy = false;
                app.scope.workspace_page.socks5_addr = None;
                app.scope.workspace_page.socks5_conns = 0;
                app.toast(Tone::Success, "Loopback SOCKS5 proxy stopped.");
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
        app.toast(Tone::Danger, "Choose a SOCKS5 port between 1024 and 65535.");
        return;
    };
    if port < 1024 {
        app.toast(Tone::Danger, "Choose a SOCKS5 port between 1024 and 65535.");
        return;
    }
    app.scope.workspace_page.socks5_busy = true;
    app.spawn(
        async move {
            let scope = Arc::new(host.scope.lock().await.for_operator());
            let listen = format!("127.0.0.1:{port}");
            let running = proxy::start_socks5_proxy(&listen, scope, host.bus.clone())
                .await
                .map_err(|e| e.to_string())?;
            let addr = running.listen_addr.to_string();
            let mut guard = host.active_socks5.lock().await;
            if let Some(mut prev) = guard.take() {
                prev.shutdown();
            }
            *guard = Some(running);
            Ok::<_, String>(addr)
        },
        |app, _, res| {
            app.scope.workspace_page.socks5_busy = false;
            match res {
                Ok(addr) => {
                    app.scope.workspace_page.socks5_addr = Some(addr.clone());
                    app.scope.workspace_page.socks5_conns = 0;
                    app.toast(
                        Tone::Success,
                        format!("Loopback SOCKS5 listening on {addr}."),
                    );
                }
                Err(e) => app.toast(Tone::Danger, format!("SOCKS5 failed to start: {e}")),
            }
        },
    );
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
                ("Key set", Tone::Success)
            } else {
                ("No key", Tone::Neutral)
            },
        ),
        None => (
            false,
            "http://127.0.0.1:8790".to_string(),
            ("No key", Tone::Neutral),
        ),
    };

    let mut body = col().w_full().gap(tk.gap).child(
        controls(cx)
            .child(ui::tag(
                cx,
                if running { "Running" } else { "Stopped" },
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
                    "REST port",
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
                ui::switch("settings-rest-enable", "Enable REST API")
                    .on(running)
                    .disabled(s.rest_busy)
                    .on_change(|app: &mut App, _, on| toggle_rest_api(app, on))
                    .build(cx),
            )
            .child(
                ui::button(cx, "settings-rest-regen", "Regenerate API key", Kind::Quiet)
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
                    "New API key (shown once — send via X-Penta-Api-Key header)",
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
                            ui::button(cx, "settings-rest-copy-key", "Copy", Kind::Quiet)
                                .icon(Builtin::Copy)
                                .on_press(move |app: &mut App, act| {
                                    act.copy(copy_key.clone());
                                    app.toast(Tone::Success, "Copied REST API key.");
                                })
                                .build(cx),
                        )
                        .child(
                            ui::button(cx, "settings-rest-dismiss-key", "Dismiss", Kind::Ghost)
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
        "Local REST API",
        "A local JSON API for scripts and CI. It listens on 127.0.0.1 only, on a port from 1024 to 65535, and only a hash of its key is kept.",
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
                "No sealed role credentials in memory yet. Add a role header below for cross-role BOLA/Authz verification.",
            )
            .color(t.colors.text_muted),
        );
    } else {
        for (i, role) in s.vault_roles.iter().enumerate() {
            let detail = format!("{}, header {}", role.id, role.header_name);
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
                    .child(ui::tag(cx, "AES-256-GCM", Tone::Success)),
            );
        }
    }

    body = body.child(
        controls(cx)
            .child(
                ui::select("settings-vault-role", "Auth role")
                    .options(VAULT_ROLES.iter().map(|(_, l)| *l))
                    .selected(Some(s.vault_role_idx))
                    .open(s.vault_role_open)
                    .on_open(|app: &mut App, open| app.scope.workspace_page.vault_role_open = open)
                    .on_choose(|app: &mut App, i| app.scope.workspace_page.vault_role_idx = i)
                    .build(cx),
            )
            .child(
                ui::field(cx, "settings-vault-id", "Credential ID", s.vault_id.clone())
                    .placeholder("user-a-jwt")
                    .on_change(|app: &mut App, _, v| app.scope.workspace_page.vault_id = v)
                    .build(cx)
                    .w(150.0),
            )
            .child(
                ui::field(
                    cx,
                    "settings-vault-header",
                    "Header name",
                    s.vault_header.clone(),
                )
                .placeholder("Authorization")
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
                    "Secret header value",
                    s.vault_secret.clone(),
                )
                .placeholder("Bearer eyJ…")
                .on_change(|app: &mut App, _, v| app.scope.workspace_page.vault_secret = v)
                .on_submit(|app: &mut App, _| store_vault_secret(app))
                .build(cx)
                .grow(1.0)
                .min_w(200.0),
            )
            .child(
                ui::button(cx, "settings-vault-store", "Seal in vault", Kind::Quiet)
                    .icon(Builtin::Lock)
                    .loading(s.vault_busy)
                    .on_press(|app: &mut App, _| store_vault_secret(app))
                    .build(cx),
            ),
    );

    Row::stacked(
        cx,
        "settings-row-workspace-vault",
        "Credential vault",
        "Credentials for authorization tests, sealed in memory and tied to their role and header.",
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
                    "Verify BLAKE3 integrity",
                    Kind::Quiet,
                )
                .icon(Builtin::Shield)
                .loading(s.storage_busy)
                .on_press(|app: &mut App, _| verify_integrity(app))
                .build(cx),
            )
            .child(
                ui::button(cx, "settings-storage-gc", "Compact & GC blobs", Kind::Quiet)
                    .icon(Builtin::Refresh)
                    .loading(s.storage_busy)
                    .on_press(|app: &mut App, _| compact_and_gc(app))
                    .build(cx),
            )
            .child(
                ui::button(cx, "settings-storage-export", "Export archive", Kind::Quiet)
                    .icon(Builtin::Download)
                    .loading(s.storage_busy)
                    .on_press(|app: &mut App, _| export_archive(app))
                    .build(cx),
            ),
    );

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
                            "OK"
                        } else {
                            "Error"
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
        "Storage and integrity",
        "Check that stored evidence is intact, free space from files nothing refers to, or export the workspace as an archive.",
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
        "Noise profile",
        NOISE_CHOICES.iter().map(|(_, l)| *l),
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

    let summary = format!(
        "{:.1} requests a second, bursts of {:.0}, at most {} at once, {} ms jitter, {} ms back-off after a 429",
        spec.requests_per_second,
        spec.burst,
        spec.max_concurrency,
        spec.jitter_ms,
        spec.backoff_on_429_ms
    );

    let body = col().w_full().gap(tk.gap).child(picker).child(
        text::data_muted(t, summary.clone())
            .key("settings-noise-spec")
            .tooltip(summary),
    );

    Row::stacked(
        cx,
        "settings-row-workspace-noise",
        "Noise governor",
        "How fast the agent and the tools may send requests. A change applies to running work at once.",
        body,
    )
}

pub(super) fn approval_rules_row(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.workspace_page;

    let mut body = col().w_full().gap(space::SM);
    if s.approval_rules.is_empty() {
        body = body.child(text::label(
            t,
            "No custom approval rules saved. Built-in penta-policy shell and tool rules still apply.",
        )
        .max_lines(3));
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
                            "Delete approval rule",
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
                ui::field(cx, "settings-rule-name", "Rule name", s.rule_name.clone())
                    .placeholder("Block DELETE")
                    .on_change(|app: &mut App, _, v| app.scope.workspace_page.rule_name = v)
                    .build(cx)
                    .w(150.0),
            )
            .child(
                ui::select("settings-rule-kind", "Match kind")
                    .options(APPROVAL_KINDS.iter().map(|(_, l)| *l))
                    .selected(Some(s.rule_kind_idx))
                    .open(s.rule_kind_open)
                    .on_open(|app: &mut App, open| app.scope.workspace_page.rule_kind_open = open)
                    .on_choose(|app: &mut App, i| app.scope.workspace_page.rule_kind_idx = i)
                    .build(cx),
            )
            .child(
                ui::select("settings-rule-action", "Action")
                    .options(APPROVAL_ACTIONS.iter().map(|(_, l)| *l))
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
                    "Pattern",
                    s.rule_pattern.clone(),
                )
                .placeholder("httpx -silent")
                .on_change(|app: &mut App, _, v| app.scope.workspace_page.rule_pattern = v)
                .on_submit(|app: &mut App, _| add_approval_rule(app))
                .build(cx)
                .grow(1.0)
                .min_w(200.0),
            )
            .child(
                ui::button(cx, "settings-rule-add", "Add rule", Kind::Quiet)
                    .icon(Builtin::Plus)
                    .loading(s.rule_busy)
                    .on_press(|app: &mut App, _| add_approval_rule(app))
                    .build(cx),
            ),
    );

    Row::stacked(
        cx,
        "settings-row-workspace-approvals",
        "Approval rules",
        "Rules that allow, ask about or deny a shell command or an agent's tool call before it runs.",
        body,
    )
}

/// The Assessment User-Agent. This app does not send it: while it is on, the proxy will not
/// start here (`host::unapplied_settings`), so the switch is what turns that back off.
pub(super) fn identity_row(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.scope.workspace_page;
    let draft = s.identity_draft();
    let preview = draft
        .allowed_origins
        .first()
        .and_then(|o| draft.user_agent_for(o))
        .unwrap_or_else(|| "Off, or no allowed origins".to_string());
    let body = col()
        .w_full()
        .gap(tk.gap)
        .child(
            controls(cx)
                .child(
                    ui::switch("settings-identity-enable", "Send Assessment User-Agent")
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
                        "Engagement ref",
                        s.identity_ref.clone(),
                    )
                    .placeholder("ENG-2026-01")
                    .on_change(|app: &mut App, _, v| app.scope.workspace_page.identity_ref = v)
                    .build(cx)
                    .w(space::XXL * 4.0),
                ),
        )
        .child(
            ui::field(
                cx,
                "settings-identity-origins",
                "Allowed origins",
                s.identity_origins.clone(),
            )
            .placeholder("https://app.target.local, http://127.0.0.1:3000")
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
    let mut hint = "A User-Agent per allowed origin, so defenders can tell authorized traffic. Sent by the Penta app; while it is on, start the proxy from there.".to_string();
    if s.identity_saved.as_ref().is_some_and(|i| i.enabled) {
        hint = format!("On: this app will not start the proxy. {hint}");
    }
    Row::stacked(
        cx,
        "settings-row-identity",
        "Assessment User-Agent",
        hint,
        body,
    )
}

pub(super) fn socks5_row(app: &App, cx: &Cx) -> Row<App> {
    let t = cx.theme();
    let s = &app.scope.workspace_page;
    let running = s.socks5_addr.is_some();

    let status_text_str = match &s.socks5_addr {
        Some(addr) => format!("{addr}, {} connections", s.socks5_conns),
        None => "Stopped (loopback 127.0.0.1 only)".to_string(),
    };

    let control_row = controls(cx)
        .child(ui::tag(
            cx,
            if running { "Running" } else { "Stopped" },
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
                "SOCKS5 port",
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
                    "Stop SOCKS5"
                } else {
                    "Start SOCKS5"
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
        "SOCKS5 proxy",
        "A SOCKS5 proxy on 127.0.0.1 for tools that cannot use an HTTP proxy. It enforces the workspace scope.",
        body,
    )
}
