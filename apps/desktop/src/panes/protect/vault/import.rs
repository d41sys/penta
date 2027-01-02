//! The import of an Infisical project: what it would change is shown by name first, and stored
//! only then. A new secret comes with no policy, so nothing may use it until one allows it.

use std::sync::Arc;

use protect::{
    AccessBundle, ImportChange, ImportItem, InfisicalSecrets, InfisicalSyncConfig,
    fetch_from_infisical, infisical_policy,
};
use weft::kit::Tone;
use weft::{Cx, El, col};
use zeroize::Zeroizing;

use super::io;
use super::view::dialog_error;
use super::{State as Vault, adopt, begin, lists, with_ended, work};
use crate::App;
use ui::{self, form, space};

/// What the import dialog holds.
pub(super) struct State {
    server: String,
    project: String,
    environment: String,
    path: String,
    client_id: String,
    client_secret: Zeroizing<String>,
    /// The server is being asked for this form; what comes for a form given up is dropped.
    asking: bool,
    /// What the server gave, and what storing it would do.
    found: Option<(Arc<InfisicalSecrets>, Vec<ImportItem>)>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            server: "https://app.infisical.com".to_string(),
            project: String::new(),
            environment: "prod".to_string(),
            path: "/".to_string(),
            client_id: String::new(),
            client_secret: Zeroizing::default(),
            asking: false,
            found: None,
        }
    }
}

/// Reads the secrets from the server and shows what storing them would change.
fn fetch(app: &mut App) {
    let v = &app.protect.vault;
    let (Some(vault), Some((scope, store))) = (
        v.open.as_ref().map(|o| o.vault.clone()),
        app.host
            .as_ref()
            .map(|h| (Arc::clone(&h.scope), h.store.clone())),
    ) else {
        app.protect.vault.error = Some(app.text("protect.vault.err.locked"));
        return;
    };
    let form = &v.import;
    let config = InfisicalSyncConfig {
        base_url: form.server.trim().to_string(),
        project_id: form.project.trim().to_string(),
        environment: form.environment.trim().to_string(),
        secret_path: form.path.trim().to_string(),
    };
    let client_id = form.client_id.trim().to_string();
    let client_secret = Zeroizing::new(form.client_secret.trim().to_string());
    if begin(app).is_none() {
        return;
    }
    app.protect.vault.import.asking = true;
    app.spawn(
        async move {
            let scope = scope.lock().await.clone();
            let local_only = tokio::task::spawn_blocking(move || store.local_only().on)
                .await
                .map_err(|e| e.to_string())?;
            let policy = infisical_policy(&config.base_url, &scope, local_only)
                .map_err(|e| e.to_string())?;
            let secrets = fetch_from_infisical(&config, &client_id, &client_secret, &policy)
                .await
                .map_err(|e| e.to_string())?;
            tokio::task::spawn_blocking(move || {
                let plan = secrets.plan(&vault);
                (Arc::new(secrets), plan)
            })
            .await
            .map_err(|e| e.to_string())
        },
        |app, _, result| {
            let v = &mut app.protect.vault;
            v.busy = false;
            // Cancelled or locked meanwhile: what came is dropped.
            if !std::mem::take(&mut v.import.asking) {
                return;
            }
            match result {
                Ok(found) => v.import.found = Some(found),
                Err(why) => v.error = Some(ui::text::sanitize_display(why)),
            }
        },
    );
}

/// Seals what the plan shows as new or changed.
fn store(app: &mut App) {
    let v = &app.protect.vault;
    let (Some(master), Some(secrets)) = (
        v.open.as_ref().map(|o| o.key.clone()),
        v.import.found.as_ref().map(|(s, _)| Arc::clone(s)),
    ) else {
        return;
    };
    let audit = v.audit.clone();
    let Some(target) = begin(app) else {
        return;
    };
    work(
        app,
        move || {
            let (mut vault, bad) = io::fresh(&target, &master, &audit)?;
            let stored = secrets.store(&mut vault, &AccessBundle::deny_all())?;
            io::save_all(&target, &vault, &audit)?;
            let books = Some(io::books(&target, &vault, &audit));
            Ok((vault, bad, books, stored))
        },
        |app, (vault, bad, books, stored)| {
            close(app);
            let count = stored.len();
            let ended = adopt(app, vault, bad, books, stored.into_iter().next());
            let words = app.plural(
                "protect.vault.import.done",
                count as f64,
                &[("count", &count)],
            );
            let words = with_ended(app, words, ended);
            app.toast(Tone::Success, words);
        },
    );
}

fn close(app: &mut App) {
    lists::close(app);
    app.protect.vault.import = State::default();
}

fn change_words(cx: &Cx, item: &ImportItem) -> String {
    let words = match &item.change {
        ImportChange::New => cx.text("protect.vault.import.new"),
        ImportChange::Changed => cx.text("protect.vault.import.changed"),
        ImportChange::Unchanged => cx.text("protect.vault.import.unchanged"),
        ImportChange::Skipped(why) => {
            return cx.format("protect.vault.import.skipped", &[("why", why)]);
        }
    };
    format!("{}, {words}", item.vault_key)
}

pub(super) fn dialog(cx: &Cx, st: &Vault) -> Vec<El<App>> {
    let t = cx.theme();
    let form = &st.import;
    let dialog = ui::dialog(
        "protect-vault-import-dialog",
        cx.text("protect.vault.import.title"),
    )
    .on_dismiss(|s: &mut App, _| close(s));
    if let Some((_, plan)) = &form.found {
        let count = plan
            .iter()
            .filter(|i| matches!(i.change, ImportChange::New | ImportChange::Changed))
            .count();
        let lines = plan.iter().enumerate().map(|(i, item)| {
            col()
                .key(format!("protect-vault-import-item-{i}"))
                .w_full()
                .gap(space::XS)
                .child(ui::text::body(t, ui::text::sanitize_display(item.name.as_str())).w_full())
                .child(
                    ui::text::label(t, ui::text::sanitize_display(change_words(cx, item)))
                        .color(t.colors.text_muted)
                        .w_full()
                        .max_lines(2),
                )
        });
        let words = if plan.is_empty() {
            cx.text("protect.vault.import.none")
        } else {
            cx.text("protect.vault.import.plan")
        };
        return dialog
            .scroll_fields()
            .field(ui::text::body(t, words).color(t.colors.text_muted).w_full())
            .field(col().w_full().gap(space::MD).children(lines))
            .notice(dialog_error(cx, st))
            .primary_enabled(!st.busy && count > 0)
            .primary(
                cx.plural(
                    "protect.vault.import.store",
                    count as f64,
                    &[("count", &count)],
                ),
                |s: &mut App, _| store(s),
            )
            .build(cx);
    }
    let field = |key: &str,
                 label: &str,
                 value: &str,
                 hint: &str,
                 secret: bool,
                 set: fn(&mut State, String)| {
        let key = format!("protect-vault-import-{key}");
        form::field(
            cx,
            &format!("{key}-field"),
            label,
            ui::field(cx, &key, label, value)
                .placeholder(hint)
                .password(secret)
                .on_change(move |s: &mut App, _, v| {
                    s.protect.vault.touch();
                    set(&mut s.protect.vault.import, v);
                })
                .build(cx)
                .w_full(),
        )
    };
    dialog
        .field(field(
            "server",
            cx.text("protect.vault.import.server"),
            &form.server,
            "https://app.infisical.com",
            false,
            |f, v| f.server = v,
        ))
        .field(field(
            "project",
            cx.text("protect.vault.import.project"),
            &form.project,
            "",
            false,
            |f, v| f.project = v,
        ))
        .field(field(
            "environment",
            cx.text("protect.vault.environment"),
            &form.environment,
            "prod",
            false,
            |f, v| f.environment = v,
        ))
        .field(field(
            "path",
            cx.text("protect.vault.folder"),
            &form.path,
            "/",
            false,
            |f, v| f.path = v,
        ))
        .field(field(
            "client-id",
            cx.text("protect.vault.client_id"),
            &form.client_id,
            "",
            false,
            |f, v| f.client_id = v,
        ))
        .field(field(
            "client-secret",
            cx.text("protect.vault.import.client_secret"),
            &form.client_secret,
            "",
            true,
            |f, v| f.client_secret = Zeroizing::new(v),
        ))
        .notice(dialog_error(cx, st))
        .focus("protect-vault-import-project:input")
        .primary_enabled(
            !st.busy
                && ![
                    &form.server,
                    &form.project,
                    &form.environment,
                    &form.client_id,
                ]
                .iter()
                .any(|v| v.trim().is_empty())
                && !form.client_secret.is_empty(),
        )
        .primary(cx.text("protect.vault.import.look"), |s: &mut App, _| {
            fetch(s);
        })
        .build(cx)
}
