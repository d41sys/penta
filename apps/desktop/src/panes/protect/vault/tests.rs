#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::panes::Pane;
use std::time::{Duration, Instant, SystemTime};

use protect::SecretVault;
use weft::Runtime;

const VALUE: &str = "sk-live-Zq81-hidden-value-4417";
const PASS: &str = "correct horse battery staple";

fn window() -> (tempfile::TempDir, Runtime<App>) {
    let temp = tempfile::tempdir().unwrap();
    let dir = crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
        .unwrap();
    let rt = open(&dir);
    (temp, rt)
}

fn open(dir: &std::path::Path) -> Runtime<App> {
    let mut rt = Runtime::new(
        App::new(dir, true),
        crate::view,
        (1280.0, 800.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    // Cheap guesses keep the suite fast; `the_default_cost_opens_what_it_made` uses the real one.
    rt.update(|app, _| app.protect.vault.kdf_cost = KdfCost::new(10, 8, 1).unwrap());
    rt.update(|app, act| app.open_pane(act, Pane::Protect));
    until(&mut rt, "the vault check", |a| {
        a.protect.vault.phase != Phase::Checking && !a.protect.vault.busy
    });
    rt
}

fn until(rt: &mut Runtime<App>, what: &str, done: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        rt.run_proxied();
        if done(rt.state()) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Waits for the step the vault is running.
fn settle(rt: &mut Runtime<App>) {
    until(rt, "the vault step", |a| !a.protect.vault.busy);
}

fn scene(rt: &mut Runtime<App>) -> String {
    rt.run_proxied();
    rt.tree().to_string()
}

fn create_vault(rt: &mut Runtime<App>) {
    rt.update(|app, _| {
        app.protect.vault.passphrase = Zeroizing::new(PASS.into());
        app.protect.vault.repeat = Zeroizing::new(PASS.into());
        create(app);
    });
    settle(rt);
    assert_eq!(rt.state().protect.vault.phase, Phase::Unlocked);
}

fn unlock_vault(rt: &mut Runtime<App>, passphrase: &str) {
    rt.update(|app, _| {
        app.protect.vault.passphrase = Zeroizing::new(passphrase.into());
        unlock(app);
    });
    settle(rt);
}

fn add(rt: &mut Runtime<App>, name: &str, value: &str) {
    rt.update(|app, _| {
        app.protect.vault.add = AddDraft {
            env: "staging".into(),
            folder: "api".into(),
            name: name.into(),
            value: Zeroizing::new(value.into()),
        };
        app.protect.vault.dialog = Some(Dialog::Add);
        add_secret(app);
    });
    settle(rt);
    assert_eq!(rt.state().protect.vault.error, None);
}

fn key_of(rt: &Runtime<App>, name: &str) -> String {
    rt.state()
        .protect
        .vault
        .secrets
        .iter()
        .find(|r| r.name == format!("api/{name}"))
        .map(|r| r.key.clone())
        .unwrap()
}

fn tick(rt: &mut Runtime<App>, seconds: f32) {
    rt.update(|app, _| {
        app.protect.vault.tick(seconds, true, SystemTime::now());
    });
}

#[test]
fn a_new_workspace_has_no_vault_and_a_passphrase_needs_twelve_characters() {
    let (_t, mut rt) = window();
    assert_eq!(rt.state().protect.vault.phase, Phase::Missing);
    let before = scene(&mut rt);
    assert!(before.contains("protect-vault-create"));
    assert!(!before.contains("\"protect-vault-lock\""));
    assert!(before.contains("At least 12 characters"));
    assert!(
        !before.contains("nothing else can open"),
        "the header must not promise more than a passphrase gives"
    );
    assert!(before.contains("try guesses"));

    for (pass, repeat) in [("elevenchars", "elevenchars"), (PASS, "something else")] {
        rt.update(|app, _| {
            app.protect.vault.passphrase = Zeroizing::new(pass.into());
            app.protect.vault.repeat = Zeroizing::new(repeat.into());
            create(app);
        });
        assert_eq!(rt.state().protect.vault.phase, Phase::Missing);
        assert!(rt.state().protect.vault.error.is_some());
        assert!(
            !rt.state().protect.vault.busy,
            "a refused form starts no step"
        );
    }
    create_vault(&mut rt);
    let after = scene(&mut rt);
    assert!(after.contains("\"protect-vault-lock\""));
    assert!(!after.contains("protect-vault-create"));
}

#[test]
fn locking_and_unlocking_changes_the_header_and_hides_every_value() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let key = key_of(&rt, "token");
    rt.update(|app, _| reveal(app, &key));
    assert!(scene(&mut rt).contains(VALUE));

    assert!(rt.press_key("protect-vault-lock"));
    let locked = scene(&mut rt);
    assert_eq!(rt.state().protect.vault.phase, Phase::Locked);
    assert!(locked.contains("protect-vault-unlock"));
    assert!(!locked.contains("\"protect-vault-lock\""));
    assert!(!locked.contains(VALUE));
    assert!(!locked.contains("protect-vault-row-"));
    assert!(rt.state().protect.vault.shown.is_none());
    assert!(rt.state().protect.vault.secrets.is_empty());

    unlock_vault(&mut rt, "not the passphrase at all");
    assert_eq!(rt.state().protect.vault.phase, Phase::Locked);
    assert!(rt.state().protect.vault.error.is_some());

    unlock_vault(&mut rt, PASS);
    let open = scene(&mut rt);
    assert_eq!(rt.state().protect.vault.phase, Phase::Unlocked);
    assert!(open.contains("\"protect-vault-lock\""));
    assert!(open.contains("protect-vault-row-"));
    assert!(!open.contains(VALUE), "unlocking must not show values");
}

#[test]
fn unlocking_never_makes_a_new_key() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    let dir = rt.state().host.as_ref().unwrap().workspace_dir.clone();
    rt.update(|app, _| lock(app));
    std::fs::remove_file(dir.join(".penta-vault.key.enc")).unwrap();
    unlock_vault(&mut rt, "a passphrase that never made a key");
    assert!(
        !dir.join(".penta-vault.key.enc").exists(),
        "unlock wrote a key file"
    );
    assert_eq!(rt.state().protect.vault.phase, Phase::Locked);
    assert!(rt.state().protect.vault.error.is_some());
}

#[test]
fn what_is_typed_is_never_in_the_scene_or_the_toasts() {
    let (_t, mut rt) = window();
    let typed = "typed-passphrase-unique-2291";
    rt.update(|app, _| {
        app.protect.vault.passphrase = Zeroizing::new(typed.into());
        app.protect.vault.repeat = Zeroizing::new(typed.into());
    });
    assert!(
        !scene(&mut rt).contains(typed),
        "the Create form shows the passphrase"
    );
    create_vault(&mut rt);

    let dialog_value = "dialog-secret-value-5530";
    rt.update(|app, _| {
        app.protect.vault.dialog = Some(Dialog::Add);
        app.protect.vault.add.value = Zeroizing::new(dialog_value.into());
        app.protect.vault.add.name = "t".into();
    });
    assert!(scene(&mut rt).contains("protect-vault-add-value"));
    assert!(
        !scene(&mut rt).contains(dialog_value),
        "the Add form shows the value"
    );

    rt.update(|app, _| {
        app.protect.vault.dialog = None;
        lock(app);
        app.protect.vault.passphrase = Zeroizing::new(typed.into());
    });
    assert!(
        !scene(&mut rt).contains(typed),
        "the Unlock form shows the passphrase"
    );
    assert!(
        rt.state().protect.vault.add.value.is_empty(),
        "locking wipes the Add form"
    );
}

#[test]
fn a_hidden_value_is_nowhere_in_the_scene_or_the_toasts() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let key = key_of(&rt, "token");
    let hidden = scene(&mut rt);
    assert!(hidden.contains("token"), "the row names the secret");
    assert!(!hidden.contains(VALUE));
    assert!(!hidden.contains("hidden-value"));
    assert!(!hidden.contains(&VALUE[..8]));

    rt.update(|app, act| copy(app, act, &key));
    let copied = scene(&mut rt);
    assert!(copied.contains("Copied the value of api/token"));
    assert!(copied.contains("stays on the clipboard"));
    assert!(!copied.contains(VALUE), "the toast must name, not show");

    rt.update(|app, _| reveal(app, &key));
    assert!(scene(&mut rt).contains(VALUE));
    rt.update(|app, _| app.protect.vault.hide());
    assert!(!scene(&mut rt).contains(VALUE));
}

#[test]
fn a_shown_value_hides_when_its_time_runs_out() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let key = key_of(&rt, "token");
    rt.update(|app, _| reveal(app, &key));
    tick(&mut rt, REVEAL_SECS - 1.0);
    assert!(rt.state().protect.vault.is_shown(&key));
    assert!(scene(&mut rt).contains(VALUE));
    tick(&mut rt, 2.0);
    assert!(!rt.state().protect.vault.is_shown(&key));
    assert!(!scene(&mut rt).contains(VALUE));
    // A later showing gets its own full time.
    rt.update(|app, _| reveal(app, &key));
    tick(&mut rt, REVEAL_SECS - 1.0);
    assert!(rt.state().protect.vault.is_shown(&key));
}

#[test]
fn a_shown_value_hides_when_the_tab_or_the_pane_is_left() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let key = key_of(&rt, "token");

    rt.update(|app, _| {
        reveal(app, &key);
        super::super::select_section(app, 1);
    });
    assert!(
        rt.state().protect.vault.shown.is_none(),
        "leaving the tab hides it"
    );

    // Off the screen the clock drops it whatever the time left.
    rt.update(|app, _| {
        super::super::select_section(app, 0);
        reveal(app, &key);
        assert!(app.protect.vault.tick(0.01, false, SystemTime::now()));
    });
    assert!(rt.state().protect.vault.shown.is_none());
    assert!(!scene(&mut rt).contains(VALUE));
}

/// Advances the window by `seconds` of simulated time in steps of one second.
fn pass(rt: &mut Runtime<App>, seconds: usize) {
    for _ in 0..seconds {
        rt.run_proxied();
        rt.advance(1.0);
        rt.finish_rows();
        if rt.is_dirty() || rt.is_animating() {
            rt.frame();
        }
    }
}

fn show_history(rt: &mut Runtime<App>) {
    rt.update(|app, act| app.open_pane(act, Pane::History));
    scene(rt);
    assert!(!on_screen(rt.state()), "History is in front, not Protect");
}

#[test]
fn a_shown_value_is_dropped_when_another_pane_comes_to_the_front() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let key = key_of(&rt, "token");
    rt.update(|app, _| reveal(app, &key));
    scene(&mut rt);
    show_history(&mut rt);
    pass(&mut rt, 2);
    assert!(
        rt.state().protect.vault.shown.is_none(),
        "the plaintext stayed in memory with another pane in front"
    );
    assert_eq!(rt.state().protect.vault.phase, Phase::Unlocked);
}

#[test]
fn an_idle_vault_locks_with_another_pane_in_front_and_holds_nothing() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let key = key_of(&rt, "token");
    rt.update(|app, _| {
        reveal(app, &key);
        app.protect.vault.idle_lock = IdleLock::Min5;
    });
    scene(&mut rt);
    show_history(&mut rt);
    pass(&mut rt, 290);
    assert_eq!(rt.state().protect.vault.phase, Phase::Unlocked);
    pass(&mut rt, 20);
    let v = &rt.state().protect.vault;
    assert_eq!(v.phase, Phase::Locked);
    assert!(v.open.is_none(), "the master key is still held");
    assert!(v.shown.is_none() && v.secrets.is_empty());
    assert!(v.passphrase.is_empty() && v.add.value.is_empty());
    assert!(
        super::super::vault_clock(rt.state()).is_none(),
        "a locked vault has no clock"
    );
}

#[test]
fn an_idle_vault_locks_itself_after_the_time_chosen() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    assert_eq!(rt.state().protect.vault.idle_lock, IdleLock::Min15);
    rt.update(|app, _| app.protect.vault.idle_lock = IdleLock::Min5);
    tick(&mut rt, 299.0);
    assert_eq!(rt.state().protect.vault.phase, Phase::Unlocked);
    // Using the vault starts the time again.
    let key = key_of(&rt, "token");
    rt.update(|app, _| reveal(app, &key));
    tick(&mut rt, 299.0);
    assert_eq!(rt.state().protect.vault.phase, Phase::Unlocked);
    tick(&mut rt, 2.0);
    assert_eq!(rt.state().protect.vault.phase, Phase::Locked);
    assert!(rt.state().protect.vault.shown.is_none());
    assert!(rt.state().protect.vault.secrets.is_empty());

    unlock_vault(&mut rt, PASS);
    rt.update(|app, _| app.protect.vault.idle_lock = IdleLock::Never);
    tick(&mut rt, 100_000.0);
    assert_eq!(rt.state().protect.vault.phase, Phase::Unlocked);
}

#[test]
fn deleting_a_secret_asks_first_and_then_removes_it_for_good() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    add(&mut rt, "other", "another-value-123");
    let key = key_of(&rt, "token");
    assert!(rt.press_key(&format!("protect-vault-row-{key}")));
    rt.update(|app, _| reveal(app, &key));

    assert!(rt.press_key(&format!("protect-vault-delete-{key}")));
    let ask = scene(&mut rt);
    assert!(ask.contains("protect-vault-delete-primary"));
    assert!(ask.contains("Delete secret?"));
    assert!(!ask.contains("another-value-123"));
    assert_eq!(
        rt.state().protect.vault.secrets.len(),
        2,
        "nothing goes before the answer"
    );

    assert!(rt.press_key("protect-vault-delete-dismiss"));
    scene(&mut rt);
    assert_eq!(rt.state().protect.vault.secrets.len(), 2);
    assert!(rt.state().protect.vault.dialog.is_none());

    assert!(rt.press_key(&format!("protect-vault-delete-{key}")));
    scene(&mut rt);
    assert!(rt.press_key("protect-vault-delete-primary"));
    settle(&mut rt);
    let after = scene(&mut rt);
    let v = &rt.state().protect.vault;
    assert_eq!(v.secrets.len(), 1);
    assert!(v.secrets.iter().all(|r| r.name == "api/other"));
    assert!(v.shown.is_none(), "a deleted secret's value is dropped");
    assert!(!after.contains(VALUE));

    // The row is gone from the store and from memory: a later save does not bring it back.
    add(&mut rt, "third", "third-value-9");
    assert_eq!(rt.state().protect.vault.secrets.len(), 2);
    unlock_after_lock(&mut rt);
    assert_eq!(rt.state().protect.vault.secrets.len(), 2);
    assert!(
        rt.state()
            .protect
            .vault
            .secrets
            .iter()
            .all(|r| r.key != key)
    );

    let entries = rt.state().protect.vault.audit().snapshot();
    assert!(
        entries
            .iter()
            .any(|e| e.action == "vault_remove_secret" && e.resource == key)
    );
    assert!(rt.state().protect.vault.audit().verify_chain());
    assert!(entries.iter().all(|e| !e.detail.contains(VALUE)));
}

fn unlock_after_lock(rt: &mut Runtime<App>) {
    rt.update(|app, _| lock(app));
    unlock_vault(rt, PASS);
}

#[test]
fn showing_and_copying_are_audited_without_the_value() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let key = key_of(&rt, "token");
    rt.update(|app, act| {
        reveal(app, &key);
        copy(app, act, &key);
    });
    let entries = rt.state().protect.vault.audit().snapshot();
    assert!(
        entries
            .iter()
            .any(|e| e.action == "vault_reveal" && e.resource == key)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.action == "vault_copy" && e.resource == key)
    );
    assert!(entries.iter().all(|e| !format!("{e:?}").contains(VALUE)));
    assert!(rt.state().protect.vault.audit().verify_chain());
}

#[test]
fn a_failed_step_leaves_the_screen_as_it_was_stored() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let before = rt.state().protect.vault.secrets.clone();
    // A name the vault refuses: the step fails and nothing on the screen moves.
    rt.update(|app, _| {
        app.protect.vault.add = AddDraft {
            env: "staging".into(),
            folder: "api".into(),
            name: "bad\nname".into(),
            value: Zeroizing::new("whatever".into()),
        };
        app.protect.vault.dialog = Some(Dialog::Add);
        add_secret(app);
    });
    settle(&mut rt);
    let v = &rt.state().protect.vault;
    assert!(v.error.is_some());
    assert!(!v.busy);
    assert_eq!(v.secrets, before);
    assert!(
        matches!(v.dialog, Some(Dialog::Add)),
        "the form stays so it can be fixed"
    );
}

#[test]
fn a_policy_saved_for_a_secret_is_what_the_secret_then_holds() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let key = key_of(&rt, "token");
    assert_eq!(
        rt.state().protect.vault.selected.as_deref(),
        Some(key.as_str())
    );
    assert!(
        rt.state().protect.vault.policy.hosts.is_empty(),
        "a new secret allows nothing"
    );
    rt.update(|app, _| {
        app.protect.vault.policy.hosts = Zeroizing::new("api.example.com".into());
        app.protect.vault.policy.methods = Zeroizing::new("GET, POST".into());
        app.protect.vault.policy.max_uses = Zeroizing::new("5".into());
        save_policy(app);
    });
    settle(&mut rt);
    let row = rt.state().protect.vault.chosen().unwrap().policy.clone();
    assert_eq!(*row.hosts, "api.example.com");
    assert_eq!(*row.max_uses, "5");
    rt.update(|app, _| lock(app));
    unlock_vault(&mut rt, PASS);
    rt.update(|app, _| {
        app.protect.vault.selected = Some(key.clone());
        app.protect.vault.policy_for = None;
        app.protect.vault.follow_selection();
    });
    assert_eq!(*rt.state().protect.vault.policy.hosts, "api.example.com");
}

#[test]
fn secrets_with_no_key_the_app_can_open_read_as_unreadable_with_a_way_out() {
    let temp = tempfile::tempdir().unwrap();
    let dir = crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
        .unwrap();
    {
        let app = App::new(&dir, true);
        app.host
            .as_ref()
            .unwrap()
            .store
            .upsert_vault_secret_row(&domain::VaultSecretRow {
                canonical_key: "engagement/api/token".into(),
                env: "engagement".into(),
                folder: "api".into(),
                name: "token".into(),
                sealed_record_json: "{}".into(),
                updated_at_ms: 1,
            })
            .unwrap();
    }
    let mut rt = open(&dir);
    assert_eq!(rt.state().protect.vault.phase, Phase::Unreadable);
    let shown = scene(&mut rt);
    assert!(shown.contains("protect-vault-retry"));
    assert!(shown.contains("penta vault"));
}

fn key_file(rt: &Runtime<App>) -> std::path::PathBuf {
    rt.state()
        .host
        .as_ref()
        .unwrap()
        .workspace_dir
        .join(".penta-vault.key.enc")
}

fn recheck(rt: &mut Runtime<App>) {
    rt.update(|app, _| check(app));
    settle(rt);
}

#[test]
fn a_key_file_that_cannot_be_used_says_what_is_wrong() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    rt.update(|app, _| lock(app));
    let path = key_file(&rt);
    let good = std::fs::read(&path).unwrap();

    std::fs::write(&path, b"{ not json").unwrap();
    recheck(&mut rt);
    assert_eq!(rt.state().protect.vault.phase, Phase::Unreadable);
    let malformed = rt.state().protect.vault.error.clone().unwrap();
    assert!(malformed.contains("malformed"), "{malformed}");
    assert!(scene(&mut rt).contains("malformed"));

    std::fs::write(&path, vec![b' '; 1 << 20]).unwrap();
    recheck(&mut rt);
    assert_eq!(rt.state().protect.vault.phase, Phase::Unreadable);
    let large = rt.state().protect.vault.error.clone().unwrap();
    assert!(large.contains("too large"), "{large}");

    std::fs::remove_file(&path).unwrap();
    let target = path.with_file_name("elsewhere");
    std::fs::write(&target, &good).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, &path).unwrap();
        recheck(&mut rt);
        assert_eq!(rt.state().protect.vault.phase, Phase::Unreadable);
        let linked = rt.state().protect.vault.error.clone().unwrap();
        assert!(linked.contains("not usable"), "{linked}");
        std::fs::remove_file(&path).unwrap();
    }

    std::fs::write(&path, &good).unwrap();
    recheck(&mut rt);
    assert_eq!(
        rt.state().protect.vault.phase,
        Phase::Locked,
        "the good file opens again"
    );
}

#[test]
fn re_adding_a_revoked_key_asks_before_it_restores() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let key = key_of(&rt, "token");
    rt.update(|app, _| {
        let open = app.protect.vault.open.as_mut().unwrap();
        open.vault.revoke_secret(&key).unwrap();
        open.vault
            .save_record(&key, &app.host.as_ref().unwrap().store)
            .unwrap();
        let rows = rows_of(&open.vault, &[]);
        app.protect.vault.secrets = rows;
    });
    rt.update(|app, _| {
        app.protect.vault.add = AddDraft {
            env: "staging".into(),
            folder: "api".into(),
            name: "token".into(),
            value: Zeroizing::new("replacement-value-8".into()),
        };
        app.protect.vault.dialog = Some(Dialog::Add);
        add_secret(app);
    });
    assert!(matches!(
        rt.state().protect.vault.dialog,
        Some(Dialog::Restore(_))
    ));
    assert!(
        !rt.state().protect.vault.busy,
        "nothing was written by asking"
    );
    assert!(rt.state().protect.vault.chosen().is_some_and(|r| r.revoked));
    assert!(scene(&mut rt).contains("was revoked"));
    assert!(rt.press_key("protect-vault-restore-primary"));
    settle(&mut rt);
    let v = &rt.state().protect.vault;
    assert!(v.dialog.is_none());
    assert!(v.secrets.iter().all(|r| !r.revoked));
}

fn second_handle(rt: &Runtime<App>) -> SecretVault {
    let app = rt.state();
    let key = app.protect.vault.open.as_ref().unwrap().key.clone();
    SecretVault::load_from_store(key, &app.host.as_ref().unwrap().store).unwrap()
}

#[test]
fn what_another_handle_revoked_stays_revoked_when_the_desktop_saves() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    add(&mut rt, "other", "other-value-77");
    let token = key_of(&rt, "token");
    let other = key_of(&rt, "other");
    // `penta vault revoke` in the Terminal: a second handle on the same store.
    let mut cli = second_handle(&rt);
    cli.revoke_secret(&token).unwrap();
    cli.save_record(&token, &rt.state().host.as_ref().unwrap().store)
        .unwrap();

    // The desktop's copy is stale. A policy saved for another secret must not undo it.
    rt.update(|app, _| {
        app.protect.vault.selected = Some(other.clone());
        app.protect.vault.policy_for = None;
        app.protect.vault.follow_selection();
        app.protect.vault.policy.hosts = Zeroizing::new("api.example.com".into());
        save_policy(app);
    });
    settle(&mut rt);
    assert_eq!(rt.state().protect.vault.error, None);
    let stored = second_handle(&rt);
    assert!(
        stored.get_record(&token).unwrap().revoked,
        "the revoke was undone"
    );
    let row = rt
        .state()
        .protect
        .vault
        .secrets
        .iter()
        .find(|r| r.key == token)
        .unwrap();
    assert!(row.revoked, "the screen shows what is stored");

    // Adding under the revoked name from the stale screen asks, rather than reviving.
    rt.update(|app, _| {
        app.protect.vault.add = AddDraft {
            env: "staging".into(),
            folder: "api".into(),
            name: "token".into(),
            value: Zeroizing::new("again-value-1".into()),
        };
        app.protect.vault.dialog = Some(Dialog::Add);
        add_secret(app);
    });
    settle(&mut rt);
    assert!(second_handle(&rt).get_record(&token).unwrap().revoked);
}

#[test]
fn a_secret_deleted_elsewhere_does_not_come_back_with_a_save() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    add(&mut rt, "other", "other-value-77");
    let token = key_of(&rt, "token");
    let other = key_of(&rt, "other");
    let store = rt.state().host.as_ref().unwrap().store.clone();
    second_handle(&rt).remove_secret(&token, &store).unwrap();
    rt.update(|app, _| {
        app.protect.vault.selected = Some(other.clone());
        app.protect.vault.follow_selection();
        app.protect.vault.policy.hosts = Zeroizing::new("h.example.com".into());
        save_policy(app);
    });
    settle(&mut rt);
    assert!(second_handle(&rt).get_record(&token).is_none());
    assert!(
        rt.state()
            .protect
            .vault
            .secrets
            .iter()
            .all(|r| r.key != token)
    );
}

#[test]
fn locking_while_a_step_runs_leaves_the_vault_locked_and_empty() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    rt.update(|app, _| {
        app.protect.vault.add = AddDraft {
            env: "staging".into(),
            folder: "api".into(),
            name: "late".into(),
            value: Zeroizing::new("late-value-1".into()),
        };
        app.protect.vault.dialog = Some(Dialog::Add);
        add_secret(app);
        assert!(app.protect.vault.busy);
        lock(app);
    });
    settle(&mut rt);
    let v = &rt.state().protect.vault;
    assert_eq!(v.phase, Phase::Locked);
    assert!(v.open.is_none(), "the step put the vault back after Lock");
    assert!(v.secrets.is_empty());
}

#[test]
fn a_press_while_a_step_runs_says_so_and_a_check_leaves_the_step_alone() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    rt.update(|app, _| {
        app.protect.vault.add = AddDraft {
            env: "staging".into(),
            folder: "api".into(),
            name: "one".into(),
            value: Zeroizing::new("one-value-1".into()),
        };
        add_secret(app);
        assert!(app.protect.vault.busy);
        let again = app.protect.vault.add.name.clone();
        add_secret(app);
        assert!(
            app.protect
                .vault
                .notice
                .as_deref()
                .is_some_and(|n| n.contains("still running")),
            "the second press was silent ({again})"
        );
        check(app);
        assert!(app.protect.vault.busy, "check cleared the running step");
        assert!(
            app.protect.vault.open.is_some(),
            "check dropped the open vault"
        );
    });
    settle(&mut rt);
    assert_eq!(rt.state().protect.vault.secrets.len(), 1);
}

#[test]
fn the_idle_time_is_kept_per_workspace_and_a_bad_saved_value_is_the_default() {
    let (_t, mut rt) = window();
    let dir = rt.state().host.as_ref().unwrap().workspace_dir.clone();
    assert_eq!(rt.state().protect.vault.idle_lock, IdleLock::Min15);
    rt.update(|app, _| set_idle_lock(app, IdleLock::Min60));
    drop(rt);
    let rt = open(&dir);
    assert_eq!(rt.state().protect.vault.idle_lock, IdleLock::Min60);
    rt.state()
        .host
        .as_ref()
        .unwrap()
        .store
        .set_kv(IDLE_KV, "forever and a day", 1)
        .unwrap();
    drop(rt);
    let rt = open(&dir);
    assert_eq!(rt.state().protect.vault.idle_lock, IdleLock::Min15);
}

fn typed(rt: &mut Runtime<App>, key: &str, text: &str) {
    assert!(rt.focus(key), "no field {key}");
    rt.type_text(text);
    scene(rt);
}

#[test]
fn typing_in_a_vault_form_is_use_and_a_lock_with_a_form_open_wipes_it_and_says_so() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    rt.update(|app, _| app.protect.vault.idle_lock = IdleLock::Min5);
    rt.update(|app, _| {
        app.protect.vault.tick(250.0, true, SystemTime::now());
    });
    assert!(rt.state().protect.vault.idle > 200.0);
    typed(
        &mut rt,
        "protect-vault-policy-hosts:input",
        "api.example.com",
    );
    assert_eq!(
        rt.state().protect.vault.idle,
        0.0,
        "typing in a policy field is use"
    );
    assert_eq!(*rt.state().protect.vault.policy.hosts, "api.example.com");

    // The lock fires with a form open: what is typed goes, and the screen says why.
    rt.update(|app, _| {
        app.protect.vault.dialog = Some(Dialog::Add);
        app.protect.vault.add.value = Zeroizing::new(dialog_secret().into());
        app.protect.vault.tick(301.0, true, SystemTime::now());
    });
    let v = &rt.state().protect.vault;
    assert_eq!(v.phase, Phase::Locked);
    assert!(v.add.value.is_empty() && v.policy.hosts.is_empty() && v.dialog.is_none());
    let shown = scene(&mut rt);
    assert!(shown.contains("locked after sitting unused"));
    assert!(!shown.contains(dialog_secret()));
}

fn dialog_secret() -> &'static str {
    "typed-into-a-form-3318"
}

#[test]
fn a_sleep_counts_as_idle_time_and_the_vault_locks_on_wake() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    rt.update(|app, _| app.protect.vault.idle_lock = IdleLock::Min15);
    // The weft clock covers one second (the machine slept; it counts time awake), the wall
    // clock an hour.
    let woke = SystemTime::now() + Duration::from_secs(3600);
    rt.update(|app, _| {
        assert!(app.protect.vault.tick(1.0, true, woke));
    });
    assert_eq!(rt.state().protect.vault.phase, Phase::Locked);
}

#[test]
fn restoring_saves_the_record_under_the_key_the_vault_holds_it_by() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    let key = key_of(&rt, "token");
    rt.update(|app, _| {
        let open = app.protect.vault.open.as_mut().unwrap();
        open.vault.revoke_secret(&key).unwrap();
        open.vault
            .save_record(&key, &app.host.as_ref().unwrap().store)
            .unwrap();
        // Spaces around the parts and a doubled slash: the dialog's key is not the vault's.
        app.protect.vault.add = AddDraft {
            env: " Staging ".into(),
            folder: "api".into(),
            name: "token".into(),
            value: Zeroizing::new("restored-value-1".into()),
        };
        restore_secret(app, "Staging//api/token");
    });
    settle(&mut rt);
    assert_eq!(rt.state().protect.vault.error, None);
    assert!(!second_handle(&rt).get_record(&key).unwrap().revoked);
}

#[test]
fn a_row_that_fails_verification_is_listed_as_unreadable_and_only_deleting_is_offered() {
    let (_t, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    add(&mut rt, "other", "other-value-77");
    let token = key_of(&rt, "token");
    let other = key_of(&rt, "other");
    // Tamper with the stored row of `token`.
    let store = rt.state().host.as_ref().unwrap().store.clone();
    let mut row = store
        .list_vault_secret_rows()
        .unwrap()
        .into_iter()
        .find(|r| r.canonical_key == token)
        .unwrap();
    row.sealed_record_json = "{ broken".into();
    store.upsert_vault_secret_row(&row).unwrap();

    // Another secret can still be edited; the bad row does not block it.
    rt.update(|app, _| {
        app.protect.vault.selected = Some(other.clone());
        app.protect.vault.policy_for = None;
        app.protect.vault.follow_selection();
        app.protect.vault.policy.hosts = Zeroizing::new("ok.example.com".into());
        save_policy(app);
    });
    settle(&mut rt);
    assert_eq!(rt.state().protect.vault.error, None);
    let bad = rt
        .state()
        .protect
        .vault
        .secrets
        .iter()
        .find(|r| r.key == token)
        .unwrap();
    assert!(bad.unreadable);
    assert!(rt.press_key(&format!("protect-vault-row-{token}")));
    let shown = scene(&mut rt);
    assert!(shown.contains("Cannot be read"));
    assert!(shown.contains(&format!("protect-vault-delete-{token}")));
    // Show and copy are disabled for it.
    assert!(!rt.press_key(&format!("protect-vault-reveal-{token}")));
    assert!(!rt.press_key(&format!("protect-vault-copy-{token}")));

    rt.update(|app, _| delete_secret(app, &token));
    settle(&mut rt);
    assert_eq!(rt.state().protect.vault.error, None);
    assert!(
        rt.state()
            .protect
            .vault
            .secrets
            .iter()
            .all(|r| r.key != token)
    );
    assert!(
        store
            .list_vault_secret_rows()
            .unwrap()
            .iter()
            .all(|r| r.canonical_key != token)
    );
}

fn pick(rt: &mut Runtime<App>, tag: &str, path: &std::path::Path) {
    let choice = weft::FileChoice {
        tag: tag.into(),
        kind: weft::PanelKind::Save,
        paths: vec![path.to_path_buf()],
    };
    rt.update(|app, act| crate::panes::on_file_choice(app, act, &choice));
    settle(rt);
    assert_eq!(rt.state().protect.vault.error, None);
}

/// Presses the button that ends the row, then confirms.
fn end_row(rt: &mut Runtime<App>, id: &str) {
    scene(rt);
    assert!(rt.press_key(&format!("protect-vault-end-{id}")));
    scene(rt);
    assert!(rt.press_key("protect-vault-end-primary"));
    settle(rt);
    assert_eq!(rt.state().protect.vault.error, None);
}

#[test]
fn a_secret_is_lent_and_a_certificate_issued_and_both_are_taken_back() {
    let (temp, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);

    scene(&mut rt);
    assert!(rt.press_key("protect-vault-section:1"));
    settle(&mut rt);
    scene(&mut rt);
    assert!(rt.press_key("protect-vault-program-add"));
    rt.update(|app, _| app.protect.vault.draft.name = "runner".into());
    let credentials = temp.path().join("runner.txt");
    pick(&mut rt, lists::PROGRAM_FILE, &credentials);
    let written = std::fs::read_to_string(&credentials).unwrap();
    let id = rt.state().protect.vault.books.programs[0].client_id.clone();
    let secret = written.trim().split_once(':').unwrap().1.to_string();
    assert!(written.starts_with(&id));
    assert!(!scene(&mut rt).contains(&secret));

    assert!(rt.press_key("protect-vault-section:2"));
    settle(&mut rt);
    scene(&mut rt);
    assert!(rt.press_key("protect-vault-lend"));
    scene(&mut rt);
    assert!(rt.press_key("protect-vault-lend-dialog-primary"));
    settle(&mut rt);
    let lease = rt.state().protect.vault.books.leases[0].clone();
    assert_eq!(lease.state(lease.issued_at_ms), protect::LeaseState::Active);
    end_row(&mut rt, &lease.lease_id);
    let lease = rt.state().protect.vault.books.leases[0].clone();
    assert_eq!(
        lease.state(lease.issued_at_ms),
        protect::LeaseState::Revoked
    );
    // Another value under the same name is not what was lent.
    assert!(rt.press_key("protect-vault-lend"));
    scene(&mut rt);
    assert!(rt.press_key("protect-vault-lend-dialog-primary"));
    settle(&mut rt);
    add(&mut rt, "token", "another-value-5521");
    let lease = rt.state().protect.vault.books.leases[0].clone();
    assert_eq!(
        lease.state(lease.issued_at_ms),
        protect::LeaseState::SecretChanged
    );
    scene(&mut rt);

    assert!(rt.press_key("protect-vault-section:3"));
    settle(&mut rt);
    scene(&mut rt);
    assert!(rt.press_key("protect-vault-cert-new"));
    rt.update(|app, _| app.protect.vault.draft.name = "api.test".into());
    pick(&mut rt, lists::CERT_FOLDER, temp.path());
    let serial = rt.state().protect.vault.books.certs[0].serial.clone();
    assert!(temp.path().join(format!("{serial}.key")).is_file());
    end_row(&mut rt, &serial);
    assert_eq!(
        rt.state().protect.vault.books.certs[0].state(0),
        protect::CertState::Revoked
    );
    let crl = temp.path().join("revoked.crl");
    pick(&mut rt, lists::CRL_FILE, &crl);
    assert!(
        std::fs::read_to_string(&crl)
            .unwrap()
            .contains("BEGIN X509 CRL")
    );

    // A new CA issues from now on; the old one's list is still to be had, by choosing it.
    rt.update(|app, _| app.protect.vault.dialog = Some(Dialog::NewCa));
    scene(&mut rt);
    assert!(rt.press_key("protect-vault-ca-new-dialog-primary"));
    settle(&mut rt);
    let cas = rt.state().protect.vault.books.cas.clone();
    assert_eq!(cas.len(), 2);
    assert!(cas[0].current && cas[0].name != cas[1].name);
    let saved_of = |rt: &mut Runtime<App>, authority: usize| {
        let file = temp.path().join(format!("ca-{authority}.crt"));
        rt.update(|app, _| app.protect.vault.draft.authority = authority);
        pick(rt, lists::CA_FILE, &file);
        std::fs::read_to_string(&file).unwrap()
    };
    let old = std::fs::read_to_string(temp.path().join("penta-ca.crt")).unwrap();
    assert_eq!(saved_of(&mut rt, 1), old);
    assert_ne!(saved_of(&mut rt, 0), old);
}

#[test]
fn a_record_that_cannot_be_read_leaves_the_other_list_in_use() {
    const LEASES: &str = "machine identities and leases";
    const CA: &str = "private certificate authority";
    let (temp, mut rt) = window();
    create_vault(&mut rt);
    let store = rt.state().host.as_ref().unwrap().store.clone();
    // As a newer Penta may write it; what was stored is given back.
    let swap = |name: &str, with: &str| {
        let old = store.sealed_document(name).unwrap().unwrap();
        assert!(
            store
                .swap_sealed_document(name, Some(&old), with, 1)
                .unwrap()
        );
        old
    };
    let issue = |rt: &mut Runtime<App>| {
        rt.update(|app, _| {
            app.protect.vault.dialog = Some(Dialog::Certificate);
            app.protect.vault.draft.name = "api.test".into();
        });
        pick(rt, lists::CERT_FOLDER, temp.path());
        assert!(rt.state().protect.vault.dialog.is_none());
    };
    let show = |rt: &mut Runtime<App>, section: usize| {
        scene(rt);
        assert!(rt.press_key(&format!("protect-vault-section:{section}")));
        settle(rt);
        scene(rt).contains("protect-vault-unread")
    };
    rt.update(|app, _| app.protect.vault.draft.name = "runner".into());
    pick(
        &mut rt,
        lists::PROGRAM_FILE,
        &temp.path().join("runner.txt"),
    );

    let leases = swap(LEASES, r#"{"later":1}"#);
    assert!(show(&mut rt, 2));
    assert!(!show(&mut rt, 3));
    // A certificate that was issued does not look as if it was not.
    issue(&mut rt);
    let serial = rt.state().protect.vault.books.certs[0].serial.clone();
    end_row(&mut rt, &serial);
    assert_eq!(
        rt.state().protect.vault.books.certs[0].state(0),
        protect::CertState::Revoked
    );

    swap(LEASES, &leases);
    swap(CA, r#"{"later":1}"#);
    assert!(show(&mut rt, 3));
    assert!(!show(&mut rt, 1));
    let id = rt.state().protect.vault.books.programs[0].client_id.clone();
    end_row(&mut rt, &id);
    let program = &rt.state().protect.vault.books.programs[0];
    assert!(program.revoked_at_ms.is_some());
}

fn temp_pictures(rt: &mut Runtime<App>, lang: &str, name: &str, keys: &[&str]) {
    let dir = std::path::PathBuf::from(std::env::var_os("XP_SHOTS").unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let mut opts = weft::script::Options::new("xp", &dir);
    opts.pictures = true;
    for (w, h, dark) in [(1280, 800, lang == "en"), (480, 820, lang == "vi")] {
        let (on, theme) = if dark { ("on", "dark") } else { ("off", "light") };
        let s = format!(
            "locale {lang}\nsize {w} {h}\ndark {on}\ntick 300\nsettle\nshot {}\n",
            dir.join(format!("{lang}-{name}-{w}-{theme}.png")).display()
        );
        if let Err(e) = weft::script::run(rt, &s, &opts) {
            panic!("{e}");
        }
        for key in keys {
            if let Some(r) = rt.rect_of(key) {
                println!("RECT {lang} {name} {w} {key} x={} y={} w={} h={}", r.x, r.y, r.w, r.h);
            } else {
                println!("RECT {lang} {name} {w} {key} none");
            }
        }
    }
}

#[test]
fn temp_new_screens() {
    let lang = std::env::var("XP_LANG").unwrap();
    let (temp, mut rt) = window();
    create_vault(&mut rt);
    add(&mut rt, "token", VALUE);
    add(&mut rt, "payments-service-webhook-signing-key", VALUE);
    for (i, name) in ["runner", "nightly-regression-runner-of-the-release-team"]
        .iter()
        .enumerate()
    {
        rt.update(|app, _| {
            app.protect.vault.section = lists::Section::Programs;
            app.protect.vault.dialog = Some(Dialog::Program);
            app.protect.vault.draft.name = (*name).into();
        });
        pick(&mut rt, lists::PROGRAM_FILE, &temp.path().join(format!("p{i}.txt")));
    }
    let lend = |rt: &mut Runtime<App>| {
        rt.update(|app, _| {
            app.protect.vault.section = lists::Section::Leases;
            app.protect.vault.dialog = Some(Dialog::Lend);
        });
        scene(rt);
        assert!(rt.press_key("protect-vault-lend-dialog-primary"));
        settle(rt);
        assert_eq!(rt.state().protect.vault.error, None);
    };
    // Ended by another value, twice, then one that runs; which secret is first is the list's.
    lend(&mut rt);
    lend(&mut rt);
    let key = rt.state().protect.vault.books.leases[0].secret_key.clone();
    let name = key.rsplit('/').next().unwrap().to_string();
    add(&mut rt, &name, "another-value-5521");
    lend(&mut rt);
    let issue = |rt: &mut Runtime<App>, name: &str, folder: &str| {
        let dir = temp.path().join(folder);
        std::fs::create_dir_all(&dir).unwrap();
        rt.update(|app, _| {
            app.protect.vault.section = lists::Section::Certificates;
            app.protect.vault.dialog = Some(Dialog::Certificate);
            app.protect.vault.draft.name = name.into();
        });
        pick(rt, lists::CERT_FOLDER, &dir);
    };
    issue(&mut rt, "old.test", "a");
    issue(&mut rt, "a-long-service-name.internal.example.com", "a");
    let quiet = |rt: &mut Runtime<App>, section, dialog| {
        rt.update(|app, _| {
            app.protect.vault.section = section;
            app.protect.vault.dialog = dialog;
            app.toasts = Default::default();
        });
    };
    use lists::Section::{Certificates, Leases, Secrets};
    quiet(&mut rt, Certificates, Some(Dialog::NewCa));
    let d = "protect-vault-ca-new-dialog";
    temp_pictures(&mut rt, &lang, "1-new-ca", &[
        d, &format!("{d}-list"), &format!("{d}-actions"), &format!("{d}-dismiss"), &format!("{d}-primary"),
    ]);
    std::fs::write(
        std::path::PathBuf::from(std::env::var_os("XP_SHOTS").unwrap()).join(format!("tree-{lang}.txt")),
        rt.tree().to_string(),
    )
    .unwrap();
    quiet(&mut rt, Certificates, Some(Dialog::NewCa));
    scene(&mut rt);
    assert!(rt.press_key(&format!("{d}-primary")));
    settle(&mut rt);
    issue(&mut rt, "api.test", "b");
    quiet(&mut rt, Certificates, None);
    temp_pictures(&mut rt, &lang, "2-certs", &["protect-vault-certs-list", "protect-vault-certs-strip"]);
    quiet(&mut rt, Certificates, Some(Dialog::CaFile { crl: true }));
    let c = "protect-vault-ca-file";
    let keys = [
        c.to_string(), format!("{c}-actions"), format!("{c}-dismiss"), format!("{c}-primary"),
        "protect-vault-ca-of-field".into(), "protect-vault-ca-of".into(),
    ];
    temp_pictures(&mut rt, &lang, "3-crl", &keys.each_ref().map(String::as_str));
    scene(&mut rt);
    rt.press_key("protect-vault-ca-of");
    temp_pictures(&mut rt, &lang, "3-crl-open", &["protect-vault-ca-of", "protect-vault-ca-of-list"]);
    quiet(&mut rt, Leases, None);
    temp_pictures(&mut rt, &lang, "4-leases", &["protect-vault-leases-list"]);
    rt.update(|app, _| app.protect.vault.draft = lists::Draft::default());
    quiet(&mut rt, Leases, Some(Dialog::Lend));
    let l = "protect-vault-lend-dialog";
    let keys = [
        l.to_string(), format!("{l}-actions"), format!("{l}-dismiss"), format!("{l}-primary"),
        "protect-vault-lend-to-field".into(), "protect-vault-lend-to".into(),
        "protect-vault-lend-secret-field".into(), "protect-vault-lend-secret".into(),
        "protect-vault-lend-time-field".into(), "protect-vault-lend-time".into(),
    ];
    temp_pictures(&mut rt, &lang, "5-lend", &keys.each_ref().map(String::as_str));
    rt.update(|app, _| app.protect.vault.error = Some(app.text("protect.vault.err.newer_leases").to_string()));
    temp_pictures(&mut rt, &lang, "5-lend-error", &keys.each_ref().map(String::as_str));
    rt.update(|app, _| app.protect.vault.error = None);
    quiet(&mut rt, Certificates, Some(Dialog::Certificate));
    temp_pictures(&mut rt, &lang, "5-cert", &[
        "protect-vault-cert", "protect-vault-cert-actions", "protect-vault-cert-for", "protect-vault-cert-name",
    ]);
    quiet(&mut rt, Leases, Some(Dialog::Program));
    temp_pictures(&mut rt, &lang, "5-program", &["protect-vault-program", "protect-vault-program-name", "protect-vault-program-actions"]);
    let x = "protect-vault-delete";
    let keys = [x.to_string(), format!("{x}-actions"), format!("{x}-dismiss"), format!("{x}-primary")];
    quiet(&mut rt, Secrets, Some(Dialog::Delete(key.clone())));
    temp_pictures(&mut rt, &lang, "6-delete-lent", &keys.each_ref().map(String::as_str));

    let store = rt.state().host.as_ref().unwrap().store.clone();
    let doc = "machine identities and leases";
    let old = store.sealed_document(doc).unwrap().unwrap();
    assert!(store.swap_sealed_document(doc, Some(&old), r#"{"later":1}"#, 1).unwrap());
    quiet(&mut rt, Secrets, None);
    let wide = |rt: &mut Runtime<App>| {
        let opts = weft::script::Options::new("xp", &temp.path().join("none"));
        if let Err(e) = weft::script::run(rt, "size 1280 800\nsettle\n", &opts) {
            panic!("{e}");
        }
        scene(rt);
    };
    wide(&mut rt);
    assert!(rt.press_key("protect-vault-section:2"));
    settle(&mut rt);
    temp_pictures(&mut rt, &lang, "7-unread-leases", &["protect-vault-unread"]);
    wide(&mut rt);
    assert!(rt.press_key("protect-vault-section:3"));
    settle(&mut rt);
    temp_pictures(&mut rt, &lang, "7-read-certs", &["protect-vault-certs-list"]);
    quiet(&mut rt, Secrets, Some(Dialog::Delete(key)));
    temp_pictures(&mut rt, &lang, "8-delete-unknown", &keys.each_ref().map(String::as_str));
    // As after unlocking: the secrets say that a list beside them does not read.
    rt.update(|app, _| {
        let why = app.protect.vault.books.unread().map(|e| e.say(app));
        app.protect.vault.dialog = None;
        app.protect.vault.error = why;
    });
    temp_pictures(&mut rt, &lang, "9-secrets-banner", &[]);
}
