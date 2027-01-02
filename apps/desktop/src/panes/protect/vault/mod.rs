//! The Vault section: the workspace's secret vault (`protect::SecretVault`), the same
//! one `penta vault` works on. Its master key is sealed in `.penta-vault.key.enc` in the
//! workspace's data folder under a passphrase, its sealed records are the workspace store's
//! `vault_secrets` rows.
//!
//! The vault is in one of five states ([`Phase`]). Only an unlocked vault holds anything
//! decrypted. A secret's value is read only when it is shown or copied and is dropped,
//! zeroized, when it is hidden, when its time runs out, when the Vault tab or the pane is left,
//! when the vault is locked (by hand or after the idle time) and when the secret is deleted.
//! The clock that does this is the app's, not the pane's ([`clock`]): it runs whichever pane is
//! in front, only while a vault is unlocked, so an unused vault locks itself and a value shown
//! is dropped within a quarter of a second of leaving, with the pane off the screen.
//! Nothing in the scene, a tooltip, an accessibility label, a toast or the audit log ever
//! carries it while it is hidden. What is typed (passphrases, the value in the Add dialog) is
//! kept in `Zeroizing` and wiped when the vault is locked, the dialog closes or the workspace
//! changes.
//!
//! Every step that touches the key file or the store runs off the UI thread (`work`), one at
//! a time (`State::busy`), and the screen changes only after the step has succeeded: what is
//! shown is what is stored.

mod import;
mod io;
mod lists;
mod view;

use std::time::SystemTime;

use protect::keychain::KdfCost;
use protect::keychain::KdfUpgrade;
use protect::{
    AccessBundle, AuditDecision, AuditWrite, ProtectionAuditLog, SecretMetadataSummary, SecretVault,
};
use weft::kit::Tone;
use weft::{Act, El, el};
use zeroize::Zeroizing;

use crate::App;
use crate::panes::Pane;
use io::{Failure, Mode, Target};

pub(super) use lists::{header_tools, on_file_choice};
pub(super) use view::{dialogs, view};

/// The shortest passphrase a new vault takes.
pub(super) const MIN_PASSPHRASE: usize = 12;
/// How long a shown value stays shown, in seconds.
pub(super) const REVEAL_SECS: f32 = 20.0;
/// The clock's step while a value is shown, and while only the idle time runs, in seconds.
const SHOWN_STEP: f32 = 0.25;
const IDLE_STEP: f32 = 1.0;
/// The workspace setting that holds the idle time.
const IDLE_KV: &str = "protect_vault_idle_lock";
/// Who the vault's audit log names for what is done here.
const ACTOR: &str = "desktop";

/// Where the vault is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    /// Not looked at yet.
    Checking,
    /// No key file and no secret: nothing has been created.
    Missing,
    /// The key file is there; the passphrase has not opened it.
    Locked,
    Unlocked,
    /// The key file or the stored secrets cannot be read.
    Unreadable,
}

/// How long an open vault may sit unused before it locks itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IdleLock {
    Min5,
    Min15,
    Min60,
    Never,
}

impl IdleLock {
    pub(super) const ALL: [Self; 4] = [Self::Min5, Self::Min15, Self::Min60, Self::Never];

    pub(super) fn label_key(self) -> &'static str {
        match self {
            Self::Min5 => "protect.vault.idle.5",
            Self::Min15 => "protect.vault.idle.15",
            Self::Min60 => "protect.vault.idle.60",
            Self::Never => "protect.vault.idle.never",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Min5 => "5",
            Self::Min15 => "15",
            Self::Min60 => "60",
            Self::Never => "never",
        }
    }

    /// The saved setting; anything else is not a setting and reads as the default.
    fn from_key(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.key() == raw.trim())
    }

    fn seconds(self) -> Option<f32> {
        match self {
            Self::Min5 => Some(300.0),
            Self::Min15 => Some(900.0),
            Self::Min60 => Some(3600.0),
            Self::Never => None,
        }
    }
}

/// A secret's row in the list: what the vault says about it without its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SecretRow {
    pub key: String,
    pub env: String,
    pub name: String,
    pub uses: u64,
    /// When the newest version was sealed.
    pub changed_ms: i64,
    pub revoked: bool,
    /// The stored row fails verification under this vault's key: it cannot be shown, used or
    /// edited, only deleted.
    pub unreadable: bool,
    pub policy: PolicyDraft,
}

/// The access policy of a secret as the settings rows edit it: lists as one line each.
#[derive(Debug, Clone, Default)]
pub(super) struct PolicyDraft {
    pub hosts: Zeroizing<String>,
    pub methods: Zeroizing<String>,
    pub paths: Zeroizing<String>,
    pub tools: Zeroizing<String>,
    pub max_uses: Zeroizing<String>,
}

impl PartialEq for PolicyDraft {
    fn eq(&self, o: &Self) -> bool {
        *self.hosts == *o.hosts
            && *self.methods == *o.methods
            && *self.paths == *o.paths
            && *self.tools == *o.tools
            && *self.max_uses == *o.max_uses
    }
}

impl Eq for PolicyDraft {}

/// A value that is shown, and the seconds it has left.
pub(super) struct Shown {
    pub key: String,
    pub value: Zeroizing<String>,
    pub left: f32,
}

/// The form of the "Add secret" dialog.
#[derive(Default)]
pub(super) struct AddDraft {
    pub env: String,
    pub folder: String,
    pub name: String,
    pub value: Zeroizing<String>,
}

/// The dialog open over the section.
pub(super) enum Dialog {
    Add,
    Delete(String),
    /// The key typed in Add belongs to a revoked secret: it is brought back only by choice.
    Restore(String),
    Import,
    /// A new program (machine identity).
    Program,
    Lend,
    Certificate,
    /// Which of several CAs a revocation list, or else a CA certificate, is saved of.
    CaFile {
        crl: bool,
    },
    NewCa,
    End(lists::Ending),
}

/// What an unlocked vault holds.
struct Open {
    vault: SecretVault,
    /// The master key, for reading the store again before each change.
    key: Zeroizing<[u8; 32]>,
}

pub(super) struct State {
    pub phase: Phase,
    /// Why the vault is unreadable, or the last thing that did not work.
    pub error: Option<String>,
    /// A line said once after something changed on its own, such as a key file upgrade.
    pub notice: Option<String>,
    /// The vault locked itself after sitting unused.
    pub idle_locked: bool,
    /// A step is running off the UI thread; another waits for it.
    pub busy: bool,
    pub passphrase: Zeroizing<String>,
    pub repeat: Zeroizing<String>,
    pub secrets: Vec<SecretRow>,
    pub selected: Option<String>,
    pub shown: Option<Shown>,
    pub dialog: Option<Dialog>,
    pub add: AddDraft,
    /// Which list is shown.
    section: lists::Section,
    books: lists::Books,
    draft: lists::Draft,
    import: import::State,
    /// The policy rows' draft, for the secret `policy_for`.
    pub policy: PolicyDraft,
    pub policy_for: Option<String>,
    pub idle_lock: IdleLock,
    /// The cost of one passphrase guess against the key file.
    pub kdf_cost: KdfCost,
    /// The idle-lock menu is open.
    pub open_menu: bool,
    /// Seconds since the vault was last used.
    idle: f32,
    /// When it was last used by the wall clock. A sleeping machine does not run the weft clock
    /// (`Act::elapsed` is monotonic time awake), so this is what counts the sleep as idle time.
    used: SystemTime,
    open: Option<Open>,
    audit: ProtectionAuditLog,
    /// Entries of `audit` that the workspace does not hold yet ([`write_audit`]).
    unwritten: Vec<AuditWrite>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            phase: Phase::Checking,
            error: None,
            notice: None,
            idle_locked: false,
            busy: false,
            passphrase: Zeroizing::default(),
            repeat: Zeroizing::default(),
            secrets: Vec::new(),
            selected: None,
            shown: None,
            dialog: None,
            add: AddDraft::default(),
            section: lists::Section::default(),
            books: lists::Books::default(),
            draft: lists::Draft::default(),
            import: import::State::default(),
            policy: PolicyDraft::default(),
            policy_for: None,
            idle_lock: IdleLock::Min15,
            kdf_cost: KdfCost::DEFAULT,
            open_menu: false,
            idle: 0.0,
            used: SystemTime::now(),
            open: None,
            audit: ProtectionAuditLog::new(),
            unwritten: Vec::new(),
        }
    }
}

impl State {
    /// The vault's audit log: what was done to it in this session, never a value.
    #[cfg(test)]
    pub(super) fn audit(&self) -> &ProtectionAuditLog {
        &self.audit
    }

    fn row(&self, key: &str) -> Option<&SecretRow> {
        self.secrets.iter().find(|r| r.key == key)
    }

    /// The chosen secret, if it is still in the list.
    pub(super) fn chosen(&self) -> Option<&SecretRow> {
        self.selected.as_deref().and_then(|k| self.row(k))
    }

    /// Whether `key`'s value is shown now.
    pub(super) fn is_shown(&self, key: &str) -> bool {
        self.shown_value(key).is_some()
    }

    /// The shown value of `key`.
    pub(super) fn shown_value(&self, key: &str) -> Option<&str> {
        self.shown
            .as_ref()
            .filter(|s| s.key == key)
            .map(|s| s.value.as_str())
    }

    /// Hides the shown value: it is zeroized as it drops.
    pub(super) fn hide(&mut self) {
        self.shown = None;
    }

    /// The vault was used: it is not idle.
    pub(super) fn touch(&mut self) {
        self.idle = 0.0;
        self.used = SystemTime::now();
    }

    /// Whether the app needs the vault's clock: a value shown, or a vault that can lock itself.
    pub(super) fn needs_clock(&self) -> bool {
        self.phase == Phase::Unlocked
    }

    /// Lets `seconds` go by, with the Vault tab `on_screen` or not. Off the screen nothing
    /// stays shown. Whether what the screen shows changed.
    pub(super) fn tick(&mut self, seconds: f32, on_screen: bool, now: SystemTime) -> bool {
        let mut changed = false;
        if !on_screen {
            changed |= self.shown.take().is_some();
        }
        if let Some(shown) = self.shown.as_mut() {
            shown.left -= seconds;
            if shown.left <= 0.0 {
                self.shown = None;
                changed = true;
            }
        }
        if self.phase == Phase::Unlocked {
            changed |= self
                .books
                .tick(u64::try_from(crate::host::now_ms()).unwrap_or(0));
            self.idle += seconds;
            // The longer of the two counts: awake time, and wall time (which includes sleep).
            let by_wall = now
                .duration_since(self.used)
                .map_or(0.0, |d| d.as_secs_f32());
            if self
                .idle_lock
                .seconds()
                .is_some_and(|limit| self.idle.max(by_wall) >= limit)
            {
                self.lock_now("the vault was idle");
                self.idle_locked = true;
                changed = true;
            }
        }
        changed
    }

    /// Takes everything decrypted away and forgets what was typed.
    pub(super) fn forget(&mut self) {
        self.shown = None;
        self.open = None;
        self.passphrase = Zeroizing::default();
        self.repeat = Zeroizing::default();
        self.add = AddDraft::default();
        self.books = lists::Books::default();
        self.draft = lists::Draft::default();
        self.import = import::State::default();
        self.policy = PolicyDraft::default();
        self.dialog = None;
        self.secrets.clear();
        self.selected = None;
        self.policy_for = None;
        self.idle = 0.0;
        self.notice = None;
        self.idle_locked = false;
    }

    /// Logs what the person did; [`write_audit`] then writes it to the workspace.
    fn note(&mut self, action: &str, resource: &str, why: &str) {
        let entry = self
            .audit
            .note(ACTOR, action, resource, AuditDecision::Allowed, why);
        self.unwritten.push(entry);
    }

    /// Locks an open vault.
    fn lock_now(&mut self, why: &str) {
        if self.phase != Phase::Unlocked {
            return;
        }
        self.note("vault_lock", "vault", why);
        self.forget();
        self.phase = Phase::Locked;
        self.error = None;
    }

    /// The chosen secret changed: the policy rows show its policy.
    pub(super) fn follow_selection(&mut self) {
        if self.policy_for == self.selected {
            return;
        }
        self.policy_for = self.selected.clone();
        self.policy = self.chosen().map(|r| r.policy.clone()).unwrap_or_default();
    }
}

/// The rows of the list: the readable secrets, then the stored rows that fail verification
/// under this vault's key (`bad`), which can only be deleted.
fn rows_of(vault: &SecretVault, bad: &[String]) -> Vec<SecretRow> {
    let mut rows: Vec<SecretRow> = vault
        .list_metadata(None)
        .into_iter()
        .map(|m| row_of(vault, m))
        .collect();
    rows.extend(bad.iter().map(|key| unreadable_row(key)));
    rows
}

fn unreadable_row(key: &str) -> SecretRow {
    let mut parts = key.splitn(2, '/');
    let env = parts.next().unwrap_or_default().to_string();
    let name = parts.next().unwrap_or(key).to_string();
    SecretRow {
        key: key.to_string(),
        env,
        name,
        uses: 0,
        changed_ms: 0,
        revoked: false,
        unreadable: true,
        policy: PolicyDraft::default(),
    }
}

fn row_of(vault: &SecretVault, m: SecretMetadataSummary) -> SecretRow {
    let record = vault.get_record(&m.canonical_key);
    let changed_ms = record
        .and_then(|r| r.versions.iter().map(|v| v.created_at_ms).max())
        .and_then(|ms| i64::try_from(ms).ok())
        .unwrap_or(0);
    let bundle = record.map(|r| &r.bundle);
    let list =
        |v: Option<&Vec<String>>| Zeroizing::new(v.map(|v| v.join(", ")).unwrap_or_default());
    SecretRow {
        key: m.canonical_key,
        env: m.env,
        name: if m.folder.is_empty() {
            m.name
        } else {
            format!("{}/{}", m.folder, m.name)
        },
        uses: m.use_count,
        changed_ms,
        revoked: m.revoked,
        unreadable: false,
        policy: PolicyDraft {
            hosts: list(bundle.map(|b| &b.allowed_hosts)),
            methods: list(bundle.map(|b| &b.allowed_methods)),
            paths: list(bundle.map(|b| &b.allowed_path_prefixes)),
            tools: list(bundle.map(|b| &b.allowed_mcp_tools)),
            max_uses: Zeroizing::new(
                bundle
                    .and_then(|b| b.max_uses)
                    .map(|n| n.to_string())
                    .unwrap_or_default(),
            ),
        },
    }
}

/// Where the vault's files are, and that no other step is running. Marks the vault busy.
fn begin(app: &mut App) -> Option<Target> {
    if app.protect.vault.busy {
        app.protect.vault.notice = Some(app.text("protect.vault.err.busy"));
        return None;
    }
    let host = app.host.as_ref()?;
    let cost = app.protect.vault.kdf_cost;
    let target = Target {
        cost,
        workspace_dir: host.workspace_dir.clone(),
        store: host.store.clone(),
    };
    let v = &mut app.protect.vault;
    v.busy = true;
    v.error = None;
    v.notice = None;
    v.idle_locked = false;
    v.touch();
    Some(target)
}

/// Runs `step` off the UI thread; `ok` runs on it when the step worked. A failed step leaves
/// the screen as it was and says why.
fn work<T: Send + 'static>(
    app: &mut App,
    step: impl FnOnce() -> Result<T, Failure> + Send + 'static,
    ok: impl FnOnce(&mut App, T) + Send + 'static,
) {
    app.spawn(
        async move {
            tokio::task::spawn_blocking(step)
                .await
                .unwrap_or_else(|_| Err(Failure::Said("protect.vault.err.interrupted")))
        },
        move |app, _, result| {
            app.protect.vault.busy = false;
            say_lost(app);
            match result {
                Ok(v) => ok(app, v),
                Err(e) => {
                    app.protect.vault.error = Some(ui::text::sanitize_display(e.say(app)));
                }
            }
        },
    );
}

/// Looks at the vault without opening it: nothing, a key file, or something broken.
pub(super) fn check(app: &mut App) {
    if app.protect.vault.busy {
        // A step is running: it ends on its own screen; looking again waits for it.
        return;
    }
    app.protect.vault.hide();
    app.protect.vault.open = None;
    app.protect.vault.secrets.clear();
    let Some(target) = begin(app) else {
        return;
    };
    app.protect.vault.phase = Phase::Checking;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || io::probe(&target))
                .await
                .unwrap_or(Err(Failure::Said("protect.vault.err.check_interrupted")))
        },
        |app, _, result| {
            let result = result.map_err(|e| ui::text::sanitize_display(e.say(app)));
            let v = &mut app.protect.vault;
            v.busy = false;
            match result {
                Ok(phase) => v.phase = phase,
                Err(e) => {
                    v.phase = Phase::Unreadable;
                    v.error = Some(e);
                }
            }
        },
    );
}

/// The catalog key that says what a passphrase of this length is worth.
pub(super) fn strength_hint(passphrase: &str) -> &'static str {
    let n = passphrase.chars().count();
    if n < MIN_PASSPHRASE {
        "protect.vault.hint.short"
    } else if n < 16 {
        "protect.vault.hint.ok"
    } else {
        "protect.vault.hint.good"
    }
}

/// Creates the vault with the passphrase typed: a new key sealed in the key file, no secrets.
pub(super) fn create(app: &mut App) {
    let v = &mut app.protect.vault;
    if v.phase != Phase::Missing || v.busy {
        return;
    }
    if v.passphrase.chars().count() < MIN_PASSPHRASE {
        app.protect.vault.error =
            Some(app.format("protect.vault.err.short", &[("count", &MIN_PASSPHRASE)]));
        return;
    }
    if *v.passphrase != *v.repeat {
        app.protect.vault.error = Some(app.text("protect.vault.err.mismatch"));
        return;
    }
    open_with_passphrase(app, Mode::Create);
}

/// Opens the vault with the passphrase typed.
pub(super) fn unlock(app: &mut App) {
    if app.protect.vault.phase != Phase::Locked {
        return;
    }
    open_with_passphrase(app, Mode::Open);
}

fn open_with_passphrase(app: &mut App, mode: Mode) {
    let Some(target) = begin(app) else {
        return;
    };
    let v = &mut app.protect.vault;
    let passphrase = std::mem::take(&mut v.passphrase);
    v.repeat = Zeroizing::default();
    let audit = v.audit.clone();
    work(
        app,
        move || io::open(&target, passphrase, mode, audit),
        move |app, opened| {
            let notice = match &opened.upgrade {
                KdfUpgrade::NotNeeded => None,
                KdfUpgrade::Upgraded => Some(app.text("protect.vault.upgraded")),
                KdfUpgrade::Failed(why) => {
                    Some(app.format("protect.vault.upgrade_failed", &[("error", why)]))
                }
            };
            // The secrets open all the same when a list beside them does not; that list says why
            // itself when it is the one shown.
            let error = opened
                .books
                .unread()
                .filter(|_| app.protect.vault.section == lists::Section::Secrets)
                .map(|e| ui::text::sanitize_display(e.say(app)));
            let v = &mut app.protect.vault;
            let action = match mode {
                Mode::Create => "vault_create",
                Mode::Open => "vault_unlock",
            };
            v.note(action, "vault", "opened with the workspace key file");
            v.secrets = rows_of(&opened.vault, &opened.bad);
            v.open = Some(Open {
                vault: opened.vault,
                key: opened.key,
            });
            v.phase = Phase::Unlocked;
            v.books = opened.books;
            v.error = error;
            v.notice = notice;
            v.selected = v.secrets.first().map(|r| r.key.clone());
            v.policy_for = None;
            v.follow_selection();
            write_audit(app);
        },
    );
}

/// The app-wide clock of an unlocked vault, for the shell to put in its view: it ticks whatever
/// pane is in front, so the idle lock runs and a shown value is dropped as soon as the Vault
/// tab is off the screen. A locked vault has no clock, so an idle window draws nothing.
pub(in crate::panes) fn clock(app: &App) -> Option<El<App>> {
    let v = &app.protect.vault;
    if !v.needs_clock() {
        return None;
    }
    let step = if v.shown.is_some() {
        SHOWN_STEP
    } else {
        IDLE_STEP
    };
    Some(
        el().key(format!("protect-vault-clock-{step}"))
            .on_interval_with(step, |s: &mut App, a: &mut Act| {
                let on_screen = on_screen(s);
                let changed = s
                    .protect
                    .vault
                    .tick(a.elapsed(), on_screen, SystemTime::now());
                write_audit(s);
                if !changed {
                    a.view_unchanged();
                }
            }),
    )
}

/// Whether the Vault tab is in front: the Protect pane in the active tab, on its Vault tab.
fn on_screen(app: &App) -> bool {
    app.protect.tab == super::ProtectTab::Vault
        && app
            .shell
            .active_tab()
            .is_some_and(|t| t.root.contains(Pane::Protect.into()))
}

/// Reads the idle time saved for this workspace; a missing or unknown value is the default. The
/// vault's audit log is this workspace's from here on.
pub(super) fn load_settings(app: &mut App) {
    if let Some(host) = app.host.as_ref() {
        app.protect.vault.audit = ProtectionAuditLog::kept_in(host.store.clone());
    }
    let saved = app
        .host
        .as_ref()
        .and_then(|h| h.store.get_kv(IDLE_KV).ok().flatten());
    app.protect.vault.idle_lock = saved
        .as_deref()
        .and_then(IdleLock::from_key)
        .unwrap_or(IdleLock::Min15);
}

/// Sets and saves how long an unused vault stays open.
pub(super) fn set_idle_lock(app: &mut App, lock: IdleLock) {
    app.protect.vault.idle_lock = lock;
    app.protect.vault.touch();
    let Some(host) = app.host.as_ref() else {
        return;
    };
    if let Err(e) = host
        .store
        .set_kv(IDLE_KV, lock.key(), crate::host::now_ms())
    {
        app.toast(
            Tone::Danger,
            app.format("protect.vault.idle_save_failed", &[("error", &e)]),
        );
    }
}

/// Locks the vault: everything decrypted is dropped.
pub(super) fn lock(app: &mut App) {
    app.protect.vault.lock_now("locked");
    write_audit(app);
}

/// Writes the entries the log holds only in memory to the workspace, off the UI thread.
fn write_audit(app: &mut App) {
    let unwritten = std::mem::take(&mut app.protect.vault.unwritten);
    if unwritten.is_empty() {
        return;
    }
    let audit = app.protect.vault.audit.clone();
    app.spawn(
        async move {
            let _ = tokio::task::spawn_blocking(move || {
                for entry in unwritten {
                    entry.write();
                }
                audit.write_left_out();
            })
            .await;
        },
        |app, _, ()| say_lost(app),
    );
}

fn say_lost(app: &mut App) {
    if app.protect.vault.audit.take_lost() {
        app.toast(Tone::Danger, app.text("protect.vault.audit_lost"));
    }
}

/// The Vault tab or the pane was left: nothing stays shown.
pub(super) fn leave(app: &mut App) {
    app.protect.vault.hide();
}

/// The step wrote the store and the new vault is what is stored: the screen follows it. `books`
/// are the lists as the change left them; whether it ended a lease.
fn adopt(
    app: &mut App,
    vault: SecretVault,
    bad: Vec<String>,
    books: Option<lists::Books>,
    select: Option<String>,
) -> bool {
    let v = &mut app.protect.vault;
    if v.phase != Phase::Unlocked {
        // Locked while the step ran: the vault it made is dropped, not put back.
        return false;
    }
    v.secrets = rows_of(&vault, &bad);
    let key = v.open.as_ref().map(|o| o.key.clone());
    let Some(key) = key else {
        return false;
    };
    v.open = Some(Open { vault, key });
    let ended = books.is_some_and(|books| {
        let before = std::mem::replace(&mut v.books, books);
        before.leases_unread.is_none() && v.books.changed_secrets() > before.changed_secrets()
    });
    if let Some(key) = select {
        v.selected = Some(key);
    }
    if v.selected.as_deref().is_none_or(|k| v.row(k).is_none()) {
        v.selected = v.secrets.first().map(|r| r.key.clone());
    }
    v.policy_for = None;
    v.follow_selection();
    ended
}

/// `words`, with one on the leases that the change `ended`.
fn with_ended(app: &App, words: String, ended: bool) -> String {
    if ended {
        format!("{words} {}", app.text("protect.vault.leases_ended"))
    } else {
        words
    }
}

/// Seals the secret the Add dialog holds (a new one, or a new version of one that is there).
pub(super) fn add_secret(app: &mut App) {
    let v = &app.protect.vault;
    let (env, folder, name) = (
        v.add.env.trim().to_string(),
        v.add.folder.trim().to_string(),
        v.add.name.trim().to_string(),
    );
    if name.is_empty() || v.add.value.is_empty() {
        app.protect.vault.error = Some(app.text("protect.vault.err.name_value"));
        return;
    }
    let env = if env.is_empty() {
        "engagement".to_string()
    } else {
        env
    };
    let key = format!("{env}/{folder}/{name}").replace("//", "/");
    let Some(open) = v.open.as_ref() else {
        app.protect.vault.error = Some(app.text("protect.vault.err.locked"));
        return;
    };
    // A revoked secret is brought back by choice, never as a side effect of adding.
    if open.vault.get_record(&key).is_some_and(|r| r.revoked) {
        app.protect.vault.dialog = Some(Dialog::Restore(key));
        return;
    }
    let master = open.key.clone();
    // A copy for the step: the draft stays in the dialog until the secret is stored.
    let value = Zeroizing::new(app.protect.vault.add.value.to_string());
    let audit = app.protect.vault.audit.clone();
    let Some(target) = begin(app) else {
        return;
    };
    work(
        app,
        move || {
            // The store is read again: what was changed elsewhere meanwhile stands.
            let (mut vault, bad) = io::fresh(&target, &master, &audit)?;
            if vault.get_record(&key).is_some_and(|r| r.revoked) {
                return Ok(Err(key));
            }
            let bundle = vault
                .get_record(&key)
                .map_or_else(AccessBundle::deny_all, |r| r.bundle.clone());
            // A new secret starts with no policy: nothing may use it until a policy allows it.
            let summary = vault.put_secret_with_audit(
                &env,
                &folder,
                &name,
                &value,
                bundle,
                Some((ACTOR, &audit)),
            )?;
            io::save_record(&target, &vault, &summary.canonical_key, &audit)?;
            let books = Some(io::books(&target, &vault, &audit));
            Ok(Ok((vault, bad, books, summary.canonical_key)))
        },
        |app, stored| match stored {
            Ok((vault, bad, books, key)) => {
                app.protect.vault.add = AddDraft::default();
                app.protect.vault.dialog = None;
                app.protect.vault.hide();
                let ended = adopt(app, vault, bad, books, Some(key));
                let words = with_ended(app, app.text("protect.vault.saved"), ended);
                app.toast(Tone::Success, words);
            }
            Err(key) => app.protect.vault.dialog = Some(Dialog::Restore(key)),
        },
    );
}

/// Reads the value of `key` for the one moment it is shown or copied.
fn unseal(app: &App, key: &str) -> Result<Zeroizing<String>, String> {
    let open = app
        .protect
        .vault
        .open
        .as_ref()
        .ok_or_else(|| app.text("protect.vault.err.locked"))?;
    open.vault.unseal_active(key).map_err(|e| io::say(app, &e))
}

/// Shows the value of `key`, hiding any other, until its time runs out (`State::tick`).
pub(super) fn reveal(app: &mut App, key: &str) {
    match unseal(app, key) {
        Ok(value) => {
            let v = &mut app.protect.vault;
            v.touch();
            v.note("vault_reveal", key, "showed the value");
            v.shown = Some(Shown {
                key: key.to_string(),
                value,
                left: REVEAL_SECS,
            });
            write_audit(app);
        }
        Err(e) => app.toast(
            Tone::Danger,
            app.format("protect.vault.read_failed", &[("error", &e)]),
        ),
    }
}

/// Copies the value of `key`. The toast names the secret, never the value.
///
/// The value stays on the clipboard until something else is copied: Weft's `Act` can write the
/// clipboard (`Act::copy`) but has no call to read it or its change count from an action, so
/// the app cannot tell whether it still holds the value, and clearing it blindly would erase
/// something the person copied since.
pub(super) fn copy(app: &mut App, act: &mut Act, key: &str) {
    match unseal(app, key) {
        Ok(value) => {
            act.copy(value.to_string());
            let v = &mut app.protect.vault;
            v.touch();
            v.note("vault_copy", key, "copied the value");
            let name = v
                .row(key)
                .map_or_else(|| key.to_string(), |r| r.name.clone());
            let words = app.format("protect.vault.copied", &[("name", &name)]);
            app.toast(Tone::Success, words);
            write_audit(app);
        }
        Err(e) => app.toast(
            Tone::Danger,
            app.format("protect.vault.read_failed", &[("error", &e)]),
        ),
    }
}

/// Writes the policy the rows hold for the chosen secret.
pub(super) fn save_policy(app: &mut App) {
    let Some(key) = app.protect.vault.selected.clone() else {
        return;
    };
    let d = app.protect.vault.policy.clone();
    let list = |s: &str| -> Vec<String> {
        s.split([',', '\n'])
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect()
    };
    let max_uses = match d.max_uses.trim() {
        "" => None,
        n => match n.parse::<u64>() {
            Ok(n) => Some(n),
            Err(_) => {
                app.protect.vault.error = Some(app.text("protect.vault.err.max_uses"));
                return;
            }
        },
    };
    let Some(open) = app.protect.vault.open.as_ref() else {
        app.protect.vault.error = Some(app.text("protect.vault.err.locked"));
        return;
    };
    let master = open.key.clone();
    let (hosts, methods, paths, tools) = (
        list(&d.hosts),
        list(&d.methods),
        list(&d.paths),
        list(&d.tools),
    );
    let audit = app.protect.vault.audit.clone();
    let Some(target) = begin(app) else {
        return;
    };
    work(
        app,
        move || {
            let (mut vault, bad) = io::fresh(&target, &master, &audit)?;
            let mut bundle = vault
                .get_record(&key)
                .map_or_else(AccessBundle::deny_all, |r| r.bundle.clone());
            bundle.allowed_hosts = hosts;
            bundle.allowed_methods = methods;
            bundle.allowed_path_prefixes = paths;
            bundle.allowed_mcp_tools = tools;
            bundle.max_uses = max_uses;
            vault.update_bundle_with_audit(ACTOR, &key, bundle, Some(&audit))?;
            io::save_record(&target, &vault, &key, &audit)?;
            Ok((vault, bad, key))
        },
        |app, (vault, bad, key)| {
            adopt(app, vault, bad, None, Some(key));
            app.toast(Tone::Success, app.text("protect.vault.policy_saved"));
        },
    );
}

/// Deletes `key` for good: the vault without it is written, and only then does the screen
/// change. Whatever is shown is dropped first.
pub(super) fn delete_secret(app: &mut App, key: &str) {
    app.protect.vault.dialog = None;
    app.protect.vault.hide();
    let Some(open) = app.protect.vault.open.as_ref() else {
        app.protect.vault.error = Some(app.text("protect.vault.err.locked"));
        return;
    };
    let master = open.key.clone();
    let audit = app.protect.vault.audit.clone();
    let key = key.to_string();
    let Some(target) = begin(app) else {
        return;
    };
    work(
        app,
        move || {
            let (mut vault, mut bad) = io::fresh(&target, &master, &audit)?;
            io::remove(&target, &mut vault, &key, &audit)?;
            bad.retain(|k| *k != key);
            let books = Some(io::books(&target, &vault, &audit));
            Ok((vault, bad, books))
        },
        |app, (vault, bad, books)| {
            adopt(app, vault, bad, books, None);
            app.toast(Tone::Success, app.text("protect.vault.deleted"));
        },
    );
}

/// Brings a revoked secret back on purpose: the value in the Add form is sealed as its new
/// version and the secret works again, under the policy it had.
pub(super) fn restore_secret(app: &mut App, key: &str) {
    let v = &app.protect.vault;
    let (env, folder, name) = (
        v.add.env.trim().to_string(),
        v.add.folder.trim().to_string(),
        v.add.name.trim().to_string(),
    );
    let env = if env.is_empty() {
        "engagement".to_string()
    } else {
        env
    };
    let Some(open) = v.open.as_ref() else {
        app.protect.vault.error = Some(app.text("protect.vault.err.locked"));
        return;
    };
    let master = open.key.clone();
    let value = Zeroizing::new(v.add.value.to_string());
    let audit = v.audit.clone();
    let key = key.to_string();
    let Some(target) = begin(app) else {
        return;
    };
    work(
        app,
        move || {
            let (mut vault, bad) = io::fresh(&target, &master, &audit)?;
            let bundle = vault
                .get_record(&key)
                .map_or_else(AccessBundle::deny_all, |r| r.bundle.clone());
            let summary = vault.put_secret_reviving_with_audit(
                &env,
                &folder,
                &name,
                &value,
                bundle,
                Some((ACTOR, &audit)),
            )?;
            // The key the vault holds it under, not the one the dialog was given.
            io::save_record(&target, &vault, &summary.canonical_key, &audit)?;
            let books = Some(io::books(&target, &vault, &audit));
            Ok((vault, bad, books, summary.canonical_key))
        },
        |app, (vault, bad, books, key)| {
            app.protect.vault.dialog = None;
            app.protect.vault.add = AddDraft::default();
            adopt(app, vault, bad, books, Some(key));
            app.toast(Tone::Success, app.text("protect.vault.restored"));
        },
    );
}

#[cfg(test)]
mod tests;
