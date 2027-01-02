//! What else the vault's key keeps: the programs (machine identities) secrets may be lent to, the
//! leases they hold, and the private CA's certificates. Each is a list with its own dialogs.
//!
//! The credentials of a program and the key of a certificate are written once, to a file the
//! person picks that only they can read, and are never on the screen.

use std::path::PathBuf;

use protect::{
    CaInfo, CertState, CertTemplate, IssuedCertRecord, Lease, LeaseBroker, LeaseState,
    MachineIdentity, PrivatePkiCa, RevocationReason, SealedState, SecretVault, write_private_file,
};
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El, FileChoice, OpenOptions, SaveOptions, col};

use super::io::{self, Failure};
use super::view::{dialog_error, said};
use super::{Dialog, Phase, SecretRow, State, begin, work};
use crate::App;
use crate::panes::Pane;
use crate::shell::icons;
use ui::grid::{self, Col};
use ui::{self, Kind, Tokens, form};

pub(super) const PROGRAM_FILE: &str = "protect-vault-program-file";
pub(super) const CERT_FOLDER: &str = "protect-vault-cert-folder";
pub(super) const CRL_FILE: &str = "protect-vault-crl-file";
pub(super) const CA_FILE: &str = "protect-vault-ca-file";

/// Which list of an open vault is shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::panes::protect) enum Section {
    #[default]
    Secrets,
    Programs,
    Leases,
    Certificates,
}

impl Section {
    const ALL: [(Self, &'static str); 4] = [
        (Self::Secrets, "protect.vault.secrets"),
        (Self::Programs, "protect.vault.programs"),
        (Self::Leases, "protect.vault.leases"),
        (Self::Certificates, "protect.vault.certs"),
    ];
}

/// The lists as the workspace holds them.
#[derive(Default)]
pub(super) struct Books {
    pub programs: Vec<MachineIdentity>,
    pub leases: Vec<Lease>,
    pub certs: Vec<IssuedCertRecord>,
    /// The private CAs, the one that issues first.
    pub cas: Vec<CaInfo>,
    /// Why the programs and leases, one record, are not here.
    pub leases_unread: Option<Failure>,
    /// Why the certificates and CAs, another one, are not here.
    pub certs_unread: Option<Failure>,
    /// The time their states are shown for.
    pub now_ms: u64,
}

impl Books {
    /// Why a list is not here, if one is not.
    pub(super) fn unread(&self) -> Option<&Failure> {
        self.leases_unread.as_ref().or(self.certs_unread.as_ref())
    }

    /// How many leases ended because their secret changed.
    pub(super) fn changed_secrets(&self) -> usize {
        self.leases
            .iter()
            .filter(|l| l.state(self.now_ms) == LeaseState::SecretChanged)
            .count()
    }

    /// Shows the states at `now_ms`, leases as the proxy takes them; whether one is another than
    /// before.
    pub(super) fn tick(&mut self, now_ms: u64) -> bool {
        let was = std::mem::replace(&mut self.now_ms, now_ms);
        let ended = protect::end_leases(&mut self.leases, was, now_ms);
        !ended.is_empty() || self.certs.iter().any(|c| c.state(was) != c.state(now_ms))
    }
}

/// What a confirmation ends for good.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::panes::protect) enum Ending {
    Program { id: String, name: String },
    Lease { id: String, secret: String },
    Certificate { serial: String, name: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Menu {
    Program,
    Secret,
    Time,
    Purpose,
    Lifetime,
    Authority,
}

/// What the dialogs of the lists hold.
#[derive(Default)]
pub(super) struct Draft {
    pub(super) name: String,
    /// More names of a certificate, split by commas.
    names: String,
    program: usize,
    secret: usize,
    time: usize,
    purpose: usize,
    lifetime: usize,
    pub(super) authority: usize,
    menu: Option<Menu>,
}

/// How long a secret is lent for, in seconds.
const TIMES: [(&str, u64); 4] = [
    ("protect.vault.time.15m", 15 * 60),
    ("protect.vault.time.1h", 3600),
    ("protect.vault.time.8h", 8 * 3600),
    ("protect.vault.time.24h", 24 * 3600),
];

/// How long a certificate is valid, in hours.
const LIFETIMES: [(&str, u64); 4] = [
    ("protect.vault.time.24h", 24),
    ("protect.vault.time.30d", 30 * 24),
    ("protect.vault.time.90d", 90 * 24),
    ("protect.vault.time.1y", 365 * 24),
];

const PURPOSES: [(&str, CertTemplate); 3] = [
    ("protect.vault.cert.server", CertTemplate::ServerTls),
    ("protect.vault.cert.client", CertTemplate::ClientMtls),
    ("protect.vault.cert.runner", CertTemplate::RemoteRunner),
];

fn purpose_key(template: CertTemplate) -> &'static str {
    PURPOSES
        .iter()
        .find(|(_, t)| *t == template)
        .map_or("protect.vault.cert.server", |(key, _)| key)
}

/// The secrets that can be lent.
fn lendable(st: &State) -> Vec<&SecretRow> {
    st.secrets
        .iter()
        .filter(|s| !s.revoked && !s.unreadable)
        .collect()
}

/// The programs a secret can be lent to.
fn borrowers(st: &State) -> Vec<&MachineIdentity> {
    st.books
        .programs
        .iter()
        .filter(|p| p.revoked_at_ms.is_none())
        .collect()
}

/// How a program is called where one is chosen: names can look alike, so the start of its client
/// id comes first, where a long name cannot cut it off.
fn program_label(program: &MachineIdentity) -> String {
    let id: String = program.client_id.chars().take(SHORT_ID_CHARS).collect();
    format!("{id} · {}", program.name)
}

/// Whether a program holds `key` now.
pub(super) fn lent(st: &State, key: &str) -> bool {
    let active = |l: &Lease| l.state(st.books.now_ms) == LeaseState::Active;
    st.books
        .leases
        .iter()
        .any(|l| l.secret_key == key && active(l))
}

/// Runs `step` on the sealed lists off the UI thread, then shows them as they are stored.
fn change<T: Send + 'static>(
    app: &mut App,
    step: impl FnOnce(SealedState, &SecretVault) -> Result<T, Failure> + Send + 'static,
    done: impl FnOnce(&mut App, T) + Send + 'static,
) {
    let Some(vault) = app.protect.vault.open.as_ref().map(|o| o.vault.clone()) else {
        app.protect.vault.error = Some(app.text("protect.vault.err.locked"));
        return;
    };
    let audit = app.protect.vault.audit.clone();
    let Some(target) = begin(app) else {
        return;
    };
    work(
        app,
        move || {
            let state = SealedState::open(&vault, &target.store, audit.clone());
            let out = step(state, &vault)?;
            // What was done stays done, also when a list cannot be read after it: that list says so.
            Ok((out, io::books(&target, &vault, &audit)))
        },
        |app, (out, books)| {
            if app.protect.vault.phase == Phase::Unlocked {
                app.protect.vault.books = books;
            }
            done(app, out);
        },
    );
}

/// The dialog's step worked: it closes and `words` say so.
fn finish(app: &mut App, words: String) {
    app.protect.vault.dialog = None;
    app.protect.vault.draft = Draft::default();
    app.toast(Tone::Success, words);
}

/// Shows `section`, read again: another window or the command line may have changed it.
fn show(app: &mut App, section: Section) {
    let v = &mut app.protect.vault;
    v.hide();
    v.section = section;
    if section != Section::Secrets && !v.busy {
        change(app, |_, _| Ok(()), |_, ()| {});
    }
}

fn open_dialog(app: &mut App, dialog: Dialog) {
    let v = &mut app.protect.vault;
    v.touch();
    v.error = None;
    v.draft = Draft::default();
    v.dialog = Some(dialog);
}

fn lend(app: &mut App) {
    let st = &app.protect.vault;
    let d = &st.draft;
    let (Some(program), Some(secret), Some((_, seconds))) = (
        borrowers(st).get(d.program).map(|p| p.client_id.clone()),
        lendable(st).get(d.secret).map(|s| s.key.clone()),
        TIMES.get(d.time).copied(),
    ) else {
        return;
    };
    change(
        app,
        move |state, vault| Ok(LeaseBroker::open(state)?.grant(vault, &program, &secret, seconds)?),
        |app, lease| {
            let words = app.format("protect.vault.lent", &[("name", &lease.secret_key)]);
            finish(app, words);
        },
    );
}

fn end(app: &mut App, ending: Ending) {
    change(
        app,
        move |state, _| {
            Ok(match ending {
                Ending::Program { id, .. } => {
                    LeaseBroker::open(state)?.revoke_identity(&id)?;
                    ("protect.vault.program_revoked", String::new())
                }
                Ending::Lease { id, .. } => {
                    LeaseBroker::open(state)?.revoke_lease(&id)?;
                    ("protect.vault.lease_revoked", String::new())
                }
                Ending::Certificate { serial, .. } => {
                    let cert =
                        PrivatePkiCa::new(state).revoke(&serial, RevocationReason::Unspecified)?;
                    ("protect.vault.cert_revoked", cert.authority)
                }
            })
        },
        |app, (said, ca)| {
            let words = app.format(said, &[("ca", &ca)]);
            finish(app, words);
        },
    );
}

/// The person picked where the thing asked for goes.
pub(in crate::panes::protect) fn on_file_choice(app: &mut App, choice: &FileChoice, path: PathBuf) {
    let wrote = |app: &mut App, path: PathBuf| {
        let words = app.format("protect.vault.wrote", &[("path", &path.display())]);
        finish(app, words);
    };
    match choice.tag.as_str() {
        PROGRAM_FILE => {
            let name = app.protect.vault.draft.name.clone();
            change(
                app,
                move |state, _| {
                    LeaseBroker::open(state)?.register_to(&name, &path)?;
                    Ok(path)
                },
                wrote,
            );
        }
        CERT_FOLDER => {
            let d = &app.protect.vault.draft;
            let (Some((_, template)), Some((_, hours))) = (
                PURPOSES.get(d.purpose).copied(),
                LIFETIMES.get(d.lifetime).copied(),
            ) else {
                return;
            };
            let name = d.name.clone();
            let names: Vec<String> = d
                .names
                .split(',')
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty())
                .collect();
            change(
                app,
                move |state, _| {
                    let (_, files) =
                        PrivatePkiCa::new(state).issue_to(&path, &name, &names, template, hours)?;
                    Ok(files.certificate)
                },
                wrote,
            );
        }
        CRL_FILE | CA_FILE => {
            let crl = choice.tag == CRL_FILE;
            let st = &app.protect.vault;
            let name = st
                .books
                .cas
                .get(st.draft.authority)
                .map(|ca| ca.name.clone());
            change(
                app,
                move |state, _| {
                    let ca = PrivatePkiCa::new(state);
                    let pem = if crl {
                        ca.signed_crl(name.as_deref())?
                    } else {
                        ca.ca_cert_pem(name.as_deref())?
                    };
                    write_private_file(&path, pem.as_bytes())
                        .map_err(|e| Failure::Other(e.to_string()))?;
                    Ok(path)
                },
                wrote,
            );
        }
        _ => {}
    }
}

fn save_as(title: String, name: &str, extension: &str) -> SaveOptions {
    SaveOptions {
        title: Some(title),
        name: Some(name.to_string()),
        extensions: vec![extension.to_string()],
        ..SaveOptions::default()
    }
}

/// Asks where the revocation list (`crl`), or else the certificate, of the chosen CA goes.
fn pick_ca_file(app: &App, act: &mut Act, crl: bool) {
    let (tag, title, name, extension) = if crl {
        (
            CRL_FILE,
            "protect.vault.save_crl",
            "penta-revoked.crl",
            "crl",
        )
    } else {
        (CA_FILE, "protect.vault.save_ca", "penta-ca.crt", "crt")
    };
    act.save_panel(tag, save_as(app.text(title), name, extension));
}

fn save_ca_file(app: &mut App, act: &mut Act, crl: bool) {
    if app.protect.vault.books.cas.len() > 1 {
        open_dialog(app, Dialog::CaFile { crl });
    } else {
        app.protect.vault.draft = Draft::default();
        pick_ca_file(app, act, crl);
    }
}

fn new_ca(app: &mut App) {
    change(
        app,
        |state, _| Ok(PrivatePkiCa::new(state).replace_authority()?.name),
        |app, name| {
            let words = app.format("protect.vault.ca.made", &[("name", &name)]);
            finish(app, words);
        },
    );
}

/// The open vault's header: which list shows, and what can be done in it.
pub(in crate::panes::protect) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.protect.vault;
    let tk = Tokens::of(cx.theme());
    let names = Section::ALL.map(|(_, key)| cx.text(key));
    let width: f32 = names
        .iter()
        .map(|n| ui::text_w(tk.text.label.size, n) + 2.0 * tk.block)
        .sum();
    let tools = tools
        .control(
            ui::segmented(
                "protect-vault-section",
                cx.text("protect.vault.sections"),
                names,
            )
            .chrome()
            .selected(Section::ALL.iter().position(|(s, _)| *s == st.section))
            .on_select(|s: &mut App, _, i| {
                if let Some((section, _)) = Section::ALL.get(i) {
                    show(s, *section);
                }
            })
            .build(cx),
            width,
        )
        .tool(
            "protect-vault-lock",
            cx.text("protect.lock"),
            Builtin::Lock,
            false,
            |s, _| super::lock(s),
        );
    match st.section {
        Section::Secrets => tools
            .tool(
                "protect-vault-import",
                cx.text("protect.vault.import.title"),
                icons::download(),
                false,
                |s, _| open_dialog(s, Dialog::Import),
            )
            .primary(
                "protect-vault-add",
                cx.text("protect.add_secret"),
                Some(Builtin::Plus),
                false,
                |s, _| open_dialog(s, Dialog::Add),
            ),
        Section::Programs => tools.primary(
            "protect-vault-program-add",
            cx.text("protect.vault.add_program"),
            Some(Builtin::Plus),
            false,
            |s, _| open_dialog(s, Dialog::Program),
        ),
        Section::Leases => tools.primary(
            "protect-vault-lend",
            cx.text("protect.vault.lend"),
            Some(Builtin::Plus),
            borrowers(st).is_empty() || lendable(st).is_empty(),
            |s, _| open_dialog(s, Dialog::Lend),
        ),
        Section::Certificates => {
            let none = st.books.cas.is_empty();
            tools
                .tool(
                    "protect-vault-ca-save",
                    cx.text("protect.vault.save_ca"),
                    icons::verified_check(),
                    none,
                    |s, act| save_ca_file(s, act, false),
                )
                .tool(
                    "protect-vault-crl-save",
                    cx.text("protect.vault.save_crl"),
                    icons::slash(),
                    none,
                    |s, act| save_ca_file(s, act, true),
                )
                .tool(
                    "protect-vault-ca-new",
                    cx.text("protect.vault.ca.new"),
                    Builtin::Refresh,
                    none,
                    |s, _| open_dialog(s, Dialog::NewCa),
                )
                .primary(
                    "protect-vault-cert-new",
                    cx.text("protect.vault.new_cert"),
                    Some(Builtin::Plus),
                    false,
                    |s, _| open_dialog(s, Dialog::Certificate),
                )
        }
    }
}

/// The list of `section`, which is not the secrets.
pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let st = &app.protect.vault;
    let unread = match st.section {
        Section::Secrets | Section::Programs | Section::Leases => &st.books.leases_unread,
        Section::Certificates => &st.books.certs_unread,
    };
    let list = match (unread, st.section) {
        (Some(why), _) => ui::empty_state(
            cx,
            "protect-vault-unread",
            cx.text("protect.vault.unread"),
            Some(&ui::text::sanitize_display(why.say(app))),
            None,
        )
        .grow(1.0)
        .h(0.0),
        (None, Section::Secrets | Section::Programs) => programs(app, cx),
        (None, Section::Leases) => leases(app, cx),
        (None, Section::Certificates) => certificates(app, cx),
    };
    col()
        .key("protect-vault-list")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .children(said(cx, st).into_iter().map(|e| e.pad_xy(tk.inset, tk.gap)))
        .child(list)
}

fn empty(cx: &Cx, key: &str, title: &str, body: &str) -> El<App> {
    ui::empty_state(cx, key, cx.text(title), Some(cx.text(body)), None)
        .grow(1.0)
        .h(0.0)
}

/// A whole-pane table keyed `key`: its columns, the last for the row's action, and its rows.
fn table(
    app: &App,
    cx: &Cx,
    key: &str,
    cols: &[Col],
    rows: impl IntoIterator<Item = (String, Vec<El<App>>)>,
) -> El<App> {
    let t = cx.theme();
    let ink = ink(cx);
    let table = grid::Table::new(&ink, cols).fit(app.pane_width(cx, Pane::Protect));
    let rows = rows
        .into_iter()
        .map(|(id, cells)| {
            table
                .row(false, cells.into_iter().map(Some))
                .key(format!("{key}-row-{id}"))
        })
        .collect();
    ui::part(format!("{key}-list"))
        .bar(table.strip(t, &format!("{key}-strip")))
        .body([table.body(cx, key, &format!("{key}-scroll"), rows, None)])
        .build(t)
        .w_full()
        .grow(1.0)
        .h(0.0)
}

fn ink(cx: &Cx) -> grid::Ink {
    grid::Ink::under_strip(cx.theme(), ui::Surface::Island)
}

fn action_w(cx: &Cx) -> f32 {
    let tk = Tokens::of(cx.theme());
    tk.control_h + 2.0 * tk.gap
}

/// The button at the end of a row that ends what the row names; none once it has ended.
fn end_button(cx: &Cx, id: &str, over: bool, ending: impl Fn() -> Ending + 'static) -> El<App> {
    if over {
        return weft::el();
    }
    ui::icon_button(
        cx,
        &format!("protect-vault-end-{id}"),
        cx.text("protect.vault.revoke"),
        icons::slash(),
    )
    .on_press(move |s: &mut App, _| open_dialog(s, Dialog::End(ending())))
    .build(cx)
}

fn stamp(ms: u64) -> String {
    ui::utc_stamp(i64::try_from(ms).unwrap_or(i64::MAX))
}

fn state_cell(cx: &Cx, key: &str, live: bool) -> El<App> {
    let ink = ink(cx);
    grid::words(&ink, cx.text(key), if live { ink.body } else { ink.muted })
}

fn programs(app: &App, cx: &Cx) -> El<App> {
    let ink = ink(cx);
    let st = &app.protect.vault;
    if st.books.programs.is_empty() {
        return empty(
            cx,
            "protect-vault-programs-empty",
            "protect.vault.programs.empty.title",
            "protect.vault.programs.empty.body",
        );
    }
    let cols = [
        Col::fill(cx.text("ui.name"), 120.0),
        Col::text(cx.text("protect.vault.client_id"), 200.0).drops(1),
        Col::text(cx.text("protect.vault.added"), 136.0).drops(2),
        Col::text(cx.text("ui.state"), 96.0),
        Col::text("", action_w(cx)),
    ];
    let rows = st.books.programs.iter().map(|p| {
        let over = p.revoked_at_ms.is_some();
        let (id, name) = (p.client_id.clone(), p.name.clone());
        let cells = vec![
            grid::words(&ink, p.name.as_str(), ink.strong).tooltip(p.client_id.clone()),
            grid::mono(&ink, p.client_id.as_str(), ink.body),
            grid::words(&ink, stamp(p.created_at_ms), ink.body),
            state_cell(
                cx,
                if over {
                    "protect.vault.revoked"
                } else {
                    "protect.vault.active"
                },
                !over,
            ),
            end_button(cx, &p.client_id, over, move || Ending::Program {
                id: id.clone(),
                name: name.clone(),
            }),
        ];
        (p.client_id.clone(), cells)
    });
    table(app, cx, "protect-vault-programs", &cols, rows)
}

fn leases(app: &App, cx: &Cx) -> El<App> {
    let ink = ink(cx);
    let st = &app.protect.vault;
    if st.books.leases.is_empty() {
        return empty(
            cx,
            "protect-vault-leases-empty",
            "protect.vault.leases.empty.title",
            if borrowers(st).is_empty() {
                "protect.vault.leases.first.body"
            } else if lendable(st).is_empty() {
                "protect.vault.leases.first_secret.body"
            } else {
                "protect.vault.leases.empty.body"
            },
        );
    }
    let cols = [
        Col::fill(cx.text("protect.vault.secret"), 120.0),
        Col::fill(cx.text("protect.vault.program"), 140.0).drops(2),
        Col::text(cx.text("protect.vault.ends"), 136.0).drops(1),
        Col::text(cx.text("ui.state"), 112.0),
        Col::text("", action_w(cx)),
    ];
    let rows = st.books.leases.iter().map(|lease| {
        let state = lease.state(st.books.now_ms);
        let program = st
            .books
            .programs
            .iter()
            .find(|p| p.client_id == lease.client_id)
            .map_or(lease.client_id.as_str(), |p| p.name.as_str());
        let ends = stamp(lease.expires_at_ms);
        let (id, secret) = (lease.lease_id.clone(), lease.secret_key.clone());
        let cells = vec![
            grid::mono(&ink, lease.secret_key.as_str(), ink.strong)
                .tooltip(format!("{program}\n{}\n{ends}", lease.client_id)),
            grid::words(&ink, program, ink.body),
            grid::words(&ink, ends, ink.body),
            state_cell(
                cx,
                match state {
                    LeaseState::Active => "protect.vault.active",
                    LeaseState::Expired => "protect.vault.expired",
                    LeaseState::ClockSetBack => "protect.vault.clock_set_back",
                    LeaseState::SecretChanged => "protect.vault.secret_changed",
                    LeaseState::Restored => "protect.vault.backup_restored",
                    LeaseState::Revoked => "protect.vault.revoked",
                },
                state == LeaseState::Active,
            ),
            end_button(
                cx,
                &lease.lease_id,
                state != LeaseState::Active,
                move || Ending::Lease {
                    id: id.clone(),
                    secret: secret.clone(),
                },
            ),
        ];
        (lease.lease_id.clone(), cells)
    });
    table(app, cx, "protect-vault-leases", &cols, rows)
}

fn certificates(app: &App, cx: &Cx) -> El<App> {
    let ink = ink(cx);
    let st = &app.protect.vault;
    if st.books.certs.is_empty() {
        return empty(
            cx,
            "protect-vault-certs-empty",
            "protect.vault.certs.empty.title",
            "protect.vault.certs.empty.body",
        );
    }
    // With one CA its name says nothing.
    let several = st.books.cas.len() > 1;
    let mut cols = vec![
        Col::fill(cx.text("ui.name"), 120.0),
        Col::text(cx.text("protect.vault.cert.for"), 140.0).drops(2),
        Col::text(cx.text("protect.vault.serial"), 184.0).drops(3),
        Col::text(cx.text("protect.vault.ends"), 136.0).drops(1),
        Col::text(cx.text("ui.state"), 104.0),
        Col::text("", action_w(cx)),
    ];
    if several {
        cols.insert(3, Col::text(cx.text("protect.vault.ca"), 200.0).drops(4));
    }
    let rows = st.books.certs.iter().map(|cert| {
        let state = cert.state(st.books.now_ms);
        let live = matches!(state, CertState::Valid | CertState::ExpiresSoon);
        let (serial, name) = (cert.serial.clone(), cert.common_name.clone());
        let mut cells = vec![
            grid::words(&ink, cert.common_name.as_str(), ink.strong).tooltip(format!(
                "{}\n{}\n{}",
                cert.sans.join(", "),
                cert.serial,
                cert.authority
            )),
            grid::words(&ink, cx.text(purpose_key(cert.template)), ink.body),
            grid::mono(&ink, cert.serial.as_str(), ink.body),
            grid::words(&ink, stamp(cert.expires_at_ms), ink.body),
            state_cell(
                cx,
                match state {
                    CertState::Valid => "protect.vault.valid",
                    CertState::ExpiresSoon => "protect.vault.expires_soon",
                    CertState::Expired => "protect.vault.expired",
                    CertState::Revoked => "protect.vault.revoked",
                },
                live,
            ),
            end_button(cx, &cert.serial, state == CertState::Revoked, move || {
                Ending::Certificate {
                    serial: serial.clone(),
                    name: name.clone(),
                }
            }),
        ];
        if several {
            cells.insert(3, grid::words(&ink, cert.authority.as_str(), ink.body));
        }
        (cert.serial.clone(), cells)
    });
    table(app, cx, "protect-vault-certs", &cols, rows)
}

fn text_field(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    hint: &str,
    set: fn(&mut Draft, String),
) -> El<App> {
    form::field(
        cx,
        &format!("{key}-field"),
        label,
        ui::field(cx, key, label, value)
            .placeholder(hint)
            .on_change(move |s: &mut App, _, v| {
                s.protect.vault.touch();
                set(&mut s.protect.vault.draft, v);
            })
            .build(cx)
            .w_full(),
    )
}

/// `mi_` and 8 of a client id's 16 digits.
const SHORT_ID_CHARS: usize = 11;

/// More than a dialog's fields have, so that a choice is as wide as they are.
const CHOICE_W: f32 = 420.0;

fn choice(
    cx: &Cx,
    st: &State,
    (key, label): (&str, &str),
    menu: Menu,
    (options, chosen): (Vec<String>, usize),
    set: fn(&mut Draft, usize),
) -> El<App> {
    form::field(
        cx,
        &format!("{key}-field"),
        label,
        ui::select(key, label)
            .options(options)
            .selected(Some(chosen))
            .open(st.draft.menu == Some(menu))
            .on_open(move |s: &mut App, open| {
                s.protect.vault.touch();
                s.protect.vault.draft.menu = open.then_some(menu);
            })
            .on_choose(move |s: &mut App, i| {
                set(&mut s.protect.vault.draft, i);
                s.protect.vault.draft.menu = None;
            })
            .max_w(CHOICE_W)
            .build(cx)
            .w_full(),
    )
}

pub(super) fn close(app: &mut App) {
    let v = &mut app.protect.vault;
    v.dialog = None;
    v.draft = Draft::default();
    v.error = None;
}

fn words_of<const N: usize, T>(cx: &Cx, options: [(&str, T); N]) -> Vec<String> {
    options
        .into_iter()
        .map(|(key, _)| cx.text(key).to_string())
        .collect()
}

pub(super) fn program_dialog(cx: &Cx, st: &State) -> Vec<El<App>> {
    let d = &st.draft;
    ui::dialog(
        "protect-vault-program",
        cx.text("protect.vault.add_program"),
    )
    .field(
        ui::text::body(cx.theme(), cx.text("protect.vault.program.body"))
            .color(cx.theme().colors.text_muted)
            .w_full(),
    )
    .field(text_field(
        cx,
        "protect-vault-program-name",
        cx.text("ui.name"),
        &d.name,
        cx.text("protect.vault.eg_program"),
        |d, v| d.name = v,
    ))
    .notice(dialog_error(cx, st))
    .focus("protect-vault-program-name:input")
    .primary_enabled(!st.busy && !d.name.trim().is_empty())
    .primary(
        cx.text("protect.vault.save_credentials"),
        |s: &mut App, act| {
            let title = s.text("protect.vault.save_credentials");
            act.save_panel(PROGRAM_FILE, save_as(title, "penta-program.txt", "txt"));
        },
    )
    .on_dismiss(|s: &mut App, _| close(s))
    .build(cx)
}

pub(super) fn lend_dialog(cx: &Cx, st: &State) -> Vec<El<App>> {
    let d = &st.draft;
    let programs = borrowers(st).into_iter().map(program_label).collect();
    let secrets = lendable(st).iter().map(|s| s.key.clone()).collect();
    ui::dialog("protect-vault-lend-dialog", cx.text("protect.vault.lend"))
        .field(choice(
            cx,
            st,
            ("protect-vault-lend-secret", cx.text("protect.vault.secret")),
            Menu::Secret,
            (secrets, d.secret),
            |d, i| d.secret = i,
        ))
        .field(choice(
            cx,
            st,
            ("protect-vault-lend-to", cx.text("protect.vault.program")),
            Menu::Program,
            (programs, d.program),
            |d, i| d.program = i,
        ))
        .field(choice(
            cx,
            st,
            ("protect-vault-lend-time", cx.text("protect.vault.lend_for")),
            Menu::Time,
            (words_of(cx, TIMES), d.time),
            |d, i| d.time = i,
        ))
        .notice(dialog_error(cx, st))
        .primary_enabled(!st.busy)
        .primary(cx.text("protect.vault.lend_ok"), |s: &mut App, _| lend(s))
        .on_dismiss(|s: &mut App, _| close(s))
        .build(cx)
}

pub(super) fn certificate_dialog(cx: &Cx, st: &State) -> Vec<El<App>> {
    let d = &st.draft;
    ui::dialog("protect-vault-cert", cx.text("protect.vault.new_cert"))
        .field(text_field(
            cx,
            "protect-vault-cert-name",
            cx.text("ui.name"),
            &d.name,
            "api.example.com",
            |d, v| d.name = v,
        ))
        .field(text_field(
            cx,
            "protect-vault-cert-names",
            cx.text("protect.vault.cert.names"),
            &d.names,
            "localhost, 127.0.0.1",
            |d, v| d.names = v,
        ))
        .field(choice(
            cx,
            st,
            ("protect-vault-cert-for", cx.text("protect.vault.cert.for")),
            Menu::Purpose,
            (words_of(cx, PURPOSES), d.purpose),
            |d, i| d.purpose = i,
        ))
        .field(choice(
            cx,
            st,
            (
                "protect-vault-cert-time",
                cx.text("protect.vault.cert.valid_for"),
            ),
            Menu::Lifetime,
            (words_of(cx, LIFETIMES), d.lifetime),
            |d, i| d.lifetime = i,
        ))
        .field(
            ui::text::label(cx.theme(), cx.text("protect.vault.cert.files"))
                .color(cx.theme().colors.text_muted)
                .w_full()
                .wrap(true)
                .max_lines(3),
        )
        .notice(dialog_error(cx, st))
        .focus("protect-vault-cert-name:input")
        .primary_enabled(!st.busy && !d.name.trim().is_empty())
        .primary(
            cx.text("protect.vault.choose_folder"),
            |s: &mut App, act| {
                act.open_panel(
                    CERT_FOLDER,
                    OpenOptions::new()
                        .directories(true)
                        .title(s.text("protect.vault.choose_folder")),
                );
            },
        )
        .on_dismiss(|s: &mut App, _| close(s))
        .build(cx)
}

/// Which CA's revocation list (`crl`), or else certificate, to save.
pub(super) fn ca_file_dialog(cx: &Cx, st: &State, crl: bool) -> Vec<El<App>> {
    let title = if crl {
        "protect.vault.save_crl"
    } else {
        "protect.vault.save_ca"
    };
    let names = st.books.cas.iter().map(|ca| ca.name.clone()).collect();
    ui::dialog("protect-vault-ca-file", cx.text(title))
        .field(choice(
            cx,
            st,
            ("protect-vault-ca-of", cx.text("protect.vault.ca")),
            Menu::Authority,
            (names, st.draft.authority),
            |d, i| d.authority = i,
        ))
        .notice(dialog_error(cx, st))
        .primary_enabled(!st.busy)
        .primary(cx.text("ui.save"), move |s: &mut App, act| {
            pick_ca_file(s, act, crl);
        })
        .on_dismiss(|s: &mut App, _| close(s))
        .build(cx)
}

pub(super) fn new_ca_dialog(cx: &Cx, st: &State) -> Vec<El<App>> {
    let name = st.books.cas.first().map_or("", |ca| ca.name.as_str());
    let words = |key| ui::text::body(cx.theme(), cx.format(key, &[("name", &name)])).w_full();
    ui::dialog(
        "protect-vault-ca-new-dialog",
        cx.text("protect.vault.ca.new.title"),
    )
    .field(words("protect.vault.ca.new.body"))
    .field(words("protect.vault.ca.new.leaked"))
    .notice(dialog_error(cx, st))
    .primary_enabled(!st.busy)
    .primary(cx.text("protect.vault.ca.new.ok"), |s: &mut App, _| {
        new_ca(s)
    })
    .on_dismiss(|s: &mut App, _| close(s))
    .build(cx)
}

pub(super) fn end_dialog(cx: &Cx, st: &State, ending: &Ending) -> Vec<El<App>> {
    let (title, body, name) = match ending {
        Ending::Program { name, .. } => (
            "protect.vault.program.end.title",
            "protect.vault.program.end.body",
            name,
        ),
        Ending::Lease { secret, .. } => (
            "protect.vault.lease.end.title",
            "protect.vault.lease.end.body",
            secret,
        ),
        Ending::Certificate { name, .. } => (
            "protect.vault.cert.end.title",
            "protect.vault.cert.end.body",
            name,
        ),
    };
    let ending = ending.clone();
    ui::dialog("protect-vault-end", cx.text(title))
        .field(ui::text::body(cx.theme(), cx.format(body, &[("name", name)])).w_full())
        .notice(dialog_error(cx, st))
        .danger(true)
        .primary_enabled(!st.busy)
        .primary(cx.text("protect.vault.revoke"), move |s: &mut App, _| {
            end(s, ending.clone());
        })
        .on_dismiss(|s: &mut App, _| close(s))
        .build(cx)
}

/// The import button of a vault that has no secret yet.
pub(super) fn import_button(cx: &Cx) -> El<App> {
    ui::button(
        cx,
        "protect-vault-import-empty",
        cx.text("protect.vault.import.title"),
        Kind::Quiet,
    )
    .icon(icons::download())
    .on_press(|s: &mut App, _| open_dialog(s, Dialog::Import))
    .build(cx)
}
