//! Target › Scope: the workspace's scope policy as a pane. Allowed and denied hosts, the
//! include and exclude rules, the loopback and record-out-of-scope switches, the passive-only
//! lock, the signed scope the workspace is held to, and a tester that says whether a URL is in
//! scope and what decided it.
//!
//! This module holds the one draft of the scope and its one save path: Settings › Target scope
//! draws its rows from the same state ([`hosts_field`], [`loopback_switch`], [`record_switch`],
//! [`save`], [`revert`]), and Site map's row menu changes rules through [`edit_rules`]. A save
//! replaces the policy the running proxy holds, writes `desktop_scope`, and tells the bus.

use std::sync::Arc;

use domain::{Actor, EventKind, WorkspaceEvent};
use policy::{
    BurpScope, EntryPlace, MAX_BURP_SCOPE_BYTES, MAX_SIGNED_SCOPE_BYTES, ScopePolicy,
    ScopeProtocol, ScopeRule, ScopeRuleKind, ScopeRuleSpec, SignedEngagementScope, SignedRefusal,
    SignedScope, UnreadableEntry, check_host_entries, parse_burp_scope, scope_time_text,
};
use weft::kit::Tone;
use weft::{Act, Align, Builtin, Cx, El, Strings, col, row};

use crate::App;
use crate::host::{
    Host, now_ms, proxy_scope, records_out_of_scope, save_desktop_scope, with_clean_hosts,
};
use crate::panes::Pane;
use crate::panes::filter_form::{Form, check, line};
use ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, space};

/// The rule panel's width.
const PANEL_W: f32 = 560.0;
const PORT_W: f32 = 96.0;

// ---- Stored scope ------------------------------------------------------------------------

/// The host lists a save replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hosts {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub allow_loopback_lab: bool,
}

/// What [`Host::scope_load`] reads.
pub struct Loaded {
    pub policy: ScopePolicy,
    pub record_out_of_scope: bool,
    /// Why it cannot be known that a workspace without a signed scope was never held to one.
    pub held_problem: Option<String>,
}

/// The rules compiled, or the number of the first that does not and why.
fn compile_rules(rules: Vec<ScopeRuleSpec>) -> Result<Vec<ScopeRule>, (usize, String)> {
    rules
        .into_iter()
        .enumerate()
        .map(|(i, spec)| ScopeRule::try_from(spec).map_err(|e| (i + 1, e.to_string())))
        .collect()
}

/// `current` with its hosts and rules replaced by what is given; the locks and the signed scope
/// stay.
fn rebuilt(current: &ScopePolicy, hosts: Option<Hosts>, rules: Vec<ScopeRule>) -> ScopePolicy {
    match hosts {
        Some(h) => with_clean_hosts(current, h.allow, h.deny, h.allow_loopback_lab),
        None => current.clone(),
    }
    .with_rules(rules)
}

/// What `parse` makes of the file at `path`, of at most `max` bytes; nothing is saved.
async fn read_scope_file<T: Send + 'static>(
    path: std::path::PathBuf,
    max: u64,
    parse: impl FnOnce(&str) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(move || {
        let limits = domain::ImportLimits {
            max_file_bytes: max,
            ..domain::ImportLimits::default()
        };
        let file = domain::open_import_file(&path, &limits).map_err(|e| e.to_string())?;
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut std::io::Read::take(file, max), &mut raw)
            .map_err(|e| e.to_string())?;
        parse(&raw)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// The signed scope the workspace is held to, as the page shows it.
struct HeldTo {
    scope: SignedScope,
    /// Whether the saved hosts are still its own.
    as_signed: bool,
    /// Why nothing is sent now ([`set_refusal`]).
    refusal: Option<SignedRefusal>,
}

/// A signed scope to confirm, and the name its key was first trusted under, if it was.
struct SignedImport {
    signed: SignedEngagementScope,
    known: Option<String>,
    beside: ::host::DeniedBeside,
}

/// The signed scope in `raw` and the name its key is trusted under, unless it can never be used.
fn parse_signed_scope(raw: &str) -> Result<(SignedEngagementScope, Option<String>), String> {
    let signed = SignedEngagementScope::parse(raw).map_err(|e| e.to_string())?;
    if signed.spec.not_after_ms < now_ms()
        && let Some(ended) = signed.outside_dates(now_ms())
    {
        return Err(ended.to_string());
    }
    let signers = policy::scope_signers().map_err(|e| e.to_string())?;
    let known = signed.signer(&signers).map(|signer| signer.name.clone());
    Ok((signed, known))
}

/// Ask the person to confirm the signed scope that `read` gives.
fn confirm_signed(
    app: &App,
    read: impl Future<Output = Result<(SignedEngagementScope, Option<String>), String>> + Send + 'static,
) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        async move {
            let (signed, known) = read.await?;
            let beside = host.denied_beside(&signed).await?;
            Ok::<_, String>(SignedImport {
                signed,
                known,
                beside,
            })
        },
        |app, _, result| match result {
            Ok(found) => app.target_scope.signed_import = Some(found),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("scope.signed.not_read", &[("error", &e)]),
            ),
        },
    );
}

/// The kept hosts a confirmation names one by one.
const KEPT_NAMED: usize = 5;

/// What an import keeps denied, in words; `None` when that is nothing.
fn kept_words(cx: &Cx, beside: &::host::DeniedBeside) -> Option<String> {
    let mut parts = Vec::new();
    let named = beside.hosts.len().min(KEPT_NAMED);
    if named > 0 {
        let hosts = beside.hosts[..named].join(", ");
        let more = beside.hosts.len() - named;
        parts.push(if more > 0 {
            cx.format(
                "scope.signed.kept_more",
                &[("hosts", &hosts), ("count", &more)],
            )
        } else {
            hosts
        });
    }
    let rules = beside.rules.len();
    if rules > 0 {
        parts.push(cx.plural(
            "scope.signed.kept_rules",
            rules as f64,
            &[("count", &rules)],
        ));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

impl Host {
    /// The scope as the running app holds it, and whether out-of-scope traffic is recorded.
    pub fn scope_load(&self) -> impl Future<Output = Loaded> + Send + 'static {
        let store = self.store.clone();
        let scope = Arc::clone(&self.scope);
        async move {
            let policy = scope.lock().await.clone();
            let held = policy.signed_scope().is_some();
            let (record_out_of_scope, held_problem) = tokio::task::spawn_blocking(move || {
                let problem = if held {
                    None
                } else {
                    policy::held_file_problem()
                };
                (records_out_of_scope(&store), problem)
            })
            .await
            .unwrap_or_default();
            Loaded {
                policy,
                record_out_of_scope,
                held_problem,
            }
        }
    }

    /// Replace the scope's hosts (when given) and rules with `edit` applied to the current
    /// rules, under one lock: hand it to the running proxy, save it, and tell the bus. Hosts
    /// and rules that name no host are refused.
    pub fn scope_save(
        &self,
        hosts: Option<Hosts>,
        edit: impl FnOnce(Vec<ScopeRuleSpec>) -> Vec<ScopeRuleSpec> + Send + 'static,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let proxy = Arc::clone(&self.proxy);
        let socks5 = Arc::clone(&self.active_socks5);
        async move {
            if let Some(hosts) = &hosts {
                check_host_entries(&hosts.allow, &hosts.deny).map_err(|e| e.to_string())?;
            }
            {
                let mut guard = scope.lock().await;
                let current = guard.rules().iter().map(|r| r.spec().clone()).collect();
                let rules = compile_rules(edit(current))
                    .map_err(|(rule, e)| format!("Rule {rule}: {e}"))?;
                let candidate = rebuilt(&guard, hosts, rules);
                save_desktop_scope(&store, &candidate)?;
                *guard = candidate;
                if let Some(running) = proxy.lock().await.as_ref() {
                    running.update_scope(proxy_scope(&store, &guard));
                }
                if let Some(running) = socks5.lock().await.as_ref() {
                    running.update_scope(guard.for_operator());
                }
            }
            bus.publish(
                Actor::Operator,
                EventKind::AssetUpdated,
                "Updated workspace scope policy",
            );
            Ok(())
        }
    }
}

// ---- The draft ---------------------------------------------------------------------------

/// The hosts of a typed field: split at commas and spaces, trimmed and lower-cased, as the
/// scope compares them, repeats dropped.
pub fn hosts_in(entry: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for h in entry
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
    {
        if !out.contains(&h) {
            out.push(h);
        }
    }
    out
}

/// The draft rules with each typed port applied: empty is any port, else 1-65535. A port
/// that is neither is an error naming the rule, so it never saves as "any port".
pub fn rules_with_ports(
    rules: &[ScopeRuleSpec],
    ports: &[String],
) -> Result<Vec<ScopeRuleSpec>, String> {
    rules
        .iter()
        .enumerate()
        .map(|(i, rule)| {
            let typed = ports.get(i).map_or("", |p| p.trim());
            let port = if typed.is_empty() {
                None
            } else {
                match typed.parse::<u16>() {
                    Ok(p) if p > 0 => Some(p),
                    _ => {
                        return Err(format!(
                            "Rule {}: port \"{typed}\" is not a number from 1 to 65535.",
                            i + 1
                        ));
                    }
                }
            };
            Ok(ScopeRuleSpec {
                port,
                ..rule.clone()
            })
        })
        .collect()
}

fn empty_rule() -> ScopeRuleSpec {
    ScopeRuleSpec {
        kind: ScopeRuleKind::Include,
        enabled: true,
        protocol: ScopeProtocol::Any,
        host: String::new(),
        host_regex: false,
        port: None,
        path: String::new(),
    }
}

/// A rule as one line: `https://shop.example:8443/api`, a regex host between slashes.
pub fn rule_pattern(spec: &ScopeRuleSpec) -> String {
    let scheme = match spec.protocol {
        ScopeProtocol::Any => "",
        ScopeProtocol::Http => "http://",
        ScopeProtocol::Https => "https://",
    };
    let host = if spec.host_regex {
        format!("/{}/", spec.host)
    } else {
        spec.host.clone()
    };
    let port = spec.port.map_or_else(String::new, |p| format!(":{p}"));
    format!("{scheme}{host}{port}{}", spec.path)
}

/// The scope as last read or saved.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Saved {
    hosts: Hosts,
    rules: Vec<ScopeRuleSpec>,
}

#[derive(Default)]
pub struct State {
    /// `None` until the first read.
    saved: Option<Saved>,
    /// The saved hosts and rules that do not work.
    broken: Vec<UnreadableEntry>,
    loading: bool,
    allow_text: String,
    deny_text: String,
    loopback: bool,
    passive_only_lock: bool,
    rules: Vec<ScopeRuleSpec>,
    /// The port typed in each draft rule, kept as typed so a bad value stays visible and
    /// blocks the save instead of turning into "any port".
    rule_ports: Vec<String>,
    /// The rule open in its panel.
    editing: Option<usize>,
    /// `None` until read.
    record: Option<bool>,
    /// How many times the record switch was set, and how many of those are not stored yet: a
    /// read that either overlaps may hold the value from before.
    record_changes: u32,
    record_writes: u32,
    saving: bool,
    /// Rules read from a Burp options file, waiting for the operator to confirm them.
    import: Option<BurpScope>,
    signed: Option<HeldTo>,
    /// [`Loaded::held_problem`].
    held_problem: Option<String>,
    /// A signed scope waiting for the operator to confirm it.
    signed_import: Option<SignedImport>,
    /// Removing the signed scope waits for the operator to confirm it.
    signed_remove: bool,
    /// That the clock is right waits for the operator to confirm it.
    signed_clock: bool,
    /// The tester's URL.
    test_url: String,
}

impl State {
    fn hosts(&self) -> Hosts {
        Hosts {
            allow: hosts_in(&self.allow_text),
            deny: hosts_in(&self.deny_text),
            allow_loopback_lab: self.loopback,
        }
    }

    /// The draft rules as they would save, or why they cannot.
    fn draft_rules(&self) -> Result<Vec<ScopeRuleSpec>, String> {
        rules_with_ports(&self.rules, &self.rule_ports)
    }

    /// The draft differs from what is saved.
    pub fn dirty(&self) -> bool {
        self.saved.as_ref().is_some_and(|saved| {
            saved.hosts != self.hosts() || self.draft_rules().as_ref() != Ok(&saved.rules)
        })
    }

    /// "2 allowed, 3 denied" for the draft.
    pub fn count_words(&self, words: &Strings) -> String {
        let h = self.hosts();
        words.format(
            "scope.count",
            &[("allowed", &h.allow.len()), ("denied", &h.deny.len())],
        )
    }

    /// The first draft rule whose typed port is not one, and what was typed.
    fn bad_port(&self) -> Option<(usize, &str)> {
        self.rule_ports
            .iter()
            .take(self.rules.len())
            .enumerate()
            .find_map(|(i, p)| {
                let typed = p.trim();
                (!typed.is_empty() && !matches!(typed.parse::<u16>(), Ok(n) if n > 0))
                    .then_some((i + 1, typed))
            })
    }

    /// Imported rules are waiting for confirmation.
    #[cfg(test)]
    pub fn importing_rules(&self) -> bool {
        self.import.is_some()
    }

    pub fn passive_only_lock(&self) -> bool {
        self.passive_only_lock
    }

    pub fn saving(&self) -> bool {
        self.saving
    }

    /// The rules as saved.
    pub fn saved_rules(&self) -> &[ScopeRuleSpec] {
        self.saved.as_ref().map_or(&[], |s| &s.rules)
    }

    /// A save of `sent` finished: that is what is saved now, whatever the draft holds.
    fn saved_as(&mut self, sent: Saved) {
        self.saved = Some(sent);
    }

    fn set_rules(&mut self, rules: Vec<ScopeRuleSpec>) {
        self.rule_ports = rules
            .iter()
            .map(|r| r.port.map(|p| p.to_string()).unwrap_or_default())
            .collect();
        self.rules = rules;
        self.editing = None;
    }
}

// ---- Lifecycle and actions ---------------------------------------------------------------

pub fn opened(app: &mut App, _act: &mut Act) {
    ensure_loaded(app);
}

/// Read the scope unless it has been read or is being read.
pub fn ensure_loaded(app: &mut App) {
    if app.target_scope.saved.is_none() && !app.target_scope.loading {
        revert(app);
    }
}

/// A scope change made elsewhere (a row menu) shows here unless the draft has edits.
pub fn on_event(app: &mut App, _act: &mut Act, ev: &WorkspaceEvent) {
    if ev.kind == EventKind::AssetUpdated {
        on_lag(app);
    }
}

/// The bus dropped events: the scope is read again unless the draft has edits.
pub fn on_lag(app: &mut App) {
    if app.target_scope.saved.is_some() && !app.target_scope.dirty() {
        revert(app);
    }
}

/// Read the scope again, dropping unsaved edits.
pub fn revert(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.target_scope.loading = true;
    let apply = reading(app);
    app.spawn(host.scope_load(), move |app, _, loaded| apply(app, loaded));
}

/// What to do with the scope a read that starts now brings back.
fn reading(app: &App) -> impl FnOnce(&mut App, Loaded) + Send + 'static {
    let changes = app.target_scope.record_changes;
    let writing = app.target_scope.record_writes > 0;
    move |app, loaded| {
        let policy = loaded.policy;
        let saved = Saved {
            hosts: Hosts {
                allow: policy.allow_hosts().to_vec(),
                deny: policy.deny_hosts().to_vec(),
                allow_loopback_lab: policy.allow_loopback_lab(),
            },
            rules: policy.rules().iter().map(|r| r.spec().clone()).collect(),
        };
        let s = &mut app.target_scope;
        s.loading = false;
        s.passive_only_lock = policy.passive_only_lock();
        s.signed = policy.signed_scope().map(|scope| HeldTo {
            scope: scope.clone(),
            as_signed: policy.is_as_signed(),
            refusal: policy.signed_refusal_why(),
        });
        s.held_problem = loaded.held_problem;
        s.broken = policy.unreadable_entries();
        s.allow_text = saved.hosts.allow.join(", ");
        s.deny_text = saved.hosts.deny.join(", ");
        s.loopback = saved.hosts.allow_loopback_lab;
        s.set_rules(saved.rules.clone());
        if !writing && s.record_changes == changes {
            s.record = Some(loaded.record_out_of_scope);
        }
        s.saved = Some(saved);
    }
}

/// Save the draft: hosts, switches and rules together.
pub fn save(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.target_scope.saving {
        return;
    }
    // A bad port is the one reason a draft cannot be read, and a rule that does not compile
    // the one the save would refuse it for: both are said here, in the window's language.
    let checked =
        match app.target_scope.bad_port() {
            Some((rule, typed)) => {
                Err(app.format("scope.bad_port", &[("rule", &rule), ("port", &typed)]))
            }
            None => app.target_scope.draft_rules().and_then(|rules| {
                match compile_rules(rules.clone()) {
                    Ok(_) => Ok(rules),
                    Err((rule, e)) => {
                        Err(app.format("scope.bad_rule", &[("rule", &rule), ("error", &e)]))
                    }
                }
            }),
        };
    let rules = match checked {
        Ok(rules) => rules,
        Err(e) => {
            app.toast(
                Tone::Danger,
                app.format("scope.not_saved", &[("error", &e)]),
            );
            return;
        }
    };
    app.target_scope.saving = true;
    let hosts = app.target_scope.hosts();
    let sent = Saved {
        hosts: hosts.clone(),
        rules: rules.clone(),
    };
    app.spawn(
        host.scope_save(Some(hosts), move |_| rules),
        move |app, _, result| {
            app.target_scope.saving = false;
            match result {
                Ok(()) => {
                    app.toast(Tone::Success, app.text("scope.saved"));
                    // What was sent is now saved; edits typed meanwhile stay in the draft and
                    // keep the Save bar dirty.
                    app.target_scope.saved_as(sent);
                    // The save's own event finds the draft still dirty when it comes first, and
                    // the save can change what the page says of the signed scope.
                    on_lag(app);
                }
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("scope.not_saved", &[("error", &e)]),
                ),
            }
        },
    );
}

/// Change the saved rules with `edit` (Site map's row menu), keeping the hosts; `notice` is the
/// toast when it saves. The draft is read again after unless it has edits.
pub fn edit_rules(
    app: &mut App,
    edit: impl FnOnce(Vec<ScopeRuleSpec>) -> Vec<ScopeRuleSpec> + Send + 'static,
    notice: String,
) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(
        host.scope_save(None, edit),
        move |app, _, result| match result {
            Ok(()) => {
                app.toast(Tone::Success, notice);
                on_lag(app);
            }
            Err(e) => app.toast(
                Tone::Danger,
                app.format("scope.not_saved", &[("error", &e)]),
            ),
        },
    );
}

/// How many rules the saved scope has.
pub fn saved_rule_count(app: &App) -> usize {
    app.target_scope.saved_rules().len()
}

/// The tag of the native open panel "Import Burp scope" asks for.
const BURP_SCOPE_TAG: &str = "scope-burp";

/// The tag of the native open panel "Import signed scope" asks for.
const SIGNED_SCOPE_TAG: &str = "scope-signed";

/// The file the open panel chose is read, and what it holds shown for confirmation.
pub fn on_file_choice(app: &mut App, _act: &mut Act, choice: &weft::FileChoice) {
    let Some(path) = choice.paths.first().cloned() else {
        return;
    };
    if choice.tag == BURP_SCOPE_TAG {
        app.spawn(
            read_scope_file(path, MAX_BURP_SCOPE_BYTES, |raw| {
                parse_burp_scope(raw).map_err(|e| e.to_string())
            }),
            |app, _, result| match result {
                Ok(found) => app.target_scope.import = Some(found),
                Err(e) => app.toast(
                    Tone::Danger,
                    app.format("scope.import.not_read", &[("error", &e)]),
                ),
            },
        );
    } else if choice.tag == SIGNED_SCOPE_TAG {
        confirm_signed(
            app,
            read_scope_file(path, MAX_SIGNED_SCOPE_BYTES, parse_signed_scope),
        );
    }
}

/// Add the confirmed rules to the saved scope, leaving out those already there.
fn add_imported(app: &mut App) {
    let Some(found) = app.target_scope.import.take() else {
        return;
    };
    let new: Vec<ScopeRuleSpec> = found.rules.iter().map(|r| r.spec().clone()).collect();
    let notice = app.text("scope.import.added");
    edit_rules(
        app,
        move |mut rules| {
            for rule in new {
                if !rules.contains(&rule) {
                    rules.push(rule);
                }
            }
            rules
        },
        notice,
    );
}

fn import_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    let Some(found) = &app.target_scope.import else {
        return Vec::new();
    };
    let intro = if found.rules.is_empty() {
        cx.text("scope.import.nothing")
    } else {
        cx.text("scope.import.intro")
    };
    let mut dialog = ui::dialog("scope-import", cx.text("scope.import.title"))
        .width(520.0)
        .scroll_fields()
        .field(ui::text::body(t, intro).w_full());
    for (i, warning) in found.warnings.iter().enumerate() {
        dialog = dialog.field(
            ui::text::body(t, warning.clone())
                .key(format!("scope-import-warning-{i}"))
                .w_full(),
        );
    }
    for (i, rule) in found.rules.iter().enumerate() {
        dialog = dialog.field(
            ui::text::body(t, rule.spec().to_string())
                .key(format!("scope-import-rule-{i}"))
                .w_full(),
        );
    }
    for (i, note) in found.notes.iter().enumerate() {
        dialog = dialog.field(
            ui::text::body(t, note.clone())
                .key(format!("scope-import-note-{i}"))
                .color(t.colors.text_muted)
                .w_full(),
        );
    }
    let dialog = match found.rules.len() {
        0 => dialog.close_only(cx.text("ui.close")),
        n => dialog.primary(
            cx.plural("scope.import.add", n as f64, &[("count", &n)]),
            |s: &mut App, _| add_imported(s),
        ),
    };
    dialog
        .on_dismiss(|s: &mut App, _| s.target_scope.import = None)
        .build(cx)
}

// ---- The signed scope --------------------------------------------------------------------

/// Trust the key of the confirmed signed scope and make it the workspace's scope.
fn take_signed(app: &mut App) {
    let (Some(host), Some(found)) = (app.host.clone(), app.target_scope.signed_import.take())
    else {
        return;
    };
    after_signed_change(
        app,
        host.take_signed_scope(found.signed),
        "scope.signed.taken",
    );
}

/// Keep the hosts and let the signed scope and its dates go.
fn drop_signed(app: &mut App) {
    app.target_scope.signed_remove = false;
    let Some(host) = app.host.clone() else { return };
    after_signed_change(app, host.drop_signed_scope(), "scope.signed.removed");
}

/// The person says that the clock is right now.
fn accept_clock(app: &mut App) {
    app.target_scope.signed_clock = false;
    let Some(host) = app.host.clone() else { return };
    after_signed_change(app, host.accept_clock(), "scope.signed.clock_taken");
}

/// What the signed scope refuses began or ended while the page was open.
pub fn set_refusal(app: &mut App, refusal: Option<SignedRefusal>) {
    if let Some(held) = &mut app.target_scope.signed {
        held.refusal = refusal;
    }
}

fn after_signed_change(
    app: &mut App,
    change: impl Future<Output = Result<(), String>> + Send + 'static,
    done: &'static str,
) {
    app.spawn(change, move |app, _, result| {
        match result {
            Ok(()) => app.toast(Tone::Success, app.text(done)),
            Err(e) => app.toast(
                Tone::Danger,
                app.format("scope.not_saved", &[("error", &e)]),
            ),
        }
        on_lag(app);
    });
}

/// Why nothing is sent now, in two words and in full.
pub fn refusal_words(words: &Strings, refusal: &SignedRefusal) -> (&'static str, Tone, String) {
    let at = |key: &str, at: i64| words.format(key, &[("time", &scope_time_text(at))]);
    match refusal {
        SignedRefusal::NotStarted { at_ms, .. } => (
            "scope.signed.not_started",
            Tone::Warning,
            at("scope.signed.not_started_why", *at_ms),
        ),
        SignedRefusal::Ended { at_ms, .. } => (
            "scope.signed.ended",
            Tone::Danger,
            at("scope.signed.ended_why", *at_ms),
        ),
        SignedRefusal::Untrusted { .. } => (
            "scope.signed.untrusted",
            Tone::Danger,
            words.get("scope.signed.untrusted_why").to_string(),
        ),
        SignedRefusal::Unusable(why) => (
            "scope.signed.unusable",
            Tone::Danger,
            words.format("scope.signed.unusable_why", &[("error", why)]),
        ),
        SignedRefusal::ClockBehind { seen_ms, .. } => (
            "scope.signed.clock",
            Tone::Danger,
            at("scope.signed.clock_why", *seen_ms),
        ),
        SignedRefusal::NoClock => (
            "scope.signed.clock",
            Tone::Danger,
            words.get("scope.signed.no_clock_why").to_string(),
        ),
    }
}

/// The Signed scope group: what the workspace is held to, or how to get one.
fn signed_group(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.target_scope;
    let panel_title = cx.text("scope.signed.panel_title").to_string();
    let import = ui::button(
        cx,
        "scope-signed-import",
        cx.text("scope.signed.import"),
        Kind::Quiet,
    )
    .disabled(app.host.is_none() || s.dirty())
    .on_press(move |_: &mut App, act: &mut Act| {
        act.open_panel(
            SIGNED_SCOPE_TAG,
            weft::OpenOptions::new().title(panel_title.as_str()),
        );
    })
    .build(cx)
    .tooltip(if s.dirty() {
        cx.text("scope.edits_first")
    } else {
        cx.text("scope.signed.import_about")
    });
    let title = cx.text("scope.signed.title");
    let Some(HeldTo {
        scope: held,
        as_signed,
        refusal,
    }) = &s.signed
    else {
        let about = s.held_problem.as_ref().map_or_else(
            || cx.text("scope.signed.about").to_string(),
            |problem| cx.format("scope.signed.held_problem", &[("error", problem)]),
        );
        return form::section(
            cx,
            "scope-signed",
            title,
            None,
            [form::row(
                cx,
                "scope-signed-none",
                size,
                cx.text("scope.signed.none"),
                about,
                import,
            )],
        );
    };

    let (state, tone, mut whys) = match refusal {
        Some(refusal) => {
            let (state, tone, why) = refusal_words(cx.strings(), refusal);
            (state, tone, vec![why])
        }
        None => ("scope.signed.in_force", Tone::Success, Vec::new()),
    };
    let mut tags = vec![ui::tag(cx, cx.text(state), tone).shrink(0.0)];
    if matches!(held, SignedScope::Trusted(_)) && !as_signed {
        tags.push(ui::tag(cx, cx.text("scope.signed.changed"), Tone::Warning).shrink(0.0));
        whys.push(cx.text("scope.signed.changed_why").to_string());
    }
    let (name, dates) = held.scope().map_or_else(
        || (title.to_string(), String::new()),
        |signed| {
            let spec = &signed.spec;
            (
                cx.format(
                    "scope.signed.by",
                    &[
                        ("engagement", &spec.engagement_id),
                        ("issuer", &spec.issuer),
                    ],
                ),
                signed_dates(cx, signed),
            )
        },
    );
    let mut rows = vec![form::row(
        cx,
        "scope-signed-state",
        size,
        &name,
        dates,
        row().gap(tk.gap).children(tags),
    )];
    // A key forgotten while the page was open leaves the scope as it was read.
    let trust = match (held, refusal) {
        (
            SignedScope::Untrusted(signed) | SignedScope::Trusted(signed),
            Some(SignedRefusal::Untrusted { .. }),
        ) => Some(signed.as_ref().clone()),
        _ => None,
    };
    let clock = matches!(refusal, Some(SignedRefusal::ClockBehind { .. })).then(|| {
        ui::button(
            cx,
            "scope-signed-clock",
            cx.text("scope.signed.clock_right"),
            Kind::Quiet,
        )
        .on_press(|app: &mut App, _| app.target_scope.signed_clock = true)
        .build(cx)
    });
    let buttons = row()
        .w_full()
        .gap(tk.gap)
        .align(Align::Center)
        .children(trust.map(|signed| {
            ui::button(
                cx,
                "scope-signed-trust",
                cx.text("scope.signed.review_key"),
                Kind::Quiet,
            )
            .disabled(s.dirty())
            .on_press(move |app: &mut App, _| {
                confirm_signed(app, std::future::ready(Ok((signed.clone(), None))));
            })
            .build(cx)
        }))
        .children(clock)
        .child(import)
        .child(
            ui::button(
                cx,
                "scope-signed-remove",
                cx.text("scope.signed.remove"),
                Kind::Quiet,
            )
            .disabled(s.dirty())
            .on_press(|app: &mut App, _| app.target_scope.signed_remove = true)
            .build(cx),
        );
    rows.push(
        col()
            .key("scope-signed-why")
            .w_full()
            .pad_xy(0.0, tk.block)
            .gap(tk.block)
            .children(whys.into_iter().enumerate().map(|(i, why)| {
                ui::text::body(t, why)
                    .key(format!("scope-signed-why-{i}"))
                    .w_full()
                    .max_lines(6)
            }))
            .child(buttons),
    );
    form::section(cx, "scope-signed", title, None, rows)
}

fn signed_dates(cx: &Cx, signed: &SignedEngagementScope) -> String {
    cx.format(
        "scope.signed.dates",
        &[
            ("from", &scope_time_text(signed.spec.not_before_ms)),
            ("until", &scope_time_text(signed.spec.not_after_ms)),
        ],
    )
}

/// The signed scope that was read, in full, before it becomes the workspace's scope.
fn signed_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let t = cx.theme();
    if app.target_scope.signed_remove {
        return ui::dialog("scope-signed-drop", cx.text("scope.signed.remove_title"))
            .field(ui::text::body(t, cx.text("scope.signed.remove_about")).w_full())
            .danger(true)
            .primary(cx.text("scope.signed.remove"), |s: &mut App, _| {
                drop_signed(s);
            })
            .on_dismiss(|s: &mut App, _| s.target_scope.signed_remove = false)
            .build(cx);
    }
    if app.target_scope.signed_clock
        && let Some(HeldTo {
            scope,
            refusal: Some(SignedRefusal::ClockBehind { seen_ms, .. }),
            ..
        }) = &app.target_scope.signed
    {
        let (now, seen) = (scope_time_text(now_ms()), scope_time_text(*seen_ms));
        let ended = scope
            .scope()
            .and_then(|signed| signed.outside_dates(*seen_ms));
        let mut about = cx.format(
            "scope.signed.clock_about",
            &[("time", &now), ("seen", &seen)],
        );
        if matches!(ended, Some(SignedRefusal::Ended { .. })) {
            about = format!("{} {about}", cx.text("scope.signed.clock_ended"));
        }
        return ui::dialog(
            "scope-signed-clock-ask",
            cx.text("scope.signed.clock_title"),
        )
        .field(ui::text::body(t, about).w_full())
        .primary(cx.text("scope.signed.clock_yes"), |s: &mut App, _| {
            accept_clock(s);
        })
        .on_dismiss(|s: &mut App, _| s.target_scope.signed_clock = false)
        .build(cx);
    }
    let Some(found) = &app.target_scope.signed_import else {
        return Vec::new();
    };
    let held = app.target_scope.signed.as_ref().map(|held| &held.scope);
    let running = match held {
        None if found.signed.outside_dates(now_ms()).is_some() => {
            Some("scope.signed.take_first_waits")
        }
        None => Some("scope.signed.take_first"),
        Some(held)
            if held
                .scope()
                .is_some_and(|held| held.signature_hex == found.signed.signature_hex) =>
        {
            None
        }
        Some(_) => Some("scope.signed.take_stops"),
    };
    let spec = &found.signed.spec;
    let fact = |key: &str, label: &str, text: String| {
        form::field(cx, key, label, ui::text::body(t, text).w_full())
    };
    let mut dialog = ui::dialog("scope-signed-take", cx.text("scope.signed.take_title"))
        .width(560.0)
        .scroll_fields()
        .field(ui::text::body(t, cx.text("scope.signed.take_about")).w_full())
        .field(
            ui::text::body(t, {
                let end = cx.text("scope.signed.take_end");
                running.map_or_else(
                    || end.to_string(),
                    |running| format!("{} {end}", cx.text(running)),
                )
            })
            .key("scope-signed-take-stops")
            .w_full(),
        )
        .field(fact(
            "scope-signed-take-who",
            cx.text("scope.signed.engagement"),
            cx.format(
                "scope.signed.by",
                &[
                    ("engagement", &spec.engagement_id),
                    ("issuer", &spec.issuer),
                ],
            ),
        ))
        .field(fact(
            "scope-signed-take-when",
            cx.text("scope.signed.when"),
            signed_dates(cx, &found.signed),
        ))
        .field(fact(
            "scope-signed-take-allow",
            cx.text(ALLOW_LABEL),
            spec.allow_hosts.join(", "),
        ));
    if !spec.deny_hosts.is_empty() {
        dialog = dialog.field(fact(
            "scope-signed-take-deny",
            cx.text(DENY_LABEL),
            spec.deny_hosts.join(", "),
        ));
    }
    if let Some(kept) = kept_words(cx, &found.beside) {
        dialog = dialog.field(fact(
            "scope-signed-take-kept",
            cx.text("scope.signed.kept"),
            kept,
        ));
    }
    for (on, key, label) in [
        (
            spec.allow_loopback_lab,
            "scope-signed-take-lab",
            LOOPBACK_LABEL,
        ),
        (spec.passive_only_lock, "scope-signed-take-lock", LOCK_LABEL),
    ] {
        if on {
            dialog = dialog.field(ui::text::body(t, cx.text(label)).key(key).w_full());
        }
    }
    dialog = dialog.field(form::field(
        cx,
        "scope-signed-take-key",
        cx.text("scope.signed.key"),
        ui::text::data(t, found.signed.public_key.clone())
            .w_full()
            .max_lines(u32::MAX),
    ));
    let action = if let Some(known) = &found.known {
        // A trusted key can sign under any name: the one the person checked is said too.
        if *known != spec.issuer {
            dialog = dialog.field(
                ui::text::body(
                    t,
                    cx.format(
                        "scope.signed.known_as",
                        &[("known", known), ("issuer", &spec.issuer)],
                    ),
                )
                .key("scope-signed-take-known")
                .w_full(),
            );
        }
        "scope.signed.take"
    } else {
        dialog = dialog.field(
            ui::text::body(
                t,
                cx.format("scope.signed.compare_key", &[("issuer", &spec.issuer)]),
            )
            .key("scope-signed-take-compare")
            .w_full()
            .max_lines(6),
        );
        "scope.signed.trust_and_take"
    };
    dialog
        .primary(cx.text(action), |s: &mut App, _| take_signed(s))
        .on_dismiss(|s: &mut App, _| s.target_scope.signed_import = None)
        .build(cx)
}

/// Whether the proxy records out-of-scope traffic; `None` until read.
pub fn records(app: &App) -> Option<bool> {
    app.target_scope.record
}

/// Save whether the proxy records out-of-scope traffic and apply it to the running proxy. The
/// switch (or the checked menu entry) shows the new state, so only a failure toasts.
pub fn set_record(app: &mut App, record: bool) {
    let Some(host) = app.host.clone() else { return };
    let before = app.target_scope.record;
    app.target_scope.record = Some(record);
    app.target_scope.record_changes += 1;
    app.target_scope.record_writes += 1;
    app.spawn(
        host.set_record_out_of_scope(record),
        move |app, _, result| {
            app.target_scope.record_writes -= 1;
            if let Err(e) = result {
                app.target_scope.record = before;
                app.toast(
                    Tone::Danger,
                    app.format("scope.capture_not_saved", &[("error", &e)]),
                );
            }
        },
    );
}

fn add_rule(app: &mut App, act: &mut Act) {
    let s = &mut app.target_scope;
    s.rules.push(empty_rule());
    s.rule_ports.push(String::new());
    s.editing = Some(s.rules.len() - 1);
    act.focus("scope-rule-host:input");
}

fn delete_rule(app: &mut App, at: usize) {
    let s = &mut app.target_scope;
    if at < s.rules.len() {
        s.rules.remove(at);
        if at < s.rule_ports.len() {
            s.rule_ports.remove(at);
        }
    }
    s.editing = None;
}

fn edit_rule(app: &mut App, f: impl FnOnce(&mut ScopeRuleSpec)) {
    let s = &mut app.target_scope;
    if let Some(rule) = s.editing.and_then(|at| s.rules.get_mut(at)) {
        f(rule);
    }
}

// ---- The tester --------------------------------------------------------------------------

/// What the tester says about a URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub in_scope: bool,
    pub reason: String,
}

/// An enabled include rule that matches every host: probes one rule against the rest.
fn match_all() -> Option<ScopeRule> {
    ScopeRule::try_from(ScopeRuleSpec {
        host: ".*".to_string(),
        host_regex: true,
        ..empty_rule()
    })
    .ok()
}

/// Whether `url` is in scope under `hosts` and `rules`, as automated tools judge it, and the
/// host or rule that decided. Each candidate is probed alone so the answer names it.
pub fn verdict(
    words: &Strings,
    hosts: &Hosts,
    rules: &[ScopeRuleSpec],
    url: &str,
) -> Result<Verdict, String> {
    let compiled = compile_rules(rules.to_vec())
        .map_err(|(rule, e)| words.format("scope.bad_rule", &[("rule", &rule), ("error", &e)]))?;
    let all = match_all().ok_or_else(|| words.get("scope.test.no_probe").to_string())?;
    let open = |deny: Vec<String>, extra: Vec<ScopeRule>| {
        let mut rs = vec![all.clone()];
        rs.extend(extra);
        ScopePolicy::new(Vec::new(), deny, false).with_rules(rs)
    };
    let found = |in_scope: bool, reason: String| Ok(Verdict { in_scope, reason });
    if !open(Vec::new(), Vec::new()).url_in_scope(url) {
        return found(false, words.get("scope.test.not_url").to_string());
    }
    let by_rule = |key: &str, i: usize, spec: &ScopeRuleSpec| {
        words.format(key, &[("rule", &(i + 1)), ("pattern", &rule_pattern(spec))])
    };
    for d in &hosts.deny {
        if !open(vec![d.clone()], Vec::new()).url_in_scope(url) {
            return found(false, words.format("scope.test.denied", &[("host", d)]));
        }
    }
    for (i, rule) in compiled.iter().enumerate() {
        if rule.spec().enabled
            && rule.spec().kind == ScopeRuleKind::Exclude
            && !open(Vec::new(), vec![rule.clone()]).url_in_scope(url)
        {
            return found(false, by_rule("scope.test.excluded", i, rule.spec()));
        }
    }
    for a in &hosts.allow {
        if ScopePolicy::new(vec![a.clone()], Vec::new(), false).url_in_scope(url) {
            return found(true, words.format("scope.test.allowed", &[("host", a)]));
        }
    }
    for (i, rule) in compiled.iter().enumerate() {
        if rule.spec().enabled
            && rule.spec().kind == ScopeRuleKind::Include
            && ScopePolicy::new(Vec::new(), Vec::new(), false)
                .with_rules(vec![rule.clone()])
                .url_in_scope(url)
        {
            return found(true, by_rule("scope.test.included", i, rule.spec()));
        }
    }
    let unscoped = hosts.allow.is_empty()
        && !rules
            .iter()
            .any(|r| r.enabled && r.kind == ScopeRuleKind::Include);
    let key = if unscoped {
        "scope.test.unscoped"
    } else {
        "scope.test.no_match"
    };
    found(false, words.get(key).to_string())
}

// ---- Controls shared with Settings -------------------------------------------------------

/// Under a field or the rules: the saved entries that do not work, of those `here`, and what
/// each does.
fn broken_notes(
    app: &App,
    cx: &Cx,
    key: &str,
    here: impl Fn(&UnreadableEntry) -> bool,
) -> Vec<El<App>> {
    let t = cx.theme();
    app.target_scope
        .broken
        .iter()
        .filter(|entry| here(entry))
        .enumerate()
        .map(|(i, entry)| {
            let words = match entry.place {
                EntryPlace::Rule(at) => cx.format(
                    "scope.bad_rule",
                    &[("rule", &(at + 1)), ("error", &entry.why)],
                ),
                EntryPlace::Allow | EntryPlace::Deny => entry.why.clone(),
            };
            let does = if entry.blocks {
                "scope.broken.blocks"
            } else {
                "scope.broken.ignored"
            };
            ui::text::caption(t, format!("{words}. {}", cx.text(does)))
                .key(format!("{key}-broken-{i}"))
                .color(t.colors.danger)
                .w_full()
                .max_lines(4)
        })
        .collect()
}

/// The allowed (or with `deny`, the denied) hosts field, keyed `key`.
pub fn hosts_field(app: &App, cx: &Cx, key: &str, deny: bool) -> El<App> {
    let s = &app.target_scope;
    let (label, value, placeholder) = if deny {
        (
            DENY_LABEL,
            &s.deny_text,
            "prod.example.com, billing.target.local",
        )
    } else {
        (ALLOW_LABEL, &s.allow_text, "127.0.0.1:3000, *.target.local")
    };
    let field = ui::field(cx, key, cx.text(label), value.clone())
        .placeholder(placeholder)
        .on_change(move |s: &mut App, _, v| {
            if deny {
                s.target_scope.deny_text = v;
            } else {
                s.target_scope.allow_text = v;
            }
        })
        .on_submit(|s: &mut App, _| save(s))
        .build(cx)
        .w_full();
    let place = if deny {
        EntryPlace::Deny
    } else {
        EntryPlace::Allow
    };
    let notes = broken_notes(app, cx, key, |entry| {
        entry.place == place && value.contains(&entry.entry)
    });
    if notes.is_empty() {
        return field;
    }
    col().w_full().gap(space::SM).child(field).children(notes)
}

/// The allow-loopback switch, keyed `key`.
pub fn loopback_switch(app: &App, cx: &Cx, key: &str) -> El<App> {
    ui::switch(key, cx.text(LOOPBACK_LABEL))
        .hide_label()
        .on(app.target_scope.loopback)
        .on_change(|s: &mut App, _, on| s.target_scope.loopback = on)
        .build(cx)
}

/// The record-out-of-scope switch, keyed `key`; it saves as it flips.
pub fn record_switch(app: &App, cx: &Cx, key: &str) -> El<App> {
    let record = app.target_scope.record;
    ui::switch(key, cx.text(RECORD_LABEL))
        .hide_label()
        .on(record == Some(true))
        .disabled(record.is_none())
        .on_change(|s: &mut App, _, on| set_record(s, on))
        .build(cx)
}

/// The catalog keys of the rows Settings › Target scope shows too.
pub const ALLOW_HELP: &str = "scope.allow.help";
pub const DENY_HELP: &str = "scope.deny.help";
pub const LOOPBACK_HELP: &str = "scope.loopback.help";
pub const RECORD_HELP: &str = "scope.record.help";
pub const RULES_HELP: &str = "scope.rules.help";
pub const ALLOW_LABEL: &str = "scope.allow.label";
pub const DENY_LABEL: &str = "scope.deny.label";
pub const LOOPBACK_LABEL: &str = "scope.loopback.label";
pub const RECORD_LABEL: &str = "scope.record.label";
pub const LOCK_LABEL: &str = "scope.lock.label";
pub const RULES_LABEL: &str = "scope.rules.label";
pub const LOCK_HELP: &str = "scope.lock.help";

// ---- The pane ----------------------------------------------------------------------------

/// The island header's actions (`panes::header_actions`): read the scope again.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    vec![
        ui::chrome_button("scope-reload", cx.text("scope.reload"), Builtin::Refresh)
            .disabled(app.target_scope.loading || app.target_scope.dirty())
            .on_press(|app: &mut App, _| app.refreshing(revert))
            .build(cx)
            .tooltip(if app.target_scope.dirty() {
                cx.text("scope.edits_first")
            } else {
                cx.text("scope.reload")
            }),
    ]
}

fn tester_section(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.target_scope;
    let field = ui::field(
        cx,
        "scope-test-url",
        cx.text("scope.test.url"),
        s.test_url.clone(),
    )
    .placeholder("https://shop.example/api/cart")
    .leading_icon(Builtin::Search)
    .clearable(true)
    .on_change(|s: &mut App, _, v| s.target_scope.test_url = v)
    .build(cx)
    .w_full();
    let url = s.test_url.trim();
    let result = if url.is_empty() {
        ui::text::body(t, cx.text("scope.test.hint"))
            .color(t.colors.text_muted)
            .key("scope-test-hint")
    } else {
        let checked = match s.bad_port() {
            Some((rule, typed)) => {
                Err(cx.format("scope.bad_port", &[("rule", &rule), ("port", &typed)]))
            }
            None => s
                .draft_rules()
                .and_then(|rules| verdict(cx.strings(), &s.hosts(), &rules, url)),
        };
        let not_now = s
            .signed
            .as_ref()
            .and_then(|held| held.refusal.as_ref())
            .map(|refusal| refusal_words(cx.strings(), refusal).2);
        match checked {
            Ok(Verdict { in_scope: true, .. }) if let Some(why) = not_now => {
                test_result(cx, cx.text("scope.test.not_now"), Tone::Warning, why)
            }
            Ok(v) if v.in_scope => {
                test_result(cx, cx.text("scope.test.in_scope"), Tone::Success, v.reason)
            }
            Ok(v) => test_result(
                cx,
                cx.text("scope.test.out_of_scope"),
                Tone::Danger,
                v.reason,
            ),
            Err(e) => ui::text::body(t, cx.format("scope.test.fix_rules", &[("error", &e)]))
                .color(t.colors.danger)
                .key("scope-test-error")
                .max_lines(4),
        }
    };
    form::section(
        cx,
        "scope-test",
        cx.text("scope.test.title"),
        Some(cx.text("scope.test.about")),
        [col()
            .w_full()
            .pad_xy(0.0, Tokens::of(t).block)
            .gap(space::SM)
            .child(field)
            .child(result)],
    )
}

/// The Hosts group: what the proxy and the tools may reach. Settings › Target scope shows the
/// same rows under the same words.
fn hosts_group(app: &App, cx: &Cx, size: Size) -> El<App> {
    let s = &app.target_scope;
    let mut rows = Vec::new();
    if s.passive_only_lock {
        rows.push(form::row(
            cx,
            "scope-lock",
            size,
            cx.text(LOCK_LABEL),
            cx.text(LOCK_HELP),
            ui::tag(cx, cx.text("scope.lock.tag"), Tone::Warning),
        ));
    }
    rows.push(form::stacked(
        cx,
        "scope-row-allow",
        cx.text(ALLOW_LABEL),
        cx.text(ALLOW_HELP),
        hosts_field(app, cx, "scope-allow", false),
    ));
    rows.push(form::stacked(
        cx,
        "scope-row-deny",
        cx.text(DENY_LABEL),
        cx.text(DENY_HELP),
        hosts_field(app, cx, "scope-deny", true),
    ));
    form::section(cx, "scope-hosts", cx.text("scope.hosts"), None, rows)
}

/// What the tester says: `tag`, then `reason`.
fn test_result(cx: &Cx, tag: &str, tone: Tone, reason: String) -> El<App> {
    row()
        .key("scope-test-result")
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(ui::tag(cx, tag, tone).shrink(0.0))
        .child(
            ui::text::body(cx.theme(), reason.clone())
                .key("scope-test-reason")
                .tooltip(reason)
                .grow(1.0)
                .min_w(0.0),
        )
}

/// The Requests group: how loopback targets and out-of-scope traffic are treated.
fn requests_group(app: &App, cx: &Cx) -> El<App> {
    form::section(
        cx,
        "scope-requests",
        cx.text("scope.requests"),
        None,
        [
            form::inline(
                cx,
                "scope-row-loopback",
                cx.text(LOOPBACK_LABEL),
                cx.text(LOOPBACK_HELP),
                loopback_switch(app, cx, "scope-loopback"),
            ),
            form::inline(
                cx,
                "scope-row-record",
                cx.text(RECORD_LABEL),
                cx.text(RECORD_HELP),
                record_switch(app, cx, "scope-record"),
            ),
        ],
    )
}

fn rule_cols<'c>(cx: &'c Cx) -> [grid::Col<'c>; 6] {
    [
        grid::Col::text(cx.text("scope.rule.one"), 88.0),
        grid::Col::text(cx.text("scope.rule.protocol"), 88.0).drops(2),
        grid::Col::fill(cx.text("ui.host"), 160.0),
        grid::Col::num(cx.text("ui.port"), 64.0).drops(3),
        grid::Col::text(cx.text("ui.path"), 160.0).drops(1),
        grid::Col::text(cx.text("ui.state"), 80.0),
    ]
}

fn protocol_label<'c>(cx: &'c Cx, p: ScopeProtocol) -> &'c str {
    match p {
        ScopeProtocol::Any => cx.text("ui.any"),
        ScopeProtocol::Http => "HTTP",
        ScopeProtocol::Https => "HTTPS",
    }
}

fn rules_table(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let s = &app.target_scope;
    // The table sits inside the page's inset: its words line up with the form's labels.
    let ink = grid::Ink {
        inset: 0.0,
        ..grid::Ink::of(t)
    };
    let cols = rule_cols(cx);
    let table = grid::Table::new(&ink, &cols).fit(width);
    let lines = s
        .rules
        .iter()
        .enumerate()
        .map(|(i, rule)| {
            let ink_of = |on: bool| if on { ink.body } else { ink.muted };
            let host = if rule.host.trim().is_empty() {
                cx.text("scope.rule.no_host").to_string()
            } else if rule.host_regex {
                format!("/{}/", rule.host)
            } else {
                rule.host.clone()
            };
            let port = s
                .rule_ports
                .get(i)
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| cx.text("ui.any").to_string());
            let path = if rule.path.is_empty() {
                cx.text("scope.rule.any_path").to_string()
            } else {
                rule.path.clone()
            };
            grid::Line::new(
                format!("scope-rule-{i}"),
                vec![
                    grid::words(
                        &ink,
                        match rule.kind {
                            ScopeRuleKind::Include => cx.text("scope.rule.include"),
                            ScopeRuleKind::Exclude => cx.text("scope.rule.exclude"),
                        },
                        match rule.kind {
                            ScopeRuleKind::Include => t.colors.success,
                            ScopeRuleKind::Exclude => t.colors.danger,
                        },
                    ),
                    grid::words(
                        &ink,
                        protocol_label(cx, rule.protocol),
                        ink_of(rule.enabled),
                    ),
                    grid::mono(&ink, host, ink_of(rule.enabled)),
                    grid::figure(&ink, port),
                    grid::mono(&ink, path, ink_of(rule.enabled)),
                    grid::words(
                        &ink,
                        if rule.enabled {
                            cx.text("ui.enabled")
                        } else {
                            cx.text("ui.disabled")
                        },
                        ink_of(rule.enabled),
                    ),
                ],
            )
            .chosen(s.editing == Some(i), move |app: &mut App| {
                let s = &mut app.target_scope;
                s.editing = (s.editing != Some(i)).then_some(i);
            })
        })
        .collect();
    table.block("scope-rules-table", lines)
}

/// The rule `at` as a panel hung under its row in the table: the shared rules form
/// ([`filter_form`]), a label column and its controls, never a page of its own.
fn rule_panel(app: &App, cx: &Cx, at: usize) -> Option<El<App>> {
    let tk = Tokens::of(cx.theme());
    let s = &app.target_scope;
    let rule = s.rules.get(at)?;
    let form = Form::of(cx, PANEL_W);
    let kind = ui::segmented(
        "scope-rule-kind",
        cx.text("scope.rule.kind"),
        [cx.text("scope.rule.include"), cx.text("scope.rule.exclude")],
    )
    .selected(Some(usize::from(rule.kind == ScopeRuleKind::Exclude)))
    .on_select(|app: &mut App, _, i| {
        edit_rule(app, |r| {
            r.kind = if i == 1 {
                ScopeRuleKind::Exclude
            } else {
                ScopeRuleKind::Include
            };
        });
    })
    .build(cx);
    let protocol = ui::segmented(
        "scope-rule-protocol",
        cx.text("scope.rule.protocol"),
        [cx.text("ui.any"), "HTTP", "HTTPS"],
    )
    .selected(Some(match rule.protocol {
        ScopeProtocol::Any => 0,
        ScopeProtocol::Http => 1,
        ScopeProtocol::Https => 2,
    }))
    .on_select(|app: &mut App, _, i| {
        edit_rule(app, |r| {
            r.protocol = match i {
                1 => ScopeProtocol::Http,
                2 => ScopeProtocol::Https,
                _ => ScopeProtocol::Any,
            };
        });
    })
    .build(cx);
    let host = ui::field(cx, "scope-rule-host", cx.text("ui.host"), rule.host.clone())
        .placeholder(cx.text("scope.rule.host_hint"))
        .on_change(|app: &mut App, _, v| edit_rule(app, |r| r.host = v))
        .build(cx)
        .w_full();
    let regex = rule.host_regex;
    let regex = check(
        cx,
        "scope-rule-regex",
        cx.text("scope.rule.host_regex"),
        regex,
        move |app| {
            edit_rule(app, |r| r.host_regex = !regex);
        },
    );
    let port = ui::field(
        cx,
        "scope-rule-port",
        cx.text("ui.port"),
        s.rule_ports.get(at).cloned().unwrap_or_default(),
    )
    .placeholder(cx.text("ui.any"))
    .on_change(move |app: &mut App, _, v| {
        if let Some(p) = app.target_scope.rule_ports.get_mut(at) {
            *p = v;
        }
    })
    .build(cx)
    .w(PORT_W);
    let path = ui::field(
        cx,
        "scope-rule-path",
        cx.text("scope.rule.path_regex"),
        rule.path.clone(),
    )
    .placeholder("^/api/")
    .on_change(|app: &mut App, _, v| edit_rule(app, |r| r.path = v))
    .build(cx)
    .w_full();
    let enabled = rule.enabled;
    let enabled = check(
        cx,
        "scope-rule-enabled",
        cx.text("ui.enabled"),
        enabled,
        move |app| {
            edit_rule(app, |r| r.enabled = !enabled);
        },
    );
    let body = col()
        .key("scope-rule-form")
        .w_full()
        .gap(tk.block)
        .child(line(
            cx,
            form,
            "scope-rule-kind-line",
            cx.text("ui.kind"),
            kind,
        ))
        .child(line(
            cx,
            form,
            "scope-rule-protocol-line",
            cx.text("scope.rule.protocol"),
            protocol,
        ))
        .child(line(
            cx,
            form,
            "scope-rule-host-line",
            cx.text("ui.host"),
            host,
        ))
        .child(line(cx, form, "scope-rule-regex-line", "", regex))
        .child(line(
            cx,
            form,
            "scope-rule-port-line",
            cx.text("ui.port"),
            port,
        ))
        .child(line(
            cx,
            form,
            "scope-rule-path-line",
            cx.text("scope.rule.path_regex"),
            path,
        ))
        .child(line(
            cx,
            form,
            "scope-rule-enabled-line",
            cx.text("ui.state"),
            enabled,
        ));
    Some(
        ui::popover_panel(
            "scope-rule",
            &format!("scope-rule-{at}"),
            &cx.format("scope.rule.numbered", &[("number", &(at + 1))]),
        )
        .width(PANEL_W)
        .child(body)
        .foot(
            ui::button(
                cx,
                "scope-rule-delete",
                cx.text("scope.rule.delete"),
                Kind::Ghost,
            )
            .icon(Builtin::Trash)
            .on_press(move |app: &mut App, _| delete_rule(app, at))
            .build(cx),
        )
        .on_close(|app: &mut App, _| app.target_scope.editing = None)
        .build(cx),
    )
}

/// The Rules group: the rules as a table, a press on a row opens its panel. Settings shows the
/// saved ones read-only under the same words.
fn rules_group(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.target_scope;
    let add = ui::button(cx, "scope-rule-add", cx.text("scope.rule.add"), Kind::Quiet)
        .icon(Builtin::Plus)
        .on_press(add_rule)
        .build(cx);
    let panel_title = cx.text("scope.import.panel_title").to_string();
    let import = ui::button(
        cx,
        "scope-burp-import",
        cx.text("scope.import.button"),
        Kind::Quiet,
    )
    .disabled(app.host.is_none() || s.dirty())
    .on_press(move |_: &mut App, act: &mut Act| {
        act.open_panel(
            BURP_SCOPE_TAG,
            weft::OpenOptions::new().title(panel_title.as_str()),
        );
    })
    .build(cx)
    .tooltip(if s.dirty() {
        cx.text("scope.edits_first")
    } else {
        cx.text("scope.import.about")
    });
    let control = if s.rules.is_empty() {
        row()
            .key("scope-rules-empty")
            .w_full()
            .gap(tk.inset)
            .align(Align::Center)
            .child(
                ui::text::body(t, cx.text("scope.rules.none"))
                    .color(t.colors.text_muted)
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(add)
            .child(import)
    } else {
        col()
            .w_full()
            .gap(tk.block)
            .child(rules_table(app, cx, width))
            .children(broken_notes(app, cx, "scope-rules", |entry| {
                matches!(entry.place, EntryPlace::Rule(at)
                    if s.rules.get(at).is_some_and(|rule| rule.host == entry.entry))
            }))
            .child(
                row()
                    .w_full()
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(add)
                    .child(import),
            )
    };
    form::section_notes(
        cx,
        "scope-rules",
        cx.text("scope.rules.title"),
        None,
        [form::stacked(
            cx,
            "scope-row-rules",
            cx.text(RULES_LABEL),
            cx.text(RULES_HELP),
            control,
        )],
        [cx.text("scope.rules.note")],
    )
}

/// The Save bar: the draft's state at the start, Revert and Save at the end, in the column.
fn footer(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.target_scope;
    let dirty = s.dirty();
    let saving = s.saving;
    let status = if dirty {
        ui::tag(cx, cx.text("scope.unsaved"), Tone::Warning).key("scope-dirty")
    } else {
        ui::text::label(t, s.count_words(cx.strings()))
            .color(t.colors.text_muted)
            .key("scope-count")
    };
    row()
        .key("scope-footer")
        .w_full()
        .h(tk.control_h + 2.0 * space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(status)
        .child(weft::el().grow(1.0))
        .child(
            ui::button_row("scope-actions")
                .button(
                    "scope-revert",
                    cx.text("ui.revert"),
                    Kind::Ghost,
                    move |b| b.disabled(!dirty).on_press(|s: &mut App, _| revert(s)),
                )
                .button(
                    "scope-save",
                    cx.text("scope.save"),
                    Kind::Primary,
                    move |b| {
                        b.disabled(!dirty)
                            .loading(saving)
                            .on_press(|s: &mut App, _| save(s))
                    },
                )
                .build(cx),
        )
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let width = app.pane_width(cx, Pane::Scope);
    let size = Size::of(width);
    let s = &app.target_scope;
    if s.saved.is_none() {
        return col()
            .key("scope-pane")
            .w_full()
            .h_full()
            .child(if app.host.is_some() {
                ui::loading_state(cx, "scope-loading", cx.text("scope.loading"))
            } else {
                ui::empty_state(
                    cx,
                    "scope-no-workspace",
                    cx.text("ui.no_workspace"),
                    Some(cx.text("scope.open_workspace")),
                    None,
                )
            });
    }
    // The table sits in a group's well, inside the column.
    let column_w = (width - 2.0 * tk.inset).min(form::COLUMN_W);
    let page = form::sections(
        "scope-sections",
        [
            tester_section(app, cx),
            hosts_group(app, cx, size),
            signed_group(app, cx, size),
            requests_group(app, cx),
            rules_group(app, cx, column_w - 2.0 * tk.inset - 2.0),
        ],
    );
    let mut pane = col()
        .key("scope-pane")
        .w_full()
        .h_full()
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "scope-scroll", ui::Surface::Island)
                .pad_xy(tk.inset, space::LG)
                .child(form::column("scope-column", page)),
        )
        .child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, 0.0)
                .child(form::column("scope-footer-column", footer(app, cx))),
        );
    if let Some(panel) = s.editing.and_then(|at| rule_panel(app, cx, at)) {
        pane = pane.child(panel);
    }
    pane = pane
        .children(import_dialog(app, cx))
        .children(signed_dialog(app, cx));
    pane
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use domain::WorkspaceStore;

    use super::*;

    fn english() -> Strings {
        crate::i18n::catalogs().unwrap().strings_for(&["en"])
    }

    fn rule(kind: ScopeRuleKind, host: &str, path: &str) -> ScopeRuleSpec {
        ScopeRuleSpec {
            kind,
            host: host.to_string(),
            path: path.to_string(),
            ..empty_rule()
        }
    }

    fn hosts(allow: &[&str], deny: &[&str]) -> Hosts {
        Hosts {
            allow: allow.iter().map(|h| (*h).to_string()).collect(),
            deny: deny.iter().map(|h| (*h).to_string()).collect(),
            allow_loopback_lab: false,
        }
    }

    #[test]
    fn a_scope_read_overlapping_a_change_of_the_record_switch_does_not_undo_it() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let app = App::new(&dir, true);
        let mut rt = weft::Runtime::new(app, crate::view, (1280.0, 800.0), 1.0, false);
        crate::setup(&mut rt, true);
        // What a read finds while the store still holds `record`.
        let found = |record| Loaded {
            policy: ScopePolicy::new(Vec::new(), Vec::new(), false),
            record_out_of_scope: record,
            held_problem: None,
        };

        let before = reading(rt.state());
        rt.update(|app, _| set_record(app, true));
        let between = reading(rt.state());
        rt.update(|app, _| before(app, found(false)));
        assert_eq!(records(rt.state()), Some(true), "read before the change");

        for _ in 0..500 {
            rt.run_proxied();
            if rt.state().target_scope.record_writes == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        rt.update(|app, _| between(app, found(false)));
        assert_eq!(records(rt.state()), Some(true), "read before it was stored");

        let after = reading(rt.state());
        rt.update(|app, _| after(app, found(false)));
        assert_eq!(records(rt.state()), Some(false), "a later read is shown");
    }

    #[test]
    fn typed_hosts_split_at_commas_and_spaces_and_lose_repeats() {
        assert_eq!(
            hosts_in("shop.example, API.Example  api.example,,cdn.example"),
            vec!["shop.example", "api.example", "cdn.example"]
        );
        assert!(hosts_in(" , ").is_empty());
    }

    #[test]
    fn a_bad_scope_port_blocks_the_save_instead_of_meaning_any_port() {
        let rules = vec![empty_rule(), empty_rule(), empty_rule()];
        let ports = ["8443".to_string(), " ".to_string(), "70000".to_string()];
        let err = rules_with_ports(&rules, &ports).unwrap_err();
        assert!(err.starts_with("Rule 3: port \"70000\""), "{err}");
        assert!(rules_with_ports(&rules[..1], &["0".to_string()]).is_err());
        assert!(rules_with_ports(&rules[..1], &["8080/tcp".to_string()]).is_err());
        let saved = rules_with_ports(&rules[..2], &ports[..2]).unwrap();
        assert_eq!(saved[0].port, Some(8443));
        assert_eq!(saved[1].port, None);
    }

    #[test]
    fn the_tester_names_what_decided() {
        let rules = vec![
            rule(ScopeRuleKind::Exclude, "shop.example", "/admin"),
            rule(ScopeRuleKind::Include, "*.lab.example", ""),
        ];
        let h = hosts(&["shop.example"], &["ads.example"]);
        let words = english();
        let v = |url: &str| verdict(&words, &h, &rules, url).unwrap();

        let allowed = v("https://shop.example/cart");
        assert!(allowed.in_scope);
        assert_eq!(allowed.reason, "Allowed host shop.example.");

        let excluded = v("https://shop.example/admin/users");
        assert!(!excluded.in_scope);
        assert_eq!(excluded.reason, "Excluded by rule 1: shop.example/admin.");

        let included = v("http://api.lab.example/v1");
        assert!(included.in_scope);
        assert_eq!(included.reason, "Included by rule 2: *.lab.example.");

        let denied = v("https://ads.example/pixel");
        assert!(!denied.in_scope);
        assert_eq!(denied.reason, "Denied host ads.example.");

        let outside = v("https://other.example/");
        assert!(!outside.in_scope);
        assert_eq!(
            outside.reason,
            "No allowed host or include rule matches it."
        );

        assert!(!v("not a url").in_scope);
        assert_eq!(
            v("ftp://shop.example/").reason,
            "Not a full http, https, ws or wss URL."
        );
    }

    #[test]
    fn a_host_that_names_none_is_not_saved_and_a_saved_one_is_told_on_the_page() {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        // As an older version saved it.
        WorkspaceStore::open(&domain::WorkspaceLayout::from_root(&dir).db_file)
            .unwrap()
            .set_kv(
                policy::SAVED_SCOPE_KEY,
                r#"{"allow":["shop.example"],"deny":["ads.example:https"],"allow_loopback_lab":false}"#,
                now_ms(),
            )
            .unwrap();

        let app = App::new(&dir, true);
        let mut rt = weft::Runtime::new(app, crate::view, (1280.0, 800.0), 1.0, false);
        crate::setup(&mut rt, true);
        rt.update(|app, act| app.open_pane(act, Pane::Scope));
        let told = "scope-deny-broken-0";
        for _ in 0..500 {
            rt.frame();
            rt.run_proxied();
            if rt.state().target_scope.saved.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        rt.frame();
        assert!(rt.rect_of(told).is_some(), "the entry is told of");

        let host = rt.state().host.clone().unwrap();
        let wanted = hosts(&["shop.example"], &["ads.example:https"]);
        let refused = host
            .runtime()
            .block_on(host.scope_save(Some(wanted), |rules| rules))
            .unwrap_err();
        assert!(refused.contains("ads.example:https"), "{refused}");
        assert!(
            host.runtime()
                .block_on(host.update_scope(vec!["https://shop.example/".into()], vec![], false))
                .is_err()
        );
    }

    #[test]
    fn an_import_that_cannot_read_what_is_denied_trusts_no_key() {
        let folder = tempfile::tempdir().unwrap();
        let host = Host::open(folder.path()).unwrap();
        let spec = policy::EngagementScopeSpec {
            engagement_id: "ENG-1".into(),
            issuer: "Shop".into(),
            not_before_ms: now_ms() - 60_000,
            not_after_ms: now_ms() + 3_600_000,
            allow_hosts: vec!["shop.example".into()],
            deny_hosts: Vec::new(),
            allow_loopback_lab: false,
            passive_only_lock: false,
        };
        let key = policy::SigningKeyPair::generate();
        let signed = policy::sign_engagement_scope(spec, &key).unwrap();
        let trusted = || {
            let signers = policy::scope_signers().unwrap();
            signed.signer(&signers).is_some()
        };
        let take = || {
            host.runtime()
                .block_on(host.take_signed_scope(signed.clone()))
        };
        host.store
            .set_kv(policy::SAVED_SCOPE_KEY, "not a scope", now_ms())
            .unwrap();
        assert!(take().is_err());
        assert!(!trusted());
        host.store
            .set_kv(policy::SAVED_SCOPE_KEY, "{}", now_ms())
            .unwrap();
        take().unwrap();
        assert!(trusted());
    }

    #[test]
    fn a_save_keeps_the_lock_replaces_hosts_and_rules_and_reaches_the_kv() {
        let store = WorkspaceStore::open_in_memory().unwrap();
        let current = ScopePolicy::new(vec!["old.example".into()], vec![], false)
            .with_passive_only_lock(true);
        let rules = compile_rules(vec![rule(ScopeRuleKind::Include, "shop.example", "")]).unwrap();
        let next = rebuilt(
            &current,
            Some(hosts(&[" new.example ", ""], &["ads.example"])),
            rules,
        );
        assert!(next.passive_only_lock());
        assert_eq!(next.allow_hosts(), ["new.example"]);
        save_desktop_scope(&store, &next).unwrap();
        let raw = store.get_kv(policy::SAVED_SCOPE_KEY).unwrap().unwrap();
        let restored: policy::SavedScope = serde_json::from_str(&raw).unwrap();
        assert_eq!(restored.hosts.unwrap().deny, vec!["ads.example"]);
        assert_eq!(restored.rules[0].spec().host, "shop.example");
        // No hosts given: the current ones stay.
        let kept = rebuilt(&next, None, Vec::new());
        assert_eq!(kept.allow_hosts(), ["new.example"]);
        assert!(kept.rules().is_empty());
    }

    #[test]
    fn edits_typed_while_a_save_is_in_flight_stay_in_the_draft_and_stay_unsaved() {
        let mut s = State {
            saved: Some(Saved {
                hosts: hosts(&[], &[]),
                rules: Vec::new(),
            }),
            allow_text: "shop.example".into(),
            ..State::default()
        };
        let sent = Saved {
            hosts: s.hosts(),
            rules: s.draft_rules().unwrap(),
        };
        // Typed after the save was sent, before it finished.
        s.allow_text = "shop.example, api.example".into();
        s.saved_as(sent);
        assert_eq!(s.allow_text, "shop.example, api.example");
        assert!(s.dirty(), "the newer text is still to be saved");
        // With nothing typed meanwhile the bar is clean.
        s.allow_text = "shop.example".into();
        assert!(!s.dirty());
    }

    #[test]
    fn the_draft_is_dirty_until_it_matches_what_was_saved() {
        let mut s = State::default();
        assert!(!s.dirty(), "nothing read yet");
        s.saved = Some(Saved {
            hosts: hosts(&["shop.example"], &[]),
            rules: vec![rule(ScopeRuleKind::Include, "a.example", "")],
        });
        s.allow_text = "shop.example".into();
        s.set_rules(vec![rule(ScopeRuleKind::Include, "a.example", "")]);
        assert!(!s.dirty());
        s.rule_ports[0] = "8443".into();
        assert!(s.dirty());
        s.rule_ports[0].clear();
        s.allow_text = "Shop.Example, shop.example".into();
        assert!(!s.dirty(), "typed hosts compare as they save");
        s.loopback = true;
        assert!(s.dirty());
        assert_eq!(s.count_words(&english()), "1 allowed, 0 denied");
    }
}
