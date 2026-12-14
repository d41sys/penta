//! Target › Scope: the workspace's scope policy as a pane. Allowed and denied hosts, the
//! include and exclude rules, the loopback and record-out-of-scope switches, the passive-only
//! lock, and a tester that says whether a URL is in scope and what decided it.
//!
//! This module holds the one draft of the scope and its one save path: Settings › Target scope
//! draws its rows from the same state ([`hosts_field`], [`loopback_switch`], [`record_switch`],
//! [`save`], [`revert`]), and Site map's row menu changes rules through [`edit_rules`]. A save
//! replaces the policy the running proxy holds, writes `desktop_scope`, and tells the bus.

use std::sync::Arc;

use penta_core::{Actor, EventKind, WorkspaceEvent, WorkspaceStore};
use penta_policy::{ScopePolicy, ScopeProtocol, ScopeRule, ScopeRuleKind, ScopeRuleSpec};
use serde::{Deserialize, Serialize};
use weft::kit::{Checkbox, Switch, Tone};
use weft::{Act, Align, Builtin, Cx, El, col, row, wrap_row};

use crate::App;
use crate::host::Host;
use crate::panes::Pane;
use crate::ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, space};

const DESKTOP_SCOPE_KV: &str = "desktop_scope";
const DESKTOP_CAPTURE_KV: &str = "desktop_capture";
/// The page's widest line.
const PAGE_MAX_W: f32 = 880.0;
/// A field that takes a host or a regex.
const PATTERN_W: f32 = 220.0;
const PORT_W: f32 = 96.0;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

// ---- Stored scope ------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct StoredScope {
    allow: Vec<String>,
    deny: Vec<String>,
    allow_loopback_lab: bool,
    #[serde(default)]
    rules: Vec<ScopeRule>,
}

#[derive(Default, Serialize, Deserialize)]
struct CapturePrefs {
    record_out_of_scope: Option<bool>,
}

fn save_desktop_scope(store: &WorkspaceStore, scope: &ScopePolicy) -> Result<(), String> {
    let saved = StoredScope {
        allow: scope.allow_hosts().to_vec(),
        deny: scope.deny_hosts().to_vec(),
        allow_loopback_lab: scope.allow_loopback_lab(),
        rules: scope.rules().to_vec(),
    };
    let raw = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
    store
        .set_kv(DESKTOP_SCOPE_KV, &raw, now_ms())
        .map_err(|e| e.to_string())
}

/// Whether the operator chose to record out-of-scope traffic (`desktop_capture`).
pub(crate) fn records_out_of_scope(store: &WorkspaceStore) -> bool {
    store
        .get_kv(DESKTOP_CAPTURE_KV)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<CapturePrefs>(&raw).ok())
        .and_then(|prefs| prefs.record_out_of_scope)
        == Some(true)
}

/// The scope handed to the proxy: out-of-scope traffic passes through unrecorded, unless the
/// operator chose to record it, which opens the scope (denylist and passive lock still hold).
fn proxy_scope(store: &WorkspaceStore, scope: &ScopePolicy) -> ScopePolicy {
    if records_out_of_scope(store) {
        ScopePolicy::new(
            Vec::new(),
            scope.deny_hosts().to_vec(),
            scope.allow_loopback_lab(),
        )
        .with_passive_only_lock(scope.passive_only_lock())
        .for_operator()
    } else {
        scope.for_operator()
    }
}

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
}

fn compile_rules(rules: Vec<ScopeRuleSpec>) -> Result<Vec<ScopeRule>, String> {
    rules
        .into_iter()
        .enumerate()
        .map(|(i, spec)| ScopeRule::try_from(spec).map_err(|e| format!("Rule {}: {e}", i + 1)))
        .collect()
}

/// `current` with its hosts and rules replaced by what is given; the passive-only lock stays.
fn rebuilt(current: &ScopePolicy, hosts: Option<Hosts>, rules: Vec<ScopeRule>) -> ScopePolicy {
    let hosts = hosts.unwrap_or_else(|| Hosts {
        allow: current.allow_hosts().to_vec(),
        deny: current.deny_hosts().to_vec(),
        allow_loopback_lab: current.allow_loopback_lab(),
    });
    let clean = |list: Vec<String>| -> Vec<String> {
        list.into_iter()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .collect()
    };
    ScopePolicy::new(
        clean(hosts.allow),
        clean(hosts.deny),
        hosts.allow_loopback_lab,
    )
    .with_passive_only_lock(current.passive_only_lock())
    .with_rules(rules)
}

impl Host {
    /// The scope as the running app holds it, and whether out-of-scope traffic is recorded.
    pub fn scope_load(&self) -> impl Future<Output = Loaded> + Send + 'static {
        let store = self.store.clone();
        let scope = Arc::clone(&self.scope);
        async move {
            let policy = scope.lock().await.clone();
            let record_out_of_scope =
                tokio::task::spawn_blocking(move || records_out_of_scope(&store))
                    .await
                    .unwrap_or(false);
            Loaded {
                policy,
                record_out_of_scope,
            }
        }
    }

    /// Replace the scope's hosts (when given) and rules with `edit` applied to the current
    /// rules, under one lock: hand it to the running proxy, save it, and tell the bus.
    pub fn scope_save(
        &self,
        hosts: Option<Hosts>,
        edit: impl FnOnce(Vec<ScopeRuleSpec>) -> Vec<ScopeRuleSpec> + Send + 'static,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let proxy = Arc::clone(&self.proxy);
        async move {
            {
                let mut guard = scope.lock().await;
                let current = guard.rules().iter().map(|r| r.spec().clone()).collect();
                let rules = compile_rules(edit(current))?;
                let candidate = rebuilt(&guard, hosts, rules);
                save_desktop_scope(&store, &candidate)?;
                *guard = candidate;
                if let Some(running) = proxy.lock().await.as_ref() {
                    running.update_scope(proxy_scope(&store, &guard));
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleSelect {
    Kind,
    Protocol,
}

#[derive(Default)]
pub struct State {
    /// `None` until the first read.
    saved: Option<Saved>,
    loading: bool,
    allow_text: String,
    deny_text: String,
    loopback: bool,
    passive_only_lock: bool,
    rules: Vec<ScopeRuleSpec>,
    /// The port typed in each draft rule, kept as typed so a bad value stays visible and
    /// blocks the save instead of turning into "any port".
    rule_ports: Vec<String>,
    /// The rule open in the editor.
    editing: Option<usize>,
    open_select: Option<RuleSelect>,
    /// `None` until read.
    record: Option<bool>,
    saving: bool,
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
    pub fn count_words(&self) -> String {
        let h = self.hosts();
        format!("{} allowed, {} denied", h.allow.len(), h.deny.len())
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

    fn set_rules(&mut self, rules: Vec<ScopeRuleSpec>) {
        self.rule_ports = rules
            .iter()
            .map(|r| r.port.map(|p| p.to_string()).unwrap_or_default())
            .collect();
        self.rules = rules;
        self.editing = None;
        self.open_select = None;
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
    app.spawn(host.scope_load(), |app, _, loaded| {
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
        s.allow_text = saved.hosts.allow.join(", ");
        s.deny_text = saved.hosts.deny.join(", ");
        s.loopback = saved.hosts.allow_loopback_lab;
        s.set_rules(saved.rules.clone());
        s.record = Some(loaded.record_out_of_scope);
        s.saved = Some(saved);
    });
}

/// Save the draft: hosts, switches and rules together.
pub fn save(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    if app.target_scope.saving {
        return;
    }
    let rules = match app.target_scope.draft_rules() {
        Ok(rules) => rules,
        Err(e) => {
            app.toast(Tone::Danger, format!("Scope not saved: {e}"));
            return;
        }
    };
    app.target_scope.saving = true;
    let hosts = app.target_scope.hosts();
    app.spawn(
        host.scope_save(Some(hosts), move |_| rules),
        |app, _, result| {
            app.target_scope.saving = false;
            match result {
                Ok(()) => {
                    app.toast(Tone::Success, "Scope saved.");
                    revert(app);
                }
                Err(e) => app.toast(Tone::Danger, format!("Scope not saved: {e}")),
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
            Err(e) => app.toast(Tone::Danger, format!("Scope not saved: {e}")),
        },
    );
}

/// How many rules the saved scope has.
pub fn saved_rule_count(app: &App) -> usize {
    app.target_scope.saved_rules().len()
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
    app.spawn(
        host.set_record_out_of_scope(record),
        move |app, _, result| {
            if let Err(e) = result {
                app.target_scope.record = before;
                app.toast(Tone::Danger, format!("Capture setting not saved: {e}"));
            }
        },
    );
}

fn add_rule(app: &mut App, act: &mut Act) {
    let s = &mut app.target_scope;
    s.rules.push(empty_rule());
    s.rule_ports.push(String::new());
    s.editing = Some(s.rules.len() - 1);
    s.open_select = None;
    act.focus("scope-rule-host");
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
    s.open_select = None;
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
pub fn verdict(hosts: &Hosts, rules: &[ScopeRuleSpec], url: &str) -> Result<Verdict, String> {
    let compiled = compile_rules(rules.to_vec())?;
    let all = match_all().ok_or("The tester could not build its probe rule.")?;
    let open = |deny: Vec<String>, extra: Vec<ScopeRule>| {
        let mut rs = vec![all.clone()];
        rs.extend(extra);
        ScopePolicy::new(Vec::new(), deny, false).with_rules(rs)
    };
    let found = |in_scope: bool, reason: String| Ok(Verdict { in_scope, reason });
    if !open(Vec::new(), Vec::new()).url_in_scope(url) {
        return found(false, "Not a full http, https, ws or wss URL.".to_string());
    }
    for d in &hosts.deny {
        if !open(vec![d.clone()], Vec::new()).url_in_scope(url) {
            return found(false, format!("Denied host {d}."));
        }
    }
    for (i, rule) in compiled.iter().enumerate() {
        if rule.spec().enabled
            && rule.spec().kind == ScopeRuleKind::Exclude
            && !open(Vec::new(), vec![rule.clone()]).url_in_scope(url)
        {
            return found(
                false,
                format!("Excluded by rule {}: {}.", i + 1, rule_pattern(rule.spec())),
            );
        }
    }
    for a in &hosts.allow {
        if ScopePolicy::new(vec![a.clone()], Vec::new(), false).url_in_scope(url) {
            return found(true, format!("Allowed host {a}."));
        }
    }
    for (i, rule) in compiled.iter().enumerate() {
        if rule.spec().enabled
            && rule.spec().kind == ScopeRuleKind::Include
            && ScopePolicy::new(Vec::new(), Vec::new(), false)
                .with_rules(vec![rule.clone()])
                .url_in_scope(url)
        {
            return found(
                true,
                format!("Included by rule {}: {}.", i + 1, rule_pattern(rule.spec())),
            );
        }
    }
    let unscoped = hosts.allow.is_empty()
        && !rules
            .iter()
            .any(|r| r.enabled && r.kind == ScopeRuleKind::Include);
    found(
        false,
        if unscoped {
            "No allowed host or include rule yet: automated tools treat every URL as out of scope."
                .to_string()
        } else {
            "No allowed host or include rule matches it.".to_string()
        },
    )
}

// ---- Controls shared with Settings -------------------------------------------------------

/// The allowed (or with `deny`, the denied) hosts field, keyed `key`.
pub fn hosts_field(app: &App, cx: &Cx, key: &str, deny: bool) -> El<App> {
    let s = &app.target_scope;
    let (label, value, placeholder) = if deny {
        (
            "Denied hosts",
            &s.deny_text,
            "prod.example.com, billing.target.local",
        )
    } else {
        (
            "Allowed hosts",
            &s.allow_text,
            "127.0.0.1:3000, *.target.local",
        )
    };
    ui::field(cx, key, label, value.clone())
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
        .w_full()
}

/// The allow-loopback switch, keyed `key`.
pub fn loopback_switch(app: &App, cx: &Cx, key: &str) -> El<App> {
    Switch::new(key, "Allow loopback target")
        .hide_label()
        .on(app.target_scope.loopback)
        .on_change(|s: &mut App, _, on| s.target_scope.loopback = on)
        .build(cx)
}

/// The record-out-of-scope switch, keyed `key`; it saves as it flips.
pub fn record_switch(app: &App, cx: &Cx, key: &str) -> El<App> {
    let record = app.target_scope.record;
    Switch::new(key, "Record out-of-scope traffic")
        .hide_label()
        .on(record == Some(true))
        .disabled(record.is_none())
        .on_change(|s: &mut App, _, on| set_record(s, on))
        .build(cx)
}

pub const ALLOW_HELP: &str =
    "Comma-separated hosts, ports, or wildcards authorized for active testing.";
pub const DENY_HELP: &str = "Never contacted, even from your browser. Overrides allowlist rules.";
pub const LOOPBACK_HELP: &str =
    "Permit automated tools to reach 127.0.0.1 for local targets and the Practice Lab.";
pub const RECORD_HELP: &str = "Off: once scope is set, the proxy passes out-of-scope traffic through without recording it. On: History records everything; scope still decides what automated tools may touch.";
pub const LOCK_HELP: &str = "penta.yaml locks this workspace to passive actions. Saving here keeps the lock. The lock checks the commands as written, not the files they run.";

// ---- The pane ----------------------------------------------------------------------------

/// The island header's actions (`panes::header_actions`): read the scope again.
pub fn header_actions(app: &App, cx: &Cx) -> Vec<El<App>> {
    vec![
        ui::chrome_button("scope-reload", "Read scope again", Builtin::Refresh)
            .disabled(app.target_scope.loading || app.target_scope.dirty())
            .on_press(|app: &mut App, _| revert(app))
            .build(cx)
            .tooltip(if app.target_scope.dirty() {
                "Revert or save your edits first"
            } else {
                "Read scope again"
            }),
    ]
}

fn tester_section(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let s = &app.target_scope;
    let field = ui::field(cx, "scope-test-url", "URL to test", s.test_url.clone())
        .placeholder("https://shop.example/api/cart")
        .leading_icon(Builtin::Search)
        .clearable(true)
        .on_change(|s: &mut App, _, v| s.target_scope.test_url = v)
        .build(cx)
        .w_full();
    let url = s.test_url.trim();
    let result = if url.is_empty() {
        ui::text::body(t, "Type a URL to see whether the scope below covers it.")
            .color(t.colors.text_muted)
            .key("scope-test-hint")
    } else {
        match s
            .draft_rules()
            .and_then(|rules| verdict(&s.hosts(), &rules, url))
        {
            Ok(v) => row()
                .key("scope-test-result")
                .w_full()
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::tag(
                        cx,
                        if v.in_scope {
                            "In scope"
                        } else {
                            "Out of scope"
                        },
                        if v.in_scope {
                            Tone::Success
                        } else {
                            Tone::Danger
                        },
                    )
                    .shrink(0.0),
                )
                .child(
                    ui::text::body(t, v.reason.clone())
                        .key("scope-test-reason")
                        .tooltip(v.reason)
                        .grow(1.0)
                        .min_w(0.0),
                ),
            Err(e) => ui::text::body(t, format!("Fix the rules first. {e}"))
                .color(t.colors.danger)
                .key("scope-test-error")
                .max_lines(4),
        }
    };
    form::section(
        cx,
        "scope-test",
        "Test a URL",
        Some("Checked against the scope on this page, saved or not."),
        [col()
            .w_full()
            .pad_xy(0.0, Tokens::of(t).block)
            .gap(space::SM)
            .child(field)
            .child(result)],
    )
}

fn hosts_section(app: &App, cx: &Cx, size: Size) -> El<App> {
    let s = &app.target_scope;
    let mut rows = Vec::new();
    if s.passive_only_lock {
        rows.push(form::row(
            cx,
            "scope-lock",
            size,
            "Passive-only lock",
            LOCK_HELP,
            ui::tag(cx, "Locked", Tone::Warning),
        ));
    }
    rows.push(form::stacked(
        cx,
        "scope-row-allow",
        "Allowed hosts",
        ALLOW_HELP,
        hosts_field(app, cx, "scope-allow", false),
    ));
    rows.push(form::stacked(
        cx,
        "scope-row-deny",
        "Denied hosts",
        DENY_HELP,
        hosts_field(app, cx, "scope-deny", true),
    ));
    rows.push(form::row(
        cx,
        "scope-row-loopback",
        size,
        "Allow loopback target",
        LOOPBACK_HELP,
        loopback_switch(app, cx, "scope-loopback"),
    ));
    rows.push(form::row(
        cx,
        "scope-row-record",
        size,
        "Record out-of-scope traffic",
        RECORD_HELP,
        record_switch(app, cx, "scope-record"),
    ));
    form::section(cx, "scope-hosts", "Hosts", None, rows)
}

const RULE_COLS: [grid::Col<'static>; 6] = [
    grid::Col::text("Rule", 88.0),
    grid::Col::text("Protocol", 88.0).drops(2),
    grid::Col::fill("Host", 160.0),
    grid::Col::num("Port", 64.0).drops(3),
    grid::Col::text("Path", 160.0).drops(1),
    grid::Col::text("State", 80.0),
];

fn protocol_label(p: ScopeProtocol) -> &'static str {
    match p {
        ScopeProtocol::Any => "Any",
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
    let table = grid::Table::new(&ink, &RULE_COLS).fit(width);
    let lines = s
        .rules
        .iter()
        .enumerate()
        .map(|(i, rule)| {
            let ink_of = |on: bool| if on { ink.body } else { ink.muted };
            let host = if rule.host.trim().is_empty() {
                "No host yet".to_string()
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
                .unwrap_or_else(|| "Any".to_string());
            let path = if rule.path.is_empty() {
                "Any path".to_string()
            } else {
                rule.path.clone()
            };
            grid::Line::new(
                format!("scope-rule-{i}"),
                vec![
                    grid::words(
                        &ink,
                        match rule.kind {
                            ScopeRuleKind::Include => "Include",
                            ScopeRuleKind::Exclude => "Exclude",
                        },
                        match rule.kind {
                            ScopeRuleKind::Include => t.colors.success,
                            ScopeRuleKind::Exclude => t.colors.danger,
                        },
                    ),
                    grid::words(&ink, protocol_label(rule.protocol), ink_of(rule.enabled)),
                    grid::mono(&ink, host, ink_of(rule.enabled)),
                    grid::figure(&ink, port),
                    grid::mono(&ink, path, ink_of(rule.enabled)),
                    grid::words(
                        &ink,
                        if rule.enabled { "Enabled" } else { "Disabled" },
                        ink_of(rule.enabled),
                    ),
                ],
            )
            .chosen(s.editing == Some(i), move |app: &mut App| {
                let s = &mut app.target_scope;
                s.editing = (s.editing != Some(i)).then_some(i);
                s.open_select = None;
            })
        })
        .collect();
    table.block("scope-rules-table", lines)
}

fn rule_editor(app: &App, cx: &Cx, at: usize) -> Option<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.target_scope;
    let rule = s.rules.get(at)?;
    let kind = ui::select("scope-rule-kind", "Rule kind")
        .options(["Include", "Exclude"])
        .selected(Some(usize::from(rule.kind == ScopeRuleKind::Exclude)))
        .open(s.open_select == Some(RuleSelect::Kind))
        .on_open(|app: &mut App, open| {
            app.target_scope.open_select = open.then_some(RuleSelect::Kind);
        })
        .on_choose(|app: &mut App, choice| {
            edit_rule(app, |r| {
                r.kind = if choice == 1 {
                    ScopeRuleKind::Exclude
                } else {
                    ScopeRuleKind::Include
                };
            });
        })
        .build(cx);
    let protocol = ui::select("scope-rule-protocol", "Protocol")
        .options(["Any", "HTTP", "HTTPS"])
        .selected(Some(match rule.protocol {
            ScopeProtocol::Any => 0,
            ScopeProtocol::Http => 1,
            ScopeProtocol::Https => 2,
        }))
        .open(s.open_select == Some(RuleSelect::Protocol))
        .on_open(|app: &mut App, open| {
            app.target_scope.open_select = open.then_some(RuleSelect::Protocol);
        })
        .on_choose(|app: &mut App, choice| {
            edit_rule(app, |r| {
                r.protocol = match choice {
                    1 => ScopeProtocol::Http,
                    2 => ScopeProtocol::Https,
                    _ => ScopeProtocol::Any,
                };
            });
        })
        .build(cx);
    let host = ui::field(cx, "scope-rule-host", "Host", rule.host.clone())
        .placeholder("shop.example or *.shop.example")
        .on_change(|app: &mut App, _, v| edit_rule(app, |r| r.host = v))
        .build(cx)
        .w(PATTERN_W);
    let regex = Checkbox::new("scope-rule-regex", "Host is a regex")
        .state(rule.host_regex)
        .on_change(|app: &mut App, _, c| edit_rule(app, |r| r.host_regex = c.is_on()))
        .build(cx);
    let port = ui::field(
        cx,
        "scope-rule-port",
        "Port",
        s.rule_ports.get(at).cloned().unwrap_or_default(),
    )
    .placeholder("Any")
    .on_change(move |app: &mut App, _, v| {
        if let Some(p) = app.target_scope.rule_ports.get_mut(at) {
            *p = v;
        }
    })
    .build(cx)
    .w(PORT_W);
    let path = ui::field(cx, "scope-rule-path", "Path regex", rule.path.clone())
        .placeholder("^/api/")
        .on_change(|app: &mut App, _, v| edit_rule(app, |r| r.path = v))
        .build(cx)
        .w(PATTERN_W);
    let enabled = Switch::new("scope-rule-enabled", "Enabled")
        .on(rule.enabled)
        .on_change(|app: &mut App, _, on| edit_rule(app, |r| r.enabled = on))
        .build(cx);
    let fields = wrap_row()
        .w_full()
        .gap(tk.inset)
        .align(Align::End)
        .child(form::field(cx, "scope-rule-kind-field", "Kind", kind))
        .child(form::field(
            cx,
            "scope-rule-protocol-field",
            "Protocol",
            protocol,
        ))
        .child(form::field(cx, "scope-rule-host-field", "Host", host))
        .child(form::field(cx, "scope-rule-port-field", "Port", port))
        .child(form::field(cx, "scope-rule-path-field", "Path regex", path));
    let actions = row()
        .w_full()
        .gap(tk.inset)
        .align(Align::Center)
        .child(regex)
        .child(enabled)
        .child(weft::el().grow(1.0))
        .child(
            ui::button(cx, "scope-rule-delete", "Delete rule", Kind::Quiet)
                .icon(Builtin::Trash)
                .on_press(move |app: &mut App, _| delete_rule(app, at))
                .build(cx),
        )
        .child(
            ui::button(cx, "scope-rule-done", "Done", Kind::Quiet)
                .on_press(|app: &mut App, _| {
                    app.target_scope.editing = None;
                    app.target_scope.open_select = None;
                })
                .build(cx),
        );
    Some(
        col()
            .key("scope-rule-editor")
            .w_full()
            .pad_xy(0.0, tk.block)
            .gap(tk.block)
            .child(ui::text::body_strong(t, format!("Rule {}", at + 1)))
            .child(fields)
            .child(actions),
    )
}

fn rules_section(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.target_scope;
    let add = ui::button(cx, "scope-rule-add", "Add rule", Kind::Quiet)
        .icon(Builtin::Plus)
        .on_press(add_rule)
        .build(cx);
    let mut body = Vec::new();
    if s.rules.is_empty() {
        body.push(
            row()
                .key("scope-rules-empty")
                .w_full()
                .pad_xy(0.0, tk.block)
                .gap(tk.inset)
                .align(Align::Center)
                .child(
                    ui::text::body(
                        t,
                        "No rules yet. The allowed hosts above decide what is in scope.",
                    )
                    .color(t.colors.text_muted)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(add),
        );
    } else {
        body.push(rules_table(app, cx, width));
        if let Some(editor) = s.editing.and_then(|at| rule_editor(app, cx, at)) {
            body.push(editor);
        }
        body.push(
            row()
                .w_full()
                .pad_xy(0.0, tk.block)
                .align(Align::Center)
                .child(add),
        );
    }
    form::section(
        cx,
        "scope-rules",
        "Include and exclude rules",
        Some(
            "By protocol, host, port and path. An exclude wins over every include and allowed host. Path is a regex matched from the start of the path.",
        ),
        body,
    )
}

fn footer(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.target_scope;
    let dirty = s.dirty();
    let status = if dirty {
        ui::tag(cx, "Unsaved changes", Tone::Warning).key("scope-dirty")
    } else {
        ui::text::label(t, s.count_words())
            .color(t.colors.text_muted)
            .key("scope-count")
    };
    row()
        .key("scope-footer")
        .w_full()
        .shrink(0.0)
        .h(tk.control_h + 2.0 * space::SM)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(status)
        .child(weft::el().grow(1.0))
        .child(
            ui::button(cx, "scope-revert", "Revert", Kind::Ghost)
                .disabled(!dirty)
                .on_press(|s: &mut App, _| revert(s))
                .build(cx),
        )
        .child(
            ui::button(cx, "scope-save", "Save scope", Kind::Primary)
                .disabled(!dirty)
                .loading(s.saving)
                .on_press(|s: &mut App, _| save(s))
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
                ui::loading_state(cx, "scope-loading", "Reading the scope…")
            } else {
                ui::empty_state(
                    cx,
                    "scope-no-workspace",
                    "No workspace is open",
                    Some("Open a workspace to set its scope."),
                    None,
                )
            });
    }
    let page_w = (width - 2.0 * tk.inset).min(PAGE_MAX_W);
    let page = form::sections(
        "scope-sections",
        [
            tester_section(app, cx),
            hosts_section(app, cx, size),
            rules_section(app, cx, page_w),
        ],
    );
    col()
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
                .child(col().w_full().max_w(PAGE_MAX_W).child(page)),
        )
        .child(ui::divider(t))
        .child(footer(app, cx))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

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
        let v = |url: &str| verdict(&h, &rules, url).unwrap();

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
    fn the_tester_reports_an_empty_scope_and_bad_rules() {
        let none = verdict(&hosts(&[], &[]), &[], "https://shop.example/").unwrap();
        assert!(!none.in_scope);
        assert!(
            none.reason
                .starts_with("No allowed host or include rule yet")
        );
        // A disabled exclude decides nothing.
        let mut off = rule(ScopeRuleKind::Exclude, "shop.example", "");
        off.enabled = false;
        let v = verdict(
            &hosts(&["shop.example"], &[]),
            &[off],
            "https://shop.example/",
        )
        .unwrap();
        assert!(v.in_scope);
        let bad = rule(ScopeRuleKind::Include, "(", "");
        let mut bad = bad;
        bad.host_regex = true;
        let err = verdict(&hosts(&[], &[]), &[bad], "https://shop.example/").unwrap_err();
        assert!(err.starts_with("Rule 1: invalid host regex"), "{err}");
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
        let raw = store.get_kv(DESKTOP_SCOPE_KV).unwrap().unwrap();
        let restored: StoredScope = serde_json::from_str(&raw).unwrap();
        assert_eq!(restored.deny, vec!["ads.example"]);
        assert_eq!(restored.rules[0].spec().host, "shop.example");
        // No hosts given: the current ones stay.
        let kept = rebuilt(&next, None, Vec::new());
        assert_eq!(kept.allow_hosts(), ["new.example"]);
        assert!(kept.rules().is_empty());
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
        assert_eq!(s.count_words(), "1 allowed, 0 denied");
    }
}
