//! The engagement record in Settings > Target: who authorized the testing, what it covers, the
//! rules it sets and when it ends. The record lives in the workspace's `penta.yaml`; the agent
//! runs only while it is in force, and its targets are the workspace scope.

use policy::{Authorizer, EffectAction, EffectClass, Engagement, Target};
use weft::kit::Tone;
use weft::{Cx, El, col};

use crate::App;
use crate::host::{Host, now_ms};
use settings_ui::page::{Group, Row};
use ui::{self, Kind, Size, space};

const DAY_MS: i64 = 86_400_000;
const MAX_DAYS: i64 = 365;
const DEFAULT_DAYS: &str = "30";
const ACTIONS: [(&str, EffectAction); 4] = [
    ("Allow", EffectAction::Allow),
    ("Warn", EffectAction::Warn),
    ("Ask", EffectAction::Ask),
    ("Block", EffectAction::Block),
];

/// The record as typed, and the saved one it edits.
#[derive(Default)]
pub struct State {
    loaded: bool,
    loading: bool,
    saving: bool,
    /// `Some` once read; the inner `None` is a workspace without a record.
    saved: Option<Option<Engagement>>,
    authorizer: String,
    organization: String,
    contact: String,
    reference: String,
    targets: String,
    days: String,
    /// The days the saved window had left when read: an unchanged field keeps the window.
    loaded_days: String,
    max_rps: String,
    passive_only: bool,
    effects: Vec<EffectAction>,
    open_select: Option<usize>,
}

impl State {
    fn dirty(&self) -> bool {
        match &self.saved {
            Some(Some(saved)) => {
                self.build(Some(saved), saved.not_before_ms).ok().as_ref() != Some(saved)
            }
            Some(None) => {
                !(self.authorizer.trim().is_empty()
                    && self.targets.trim().is_empty()
                    && self.organization.trim().is_empty()
                    && self.contact.trim().is_empty()
                    && self.reference.trim().is_empty())
            }
            None => false,
        }
    }

    fn fill(&mut self, record: Option<&Engagement>, now: i64) {
        let rules = record.map(|r| r.rules.clone()).unwrap_or_default();
        let (a, targets, days) = match record {
            Some(r) => (
                r.authorizer.clone(),
                r.targets
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                (((r.not_after_ms - now) + DAY_MS - 1) / DAY_MS).clamp(1, MAX_DAYS),
            ),
            None => (
                Authorizer::unset(),
                String::new(),
                DEFAULT_DAYS.parse().unwrap_or(30),
            ),
        };
        let named = record.is_some() && a.is_set();
        self.authorizer = if named { a.name } else { String::new() };
        self.organization = a.organization;
        self.contact = a.contact;
        self.reference = a.reference.unwrap_or_default();
        self.targets = targets;
        self.days = days.to_string();
        self.loaded_days = self.days.clone();
        self.max_rps = rules.max_rps.map(|n| n.to_string()).unwrap_or_default();
        self.passive_only = rules.passive_only;
        self.effects = EffectClass::ALL.map(|c| rules.effects.action(c)).to_vec();
    }

    /// The record the fields describe. `saved` supplies what the fields do not edit (id, hours,
    /// forbidden hosts); the window is kept unless the days changed.
    fn build(&self, saved: Option<&Engagement>, now: i64) -> Result<Engagement, String> {
        let mut targets = Vec::new();
        for raw in self
            .targets
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            targets.push(Target::parse(raw).map_err(|e| format!("Target '{raw}': {e}"))?);
        }
        let days = self
            .days
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|d| (1..=MAX_DAYS).contains(d))
            .ok_or_else(|| format!("Valid for must be a whole number of days, 1 to {MAX_DAYS}."))?;
        let max_rps = match self.max_rps.trim() {
            "" => None,
            n => Some(
                n.parse::<u32>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or("Requests per second must be a whole number above 0.")?,
            ),
        };
        let authorizer = Authorizer {
            name: self.authorizer.trim().to_string(),
            organization: self.organization.trim().to_string(),
            contact: self.contact.trim().to_string(),
            reference: Some(self.reference.trim().to_string()).filter(|r| !r.is_empty()),
        };
        let keep_window = saved.is_some() && self.days == self.loaded_days;
        let (from, to) = match saved {
            Some(s) if keep_window => (s.not_before_ms, s.not_after_ms),
            _ => (now, now + days * DAY_MS),
        };
        let id = saved.map_or_else(|| format!("ENG-{now}"), |s| s.id.clone());
        let mut record = Engagement::new(id, authorizer, targets, from, to);
        if let Some(s) = saved {
            record.rules = s.rules.clone();
        }
        record.rules.max_rps = max_rps;
        record.rules.passive_only = self.passive_only;
        for (class, action) in EffectClass::ALL.into_iter().zip(&self.effects) {
            record.rules.effects = record.rules.effects.clone().with(class, *action);
        }
        // Any edit voids a signature: it covered the old record.
        let changed = saved.is_none_or(|s| {
            let mut probe = record.clone();
            probe.signature = s.signature.clone();
            probe != *s
        });
        if let (false, Some(s)) = (changed, saved) {
            record.signature = s.signature.clone();
        }
        record.validate().map_err(|e| e.to_string())?;
        if !record.authorizer.is_set() {
            return Err("Name who authorized the testing.".to_string());
        }
        if record.targets.is_empty() {
            return Err("Name at least one target.".to_string());
        }
        Ok(record)
    }

    fn status(&self, now: i64) -> (String, Tone) {
        match &self.saved {
            None => ("Loading".to_string(), Tone::Neutral),
            Some(None) => ("No engagement".to_string(), Tone::Warning),
            Some(Some(r)) => match r.check_active(now) {
                Ok(()) => (
                    format!("Active, {} left", days_left(r.not_after_ms, now)),
                    Tone::Success,
                ),
                Err(e) => (format!("Not in force: {e}"), Tone::Danger),
            },
        }
    }
}

fn days_left(not_after_ms: i64, now: i64) -> String {
    let hours = ((not_after_ms - now) / 3_600_000).max(0);
    if hours >= 48 {
        format!("{} days", hours / 24)
    } else {
        format!("{hours} h")
    }
}

impl Host {
    /// Read the workspace's engagement record.
    pub(crate) fn engagement_load(
        &self,
    ) -> impl Future<Output = Option<Engagement>> + Send + 'static {
        let dir = self.workspace_dir.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                crate::host::workspace_engagement(&dir).map(|e| (*e).clone())
            })
            .await
            .unwrap_or(None)
        }
    }

    /// Write `record` to `penta.yaml`, make its targets the running scope (the saved rules stay)
    /// and tell the proxy.
    pub(crate) fn engagement_save(
        &self,
        record: Engagement,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let dir = self.workspace_dir.clone();
        let scope = std::sync::Arc::clone(&self.scope);
        let proxy = std::sync::Arc::clone(&self.proxy);
        let store = self.store.clone();
        let bus = self.bus.clone();
        async move {
            let saved = record.clone();
            tokio::task::spawn_blocking(move || {
                let layout = domain::WorkspaceLayout::from_root(&dir);
                let mut manifest = domain::load_manifest(&layout).map_err(|e| e.to_string())?;
                manifest.engagement = Some(saved);
                domain::save_manifest(&layout, &manifest).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())??;
            let mut guard = scope.lock().await;
            let next = record.to_scope_policy().with_rules(guard.rules().to_vec());
            *guard = next;
            if let Some(running) = proxy.lock().await.as_ref() {
                crate::host::push_scope(running, &store, &guard);
            }
            drop(guard);
            bus.publish(
                domain::Actor::Operator,
                domain::EventKind::AssetUpdated,
                "Saved the engagement record",
            );
            Ok(())
        }
    }
}

pub fn ensure_loaded(app: &mut App) {
    if !app.engagement.loaded && !app.engagement.loading {
        revert(app);
    }
}

pub fn revert(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.engagement.loading = true;
    app.spawn(host.engagement_load(), |app, _, record| {
        let s = &mut app.engagement;
        s.loading = false;
        s.loaded = true;
        s.fill(record.as_ref(), now_ms());
        s.saved = Some(record);
    });
}

pub fn save(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    let s = &app.engagement;
    if s.saving {
        return;
    }
    let Some(saved) = &s.saved else { return };
    let record = match s.build(saved.as_ref(), now_ms()) {
        Ok(record) => record,
        Err(e) => {
            app.toast(Tone::Danger, format!("Engagement not saved: {e}"));
            return;
        }
    };
    app.engagement.saving = true;
    let sent = record.clone();
    app.spawn(host.engagement_save(record), move |app, _, result| {
        app.engagement.saving = false;
        match result {
            Ok(()) => {
                app.toast(Tone::Success, "Engagement saved.");
                app.engagement.fill(Some(&sent), now_ms());
                app.engagement.saved = Some(Some(sent));
                // The scope changed with it.
                super::scope::revert(app);
            }
            Err(e) => app.toast(Tone::Danger, format!("Engagement not saved: {e}")),
        }
    });
}

fn text_field(
    cx: &Cx,
    key: &str,
    label: &str,
    placeholder: &str,
    value: &str,
    set: fn(&mut State, String),
) -> El<App> {
    ui::field(cx, key, label, value.to_string())
        .placeholder(placeholder)
        .on_change(move |s: &mut App, _, v| set(&mut s.engagement, v))
        .on_submit(|s: &mut App, _| save(s))
        .build(cx)
        .w_full()
}

pub(super) fn groups(app: &App, cx: &Cx, size: Size) -> Vec<Group<App>> {
    let s = &app.engagement;
    let (status, tone) = s.status(now_ms());
    let who = vec![
        Row::auto(
            cx,
            size,
            "settings-eng-status",
            "Status",
            "Agent runs that act on a target need an engagement in force.",
            ui::tag(cx, status, tone),
        ),
        Row::stacked(
            cx,
            "settings-row-eng-name",
            "Authorized by",
            "The person who approved the testing.",
            text_field(
                cx,
                "settings-eng-name",
                "Authorized by",
                "Ada Lovelace",
                &s.authorizer,
                |s, v| s.authorizer = v,
            ),
        ),
        Row::stacked(
            cx,
            "settings-row-eng-org",
            "Organization",
            "Whose systems these are.",
            text_field(
                cx,
                "settings-eng-org",
                "Organization",
                "Acme Corp",
                &s.organization,
                |s, v| s.organization = v,
            ),
        ),
        Row::stacked(
            cx,
            "settings-row-eng-contact",
            "Contact",
            "How to reach the authorizer if something goes wrong.",
            text_field(
                cx,
                "settings-eng-contact",
                "Contact",
                "security@acme.example",
                &s.contact,
                |s, v| s.contact = v,
            ),
        ),
        Row::stacked(
            cx,
            "settings-row-eng-ref",
            "Reference",
            "The contract, ticket or rules-of-engagement document.",
            text_field(
                cx,
                "settings-eng-ref",
                "Reference",
                "SOW-2026-114",
                &s.reference,
                |s, v| s.reference = v,
            ),
        ),
    ];
    let covers = vec![
        Row::stacked(
            cx,
            "settings-row-eng-targets",
            "Targets",
            "Hosts, CIDR ranges or repositories the engagement covers, separated by commas. A bare * is refused. These become the scope.",
            text_field(
                cx,
                "settings-eng-targets",
                "Targets",
                "app.acme.example, 10.20.0.0/24",
                &s.targets,
                |s, v| s.targets = v,
            ),
        ),
        Row::stacked(
            cx,
            "settings-row-eng-days",
            "Valid for (days)",
            "The engagement ends this many days after you save. Leave it alone to keep the current end date.",
            text_field(
                cx,
                "settings-eng-days",
                "Valid for (days)",
                "30",
                &s.days,
                |s, v| s.days = v,
            ),
        ),
        Row::stacked(
            cx,
            "settings-row-eng-rps",
            "Requests per second",
            "A ceiling for everything Penta sends. Empty for no ceiling.",
            text_field(
                cx,
                "settings-eng-rps",
                "Requests per second",
                "10",
                &s.max_rps,
                |s, v| s.max_rps = v,
            ),
        ),
        Row::inline(
            cx,
            "settings-row-eng-passive",
            "Passive only",
            "Only reads run. Everything else is blocked.",
            ui::switch("settings-eng-passive", "Passive only")
                .hide_label()
                .on(s.passive_only)
                .on_change(|s: &mut App, _, on| s.engagement.passive_only = on)
                .build(cx),
        ),
    ];
    let effects = EffectClass::ALL
        .into_iter()
        .enumerate()
        .map(|(i, class)| {
            let chosen = s
                .effects
                .get(i)
                .and_then(|a| ACTIONS.iter().position(|(_, x)| x == a));
            let key = format!("settings-eng-effect-{}", class.as_str());
            Row::inline(
                cx,
                &format!("settings-row-eng-effect-{}", class.as_str()),
                effect_label(class),
                effect_help(class),
                ui::select(&key, effect_label(class))
                    .options(ACTIONS.map(|(l, _)| l))
                    .selected(chosen)
                    .open(s.open_select == Some(i))
                    .on_open(move |s: &mut App, want| {
                        s.engagement.open_select = want.then_some(i);
                    })
                    .on_choose(move |s: &mut App, at| {
                        if let Some(slot) = s.engagement.effects.get_mut(i)
                            && let Some((_, action)) = ACTIONS.get(at)
                        {
                            *slot = *action;
                        }
                    })
                    .build(cx),
            )
        })
        .collect();
    let dirty = s.dirty();
    let saving = s.saving;
    let buttons = Row::stacked(
        cx,
        "settings-row-eng-actions",
        "Save",
        "Saving applies the targets to the scope at once.",
        col().w_full().gap(space::SM).child(
            ui::button_row("settings-eng-actions")
                .button("settings-eng-revert", "Revert", Kind::Ghost, move |b| {
                    b.disabled(!dirty).on_press(|s: &mut App, _| revert(s))
                })
                .button(
                    "settings-eng-save",
                    "Save engagement",
                    Kind::Primary,
                    move |b| b.loading(saving).on_press(|s: &mut App, _| save(s)),
                )
                .build(cx),
        ),
    );
    vec![
        Group::new("Engagement", who),
        Group::new("Coverage", covers),
        Group::new("What the agent may do", effects).notes([
            "Each kind of action is allowed, asked about, or blocked. Destructive and irreversible actions are blocked unless you change them here.",
        ]),
        Group::new("Save", vec![buttons]),
    ]
}

const fn effect_label(class: EffectClass) -> &'static str {
    match class {
        EffectClass::Read => "Reads",
        EffectClass::Mutate => "Changes",
        EffectClass::Noisy => "Noisy probes",
        EffectClass::Destructive => "Destructive",
        EffectClass::Irreversible => "Irreversible",
    }
}

const fn effect_help(class: EffectClass) -> &'static str {
    match class {
        EffectClass::Read => "Requests that do not change the target.",
        EffectClass::Mutate => "Writes, logins and anything not known to be a read.",
        EffectClass::Noisy => "Scans and brute force that load the target.",
        EffectClass::Destructive => "Deleting or overwriting data.",
        EffectClass::Irreversible => "Actions that cannot be undone.",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn filled() -> State {
        let mut s = State::default();
        s.fill(None, 1_000);
        s.authorizer = "Ada".into();
        s.targets = "app.acme.example, 10.0.0.0/24".into();
        s.saved = Some(None);
        s
    }

    #[test]
    fn a_new_record_takes_its_window_from_the_days_and_its_targets_from_the_text() {
        let s = filled();
        let r = s.build(None, 1_000).unwrap();
        assert_eq!(r.not_after_ms, 1_000 + 30 * DAY_MS);
        assert_eq!(r.targets.len(), 2);
        assert!(r.check_active(2_000).is_ok());
    }

    #[test]
    fn a_wildcard_target_or_missing_authorizer_is_refused_with_words() {
        let mut s = filled();
        s.targets = "*".into();
        assert!(s.build(None, 1).unwrap_err().contains("Target '*'"));
        let mut s = filled();
        s.authorizer = " ".into();
        assert!(s.build(None, 1).is_err());
        let mut s = filled();
        s.days = "0".into();
        assert!(s.build(None, 1).unwrap_err().contains("days"));
    }

    #[test]
    fn saving_unchanged_fields_keeps_the_window_and_changing_the_days_moves_it() {
        let first = filled().build(None, 1_000).unwrap();
        let mut s = State::default();
        s.fill(Some(&first), 5_000);
        s.saved = Some(Some(first.clone()));
        assert_eq!(s.build(Some(&first), 9_000).unwrap(), first);
        assert!(!s.dirty());
        s.days = "7".into();
        let moved = s.build(Some(&first), 9_000).unwrap();
        assert_eq!(moved.not_after_ms, 9_000 + 7 * DAY_MS);
        assert!(s.dirty());
    }
}
