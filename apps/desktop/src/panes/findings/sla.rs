//! The remediation SLA panel: days to fix per severity, stored per workspace, with the mean
//! time to remediate so far.

use domain::SlaPolicy;
use weft::Builtin;
use weft::kit::MenuOption;
use weft::kit::Tone;
use weft::{Align, Cx, El, Strings, el, row};

use super::model::{SEVERITIES, mttr_by_severity, sla_days, with_sla_days};
use super::words::severity_key;
use super::{DAY_MS, Mttr, Panel, set_panel};
use crate::App;
use ui::{self, Tokens, text as role};

/// Open the SLA panel, its fields filled from the stored policy.
pub(super) fn open(app: &mut App) {
    app.findings.sla_fields = sla_fields_of(&app.findings.sla);
    set_panel(app, Panel::Sla, true);
}

/// The SLA panel's day fields for `sla`, in [`SEVERITIES`] order.
pub(super) fn sla_fields_of(sla: &SlaPolicy) -> [String; 5] {
    std::array::from_fn(|i| sla_days(sla, SEVERITIES[i]).to_string())
}

/// The SLA the panel's fields name, or the first field that is not a whole number of days.
pub(super) fn sla_from_fields(
    app: &App,
    base: SlaPolicy,
    fields: &[String; 5],
) -> Result<SlaPolicy, String> {
    let mut policy = base;
    for (i, raw) in fields.iter().enumerate() {
        let days = raw
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|d| (1..=3650).contains(d))
            .ok_or_else(|| {
                let severity = app.text(severity_key(SEVERITIES[i]));
                app.format("findings.sla.bad_days", &[("severity", &severity)])
            })?;
        policy = with_sla_days(policy, i, days);
    }
    Ok(policy)
}

/// Close the SLA panel, storing its days when they changed.
/// The More entry that opens the panel.
pub(super) fn menu_entry(cx: &Cx) -> MenuOption<App> {
    MenuOption::new(cx.text("findings.sla.menu"))
        .icon(Builtin::Clock)
        .on_press(|app: &mut App, _| open(app))
}

pub(super) fn close(app: &mut App) {
    app.findings.panel = None;
    let policy = match sla_from_fields(app, app.findings.sla, &app.findings.sla_fields) {
        Ok(p) => p,
        Err(e) => {
            app.toast(
                Tone::Warning,
                app.format("findings.sla.not_saved", &[("error", &e)]),
            );
            return;
        }
    };
    if policy == app.findings.sla {
        return;
    }
    let Some(host) = app.host.clone() else {
        return;
    };
    let before = app.findings.sla;
    app.findings.sla = policy;
    app.spawn(host.findings_save_sla(policy), move |app, _, result| {
        if let Err(e) = result {
            app.findings.sla = before;
            app.toast(
                Tone::Danger,
                app.format("findings.sla.not_saved", &[("error", &e)]),
            );
        }
    });
}

pub(super) fn panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let mttr = mttr_by_severity(&f.issues);
    let mut panel = ui::popover_panel(
        "findings-sla-panel",
        "findings-issues-bar-more",
        cx.text("findings.sla.title"),
    )
    .child(role::body(t, cx.text("findings.sla.help")).color(t.colors.text_muted));
    for (i, name) in SEVERITIES.iter().enumerate() {
        let key = format!("findings-sla-{}", name.to_ascii_lowercase());
        let severity = cx.text(severity_key(name));
        let field = ui::field(
            cx,
            &key,
            &cx.format("findings.sla.field", &[("severity", &severity)]),
            f.sla_fields[i].clone(),
        )
        .placeholder(cx.text("findings.sla.placeholder"))
        .on_change(move |app: &mut App, _, v| {
            if let Some(slot) = app.findings.sla_fields.get_mut(i) {
                *slot = v;
            }
        })
        .on_submit(|app: &mut App, _| close(app))
        .build(cx)
        .w(72.0);
        let mttr_words = mttr[i].map_or_else(
            || cx.text("findings.sla.no_fixes").to_string(),
            |m| format!("MTTR {}", mttr_days(cx.strings(), m)),
        );
        panel = panel.child(
            row()
                .key(format!("{key}-row"))
                .w_full()
                .gap(tk.gap)
                .align(Align::Center)
                .child(
                    role::label(t, severity)
                        .color(t.colors.text_body)
                        .w(80.0)
                        .shrink(0.0),
                )
                .child(field)
                .child(role::label(t, cx.text("findings.sla.days")).shrink(0.0))
                .child(el().grow(1.0))
                .child(role::data_muted(t, mttr_words).shrink(0.0)),
        );
    }
    let defaults = sla_fields_of(&SlaPolicy::default());
    panel
        .on_reset(f.sla_fields != defaults, move |app: &mut App, _| {
            app.findings.sla_fields = defaults.clone();
        })
        .on_close(|app: &mut App, _| close(app))
        .build(cx)
}

/// A mean time to remediate in days, one decimal.
pub(crate) fn mttr_days(words: &Strings, m: Mttr) -> String {
    let tenths = (m.mean_ms + DAY_MS / 20) / (DAY_MS / 10);
    let days = format!("{}.{}", tenths / 10, tenths % 10);
    words.format("findings.sla.mean_days", &[("days", &days)])
}
