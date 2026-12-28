//! The rule rail: the rules in the order they apply, each with its switch, its name, and the
//! URLs and tools it covers. A press on a row chooses it for the editor.

use weft::Cx;
use weft::kit::SwitchSize;

use super::{login, select_rule, set_rule_enabled, tool_label, visible_rules};
use crate::App;
use ui::{self, RailRow};

/// The rows of the rail for the rules that match the search.
pub(super) fn rows(app: &App, cx: &Cx) -> Vec<RailRow<App>> {
    let s = &app.sessions;
    visible_rules(&s.rules, &s.search)
        .into_iter()
        .map(|(idx, rule)| {
            let name = if rule.name.trim().is_empty() {
                cx.text("sessions.untitled").to_string()
            } else {
                rule.name.clone()
            };
            let toggle = ui::switch(
                format!("sessions-rule-{idx}-on"),
                cx.format("sessions.enable", &[("name", &name)]),
            )
            .size(SwitchSize::Small)
            .hide_label()
            .on(rule.enabled)
            .on_change(move |app: &mut App, _, on| set_rule_enabled(app, idx, on))
            .build(cx);
            let scope = match rule.url_scope.trim() {
                "" => cx.text("sessions.all_urls"),
                scope => scope,
            };
            let tools = if rule.tools.is_empty() {
                cx.text("sessions.no_tools").to_string()
            } else {
                rule.tools
                    .iter()
                    .map(|&tool| tool_label(tool))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let id = rule.id.clone();
            let row = ui::rail_row(format!("sessions-rule-row-{idx}"), name);
            // A login's state has a line of its own, over what the rule covers.
            let row = match login::rail_state(app, cx, rule) {
                Some(state) => row.wrap_name().detail(format!("{state}\n{tools}; {scope}")),
                None => row.detail(format!("{tools}; {scope}")),
            };
            row.lead(toggle)
                .selected(s.selected_id.as_deref() == Some(rule.id.as_str()))
                .dim(!rule.enabled)
                .on_press(move |app: &mut App, _| select_rule(app, id.clone()))
        })
        .collect()
}
