//! The rule list: one part, the rules in the order they apply as a table (number, on, name,
//! scope, tools, how many actions). A press on a row chooses it for the editor.

use weft::kit::SwitchSize;
use weft::{Cx, El};

use super::{select_rule, set_rule_enabled, tool_label, visible_rules};
use crate::App;
use ui::{self, grid};

const COLS: [grid::Col<'static>; 6] = [
    grid::Col::num("#", 48.0),
    grid::Col::text("On", 64.0),
    grid::Col::fill("Name", 160.0),
    grid::Col::text("Scope", 200.0).drops(2),
    grid::Col::text("Tools", 200.0).drops(1),
    grid::Col::num("Actions", 88.0),
];

/// The rules part, `width` wide.
pub(super) fn list(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let s = &app.sessions;
    let table = grid::Table::new(&ink, &COLS).fit(width);

    let visible = visible_rules(&s.rules, &s.search);
    let body = if visible.is_empty() {
        ui::empty_state(
            cx,
            "sessions-filtered-empty",
            "No rules match",
            Some("Clear the search to see every rule."),
            None,
        )
    } else {
        let rows = visible
            .into_iter()
            .map(|(idx, rule)| {
                let chosen = s.selected_id.as_deref() == Some(rule.id.as_str());
                let name = if rule.name.trim().is_empty() {
                    "Untitled rule".to_string()
                } else {
                    rule.name.clone()
                };
                let toggle =
                    ui::switch(format!("sessions-rule-{idx}-on"), format!("Enable {name}"))
                        .size(SwitchSize::Small)
                        .hide_label()
                        .on(rule.enabled)
                        .on_change(move |app: &mut App, _, on| set_rule_enabled(app, idx, on))
                        .build(cx);
                let scope = if rule.url_scope.trim().is_empty() {
                    "All URLs".to_string()
                } else {
                    rule.url_scope.clone()
                };
                let tools = if rule.tools.is_empty() {
                    "None".to_string()
                } else {
                    rule.tools
                        .iter()
                        .map(|&tool| tool_label(tool))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let id = rule.id.clone();
                table
                    .row(
                        chosen,
                        [
                            Some(grid::figure(&ink, (idx + 1).to_string())),
                            Some(toggle),
                            Some(grid::words(&ink, name, ink.body)),
                            Some(grid::mono(&ink, scope, ink.body)),
                            Some(grid::words(&ink, tools, ink.body)),
                            Some(grid::figure(&ink, rule.actions.len().to_string())),
                        ],
                    )
                    .key(format!("sessions-rule-row-{idx}"))
                    .cursor(weft::Cursor::Pointer)
                    .on_press(move |app: &mut App| select_rule(app, id.clone()))
            })
            .collect();
        table.body(
            cx,
            "sessions-rules-table",
            "sessions-rules-scroll",
            rows,
            None,
        )
    };
    ui::part("sessions-rules")
        .bar(table.strip(t, "sessions-rules-strip"))
        .body([body])
        .build(t)
}
