//! Which hosts each role's credential may go to, typed one role per line:
//! `name: host, host`.

use std::collections::BTreeMap;

use proxy::authz::roles::parse_binding;
use weft::{Cx, El, col};

use crate::{App, i18n};
use ui::{self, form, space};

pub(super) fn format(role_hosts: &BTreeMap<String, Vec<String>>) -> String {
    role_hosts
        .iter()
        .map(|(role, hosts)| format!("{role}: {}", hosts.join(", ")))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The table the lines say, or what is wrong with the first one that cannot be read.
pub(super) fn parse(text: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut out = BTreeMap::new();
    for line in super::parse_lines(text) {
        let Some((role, hosts)) = line.split_once(':') else {
            return Err(i18n::format(
                "authz.role_hosts.not_a_line",
                &[("line", &line)],
            ));
        };
        let role = role.trim();
        if role.is_empty() {
            return Err(i18n::format("authz.role_hosts.no_role", &[("line", &line)]));
        }
        let hosts = super::parse_hosts(hosts);
        for host in &hosts {
            parse_binding(host).map_err(|why| format!("{role}: {why}."))?;
        }
        if !hosts.is_empty() {
            out.insert(role.to_string(), hosts);
        }
    }
    Ok(out)
}

pub(super) fn section(app: &App, cx: &Cx, problem: Option<&str>) -> El<App> {
    let field = ui::text_area(
        "authz-role-hosts",
        cx.text("authz.role_hosts.title"),
        &app.authz.form.role_hosts_text,
    )
    .placeholder("alice: app.example.test, http://127.0.0.1:3000")
    .mono()
    .on_change(|app: &mut App, _, v: String| app.authz.form.role_hosts_text = v)
    .build(cx);
    let help = ui::info(
        cx,
        "authz-role-hosts-help",
        cx.text("authz.role_hosts.help"),
    );
    let mut rows = col().w_full().gap(space::XS).child(field);
    if let Some(problem) = problem {
        rows = rows.child(form::error(cx.theme(), "authz-role-hosts-error", problem));
    }
    form::group(
        cx,
        "authz-role-hosts-section",
        cx.text("authz.role_hosts.title"),
        Some(help),
        [form::field(
            cx,
            "authz-role-hosts-row",
            cx.text("authz.role_hosts.row"),
            rows,
        )],
    )
}
