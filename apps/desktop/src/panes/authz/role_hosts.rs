//! Which hosts each role's credential may go to, typed one role per line:
//! `name: host, host`.

use std::collections::BTreeMap;

use proxy::authz::roles::parse_binding;
use weft::{Cx, El, col};

use crate::App;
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
            return Err(format!("\"{line}\" is not a role: host line."));
        };
        let role = role.trim();
        if role.is_empty() {
            return Err(format!("\"{line}\" names no role."));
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
        "Role hosts",
        &app.authz.form.role_hosts_text,
    )
    .placeholder("alice: app.example.test, http://127.0.0.1:3000")
    .mono()
    .on_change(|app: &mut App, _, v: String| app.authz.form.role_hosts_text = v)
    .build(cx);
    let help = ui::info(
        cx,
        "authz-role-hosts-help",
        "An agent can use a role only on the hosts listed for it. One role per line. A host \
         without http:// is HTTPS only, and without a port means port 443 (80 for http://): \
         another port is another service. A role goes only over a certificate that checks out; \
         write https+insecure://host for a host whose certificate is meant to be wrong.",
    );
    let mut rows = col().w_full().gap(space::XS).child(field);
    if let Some(problem) = problem {
        rows = rows.child(form::error(cx.theme(), "authz-role-hosts-error", problem));
    }
    form::group(
        cx,
        "authz-role-hosts-section",
        "Role hosts",
        Some(help),
        [form::field(cx, "authz-role-hosts-row", "Role: hosts", rows)],
    )
}
