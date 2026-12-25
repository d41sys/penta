//! HTTP History's word on why there is no traffic: hosts whose client would not take Penta's
//! certificate, once each, with the two ways out.

use proxy::TlsRefusal;
use ui::{Kind, Tokens, space, text as role};
use weft::{Align, Builtin, Cx, El, Role, col, row};

use crate::App;
use crate::panes::settings::{self, Section};

/// Most hosts named at once; the rest follow as these are settled.
const SHOWN: usize = 3;

/// Read the running proxy's refusals again.
pub(super) fn refresh(app: &mut App) {
    let Some(host) = app.host.clone() else { return };
    app.spawn(host.tls_refusals(), |app, _, refused| {
        app.history.refused = refused;
    });
}

/// One refusal for each host, with all its clients' counted together.
fn by_host(refused: &[TlsRefusal]) -> Vec<TlsRefusal> {
    let mut hosts: Vec<TlsRefusal> = Vec::new();
    for one in refused {
        match hosts
            .iter_mut()
            .find(|h| h.host == one.host && h.port == one.port)
        {
            Some(host) => host.count += one.count,
            None => hosts.push(one.clone()),
        }
    }
    hosts
}

pub(super) fn view(app: &App, cx: &Cx) -> Vec<El<App>> {
    by_host(&app.history.refused)
        .iter()
        .take(SHOWN)
        .map(|refusal| notice(app, cx, refusal))
        .collect()
}

fn notice(app: &App, cx: &Cx, refusal: &TlsRefusal) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let pattern = refusal.passthrough_pattern();
    let key = format!("history-refused-{pattern}");
    let title = if refusal.count == 1 {
        app.format("history.refused.once", &[("host", &pattern)])
    } else {
        app.format(
            "history.refused.times",
            &[("host", &pattern), ("n", &refusal.count.to_string())],
        )
    };
    let words = app.format(
        "history.refused.why",
        &[("client", &refusal.client), ("reason", &refusal.reason)],
    );
    let trust = ui::button(
        cx,
        &format!("{key}-trust"),
        cx.text("history.refused.trust"),
        Kind::Ghost,
    )
    .on_press(|app: &mut App, act| settings::open_section(app, act, Section::Proxy))
    .build(cx);
    let keep = ui::button(
        cx,
        &format!("{key}-keep"),
        cx.text("history.refused.leave"),
        Kind::Ghost,
    )
    .on_press(move |app: &mut App, _| settings::keep_encrypted(app, pattern.clone(), refresh))
    .build(cx);
    col()
        .key(key)
        .role(Role::Alert)
        .label(format!("{title}. {words}"))
        .w_full()
        .shrink(0.0)
        .child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .gap(tk.gap)
                .align(Align::Center)
                .fill(t.colors.warning.with_alpha(0.1))
                .radius(0.0)
                .child(
                    weft::icon(Builtin::Warning)
                        .size(tk.icon)
                        .color(t.colors.warning)
                        .el(),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .child(role::body_strong(t, title))
                        .child(role::caption(t, words)),
                )
                .child(trust)
                .child(keep),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clients_of_one_host_are_counted_on_one_line() {
        let refusal = |client: &str, port: u16, count: u64| TlsRefusal {
            host: "pinned.test".to_string(),
            port,
            client: client.to_string(),
            reason: "UnknownCA".to_string(),
            count,
        };
        let hosts = by_host(&[
            refusal("a", 443, 10),
            refusal("b", 443, 4),
            refusal("a", 8443, 1),
        ]);
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].count, 14);
    }
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod button_tests {
    use proxy::TlsRefusal;
    use weft::Runtime;

    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;

    fn settle(rt: &mut Runtime<App>) {
        for _ in 0..8 {
            if rt.run_proxied() == 0 {
                break;
            }
        }
        for _ in 0..20 {
            rt.advance(0.1);
        }
    }

    fn refuse(rt: &mut Runtime<App>) {
        rt.update(|app, _| {
            app.history.refused = vec![TlsRefusal {
                host: "pinned.test".to_string(),
                port: 8443,
                client: "curl/8".to_string(),
                reason: "UnknownCA".to_string(),
                count: 14,
            }];
        });
    }

    #[test]
    fn the_notice_saves_the_pass_through_entry_and_opens_the_trust_page() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1512.0, 949.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        settle(&mut rt);
        refuse(&mut rt);
        settle(&mut rt);

        assert!(rt.press_key("history-refused-pinned.test:8443-keep"));
        settle(&mut rt);
        let store = rt.state().host.as_ref().unwrap().store.clone();
        let upstream = proxy::Upstream::load(&store).unwrap();
        assert!(upstream.is_tls_passthrough("pinned.test", 8443));
        assert!(!upstream.is_tls_passthrough("pinned.test", 443));

        // Settled, so its notice is gone; another refusal brings one back.
        assert!(
            rt.rect_of("history-refused-pinned.test:8443-keep")
                .is_none()
        );
        refuse(&mut rt);
        settle(&mut rt);
        assert!(rt.press_key("history-refused-pinned.test:8443-trust"));
        settle(&mut rt);
        assert!(rt.rect_of("settings-upstream-add").is_some());
    }
}
