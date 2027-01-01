//! Proxy and TLS: the address a name is sent to, the TLS versions offered to targets and how
//! long a target may take.

use std::ops::RangeInclusive;

use proxy::{
    HostOverrideError, HostOverrideSetting, ListenerSettings, SecretChanges, TargetTimeouts,
    TlsVersions,
};
use settings_ui::page::{Group, Row};
use weft::{Align, Builtin, Cx, col, row};

use super::add_form::add_form;
use super::upstream::{change, free_id, save, saved_toast};
use crate::App;
use ui::{self, Kind, Size, Tokens, form, space};

const TLS: [TlsVersions; 3] = [TlsVersions::All, TlsVersions::Tls12, TlsVersions::Tls13];

#[derive(Debug, Default)]
pub(super) struct ReachState {
    host: String,
    pub(super) address: String,
    /// Why the last Add was refused.
    error: Option<HostOverrideError>,
    /// Each of [`LIMITS`] as typed; `None` while it shows the saved one.
    pub(super) limits: [Option<String>; 3],
}

// ---- Host overrides ---------------------------------------------------------------------

fn add(app: &mut App) {
    let s = &app.scope.reach;
    if app.scope.upstream.saving() {
        return;
    }
    let mut added = HostOverrideSetting {
        id: String::new(),
        enabled: true,
        host: s.host.trim().to_string(),
        address: s.address.trim().to_string(),
    };
    if let Err(why) = added.parse() {
        app.scope.reach.error = Some(why);
        return;
    }
    save(
        app,
        move |settings| {
            let taken = settings.host_overrides.iter().map(|o| o.id.as_str());
            added.id = free_id("host-", taken);
            settings.host_overrides.push(added);
            Ok(SecretChanges::default())
        },
        |app| {
            app.scope.reach.host.clear();
            app.scope.reach.address.clear();
            saved_toast(app);
        },
    );
}

fn override_row(cx: &Cx, size: Size, at: usize, saved: &HostOverrideSetting) -> Row<App> {
    let key = format!("settings-reach-host-{at}");
    let (on_id, remove_id) = (saved.id.clone(), saved.id.clone());
    let name = cx.format("settings.reach.use_override", &[("host", &saved.host)]);
    let controls = row().gap(space::XS).align(Align::Center).children([
        ui::switch(format!("{key}-on"), name)
            .hide_label()
            .on(saved.enabled)
            .on_change(move |s: &mut App, _, on| {
                let id = on_id.clone();
                change(s, move |settings| {
                    for o in settings.host_overrides.iter_mut().filter(|o| o.id == id) {
                        o.enabled = on;
                    }
                });
            })
            .build(cx),
        ui::icon_button(
            cx,
            &format!("{key}-remove"),
            cx.text("settings.upstream.remove"),
            Builtin::Close,
        )
        .on_press(move |s: &mut App, _| {
            let id = remove_id.clone();
            change(s, move |settings| {
                settings.host_overrides.retain(|o| o.id != id);
            });
        })
        .build(cx),
    ]);
    Row::auto(
        cx,
        size,
        &format!("settings-row-reach-host-{at}"),
        &saved.host,
        cx.format("settings.reach.sent_to", &[("address", &saved.address)]),
        controls,
    )
}

fn add_row(app: &App, cx: &Cx, size: Size) -> Row<App> {
    let s = &app.scope.reach;
    let host = ui::field(
        cx,
        "settings-reach-host",
        cx.text("settings.reach.host"),
        s.host.clone(),
    )
    .placeholder("*.shop.example")
    .invalid(matches!(s.error, Some(HostOverrideError::Host(_))))
    .on_change(|s: &mut App, _, v| {
        s.scope.reach.host = v;
        s.scope.reach.error = None;
    })
    .on_submit(|s: &mut App, _| add(s))
    .build(cx);
    let address = ui::field(
        cx,
        "settings-reach-address",
        cx.text("settings.reach.address"),
        s.address.clone(),
    )
    .placeholder("10.0.0.5")
    .invalid(matches!(s.error, Some(HostOverrideError::Address(_))))
    .on_change(|s: &mut App, _, v| {
        s.scope.reach.address = v;
        s.scope.reach.error = None;
    })
    .on_submit(|s: &mut App, _| add(s))
    .build(cx);
    let button = ui::button(
        cx,
        "settings-reach-add",
        cx.text("settings.reach.add"),
        Kind::Quiet,
    )
    .on_press(|s: &mut App, _| add(s))
    .build(cx);
    let error = s.error.as_ref().map(|e| {
        let words = match e {
            HostOverrideError::Host(_) => "settings.reach.host_invalid",
            HostOverrideError::Address(_) => "settings.reach.address_invalid",
        };
        form::error(cx.theme(), "settings-reach-error", cx.text(words)).w_full()
    });
    Row::stacked(
        cx,
        "settings-row-reach-add",
        cx.text("settings.reach.new_override"),
        cx.text("settings.reach.override_help"),
        col()
            .w_full()
            .gap(space::XS)
            .child(add_form(
                cx,
                size,
                vec![(host, 1.0), (address, 1.0)],
                button,
            ))
            .children(error),
    )
    .also("DNS hosts")
}

// ---- Time limits and TLS ------------------------------------------------------------------

struct Limit {
    key: &'static str,
    label: &'static str,
    bounds: RangeInclusive<u32>,
    value: fn(&mut TargetTimeouts) -> &mut Option<u32>,
}

const LIMITS: [Limit; 3] = [
    Limit {
        key: "settings-reach-connect",
        label: "settings.reach.connect",
        bounds: TargetTimeouts::CONNECT,
        value: |t| &mut t.connect,
    },
    Limit {
        key: "settings-reach-first-byte",
        label: "settings.reach.first_byte",
        bounds: TargetTimeouts::FIRST_BYTE,
        value: |t| &mut t.first_byte,
    },
    Limit {
        key: "settings-reach-idle",
        label: "settings.reach.idle",
        bounds: TargetTimeouts::IDLE,
        value: |t| &mut t.idle,
    },
];

impl Limit {
    /// The limit typed: none when left empty, an error when it is no number within bounds.
    fn typed(&self, typed: &str) -> Result<Option<u32>, ()> {
        match typed.trim() {
            "" => Ok(None),
            typed => match typed.parse() {
                Ok(seconds) if self.bounds.contains(&seconds) => Ok(Some(seconds)),
                _ => Err(()),
            },
        }
    }

    fn shown(&self, mut saved: TargetTimeouts) -> String {
        (self.value)(&mut saved).map_or_else(String::new, |s| s.to_string())
    }
}

/// Whether a limit typed differs from the saved one.
pub(super) fn limits_dirty(app: &App) -> bool {
    app.scope.proxy.as_ref().is_some_and(|page| {
        LIMITS
            .iter()
            .zip(&app.scope.reach.limits)
            .any(|(limit, typed)| {
                typed
                    .as_ref()
                    .is_some_and(|typed| typed.trim() != limit.shown(page.saved.timeouts))
            })
    })
}

/// The section's Save, for the time limits. One out of bounds says so beside its field.
pub(super) fn save_limits(app: &mut App) {
    if !limits_dirty(app) {
        return;
    }
    let mut changed = Vec::new();
    for (limit, typed) in LIMITS.iter().zip(&app.scope.reach.limits) {
        if let Some(typed) = typed {
            match limit.typed(typed) {
                Ok(seconds) => changed.push((limit.value, seconds)),
                Err(()) => {
                    app.toast(
                        weft::kit::Tone::Danger,
                        app.text("settings.reach.limits_not_saved"),
                    );
                    return;
                }
            }
        }
    }
    save(
        app,
        move |settings| {
            for (value, seconds) in changed {
                *value(&mut settings.timeouts) = seconds;
            }
            Ok(SecretChanges::default())
        },
        |app| {
            app.scope.reach.limits = Default::default();
            saved_toast(app);
        },
    );
}

fn limits_row(app: &App, cx: &Cx, saved: &ListenerSettings) -> Row<App> {
    let fields = LIMITS.iter().enumerate().map(|(at, limit)| {
        let typed = app.scope.reach.limits[at].clone();
        let invalid = typed.as_deref().is_some_and(|t| limit.typed(t).is_err());
        let label = cx.text(limit.label);
        let input = ui::field(
            cx,
            limit.key,
            label,
            typed.unwrap_or_else(|| limit.shown(saved.timeouts)),
        )
        .placeholder(cx.text("settings.reach.built_in"))
        .invalid(invalid)
        .on_change(move |s: &mut App, _, v| s.scope.reach.limits[at] = Some(v))
        .on_submit(|s: &mut App, _| save_limits(s))
        .build(cx)
        .w_full();
        let error = invalid.then(|| {
            let (from, to) = (limit.bounds.start(), limit.bounds.end());
            form::error(
                cx.theme(),
                &format!("{}-error", limit.key),
                &cx.format("settings.reach.bounds", &[("from", from), ("to", to)]),
            )
        });
        form::field(cx, &format!("{}-field", limit.key), label, input)
            .children(error)
            .w(0.0)
            .grow(1.0)
            .min_w(0.0)
    });
    Row::stacked(
        cx,
        "settings-row-reach-limits",
        cx.text("settings.reach.limits"),
        cx.text("settings.reach.limits_help"),
        row()
            .w_full()
            .gap(Tokens::of(cx.theme()).gap)
            .align(Align::Start)
            .children(fields),
    )
    .also("timeout")
}

fn tls_row(cx: &Cx, size: Size, saved: &ListenerSettings) -> Row<App> {
    let label = cx.text("settings.reach.tls");
    let versions = ui::segmented(
        "settings-reach-tls",
        label,
        [cx.text("settings.reach.tls_both"), "TLS 1.2", "TLS 1.3"],
    )
    .selected(TLS.iter().position(|v| *v == saved.tls_versions))
    .on_select(|s: &mut App, _, i| {
        if let Some(&versions) = TLS.get(i) {
            change(s, move |settings| settings.tls_versions = versions);
        }
    })
    .build(cx);
    Row::auto(
        cx,
        size,
        "settings-row-reach-tls",
        label,
        cx.text("settings.reach.tls_help"),
        versions,
    )
}

/// The groups of rows, for the settings in `saved`.
pub(super) fn groups(app: &App, cx: &Cx, size: Size, saved: &ListenerSettings) -> [Group<App>; 2] {
    let mut overrides: Vec<Row<App>> = saved
        .host_overrides
        .iter()
        .enumerate()
        .map(|(at, o)| override_row(cx, size, at, o))
        .collect();
    overrides.push(add_row(app, cx, size));
    [
        Group::new(cx.text("settings.reach.host_overrides"), overrides),
        Group::new(
            cx.text("settings.reach.connections"),
            vec![tls_row(cx, size, saved), limits_row(app, cx, saved)],
        ),
    ]
}
