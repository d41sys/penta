//! Firmware: the hardening checklist `penta-plugins` ships, to read and work through by hand.
//! Penta does not test a firmware image.

use plugins::{
    FirmwareAuditChecklist, HardeningCategory, HardeningSeverity,
    default_firmware_hardening_checklist,
};
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El, col};

use crate::App;
use ui::{self, FadeScroll, grid, part};

pub(super) struct State {
    checklist: FirmwareAuditChecklist,
    selected: Option<usize>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            checklist: default_firmware_hardening_checklist(),
            selected: None,
        }
    }
}

fn severity_tone(sev: HardeningSeverity) -> Tone {
    match sev {
        HardeningSeverity::Critical | HardeningSeverity::High => Tone::Danger,
        HardeningSeverity::Medium => Tone::Warning,
    }
}

fn severity_label(sev: HardeningSeverity) -> &'static str {
    match sev {
        HardeningSeverity::Critical => "critical",
        HardeningSeverity::High => "high",
        HardeningSeverity::Medium => "medium",
    }
}

/// The catalog key of the severity's word on screen; [`severity_label`] is what is copied.
fn severity_key(sev: HardeningSeverity) -> &'static str {
    match sev {
        HardeningSeverity::Critical => "dynamic_re.severity.critical",
        HardeningSeverity::High => "dynamic_re.severity.high",
        HardeningSeverity::Medium => "dynamic_re.severity.medium",
    }
}

fn category_key(cat: HardeningCategory) -> &'static str {
    match cat {
        HardeningCategory::FilesystemIntegrity => "dynamic_re.firmware.filesystem_integrity",
        HardeningCategory::CredentialHygiene => "dynamic_re.firmware.credential_hygiene",
        HardeningCategory::PrivilegeMinimization => "dynamic_re.firmware.privilege_minimization",
        HardeningCategory::SyscallConfinement => "dynamic_re.firmware.syscall_confinement",
        HardeningCategory::RootfsImmutability => "dynamic_re.firmware.rootfs_immutability",
    }
}

fn list_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let st = &app.dynamic_re.firmware;
    let items = &st.checklist.items;
    let count = cx.plural(
        "dynamic_re.firmware.checks",
        items.len() as f64,
        &[("count", &items.len())],
    );
    let copy = ui::icon_button(
        cx,
        "dynamic-re-firmware-copy",
        cx.text("dynamic_re.firmware.copy"),
        Builtin::Copy,
    )
    .on_press(|s: &mut App, act: &mut Act| {
        let text = s
            .dynamic_re
            .firmware
            .checklist
            .items
            .iter()
            .map(|i| {
                format!(
                    "{}\t{}\t{}\t{}",
                    i.id,
                    severity_label(i.severity),
                    i.title,
                    i.standard_ref
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        act.copy(text);
        s.toast(Tone::Success, s.text("dynamic_re.firmware.copied"));
    })
    .build(cx);
    let bar = ui::part::title_strip(
        t,
        "dynamic-re-firmware-left-strip",
        Some(cx.text("dynamic_re.firmware.title")),
        Some(&count),
        None,
        [copy],
    );
    let cols = [
        grid::Col::text(cx.text("dynamic_re.firmware.severity"), 112.0),
        grid::Col::text(cx.text("dynamic_re.firmware.category"), 208.0).drops(2),
        grid::Col::fill(cx.text("dynamic_re.firmware.check"), 140.0),
        grid::Col::text(cx.text("dynamic_re.firmware.standard"), 200.0).drops(1),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows = items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            table
                .row(
                    st.selected == Some(idx),
                    vec![
                        Some(ui::tag(
                            cx,
                            cx.text(severity_key(item.severity)),
                            severity_tone(item.severity),
                        )),
                        Some(grid::words(
                            &ink,
                            cx.text(category_key(item.category)).to_string(),
                            ink.body,
                        )),
                        Some(grid::words(&ink, item.title.clone(), ink.body)),
                        Some(grid::mono(&ink, item.standard_ref.clone(), ink.body)),
                    ],
                )
                .key(format!("dynamic-re-fw-check-{}", item.id))
                .on_press(move |s: &mut App| s.dynamic_re.firmware.selected = Some(idx))
        })
        .collect();
    part("dynamic-re-firmware-left")
        .bar(bar)
        .body([
            ui::strip(cx, "dynamic-re-firmware-note")
                .child(ui::text::caption(t, cx.text("dynamic_re.firmware.note"))),
            table.list(
                cx,
                "dynamic-re-firmware",
                "dynamic-re-firmware-scroll",
                rows,
                None,
            ),
        ])
        .build(t)
}

fn detail_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.dynamic_re.firmware;
    let Some(item) = st.selected.and_then(|i| st.checklist.items.get(i)) else {
        return part("dynamic-re-firmware-right")
            .title(cx.text("dynamic_re.firmware.check"))
            .body([ui::empty_state(
                cx,
                "dynamic-re-firmware-none",
                cx.text("dynamic_re.firmware.none_title"),
                Some(cx.text("dynamic_re.firmware.none_help")),
                None,
            )])
            .build(t);
    };
    part("dynamic-re-firmware-right")
        .title(item.title.clone())
        .body([col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "dynamic-re-firmware-detail-scroll", ui::Surface::Island)
            .child(
                ui::strip(cx, "dynamic-re-firmware-detail")
                    .child(ui::text::data_muted(
                        t,
                        format!("{}, {}", item.id, item.standard_ref),
                    ))
                    .child(ui::text::body(t, item.verification_goal.as_str())),
            )])
        .build(t)
}

pub(super) fn view(app: &App, cx: &Cx, span: (f32, f32)) -> El<App> {
    let split = super::place(app, cx, "dynamic-re-firmware-body", span).over(0.62);
    let layout = split.layout();
    split
        .build(
            cx,
            list_part(app, cx, layout.first.0),
            detail_part(app, cx),
            |s| s.dynamic_re.splits.at("dynamic-re-firmware-body"),
        )
        .grow(1.0)
        .h(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checklist_is_deterministic_and_complete() {
        let st = State::default();
        assert_eq!(st.checklist.schema_version, "1.0.0");
        assert!(st.checklist.items.len() >= 5);
        assert!(
            st.checklist
                .items
                .iter()
                .any(|i| i.category == HardeningCategory::CredentialHygiene)
        );
    }
}
