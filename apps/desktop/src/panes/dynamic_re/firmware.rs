//! Firmware: the hardening checklist `penta-plugins` ships, to read and work through by hand.
//! Penta does not test a firmware image.

use penta_plugins::{
    FirmwareAuditChecklist, HardeningCategory, HardeningSeverity,
    default_firmware_hardening_checklist,
};
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El, col};

use crate::App;
use crate::ui::{self, FadeScroll, grid, part};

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

fn category_label(cat: HardeningCategory) -> &'static str {
    match cat {
        HardeningCategory::FilesystemIntegrity => "filesystem-integrity",
        HardeningCategory::CredentialHygiene => "credential-hygiene",
        HardeningCategory::PrivilegeMinimization => "privilege-minimization",
        HardeningCategory::SyscallConfinement => "syscall-confinement",
        HardeningCategory::RootfsImmutability => "rootfs-immutability",
    }
}

const CHECK_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Category", 160.0).drops(2),
    grid::Col::fill("Check", 140.0),
    grid::Col::text("Standard", 120.0).drops(1),
];

fn list_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let st = &app.dynamic_re.firmware;
    let items = &st.checklist.items;
    let count = ui::count_label(items.len(), "check", "checks");
    let copy = ui::icon_button(
        cx,
        "dynamic-re-firmware-copy",
        "Copy checklist",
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
        s.toast(Tone::Success, "Copied the hardening checklist.");
    })
    .build(cx);
    let bar = ui::part::title_strip(
        t,
        "dynamic-re-firmware-left-strip",
        Some("Hardening checklist"),
        Some(&count),
        None,
        [copy],
    );
    let table = grid::Table::new(&ink, &CHECK_COLS).fit(width);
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
                            ui::text::capitalize(severity_label(item.severity)),
                            severity_tone(item.severity),
                        )),
                        Some(grid::words(
                            &ink,
                            ui::text::capitalize(&category_label(item.category).replace('-', " ")),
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
            ui::strip(cx, "dynamic-re-firmware-note").child(ui::text::caption(
                t,
                "A list to work through by hand. Penta does not test a firmware image.",
            )),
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
            .title("Check")
            .body([ui::empty_state(
                cx,
                "dynamic-re-firmware-none",
                "No check chosen",
                Some("Pick a check to read how to verify it."),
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
