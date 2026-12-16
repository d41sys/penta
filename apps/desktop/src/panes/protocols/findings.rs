//! What the dissector flagged in the capture: cleartext credentials and risky Modbus or UDS
//! requests. The report is made when the capture is loaded.

use penta_core::protocols::ProtocolCaptureReport;
use weft::{Cx, El, col};

use crate::App;
use crate::ui::{self, grid};

const COLS: [grid::Col<'static>; 5] = [
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Id", 96.0).drops(2),
    grid::Col::fill("Finding", 140.0),
    grid::Col::text("CWE", 88.0).drops(1),
    grid::Col::num("Offset", 64.0).drops(3),
];

/// One line on what the report covers.
pub(super) fn summary(report: &ProtocolCaptureReport) -> String {
    let mut words = ui::count_label(report.packet_count, "packet", "packets");
    if !report.protocols_seen.is_empty() {
        words.push_str(&format!(", {}", report.protocols_seen.join(", ")));
    }
    if report.truncated {
        words.push_str(", cut short");
    }
    words
}

pub(super) fn view(app: &App, cx: &Cx, report: Option<&ProtocolCaptureReport>) -> El<App> {
    let st = &app.dynamic_re.protocols;
    let Some(report) = report else {
        return ui::empty_state(
            cx,
            "protocols-findings-none",
            "No findings report",
            Some(
                "A findings report is made for a pcap file or pcapng file, Modbus hex, a CAN candump or BLE GATT text.",
            ),
            None,
        );
    };
    if report.findings.is_empty() {
        return ui::empty_state(
            cx,
            "protocols-findings-clean",
            "No findings",
            Some("The dissector flagged nothing in this capture."),
            None,
        );
    }
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let table = grid::Table::new(&ink, &COLS);
    let rows = report
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| {
            table
                .row(
                    st.finding == Some(i),
                    vec![
                        Some(ui::tag(
                            cx,
                            ui::text::capitalize(&f.severity.to_lowercase()),
                            ui::tool::severity_tone(&f.severity),
                        )),
                        Some(grid::mono(&ink, f.id.clone(), ink.body)),
                        Some(grid::words(&ink, f.title.clone(), ink.body)),
                        Some(grid::mono(&ink, f.cwe.clone(), ink.body)),
                        Some(grid::figure(&ink, f.offset.to_string())),
                    ],
                )
                .key(format!("protocols-finding-{i}"))
                .on_press(move |s: &mut App| s.dynamic_re.protocols.finding = Some(i))
        })
        .collect();
    let list = table.list(
        cx,
        "protocols-findings",
        "protocols-findings-scroll",
        rows,
        None,
    );
    let Some(f) = st.finding.and_then(|i| report.findings.get(i)) else {
        return list;
    };
    col().w_full().grow(1.0).h(0.0).child(list).child(
        ui::strip(cx, "protocols-finding-detail")
            .child(
                ui::text::body_strong(t, f.title.as_str())
                    .min_w(0.0)
                    .tooltip(f.title.clone()),
            )
            .child(ui::text::body(t, f.summary.as_str())),
    )
}
