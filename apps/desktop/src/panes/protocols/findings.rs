//! What the dissector flagged in the capture: cleartext credentials and risky Modbus or UDS
//! requests. The report is made when the capture is loaded.

use domain::protocols::ProtocolCaptureReport;
use weft::{Cx, El, col};

use crate::App;
use ui::{self, grid};

/// One line on what the report covers.
pub(super) fn summary(cx: &Cx, report: &ProtocolCaptureReport) -> String {
    let mut words = super::packets(cx, report.packet_count);
    if !report.protocols_seen.is_empty() {
        words.push_str(&format!(", {}", report.protocols_seen.join(", ")));
    }
    if report.truncated {
        words.push_str(cx.text("dynamic_re.protocols.cut_short"));
    }
    words
}

pub(super) fn view(app: &App, cx: &Cx, report: Option<&ProtocolCaptureReport>) -> El<App> {
    let st = &app.dynamic_re.protocols;
    let Some(report) = report else {
        return ui::empty_state(
            cx,
            "protocols-findings-none",
            cx.text("dynamic_re.protocols.no_report"),
            Some(cx.text("dynamic_re.protocols.no_report_help")),
            None,
        );
    };
    if report.findings.is_empty() {
        return ui::empty_state(
            cx,
            "protocols-findings-clean",
            cx.text("dynamic_re.protocols.no_findings"),
            Some(cx.text("dynamic_re.protocols.no_findings_help")),
            None,
        );
    }
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let cols = [
        grid::Col::text(cx.text("dynamic_re.firmware.severity"), 88.0),
        grid::Col::text(cx.text("dynamic_re.toolchain.id"), 96.0).drops(2),
        grid::Col::fill(cx.text("dynamic_re.protocols.finding"), 140.0),
        grid::Col::text("CWE", 88.0).drops(1),
        grid::Col::num(cx.text("dynamic_re.protocols.offset"), 64.0).drops(3),
    ];
    let table = grid::Table::new(&ink, &cols);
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
                            super::severity_word(cx, &f.severity),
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
