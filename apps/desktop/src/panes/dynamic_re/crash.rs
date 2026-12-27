//! Crash triage: traces pasted from ASan, UBSan, Frida, GDB or lldb are parsed off the UI
//! thread into a list of crashes (one per fingerprint), each with its classification and
//! frames, and the one chosen can be promoted to a finding.

use std::collections::BTreeMap;

use domain::crash_triage::{CrashTriageReport, parse_crash_trace, promote_crash_to_finding};
use domain::{Actor, EventKind, FindingRecord};
use weft::kit::Tone;
use weft::{Act, Builtin, Cx, El, col};

use crate::App;
use crate::panes::Pane;
use crate::panes::protocols::severity_word;
use ui::{self, FadeScroll, Kind, Tokens, form, grid, part};

/// The most crashes kept; the oldest leaves when a new one comes.
const MAX_CRASHES: usize = 200;

pub(super) const EXAMPLE_LABELS: [&str; 5] = [
    "ASan heap use-after-free (CWE-416)",
    "ASan heap buffer overflow (CWE-122)",
    "UBSan signed integer overflow (CWE-190)",
    "Frida native exception JSON (CWE-476)",
    "GDB SIGSEGV backtrace (CWE-476)",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Example {
    AsanUaf,
    AsanHeapOverflow,
    UbsanSignedOverflow,
    FridaJson,
    GdbSegv,
}

impl Example {
    const ALL: [Example; 5] = [
        Example::AsanUaf,
        Example::AsanHeapOverflow,
        Example::UbsanSignedOverflow,
        Example::FridaJson,
        Example::GdbSegv,
    ];
}

#[derive(Default)]
pub(super) struct State {
    input: String,
    target: String,
    crashes: Vec<CrashTriageReport>,
    selected: Option<usize>,
    pub(super) working: bool,
    error: Option<String>,
    example_open: bool,
    /// The finding each promoted crash became, by fingerprint.
    pub(super) promoted: BTreeMap<String, FindingRecord>,
    promoting: bool,
}

impl State {
    pub(super) fn set_input(&mut self, text: String) {
        self.input = text;
    }

    #[cfg(test)]
    pub(super) fn crashes(&self) -> &[CrashTriageReport] {
        &self.crashes
    }
}

impl State {
    fn chosen(&self) -> Option<&CrashTriageReport> {
        self.selected.and_then(|i| self.crashes.get(i))
    }
}

/// Reads the pasted trace, off the UI thread, and adds the crash it describes to the list.
pub(super) fn parse(app: &mut App) {
    let st = &mut app.dynamic_re.crash;
    if st.working {
        return;
    }
    st.working = true;
    st.error = None;
    let raw = st.input.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || parse_crash_trace(&raw).map_err(|e| e.to_string()))
                .await
                .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            let st = &mut app.dynamic_re.crash;
            st.working = false;
            match res {
                Ok(report) => {
                    let (class, cwe) = (report.bug_class.clone(), report.cwe.clone());
                    add(st, report);
                    app.toast(
                        Tone::Success,
                        app.format(
                            "dynamic_re.crash.parsed",
                            &[("class", &class), ("cwe", &cwe)],
                        ),
                    );
                }
                Err(why) => {
                    st.error = Some(why);
                }
            }
        },
    );
}

/// Adds `report`, or chooses the crash with the same fingerprint when it is already listed.
fn add(st: &mut State, report: CrashTriageReport) {
    if let Some(at) = st
        .crashes
        .iter()
        .position(|c| c.fingerprint == report.fingerprint)
    {
        st.selected = Some(at);
        return;
    }
    if st.crashes.len() >= MAX_CRASHES {
        st.crashes.remove(0);
    }
    st.crashes.push(report);
    st.selected = Some(st.crashes.len() - 1);
}

fn promote(app: &mut App) {
    let Some(report) = app.dynamic_re.crash.chosen().cloned() else {
        app.toast(Tone::Warning, app.text("dynamic_re.crash.choose_first"));
        return;
    };
    let Some(host) = app.host.clone() else {
        app.toast(Tone::Danger, app.text("dynamic_re.crash.no_workspace"));
        return;
    };
    let label = app.dynamic_re.crash.target.trim().to_string();
    let label = if label.is_empty() {
        "target".to_string()
    } else {
        label
    };
    app.dynamic_re.crash.promoting = true;
    app.spawn(
        async move {
            let fingerprint = report.fingerprint.clone();
            let rec = promote_crash_to_finding(&host.store, &report, &label)
                .map_err(|e| e.to_string())?;
            host.bus().publish(
                Actor::Operator,
                EventKind::FindingCandidate,
                format!("Promoted crash finding {} ({})", rec.id, rec.vuln_class),
            );
            Ok::<_, String>((fingerprint, rec))
        },
        |app, _, res| {
            let st = &mut app.dynamic_re.crash;
            st.promoting = false;
            match res {
                Ok((fingerprint, rec)) => {
                    let (id, cwe) = (rec.id.clone(), rec.vuln_class.clone());
                    st.promoted.insert(fingerprint, rec);
                    app.toast(
                        Tone::Success,
                        app.format("dynamic_re.crash.promoted", &[("id", &id), ("cwe", &cwe)]),
                    );
                }
                Err(why) => {
                    st.error = Some(why);
                }
            }
        },
    );
}

pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.dynamic_re.crash;
    let example = ui::select(
        "dynamic-re-crash-example",
        cx.text("dynamic_re.crash.load_example"),
    )
    .options(EXAMPLE_LABELS)
    .selected(None)
    .open(st.example_open)
    .on_open(|s: &mut App, open| s.dynamic_re.crash.example_open = open)
    .on_choose(|s, i| {
        let st = &mut s.dynamic_re.crash;
        st.example_open = false;
        if let Some(e) = Example::ALL.get(i) {
            st.input = sample_crash_trace(*e).to_string();
            st.error = None;
        }
    })
    .max_w(240.0)
    .chrome()
    .build(cx);
    tools.control(example, 240.0).primary(
        "dynamic-re-crash-parse",
        cx.text("dynamic_re.results.parse"),
        Some(Builtin::Play),
        st.working,
        |s, _| parse(s),
    )
}

fn trace_part(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.dynamic_re.crash;
    let target = form::stacked(
        cx,
        "dynamic-re-crash-target-row",
        cx.text("dynamic_re.field.target"),
        cx.text("dynamic_re.crash.target_help"),
        ui::field(
            cx,
            "dynamic-re-crash-target",
            cx.text("dynamic_re.crash.target_label"),
            st.target.as_str(),
        )
        .placeholder("firmware-parser")
        .on_change(|s: &mut App, _, v| s.dynamic_re.crash.target = v)
        .build(cx)
        .w_full(),
    );
    let mut body = col().w_full().grow(1.0).h(0.0).child(
        col()
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, 0.0)
            .child(target),
    );
    if let Some(why) = &st.error {
        body = body.child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, 0.0)
                .child(ui::error_line(
                    cx,
                    "dynamic-re-crash-error",
                    why,
                    |s: &mut App, _| parse(s),
                )),
        );
    }
    body = body.child(
        // Inset, so the editor's edge is seen.
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .pad_xy(tk.inset, tk.gap)
            .child(
                ui::text_area(
                    "dynamic-re-crash-input",
                    cx.text("dynamic_re.crash.trace_label"),
                    st.input.clone(),
                )
                .placeholder(cx.text("dynamic_re.crash.paste_hint"))
                .mono()
                .fill()
                .on_change(|s: &mut App, _, v| s.dynamic_re.crash.set_input(v))
                .build(cx),
            ),
    );
    part("dynamic-re-crash-left")
        .title(cx.text("dynamic_re.crash.trace"))
        .body([body])
        .build(t)
}

fn list_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.dynamic_re.crash;
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let count = cx.plural(
        "dynamic_re.crash.count",
        st.crashes.len() as f64,
        &[("count", &st.crashes.len())],
    );
    let cols = [
        grid::Col::text(cx.text("dynamic_re.firmware.severity"), 112.0),
        grid::Col::fill(cx.text("dynamic_re.crash.crash"), 120.0),
        grid::Col::text("CWE", 80.0).drops(2),
        grid::Col::text(cx.text("dynamic_re.crash.where"), 160.0).drops(1),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let bar = table.strip(t, "dynamic-re-crash-list-strip");
    if st.crashes.is_empty() {
        return part("dynamic-re-crash-list")
            .bar(bar)
            .body([ui::empty_state(
                cx,
                "dynamic-re-crash-empty",
                cx.text("dynamic_re.crash.empty_title"),
                Some(cx.text("dynamic_re.crash.empty_help")),
                None,
            )])
            .build(t);
    }
    let rows = st
        .crashes
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let top = c
                .frames
                .first()
                .map_or_else(String::new, |f| f.function.clone());
            table
                .row(
                    st.selected == Some(i),
                    vec![
                        Some(ui::tag(
                            cx,
                            severity_word(cx, &c.severity),
                            ui::tool::severity_tone(&c.severity),
                        )),
                        Some(grid::words(&ink, c.bug_class.clone(), ink.body)),
                        Some(grid::mono(&ink, c.cwe.clone(), ink.body)),
                        Some(grid::mono(&ink, top, ink.body)),
                    ],
                )
                .key(format!("dynamic-re-crash-row-{i}"))
                .on_press(move |s: &mut App| s.dynamic_re.crash.selected = Some(i))
        })
        .collect();
    part("dynamic-re-crash-list")
        .bar(bar)
        .body([table.body(
            cx,
            "dynamic-re-crash-table",
            "dynamic-re-crash-list-scroll",
            rows,
            Some(count),
        )])
        .build(t)
}

fn detail_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let st = &app.dynamic_re.crash;
    let ink = grid::Ink::of(t);
    let Some(report) = st.chosen() else {
        return part("dynamic-re-crash-right")
            .title(cx.text("dynamic_re.crash.crash"))
            .body([ui::empty_state(
                cx,
                "dynamic-re-crash-none",
                cx.text("dynamic_re.crash.none_title"),
                Some(cx.text("dynamic_re.crash.none_help")),
                None,
            )])
            .build(t);
    };
    let promoted = st.promoted.get(&report.fingerprint);
    let can_promote = !st.promoting && promoted.is_none();
    let promote_btn = ui::button(
        cx,
        "dynamic-re-crash-promote",
        if st.promoting {
            cx.text("dynamic_re.crash.promoting")
        } else {
            cx.text("dynamic_re.crash.promote")
        },
        Kind::Quiet,
    )
    .icon(Builtin::Bug)
    .disabled(!can_promote)
    .on_press(|s: &mut App, _| promote(s))
    .build(cx);
    let fp = report.fingerprint.clone();
    let mut strip = ui::strip(cx, "dynamic-re-crash-badges")
        .child(ui::strip_head(
            cx,
            vec![
                ui::tag(
                    cx,
                    severity_word(cx, &report.severity),
                    ui::tool::severity_tone(&report.severity),
                ),
                ui::text::label(t, format!("{}, {}", report.sanitizer, report.cwe)),
                ui::text::data_muted(t, report.fingerprint.as_str())
                    .key("dynamic-re-crash-fingerprint")
                    .min_w(0.0)
                    .shrink(1.0)
                    .tooltip(report.fingerprint.clone()),
            ],
            vec![
                ui::icon_button(
                    cx,
                    "dynamic-re-copy-fp",
                    cx.text("dynamic_re.crash.copy_fp"),
                    Builtin::Copy,
                )
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(fp.clone());
                    s.toast(Tone::Success, s.text("dynamic_re.crash.copied_fp"));
                })
                .build(cx),
            ],
        ))
        .child(ui::text::body(t, report.summary.as_str()));
    if let Some(rec) = promoted {
        let filed = cx.format(
            "dynamic_re.crash.filed",
            &[
                ("id", &rec.id),
                ("class", &rec.vuln_class),
                ("severity", &severity_word(cx, &rec.severity.to_string())),
            ],
        );
        strip = strip.child(ui::strip_head(
            cx,
            vec![
                ui::text::caption(t, filed.clone())
                    .key("dynamic-re-crash-promoted-banner")
                    .min_w(0.0)
                    .shrink(1.0)
                    .tooltip(filed),
            ],
            vec![
                ui::button(
                    cx,
                    "dynamic-re-open-findings",
                    cx.text("dynamic_re.crash.open_findings"),
                    Kind::Ghost,
                )
                .on_press(|s: &mut App, act: &mut Act| s.open_pane(act, Pane::Findings))
                .build(cx),
            ],
        ));
    }
    let cols = [
        grid::Col::num("#", 48.0),
        grid::Col::fill(cx.text("dynamic_re.crash.function"), 140.0),
        grid::Col::fill(cx.text("dynamic_re.crash.location"), 200.0).drops(1),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows = report
        .frames
        .iter()
        .map(|f| {
            table
                .row(
                    false,
                    vec![
                        Some(grid::figure(&ink, f.index.to_string())),
                        Some(grid::mono(&ink, f.function.clone(), ink.body)),
                        Some(grid::mono(&ink, f.location.clone(), ink.body)),
                    ],
                )
                .key(format!("dynamic-re-crash-frame-{}", f.index))
        })
        .collect();
    let body = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(strip)
        .child(table.list(
            cx,
            "dynamic-re-crash-frames",
            "dynamic-re-crash-report-scroll",
            rows,
            None,
        ));
    part("dynamic-re-crash-right")
        .title(report.bug_class.clone())
        .actions([promote_btn])
        .body([body])
        .build(t)
}

/// What each part of a compact pane gets, in a scroll: the trace, the crashes, the chosen one.
/// Under this width the trace and the crashes would stack, with no room for the chosen one.
const SIDE_BY_SIDE_W: f32 = 760.0;

const COMPACT_PART_H: [f32; 3] = [360.0, 240.0, 460.0];

pub(super) fn view(app: &App, cx: &Cx, span: (f32, f32)) -> El<App> {
    if span.0 < SIDE_BY_SIDE_W {
        let part =
            |el: El<App>, h: f32| col().w_full().h(h).shrink(0.0).child(el.w_full().h_full());
        return col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "dynamic-re-crash-scroll", ui::Surface::Island)
            .child(part(trace_part(app, cx), COMPACT_PART_H[0]))
            .child(part(list_part(app, cx, span.0), COMPACT_PART_H[1]))
            .child(part(detail_part(app, cx, span.0), COMPACT_PART_H[2]));
    }
    let outer = super::place(app, cx, "dynamic-re-crash-body", span).list_detail(300.0, 400.0);
    let right_w = outer.layout().second.0;
    let right_h = outer.layout().second.1;
    let inner = super::place(app, cx, "dynamic-re-crash-split", (right_w, right_h)).over(0.38);
    let inner_layout = inner.layout();
    let list = list_part(app, cx, inner_layout.first.0);
    let detail = detail_part(app, cx, inner_layout.second.0);
    let right = inner
        .build(cx, list, detail, |s| {
            s.dynamic_re.splits.at("dynamic-re-crash-split")
        })
        .grow(1.0)
        .h(0.0);
    outer
        .build(cx, trace_part(app, cx), right, |s| {
            s.dynamic_re.splits.at("dynamic-re-crash-body")
        })
        .grow(1.0)
        .h(0.0)
}

/// Example traces a person can load to see what a parse looks like.
#[must_use]
pub(super) fn sample_crash_trace(sample: Example) -> &'static str {
    match sample {
        Example::AsanUaf => {
            "\
=================================================================
==44210==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000050 at pc 0x555555555269 bp 0x7fffffffdc10 sp 0x7fffffffdc08
READ of size 8 at 0x602000000050 thread T0
    #0 0x555555555269 in decode_tlv_frame /tmp/fuzz-run-01/src/parser.c:77:13
    #1 0x555555555410 in dispatch_pdu /tmp/fuzz-run-01/src/dispatch.c:112:5
    #2 0x555555555520 in main /tmp/fuzz-run-01/src/main.c:24:9

SUMMARY: AddressSanitizer: heap-use-after-free /tmp/fuzz-run-01/src/parser.c:77:13 in decode_tlv_frame"
        }
        Example::AsanHeapOverflow => {
            "\
=================================================================
==11223==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000030 at pc 0x555555555269 bp 0x7fffffffdc10 sp 0x7fffffffdc08
WRITE of size 8 at 0x602000000030 thread T0
    #0 0x555555555269 in parse_packet /tmp/fuzz-run-111/src/parser.c:42:13
    #1 0x555555555410 in dispatch_frame /tmp/fuzz-run-111/src/dispatch.c:105:5
    #2 0x555555555520 in main /tmp/fuzz-run-111/src/main.c:19:9

SUMMARY: AddressSanitizer: heap-buffer-overflow /tmp/fuzz-run-111/src/parser.c:42:13 in parse_packet"
        }
        Example::UbsanSignedOverflow => {
            "\
/tmp/run1/src/length_calc.c:18:15: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
    #0 0x5555555551a0 in calc_frame_offset /tmp/run1/src/length_calc.c:18:15
    #1 0x555555555320 in parse_header /tmp/run1/src/parser.c:61:9"
        }
        Example::FridaJson => {
            r#"{
  "type": "access-violation",
  "address": "0x7f1100112233",
  "memory": { "operation": "read", "address": "0x0" },
  "backtrace": [
    "0x7f1100112233 libparser.so!parse_header+0x1c",
    "0x7f1100114400 libparser.so!handle_msg+0x44"
  ]
}"#
        }
        Example::GdbSegv => {
            "\
Program received signal SIGSEGV, Segmentation fault.
#0  0x00005555555551a9 in parse_pkt (buf=0x7fffffffe120, len=16) at /tmp/run-a/src/parser.c:88
#1  0x00005555555552b0 in main (argc=2, argv=0x7fffffffe308) at /tmp/run-a/src/main.c:12"
        }
    }
}

#[cfg(test)]
mod tests {
    use domain::WorkspaceStore;

    use super::*;

    #[test]
    fn crash_triage_parses_all_examples_and_promotes_a_deduplicated_finding()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        for example in Example::ALL {
            let report = parse_crash_trace(sample_crash_trace(example))?;
            assert_eq!(report.fingerprint.len(), 64);
            assert!(!report.frames.is_empty());
            assert!(report.cwe.starts_with("CWE-"));
        }
        let uaf = parse_crash_trace(sample_crash_trace(Example::AsanUaf))?;
        assert_eq!(uaf.cwe, "CWE-416");
        assert_eq!(uaf.severity, "critical");
        let first = promote_crash_to_finding(&store, &uaf, "firmware-parser")?;
        let second = promote_crash_to_finding(&store, &uaf, "firmware-parser")?;
        assert_eq!(first.id, second.id);
        assert!(first.id.starts_with("crash-"));
        assert_eq!(first.vuln_class, "CWE-416");
        assert_eq!(first.asset_id.as_deref(), Some("target:firmware-parser"));
        assert_eq!(store.list_findings()?.len(), 1);
        Ok(())
    }

    #[test]
    fn the_same_crash_is_listed_once_and_the_list_is_bounded()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut st = State::default();
        let uaf = parse_crash_trace(sample_crash_trace(Example::AsanUaf))?;
        let overflow = parse_crash_trace(sample_crash_trace(Example::AsanHeapOverflow))?;
        add(&mut st, uaf.clone());
        add(&mut st, overflow);
        add(&mut st, uaf);
        assert_eq!(st.crashes.len(), 2);
        assert_eq!(st.selected, Some(0));
        for i in 0..MAX_CRASHES + 5 {
            let mut c = st.crashes[0].clone();
            c.fingerprint = format!("{i:064}");
            add(&mut st, c);
        }
        assert_eq!(st.crashes.len(), MAX_CRASHES);
        Ok(())
    }
}
