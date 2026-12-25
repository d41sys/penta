use super::*;

/// The result the Secrets section shows beside its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SecretsView {
    Findings,
    Redacted,
}

pub(super) fn scan_for_secrets(app: &mut App) {
    let hits = SecretScanner::new().scan_text(
        &app.protect.scan_input,
        ScanSurface::ReportExport,
        &app.protect.scan_location,
        None,
        None,
    );
    let n = hits.len();
    app.protect.scan_hits = hits;
    app.protect.has_scanned = true;
    app.protect.secrets_view = SecretsView::Findings;
    app.toast(
        if n == 0 { Tone::Success } else { Tone::Warning },
        format!(
            "Secret scan complete: {}.",
            ui::count_label(n, "finding", "findings")
        ),
    );
}

pub(super) fn redact_for_export(app: &mut App) {
    let (redacted, count) = SecretScanner::new().redact_safe(&app.protect.scan_input);
    app.protect.redacted_output = Some(redacted);
    app.protect.secrets_view = SecretsView::Redacted;
    app.protect.redacted_count = count;
    app.toast(
        Tone::Success,
        format!(
            "Redacted {} for export.",
            ui::count_label(count, "secret or PII span", "secret or PII spans")
        ),
    );
}

pub(super) fn view_secrets(app: &App, cx: &Cx, size: Size, pane_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect;
    let empty_input = st.scan_input.trim().is_empty();
    let compact = size == Size::Compact;
    let split = ui::split(
        "protect-secrets-split",
        "Drag to resize",
        &st.splits.get("protect-secrets-split"),
        app.body_span(cx, Pane::Protect),
    )
    .stack(compact)
    .initial(if compact { 0.4 } else { 0.5 });
    let hits_w = split.layout().second.0;

    let loc_w = if size == Size::Compact { 100.0 } else { 220.0 };
    let (scan_l, redact_l) = ("Scan", "Redact");
    let mut bar = ui::toolbar("protect-secrets-toolbar", pane_w)
        .start(Item::fill(
            ui::field(
                cx,
                "protect-scan-loc",
                "Surface or file name",
                st.scan_location.clone(),
            )
            .placeholder("Surface or file name")
            .on_change(|s: &mut App, _, v| s.protect.scan_location = v)
            .build(cx),
            loc_w,
        ))
        .start(Item::new(
            ui::button(cx, "protect-scan-btn", scan_l, Kind::Primary)
                .disabled(empty_input)
                .on_press(|s: &mut App, _| scan_for_secrets(s))
                .build(cx),
            ui::control_w(cx.theme(), scan_l, false),
        ))
        .start(
            Item::new(
                ui::button(cx, "protect-redact-btn", redact_l, Kind::Quiet)
                    .disabled(empty_input)
                    .on_press(|s: &mut App, _| redact_for_export(s))
                    .build(cx),
                ui::control_w(cx.theme(), redact_l, false),
            )
            .fold(
                1,
                MenuOption::new("Redact for export")
                    .on_press(|s: &mut App, _| redact_for_export(s)),
            ),
        );
    let have_both = st.has_scanned && st.redacted_output.is_some();
    if have_both {
        let views = ["Findings", "Redacted"];
        let w: f32 = views
            .iter()
            .map(|v| ui::text_w(tk.text.label.size, v) + 2.0 * tk.block)
            .sum();
        bar = bar.end(Item::new(
            ui::segmented("protect-secrets-view", "Result", views)
                .selected(Some(usize::from(st.secrets_view == SecretsView::Redacted)))
                .on_select(|s: &mut App, _, i| {
                    s.protect.secrets_view = if i == 1 {
                        SecretsView::Redacted
                    } else {
                        SecretsView::Findings
                    };
                })
                .build(cx),
            w,
        ));
    }
    let redacted_shown = st
        .redacted_output
        .as_ref()
        .filter(|_| st.secrets_view == SecretsView::Redacted);
    if let Some(redacted) = redacted_shown {
        let copy = |redacted: String| {
            move |s: &mut App, act: &mut Act| {
                act.copy(redacted.clone());
                s.toast(Tone::Success, "Copied the redacted text.");
            }
        };
        bar = bar.end(
            Item::new(
                ui::icon_button(
                    cx,
                    "protect-copy-redacted",
                    "Copy redacted text",
                    Builtin::Copy,
                )
                .on_press(copy(redacted.clone()))
                .build(cx),
                tk.control_h,
            )
            .fold(
                2,
                MenuOption::new("Copy redacted text")
                    .icon(Builtin::Copy)
                    .on_press(copy(redacted.clone())),
            ),
        );
    }

    let input = ui::part("protect-scan-input-part")
        .title("Text to scan")
        .well(
            ui::text_area(
                "protect-scan-input",
                "Text to scan or redact",
                st.scan_input.clone(),
            )
            .placeholder("Paste a response, a log or a report to scan…")
            .mono()
            .fill()
            .on_change(|s: &mut App, _, v| s.protect.scan_input = v)
            .build(cx),
        )
        .build(t);

    let result = match st.secrets_view {
        SecretsView::Redacted if st.redacted_output.is_some() => {
            let text = ui::text::sanitize_display(st.redacted_output.clone().unwrap_or_default());
            let version = ui::text_version(&text);
            ui::part("protect-scan-result")
                .title("Redacted copy")
                .well(ui::code_view("protect-redacted-view", text, version).build(cx))
                .build(t)
        }
        _ => {
            let empty = |body: El<App>| {
                let count = st
                    .has_scanned
                    .then(|| ui::count_label(st.scan_hits.len(), "finding", "findings"));
                ui::part("protect-scan-result")
                    .bar(ui::part::title_strip(
                        t,
                        "protect-scan-result-strip",
                        Some("Findings"),
                        count.as_deref(),
                        None,
                        [],
                    ))
                    .body([body])
                    .build(t)
            };
            if !st.has_scanned && st.redacted_output.is_none() {
                empty(ui::empty_state(
                    cx,
                    "protect-secrets-idle",
                    "Nothing scanned yet",
                    Some(
                        "Scan finds secrets and personal data; Redact writes a copy safe to export.",
                    ),
                    None,
                ))
            } else if st.scan_hits.is_empty() && st.has_scanned {
                empty(ui::empty_state(
                    cx,
                    "protect-scan-clean",
                    "No secrets found",
                    Some("The scan found no secret or personal data in this text."),
                    None,
                ))
            } else if !st.has_scanned {
                empty(ui::empty_state(
                    cx,
                    "protect-scan-none",
                    "Not scanned",
                    Some("Scan the text to list what it leaks."),
                    None,
                ))
            } else {
                view_scan_hits(cx, size, &st.scan_hits, hits_w)
            }
        }
    };

    let split = split
        .build(cx, input, result, |s| {
            s.protect.splits.at("protect-secrets-split")
        })
        .grow(1.0)
        .h(0.0);

    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(bar.build(app, cx))
        .child(split)
}

fn view_scan_hits(cx: &Cx, size: Size, hits: &[SecretScanHit], width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let preview_w = if size == Size::Wide { 200.0 } else { 140.0 };
    let cols = [
        Col::fill("Finding", 120.0),
        Col::text("Severity", 80.0),
        Col::num("Line", 64.0).drops(1),
        Col::text("Masked value", preview_w).drops(2),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows = hits
        .iter()
        .enumerate()
        .map(|(idx, hit)| {
            let fp: String = hit.fingerprint_blake3.chars().take(12).collect();
            let tip = format!(
                "{}\n{} at {}:{}\nblake3 {fp}\n{}",
                hit.title, hit.detector_id, hit.location, hit.line, hit.remediation
            );
            table
                .row(
                    false,
                    [
                        Some(grid::words(&ink, hit.title.as_str(), ink.strong).tooltip(tip)),
                        Some(grid::words(
                            &ink,
                            ui::text::capitalize(&hit.severity.trim().to_lowercase()),
                            ui::tool::tone_ink(t, ui::tool::severity_tone(&hit.severity)),
                        )),
                        Some(grid::figure(&ink, hit.line.to_string())),
                        Some(grid::mono(&ink, hit.masked_preview.as_str(), ink.body)),
                    ],
                )
                .key(format!("protect-hit-{idx}"))
        })
        .collect();
    ui::part("protect-scan-result")
        .bar(table.strip(t, "protect-scan-result-strip"))
        .body([table.body(
            cx,
            "protect-hits",
            "protect-hits-scroll",
            rows,
            Some(ui::count_label(hits.len(), "finding", "findings")),
        )])
        .build(t)
}
