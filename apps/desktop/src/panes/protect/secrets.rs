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
    let words = app.plural("protect.secrets.scan_done", n as f64, &[("count", &n)]);
    app.toast(if n == 0 { Tone::Success } else { Tone::Warning }, words);
}

pub(super) fn redact_for_export(app: &mut App) {
    let (redacted, count) = SecretScanner::new().redact_safe(&app.protect.scan_input);
    app.protect.redacted_output = Some(redacted);
    app.protect.secrets_view = SecretsView::Redacted;
    app.protect.redacted_count = count;
    let words = app.plural(
        "protect.secrets.redacted_done",
        count as f64,
        &[("count", &count)],
    );
    app.toast(Tone::Success, words);
}

/// Scan and Redact, and which of their results shows.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    mut tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.protect;
    let tk = Tokens::of(cx.theme());
    let empty_input = st.scan_input.trim().is_empty();
    if st.has_scanned && st.redacted_output.is_some() {
        let views = [
            cx.text("protect.secrets.findings"),
            cx.text("protect.secrets.redacted"),
        ];
        let w: f32 = views
            .iter()
            .map(|v| ui::text_w(tk.text.label.size, v) + 2.0 * tk.block)
            .sum();
        tools = tools.control(
            ui::segmented(
                "protect-secrets-view",
                cx.text("protect.secrets.result"),
                views,
            )
            .chrome()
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
        );
    }
    let redacted_shown = st
        .redacted_output
        .as_ref()
        .filter(|_| st.secrets_view == SecretsView::Redacted);
    if let Some(redacted) = redacted_shown {
        let redacted = redacted.clone();
        tools = tools.tool(
            "protect-copy-redacted",
            cx.text("protect.secrets.copy_redacted"),
            Builtin::Copy,
            false,
            move |s, act| {
                act.copy(redacted.clone());
                s.toast(Tone::Success, s.text("protect.secrets.copied_redacted"));
            },
        );
    }
    tools
        .tool(
            "protect-redact-btn",
            cx.text("protect.secrets.redact"),
            Builtin::EyeOff,
            empty_input,
            |s, _| redact_for_export(s),
        )
        .primary(
            "protect-scan-btn",
            cx.text("protect.secrets.scan"),
            None,
            empty_input,
            |s, _| scan_for_secrets(s),
        )
}

pub(super) fn view_secrets(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect;
    let compact = size == Size::Compact;
    let split = ui::split(
        "protect-secrets-split",
        cx.text("protect.drag_resize"),
        &st.splits.get("protect-secrets-split"),
        app.body_span(cx, Pane::Protect),
    )
    .stack(compact)
    .initial(if compact { 0.4 } else { 0.5 });
    let hits_w = split.layout().second.0;

    let location = ui::field(
        cx,
        "protect-scan-loc",
        cx.text("protect.secrets.location"),
        st.scan_location.clone(),
    )
    .placeholder(cx.text("protect.secrets.location"))
    .on_change(|s: &mut App, _, v| s.protect.scan_location = v)
    .build(cx)
    .w_full();

    let input = ui::part("protect-scan-input-part")
        .title(cx.text("protect.secrets.input_title"))
        .well(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .child(
                    row()
                        .w_full()
                        .shrink(0.0)
                        .pad_xy(tk.inset, tk.gap)
                        .child(location),
                )
                .child(
                    ui::text_area(
                        "protect-scan-input",
                        cx.text("protect.secrets.input_label"),
                        st.scan_input.clone(),
                    )
                    .placeholder(cx.text("protect.secrets.input_placeholder"))
                    .mono()
                    .fill()
                    .on_change(|s: &mut App, _, v| s.protect.scan_input = v)
                    .build(cx),
                ),
        )
        .build(t);

    let result = match st.secrets_view {
        SecretsView::Redacted if st.redacted_output.is_some() => {
            let text = ui::text::sanitize_display(st.redacted_output.clone().unwrap_or_default());
            let version = ui::text_version(&text);
            ui::part("protect-scan-result")
                .title(cx.text("protect.secrets.redacted_copy"))
                .well(ui::code_view("protect-redacted-view", text, version).build(cx))
                .build(t)
        }
        _ => {
            let empty = |body: El<App>| {
                // With none, the scene under the title says so.
                let count = (st.has_scanned && !st.scan_hits.is_empty()).then(|| {
                    cx.plural(
                        "protect.count.finding",
                        st.scan_hits.len() as f64,
                        &[("count", &st.scan_hits.len())],
                    )
                });
                ui::part("protect-scan-result")
                    .bar(ui::part::title_strip(
                        t,
                        "protect-scan-result-strip",
                        Some(cx.text("protect.secrets.findings")),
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
                    cx.text("protect.secrets.idle.title"),
                    Some(cx.text("protect.secrets.idle.body")),
                    None,
                ))
            } else if st.scan_hits.is_empty() && st.has_scanned {
                empty(ui::empty_state(
                    cx,
                    "protect-scan-clean",
                    cx.text("protect.secrets.clean.title"),
                    Some(cx.text("protect.secrets.clean.body")),
                    None,
                ))
            } else if !st.has_scanned {
                empty(ui::empty_state(
                    cx,
                    "protect-scan-none",
                    cx.text("protect.secrets.none.title"),
                    Some(cx.text("protect.secrets.none.body")),
                    None,
                ))
            } else {
                view_scan_hits(cx, size, &st.scan_hits, hits_w)
            }
        }
    };

    split
        .build(cx, input, result, |s| {
            s.protect.splits.at("protect-secrets-split")
        })
        .grow(1.0)
        .h(0.0)
}

fn view_scan_hits(cx: &Cx, size: Size, hits: &[SecretScanHit], width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let preview_w = if size == Size::Wide { 140.0 } else { 120.0 };
    let cols = [
        Col::fill(cx.text("protect.secrets.col.finding"), 120.0),
        Col::text(cx.text("protect.secrets.col.severity"), 96.0),
        Col::num(cx.text("protect.secrets.col.line"), 64.0).drops(1),
        Col::text(cx.text("protect.secrets.col.masked"), preview_w).drops(2),
    ];
    let table = grid::Table::new(&ink, &cols).fit(width);
    let rows = hits
        .iter()
        .enumerate()
        .map(|(idx, hit)| {
            let fp: String = hit.fingerprint_blake3.chars().take(12).collect();
            let at = cx.format(
                "protect.secrets.at",
                &[
                    ("detector", &hit.detector_id),
                    ("location", &hit.location),
                    ("line", &hit.line),
                ],
            );
            let tip = format!("{}\n{at}\nblake3 {fp}\n{}", hit.title, hit.remediation);
            table
                .row(
                    false,
                    [
                        Some(grid::words(&ink, hit.title.as_str(), ink.strong).tooltip(tip)),
                        Some(grid::words(
                            &ink,
                            severity_words(cx.strings(), &hit.severity),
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
            Some(cx.plural(
                "protect.count.finding",
                hits.len() as f64,
                &[("count", &hits.len())],
            )),
        )])
        .build(t)
}
