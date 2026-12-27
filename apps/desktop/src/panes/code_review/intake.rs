//! Intake section: bug-bounty reports ranked by KEV, EPSS and SLA.

use super::*;
use protect::SecretScanner;

pub(super) const SAMPLE_HACKERONE_JSON: &str = r#"[
  {
    "id": "H1-294810",
    "title": "Pre-Auth SSRF to Cloud Metadata via Webhook Fetcher",
    "vulnerability_information": "Attacker supplies internal webhook URL allowing IMDS credential theft.",
    "severity_rating": "critical",
    "weakness": { "external_id": "CWE-918" },
    "cve_ids": ["CVE-2024-21626"],
    "reporter": "alice_sec",
    "program": "acme-cloud",
    "target_url": "https://api.acme-cloud.example/v1/webhooks/test",
    "reference_urls": ["https://nvd.nist.gov/vuln/detail/CVE-2024-21626", "http://169.254.169.254/latest/meta-data/"],
    "in_kev": true,
    "epss_score": 0.94,
    "exposure": "external_internet",
    "created_at": "2026-01-01T00:00:00Z",
    "updated_at": "2026-01-03T00:00:00Z"
  },
  {
    "id": "H1-294825",
    "title": "Authenticated SQL Injection in Invoice Export Filter",
    "vulnerability_information": "Unsanitized sort parameter concatenated directly into ORDER BY clause.",
    "severity_rating": "high",
    "weakness": { "external_id": "CWE-89" },
    "reporter": "bob_hunter",
    "program": "acme-billing",
    "target_url": "https://billing.acme-cloud.example/api/invoices",
    "in_kev": false,
    "epss_score": 0.62,
    "exposure": "authenticated",
    "created_at": "2026-12-05T00:00:00Z",
    "updated_at": "2026-12-11T00:00:00Z"
  },
  {
    "id": "H1-294840",
    "title": "=HYPERLINK(\"https://evil.example\",\"Stored XSS & CSV Formula in Note Title\")",
    "vulnerability_information": "Reflected title renders unescaped <script>alert(1)</script> in legacy exports.",
    "severity_rating": "medium",
    "weakness": { "external_id": "CWE-79" },
    "reporter": "carol_research",
    "program": "acme-portal",
    "target_url": "https://portal.acme-cloud.example/notes",
    "in_kev": false,
    "epss_score": 0.14,
    "exposure": "authenticated",
    "created_at": "2026-12-10T00:00:00Z",
    "updated_at": "2026-12-12T00:00:00Z"
  }
]"#;

pub(super) const SAMPLE_BUGCROWD_JSON: &str = r#"{
  "submissions": [
    {
      "bugcrowd_id": "BC-9012",
      "title": "IDOR Allows Downloading Other Tenants' Invoices",
      "description": "Changing invoice_id path parameter returns arbitrary tenant PDFs without ownership verification.",
      "priority": 1,
      "vrt_id": "broken_access_control.idor",
      "cwe_ids": ["CWE-639"],
      "researcher": "delta_team",
      "program": "acme-saas",
      "target_url": "https://app.acme-cloud.example/api/invoices/42",
      "in_kev": false,
      "epss_score": 0.78,
      "exposure": "external_internet",
      "submitted_at": "2026-12-01T10:00:00Z",
      "updated_at": "2026-12-11T10:00:00Z"
    },
    {
      "bugcrowd_id": "BC-9044",
      "title": "Missing Rate Limiting on Password Reset Endpoint",
      "description": "Allows high-volume email flooding and token brute-force attempts.",
      "priority": 3,
      "vrt_id": "broken_authentication_and_session_management.rate_limiting",
      "cwe_ids": ["CWE-307"],
      "researcher": "echo_sec",
      "program": "acme-saas",
      "target_url": "https://app.acme-cloud.example/auth/reset",
      "in_kev": false,
      "epss_score": 0.12,
      "exposure": "external_internet",
      "submitted_at": "2026-12-11T10:00:00Z",
      "updated_at": "2026-12-12T10:00:00Z"
    }
  ]
}"#;

pub(super) const SAMPLE_SARIF_JSON: &str = r#"{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "opengrep-local",
          "rules": [
            {
              "id": "penta-variant-sqli-invoices",
              "shortDescription": { "text": "Dynamic SQL string interpolation in query sink" },
              "properties": {
                "security-severity": "9.1",
                "tags": ["CWE-89", "security"]
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "penta-variant-sqli-invoices",
          "level": "error",
          "message": { "text": "Untrusted request id flows into db.query_raw(&format!(...))." },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/api/invoices.rs" },
                "region": { "startLine": 25 }
              }
            }
          ],
          "properties": {
            "epss_score": 0.81,
            "exposure": "external_internet",
            "in_kev": false
          }
        }
      ]
    }
  ]
}"#;

pub(super) fn run_triage_queue_action(app: &mut App) {
    let raw = app.code_review.triage_input.clone();
    let explicit_source = match app.code_review.triage_source_idx {
        1 => Some(IntakeSource::HackerOne),
        2 => Some(IntakeSource::Bugcrowd),
        3 => Some(IntakeSource::Sarif),
        _ => None,
    };
    let now_secs = now_ms() / 1000;
    match parse_intake_json(explicit_source, &raw)
        .and_then(|findings| build_triage_queue(findings, now_secs, &SlaPolicy::default()))
    {
        Ok(queue) => {
            let count = queue.len();
            let kev_count = queue.iter().filter(|e| e.finding.in_kev).count();
            app.code_review.selected_triage = (count > 0).then_some(0);
            app.code_review.triage_queue = queue;
            app.code_review.triage_error = None;
            let items = app.plural("code.count.items", count as f64, &[("count", &count)]);
            app.toast(
                Tone::Success,
                app.format(
                    "code.intake.built",
                    &[("items", &items), ("kev", &kev_count)],
                ),
            );
        }
        Err(err) => {
            app.code_review.triage_error = Some(err.to_string());
            app.toast(
                Tone::Danger,
                app.format("code.intake.error", &[("e", &err)]),
            );
        }
    }
}

pub(super) fn load_triage_sample(app: &mut App, sample: &str) {
    app.code_review.triage_source_idx = 0;
    app.code_review.triage_input = sample.to_string();
    run_triage_queue_action(app);
}

/// The queue as it is copied out, as Markdown and as CSV. Reports are imported text, so written
/// credential headers are masked, before the Markdown cells escape them. A queue that cannot be
/// masked is copied empty.
fn queue_copies(queue: &[TriageQueueEntry]) -> (String, String) {
    let scanner = SecretScanner::new();
    let queue = scanner
        .redact_safe_strings(&queue.to_vec())
        .map_or_else(|_| Vec::new(), |(safe, _)| safe);
    (
        export_triage_queue_markdown(&queue),
        scanner.redact_safe_csv(&export_triage_queue_csv(&queue)).0,
    )
}

/// The header's tools: the intake format, the samples and copies, and Build triage queue.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.code_review;
    let options = [
        cx.text("code.intake.auto"),
        "HackerOne",
        "Bugcrowd",
        "SARIF 2.1.0",
    ];
    let width = ui::tool::select_w(cx.theme(), &options, 180.0);
    let source = ui::select("code-review-triage-source", cx.text("code.intake.format"))
        .options(options)
        .selected(Some(st.triage_source_idx))
        .open(st.triage_source_open)
        .on_open(|s: &mut App, open| s.code_review.triage_source_open = open)
        .on_choose(|s, idx| s.code_review.triage_source_idx = idx)
        .max_w(width)
        .chrome()
        .build(cx);
    let (markdown, csv) = queue_copies(&st.triage_queue);
    tools
        .control(source, width)
        .more(
            MenuOption::new(cx.text("code.intake.sample_h1"))
                .on_press(|s: &mut App, _| load_triage_sample(s, SAMPLE_HACKERONE_JSON)),
        )
        .more(
            MenuOption::new(cx.text("code.intake.sample_bc"))
                .on_press(|s: &mut App, _| load_triage_sample(s, SAMPLE_BUGCROWD_JSON)),
        )
        .more(
            MenuOption::new(cx.text("code.intake.sample_sarif"))
                .on_press(|s: &mut App, _| load_triage_sample(s, SAMPLE_SARIF_JSON)),
        )
        .more(MenuOption::separator())
        .more(
            MenuOption::new(cx.text("code.intake.copy_md"))
                .icon(Builtin::Copy)
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(markdown.clone());
                    s.toast(Tone::Success, s.text("code.intake.copied_md"));
                }),
        )
        .more(
            MenuOption::new(cx.text("code.intake.copy_csv"))
                .icon(Builtin::Copy)
                .on_press(move |s: &mut App, act: &mut Act| {
                    act.copy(csv.clone());
                    s.toast(Tone::Success, s.text("code.intake.copied_csv"));
                }),
        )
        .primary(
            "code-review-build-triage",
            cx.text("code.intake.build"),
            Some(Builtin::Play),
            false,
            |s: &mut App, _| run_triage_queue_action(s),
        )
}

fn triage_cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 5] {
    [
        grid::Col::text(cx.text("code.col.priority"), 88.0),
        grid::Col::text(cx.text("code.col.severity"), 104.0),
        grid::Col::text("SLA", 120.0).drops(2),
        grid::Col::num("EPSS", 64.0).drops(1),
        grid::Col::fill(cx.text("code.col.title"), 140.0),
    ]
}

pub(super) fn view_triage(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.code_review;
    let intake = ui::region(
        cx,
        "code-review-triage-input-pane",
        cx.text("code.tab.intake"),
        Vec::new(),
        ui::text_area(
            "code-review-triage-json",
            cx.text("code.intake.json"),
            st.triage_input.clone(),
        )
        .placeholder(cx.text("code.intake.placeholder"))
        .mono()
        .fill()
        .on_change(|s: &mut App, _, v| s.code_review.triage_input = v)
        .build(cx),
    );
    let view_tabs = ui::segmented(
        "code-review-triage-view",
        cx.text("code.intake.view"),
        [cx.text("code.intake.queue"), "Markdown", "CSV"],
    )
    .selected(Some(match st.triage_view {
        TriageView::Queue => 0,
        TriageView::Markdown => 1,
        TriageView::Csv => 2,
    }))
    .on_select(|s: &mut App, _, idx| {
        s.code_review.triage_view = match idx {
            1 => TriageView::Markdown,
            2 => TriageView::Csv,
            _ => TriageView::Queue,
        };
        s.code_review.triage_view_open = false;
    })
    .fold(size, st.triage_view_open, |s, open| {
        s.code_review.triage_view_open = open;
    })
    .build(cx);
    let (table, strip) = triage_parts(app, cx);
    split_with(
        app,
        cx,
        "code-review-triage-body",
        (240.0, grid::cols_w(&triage_cols(cx))),
        intake,
        |span| {
            let queue = ui::region(
                cx,
                "code-review-triage-pane",
                cx.text("code.intake.queue"),
                vec![view_tabs],
                table,
            );
            over_detail(
                app,
                cx,
                "code-review-triage-split",
                span,
                queue,
                strip.map(|s| (cx.text("code.intake.report"), s)),
            )
        },
    )
}

pub(super) fn triage_parts(app: &App, cx: &Cx) -> (El<App>, Option<El<App>>) {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let t = cx.theme();
    let st = &app.code_review;
    if let Some(err) = &st.triage_error {
        return (
            ui::error_state(cx, "code-review-triage-error", err, |s: &mut App, _| {
                run_triage_queue_action(s)
            }),
            None,
        );
    }
    if st.triage_queue.is_empty() {
        return (
            ui::empty_state(
                cx,
                "code-review-triage-empty",
                cx.text("code.intake.empty"),
                Some(cx.text("code.intake.empty_body")),
                None,
            ),
            None,
        );
    }
    match st.triage_view {
        TriageView::Markdown => {
            let text = export_triage_queue_markdown(&st.triage_queue);
            let version = ui::text_version(&text);
            return (
                ui::code_view("code-review-triage-export", text, version).build(cx),
                None,
            );
        }
        TriageView::Csv => {
            let text = export_triage_queue_csv(&st.triage_queue);
            let version = ui::text_version(&text);
            return (
                ui::code_view("code-review-triage-export", text, version).build(cx),
                None,
            );
        }
        TriageView::Queue => {}
    }
    let cols = triage_cols(cx);
    let table = grid::Table::new(&ink, &cols).fit(app.pane_width(cx, Pane::CodeReview));
    let rows = st
        .triage_queue
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            let f = &entry.finding;
            table
                .row(
                    st.selected_triage == Some(idx),
                    vec![
                        Some(ui::tag(
                            cx,
                            entry.priority.tier.as_str().to_string(),
                            priority_tier_tone(entry.priority.tier),
                        )),
                        Some(ui::tag(
                            cx,
                            severity_word(f.severity.as_str()),
                            triage_severity_tone(f.severity),
                        )),
                        Some(ui::tag(
                            cx,
                            sla_words(entry.sla.status),
                            sla_status_tone(entry.sla.status),
                        )),
                        f.epss_score
                            .map(|v| grid::figure(&ink, format!("{:.0}%", v * 100.0))),
                        Some(grid::words(&ink, f.title.clone(), ink.body)),
                    ],
                )
                .key(format!("code-review-triage-card-{idx}"))
                .on_press(move |s: &mut App| s.code_review.selected_triage = Some(idx))
        })
        .collect();
    let table = table.list(
        cx,
        "code-review-triage",
        "code-review-triage-list",
        rows,
        None,
    );
    let Some(entry) = st.selected_triage.and_then(|i| st.triage_queue.get(i)) else {
        return (table, None);
    };
    let f = &entry.finding;
    let mut refs: Vec<String> = Vec::new();
    if f.in_kev {
        refs.push("CISA KEV".to_string());
    }
    refs.extend(f.cwe_ids.iter().cloned());
    refs.extend(f.cve_ids.iter().cloned());
    let mut strip = ui::strip(cx, "code-review-triage-detail")
        .child(ui::strip_head(
            cx,
            vec![
                ui::text::data_muted(t, f.id.as_str()).tooltip(f.id.clone()),
                ui::text::body_strong(t, f.title.as_str())
                    .min_w(0.0)
                    .shrink(1.0)
                    .tooltip(f.title.clone()),
            ],
            Vec::new(),
        ))
        .child(ui::text::body(t, truncate_chars(&f.description, 400)));
    if !refs.is_empty() {
        let words = refs.join(", ");
        strip = strip.child(
            ui::text::caption(t, words.clone())
                .min_w(0.0)
                .tooltip(words),
        );
    }
    strip = strip.child(ui::text::caption(
        t,
        cx.format("code.intake.source", &[("source", &f.source.as_str())]),
    ));
    if !f.sanitization_warnings.is_empty() {
        let warn = cx.format(
            "code.intake.sanitized",
            &[("warnings", &f.sanitization_warnings.join("; "))],
        );
        strip = strip.child(ui::text::caption(t, warn.clone()).min_w(0.0).tooltip(warn));
    }
    (table, Some(strip))
}

// ---- Threat model (W14) -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn a_copied_queue_masks_a_credential_header_written_in_a_report() {
        let findings = parse_intake_json(None, SAMPLE_HACKERONE_JSON).unwrap();
        let mut queue =
            build_triage_queue(findings, now_ms() / 1000, &SlaPolicy::default()).unwrap();
        queue[0].finding.title = "Authorization: Bearer opaquecredentialvalue".to_string();
        let (markdown, csv) = queue_copies(&queue);
        // Markdown cells escape the brackets.
        for (copy, masked) in [
            (markdown, r"Bearer \[REDACTED\]"),
            (csv, "Bearer [REDACTED]"),
        ] {
            assert!(copy.contains(masked), "{copy}");
            assert!(!copy.contains("opaquecredential"), "{copy}");
        }
    }

    #[test]
    fn a_copied_queue_masks_a_quoted_member_the_cells_would_escape() {
        let findings = parse_intake_json(None, SAMPLE_HACKERONE_JSON).unwrap();
        let mut queue =
            build_triage_queue(findings, now_ms() / 1000, &SlaPolicy::default()).unwrap();
        queue[0].finding.title = r#"Body {"password": "Zq7Lm2Xa4Kp9"} returned"#.to_string();
        let (markdown, csv) = queue_copies(&queue);
        for copy in [markdown, csv] {
            assert!(!copy.contains("Zq7Lm2Xa4Kp9"), "{copy}");
        }
    }
}
