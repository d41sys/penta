//! Threat model section: STRIDE and MITRE ATLAS checklists for a described system.

use super::*;

pub(super) const SAMPLE_ARCH_AI_JSON: &str = r#"{
  "system_name": "Penta AI Billing Copilot",
  "components": [
    {
      "id": "browser_client",
      "name": "Customer Browser",
      "kind": "external_client",
      "trust_zone": "internet",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "api_gateway",
      "name": "Billing Web API",
      "kind": "web_api",
      "trust_zone": "dmz",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "auth_svc",
      "name": "OIDC Auth Service",
      "kind": "auth_service",
      "trust_zone": "internal",
      "handles_pii": true,
      "handles_secrets": true
    },
    {
      "id": "copilot_agent",
      "name": "Support LLM Agent",
      "kind": "llm_agent",
      "trust_zone": "ai_plane",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "llm_endpoint",
      "name": "Inference Model Endpoint",
      "kind": "model_endpoint",
      "trust_zone": "ai_plane",
      "handles_pii": false,
      "handles_secrets": false
    },
    {
      "id": "billing_db",
      "name": "Invoices Postgres",
      "kind": "database",
      "trust_zone": "data",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "vault_store",
      "name": "KMS Secret Store",
      "kind": "secret_store",
      "trust_zone": "data",
      "handles_pii": false,
      "handles_secrets": true
    }
  ],
  "flows": [
    {
      "id": "f1_client_api",
      "from": "browser_client",
      "to": "api_gateway",
      "label": "HTTPS Invoice & Chat Requests",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    },
    {
      "id": "f2_api_auth",
      "from": "api_gateway",
      "to": "auth_svc",
      "label": "JWT Introspection",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    },
    {
      "id": "f3_api_agent",
      "from": "api_gateway",
      "to": "copilot_agent",
      "label": "User Prompt & Invoice Context",
      "crosses_trust_boundary": true,
      "authenticated": false,
      "tls_encrypted": true
    },
    {
      "id": "f4_agent_model",
      "from": "copilot_agent",
      "to": "llm_endpoint",
      "label": "Tool-Augmented Completion",
      "crosses_trust_boundary": false,
      "authenticated": true,
      "tls_encrypted": false
    },
    {
      "id": "f5_agent_db",
      "from": "copilot_agent",
      "to": "billing_db",
      "label": "SQL Invoice Lookup",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    },
    {
      "id": "f6_auth_vault",
      "from": "auth_svc",
      "to": "vault_store",
      "label": "Fetch JWT Signing Key",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    }
  ]
}"#;

pub(super) const SAMPLE_ARCH_WEB_JSON: &str = r#"{
  "system_name": "Core Payments API",
  "components": [
    {
      "id": "client",
      "name": "External API Consumer",
      "kind": "external_client",
      "trust_zone": "internet",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "payments_api",
      "name": "Payments Service",
      "kind": "web_api",
      "trust_zone": "dmz",
      "handles_pii": true,
      "handles_secrets": false
    },
    {
      "id": "ledger_db",
      "name": "Ledger Database",
      "kind": "database",
      "trust_zone": "data",
      "handles_pii": true,
      "handles_secrets": true
    }
  ],
  "flows": [
    {
      "id": "f1",
      "from": "client",
      "to": "payments_api",
      "label": "Submit Payment Transfer",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    },
    {
      "id": "f2",
      "from": "payments_api",
      "to": "ledger_db",
      "label": "Persist Transaction Row",
      "crosses_trust_boundary": true,
      "authenticated": true,
      "tls_encrypted": true
    }
  ]
}"#;

// ---- Tabs & Sub-modes ---------------------------------------------------------------------

pub(super) fn run_threat_model_action(app: &mut App) {
    let raw = app.code_review.arch_input.trim().to_string();
    if raw.is_empty() {
        app.code_review.threat_error =
            Some("Paste a SystemArchitectureInput JSON document first.".to_string());
        return;
    }
    match serde_json::from_str::<SystemArchitectureInput>(&raw) {
        Ok(arch) => {
            match generate_threat_model(&arch) {
                Ok(report) => {
                    let s_count = report.stride_checklist.len();
                    let a_count = report.atlas_checklist.len();
                    app.code_review.selected_threat = None;
                    app.code_review.threat_report = Some(report);
                    app.code_review.threat_error = None;
                    app.toast(
                    Tone::Success,
                    format!("Threat model generated: {s_count} STRIDE + {a_count} MITRE ATLAS checks."),
                );
                }
                Err(err) => {
                    app.code_review.threat_error = Some(err.to_string());
                    app.toast(
                        Tone::Danger,
                        format!("Architecture validation error: {err}"),
                    );
                }
            }
        }
        Err(err) => {
            app.code_review.threat_error = Some(format!("Invalid architecture JSON: {err}"));
            app.toast(Tone::Danger, format!("Invalid architecture JSON: {err}"));
        }
    }
}

// ---- Labels, Tones & UTF-8 Helpers --------------------------------------------------------

pub(super) fn load_arch_sample(app: &mut App, sample: &str) {
    app.code_review.arch_input = sample.to_string();
    run_threat_model_action(app);
}

/// The header's tools: the samples and copies, the threat count and Generate.
pub(super) fn header_tools(app: &App, tools: ui::HeaderTools<App>) -> ui::HeaderTools<App> {
    let st = &app.code_review;
    let mut tools = tools
        .more(
            MenuOption::new("Load AI and web sample")
                .on_press(|s: &mut App, _| load_arch_sample(s, SAMPLE_ARCH_AI_JSON)),
        )
        .more(
            MenuOption::new("Load web API sample")
                .on_press(|s: &mut App, _| load_arch_sample(s, SAMPLE_ARCH_WEB_JSON)),
        );
    if let Some(report) = &st.threat_report {
        let (mermaid, md) = (report.mermaid_dfd.clone(), report.summary_markdown.clone());
        let summary = format!(
            "{} STRIDE and {} ATLAS threats",
            report.stride_checklist.len(),
            report.atlas_checklist.len()
        );
        tools = tools
            .count(summary)
            .more(MenuOption::separator())
            .more(
                MenuOption::new("Copy Mermaid diagram")
                    .icon(Builtin::Copy)
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(mermaid.clone());
                        s.toast(Tone::Success, "Copied the Mermaid data-flow diagram.");
                    }),
            )
            .more(
                MenuOption::new("Copy Markdown report")
                    .icon(Builtin::Copy)
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(md.clone());
                        s.toast(Tone::Success, "Copied the STRIDE and ATLAS report.");
                    }),
            );
    }
    tools.primary(
        "code-review-generate-threat-model",
        "Generate",
        Some(Builtin::Shield),
        false,
        |s: &mut App, _| run_threat_model_action(s),
    )
}

pub(super) const THREAT_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Threat", 120.0),
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Target", 120.0).drops(1),
    grid::Col::fill("Title", 140.0),
];

pub(super) fn view_threat(app: &App, cx: &Cx, size: Size) -> El<App> {
    let st = &app.code_review;
    let arch = ui::region(
        cx,
        "code-review-arch-input-pane",
        "Architecture",
        Vec::new(),
        ui::text_area(
            "code-review-arch-json",
            "Architecture JSON",
            st.arch_input.clone(),
        )
        .placeholder("Paste the components, trust zones and flows as JSON…")
        .mono()
        .fill()
        .on_change(|s: &mut App, _, v| s.code_review.arch_input = v)
        .build(cx),
    );
    let view_tabs = ui::segmented(
        "code-review-threat-preview-mode",
        "Threat model view",
        ["Checklist", "Mermaid", "Markdown"],
    )
    .selected(Some(match st.threat_preview_mode {
        ThreatPreviewMode::Checklist => 0,
        ThreatPreviewMode::Mermaid => 1,
        ThreatPreviewMode::Markdown => 2,
    }))
    .on_select(|s: &mut App, _, idx| {
        s.code_review.threat_preview_mode = match idx {
            1 => ThreatPreviewMode::Mermaid,
            2 => ThreatPreviewMode::Markdown,
            _ => ThreatPreviewMode::Checklist,
        };
        s.code_review.threat_preview_open = false;
    })
    .fold(size, st.threat_preview_open, |s, open| {
        s.code_review.threat_preview_open = open;
    })
    .build(cx);
    let title = st
        .threat_report
        .as_ref()
        .map_or("Threats", |r| r.system_name.as_str());
    let (table, strip) = threat_parts(app, cx);
    split_with(
        app,
        cx,
        "code-review-threat-body",
        (240.0, grid::cols_w(&THREAT_COLS)),
        arch,
        |span| {
            let threats = ui::region(cx, "code-review-threat-pane", title, vec![view_tabs], table);
            over_detail(
                app,
                cx,
                "code-review-threat-split",
                span,
                threats,
                strip.map(|s| ("Threat", s)),
            )
        },
    )
}

pub(super) fn threat_parts(app: &App, cx: &Cx) -> (El<App>, Option<El<App>>) {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let t = cx.theme();
    let st = &app.code_review;
    if let Some(err) = &st.threat_error {
        return (
            ui::error_state(cx, "code-review-threat-error", err, |s: &mut App, _| {
                run_threat_model_action(s)
            }),
            None,
        );
    }
    let Some(report) = &st.threat_report else {
        return (
            ui::empty_state(
                cx,
                "code-review-threat-empty",
                "No threat model yet",
                Some("Paste the architecture as JSON, then generate the model from the header."),
                None,
            ),
            None,
        );
    };
    match st.threat_preview_mode {
        ThreatPreviewMode::Mermaid => {
            let version = ui::text_version(&report.mermaid_dfd);
            return (
                ui::code_view(
                    "code-review-mermaid-code",
                    report.mermaid_dfd.clone(),
                    version,
                )
                .build(cx),
                None,
            );
        }
        ThreatPreviewMode::Markdown => {
            let version = ui::text_version(&report.summary_markdown);
            return (
                ui::code_view(
                    "code-review-threat-md-code",
                    report.summary_markdown.clone(),
                    version,
                )
                .build(cx),
                None,
            );
        }
        ThreatPreviewMode::Checklist => {}
    }
    let atlas = report
        .atlas_checklist
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let pick = ThreatRow::Atlas(idx);
            grid::Table::new(&ink, &THREAT_COLS)
                .row(
                    st.selected_threat == Some(pick),
                    vec![
                        Some(grid::mono(&ink, item.technique_id.clone(), ink.body)),
                        Some(ui::tag(
                            cx,
                            ui::text::capitalize(item.severity.as_str()),
                            threat_severity_tone(item.severity),
                        )),
                        Some(grid::mono(&ink, item.component_id.clone(), ink.body)),
                        Some(grid::words(&ink, plain(&item.title), ink.body)),
                    ],
                )
                .key(format!("code-review-atlas-{idx}"))
                .on_press(move |s: &mut App| s.code_review.selected_threat = Some(pick))
        });
    let stride = report
        .stride_checklist
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let pick = ThreatRow::Stride(idx);
            grid::Table::new(&ink, &THREAT_COLS)
                .row(
                    st.selected_threat == Some(pick),
                    vec![
                        Some(grid::words(
                            &ink,
                            item.category.display_name().to_string(),
                            ink.body,
                        )),
                        Some(ui::tag(
                            cx,
                            ui::text::capitalize(item.severity.as_str()),
                            threat_severity_tone(item.severity),
                        )),
                        Some(grid::mono(&ink, item.target_id.clone(), ink.body)),
                        Some(grid::words(&ink, plain(&item.title), ink.body)),
                    ],
                )
                .key(format!("code-review-stride-{idx}"))
                .on_press(move |s: &mut App| s.code_review.selected_threat = Some(pick))
        });
    let table = grid::Table::new(&ink, &THREAT_COLS).list(
        cx,
        "code-review-threats",
        "code-review-threat-results",
        atlas.chain(stride).collect(),
        None,
    );
    let detail = match st.selected_threat {
        Some(ThreatRow::Atlas(i)) => report.atlas_checklist.get(i).map(|item| {
            (
                plain(&format!("{}: {}", item.technique_name, item.title)),
                plain(&item.rationale),
                plain(&item.mitigation),
                false,
            )
        }),
        Some(ThreatRow::Stride(i)) => report.stride_checklist.get(i).map(|item| {
            (
                plain(&item.title),
                plain(&item.rationale),
                plain(&item.mitigation),
                item.crosses_trust_boundary,
            )
        }),
        None => None,
    };
    let Some((title, rationale, mitigation, boundary)) = detail else {
        return (table, None);
    };
    let mut strip = ui::strip(cx, "code-review-threat-detail")
        .child(
            ui::text::body_strong(t, title.clone())
                .min_w(0.0)
                .tooltip(title),
        )
        .child(ui::text::body(t, rationale));
    if boundary {
        strip = strip.child(ui::text::caption(t, "Crosses a trust boundary."));
    }
    let mitigation = format!("Mitigation: {mitigation}");
    strip = strip.child(
        ui::text::caption(t, mitigation.clone())
            .min_w(0.0)
            .tooltip(mitigation),
    );
    (table, Some(strip))
}

/// The report escapes component names for its Markdown and diagrams; on screen they are
/// plain text again.
fn plain(words: &str) -> String {
    words
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}
