//! Offline security knowledge base.

use weft::kit::Choice;

use super::*;

/// Search `agent::search_knowledge` with support for both native frameworks
/// (`CWE`, `WSTG`, `ATT&CK`) and OWASP topical views (`OWASP ASVS`, `OWASP Top 10`,
/// `OWASP API`, `OWASP LLM`).
pub fn query_knowledge_base(query: &str, framework_chip: &str) -> Vec<KnowledgeEntry> {
    let trimmed = query.trim();
    match framework_chip {
        "all" | "" => search_knowledge(trimmed, None, 50),
        "CWE" | "WSTG" | "ATT&CK" => search_knowledge(trimmed, Some(framework_chip), 50),
        "OWASP ASVS" => {
            let direct = search_knowledge(trimmed, Some("OWASP ASVS"), 50);
            if !direct.is_empty() {
                return direct;
            }
            let combined = if trimmed.is_empty() {
                "auth session headers input validation".to_string()
            } else {
                trimmed.to_string()
            };
            search_knowledge(&combined, Some("WSTG"), 50)
        }
        "OWASP Top 10" => {
            let direct = search_knowledge(trimmed, Some("OWASP Top 10"), 50);
            if !direct.is_empty() {
                return direct;
            }
            search_knowledge(trimmed, Some("CWE"), 50)
        }
        "OWASP API" => {
            let direct = search_knowledge(trimmed, Some("OWASP API"), 50);
            if !direct.is_empty() {
                return direct;
            }
            let combined = if trimmed.is_empty() {
                "api bola idor ssrf jwt".to_string()
            } else {
                format!("{trimmed} api")
            };
            search_knowledge(&combined, None, 50)
        }
        "OWASP LLM" => {
            let direct = search_knowledge(trimmed, Some("OWASP LLM"), 50);
            if !direct.is_empty() {
                return direct;
            }
            let combined = if trimmed.is_empty() {
                "injection credentials authorization".to_string()
            } else {
                trimmed.to_string()
            };
            search_knowledge(&combined, None, 50)
        }
        other => search_knowledge(trimmed, Some(other), 50),
    }
}

pub(super) fn recompute_kb(app: &mut App) {
    let entries = query_knowledge_base(&app.notes.kb_query, &app.notes.kb_framework);
    let keep = app
        .notes
        .selected_kb_id
        .as_ref()
        .is_some_and(|id| entries.iter().any(|e| &e.id == id));
    if !keep {
        app.notes.selected_kb_id = entries.first().map(|e| e.id.clone());
    }
    app.notes.kb_entries = entries;
}

pub(super) fn selected_kb_entry(st: &State) -> Option<&KnowledgeEntry> {
    st.selected_kb_id
        .as_deref()
        .and_then(|id| st.kb_entries.iter().find(|e| e.id == id))
        .or_else(|| st.kb_entries.first())
}

pub(super) fn kb_entry_text(entry: &KnowledgeEntry) -> String {
    format!(
        "{} ({}): {}\n\nSummary:\n{}\n\nVerification focus:\n{}\n\nRemediation:\n{}",
        entry.id,
        entry.framework,
        entry.title,
        entry.summary,
        entry.verification_focus,
        entry.remediation
    )
}

pub(super) fn kb_header(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let st = &app.notes;
    let narrowed = st.kb_framework != "all";
    let all = app.text("notes.all_frameworks");
    let open = st.open == Some(OpenMenu::KbFramework);
    let panel = open.then(|| {
        let choices = KB_FRAMEWORKS.map(|(id, label)| {
            if id == "all" {
                Choice::new(all.clone())
            } else {
                Choice::new(label)
            }
        });
        ui::popover_panel(
            "notes-kb-framework-panel",
            "notes-kb-framework",
            &app.text("notes.framework"),
        )
        .width(240.0)
        .child(
            ui::radio_group(
                "notes-kb-framework-choice",
                cx.text("notes.framework"),
                choices,
            )
            .selected(
                KB_FRAMEWORKS
                    .iter()
                    .position(|(id, _)| *id == st.kb_framework),
            )
            .on_select(|s: &mut App, _, i| {
                if let Some((id, _)) = KB_FRAMEWORKS.get(i) {
                    s.notes.kb_framework = (*id).to_string();
                    recompute_kb(s);
                }
            })
            .build(cx),
        )
        .on_close(|s: &mut App, _| s.notes.open = None)
        .build(cx)
    });
    let copy_text = selected_kb_entry(st).map(kb_entry_text);
    ui::header_tools("notes-toolbar")
        .search(
            "notes-kb-search",
            &app.text("notes.search_entries"),
            &st.kb_query,
            |s: &mut App, v| {
                s.notes.kb_query = v;
                recompute_kb(s);
            },
        )
        .count(app.plural("notes.entries", st.kb_entries.len() as f64, &[]))
        .filter(
            "notes-kb-framework",
            usize::from(narrowed),
            |s: &mut App, on| s.notes.open = on.then_some(OpenMenu::KbFramework),
            panel,
        )
        .tool(
            "notes-kb-copy",
            &app.text("notes.copy_entry"),
            Builtin::Copy,
            copy_text.is_none(),
            move |s: &mut App, act| {
                if let Some(text) = &copy_text {
                    act.copy(text.clone());
                    s.toast(Tone::Success, s.text("notes.copied_entry"));
                }
            },
        )
}

pub(super) fn view_knowledge_base(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;
    let Some(entry) = selected_kb_entry(st) else {
        return ui::empty_scene(
            cx,
            "notes-kb-empty",
            ui::Art::NoResults,
            cx.text("notes.no_entries"),
            Some(cx.text("notes.no_entries_hint")),
            None,
        );
    };
    let rows = st
        .kb_entries
        .iter()
        .map(|e| {
            let eid = e.id.clone();
            ui::rail_row(format!("notes-kb-item-{}", e.id), e.title.clone())
                .detail(e.id.clone())
                .selected(e.id == entry.id)
                .on_press(move |s: &mut App, _| s.notes.selected_kb_id = Some(eid.clone()))
        })
        .collect();
    let block = |key: &str, title: &str, body: &str| {
        col()
            .key(key.to_string())
            .w_full()
            .gap(space::XS)
            .child(ui::text::body_strong(t, title))
            .child(ui::text::body(t, body.to_string()).align_self(Align::Start))
    };
    let mut tags = wrap_row().gap(space::XS).align(Align::Center);
    for tag_val in &entry.tags {
        tags = tags.child(ui::tag(cx, tag_val.clone(), Tone::Neutral));
    }
    let reader = col()
        .key("notes-kb-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "notes-kb-detail-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.block)
        .gap(tk.block)
        .child(
            col()
                .w_full()
                .gap(space::XXS)
                .child(
                    ui::text::title(t, entry.title.as_str())
                        .align_self(Align::Start)
                        .wrap(true)
                        .max_lines(3),
                )
                .child(ui::text::caption(
                    t,
                    // "CWE-22" already says its framework.
                    if entry.id.starts_with(entry.framework.as_str()) {
                        entry.id.clone()
                    } else {
                        format!("{}, {}", entry.id, entry.framework)
                    },
                )),
        )
        .children((!entry.tags.is_empty()).then_some(tags))
        .child(block(
            "notes-kb-summary",
            cx.text("notes.summary"),
            &entry.summary.replace('`', ""),
        ))
        .child(block(
            "notes-kb-verify",
            cx.text("notes.verification_focus"),
            &entry.verification_focus.replace('`', ""),
        ))
        .child(block(
            "notes-kb-remediation",
            cx.text("notes.remediation"),
            &entry.remediation.replace('`', ""),
        ));
    columns(
        app,
        cx,
        "notes-kb-split",
        rail(cx, "notes-kb-list", cx.text("notes.entries_title"), rows),
        |_| reader,
        |s| s.notes.splits.at("notes-kb-split"),
    )
}
