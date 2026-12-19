//! Offline security knowledge base.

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

pub(super) fn kb_toolbar(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;
    const SEARCH_W: f32 = 240.0;
    let search = ui::field(
        cx,
        "notes-kb-search",
        "Search the knowledge base",
        st.kb_query.clone(),
    )
    .placeholder("Search CWE, OWASP, ATT&CK…")
    .on_change(|s: &mut App, _, v| {
        s.notes.kb_query = v;
        recompute_kb(s);
    })
    .build(cx)
    .w(SEARCH_W);
    let at = KB_FRAMEWORKS
        .iter()
        .position(|(id, _)| *id == st.kb_framework);
    let framework = ui::select("notes-kb-framework", "Framework")
        .options(KB_FRAMEWORKS.map(|(_, label)| label))
        .selected(at)
        .open(st.open == Some(OpenMenu::KbFramework))
        .on_open(|s: &mut App, o| s.notes.open = o.then_some(OpenMenu::KbFramework))
        .on_choose(|s, i| {
            if let Some((id, _)) = KB_FRAMEWORKS.get(i) {
                s.notes.kb_framework = (*id).to_string();
                recompute_kb(s);
            }
        })
        .build(cx);
    let widest = KB_FRAMEWORKS
        .iter()
        .map(|(_, l)| ui::text_w(tk.text.body.size, l))
        .fold(0.0, f32::max);
    ui::toolbar("notes-kb-toolbar", width)
        .start(Item::new(search, SEARCH_W))
        .start(Item::new(framework, widest + tk.icon + 3.0 * space::MD))
        .end(bar_caption(t, format!("{} entries", st.kb_entries.len())))
        .build(app, cx)
}

pub(super) fn view_knowledge_base(app: &App, cx: &Cx, size: Size) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.notes;
    let selected = selected_kb_entry(st);

    let list_body = if st.kb_entries.is_empty() {
        ui::empty_state(
            cx,
            "notes-kb-empty",
            "No entries match",
            Some("Try another word, or set the framework to All."),
            None,
        )
    } else {
        let mut list = col().key("notes-kb-list-rows").w_full();
        for entry in &st.kb_entries {
            let chosen = selected.is_some_and(|s| s.id == entry.id);
            let eid = entry.id.clone();
            list = list.child(
                list_row(
                    t,
                    format!("notes-kb-item-{}", entry.id),
                    entry.title.clone(),
                    chosen,
                )
                .pad_xy(tk.inset, space::SM)
                .on_press(move |s: &mut App| s.notes.selected_kb_id = Some(eid.clone()))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(space::XXS)
                        .child(
                            ui::text::body_strong(t, entry.title.as_str())
                                .max_lines(1)
                                .tooltip(entry.title.clone())
                                .min_w(0.0),
                        )
                        .child(
                            ui::text::caption(t, format!("{}, {}", entry.id, entry.framework))
                                .tooltip(entry.summary.clone())
                                .min_w(0.0),
                        ),
                ),
            );
        }
        col()
            .w_full()
            .grow(1.0)
            .h(0.0)
            .fade_scroll_y(cx, "notes-kb-list", ui::Surface::Island)
            .pad_xy(0.0, space::XS)
            .child(list)
    };
    let count = ui::count_label(st.kb_entries.len(), "entry", "entries");
    let left = ui::part("notes-kb-list")
        .bar(ui::part::title_strip(
            t,
            "notes-kb-list-strip",
            Some("Entries"),
            Some(&count),
            None,
            [],
        ))
        .body([list_body])
        .build(t);

    let right = match selected {
        Some(entry) => {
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
                        .child(ui::text::title(t, entry.title.as_str()).align_self(Align::Start))
                        .child(ui::text::caption(
                            t,
                            format!("{}, {}", entry.id, entry.framework),
                        )),
                )
                .children((!entry.tags.is_empty()).then_some(tags))
                .child(block("notes-kb-summary", "Summary", &entry.summary))
                .child(block(
                    "notes-kb-verify",
                    "Verification focus",
                    &entry.verification_focus,
                ))
                .child(block(
                    "notes-kb-remediation",
                    "Remediation",
                    &entry.remediation,
                ));
            ui::part("notes-kb-reader")
                .title("Entry")
                .body([reader])
                .build(t)
        }
        None => ui::part("notes-kb-reader")
            .title("Entry")
            .body([ui::empty_state(
                cx,
                "notes-kb-detail-empty",
                "No entry chosen",
                Some("Choose an entry to read its checks and remediation."),
                None,
            )])
            .build(t),
    };

    let split = body_split(
        app,
        "notes-kb-split",
        0.3,
        size == Size::Compact,
        body_span(app, cx),
    )
    .build(cx, left, right, |s| s.notes.splits.at("notes-kb-split"));
    col()
        .key("notes-kb-body")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(split)
}
