//! Offline security knowledge base.

use super::*;

/// An identifier returns its records; anything else is a keyword search, optionally within one dataset.
pub fn query_knowledge_base(query: &str, set: Option<KbSet>) -> Vec<KnowledgeEntry> {
    let trimmed = query.trim();
    let exact = agent::lookup_knowledge(trimmed, set);
    if exact.is_empty() {
        search_knowledge(trimmed, set, 200)
    } else {
        exact
    }
}

pub(super) fn recompute_kb(app: &mut App) {
    let entries = query_knowledge_base(&app.notes.kb_query, app.notes.kb_set);
    let keep = app
        .notes
        .selected_kb_id
        .as_ref()
        .is_some_and(|id| entries.iter().any(|e| &kb_key(e) == id));
    if !keep {
        app.notes.selected_kb_id = entries.first().map(kb_key);
    }
    app.notes.kb_entries = entries;
}

pub(super) fn selected_kb_entry(st: &State) -> Option<&KnowledgeEntry> {
    st.selected_kb_id
        .as_deref()
        .and_then(|id| st.kb_entries.iter().find(|e| kb_key(e) == id))
        .or_else(|| st.kb_entries.first())
}

pub(super) fn kb_entry_text(entry: &KnowledgeEntry) -> String {
    let mut text = format!(
        "{} ({}): {}\n\nSummary:\n{}\n\nSource: {} {} ({})",
        entry.id,
        entry.set.label(),
        entry.title,
        entry.summary,
        entry.source,
        entry.version,
        entry.source_url
    );
    if !entry.relations.is_empty() {
        text.push_str("\n\nRelated:\n");
        for r in &entry.relations {
            text.push_str(&format!("- {} {}\n", r.set.label(), r.id));
        }
    }
    text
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
    .placeholder("Search CWE, ATT&CK, OWASP…")
    .on_change(|s: &mut App, _, v| {
        s.notes.kb_query = v;
        recompute_kb(s);
    })
    .build(cx)
    .w(SEARCH_W);
    let labels = kb_filter_labels();
    let at = st
        .kb_set
        .and_then(|s| KbSet::ALL.iter().position(|x| *x == s))
        .map_or(0, |i| i + 1);
    let framework = ui::select("notes-kb-framework", "Dataset")
        .options(labels)
        .selected(Some(at))
        .open(st.open == Some(OpenMenu::KbFramework))
        .on_open(|s: &mut App, o| s.notes.open = o.then_some(OpenMenu::KbFramework))
        .on_choose(|s, i| {
            s.notes.kb_set = i.checked_sub(1).and_then(|at| KbSet::ALL.get(at).copied());
            recompute_kb(s);
        })
        .build(cx);
    let widest = labels
        .iter()
        .map(|l| ui::text_w(tk.text.body.size, l))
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
            Some("Try another word, or set the dataset to All."),
            None,
        )
    } else {
        let mut list = col().key("notes-kb-list-rows").w_full();
        for entry in &st.kb_entries {
            let chosen = selected.is_some_and(|s| kb_key(s) == kb_key(entry));
            let eid = kb_key(entry);
            list = list.child(
                list_row(
                    t,
                    format!("notes-kb-item-{}", kb_key(entry)),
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
                            ui::text::caption(
                                t,
                                format!("{}, {} {}", entry.id, entry.set.label(), entry.version),
                            )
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
            let related = entry
                .relations
                .iter()
                .map(|r| format!("{} {}", r.set.label(), r.id))
                .collect::<Vec<_>>()
                .join(", ");
            let source = format!("{} {}. {}", entry.source, entry.version, entry.source_url);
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
                            format!("{}, {} {}", entry.id, entry.set.label(), entry.version),
                        )),
                )
                .child(block("notes-kb-summary", "Summary", &entry.summary))
                .children(
                    (!related.is_empty()).then(|| block("notes-kb-related", "Related", &related)),
                )
                .child(block("notes-kb-source", "Source", &source));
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
                Some("Choose an entry to read its summary, relations and source."),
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
