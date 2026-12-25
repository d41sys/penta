//! Hotspots section: ranked review prompts and the line-anchored annotations.

use super::*;
use ui::form::Width;

pub(super) fn scan_repo_hotspots_action(app: &mut App) {
    let root = app.code_review.opened_repo_root.clone().or_else(|| {
        let trimmed = app.code_review.repo_path.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    });
    let Some(root) = root else {
        app.code_review.hotspot_error =
            Some("Open or enter a repository path before scanning.".to_string());
        return;
    };
    let store = app.host.as_ref().map(|h| h.store.clone());
    let ts = now_ms();
    app.code_review.hotspot_scanning = true;
    app.code_review.hotspot_error = None;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let repo = ConfinedRepo::open(&root).map_err(|e| e.to_string())?;
                let canonical_root = repo.root_path().to_path_buf();
                let scores =
                    scan_repo_hotspots(&repo, MAX_REPO_FILES_UI).map_err(|e| e.to_string())?;
                let ledger = if let Some(store) = store {
                    store
                        .ingest_code_review_hotspots(&scores, ts)
                        .map_err(|e| e.to_string())?;
                    let files = list_code_review_files(&store, None, MAX_LEDGER_LIMIT)
                        .map_err(|e| e.to_string())?;
                    let summary = code_review_summary(&store).map_err(|e| e.to_string())?;
                    Some((files, summary))
                } else {
                    None
                };
                Ok::<_, String>((canonical_root, scores, ledger))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| {
            app.code_review.hotspot_scanning = false;
            match res {
                Ok((root, scores, ledger)) => {
                    let total_hits: usize = scores.iter().map(|s| s.hotspots.len()).sum();
                    let file_count = scores.len();
                    app.code_review.opened_repo_root = Some(root);
                    app.code_review.hotspot_scores = scores;
                    if let Some((files, summary)) = ledger {
                        app.code_review.file_records = files;
                        app.code_review.coverage_summary = summary;
                    }
                    app.toast(
                        Tone::Success,
                        format!(
                            "Hotspot scan complete: {} across {}.",
                            ui::count_label(total_hits, "hotspot", "hotspots"),
                            ui::count_label(file_count, "file", "files")
                        ),
                    );
                }
                Err(err) => {
                    app.code_review.hotspot_error = Some(err.clone());
                    app.toast(Tone::Danger, format!("Hotspot scan failed: {err}"));
                }
            }
        },
    );
}

pub(super) fn create_annotation_action(app: &mut App) {
    let Some(host) = app.host.clone() else {
        app.code_review.ann_error = Some("Workspace store is unavailable.".to_string());
        return;
    };
    let file_path = app.code_review.ann_file_path.trim().to_string();
    if file_path.is_empty() {
        app.code_review.ann_error = Some("Repository-relative file path is required.".to_string());
        return;
    }
    let (line_start, line_end) = match parse_line_range(
        &app.code_review.ann_line_start,
        &app.code_review.ann_line_end,
    ) {
        Ok(range) => range,
        Err(msg) => {
            app.code_review.ann_error = Some(msg.to_string());
            return;
        }
    };
    let body = app.code_review.ann_body.trim().to_string();
    if body.is_empty() {
        app.code_review.ann_error = Some("Annotation note body cannot be empty.".to_string());
        return;
    }
    let severity = SEVERITY_OPTIONS
        .get(app.code_review.ann_severity_idx)
        .copied()
        .unwrap_or("medium")
        .to_string();
    let category = {
        let c = app.code_review.ann_category.trim();
        if c.is_empty() {
            "general".to_string()
        } else {
            c.to_string()
        }
    };
    let input = CodeReviewAnnotationInput {
        id: None,
        file_path,
        line_start,
        line_end,
        severity,
        category,
        body,
        linked_finding_id: None,
    };
    let store = host.store.clone();
    let ts = now_ms();
    app.code_review.ann_error = None;
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                upsert_code_review_annotation(&store, &input, ts).map_err(|e| e.to_string())?;
                let list = list_code_review_annotations(&store, None, MAX_LEDGER_LIMIT)
                    .map_err(|e| e.to_string())?;
                let summary = code_review_summary(&store).map_err(|e| e.to_string())?;
                Ok::<_, String>((list, summary))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((list, summary)) => {
                app.code_review.annotations = list;
                app.code_review.coverage_summary = summary;
                app.code_review.ann_body.clear();
                app.code_review.ann_error = None;
                app.code_review.ann_dialog_open = false;
                app.toast(Tone::Success, "Saved line-anchored annotation.");
            }
            Err(err) => {
                app.code_review.ann_error = Some(err.clone());
                app.toast(Tone::Danger, format!("Could not save annotation: {err}"));
            }
        },
    );
}

pub(super) fn delete_annotation_action(app: &mut App, id: String) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                delete_code_review_annotation(&store, &id).map_err(|e| e.to_string())?;
                let list = list_code_review_annotations(&store, None, MAX_LEDGER_LIMIT)
                    .map_err(|e| e.to_string())?;
                let summary = code_review_summary(&store).map_err(|e| e.to_string())?;
                Ok::<_, String>((list, summary))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((list, summary)) => {
                app.code_review.annotations = list;
                app.code_review.coverage_summary = summary;
                app.toast(Tone::Neutral, "Deleted code review annotation.");
            }
            Err(err) => {
                app.toast(Tone::Danger, format!("Delete failed: {err}"));
            }
        },
    );
}

/// The annotation form's line fields: a 1-based start, and an end that is the start when left
/// empty and never before it.
pub(super) fn parse_line_range(start: &str, end: &str) -> Result<(u32, u32), &'static str> {
    const MSG: &str = "Enter valid 1-based line numbers (line_end >= line_start).";
    let line_start = start.trim().parse::<u32>().map_err(|_| MSG)?;
    let end = end.trim();
    let line_end = if end.is_empty() {
        line_start
    } else {
        end.parse::<u32>().map_err(|_| MSG)?
    };
    if line_start == 0 || line_end < line_start {
        return Err(MSG);
    }
    Ok((line_start, line_end))
}

/// The hotspots the list shows: the repository scan's, else the parsed diff's, in the chosen
/// category.
pub(super) fn shown_hotspots(st: &State) -> (Vec<&domain::SecurityHotspot>, &'static str) {
    let (scores, source) = if st.hotspot_scores.is_empty() {
        (&st.diff_hotspots, "from the parsed diff")
    } else {
        (&st.hotspot_scores, "from the repository scan")
    };
    let items = scores
        .iter()
        .flat_map(|s| &s.hotspots)
        .filter(|hs| st.hotspot_category_filter.is_none_or(|f| hs.category == f))
        .collect();
    (items, source)
}

/// The header's tools: the list shown, its category filter, its count and the scan.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let t = cx.theme();
    let st = &app.code_review;
    let labels = ["Hotspots", "Annotations"];
    let list_tabs = ui::segmented("code-review-hs-view", "List", labels)
        .chrome()
        .selected(Some(match st.finding_list {
            FindingList::Hotspots => 0,
            FindingList::Annotations => 1,
        }))
        .on_select(|s: &mut App, _, idx| {
            s.code_review.finding_list = if idx == 1 {
                FindingList::Annotations
            } else {
                FindingList::Hotspots
            };
            s.code_review.finding_list_open = false;
        })
        .build(cx);
    let mut tools = tools.control(
        list_tabs,
        crate::panes::intercept::table::segmented_w(t, &labels),
    );
    match st.finding_list {
        FindingList::Hotspots => {
            let (items, source) = shown_hotspots(st);
            if !items.is_empty() {
                tools = tools.count(format!(
                    "{} {source}",
                    shown_caption(items.len(), MAX_HOTSPOT_ROWS)
                ));
            }
            tools = tools.filter(
                "code-review-hs-filter",
                usize::from(st.hotspot_category_filter.is_some()),
                |s: &mut App, on| {
                    s.code_review.filters_open = on;
                    s.code_review.category_open = false;
                },
                st.filters_open.then(|| category_panel(app, cx)),
            );
        }
        FindingList::Annotations => {
            if !st.annotations.is_empty() {
                tools = tools.count(format!("{} saved", st.annotations.len()));
            }
        }
    }
    let scanning = st.hotspot_scanning;
    tools.primary(
        "code-review-scan-hotspots",
        if scanning { "Scanning…" } else { "Scan" },
        Some(Builtin::Play),
        scanning,
        |s: &mut App, _| scan_repo_hotspots_action(s),
    )
}

fn category_panel(app: &App, cx: &Cx) -> El<App> {
    let st = &app.code_review;
    let selected = st
        .hotspot_category_filter
        .and_then(|f| ALL_HOTSPOT_CATEGORIES.iter().position(|c| *c == f))
        .map_or(0, |i| i + 1);
    let category = ui::select("code-review-hs-category", "Category")
        .option("All categories")
        .options(ALL_HOTSPOT_CATEGORIES.map(category_label))
        .selected(Some(selected))
        .open(st.category_open)
        .on_open(|s: &mut App, open| s.code_review.category_open = open)
        .on_choose(|s, idx| {
            s.code_review.hotspot_category_filter = idx
                .checked_sub(1)
                .and_then(|i| ALL_HOTSPOT_CATEGORIES.get(i).copied());
        })
        .build(cx);
    ui::popover_panel("code-review-hs-panel", "code-review-hs-filter", "Filter")
        .width(300.0)
        .child(ui::form::field(
            cx,
            "code-review-hs-category-field",
            "Category",
            category.w_full(),
        ))
        .on_reset(st.hotspot_category_filter.is_some(), |s: &mut App, _| {
            s.code_review.hotspot_category_filter = None;
        })
        .on_close(|s: &mut App, _| s.code_review.filters_open = false)
        .build(cx)
}

pub(super) const HOTSPOT_COLS: [grid::Col<'static>; 4] = [
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Category", 96.0),
    grid::Col::fill("Location", 120.0),
    grid::Col::num("Score", 56.0),
];

pub(super) const ANNOTATION_COLS: [grid::Col<'static>; 3] = [
    grid::Col::text("Severity", 88.0),
    grid::Col::text("Category", 112.0),
    grid::Col::fill("Location", 120.0),
];

pub(super) fn view_hotspots(app: &App, cx: &Cx, _size: Size) -> El<App> {
    let st = &app.code_review;
    let list_body = match st.finding_list {
        FindingList::Hotspots => hotspot_list(app, cx),
        FindingList::Annotations => annotation_list(app, cx),
    };
    let list = ui::part("code-review-hotspots-left")
        .body([list_body])
        .build(cx.theme());
    let detail = ui::region(
        cx,
        "code-review-ann-pane",
        st.review.viewer.file.as_deref().unwrap_or("File"),
        Vec::new(),
        finding_detail(app, cx),
    );
    split(
        app,
        cx,
        "code-review-hotspots-body",
        (grid::cols_w(&HOTSPOT_COLS), 0.0),
        (list, detail),
    )
}

pub(super) fn hotspot_list(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::under_strip(cx.theme(), ui::Surface::Island);
    let st = &app.code_review;
    if st.hotspot_scanning {
        return ui::loading_state(
            cx,
            "code-review-hotspots-loading",
            "Scanning the repository…",
        );
    }
    if let Some(err) = &st.hotspot_error {
        return ui::error_state(cx, "code-review-hotspots-error", err, |s: &mut App, _| {
            scan_repo_hotspots_action(s)
        });
    }
    let (items, _) = shown_hotspots(st);
    if items.is_empty() {
        return ui::empty_state(
            cx,
            "code-review-hotspots-empty",
            "No hotspots",
            Some("Scan the repository from the header to rank its security hotspots."),
            None,
        );
    }
    let rows = items
        .iter()
        .take(MAX_HOTSPOT_ROWS)
        .enumerate()
        .map(|(idx, hs)| {
            let sev = hotspot_score_severity(hs.score);
            let (path, line) = (hs.file_path.clone(), hs.line);
            let chosen = st
                .selected_hotspot
                .as_ref()
                .is_some_and(|(p, l)| *p == hs.file_path && *l == hs.line);
            grid::Table::new(&ink, &HOTSPOT_COLS)
                .row(
                    chosen,
                    vec![
                        Some(ui::tag(
                            cx,
                            ui::text::capitalize(&sev.to_lowercase()),
                            hotspot_score_tone(hs.score),
                        )),
                        Some(grid::words(
                            &ink,
                            category_label(hs.category).to_string(),
                            ink.body,
                        )),
                        Some(grid::mono(
                            &ink,
                            format!("{}:{}", hs.file_path, hs.line),
                            ink.body,
                        )),
                        Some(grid::figure(&ink, hs.score.to_string())),
                    ],
                )
                .key(format!("code-review-hotspot-{idx}"))
                .on_press_with(move |s: &mut App, act| {
                    s.code_review.selected_hotspot = Some((path.clone(), line));
                    open_at_line(s, act, path.clone(), line);
                })
        })
        .collect();
    grid::Table::new(&ink, &HOTSPOT_COLS).list(
        cx,
        "code-review-hotspots",
        "code-review-hotspots-scroll",
        rows,
        None,
    )
}

pub(super) fn annotation_list(app: &App, cx: &Cx) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.code_review;
    if st.annotations.is_empty() {
        return ui::empty_state(
            cx,
            "code-review-ann-empty",
            "No annotations yet",
            Some("Pick a hotspot and choose Annotate to save a note on its lines."),
            None,
        );
    }
    let rows = st
        .annotations
        .iter()
        .enumerate()
        .map(|(idx, ann)| {
            let (id, path, line) = (ann.id.clone(), ann.file_path.clone(), ann.line_start);
            grid::Table::new(&ink, &ANNOTATION_COLS)
                .row(
                    st.selected_annotation.as_deref() == Some(ann.id.as_str()),
                    vec![
                        Some(ui::tag(
                            cx,
                            ui::text::capitalize(&ann.severity.to_lowercase()),
                            ui::tool::severity_tone(&ann.severity),
                        )),
                        Some(grid::words(&ink, ann.category.clone(), ink.body)),
                        Some(grid::mono(
                            &ink,
                            format!("{}:{}-{}", ann.file_path, ann.line_start, ann.line_end),
                            ink.body,
                        )),
                    ],
                )
                .key(format!("code-review-ann-item-{idx}"))
                .on_press_with(move |s: &mut App, act| {
                    s.code_review.selected_annotation = Some(id.clone());
                    open_at_line(s, act, path.clone(), line);
                })
        })
        .collect();
    grid::Table::new(&ink, &ANNOTATION_COLS).list(
        cx,
        "code-review-ann",
        "code-review-ann-list",
        rows,
        None,
    )
}

/// The chosen finding's words in a strip over the file it points into.
pub(super) fn finding_detail(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let st = &app.code_review;
    let strip = match st.finding_list {
        FindingList::Hotspots => {
            let (items, _) = shown_hotspots(st);
            st.selected_hotspot
                .as_ref()
                .and_then(|(p, l)| {
                    items
                        .into_iter()
                        .find(|h| h.file_path == *p && h.line == *l)
                })
                .map(|hs| {
                    let sev = hotspot_score_severity(hs.score);
                    let (fp, line, cat) = (
                        hs.file_path.clone(),
                        hs.line,
                        hs.category.as_str().to_string(),
                    );
                    let note = format!("{}: {}", hs.rationale, truncate_chars(&hs.snippet, 120));
                    let annotate =
                        ui::button(cx, "code-review-hs-annotate", "Annotate", Kind::Quiet)
                            .icon(Builtin::Plus)
                            .on_press(move |s: &mut App, _| {
                                let c = &mut s.code_review;
                                c.ann_file_path = fp.clone();
                                c.ann_line_start = line.to_string();
                                c.ann_line_end = line.to_string();
                                c.ann_severity_idx = severity_to_index(sev);
                                c.ann_category = cat.clone();
                                c.ann_body = note.clone();
                                c.ann_error = None;
                                c.ann_dialog_open = true;
                            })
                            .build(cx);
                    ui::strip(cx, "code-review-finding-strip")
                        .child(ui::strip_head(
                            cx,
                            vec![
                                ui::tag(
                                    cx,
                                    ui::text::capitalize(&sev.to_lowercase()),
                                    hotspot_score_tone(hs.score),
                                ),
                                ui::text::data(t, format!("{}:{}", hs.file_path, hs.line))
                                    .min_w(0.0)
                                    .shrink(1.0)
                                    .tooltip(format!("{}:{}", hs.file_path, hs.line)),
                            ],
                            vec![annotate],
                        ))
                        .child(ui::text::body(t, hs.rationale.as_str()))
                        .child(
                            ui::text::data_muted(t, hs.snippet.as_str())
                                .min_w(0.0)
                                .tooltip(hs.snippet.clone()),
                        )
                })
        }
        FindingList::Annotations => st
            .selected_annotation
            .as_deref()
            .and_then(|id| st.annotations.iter().find(|a| a.id == id))
            .map(|ann| {
                let del_id = ann.id.clone();
                let ann_clone = ann.clone();
                let to_variant = ui::button(
                    cx,
                    "code-review-ann-to-variant",
                    "Variant rule",
                    Kind::Quiet,
                )
                .icon(Builtin::Shield)
                .on_press(move |s: &mut App, _| {
                    let vf = VariantFindingInput::from_code_review_annotation(
                        &ann_clone,
                        ann_clone.body.clone(),
                    );
                    let c = &mut s.code_review;
                    c.variant_finding_id = vf.finding_id;
                    c.variant_title = vf.title;
                    c.variant_file_path = vf.file_path;
                    c.variant_line = vf.line.to_string();
                    c.variant_severity_idx = severity_to_index(&vf.severity);
                    c.variant_snippet = vf.sink_snippet;
                    c.tab = CodeReviewTab::Rules;
                    c.rules_view = RulesView::Variant;
                    generate_opengrep_rule_action(s);
                })
                .build(cx);
                let delete = ui::icon_button(
                    cx,
                    "code-review-ann-delete",
                    "Delete annotation",
                    Builtin::Trash,
                )
                .on_press(move |s: &mut App, _| {
                    s.code_review.selected_annotation = None;
                    delete_annotation_action(s, del_id.clone());
                })
                .build(cx);
                let loc = format!("{}:{}-{}", ann.file_path, ann.line_start, ann.line_end);
                ui::strip(cx, "code-review-finding-strip")
                    .child(ui::strip_head(
                        cx,
                        vec![
                            ui::tag(
                                cx,
                                ui::text::capitalize(&ann.severity.to_lowercase()),
                                ui::tool::severity_tone(&ann.severity),
                            ),
                            ui::text::data(t, loc.clone())
                                .min_w(0.0)
                                .shrink(1.0)
                                .tooltip(loc),
                        ],
                        vec![to_variant, delete],
                    ))
                    .child(ui::text::body(t, ann.body.as_str()))
            }),
    };
    let Some(strip) = strip else {
        return ui::empty_state(
            cx,
            "code-review-finding-none",
            "No finding chosen",
            Some("Pick a finding in the list: its file opens here with the line in view."),
            None,
        );
    };
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(strip)
        .child(viewer::body(app, cx))
}

pub(super) fn annotation_dialog(app: &App, cx: &Cx) -> Vec<El<App>> {
    let st = &app.code_review;
    if !st.ann_dialog_open {
        return Vec::new();
    }
    let tk = Tokens::of(cx.theme());
    let lines = ui::controls(
        cx,
        [
            ui::field(
                cx,
                "code-review-ann-start",
                "Start line",
                st.ann_line_start.clone(),
            )
            .on_change(|s: &mut App, _, v| s.code_review.ann_line_start = v)
            .build(cx)
            .w(80.0),
            ui::field(
                cx,
                "code-review-ann-end",
                "End line",
                st.ann_line_end.clone(),
            )
            .on_change(|s: &mut App, _, v| s.code_review.ann_line_end = v)
            .build(cx)
            .w(80.0),
        ],
    );
    let cells = vec![
        (
            Width::Full,
            ui::form::helped(
                cx,
                "code-review-ann-file-row",
                "File",
                "The path inside the repository.",
                ui::field(
                    cx,
                    "code-review-ann-file",
                    "File path",
                    st.ann_file_path.clone(),
                )
                .on_change(|s: &mut App, _, v| s.code_review.ann_file_path = v)
                .build(cx)
                .w_full(),
            ),
        ),
        (
            Width::Medium,
            ui::form::helped(
                cx,
                "code-review-ann-lines-row",
                "Lines",
                "The first and last line; leave the last empty for one line.",
                lines,
            ),
        ),
        (
            Width::Medium,
            ui::form::field(
                cx,
                "code-review-ann-severity-row",
                "Severity",
                ui::select("code-review-ann-severity", "Severity")
                    .options(SEVERITY_OPTIONS.map(ui::text::capitalize))
                    .selected(Some(st.ann_severity_idx))
                    .open(st.ann_severity_open)
                    .on_open(|s: &mut App, open| s.code_review.ann_severity_open = open)
                    .on_choose(|s, idx| s.code_review.ann_severity_idx = idx)
                    .build(cx),
            ),
        ),
        (
            Width::Full,
            ui::form::field(
                cx,
                "code-review-ann-category-row",
                "Category",
                ui::field(
                    cx,
                    "code-review-ann-category",
                    "Category",
                    st.ann_category.clone(),
                )
                .on_change(|s: &mut App, _, v| s.code_review.ann_category = v)
                .build(cx)
                .w_full(),
            ),
        ),
        (
            Width::Full,
            ui::form::field(
                cx,
                "code-review-ann-body-row",
                "Note",
                ui::text_area("code-review-ann-body", "Note", st.ann_body.clone())
                    .placeholder("What a reviewer should know about these lines…")
                    .min_height(96.0)
                    .on_change(|s: &mut App, _, v| s.code_review.ann_body = v)
                    .build(cx),
            ),
        ),
    ];
    let rows = ui::form::grid(cx, DIALOG_W - 2.0 * tk.block - 2.0 * tk.inset, cells);
    let body = col()
        .key("code-review-ann-dialog-body")
        .w_full()
        .gap(tk.block)
        .child(rows)
        .children(
            st.ann_error
                .as_ref()
                .map(|err| ui::form::error(cx.theme(), "code-review-ann-error", &err.clone())),
        )
        .child(
            ui::button_row("code-review-ann-actions")
                .at_end()
                .button("code-review-ann-cancel", "Cancel", Kind::Ghost, |b| {
                    b.on_press(|s: &mut App, _| s.code_review.ann_dialog_open = false)
                })
                .button(
                    "code-review-ann-save",
                    "Save annotation",
                    Kind::Primary,
                    |b| b.on_press(|s: &mut App, _| create_annotation_action(s)),
                )
                .build(cx),
        );
    Dialog::new("code-review-ann-dialog", "Annotate")
        .size(DIALOG_W)
        .close_label("Close")
        .child(body)
        .initial_focus("code-review-ann-body:area")
        .on_dismiss(|s: &mut App, _| s.code_review.ann_dialog_open = false)
        .build(cx)
        .into()
}

// ---- Variants (W13): routes, the rule and its sweep ---------------------------------------
