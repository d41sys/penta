use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostureStatus {
    Pass,
    Warn,
    Fail,
    NotAssessed,
}

impl PostureStatus {
    fn key(self) -> &'static str {
        match self {
            Self::Pass => "protect.posture.pass",
            Self::Warn => "protect.posture.warn",
            Self::Fail => "protect.posture.fail",
            Self::NotAssessed => "protect.posture.na",
        }
    }

    fn tone(self) -> Tone {
        match self {
            Self::Pass => Tone::Success,
            Self::Warn => Tone::Warning,
            Self::Fail => Tone::Danger,
            Self::NotAssessed => Tone::Neutral,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PostureFilter {
    #[default]
    All,
    Pass,
    Warn,
    Fail,
    NotAssessed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureCheck {
    pub id: String,
    /// Catalog keys for the area, the control and what to do about it.
    pub area: &'static str,
    pub control: &'static str,
    pub guidance: &'static str,
    pub status: PostureStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostureScoreSummary {
    pub total: usize,
    pub assessed: usize,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub score_pct: u32,
}

pub fn default_posture_checklist() -> Vec<PostureCheck> {
    vec![
        PostureCheck {
            id: "id-mfa".to_string(),
            area: "protect.posture.area.identity",
            control: "protect.posture.mfa.control",
            guidance: "protect.posture.mfa.guidance",
            status: PostureStatus::Pass,
        },
        PostureCheck {
            id: "id-auth-middleware".to_string(),
            area: "protect.posture.area.identity",
            control: "protect.posture.auth.control",
            guidance: "protect.posture.auth.guidance",
            status: PostureStatus::Warn,
        },
        PostureCheck {
            id: "id-session-ttl".to_string(),
            area: "protect.posture.area.identity",
            control: "protect.posture.session.control",
            guidance: "protect.posture.session.guidance",
            status: PostureStatus::Pass,
        },
        PostureCheck {
            id: "exp-admin-iso".to_string(),
            area: "protect.posture.area.exposure",
            control: "protect.posture.admin.control",
            guidance: "protect.posture.admin.guidance",
            status: PostureStatus::Fail,
        },
        PostureCheck {
            id: "exp-tls-headers".to_string(),
            area: "protect.posture.area.exposure",
            control: "protect.posture.tls.control",
            guidance: "protect.posture.tls.guidance",
            status: PostureStatus::Pass,
        },
        PostureCheck {
            id: "exp-api-inventory".to_string(),
            area: "protect.posture.area.exposure",
            control: "protect.posture.inventory.control",
            guidance: "protect.posture.inventory.guidance",
            status: PostureStatus::NotAssessed,
        },
        PostureCheck {
            id: "db-tls-priv".to_string(),
            area: "protect.posture.area.database",
            control: "protect.posture.dbtls.control",
            guidance: "protect.posture.dbtls.guidance",
            status: PostureStatus::Pass,
        },
        PostureCheck {
            id: "db-rls-backup".to_string(),
            area: "protect.posture.area.database",
            control: "protect.posture.rls.control",
            guidance: "protect.posture.rls.guidance",
            status: PostureStatus::Warn,
        },
        PostureCheck {
            id: "sec-no-hardcoded".to_string(),
            area: "protect.posture.area.secrets",
            control: "protect.posture.hardcoded.control",
            guidance: "protect.posture.hardcoded.guidance",
            status: PostureStatus::Pass,
        },
        PostureCheck {
            id: "sec-vault-rotation".to_string(),
            area: "protect.posture.area.secrets",
            control: "protect.posture.rotation.control",
            guidance: "protect.posture.rotation.guidance",
            status: PostureStatus::Warn,
        },
    ]
}

pub fn compute_posture_score(checks: &[PostureCheck]) -> PostureScoreSummary {
    let total = checks.len();
    let mut pass = 0usize;
    let mut warn = 0usize;
    let mut fail = 0usize;
    for c in checks {
        match c.status {
            PostureStatus::Pass => pass += 1,
            PostureStatus::Warn => warn += 1,
            PostureStatus::Fail => fail += 1,
            PostureStatus::NotAssessed => {}
        }
    }
    let assessed = pass + warn + fail;
    // Pass = 100 pts, Warn = 50 pts, Fail = 0 pts
    let pts = (pass * 100) + (warn * 50);
    let score_pct = pts
        .checked_div(assessed)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    PostureScoreSummary {
        total,
        assessed,
        pass,
        warn,
        fail,
        score_pct,
    }
}

pub(super) fn posture_keep(filter: PostureFilter, status: PostureStatus) -> bool {
    match filter {
        PostureFilter::All => true,
        PostureFilter::Pass => status == PostureStatus::Pass,
        PostureFilter::Warn => status == PostureStatus::Warn,
        PostureFilter::Fail => status == PostureStatus::Fail,
        PostureFilter::NotAssessed => status == PostureStatus::NotAssessed,
    }
}

/// One choice of a filter: outlined, filled while it is the chosen one (the shape of the
/// History filter's chips).
/// A filter's chip inside its header panel.
pub(super) fn filter_chip(
    cx: &Cx,
    key: &str,
    label: &str,
    on: bool,
    set: impl Fn(&mut App) + 'static,
) -> El<App> {
    ui::button(cx, key, label, Kind::Quiet)
        .variant(ButtonVariant::Outline)
        .selected(on)
        .on_press(move |s: &mut App, _| set(s))
        .build(cx)
}

/// The score, and the one filter by status.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.protect;
    let summary = compute_posture_score(&st.posture_checks);
    let score = if summary.assessed == 0 {
        cx.text("protect.posture.no_score").to_string()
    } else {
        cx.format("protect.posture.score", &[("score", &summary.score_pct)])
    };
    let panel = (st.open == Some(OpenMenu::PostureFilter)).then(|| {
        let chips = [
            (
                "protect-posture-all",
                cx.format("protect.posture.all_n", &[("count", &summary.total)]),
                PostureFilter::All,
            ),
            (
                "protect-posture-pass",
                cx.format("protect.posture.pass_n", &[("count", &summary.pass)]),
                PostureFilter::Pass,
            ),
            (
                "protect-posture-warn",
                cx.format("protect.posture.warn_n", &[("count", &summary.warn)]),
                PostureFilter::Warn,
            ),
            (
                "protect-posture-fail",
                cx.format("protect.posture.fail_n", &[("count", &summary.fail)]),
                PostureFilter::Fail,
            ),
            (
                "protect-posture-na",
                cx.format(
                    "protect.posture.na_n",
                    &[("count", &(summary.total - summary.assessed))],
                ),
                PostureFilter::NotAssessed,
            ),
        ]
        .into_iter()
        .map(|(key, words, filter)| {
            filter_chip(cx, key, &words, st.posture_filter == filter, move |s| {
                s.protect.posture_filter = filter
            })
        });
        let tk = Tokens::of(cx.theme());
        ui::popover_panel(
            "protect-posture-filter-panel",
            "protect-posture-filter",
            cx.text("ui.filter"),
        )
        .width(320.0)
        .child(weft::wrap_row().w_full().gap(tk.gap).children(chips))
        .on_reset(st.posture_filter != PostureFilter::All, |s: &mut App, _| {
            s.protect.posture_filter = PostureFilter::All
        })
        .on_close(|s: &mut App, _| s.protect.open = None)
        .build(cx)
    });
    tools.count(score).filter(
        "protect-posture-filter",
        usize::from(st.posture_filter != PostureFilter::All),
        |s, open| s.protect.open = open.then_some(OpenMenu::PostureFilter),
        panel,
    )
}

pub(super) fn view_posture(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect;
    let chosen = st
        .posture_checks
        .get(st.posture_selected)
        .filter(|c| posture_keep(st.posture_filter, c.status))
        .map(|_| st.posture_selected)
        .or_else(|| {
            st.posture_checks
                .iter()
                .position(|c| posture_keep(st.posture_filter, c.status))
        });
    let Some((idx, chk)) = chosen.and_then(|i| st.posture_checks.get(i).map(|c| (i, c))) else {
        return ui::empty_state(
            cx,
            "protect-posture-empty",
            cx.text("protect.posture.empty.title"),
            Some(cx.text("protect.posture.empty.body")),
            Some(
                ui::button(
                    cx,
                    "protect-posture-show-all",
                    cx.text("protect.posture.show_all"),
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| s.protect.posture_filter = PostureFilter::All)
                .build(cx),
            ),
        )
        .grow(1.0)
        .h(0.0);
    };

    let split = ui::master_detail(
        "protect-posture-split",
        cx.text("protect.drag_resize"),
        &st.splits.get("protect-posture-split"),
        app.body_box(cx, Pane::Protect),
    );
    let rows = st
        .posture_checks
        .iter()
        .enumerate()
        .filter(|(_, c)| posture_keep(st.posture_filter, c.status))
        .map(|(i, c)| {
            ui::rail_row(format!("protect-posture-row-{}", c.id), cx.text(c.control))
                .detail(cx.text(c.area))
                .trail(
                    ui::text::label(t, cx.text(c.status.key()))
                        .color(ui::tool::tone_ink(t, c.status.tone()))
                        .shrink(0.0),
                )
                .selected(i == idx)
                .on_press(move |s: &mut App, _| s.protect.posture_selected = i)
        });
    let list = col()
        .key("protect-posture-list")
        .w_full()
        .h_full()
        .child(ui::rail_list(
            cx,
            "protect-posture-table",
            cx.text("protect.posture.checks"),
            rows,
        ));

    let statuses = [
        PostureStatus::Pass,
        PostureStatus::Warn,
        PostureStatus::Fail,
        PostureStatus::NotAssessed,
    ];
    let at = statuses.iter().position(|s| *s == chk.status);
    let editor = col()
        .key("protect-posture-editor")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protect-posture-editor-scroll", ui::Surface::Island)
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .child(form::group(
            cx,
            "protect-posture-status-row",
            cx.text(chk.area),
            None,
            [
                ui::text::body(t, cx.text(chk.control)).min_w(0.0),
                ui::text::body(t, cx.text(chk.guidance))
                    .color(t.colors.text_muted)
                    .min_w(0.0),
                form::field(
                    cx,
                    "protect-posture-status-field",
                    cx.text("ui.status"),
                    ui::segmented(
                        "protect-posture-status",
                        cx.text("protect.posture.check_status"),
                        statuses.iter().map(|s| cx.text(s.key())),
                    )
                    .selected(at)
                    .on_select(move |s: &mut App, _, i| {
                        if let (Some(item), Some(next)) =
                            (s.protect.posture_checks.get_mut(idx), statuses.get(i))
                        {
                            item.status = *next;
                        }
                    })
                    .build(cx),
                ),
            ],
        ));
    let detail = ui::part("protect-posture-detail")
        .title(cx.text("protect.posture.check"))
        .body([editor])
        .build(t);

    split
        .build(cx, list, detail.grow(1.0).h(0.0), |s| {
            s.protect.splits.at("protect-posture-split")
        })
        .w_full()
        .grow(1.0)
        .h(0.0)
}
