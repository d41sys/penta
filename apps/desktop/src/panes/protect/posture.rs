use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostureStatus {
    Pass,
    Warn,
    Fail,
    NotAssessed,
}

impl PostureStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::Warn => "Warn",
            Self::Fail => "Fail",
            Self::NotAssessed => "Not assessed",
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
    pub area: String,
    pub control: String,
    pub guidance: String,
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
            area: "Identity & MFA".to_string(),
            control: "Phishing-resistant MFA enforced for admin & operator accounts".to_string(),
            guidance: "Require FIDO2/WebAuthn or hardware MFA on all privileged roles; disallow SMS fallback.".to_string(),
            status: PostureStatus::Pass,
        },
        PostureCheck {
            id: "id-auth-middleware".to_string(),
            area: "Identity & MFA".to_string(),
            control: "Centralized fail-closed authentication & object-level authorization".to_string(),
            guidance: "Verify every API handler enforces principal ownership checks and rejects alg=none JWTs.".to_string(),
            status: PostureStatus::Warn,
        },
        PostureCheck {
            id: "id-session-ttl".to_string(),
            area: "Identity & MFA".to_string(),
            control: "Short-lived access tokens and HttpOnly/Secure/SameSite cookies".to_string(),
            guidance: "Cap access tokens <= 15m with refresh token rotation and revocation lists.".to_string(),
            status: PostureStatus::Pass,
        },
        PostureCheck {
            id: "exp-admin-iso".to_string(),
            area: "Public Exposure".to_string(),
            control: "Administrative panels isolated from the public internet".to_string(),
            guidance: "Place admin consoles, Swagger UI, and metrics endpoints behind zero-trust/VPN.".to_string(),
            status: PostureStatus::Fail,
        },
        PostureCheck {
            id: "exp-tls-headers".to_string(),
            area: "Public Exposure".to_string(),
            control: "TLS 1.3 + HSTS preload, strict CSP, and CORS allowlists".to_string(),
            guidance: "Disable TLS 1.0/1.1, avoid wildcard CORS with credentials, and enforce nonce CSP.".to_string(),
            status: PostureStatus::Pass,
        },
        PostureCheck {
            id: "exp-api-inventory".to_string(),
            area: "Public Exposure".to_string(),
            control: "Complete API inventory with rate limits and shadow-endpoint pruning".to_string(),
            guidance: "Audit routes against OpenAPI specs and enforce per-principal rate limits.".to_string(),
            status: PostureStatus::NotAssessed,
        },
        PostureCheck {
            id: "db-tls-priv".to_string(),
            area: "Database Hardening".to_string(),
            control: "Database requires TLS (verify-full) and least-privilege app roles".to_string(),
            guidance: "Disallow superuser/owner credentials in application pools; disable public DB ingress.".to_string(),
            status: PostureStatus::Pass,
        },
        PostureCheck {
            id: "db-rls-backup".to_string(),
            area: "Database Hardening".to_string(),
            control: "Row-Level Security / tenant isolation and encrypted backups".to_string(),
            guidance: "Enforce tenant isolation policies and verify backup encryption keys are KMS-managed.".to_string(),
            status: PostureStatus::Warn,
        },
        PostureCheck {
            id: "sec-no-hardcoded".to_string(),
            area: "Secrets Hygiene".to_string(),
            control: "Zero hardcoded secrets in repositories, CI logs, or container images".to_string(),
            guidance: "Enforce pre-commit and CI secret scanning with mandatory export redaction gates.".to_string(),
            status: PostureStatus::Pass,
        },
        PostureCheck {
            id: "sec-vault-rotation".to_string(),
            area: "Secrets Hygiene".to_string(),
            control: "Encrypted vault with dynamic short-lived leases and rotation policy".to_string(),
            guidance: "Broker agent/service credentials through dynamic leases and rotate static keys <= 90 days.".to_string(),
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

/// How wide a [`filter_chip`] with `label` needs to be.
pub(super) fn filter_chip_w(cx: &Cx, label: &str) -> f32 {
    let tk = Tokens::of(cx.theme());
    ui::text_w(tk.text.body.size, label) + 2.0 * tk.block + tk.gap
}

pub(super) fn view_posture(app: &App, cx: &Cx, size: Size, pane_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect;
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let summary = compute_posture_score(&st.posture_checks);

    let chip = |key: &str, words: String, filter: PostureFilter, priority: u8| {
        let w = filter_chip_w(cx, &words);
        let on = st.posture_filter == filter;
        let item = Item::new(
            filter_chip(cx, key, &words, on, move |s| {
                s.protect.posture_filter = filter
            }),
            w,
        );
        if on || priority == 0 {
            item
        } else {
            item.fold(
                priority,
                MenuOption::new(words)
                    .on_press(move |s: &mut App, _| s.protect.posture_filter = filter),
            )
        }
    };
    let score = if summary.assessed == 0 {
        "No score yet".to_string()
    } else {
        format!("Score {}%", summary.score_pct)
    };
    let score_w = ui::text_w(tk.text.label.size, &score);
    let bar = ui::toolbar("protect-posture-toolbar", pane_w)
        .start(chip(
            "protect-posture-all",
            format!("All {}", summary.total),
            PostureFilter::All,
            0,
        ))
        .start(chip(
            "protect-posture-pass",
            format!("Pass {}", summary.pass),
            PostureFilter::Pass,
            4,
        ))
        .start(chip(
            "protect-posture-warn",
            format!("Warn {}", summary.warn),
            PostureFilter::Warn,
            3,
        ))
        .start(chip(
            "protect-posture-fail",
            format!("Fail {}", summary.fail),
            PostureFilter::Fail,
            2,
        ))
        .start(chip(
            "protect-posture-na",
            format!("Not assessed {}", summary.total - summary.assessed),
            PostureFilter::NotAssessed,
            1,
        ))
        .end(Item::new(ui::text::label(t, score.clone()), score_w).fold_info(5, score))
        .build(app, cx);

    let split = ui::split(
        "protect-posture-split",
        "Drag to resize",
        &st.splits.get("protect-posture-split"),
        app.body_span(cx, Pane::Protect),
    )
    .axis(ui::Axis::Vertical)
    .initial(0.6);
    let table_w = split.layout().first.0;
    let cols = [
        Col::text("Area", if size == Size::Compact { 120.0 } else { 180.0 }).drops(1),
        Col::fill("Control", 160.0),
        Col::text("Status", 120.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit(table_w);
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

    let rows: Vec<El<App>> = st
        .posture_checks
        .iter()
        .enumerate()
        .filter(|(_, chk)| posture_keep(st.posture_filter, chk.status))
        .map(|(idx, chk)| {
            table
                .row(
                    chosen == Some(idx),
                    [
                        Some(grid::words(&ink, chk.area.as_str(), ink.muted)),
                        Some(grid::words(&ink, chk.control.as_str(), ink.strong)),
                        Some(grid::words(
                            &ink,
                            chk.status.label(),
                            ui::tool::tone_ink(t, chk.status.tone()),
                        )),
                    ],
                )
                .key(format!("protect-posture-row-{}", chk.id))
                .label(chk.control.clone())
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut App| s.protect.posture_selected = idx)
        })
        .collect();
    let list = if rows.is_empty() {
        ui::empty_state(
            cx,
            "protect-posture-empty",
            "No checks match this filter",
            Some("Show all checks to review every control."),
            Some(
                ui::button(cx, "protect-posture-show-all", "Show all", Kind::Quiet)
                    .on_press(|s: &mut App, _| s.protect.posture_filter = PostureFilter::All)
                    .build(cx),
            ),
        )
    } else {
        table.body(
            cx,
            "protect-posture-table",
            "protect-posture-scroll",
            rows,
            None,
        )
    };
    let list_part = ui::part("protect-posture-list")
        .bar(table.strip(t, "protect-posture-list-strip"))
        .body([list])
        .build(t);

    let editor = chosen
        .and_then(|i| st.posture_checks.get(i).map(|c| (i, c)))
        .map(|(idx, chk)| {
            let statuses = [
                PostureStatus::Pass,
                PostureStatus::Warn,
                PostureStatus::Fail,
                PostureStatus::NotAssessed,
            ];
            let at = statuses.iter().position(|s| *s == chk.status);
            col()
                .key("protect-posture-editor")
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "protect-posture-editor-scroll", ui::Surface::Island)
                .pad_xy(tk.inset, tk.block)
                .gap(tk.gap)
                .child(ui::text::title(t, chk.control.as_str()).tooltip(chk.control.clone()))
                .child(ui::text::body(t, chk.guidance.as_str()).color(t.colors.text_muted))
                .child(form::rows(
                    cx,
                    "protect-posture-editor-rows",
                    [form::row(
                        cx,
                        "protect-posture-status-row",
                        size,
                        "Status",
                        chk.area.as_str(),
                        ui::segmented(
                            "protect-posture-status",
                            "Check status",
                            statuses.iter().map(|s| s.label()),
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
                    )],
                ))
        });
    let detail = ui::part("protect-posture-detail")
        .title("Check")
        .body([editor.unwrap_or_else(|| {
            ui::empty_state(
                cx,
                "protect-posture-none",
                "No check chosen",
                Some("Choose a control to set its status."),
                None,
            )
        })])
        .build(t);

    col().w_full().grow(1.0).h(0.0).child(bar).child(
        split
            .build(cx, list_part, detail, |s| {
                s.protect.splits.at("protect-posture-split")
            })
            .grow(1.0)
            .h(0.0),
    )
}
