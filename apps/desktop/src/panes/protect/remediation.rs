use super::*;

pub(super) const REMEDIATION_CHIPS: [(&str, &str); 8] = [
    ("idor", "IDOR / BOLA"),
    ("sqli", "SQLi"),
    ("xss", "XSS"),
    ("ssrf", "SSRF"),
    ("jwt", "JWT"),
    ("csrf", "CSRF"),
    ("desync", "Desync"),
    ("path_traversal", "Path traversal"),
];

pub(super) fn remediation_code_guidance(vuln_class: &str) -> (&'static str, &'static str) {
    match vuln_class.trim().to_ascii_uppercase().as_str() {
        "CWE-639" => (
            "rust",
            "// Bind resource lookup to authenticated principal\n\
             let invoice = repo.find_by_id_and_owner(invoice_id, &auth.user_id)\n\
                 .ok_or(ApiError::NotFound)?;",
        ),
        "CWE-89" => (
            "rust",
            "// Use bound parameters instead of string concatenation\n\
             let row = sqlx::query!(\"SELECT id, name FROM items WHERE id = $1\", item_id)\n\
                 .fetch_optional(&pool).await?;",
        ),
        "CWE-79" => (
            "html",
            "<!-- Context-encode untrusted output and enforce a nonce CSP -->\n\
             Content-Security-Policy: default-src 'self'; script-src 'nonce-<random>'; object-src 'none'",
        ),
        "CWE-918" => (
            "rust",
            "// Validate resolved IP right before dialing and across redirects\n\
             let addrs = pinned_resolver.resolve_and_pin(&policy, host, port, ActionRisk::Passive).await?;",
        ),
        "CWE-347" => (
            "rust",
            "// Pin asymmetric algorithm explicitly and verify exp/iss/aud\n\
             let mut validation = Validation::new(Algorithm::EdDSA);\n\
             validation.set_issuer(&[\"https://auth.example.com\"]);",
        ),
        "CWE-352" | "CSRF" => (
            "http",
            "Set-Cookie: sid=...; HttpOnly; Secure; SameSite=Lax\n\
             # Plus verify synchronizer CSRF token or Fetch Metadata (Sec-Fetch-Site: same-origin)",
        ),
        "CWE-444" | "DESYNC" => (
            "http",
            "# Reject ambiguous Content-Length + Transfer-Encoding headers at edge proxy\n\
             # Prefer end-to-end HTTP/2 or normalize framing strictly per RFC 9112",
        ),
        "CWE-22" => (
            "rust",
            "// Confine filesystem access through cap-std WorkspaceRoot\n\
             let root = policy::WorkspaceRoot::open(&workspace_dir)?;\n\
             let content = root.read_to_string(&validated_rel_path)?;",
        ),
        _ => (
            "text",
            "Validate untrusted input against an explicit schema at the trust boundary,\n\
             enforce least privilege, and add a deterministic regression test in CI.",
        ),
    }
}

/// Everything the Remediation section shows, as text to paste elsewhere.
pub(super) fn remediation_bundle(rem: &LivingRemediation) -> String {
    let (_, code) = remediation_code_guidance(&rem.vuln_class);
    format!(
        "{}\nRefs: {}\n\nRemediation:\n{}\n\nVerification:\n{}\n\nCode Guidance:\n{}",
        rem.vuln_class,
        rem.standard_refs.join(", "),
        rem.remediation,
        rem.verification_step,
        code
    )
}

pub(super) fn view_remediation(app: &App, cx: &Cx, size: Size, pane_w: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect;
    let rem = &st.rem_result;
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let (lang, code) = remediation_code_guidance(&rem.vuln_class);

    let search_w = if size == Size::Compact { 180.0 } else { 300.0 };
    let look_l = "Look up";
    let bar = ui::toolbar("protect-rem-toolbar", pane_w)
        .start(Item::new(
            ui::field(
                cx,
                "protect-rem-query",
                "Class or CWE",
                st.rem_query.clone(),
            )
            .placeholder("Class or CWE, e.g. idor or CWE-89")
            .on_change(|s: &mut App, _, v| s.protect.rem_query = v)
            .on_submit(|s: &mut App, _| {
                let q = s.protect.rem_query.clone();
                s.protect.rem_result = lookup_living_remediation(&q);
            })
            .build(cx)
            .w(search_w),
            search_w,
        ))
        .start(Item::new(
            ui::button(cx, "protect-rem-lookup", look_l, Kind::Quiet)
                .icon(Builtin::Search)
                .on_press(|s: &mut App, _| {
                    let q = s.protect.rem_query.clone();
                    s.protect.rem_result = lookup_living_remediation(&q);
                })
                .build(cx),
            ui::control_w(cx.theme(), look_l, false) + tk.inset,
        ))
        .build(app, cx);

    let split = ui::split(
        "protect-rem-split",
        "Drag to resize",
        &st.splits.get("protect-rem-split"),
        app.body_span(cx, Pane::Protect),
    )
    .master(size);
    let split = if size == Size::Compact {
        split
    } else {
        split.initial_px(240.0)
    };
    let list_w = split.layout().first.0;
    let cols = [Col::fill("Class", 120.0)];
    let table = grid::Table::new(&ink, &cols).fit(list_w);
    let rows = REMEDIATION_CHIPS
        .iter()
        .map(|&(slug, label)| {
            let chosen = st.rem_query.eq_ignore_ascii_case(slug);
            table
                .row(chosen, [Some(grid::words(&ink, label, ink.strong))])
                .key(format!("protect-rem-item-{slug}"))
                .label(label)
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut App| {
                    s.protect.rem_query = slug.to_string();
                    s.protect.rem_result = lookup_living_remediation(slug);
                })
        })
        .collect();
    let master = ui::part("protect-rem-master")
        .bar(table.strip(t, "protect-rem-master-strip"))
        .body([table.body(cx, "protect-rem-list-table", "protect-rem-list", rows, None)])
        .build(t);

    let refs = if rem.standard_refs.is_empty() {
        "No standard reference".to_string()
    } else {
        rem.standard_refs.join(", ")
    };
    let detail_body = col()
        .key("protect-rem-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protect-rem-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.inset)
        .gap(tk.block)
        .child(
            col()
                .w_full()
                .gap(space::XS)
                .child(ui::text::title(t, rem.vuln_class.as_str()))
                .child(ui::text::body(t, refs).color(t.colors.text_muted)),
        )
        .child(form::rows(
            cx,
            "protect-rem-guidance",
            [
                form::stacked(
                    cx,
                    "protect-rem-fix",
                    "Fix pattern",
                    "",
                    ui::text::body(t, rem.remediation.as_str()),
                ),
                form::stacked(
                    cx,
                    "protect-rem-verify",
                    "Verification",
                    "",
                    ui::text::body(t, rem.verification_step.as_str()),
                ),
                form::stacked(
                    cx,
                    "protect-rem-code-row",
                    "Reference fix",
                    lang,
                    ui::code_view("protect-rem-code", code, ui::text_version(code))
                        .max_height(200.0)
                        .build(cx),
                ),
            ],
        ));
    let detail = ui::part("protect-rem-detail-part")
        .title("Guidance")
        .body([detail_body])
        .build(t);

    col().w_full().grow(1.0).h(0.0).child(bar).child(
        split
            .build(cx, master, detail, |s| {
                s.protect.splits.at("protect-rem-split")
            })
            .grow(1.0)
            .h(0.0),
    )
}
