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

pub(super) fn view_remediation(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.protect;
    let rem = &st.rem_result;
    let (lang, code) = remediation_code_guidance(&rem.vuln_class);

    let split = ui::master_detail(
        "protect-rem-split",
        cx.text("protect.drag_resize"),
        &st.splits.get("protect-rem-split"),
        app.body_box(cx, Pane::Protect),
    );
    let rows = REMEDIATION_CHIPS.iter().map(|&(slug, label)| {
        ui::rail_row(format!("protect-rem-item-{slug}"), label)
            .selected(st.rem_query.eq_ignore_ascii_case(slug))
            .on_press(move |s: &mut App, _| {
                s.protect.rem_query = slug.to_string();
                s.protect.rem_result = lookup_living_remediation(slug);
            })
    });
    let master = col()
        .key("protect-rem-master")
        .w_full()
        .h_full()
        .child(ui::rail_list(
            cx,
            "protect-rem-list",
            cx.text("protect.rem.classes"),
            rows,
        ));

    let refs = if rem.standard_refs.is_empty() {
        cx.text("protect.rem.no_ref").to_string()
    } else {
        rem.standard_refs.join(", ")
    };
    let detail_body = col()
        .key("protect-rem-detail")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "protect-rem-scroll", ui::Surface::Island)
        .align(weft::Align::Center)
        .pad_xy(tk.inset, tk.inset)
        .gap(tk.block)
        .child(
            ui::text::body(t, refs)
                .color(t.colors.text_muted)
                .w_full()
                .max_w(form::COLUMN_W),
        )
        .child(form::group(
            cx,
            "protect-rem-guidance",
            cx.text("protect.rem.guidance"),
            None,
            [
                form::field(
                    cx,
                    "protect-rem-fix",
                    cx.text("protect.rem.fix"),
                    ui::text::body(t, rem.remediation.replace('`', "")).min_w(0.0),
                ),
                form::field(
                    cx,
                    "protect-rem-verify",
                    cx.text("protect.rem.verification"),
                    ui::text::body(t, rem.verification_step.replace('`', "")).min_w(0.0),
                ),
                form::field(
                    cx,
                    "protect-rem-code-row",
                    &cx.format("protect.rem.code", &[("lang", &lang)]),
                    ui::code_view("protect-rem-code", code, ui::text_version(code))
                        .max_height(200.0)
                        .build(cx)
                        .w_full(),
                ),
            ],
        ));
    let detail = ui::part("protect-rem-detail-part")
        .title(rem.vuln_class.as_str())
        .body([detail_body])
        .build(t);

    split
        .build(cx, master, detail.grow(1.0).h(0.0), |s| {
            s.protect.splits.at("protect-rem-split")
        })
        .w_full()
        .grow(1.0)
        .h(0.0)
}
