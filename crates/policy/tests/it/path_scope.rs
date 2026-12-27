use std::time::Instant;

use policy::{
    ActionRisk, MAX_SCOPE_PATH_BYTES, PathNormalizationError, PolicyDecision, ScopePolicy,
    ScopeProtocol, ScopeRule, ScopeRuleKind, ScopeRuleSpec, normalize_url_path,
};

#[test]
fn normalizer_resolves_dot_segments_slashes_and_encoded_separators()
-> Result<(), PathNormalizationError> {
    assert_eq!(normalize_url_path("/")?.as_str(), "/");
    assert_eq!(normalize_url_path("///")?.as_str(), "/");
    assert_eq!(normalize_url_path("/api/v1/")?.as_str(), "/api/v1");
    assert_eq!(
        normalize_url_path("/api//v1///./users/")?.as_str(),
        "/api/v1/users"
    );
    assert_eq!(
        normalize_url_path("/api/v1/sub/../users")?.as_str(),
        "/api/v1/users"
    );
    assert_eq!(
        normalize_url_path("/api/v1/../admin")?.as_str(),
        "/api/admin"
    );
    assert_eq!(
        normalize_url_path("/api/v1/../../admin")?.as_str(),
        "/admin"
    );
    assert_eq!(
        normalize_url_path("/api/v1/../../../admin")?.as_str(),
        "/admin"
    );
    assert_eq!(
        normalize_url_path("/api/v1/%2e%2e/admin")?.as_str(),
        "/api/admin"
    );
    assert_eq!(
        normalize_url_path("/api/v1/%2E%2e/admin")?.as_str(),
        "/api/admin"
    );
    assert_eq!(
        normalize_url_path("/api/v1/..%2fadmin")?.as_str(),
        "/api/admin"
    );
    assert_eq!(
        normalize_url_path("/api/v1/..%2Fadmin")?.as_str(),
        "/api/admin"
    );
    assert_eq!(
        normalize_url_path("/api/v1/..%5cadmin")?.as_str(),
        "/api/admin"
    );
    assert_eq!(
        normalize_url_path("/api/v1/..%5Cadmin")?.as_str(),
        "/api/admin"
    );
    assert_eq!(
        normalize_url_path(r"/api/v1\..\admin")?.as_str(),
        "/api/admin"
    );
    assert_eq!(
        normalize_url_path("/api/v1/users?next=../../admin#../../secret")?.as_str(),
        "/api/v1/users"
    );
    // Benign literal '%' followed by non-hex characters stays allowed
    assert_eq!(
        normalize_url_path("/api/v1/discount/50%25off")?.as_str(),
        "/api/v1/discount/50%off"
    );
    Ok(())
}

#[test]
fn normalizer_rejects_double_encoding_null_control_invalid_escapes_and_matrix_traversal() {
    let double_encoded = [
        "/api/v1/%252e%252e/admin",
        "/api/v1/%252E%252E/admin",
        "/api/v1/%252fadmin",
        "/api/v1/%255cadmin",
        "/api/v1/%2500/users",
        "/api/v1/%25252e/admin",
        "/api/v1/%25%32%65%25%32%65/admin",
        "/api/v1/..%252fadmin",
    ];
    for path in double_encoded {
        assert_eq!(
            normalize_url_path(path),
            Err(PathNormalizationError::DoublePercentEncoding),
            "expected DoublePercentEncoding for `{path}`"
        );
    }

    assert_eq!(
        normalize_url_path("/api/v1/%00/users"),
        Err(PathNormalizationError::NullByte)
    );
    assert_eq!(
        normalize_url_path("/api/v1/\0/users"),
        Err(PathNormalizationError::NullByte)
    );
    for ctrl in [
        "/api/v1/%0d%0a/users",
        "/api/v1/%09/users",
        "/api/v1/%7f/users",
        "/api/v1/\t/users",
        "/api/v1/\r\n/users",
    ] {
        assert_eq!(
            normalize_url_path(ctrl),
            Err(PathNormalizationError::ControlCharacter),
            "expected ControlCharacter for `{ctrl}`"
        );
    }

    for invalid_esc in ["/api/v1/%", "/api/v1/%2", "/api/v1/%zz", "/api/v1/%2g"] {
        assert_eq!(
            normalize_url_path(invalid_esc),
            Err(PathNormalizationError::InvalidPercentEncoding),
            "expected InvalidPercentEncoding for `{invalid_esc}`"
        );
    }

    // Overlong UTF-8 '/' (%c0%af) and invalid UTF-8 bytes fail closed
    assert_eq!(
        normalize_url_path("/api/v1/%c0%afadmin"),
        Err(PathNormalizationError::InvalidUtf8)
    );
    assert_eq!(
        normalize_url_path("/api/v1/%ff"),
        Err(PathNormalizationError::InvalidUtf8)
    );

    // Tomcat/Spring dot-segment, empty-base matrix parameter, and decoded '?'/'#' traversal
    for param_traversal in [
        "/api/v1/..;bypass/admin",
        "/api/v1/.;/users",
        "/api/v1/;/admin",
        "/api/v1/;foo/admin",
        "/api/v1/%3b/admin",
        "/api/v1/%3bfoo/admin",
        "/api/v1/;foo/%2e%2e/admin",
        "/api/v1/..%3f/admin",
        "/api/v1/..%23/admin",
        "/api/v1/.%3f/admin",
        "/api/v1/.%23/admin",
        "/api/v1/%3f/admin",
        "/api/v1/%23/admin",
        "/api/v1/%2e%2e%3f/admin",
        "/api/v1/%2e%2e%23/admin",
    ] {
        assert_eq!(
            normalize_url_path(param_traversal),
            Err(PathNormalizationError::PathParameterTraversal),
            "expected PathParameterTraversal for `{param_traversal}`"
        );
    }

    assert_eq!(
        normalize_url_path(""),
        Err(PathNormalizationError::EmptyPath)
    );
    assert_eq!(
        normalize_url_path("api/v1/users"),
        Err(PathNormalizationError::MissingLeadingSlash)
    );
}

#[test]
fn path_allowlist_enforces_segment_boundaries_case_and_traversal_defense() {
    let policy = ScopePolicy::new(vec!["app.example.com".to_string()], vec![], false)
        .with_allow_paths(vec!["/api/v1/".to_string()]);

    assert_eq!(policy.allow_paths(), &["/api/v1"]);

    // Allowed paths (exact segment, child path, dot-clean, repeated slashes, query/fragment)
    for ok_url in [
        "https://app.example.com/api/v1",
        "https://app.example.com/api/v1/",
        "https://app.example.com/api/v1/users",
        "https://app.example.com/api/v1/users/42?role=admin#../../secret",
        "https://app.example.com/api//v1///users",
        "https://app.example.com/api/./v1/./users",
        "https://app.example.com/api/v1/sub/../users",
    ] {
        assert_eq!(
            policy.evaluate_url(ok_url, ActionRisk::Passive),
            PolicyDecision::Allow,
            "expected Allow for `{ok_url}`"
        );
        assert!(
            policy.url_in_scope(ok_url),
            "expected url_in_scope for `{ok_url}`"
        );
    }

    // Adversarial bypasses must all be denied fail-closed
    for blocked_url in [
        "https://app.example.com/",
        "https://app.example.com",
        "https://app.example.com/api",
        "https://app.example.com/admin",
        // Segment-boundary bypasses
        "https://app.example.com/api/v10/users",
        "https://app.example.com/api/v1_admin",
        "https://app.example.com/api/v1.bak",
        "https://app.example.com/api/v1;bypass/users",
        // Case bypass against case-sensitive allowlist
        "https://app.example.com/API/v1/users",
        "https://app.example.com/api/V1/users",
        // Traversal & encoded separator bypasses
        "https://app.example.com/api/v1/../admin",
        "https://app.example.com/api/v1/%2e%2e/admin",
        "https://app.example.com/api/v1/%2E%2E/admin",
        "https://app.example.com/api/v1/..%2fadmin",
        "https://app.example.com/api/v1/..%2Fadmin",
        "https://app.example.com/api/v1/%2e%2e%2fadmin",
        "https://app.example.com/api/v1/..%5cadmin",
        "https://app.example.com/api/v1/%2e%2e%5cadmin",
        r"https://app.example.com/api/v1\..\admin",
        r"https://app.example.com\admin",
        // Double-encoding, NUL, control chars, invalid escapes, matrix traversal
        "https://app.example.com/api/v1/%252e%252e/admin",
        "https://app.example.com/api/v1/%25%32%65%25%32%65/admin",
        "https://app.example.com/api/v1/%252fadmin",
        "https://app.example.com/api/v1/%255cadmin",
        "https://app.example.com/api/v1/%00/users",
        "https://app.example.com/api/v1/%0d%0a/users",
        "https://app.example.com/api/v1/us\ters",
        "https://app.example.com/api/v1/%zz",
        "https://app.example.com/api/v1/..;foo/admin",
        "https://app.example.com/api/v1/;/admin",
        "https://app.example.com/api/v1/%3b/admin",
        "https://app.example.com/api/v1/;foo/admin",
        "https://app.example.com/api/v1/%3bfoo/admin",
        "https://app.example.com/api/v1/;foo/%2e%2e/admin",
        "https://app.example.com/api/v1/..%3f/admin",
        "https://app.example.com/api/v1/..%23/admin",
        "https://app.example.com/api/v1/%3f/admin",
        "https://app.example.com/api/v1/%23/admin",
        "https://app.example.com/api/v1/%c0%afadmin",
    ] {
        assert!(
            matches!(
                policy.evaluate_url(blocked_url, ActionRisk::Passive),
                PolicyDecision::Deny { .. }
            ),
            "expected Deny for `{blocked_url}`"
        );
        assert!(
            !policy.url_in_scope(blocked_url),
            "expected !url_in_scope for `{blocked_url}`"
        );
    }

    // Intrusive risk on an out-of-scope path must be hard-Deny, NEVER RequireApproval
    assert!(matches!(
        policy.evaluate_url(
            "https://app.example.com/api/v1/%2e%2e/admin",
            ActionRisk::Intrusive
        ),
        PolicyDecision::Deny { .. }
    ));
    assert!(matches!(
        policy.evaluate_url(
            "https://app.example.com/api/v1/users",
            ActionRisk::Intrusive
        ),
        PolicyDecision::RequireApproval { .. }
    ));
}

#[test]
fn deny_paths_take_precedence_over_allow_paths_and_resist_case_and_matrix_bypasses() {
    let policy = ScopePolicy::new(vec!["app.example.com".to_string()], vec![], false)
        .with_path_rules(
            vec!["/api/v1".to_string()],
            vec!["/api/v1/admin".to_string()],
        );

    assert_eq!(
        policy.evaluate_url("https://app.example.com/api/v1/users", ActionRisk::Passive),
        PolicyDecision::Allow
    );
    // Segment boundary: /api/v1/administrator is distinct from /api/v1/admin
    assert_eq!(
        policy.evaluate_url(
            "https://app.example.com/api/v1/administrator",
            ActionRisk::Passive
        ),
        PolicyDecision::Allow
    );

    for denied in [
        "https://app.example.com/api/v1/admin",
        "https://app.example.com/api/v1/admin/",
        "https://app.example.com/api/v1/admin/keys",
        "https://app.example.com/api/v1/ADMIN/keys",
        "https://app.example.com/api/v1/Admin/keys",
        "https://app.example.com/api/v1/%61dmin/keys",
        "https://app.example.com/api/v1/%41dmin/keys",
        "https://app.example.com/api/v1/users/../admin",
        "https://app.example.com/api/v1/users/%2e%2e/admin",
        "https://app.example.com/api/v1/admin;jsessionid=xyz/keys",
        "https://app.example.com/api/v1/admin%3f/keys",
        "https://app.example.com/api/v1/;/admin",
        "https://app.example.com/api/v1/%3b/admin",
        "https://app.example.com/api/v1/;foo/admin",
        "https://app.example.com/api/v1/%3bfoo/admin",
        "https://app.example.com/api/v1/;foo/%2e%2e/admin",
        "https://app.example.com/api/v1/..%3f/admin",
        "https://app.example.com/api/v1/..%23/admin",
        "https://app.example.com/api/v1/%3f/admin",
        "https://app.example.com/api/v1/%23/admin",
    ] {
        assert!(
            matches!(
                policy.evaluate_url(denied, ActionRisk::Passive),
                PolicyDecision::Deny { .. }
            ),
            "expected Deny for `{denied}`"
        );
    }

    // Deny-only policy (empty allow_paths) allows everything except denied prefixes
    let deny_only = ScopePolicy::new(vec!["app.example.com".to_string()], vec![], false)
        .with_deny_paths(vec!["/internal".to_string()]);
    assert_eq!(
        deny_only.evaluate_url("https://app.example.com/public/health", ActionRisk::Passive),
        PolicyDecision::Allow
    );
    assert!(matches!(
        deny_only.evaluate_url(
            "https://app.example.com/INTERNAL/debug",
            ActionRisk::Passive
        ),
        PolicyDecision::Deny { .. }
    ));
}

#[test]
fn malformed_scope_path_rules_fail_closed_and_passive_lock_and_http_request_compose() {
    // Empty or invalid allow_paths rule must NEVER silently drop and fail open
    let bad_allow = ScopePolicy::new(vec!["app.example.com".to_string()], vec![], false)
        .with_allow_paths(vec!["".to_string()]);
    assert!(matches!(
        bad_allow.evaluate_url("https://app.example.com/api/v1/users", ActionRisk::Passive),
        PolicyDecision::Deny { .. }
    ));

    let bad_deny = ScopePolicy::new(vec!["app.example.com".to_string()], vec![], false)
        .with_deny_paths(vec!["/admin/../bad".to_string()]);
    assert!(matches!(
        bad_deny.evaluate_url("https://app.example.com/public", ActionRisk::Passive),
        PolicyDecision::Deny { .. }
    ));

    // passive_only_lock + path rules + evaluate_http_request
    let locked = ScopePolicy::new(vec!["app.example.com".to_string()], vec![], false)
        .with_allow_paths(vec!["/api/v1".to_string()])
        .with_passive_only_lock(true);
    assert_eq!(
        locked.evaluate_http_request("app.example.com", "/api/v1/users", "GET"),
        PolicyDecision::Allow
    );
    assert!(matches!(
        locked.evaluate_http_request("app.example.com", "/api/v1/users", "POST"),
        PolicyDecision::Deny { .. }
    ));
    assert!(matches!(
        locked.evaluate_http_request("app.example.com", "/api/v1/%2e%2e/admin", "GET"),
        PolicyDecision::Deny { .. }
    ));
}

#[test]
fn path_rules_compose_with_advanced_scope_rules_and_url_in_scope()
-> Result<(), policy::ScopeRuleError> {
    let include_rule = ScopeRule::try_from(ScopeRuleSpec {
        kind: ScopeRuleKind::Include,
        enabled: true,
        protocol: ScopeProtocol::Https,
        host: "shop.test".to_string(),
        host_regex: false,
        port: Some(443),
        path: String::new(),
    })?;
    let policy = ScopePolicy::new(vec![], vec![], false)
        .with_rules(vec![include_rule])
        .with_path_rules(
            vec!["/api/v1".to_string()],
            vec!["/api/v1/admin".to_string()],
        );

    assert_eq!(
        policy.evaluate_url("https://shop.test/api/v1/orders", ActionRisk::Passive),
        PolicyDecision::Allow
    );
    assert!(policy.url_in_scope("https://shop.test/api/v1/orders"));
    assert!(matches!(
        policy.evaluate_url("https://shop.test/api/v1/ADMIN", ActionRisk::Passive),
        PolicyDecision::Deny { .. }
    ));
    assert!(!policy.url_in_scope("https://shop.test/api/v1/ADMIN"));
    assert!(matches!(
        policy.evaluate_url("http://shop.test/api/v1/orders", ActionRisk::Passive),
        PolicyDecision::Deny { .. }
    ));
    assert!(!policy.url_in_scope("http://shop.test/api/v1/orders"));
    Ok(())
}

#[test]
fn backwards_compatibility_without_path_rules_and_linear_large_path_bound() {
    // Host-only policy (no path rules) stays backwards-compatible
    let host_only = ScopePolicy::new(vec!["127.0.0.1:8080".to_string()], vec![], true);
    assert!(!host_only.has_path_rules());
    assert_eq!(
        host_only.evaluate_url("http://127.0.0.1:8080/any/path", ActionRisk::Passive),
        PolicyDecision::Allow
    );

    // Overlong path (> MAX_SCOPE_PATH_BYTES) fails closed immediately
    let overlong = format!("/api/v1/{}", "a".repeat(MAX_SCOPE_PATH_BYTES));
    assert!(matches!(
        normalize_url_path(&overlong),
        Err(PathNormalizationError::TooLong { .. })
    ));

    let policy = ScopePolicy::new(vec!["app.example.com".to_string()], vec![], false)
        .with_allow_paths(vec!["/api/v1".to_string()])
        .with_deny_paths(vec!["/api/v1/admin".to_string()]);
    let overlong_url = format!("https://app.example.com{overlong}");
    assert!(matches!(
        policy.evaluate_url(&overlong_url, ActionRisk::Passive),
        PolicyDecision::Deny { .. }
    ));

    // Linear O(N) performance bound on ~60 KiB adversarial traversal/slash/percent path
    let mut big_path = String::with_capacity(60_000);
    big_path.push_str("/api/v1");
    for _ in 0..3_000 {
        big_path.push_str("//seg/%2e%2e/sub/.");
    }
    assert!(big_path.len() <= MAX_SCOPE_PATH_BYTES);

    let started = Instant::now();
    let decision = policy.evaluate_path(&big_path);
    let elapsed = started.elapsed();
    assert_eq!(decision, PolicyDecision::Allow);
    assert!(
        elapsed.as_millis() < 250,
        "expected O(N) linear normalization on 60 KiB path, took {elapsed:?}"
    );
}

fn rule(kind: ScopeRuleKind, path: &str) -> Result<ScopeRule, policy::ScopeRuleError> {
    ScopeRule::try_from(ScopeRuleSpec {
        kind,
        enabled: true,
        protocol: ScopeProtocol::Any,
        host: "shop.test".to_string(),
        host_regex: false,
        port: None,
        path: path.to_string(),
    })
}

/// Paths that a server may read as `/admin`, or as something outside `/public`.
const DISAGREEING: [&str; 10] = [
    "/public/../admin",
    "/public/%2e%2e/admin",
    "/public/%2E%2e/admin",
    "/public/%2e%2e%2fadmin",
    "/public/..;/admin",
    "/public\\..\\admin",
    "/public/%5c..%5cadmin",
    "//admin",
    "/%61dmin",
    "/public/.%2e/admin",
];

#[test]
fn advanced_path_rules_refuse_a_path_its_readings_disagree_on() -> Result<(), policy::ScopeRuleError>
{
    let include_public = ScopePolicy::new(vec![], vec![], false)
        .with_rules(vec![rule(ScopeRuleKind::Include, "/public")?]);
    let exclude_admin = ScopePolicy::new(vec!["shop.test".to_string()], vec![], false)
        .with_rules(vec![rule(ScopeRuleKind::Exclude, "/admin")?]);
    let prefix_public = ScopePolicy::new(vec!["shop.test".to_string()], vec![], false)
        .with_allow_paths(vec!["/public".to_string()]);
    let prefix_admin = ScopePolicy::new(vec!["shop.test".to_string()], vec![], false)
        .with_deny_paths(vec!["/admin".to_string()]);
    for path in DISAGREEING {
        let url = format!("https://shop.test{path}");
        for (name, policy) in [
            ("include", &include_public),
            ("exclude", &exclude_admin),
            ("allow_paths", &prefix_public),
            ("deny_paths", &prefix_admin),
        ] {
            assert!(!policy.url_in_scope(&url), "{name} let {url} through");
            assert!(
                matches!(
                    policy.evaluate_url(&url, ActionRisk::Passive),
                    PolicyDecision::Deny { .. }
                ),
                "{name} let {url} through"
            );
        }
    }
    // The dot segments kept are judged too: a server that does not resolve them is under /admin.
    for policy in [&exclude_admin, &prefix_admin] {
        assert!(!policy.url_in_scope("https://shop.test/admin/../public"));
    }
    Ok(())
}

#[test]
fn advanced_path_rules_answer_ordinary_paths_as_before() -> Result<(), policy::ScopeRuleError> {
    let policy = ScopePolicy::new(vec![], vec![], false).with_rules(vec![
        rule(ScopeRuleKind::Include, "/public")?,
        rule(ScopeRuleKind::Include, "/caf%C3%A9")?,
        rule(ScopeRuleKind::Exclude, "/public/private$")?,
    ]);
    for inside in [
        "https://shop.test/public",
        "https://shop.test/public/",
        "https://shop.test/public/a%20b?next=../admin",
        "https://shop.test/public/a b",
        "https://shop.test/public/private/",
        "https://shop.test/caf%C3%A9",
        "https://shop.test/café",
    ] {
        assert!(policy.url_in_scope(inside), "{inside}");
    }
    for outside in [
        "https://shop.test/",
        "https://shop.test/admin",
        "https://shop.test/public/private",
    ] {
        assert!(!policy.url_in_scope(outside), "{outside}");
    }
    Ok(())
}
