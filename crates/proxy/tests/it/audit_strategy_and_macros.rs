use domain::HeaderList;
use proxy::active::{InsertionKind, InsertionPoint};
use proxy::scan_report::UntestedReason;
use proxy::{
    AuditConfigError, AuditExecutionConfig, AuditRoute, AuditStrategy,
    FrequentInsertionPointTracker, MAX_AUDIT_CONSECUTIVE_TIMEOUTS_PER_HOST,
    MAX_AUDIT_FREQUENT_PARAM_OCCURRENCES, MAX_AUDIT_INSERTION_POINTS_PER_REQUEST,
    MAX_AUDIT_PAYLOADS_PER_POINT, MAX_TRACKED_KEYS, PayloadRelocationRule, PayloadRelocationTarget,
    RelocatableRequest, apply_payload_relocation,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn audit_strategy_configs_have_bounded_monotonic_defaults() {
    let fast = AuditExecutionConfig::for_strategy(AuditStrategy::Fast);
    let balanced = AuditExecutionConfig::for_strategy(AuditStrategy::Balanced);
    let thorough = AuditExecutionConfig::for_strategy(AuditStrategy::Thorough);

    assert_eq!(AuditExecutionConfig::default(), balanced);
    assert_eq!(fast.strategy, AuditStrategy::Fast);
    assert_eq!(balanced.strategy, AuditStrategy::Balanced);
    assert_eq!(thorough.strategy, AuditStrategy::Thorough);

    assert!(fast.max_insertion_points_per_request < balanced.max_insertion_points_per_request);
    assert!(balanced.max_insertion_points_per_request < thorough.max_insertion_points_per_request);
    assert!(fast.max_payloads_per_point < balanced.max_payloads_per_point);
    assert!(balanced.max_payloads_per_point < thorough.max_payloads_per_point);
    assert!(fast.max_consecutive_timeouts_per_host < balanced.max_consecutive_timeouts_per_host);
    assert!(
        balanced.max_consecutive_timeouts_per_host < thorough.max_consecutive_timeouts_per_host
    );
    assert!(fast.max_frequent_param_occurrences < balanced.max_frequent_param_occurrences);
    assert!(balanced.max_frequent_param_occurrences < thorough.max_frequent_param_occurrences);

    let unbounded = AuditExecutionConfig {
        strategy: AuditStrategy::Thorough,
        max_insertion_points_per_request: usize::MAX,
        max_payloads_per_point: usize::MAX,
        max_consecutive_timeouts_per_host: usize::MAX,
        max_frequent_param_occurrences: usize::MAX,
    };
    let clamped = unbounded.clamped();
    assert_eq!(
        clamped.max_insertion_points_per_request,
        MAX_AUDIT_INSERTION_POINTS_PER_REQUEST
    );
    assert_eq!(clamped.max_payloads_per_point, MAX_AUDIT_PAYLOADS_PER_POINT);
    assert_eq!(
        clamped.max_consecutive_timeouts_per_host,
        MAX_AUDIT_CONSECUTIVE_TIMEOUTS_PER_HOST
    );
    assert_eq!(
        clamped.max_frequent_param_occurrences,
        MAX_AUDIT_FREQUENT_PARAM_OCCURRENCES
    );

    let zeroed = AuditExecutionConfig {
        strategy: AuditStrategy::Fast,
        max_insertion_points_per_request: 0,
        max_payloads_per_point: 0,
        max_consecutive_timeouts_per_host: 0,
        max_frequent_param_occurrences: 0,
    }
    .clamped();
    assert_eq!(zeroed.max_insertion_points_per_request, 1);
    assert_eq!(zeroed.max_payloads_per_point, 1);
    assert_eq!(zeroed.max_consecutive_timeouts_per_host, 1);
    assert_eq!(zeroed.max_frequent_param_occurrences, 1);
}

fn point(kind: InsertionKind, name: &str) -> InsertionPoint {
    InsertionPoint {
        kind,
        name: name.to_string(),
        base_value: String::new(),
        position: 0,
    }
}

#[test]
fn the_tracker_counts_an_input_per_route_and_a_header_or_cookie_per_origin() -> TestResult {
    let route = |method: &str, url: &str| -> Result<AuditRoute, Box<dyn std::error::Error>> {
        Ok(AuditRoute::new(method, &url::Url::parse(url)?))
    };
    let mut tracker = FrequentInsertionPointTracker::new(2);
    let id = point(InsertionKind::Query, "id");
    let first = route("GET", "https://app.example.test/orders/1")?;
    let second = route("get", "https://app.example.test/orders/2")?;

    // Numbered paths are one route.
    assert_eq!(tracker.skip(&first, &id), None);
    assert_eq!(tracker.skip(&second, &id), None);
    assert_eq!(tracker.skip(&first, &id), Some(UntestedReason::Repeated));

    // Another method, path, kind, name or origin is another input.
    for (method, url, kind, name) in [
        (
            "POST",
            "https://app.example.test/orders/1",
            InsertionKind::Query,
            "id",
        ),
        (
            "GET",
            "https://app.example.test/users/1",
            InsertionKind::Query,
            "id",
        ),
        (
            "GET",
            "https://app.example.test/orders/1",
            InsertionKind::Form,
            "id",
        ),
        (
            "GET",
            "https://app.example.test/orders/1",
            InsertionKind::Query,
            "page",
        ),
        (
            "GET",
            "https://other.example.test/orders/1",
            InsertionKind::Query,
            "id",
        ),
    ] {
        assert_eq!(tracker.skip(&route(method, url)?, &point(kind, name)), None);
    }

    // A cookie or header is the same input on every route of an origin.
    let sid = point(InsertionKind::Cookie, "sid");
    for path in ["a", "b"] {
        let on = route("GET", &format!("https://app.example.test/{path}"))?;
        assert_eq!(tracker.skip(&on, &sid), None);
    }
    let third = route("POST", "https://app.example.test/c")?;
    assert_eq!(tracker.skip(&third, &sid), Some(UntestedReason::Repeated));

    // Anti-CSRF and analytics names are left out at once, whatever carries them.
    for (kind, name) in [
        (InsertionKind::Form, "csrf_token"),
        (InsertionKind::Query, "UTM_SOURCE"),
        (InsertionKind::Json, "/form/__RequestVerificationToken"),
        (InsertionKind::Cookie, "_ga"),
    ] {
        assert_eq!(
            tracker.skip(&third, &point(kind, name)),
            Some(UntestedReason::RarelyUseful),
            "{name}"
        );
    }

    // Past the keys it can hold, an input is tested rather than lost.
    let mut full = FrequentInsertionPointTracker::new(1);
    for idx in 0..MAX_TRACKED_KEYS {
        full.skip(&first, &point(InsertionKind::Query, &format!("p{idx}")));
    }
    for _ in 0..2 {
        assert_eq!(
            full.skip(&first, &point(InsertionKind::Query, "late")),
            None
        );
    }
    Ok(())
}

#[test]
fn payload_relocation_handles_query_form_json_header_and_blocks_crlf_and_hop_by_hop() -> TestResult
{
    let mut req = RelocatableRequest {
        method: "POST".to_string(),
        url: "https://target.example.test/search?keep=1&q=baseline".to_string(),
        headers: HeaderList::new(),
        body: Vec::new(),
    };

    // 1. QueryParam with special characters percent-encoded safely.
    let query_rule =
        PayloadRelocationRule::to(PayloadRelocationTarget::QueryParam("q".to_string()));
    apply_payload_relocation(&mut req, &query_rule, "' OR 1=1&admin=true#frag")?;
    assert!(req.url.contains("keep=1"));
    assert!(!req.url.contains("&admin=true"));
    assert!(req.url.contains("q=%27+OR+1%3D1%26admin%3Dtrue%23frag"));

    // 2. Relocate QueryParam("q") -> FormField("q").
    let form_rule = PayloadRelocationRule::relocate(
        PayloadRelocationTarget::QueryParam("q".to_string()),
        PayloadRelocationTarget::FormField("q".to_string()),
    );
    apply_payload_relocation(&mut req, &form_rule, "a=1&b=2")?;
    assert_eq!(req.url, "https://target.example.test/search?keep=1");
    assert_eq!(
        req.headers.get("Content-Type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(std::str::from_utf8(&req.body)?, "q=a%3D1%26b%3D2");

    // 3. Relocate FormField("q") -> JsonField("q") and add nested pointer field.
    req.body = b"q=old&page=2".to_vec();
    let json_rule = PayloadRelocationRule::relocate(
        PayloadRelocationTarget::FormField("q".to_string()),
        PayloadRelocationTarget::JsonField("q".to_string()),
    );
    apply_payload_relocation(&mut req, &json_rule, "<script>alert(1)</script>")?;
    assert_eq!(req.headers.get("Content-Type"), Some("application/json"));
    let parsed: serde_json::Value = serde_json::from_slice(&req.body)?;
    assert_eq!(parsed["q"], "<script>alert(1)</script>");
    assert_eq!(parsed["page"], "2");

    let nested_json_rule = PayloadRelocationRule::to(PayloadRelocationTarget::JsonField(
        "/filter/term".to_string(),
    ));
    apply_payload_relocation(&mut req, &nested_json_rule, "nested-val")?;
    let parsed_nested: serde_json::Value = serde_json::from_slice(&req.body)?;
    assert_eq!(parsed_nested["filter"]["term"], "nested-val");

    // 4. Custom header relocation (case-insensitive replacement).
    req.headers.push("x-audit-probe", "stale");
    let header_rule =
        PayloadRelocationRule::to(PayloadRelocationTarget::Header("X-Audit-Probe".to_string()));
    apply_payload_relocation(&mut req, &header_rule, "probe-123")?;
    assert_eq!(req.headers.get("X-Audit-Probe"), Some("probe-123"));
    assert_eq!(req.headers.get_all("x-audit-probe").count(), 1);

    // 5. Reject CR/LF/NUL payloads across all surfaces.
    for bad_payload in [
        "val\r\nX-Injected: 1",
        "val\nInjected",
        "val\rInjected",
        "val\0nul",
    ] {
        let err = apply_payload_relocation(&mut req, &header_rule, bad_payload);
        assert_eq!(err, Err(AuditConfigError::ForbiddenControlChars));
        let err_q = apply_payload_relocation(&mut req, &query_rule, bad_payload);
        assert_eq!(err_q, Err(AuditConfigError::ForbiddenControlChars));
    }

    // 6. Reject invalid RFC 9110 header names.
    for bad_name in ["", "Bad Header", "X-Test:Evil", "X-Test\r\nEvil", "X/Slash"] {
        let bad_rule =
            PayloadRelocationRule::to(PayloadRelocationTarget::Header(bad_name.to_string()));
        let err = apply_payload_relocation(&mut req, &bad_rule, "ok");
        assert!(
            matches!(err, Err(AuditConfigError::InvalidHeaderName(_))),
            "expected InvalidHeaderName for '{bad_name}', got {err:?}"
        );
    }

    // 7. Reject all hop-by-hop and framing headers (case-insensitive).
    for forbidden in [
        "host",
        "Host",
        "content-length",
        "Content-Length",
        "transfer-encoding",
        "Transfer-Encoding",
        "connection",
        "upgrade",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
    ] {
        let bad_rule =
            PayloadRelocationRule::to(PayloadRelocationTarget::Header(forbidden.to_string()));
        let err = apply_payload_relocation(&mut req, &bad_rule, "value");
        assert!(
            matches!(err, Err(AuditConfigError::ForbiddenHeader(_))),
            "expected ForbiddenHeader for '{forbidden}', got {err:?}"
        );
    }

    Ok(())
}
