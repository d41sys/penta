use domain::HeaderList;
use proxy::{
    AuditConfigError, PayloadRelocationRule, PayloadRelocationTarget, RelocatableRequest,
    apply_payload_relocation,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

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
