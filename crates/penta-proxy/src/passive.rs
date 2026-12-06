//! Live Passive Security Scanner & SSE Stream Extractor (OWASP ZAP / Burp Passive Scan parity).
//!
//! Runs zero-intrusiveness passive checks across captured and replayed HTTP traffic to flag
//! missing security headers, insecure cookies, permissive CORS, verbose banners, stack traces,
//! and exposed bearer/JWT tokens without issuing any extra network traffic.

use std::collections::BTreeMap;

use penta_core::{PassiveAlertRecord, SseEventRecord, WorkspaceStore};
use regex::Regex;

/// Run passive security checks against a single captured/replayed HTTP exchange and persist
/// deduplicated alerts into `WorkspaceStore`.
pub fn scan_and_persist_passive_alerts(
    store: &WorkspaceStore,
    traffic_id: i64,
    host: &str,
    path: &str,
    resp_headers: &BTreeMap<String, String>,
    resp_body_text: &str,
    timestamp_ms: i64,
) -> Vec<PassiveAlertRecord> {
    let mut alerts = scan_exchange_passively(
        Some(traffic_id),
        host,
        path,
        resp_headers,
        resp_body_text,
        timestamp_ms,
    );
    // Also evaluate any enabled user-defined declarative YAML audit templates
    if let Ok(templates) = store.list_audit_templates() {
        for rec in templates.into_iter().filter(|t| t.enabled) {
            if let Ok(parsed) = crate::templates::parse_yaml_template(&rec.yaml_text)
                && let Ok(eval) = crate::templates::evaluate_yaml_template(
                    &parsed,
                    200,
                    resp_headers,
                    resp_body_text,
                )
                && eval.matched
            {
                alerts.push(PassiveAlertRecord {
                    id: 0,
                    traffic_id: Some(traffic_id),
                    rule_id: format!("YAML-{}", eval.template_id),
                    severity: eval.severity,
                    title: eval.name,
                    host: host.to_string(),
                    path: path.to_string(),
                    evidence: eval.evidence,
                    promoted_finding_id: None,
                    created_at_ms: timestamp_ms,
                });
            }
        }
    }
    for a in &alerts {
        let _ = store.record_passive_alert(a);
    }
    alerts
}

/// Pure passive scanner returning findings for one HTTP response.
#[must_use]
pub fn scan_exchange_passively(
    traffic_id: Option<i64>,
    host: &str,
    path: &str,
    resp_headers: &BTreeMap<String, String>,
    resp_body_text: &str,
    timestamp_ms: i64,
) -> Vec<PassiveAlertRecord> {
    let mut out = Vec::new();
    let lower_headers: BTreeMap<String, String> = resp_headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect();

    let content_type = lower_headers
        .get("content-type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_html = content_type.contains("text/html");

    let push = |out: &mut Vec<PassiveAlertRecord>,
                rule_id: &str,
                severity: &str,
                title: &str,
                evidence: String| {
        out.push(PassiveAlertRecord {
            id: 0,
            traffic_id,
            rule_id: rule_id.to_string(),
            severity: severity.to_string(),
            title: title.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            evidence,
            promoted_finding_id: None,
            created_at_ms: timestamp_ms,
        });
    };

    // 1. Missing security headers
    if is_html && !lower_headers.contains_key("content-security-policy") {
        push(
            &mut out,
            "PASSIVE-HDR-CSP",
            "medium",
            "Missing Content-Security-Policy header",
            format!("HTML response at {path} omits Content-Security-Policy."),
        );
    }
    if !lower_headers.contains_key("x-content-type-options") {
        push(
            &mut out,
            "PASSIVE-HDR-XCTO",
            "low",
            "Missing X-Content-Type-Options: nosniff",
            format!("Response at {path} omits X-Content-Type-Options."),
        );
    }
    if is_html && !lower_headers.contains_key("x-frame-options") {
        push(
            &mut out,
            "PASSIVE-HDR-XFO",
            "low",
            "Missing X-Frame-Options clickjacking header",
            format!("HTML response at {path} omits X-Frame-Options."),
        );
    }

    // 2. Permissive CORS with credentials
    if let Some(acao) = lower_headers.get("access-control-allow-origin") {
        let acac = lower_headers
            .get("access-control-allow-credentials")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if acao.trim() == "*" && acac {
            push(
                &mut out,
                "PASSIVE-CORS-WILDCARD-CREDS",
                "high",
                "Permissive CORS wildcard with Access-Control-Allow-Credentials",
                "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true."
                    .to_string(),
            );
        } else if acao.trim() == "*" {
            push(
                &mut out,
                "PASSIVE-CORS-WILDCARD",
                "low",
                "Wildcard Access-Control-Allow-Origin header",
                format!("Access-Control-Allow-Origin: * on {path}."),
            );
        }
    }

    // 3. Insecure Set-Cookie flags
    if let Some(cookie) = lower_headers.get("set-cookie") {
        let lc = cookie.to_ascii_lowercase();
        let mut missing = Vec::new();
        if !lc.contains("httponly") {
            missing.push("HttpOnly");
        }
        if !lc.contains("samesite") {
            missing.push("SameSite");
        }
        if !lc.contains("secure") {
            missing.push("Secure");
        }
        if !missing.is_empty() {
            push(
                &mut out,
                "PASSIVE-COOKIE-FLAGS",
                "medium",
                "Cookie missing protective attributes",
                format!(
                    "Set-Cookie omits {}: {}",
                    missing.join(", "),
                    cookie.chars().take(120).collect::<String>()
                ),
            );
        }
    }

    // 4. Verbose server / framework disclosure
    for hdr in ["server", "x-powered-by"] {
        if let Some(val) = lower_headers.get(hdr)
            && val.chars().any(|c| c.is_ascii_digit())
        {
            push(
                &mut out,
                "PASSIVE-BANNER-VERSION",
                "low",
                "Verbose server technology version banner",
                format!("{hdr}: {val}"),
            );
        }
    }

    // 5. Stack traces / SQL error leakage in response body
    for (needle, label) in [
        ("Traceback (most recent call last)", "Python traceback"),
        ("SQLSTATE[", "SQL driver error"),
        ("NullPointerException", "Java stack trace"),
        ("panic at '", "Rust panic trace"),
    ] {
        if resp_body_text.contains(needle) {
            push(
                &mut out,
                "PASSIVE-ERR-STACKTRACE",
                "medium",
                &format!("Exposed {label} in HTTP response"),
                format!("Response body contains '{needle}'."),
            );
            break;
        }
    }

    // 6. Exposed JWT token in response body
    if let Ok(jwt_re) = Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
        && let Some(m) = jwt_re.find(resp_body_text)
    {
        let preview: String = m.as_str().chars().take(36).collect();
        push(
            &mut out,
            "PASSIVE-TOKEN-JWT",
            "info",
            "JWT token observed in response payload",
            format!("Observed JWT prefix: {preview}..."),
        );
    }

    // 7. Infisical-class 3-stage Secret & PII/DSPM passive leak detection (masked preview only)
    let secret_scanner = penta_protect::SecretScanner::new();
    let location = format!("{host}{path}");
    for hit in secret_scanner.scan_text(
        resp_body_text,
        penta_protect::ScanSurface::HttpProxyTraffic,
        &location,
        None,
        None,
    ) {
        if hit.detector_id == "SEC-JWT-TOKEN" {
            continue;
        }
        push(
            &mut out,
            &hit.detector_id,
            &hit.severity,
            &hit.title,
            format!(
                "Masked preview: {} (blake3:{}..)",
                hit.masked_preview,
                &hit.fingerprint_blake3[..12.min(hit.fingerprint_blake3.len())]
            ),
        );
    }

    out
}

/// Extract Server-Sent Events (`text/event-stream`) frames from a response body and persist them.
pub fn extract_and_persist_sse_events(
    store: &WorkspaceStore,
    traffic_id: i64,
    resp_headers: &BTreeMap<String, String>,
    resp_body_text: &str,
    timestamp_ms: i64,
) -> usize {
    let is_sse = resp_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && v.to_ascii_lowercase().contains("text/event-stream")
    });
    if !is_sse {
        return 0;
    }
    let events = parse_sse_events(Some(traffic_id), resp_body_text, timestamp_ms);
    let count = events.len();
    for ev in events {
        let _ = store.record_sse_event(&ev);
    }
    count
}

#[must_use]
pub fn parse_sse_events(
    traffic_id: Option<i64>,
    body: &str,
    timestamp_ms: i64,
) -> Vec<SseEventRecord> {
    let mut out = Vec::new();
    let mut cur_type = "message".to_string();
    let mut cur_id = String::new();
    let mut cur_data = Vec::new();

    let flush = |out: &mut Vec<SseEventRecord>,
                 cur_type: &mut String,
                 cur_id: &mut String,
                 cur_data: &mut Vec<String>| {
        if !cur_data.is_empty() {
            let joined = cur_data.join("\n");
            let preview: String = joined.chars().take(280).collect();
            out.push(SseEventRecord {
                id: 0,
                traffic_id,
                timestamp_ms,
                event_type: std::mem::replace(cur_type, "message".to_string()),
                event_id: std::mem::take(cur_id),
                data_preview: preview,
            });
            cur_data.clear();
        }
    };

    for line in body.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            flush(&mut out, &mut cur_type, &mut cur_id, &mut cur_data);
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("event:") {
            cur_type = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("id:") {
            cur_id = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("data:") {
            cur_data.push(v.trim().to_string());
        }
    }
    flush(&mut out, &mut cur_type, &mut cur_id, &mut cur_data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passive_scanner_detects_cors_cookie_headers_and_sse() {
        let mut headers = BTreeMap::new();
        headers.insert("Content-Type".to_string(), "text/html".to_string());
        headers.insert("Access-Control-Allow-Origin".to_string(), "*".to_string());
        headers.insert(
            "Access-Control-Allow-Credentials".to_string(),
            "true".to_string(),
        );
        headers.insert("Set-Cookie".to_string(), "session=abc123".to_string());
        headers.insert("Server".to_string(), "nginx/1.25.3".to_string());

        let alerts = scan_exchange_passively(
            Some(1),
            "lab.local",
            "/login",
            &headers,
            "Traceback (most recent call last): KeyError",
            1000,
        );
        let rules: Vec<&str> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
        assert!(rules.contains(&"PASSIVE-HDR-CSP"));
        assert!(rules.contains(&"PASSIVE-CORS-WILDCARD-CREDS"));
        assert!(rules.contains(&"PASSIVE-COOKIE-FLAGS"));
        assert!(rules.contains(&"PASSIVE-BANNER-VERSION"));
        assert!(rules.contains(&"PASSIVE-ERR-STACKTRACE"));

        let sse = parse_sse_events(
            Some(2),
            "event: token\nid: 9\ndata: {\"delta\":\"hello\"}\n\n",
            2000,
        );
        assert_eq!(sse.len(), 1);
        assert_eq!(sse[0].event_type, "token");
        assert_eq!(sse[0].event_id, "9");
    }
}
