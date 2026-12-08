//! Live Passive Security Scanner & SSE Stream Extractor (OWASP ZAP / Burp Passive Scan parity).
//!
//! Runs zero-intrusiveness passive checks across captured and replayed HTTP traffic to flag
//! missing/weak security headers, insecure cookies, permissive/reflected CORS, open redirects,
//! verbose banners, stack traces, and exposed bearer/JWT tokens without issuing extra traffic.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use penta_core::{PassiveAlertRecord, SseEventRecord, WorkspaceStore};
use regex::Regex;
use url::Url;

static JWT_REGEX: OnceLock<Option<Regex>> = OnceLock::new();
static SECRET_SCANNER: OnceLock<penta_protect::SecretScanner> = OnceLock::new();

fn jwt_regex() -> Option<&'static Regex> {
    JWT_REGEX
        .get_or_init(|| {
            Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}").ok()
        })
        .as_ref()
}

fn secret_scanner() -> &'static penta_protect::SecretScanner {
    SECRET_SCANNER.get_or_init(penta_protect::SecretScanner::new)
}

/// Optional HTTP exchange context enabling status-code, scheme, request-origin, and multi-cookie
/// fidelity in passive analysis.
#[derive(Debug, Clone, Default)]
pub struct PassiveScanContext<'a> {
    pub status_code: Option<u16>,
    pub request_origin: Option<&'a str>,
    pub is_https: bool,
    pub set_cookie_headers: &'a [String],
    pub timestamp_ms: i64,
}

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
    let ctx = PassiveScanContext {
        timestamp_ms,
        ..PassiveScanContext::default()
    };
    scan_and_persist_passive_alerts_with_context(
        store,
        traffic_id,
        host,
        path,
        resp_headers,
        resp_body_text,
        &ctx,
    )
}

/// Run context-aware passive security checks and declarative YAML audit templates against an
/// HTTP exchange, persisting deduplicated alerts into `WorkspaceStore`.
pub fn scan_and_persist_passive_alerts_with_context(
    store: &WorkspaceStore,
    traffic_id: i64,
    host: &str,
    path: &str,
    resp_headers: &BTreeMap<String, String>,
    resp_body_text: &str,
    ctx: &PassiveScanContext<'_>,
) -> Vec<PassiveAlertRecord> {
    let mut alerts = analyze_response_with_context(
        Some(traffic_id),
        host,
        path,
        resp_headers,
        resp_body_text,
        ctx,
    );
    let eval_status = ctx.status_code.unwrap_or(200);
    // Also evaluate any enabled user-defined declarative YAML audit templates
    if let Ok(templates) = store.list_audit_templates() {
        for rec in templates.into_iter().filter(|t| t.enabled) {
            if let Ok(parsed) = crate::templates::parse_yaml_template(&rec.yaml_text)
                && let Ok(eval) = crate::templates::evaluate_yaml_template(
                    &parsed,
                    eval_status,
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
                    created_at_ms: ctx.timestamp_ms,
                });
            }
        }
    }
    for a in &alerts {
        let _ = store.record_passive_alert(a);
    }
    alerts
}

/// Pure passive scanner returning findings for one HTTP response (backwards-compatible alias).
#[must_use]
pub fn scan_exchange_passively(
    traffic_id: Option<i64>,
    host: &str,
    path: &str,
    resp_headers: &BTreeMap<String, String>,
    resp_body_text: &str,
    timestamp_ms: i64,
) -> Vec<PassiveAlertRecord> {
    analyze_response(
        traffic_id,
        host,
        path,
        resp_headers,
        resp_body_text,
        timestamp_ms,
    )
}

/// Pure passive scanner returning findings for one HTTP response with default context.
#[must_use]
pub fn analyze_response(
    traffic_id: Option<i64>,
    host: &str,
    path: &str,
    resp_headers: &BTreeMap<String, String>,
    resp_body_text: &str,
    timestamp_ms: i64,
) -> Vec<PassiveAlertRecord> {
    let ctx = PassiveScanContext {
        timestamp_ms,
        ..PassiveScanContext::default()
    };
    analyze_response_with_context(traffic_id, host, path, resp_headers, resp_body_text, &ctx)
}

/// Pure context-aware passive scanner returning findings for one HTTP response.
#[must_use]
pub fn analyze_response_with_context(
    traffic_id: Option<i64>,
    host: &str,
    path: &str,
    resp_headers: &BTreeMap<String, String>,
    resp_body_text: &str,
    ctx: &PassiveScanContext<'_>,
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
    let is_json = content_type.contains("application/json") || content_type.contains("+json");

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
            created_at_ms: ctx.timestamp_ms,
        });
    };

    // 1. Security headers (CSP presence & strength, XCTO, XFO w/ frame-ancestors check, HSTS)
    let mut csp_has_frame_ancestors = false;
    if let Some(csp) = lower_headers.get("content-security-policy") {
        let (has_fa, weaknesses) = inspect_csp(csp);
        csp_has_frame_ancestors = has_fa;
        if !weaknesses.is_empty() {
            push(
                &mut out,
                "PASSIVE-HDR-CSP-WEAK",
                "medium",
                "Weak Content-Security-Policy directive",
                format!(
                    "CSP at {path} contains weak rules: {}",
                    weaknesses.join("; ")
                ),
            );
        }
    } else if is_html {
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

    if is_html && !lower_headers.contains_key("x-frame-options") && !csp_has_frame_ancestors {
        push(
            &mut out,
            "PASSIVE-HDR-XFO",
            "low",
            "Missing X-Frame-Options clickjacking header",
            format!("HTML response at {path} omits X-Frame-Options."),
        );
    }

    if ctx.is_https && !lower_headers.contains_key("strict-transport-security") {
        push(
            &mut out,
            "PASSIVE-HDR-HSTS",
            "low",
            "Missing Strict-Transport-Security (HSTS) header",
            format!("HTTPS response at {path} omits Strict-Transport-Security."),
        );
    }

    if is_html || is_json {
        match lower_headers.get("referrer-policy") {
            None => {
                push(
                    &mut out,
                    "PASSIVE-HDR-REFERRER-POLICY",
                    "low",
                    "Missing Referrer-Policy header",
                    format!("Response at {path} omits Referrer-Policy."),
                );
            }
            Some(rp) => {
                let effective = effective_referrer_policy(rp);
                if effective.is_none() || effective == Some("unsafe-url") {
                    push(
                        &mut out,
                        "PASSIVE-HDR-REFERRER-POLICY",
                        "low",
                        "Weak or unsafe Referrer-Policy header",
                        format!(
                            "Response at {path} sets unsafe Referrer-Policy: {}",
                            rp.trim()
                        ),
                    );
                }
            }
        }
    }

    // 2. Permissive / null / reflected CORS checks
    if let Some(acao) = lower_headers.get("access-control-allow-origin") {
        let acao_trimmed = acao.trim();
        let acac = lower_headers
            .get("access-control-allow-credentials")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if acao_trimmed == "*" && acac {
            push(
                &mut out,
                "PASSIVE-CORS-WILDCARD-CREDS",
                "high",
                "Permissive CORS wildcard with Access-Control-Allow-Credentials",
                "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true."
                    .to_string(),
            );
        } else if acao_trimmed == "*" {
            push(
                &mut out,
                "PASSIVE-CORS-WILDCARD",
                "low",
                "Wildcard Access-Control-Allow-Origin header",
                format!("Access-Control-Allow-Origin: * on {path}."),
            );
        } else if acao_trimmed.eq_ignore_ascii_case("null") && acac {
            push(
                &mut out,
                "PASSIVE-CORS-NULL-CREDS",
                "high",
                "Permissive CORS null origin with Access-Control-Allow-Credentials",
                "Access-Control-Allow-Origin: null combined with Access-Control-Allow-Credentials: true."
                    .to_string(),
            );
        } else if acac
            && let Some(req_origin) = ctx.request_origin.map(str::trim)
            && !req_origin.is_empty()
            && !req_origin.eq_ignore_ascii_case("null")
            && acao_trimmed.eq_ignore_ascii_case(req_origin)
            && is_cross_origin(req_origin, host)
        {
            push(
                &mut out,
                "PASSIVE-CORS-REFLECTED-ORIGIN",
                "high",
                "Reflected cross-origin Access-Control-Allow-Origin with credentials",
                format!(
                    "Reflected request Origin '{req_origin}' in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true."
                ),
            );
        }
    }

    // 3. Insecure Set-Cookie flags (evaluate every Set-Cookie header independently)
    let cookies = collect_set_cookies(resp_headers, ctx.set_cookie_headers);
    for cookie in cookies {
        let mut parts = cookie.split(';');
        let _name_val = parts.next();
        let mut has_httponly = false;
        let mut has_secure = false;
        let mut samesite_val: Option<&str> = None;

        for attr in parts {
            let trimmed = attr.trim();
            if trimmed.eq_ignore_ascii_case("httponly") {
                has_httponly = true;
            } else if trimmed.eq_ignore_ascii_case("secure") {
                has_secure = true;
            } else if let Some((k, v)) = trimmed.split_once('=')
                && k.trim().eq_ignore_ascii_case("samesite")
            {
                samesite_val = Some(v.trim());
            }
        }

        let preview: String = cookie.chars().take(120).collect();
        if samesite_val.is_some_and(|v| v.eq_ignore_ascii_case("none")) && !has_secure {
            push(
                &mut out,
                "PASSIVE-COOKIE-SAMESITE-NONE-INSECURE",
                "high",
                "Cookie sets SameSite=None without Secure attribute",
                format!("Set-Cookie specifies SameSite=None without Secure: {preview}"),
            );
        }

        let mut missing = Vec::new();
        if !has_httponly {
            missing.push("HttpOnly");
        }
        if samesite_val.is_none() {
            missing.push("SameSite");
        }
        if !has_secure {
            missing.push("Secure");
        }
        if !missing.is_empty() {
            push(
                &mut out,
                "PASSIVE-COOKIE-FLAGS",
                "medium",
                "Cookie missing protective attributes",
                format!("Set-Cookie omits {}: {preview}", missing.join(", ")),
            );
        }
    }

    // 4. Open Redirect detection (3xx + external Location differing from target host)
    if let Some(status) = ctx.status_code
        && (300..400).contains(&status)
        && let Some(location) = lower_headers.get("location")
        && is_external_redirect(location, host)
    {
        let preview: String = location.trim().chars().take(160).collect();
        push(
            &mut out,
            "PASSIVE-OPEN-REDIRECT",
            "medium",
            "Potential open redirect to external host",
            format!("HTTP {status} redirects to external Location: {preview}"),
        );
    }

    // 5. Verbose server / framework disclosure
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

    // 6. Stack traces / SQL error leakage in response body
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

    // 7. Exposed JWT tokens in response body, URL query string, and Location redirect header
    if let Some(re) = jwt_regex() {
        if let Some(m) = re.find(resp_body_text) {
            let preview: String = m.as_str().chars().take(36).collect();
            push(
                &mut out,
                "PASSIVE-TOKEN-JWT",
                "info",
                "JWT token observed in response payload",
                format!("Observed JWT prefix: {preview}..."),
            );
        }
        if let Some((_, query)) = path.split_once('?')
            && let Some(m) = re.find(query)
        {
            let preview: String = m.as_str().chars().take(36).collect();
            push(
                &mut out,
                "PASSIVE-TOKEN-JWT-URL",
                "high",
                "JWT token leaked in URL query string",
                format!("Observed JWT prefix in query string on {path}: {preview}..."),
            );
        }
        if let Some(location) = lower_headers.get("location")
            && let Some(m) = re.find(location)
        {
            let preview: String = m.as_str().chars().take(36).collect();
            push(
                &mut out,
                "PASSIVE-TOKEN-JWT-LOCATION",
                "high",
                "JWT token leaked in Location redirect header",
                format!("Observed JWT prefix in Location header: {preview}..."),
            );
        }
    }

    // 8. Known-vulnerable JavaScript libraries (script names, CDN paths, banners, script tags)
    for lib in crate::sca::detect_libraries(path, &content_type, resp_body_text) {
        let advisories = crate::sca::advisories_for(&lib.name, &lib.version);
        if advisories.is_empty() {
            continue;
        }
        let severity = if advisories.iter().any(|a| a.severity == "high") {
            "high"
        } else {
            "medium"
        };
        let details: Vec<String> = advisories
            .iter()
            .map(|a| format!("{} ({}; fixed in {})", a.id, a.summary, a.fixed))
            .collect();
        push(
            &mut out,
            &format!("PASSIVE-SCA-{}", lib.name.to_ascii_uppercase()),
            severity,
            &format!(
                "Vulnerable JavaScript library: {} {}",
                lib.name, lib.version
            ),
            format!(
                "{} {} detected from {} `{}`. Known issues: {}",
                lib.name,
                lib.version,
                lib.source,
                lib.evidence,
                details.join("; ")
            ),
        );
    }

    // 9. Infisical-class 3-stage Secret & PII/DSPM passive leak detection (cached singleton)
    let location = format!("{host}{path}");
    for hit in secret_scanner().scan_text(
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

fn collect_set_cookies<'a>(
    resp_headers: &'a BTreeMap<String, String>,
    explicit: &'a [String],
) -> Vec<&'a str> {
    if !explicit.is_empty() {
        return explicit
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
    }
    let mut cookies = Vec::new();
    for (k, v) in resp_headers {
        if k.eq_ignore_ascii_case("set-cookie") {
            for line in v.split('\n') {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    cookies.push(trimmed);
                }
            }
        }
    }
    cookies
}

fn effective_referrer_policy(raw: &str) -> Option<&'static str> {
    let mut chosen: Option<&'static str> = None;
    for token in raw.split(',') {
        let matched = match token.trim().to_ascii_lowercase().as_str() {
            "no-referrer" => Some("no-referrer"),
            "no-referrer-when-downgrade" => Some("no-referrer-when-downgrade"),
            "origin" => Some("origin"),
            "origin-when-cross-origin" => Some("origin-when-cross-origin"),
            "same-origin" => Some("same-origin"),
            "strict-origin" => Some("strict-origin"),
            "strict-origin-when-cross-origin" => Some("strict-origin-when-cross-origin"),
            "unsafe-url" => Some("unsafe-url"),
            _ => None,
        };
        if let Some(policy) = matched {
            chosen = Some(policy);
        }
    }
    chosen
}

fn inspect_csp(csp: &str) -> (bool, Vec<String>) {
    let mut has_frame_ancestors = false;
    let mut weaknesses = Vec::new();

    for directive in csp.split(';') {
        let mut tokens = directive.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        let lower_name = name.to_ascii_lowercase();
        if lower_name == "frame-ancestors" {
            has_frame_ancestors = true;
            continue;
        }

        let is_script_or_default = matches!(
            lower_name.as_str(),
            "default-src" | "script-src" | "script-src-elem" | "script-src-attr"
        );
        if !is_script_or_default {
            continue;
        }

        let mut bad_tokens = Vec::new();
        for tok in tokens {
            let lower_tok = tok.to_ascii_lowercase();
            let stripped = lower_tok.trim_matches('\'');
            if stripped == "unsafe-inline" {
                bad_tokens.push("'unsafe-inline'");
            } else if stripped == "unsafe-eval" {
                bad_tokens.push("'unsafe-eval'");
            } else if lower_tok == "*" {
                bad_tokens.push("*");
            }
        }
        if !bad_tokens.is_empty() {
            weaknesses.push(format!("{lower_name} allows {}", bad_tokens.join(", ")));
        }
    }

    (has_frame_ancestors, weaknesses)
}

fn normalize_host_only(raw_host: &str) -> String {
    let trimmed = raw_host.trim().trim_end_matches('.');
    if let Some(rest) = trimmed.strip_prefix('[') {
        let inner = rest.split(']').next().unwrap_or(rest);
        return inner.to_ascii_lowercase();
    }
    // Multiple colons indicate a bare IPv6 literal without brackets
    if trimmed.matches(':').count() > 1 {
        return trimmed.to_ascii_lowercase();
    }
    trimmed
        .split(':')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn is_cross_origin(origin: &str, target_host: &str) -> bool {
    let target_norm = normalize_host_only(target_host);
    if target_norm.is_empty() {
        return false;
    }
    match Url::parse(origin) {
        Ok(url) => url
            .host_str()
            .is_some_and(|h| normalize_host_only(h) != target_norm),
        Err(_) => normalize_host_only(origin) != target_norm,
    }
}

fn is_external_redirect(location: &str, target_host: &str) -> bool {
    let loc = location.trim();
    if loc.is_empty() {
        return false;
    }
    let parsed = if loc.starts_with("//") {
        Url::parse(&format!("https:{loc}")).ok()
    } else if loc.contains("://") {
        Url::parse(loc).ok()
    } else {
        None
    };
    let Some(url) = parsed else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let Some(dest_host) = url.host_str() else {
        return false;
    };
    let target_norm = normalize_host_only(target_host);
    !target_norm.is_empty() && normalize_host_only(dest_host) != target_norm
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
    fn vulnerable_js_libraries_raise_one_alert_each() {
        let html = BTreeMap::from([("Content-Type".to_string(), "text/html".to_string())]);
        let alerts = analyze_response(
            Some(1),
            "shop.test",
            "/",
            &html,
            r#"<script src="/js/jquery-1.8.3.min.js"></script><script src="/js/lodash-4.17.21.min.js"></script><script src="/npm/handlebars@4.0.11/h.js"></script>"#,
            0,
        );
        let sca: Vec<(&str, &str)> = alerts
            .iter()
            .filter(|a| a.rule_id.starts_with("PASSIVE-SCA-"))
            .map(|a| (a.rule_id.as_str(), a.severity.as_str()))
            .collect();
        assert_eq!(
            sca,
            [
                ("PASSIVE-SCA-JQUERY", "medium"),
                ("PASSIVE-SCA-HANDLEBARS", "high")
            ],
            "lodash 4.17.21 has no listed advisory"
        );
        let jq = alerts.iter().find(|a| a.rule_id == "PASSIVE-SCA-JQUERY");
        assert!(jq.is_some_and(
            |a| a.evidence.contains("CVE-2019-11358") && a.evidence.contains("fixed in 3.4.0")
        ));
    }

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

    #[test]
    fn evaluates_multi_set_cookie_independently_and_flags_samesite_none_without_secure() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "Set-Cookie".to_string(),
            "safe=1; HttpOnly; Secure; SameSite=Strict\ninsecure=2; HttpOnly; SameSite=None"
                .to_string(),
        );
        let alerts = analyze_response(Some(1), "app.local", "/", &headers, "", 1000);
        let rules: Vec<&str> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
        assert!(rules.contains(&"PASSIVE-COOKIE-SAMESITE-NONE-INSECURE"));
        assert!(rules.contains(&"PASSIVE-COOKIE-FLAGS"));
        // Only the second cookie should trigger cookie alerts
        let cookie_flag_alerts: Vec<_> = alerts
            .iter()
            .filter(|a| a.rule_id == "PASSIVE-COOKIE-FLAGS")
            .collect();
        assert_eq!(cookie_flag_alerts.len(), 1);
        assert!(cookie_flag_alerts[0].evidence.contains("insecure=2"));
    }

    #[test]
    fn detects_weak_csp_and_suppresses_xfo_when_frame_ancestors_present() {
        let mut headers = BTreeMap::new();
        headers.insert("Content-Type".to_string(), "text/html".to_string());
        headers.insert(
            "Content-Security-Policy".to_string(),
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' *; frame-ancestors 'none'"
                .to_string(),
        );
        headers.insert("X-Content-Type-Options".to_string(), "nosniff".to_string());

        let alerts = analyze_response(Some(1), "app.local", "/dash", &headers, "", 1000);
        let rules: Vec<&str> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
        assert!(rules.contains(&"PASSIVE-HDR-CSP-WEAK"));
        assert!(!rules.contains(&"PASSIVE-HDR-CSP"));
        assert!(!rules.contains(&"PASSIVE-HDR-XFO"));
    }

    #[test]
    fn detects_cors_null_and_reflected_origin_with_credentials() {
        let mut null_hdrs = BTreeMap::new();
        null_hdrs.insert(
            "Access-Control-Allow-Origin".to_string(),
            "null".to_string(),
        );
        null_hdrs.insert(
            "Access-Control-Allow-Credentials".to_string(),
            "true".to_string(),
        );
        let alerts = analyze_response(Some(1), "api.local:443", "/me", &null_hdrs, "", 1000);
        assert!(
            alerts
                .iter()
                .any(|a| a.rule_id == "PASSIVE-CORS-NULL-CREDS")
        );

        let mut reflected_hdrs = BTreeMap::new();
        reflected_hdrs.insert(
            "Access-Control-Allow-Origin".to_string(),
            "https://evil.example".to_string(),
        );
        reflected_hdrs.insert(
            "Access-Control-Allow-Credentials".to_string(),
            "true".to_string(),
        );
        let ctx = PassiveScanContext {
            status_code: Some(200),
            request_origin: Some("https://evil.example"),
            is_https: true,
            ..PassiveScanContext::default()
        };
        let alerts = analyze_response_with_context(
            Some(2),
            "api.local:443",
            "/me",
            &reflected_hdrs,
            "",
            &ctx,
        );
        assert!(
            alerts
                .iter()
                .any(|a| a.rule_id == "PASSIVE-CORS-REFLECTED-ORIGIN")
        );
        // HTTPS without Strict-Transport-Security must trigger HSTS finding
        assert!(alerts.iter().any(|a| a.rule_id == "PASSIVE-HDR-HSTS"));

        // Same-origin reflection should NOT trigger cross-origin reflection alert
        let mut same_origin_hdrs = BTreeMap::new();
        same_origin_hdrs.insert(
            "Access-Control-Allow-Origin".to_string(),
            "https://api.local".to_string(),
        );
        same_origin_hdrs.insert(
            "Access-Control-Allow-Credentials".to_string(),
            "true".to_string(),
        );
        same_origin_hdrs.insert(
            "Strict-Transport-Security".to_string(),
            "max-age=31536000".to_string(),
        );
        let same_ctx = PassiveScanContext {
            status_code: Some(200),
            request_origin: Some("https://api.local"),
            is_https: true,
            ..PassiveScanContext::default()
        };
        let same_alerts = analyze_response_with_context(
            Some(3),
            "api.local:443",
            "/me",
            &same_origin_hdrs,
            "",
            &same_ctx,
        );
        assert!(
            !same_alerts
                .iter()
                .any(|a| a.rule_id == "PASSIVE-CORS-REFLECTED-ORIGIN")
        );
        assert!(!same_alerts.iter().any(|a| a.rule_id == "PASSIVE-HDR-HSTS"));
    }

    #[test]
    fn detects_jwt_in_url_and_location_and_open_redirect_on_3xx() {
        let jwt = [
            "eyJ",
            "hbGciOiJI",
            "UzI1NiJ9.",
            "eyJ",
            "zdWIiOiJh",
            "ZG1pbiJ9.",
            "signature_",
            "abcdef1234",
        ]
        .concat();
        let mut headers = BTreeMap::new();
        headers.insert(
            "Location".to_string(),
            format!("https://attacker.example/callback#token={jwt}"),
        );
        let ctx = PassiveScanContext {
            status_code: Some(302),
            is_https: false,
            ..PassiveScanContext::default()
        };
        let alerts = analyze_response_with_context(
            Some(10),
            "app.local:8080",
            &format!("/oauth/next?jwt={jwt}"),
            &headers,
            "",
            &ctx,
        );
        let rules: Vec<&str> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
        assert!(rules.contains(&"PASSIVE-TOKEN-JWT-URL"));
        assert!(rules.contains(&"PASSIVE-TOKEN-JWT-LOCATION"));
        assert!(rules.contains(&"PASSIVE-OPEN-REDIRECT"));
        // HTTP (non-HTTPS) should NOT flag missing HSTS
        assert!(!rules.contains(&"PASSIVE-HDR-HSTS"));

        // Same-host redirect must NOT trigger open redirect
        let mut safe_redir = BTreeMap::new();
        safe_redir.insert(
            "Location".to_string(),
            "https://app.local/dashboard".to_string(),
        );
        let safe_alerts = analyze_response_with_context(
            Some(11),
            "app.local:443",
            "/login",
            &safe_redir,
            "",
            &ctx,
        );
        assert!(
            !safe_alerts
                .iter()
                .any(|a| a.rule_id == "PASSIVE-OPEN-REDIRECT")
        );

        // Non-3xx status with external Location must NOT trigger open redirect
        let ctx_200 = PassiveScanContext {
            status_code: Some(200),
            ..PassiveScanContext::default()
        };
        let non_3xx_alerts = analyze_response_with_context(
            Some(12),
            "app.local:8080",
            "/info",
            &headers,
            "",
            &ctx_200,
        );
        assert!(
            !non_3xx_alerts
                .iter()
                .any(|a| a.rule_id == "PASSIVE-OPEN-REDIRECT")
        );
    }

    #[test]
    fn yaml_audit_template_receives_real_status_code() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let yaml = "id: server-error-only\nname: HTTP 500 Internal Error\nseverity: medium\ncondition: and\nmatchers:\n  - type: status\n    status:\n      - 500\n";
        store.upsert_audit_template(&penta_core::AuditTemplateRecord {
            id: "server-error-only".to_string(),
            name: "HTTP 500".to_string(),
            severity: "medium".to_string(),
            enabled: true,
            yaml_text: yaml.to_string(),
            updated_at_ms: 1000,
        })?;

        let headers = BTreeMap::new();
        let ctx_500 = PassiveScanContext {
            status_code: Some(500),
            timestamp_ms: 1000,
            ..PassiveScanContext::default()
        };
        let alerts_500 = scan_and_persist_passive_alerts_with_context(
            &store,
            1,
            "lab.local",
            "/crash",
            &headers,
            "boom",
            &ctx_500,
        );
        assert!(
            alerts_500
                .iter()
                .any(|a| a.rule_id == "YAML-server-error-only")
        );

        let ctx_200 = PassiveScanContext {
            status_code: Some(200),
            timestamp_ms: 1001,
            ..PassiveScanContext::default()
        };
        let alerts_200 = scan_and_persist_passive_alerts_with_context(
            &store,
            2,
            "lab.local",
            "/ok",
            &headers,
            "ok",
            &ctx_200,
        );
        assert!(
            !alerts_200
                .iter()
                .any(|a| a.rule_id == "YAML-server-error-only")
        );
        Ok(())
    }
}
