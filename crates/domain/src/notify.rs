//! Outbound alert channel definitions, severity filtering, secret masking, and payload
//! rendering for Slack, Discord, Telegram, DingTalk, Feishu/Lark, WeCom, and generic webhooks
//! inspired by ARTEX (`notify/`).

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const DISCORD_MAX_CONTENT_CHARS: usize = 2_000;
const DISCORD_MAX_TITLE_CHARS: usize = 256;
const DISCORD_MAX_DESCRIPTION_CHARS: usize = 4_096;
const DISCORD_MAX_FIELD_VALUE_CHARS: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertChannelKind {
    Slack,
    Discord,
    Telegram,
    DingTalk,
    Feishu,
    WeCom,
    Webhook,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertChannelConfig {
    pub id: String,
    pub name: String,
    pub kind: AlertChannelKind,
    pub endpoint_url: String,
    #[serde(default)]
    pub min_severity: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Only alert on findings whose vulnerability class contains one of these keywords
    /// (case-insensitive substring; empty = every class). ARTEX `vulnclass_include`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vulnclass_include: Vec<String>,
    /// Never alert on findings whose class contains one of these keywords; wins over include.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vulnclass_exclude: Vec<String>,
}

/// Alias for [`AlertChannelConfig`].
pub type AlertChannel = AlertChannelConfig;

impl fmt::Debug for AlertChannelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_endpoint = mask_alert_endpoint_or_vault(&self.endpoint_url);
        f.debug_struct("AlertChannelConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("endpoint_url", &masked_endpoint)
            .field("min_severity", &self.min_severity)
            .field("enabled", &self.enabled)
            .field("vulnclass_include", &self.vulnclass_include)
            .field("vulnclass_exclude", &self.vulnclass_exclude)
            .finish()
    }
}

impl AlertChannelConfig {
    /// Return a safe, non-secret display target for UI tables and audit logs:
    /// `vault:<ref>` when `endpoint_url` holds a Vault secret handle, or
    /// `{scheme}://{host}[:{port}]/•••` so webhook tokens in Slack/Discord/Telegram
    /// paths and queries are never exposed.
    #[must_use]
    pub fn masked_target(&self) -> String {
        mask_alert_endpoint_or_vault(&self.endpoint_url)
    }

    /// Resolve the live webhook URL just-in-time at delivery time via `resolver`,
    /// resolving any `{{vault:...}}` / `vault://...` handle stored in `endpoint_url`,
    /// and rejecting empty or masked (`***` / `•••`) placeholders.
    pub fn resolve_webhook_url_with<F, E>(&self, resolver: F) -> Result<String, E>
    where
        F: FnOnce(&str) -> Result<String, E>,
        E: From<String>,
    {
        let trimmed = self.endpoint_url.trim();
        if trimmed.is_empty() {
            return Err(E::from("Alert webhook URL cannot be empty".to_string()));
        }
        if let Some(key) = extract_vault_secret_key(trimmed) {
            let resolved = resolver(key)?;
            return validate_resolved_webhook_url(&resolved).map_err(E::from);
        }
        if is_masked_webhook_placeholder(trimmed) {
            return Err(E::from(
                "Alert webhook URL is a masked placeholder; configure webhook_vault_ref or a live URL"
                    .to_string(),
            ));
        }
        validate_resolved_webhook_url(trimmed).map_err(E::from)
    }
}

/// Backward-compatible wrapper around [`AlertChannelConfig`] adding an optional
/// Vault secret handle (`webhook_vault_ref`) while keeping flat JSON wire format
/// and existing `AlertChannelConfig` struct literals 100% untouched.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertChannelSecretSpec {
    #[serde(flatten)]
    pub channel: AlertChannelConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_vault_ref: Option<String>,
}

impl fmt::Debug for AlertChannelSecretSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_vault_ref = self
            .webhook_vault_ref
            .as_deref()
            .map(sanitize_vault_ref_for_debug);
        f.debug_struct("AlertChannelSecretSpec")
            .field("channel", &self.channel)
            .field("webhook_vault_ref", &masked_vault_ref)
            .finish()
    }
}

impl AlertChannelSecretSpec {
    /// Return a safe, non-secret display target for UI tables and audit logs:
    /// `vault:<ref>` when `webhook_vault_ref` is set, otherwise delegates to
    /// [`AlertChannelConfig::masked_target`].
    #[must_use]
    pub fn masked_target(&self) -> String {
        if let Some(raw_ref) = self
            .webhook_vault_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return match normalize_vault_ref_field(raw_ref) {
                Some(key) => format!("vault:{key}"),
                None => "vault:•••".to_string(),
            };
        }
        self.channel.masked_target()
    }

    /// Resolve the live webhook URL just-in-time at delivery time via `resolver`,
    /// preferring `webhook_vault_ref` when present and falling back to
    /// [`AlertChannelConfig::resolve_webhook_url_with`].
    pub fn resolve_webhook_url_with<F, E>(&self, resolver: F) -> Result<String, E>
    where
        F: FnOnce(&str) -> Result<String, E>,
        E: From<String>,
    {
        if let Some(raw_ref) = self
            .webhook_vault_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some(key) = normalize_vault_ref_field(raw_ref) else {
                return Err(E::from(
                    "Invalid webhook_vault_ref handle format".to_string(),
                ));
            };
            let resolved = resolver(key)?;
            return validate_resolved_webhook_url(&resolved).map_err(E::from);
        }

        self.channel.resolve_webhook_url_with(resolver)
    }
}

/// Detect whether `value` is a Vault secret handle (`{{vault:<key>}}` or `vault://<key>`).
#[must_use]
pub fn is_vault_secret_ref(value: &str) -> bool {
    extract_vault_secret_key(value).is_some()
}

fn is_valid_vault_key(key: &str) -> bool {
    if key.is_empty() || key.starts_with('/') || key.ends_with('/') || key.contains("..") {
        return false;
    }
    key.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
}

fn extract_vault_secret_key(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if let Some(inner) = trimmed
        .strip_prefix("{{vault:")
        .and_then(|rest| rest.strip_suffix("}}"))
    {
        return is_valid_vault_key(inner).then_some(inner);
    }
    if let Some(inner) = trimmed.strip_prefix("vault://") {
        return is_valid_vault_key(inner).then_some(inner);
    }
    None
}

fn normalize_vault_ref_field(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if let Some(key) = extract_vault_secret_key(trimmed) {
        return Some(key);
    }
    if trimmed.contains("://") {
        return None;
    }
    is_valid_vault_key(trimmed).then_some(trimmed)
}

fn sanitize_vault_ref_for_debug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match normalize_vault_ref_field(trimmed) {
        Some(key) => format!("vault:{key}"),
        None => "vault:•••".to_string(),
    }
}

fn mask_alert_endpoint_or_vault(url: &str) -> String {
    if let Some(key) = extract_vault_secret_key(url) {
        return format!("vault:{key}");
    }
    mask_alert_endpoint(url)
}

fn is_masked_webhook_placeholder(raw: &str) -> bool {
    raw.contains("***")
        || raw.contains("•••")
        || raw
            .to_ascii_uppercase()
            .contains("%E2%80%A2%E2%80%A2%E2%80%A2")
}

fn validate_resolved_webhook_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Resolved alert webhook URL cannot be empty".to_string());
    }
    if is_masked_webhook_placeholder(trimmed) {
        return Err("Resolved alert webhook URL contains a masked placeholder".to_string());
    }
    if is_vault_secret_ref(trimmed) || trimmed.contains("{{vault:") {
        return Err(
            "Resolved alert webhook URL still contains an unresolved Vault handle".to_string(),
        );
    }
    let Some((scheme, _host, _port)) = parse_endpoint_origin(trimmed) else {
        return Err("Resolved alert webhook URL is malformed".to_string());
    };
    if !matches!(scheme.as_str(), "http" | "https") {
        return Err("Only http/https alert webhooks are permitted".to_string());
    }
    Ok(trimmed.to_string())
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSnapshot {
    pub title: String,
    pub severity: String,
    pub vuln_class: String,
    pub asset: String,
    pub summary: String,
}

fn parse_severity_rank(sev: &str) -> Option<u8> {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(4),
        "high" => Some(3),
        "medium" => Some(2),
        "low" => Some(1),
        "info" | "informational" => Some(0),
        _ => None,
    }
}

/// Rank severities so channels can drop alerts below their configured `min_severity`.
#[must_use]
pub fn severity_rank(sev: &str) -> u8 {
    parse_severity_rank(sev).unwrap_or(0)
}

/// Check whether an alert meets a channel's `enabled` flag, `min_severity` threshold and
/// vulnerability-class keywords (exclude first, then include; ARTEX `notify.Match`).
///
/// Fails closed (returns `false`) if either `channel.min_severity` or `alert.severity` is
/// unrecognized or empty.
#[must_use]
pub fn should_dispatch_alert(channel: &AlertChannelConfig, alert: &AlertSnapshot) -> bool {
    if !channel.enabled {
        return false;
    }
    let (Some(alert_rank), Some(min_rank)) = (
        parse_severity_rank(&alert.severity),
        parse_severity_rank(&channel.min_severity),
    ) else {
        return false;
    };
    if alert_rank < min_rank {
        return false;
    }
    if contains_any_keyword(&alert.vuln_class, &channel.vulnclass_exclude) {
        return false;
    }
    let has_include = channel
        .vulnclass_include
        .iter()
        .any(|k| !k.trim().is_empty());
    !has_include || contains_any_keyword(&alert.vuln_class, &channel.vulnclass_include)
}

fn contains_any_keyword(text: &str, keywords: &[String]) -> bool {
    let lower = text.to_lowercase();
    keywords
        .iter()
        .map(|k| k.trim().to_lowercase())
        .any(|k| !k.is_empty() && lower.contains(&k))
}

/// Mask webhook URL credentials, paths, query tokens, and fragments for safe display
/// in UI and event logs, emitting strictly `{scheme}://{host}[:{port}]/•••` or `"•••"`
/// if unparseable.
#[must_use]
pub fn mask_alert_endpoint(url: &str) -> String {
    let Some((scheme, host, port)) = parse_endpoint_origin(url) else {
        return "•••".to_string();
    };
    let is_default_port = matches!(
        (scheme.as_str(), port),
        ("http", Some(80)) | ("https", Some(443))
    );
    match port {
        Some(p) if !is_default_port => format!("{scheme}://{host}:{p}/•••"),
        _ => format!("{scheme}://{host}/•••"),
    }
}

fn parse_endpoint_origin(raw: &str) -> Option<(String, String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    if !is_valid_scheme(scheme_raw) {
        return None;
    }
    let scheme = scheme_raw.to_ascii_lowercase();

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    // Strip any `user[:pass]@` userinfo (take after the final `@` so `@` in passwords never leaks).
    let host_port = match authority.rsplit_once('@') {
        Some((_userinfo, hp)) => hp,
        None => authority,
    };
    if host_port.is_empty() {
        return None;
    }

    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let (ipv6_body, remainder) = after_open.split_once(']')?;
        if ipv6_body.is_empty()
            || !ipv6_body
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let port = if remainder.is_empty() {
            None
        } else {
            let port_str = remainder.strip_prefix(':')?;
            let p = port_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        };
        (format!("[{}]", ipv6_body.to_ascii_lowercase()), port)
    } else if let Some((h, port_str)) = host_port.split_once(':') {
        if port_str.contains(':') || h.is_empty() {
            return None;
        }
        let p = port_str.parse::<u16>().ok()?;
        if p == 0 {
            return None;
        }
        (validate_reg_name(h)?, Some(p))
    } else {
        (validate_reg_name(host_port)?, None)
    };

    Some((scheme, host, port))
}

fn is_valid_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn validate_reg_name(host: &str) -> Option<String> {
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    if max_chars <= 1 {
        return input.chars().take(max_chars).collect();
    }
    let mut out: String = input.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn sanitize_single_line(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn sanitize_slack_mrkdwn(input: &str, single_line: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '`' | '*' | '_' | '~' => {
                out.push('\\');
                out.push(ch);
            }
            '\r' | '\n' if single_line => out.push(' '),
            '\r' => {}
            c if c.is_control() && c != '\n' => {}
            c => out.push(c),
        }
    }
    out
}

fn sanitize_markdown(input: &str, single_line: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '#' | '>' | '<' | '~' | '!' | '|' => {
                out.push('\\');
                out.push(ch);
            }
            '\r' | '\n' if single_line => out.push(' '),
            '\r' => {}
            c if c.is_control() && c != '\n' => {}
            c => out.push(c),
        }
    }
    out
}

fn non_empty_field_value(value: &str, max_chars: usize) -> String {
    let truncated = truncate_chars(value.trim(), max_chars);
    if truncated.is_empty() {
        "-".to_string()
    } else {
        truncated
    }
}

/// Render a channel-specific JSON payload from an immutable `AlertSnapshot`.
#[must_use]
pub fn render_alert_payload(kind: AlertChannelKind, alert: &AlertSnapshot) -> Value {
    let sev = sanitize_single_line(&alert.severity).to_ascii_uppercase();
    let title_clean = sanitize_single_line(&alert.title);
    let vuln_clean = sanitize_single_line(&alert.vuln_class);
    let asset_clean = sanitize_single_line(&alert.asset);
    let line = format!("[Penta · {sev}] {title_clean} ({vuln_clean}) on {asset_clean}");

    match kind {
        AlertChannelKind::Slack => {
            let slack_line = sanitize_slack_mrkdwn(&line, true);
            let slack_summary = sanitize_slack_mrkdwn(&alert.summary, false);
            json!({
                "text": slack_line,
                "blocks": [
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": format!("*{slack_line}*\n{slack_summary}")
                        }
                    }
                ]
            })
        }
        AlertChannelKind::Discord => json!({
            "content": truncate_chars(&line, DISCORD_MAX_CONTENT_CHARS),
            "embeds": [{
                "title": truncate_chars(&title_clean, DISCORD_MAX_TITLE_CHARS),
                "description": truncate_chars(&alert.summary, DISCORD_MAX_DESCRIPTION_CHARS),
                "fields": [
                    { "name": "Severity", "value": non_empty_field_value(&sev, DISCORD_MAX_FIELD_VALUE_CHARS), "inline": true },
                    { "name": "Class", "value": non_empty_field_value(&vuln_clean, DISCORD_MAX_FIELD_VALUE_CHARS), "inline": true },
                    { "name": "Asset", "value": non_empty_field_value(&asset_clean, DISCORD_MAX_FIELD_VALUE_CHARS), "inline": true }
                ]
            }]
        }),
        AlertChannelKind::Telegram => json!({
            "text": format!("{line}\n\n{}", alert.summary),
            "disable_web_page_preview": true
        }),
        AlertChannelKind::DingTalk => {
            let md_line = sanitize_markdown(&line, true);
            let md_sev = sanitize_markdown(&sev, true);
            let md_class = sanitize_markdown(&vuln_clean, true);
            let md_asset = sanitize_markdown(&asset_clean, true);
            let md_summary = sanitize_markdown(&alert.summary, false);
            json!({
                "msgtype": "markdown",
                "markdown": {
                    "title": line,
                    "text": format!("### {md_line}\n\n- **Severity:** {md_sev}\n- **Class:** {md_class}\n- **Asset:** {md_asset}\n\n{md_summary}")
                }
            })
        }
        AlertChannelKind::Feishu => json!({
            "msg_type": "post",
            "content": {
                "post": {
                    "en_us": {
                        "title": line,
                        "content": [[
                            { "tag": "text", "text": format!("[{sev}] {vuln_clean} on {asset_clean} — {}", alert.summary) }
                        ]]
                    }
                }
            }
        }),
        AlertChannelKind::WeCom => {
            let md_line = sanitize_markdown(&line, true);
            let md_sev = sanitize_markdown(&sev, true);
            let md_class = sanitize_markdown(&vuln_clean, true);
            let md_asset = sanitize_markdown(&asset_clean, true);
            let md_summary = sanitize_markdown(&alert.summary, false);
            json!({
                "msgtype": "markdown",
                "markdown": {
                    "content": format!("**{md_line}**\n> Severity: `{md_sev}`\n> Class: `{md_class}`\n> Asset: `{md_asset}`\n\n{md_summary}")
                }
            })
        }
        AlertChannelKind::Webhook => json!({
            "source": "penta",
            "event": "finding_alert",
            "finding": alert
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_alert() -> AlertSnapshot {
        AlertSnapshot {
            title: "IDOR on /api/invoices".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            asset: "api.lab.local".to_string(),
            summary: "Cross-user invoice read confirmed.".to_string(),
        }
    }

    #[test]
    fn vuln_class_exclude_wins_over_include_case_insensitively() {
        let ch = AlertChannelConfig {
            id: "ch-1".to_string(),
            name: "Web only".to_string(),
            kind: AlertChannelKind::Slack,
            endpoint_url: "https://hooks.slack.com/services/T/B/X".to_string(),
            min_severity: "low".to_string(),
            enabled: true,
            vulnclass_include: vec!["cwe-639".to_string(), " xss ".to_string()],
            vulnclass_exclude: vec!["DOM".to_string()],
        };
        let alert = |class: &str| AlertSnapshot {
            vuln_class: class.to_string(),
            ..sample_alert()
        };
        assert!(should_dispatch_alert(&ch, &alert("CWE-639 IDOR")));
        assert!(should_dispatch_alert(&ch, &alert("Reflected XSS")));
        assert!(!should_dispatch_alert(&ch, &alert("DOM XSS")));
        assert!(!should_dispatch_alert(&ch, &alert("SQL injection")));

        // Blank keywords mean "no filter", never "match nothing".
        let open = AlertChannelConfig {
            vulnclass_include: vec!["  ".to_string()],
            vulnclass_exclude: Vec::new(),
            ..ch
        };
        assert!(should_dispatch_alert(&open, &alert("SQL injection")));
    }

    #[test]
    fn filters_by_severity_and_fails_closed_on_unknown_min_severity() {
        let ch = AlertChannelConfig {
            id: "ch-1".to_string(),
            name: "SecOps Slack".to_string(),
            kind: AlertChannelKind::Slack,
            endpoint_url: "https://hooks.slack.com/services/T000/B000/SECRETTOKEN".to_string(),
            min_severity: "high".to_string(),
            enabled: true,
            vulnclass_include: Vec::new(),
            vulnclass_exclude: Vec::new(),
        };
        let high = sample_alert();
        let low = AlertSnapshot {
            severity: "low".to_string(),
            ..high.clone()
        };

        assert!(should_dispatch_alert(&ch, &high));
        assert!(!should_dispatch_alert(&ch, &low));

        // Unknown or empty min_severity must fail closed (never coerce to rank 0)
        for bad_min in ["", "bogus", "hihg", "all"] {
            let bad_ch = AlertChannelConfig {
                min_severity: bad_min.to_string(),
                ..ch.clone()
            };
            assert!(
                !should_dispatch_alert(&bad_ch, &high),
                "expected fail-closed for min_severity={bad_min:?}"
            );
        }

        // Unknown alert severity also fails closed
        let unknown_alert = AlertSnapshot {
            severity: "mystery".to_string(),
            ..high
        };
        assert!(!should_dispatch_alert(&ch, &unknown_alert));
    }

    #[test]
    fn masks_credentials_query_tokens_fragments_and_unparseable_urls() {
        assert_eq!(
            mask_alert_endpoint("https://hooks.slack.com/services/T000/B000/SECRETTOKEN"),
            "https://hooks.slack.com/•••"
        );
        assert_eq!(
            mask_alert_endpoint("https://user:s3cr3t@hooks.example.com:8443/v1?token=abc#frag"),
            "https://hooks.example.com:8443/•••"
        );
        assert_eq!(
            mask_alert_endpoint("https://api.example.com?access_token=topsecret"),
            "https://api.example.com/•••"
        );
        assert_eq!(
            mask_alert_endpoint("https://[::1]:8443/webhook?secret=1"),
            "https://[::1]:8443/•••"
        );
        assert_eq!(
            mask_alert_endpoint("https://hooks.example.com:443/secret"),
            "https://hooks.example.com/•••"
        );
        // Unparseable / hostile inputs must never leak credentials
        assert_eq!(mask_alert_endpoint("not-a-url-secret"), "•••");
        assert_eq!(mask_alert_endpoint("https://user:pass@"), "•••");
        assert_eq!(
            mask_alert_endpoint("https://evil.com\\@good.com/secret"),
            "•••"
        );
    }

    #[test]
    fn caps_discord_embed_lengths_and_sanitizes_markdown_injection()
    -> Result<(), Box<dyn std::error::Error>> {
        let hostile = AlertSnapshot {
            title: "A".repeat(400),
            severity: "critical".to_string(),
            vuln_class: "CWE-79".to_string(),
            asset: "victim.example".to_string(),
            summary: format!(
                "{}\n<!channel> [phish](https://evil.test) ![track](https://evil.test/px)",
                "B".repeat(5_000)
            ),
        };

        let discord = render_alert_payload(AlertChannelKind::Discord, &hostile);
        let embed = &discord["embeds"][0];
        let title = embed["title"].as_str().ok_or("missing title")?;
        let description = embed["description"].as_str().ok_or("missing description")?;
        let content = discord["content"].as_str().ok_or("missing content")?;
        assert!(title.chars().count() <= DISCORD_MAX_TITLE_CHARS);
        assert!(description.chars().count() <= DISCORD_MAX_DESCRIPTION_CHARS);
        assert!(content.chars().count() <= DISCORD_MAX_CONTENT_CHARS);

        let slack = render_alert_payload(AlertChannelKind::Slack, &hostile);
        let slack_text = slack["blocks"][0]["text"]["text"]
            .as_str()
            .ok_or("missing slack text")?;
        assert!(
            !slack_text.contains("<!channel>"),
            "Slack mention injection must be escaped"
        );
        assert!(slack_text.contains("&lt;!channel&gt;"));

        let ding = render_alert_payload(AlertChannelKind::DingTalk, &hostile);
        let ding_text = ding["markdown"]["text"]
            .as_str()
            .ok_or("missing ding text")?;
        assert!(
            !ding_text.contains("[phish](https://evil.test)"),
            "DingTalk markdown link injection must be escaped"
        );

        let wecom = render_alert_payload(AlertChannelKind::WeCom, &hostile);
        let wecom_text = wecom["markdown"]["content"]
            .as_str()
            .ok_or("missing wecom content")?;
        assert!(
            !wecom_text.contains("![track](https://evil.test/px)"),
            "WeCom markdown image injection must be escaped"
        );
        Ok(())
    }
}
