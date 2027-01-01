//! Outbound alert channel definitions, severity filtering, secret masking, and payload
//! rendering for Slack, Discord, Telegram, DingTalk, Feishu/Lark, WeCom, and generic webhooks
//! inspired by ARTEX (`notify/`). Delivery and where channels are kept: `proxy::alerts`.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const DISCORD_MAX_CONTENT_CHARS: usize = 2_000;
const DISCORD_MAX_TITLE_CHARS: usize = 256;
const MAX_FIELD_VALUE_CHARS: usize = 1_024;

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

impl AlertChannelKind {
    pub const ALL: [Self; 7] = [
        Self::Slack,
        Self::Discord,
        Self::Telegram,
        Self::DingTalk,
        Self::Feishu,
        Self::WeCom,
        Self::Webhook,
    ];

    /// The product's own name, the same in every language.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Slack => "Slack",
            Self::Discord => "Discord",
            Self::Telegram => "Telegram",
            Self::DingTalk => "DingTalk",
            Self::Feishu => "Feishu",
            Self::WeCom => "WeCom",
            Self::Webhook => "Webhook",
        }
    }

    /// What the address of such a channel looks like.
    #[must_use]
    pub const fn address_example(self) -> &'static str {
        match self {
            Self::Slack => "https://hooks.slack.com/services/…",
            Self::Discord => "https://discord.com/api/webhooks/…",
            Self::Telegram => "https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>",
            Self::DingTalk => "https://oapi.dingtalk.com/robot/send?access_token=…",
            Self::Feishu => "https://open.feishu.cn/open-apis/bot/v2/hook/…",
            Self::WeCom => "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=…",
            Self::Webhook => "https://example.com/hook",
        }
    }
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

impl fmt::Debug for AlertChannelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_endpoint = mask_alert_endpoint(&self.endpoint_url);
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
    /// Return a safe, non-secret display target for UI tables and logs:
    /// `{scheme}://{host}[:{port}]/•••` so webhook tokens in Slack/Discord/Telegram
    /// paths and queries are never exposed.
    #[must_use]
    pub fn masked_target(&self) -> String {
        mask_alert_endpoint(&self.endpoint_url)
    }
}

fn default_true() -> bool {
    true
}

/// All an alert says of a finding. There is no field for its text, its proof or its traffic, so
/// none of those can leave in one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSnapshot {
    pub title: String,
    pub severity: String,
    pub vuln_class: String,
    /// The host; empty when none is known.
    pub asset: String,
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

/// The services' own hosts, which are the same for everybody.
const SERVICE_HOSTS: [&str; 9] = [
    "hooks.slack.com",
    "discord.com",
    "discordapp.com",
    "api.telegram.org",
    "oapi.dingtalk.com",
    "open.feishu.cn",
    "open.larksuite.com",
    "qyapi.weixin.qq.com",
    "localhost",
];

/// `host` without the part before its last two names: some services put the secret there
/// (`https://<secret>.hooks.example`).
fn mask_host(host: &str) -> String {
    if SERVICE_HOSTS.contains(&host) || host.starts_with('[') || host.parse::<IpAddr>().is_ok() {
        return host.to_string();
    }
    let mut names = host.trim_end_matches('.').rsplitn(3, '.');
    match (names.next(), names.next(), names.next()) {
        (Some(last), Some(own), Some(_)) => format!("•••.{own}.{last}"),
        _ => host.to_string(),
    }
}

/// Mask webhook URL credentials, subdomains, paths, query tokens, and fragments for safe display
/// in UI and event logs, emitting strictly `{scheme}://{host}[:{port}]/•••` or `"•••"`
/// if unparseable.
#[must_use]
pub fn mask_alert_endpoint(url: &str) -> String {
    let Some((scheme, host, port)) = parse_endpoint_origin(url) else {
        return "•••".to_string();
    };
    let host = mask_host(&host);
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

fn sanitize_slack_mrkdwn(input: &str) -> String {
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
            c => out.push(c),
        }
    }
    out
}

fn sanitize_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '#' | '>' | '<' | '~' | '!' | '|' => {
                out.push('\\');
                out.push(ch);
            }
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
    let mut line = format!("[Penta · {sev}] {title_clean}");
    if !vuln_clean.is_empty() {
        line.push_str(&format!(" ({vuln_clean})"));
    }
    if !asset_clean.is_empty() {
        line.push_str(&format!(" on {asset_clean}"));
    }
    let named = |name: &str, value: &str, quote: &str| {
        let value = non_empty_field_value(value, MAX_FIELD_VALUE_CHARS);
        format!("{name}: {quote}{}{quote}", sanitize_markdown(&value))
    };

    match kind {
        AlertChannelKind::Slack => {
            let slack_line = sanitize_slack_mrkdwn(&line);
            json!({
                "text": slack_line,
                "blocks": [
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": format!("*{slack_line}*")
                        }
                    }
                ]
            })
        }
        AlertChannelKind::Discord => json!({
            "content": truncate_chars(&sanitize_markdown(&line), DISCORD_MAX_CONTENT_CHARS),
            "embeds": [{
                "title": truncate_chars(&sanitize_markdown(&title_clean), DISCORD_MAX_TITLE_CHARS),
                "fields": [
                    { "name": "Severity", "value": non_empty_field_value(&sev, MAX_FIELD_VALUE_CHARS), "inline": true },
                    { "name": "Class", "value": non_empty_field_value(&sanitize_markdown(&vuln_clean), MAX_FIELD_VALUE_CHARS), "inline": true },
                    { "name": "Asset", "value": non_empty_field_value(&sanitize_markdown(&asset_clean), MAX_FIELD_VALUE_CHARS), "inline": true }
                ]
            }],
            // A title cannot ping a channel.
            "allowed_mentions": { "parse": [] }
        }),
        AlertChannelKind::Telegram => json!({
            "text": line,
            "disable_web_page_preview": true
        }),
        AlertChannelKind::DingTalk => json!({
            "msgtype": "markdown",
            "markdown": {
                "title": line,
                "text": format!(
                    "### {}\n\n- {}\n- {}\n- {}",
                    sanitize_markdown(&line),
                    named("**Severity**", &sev, ""),
                    named("**Class**", &vuln_clean, ""),
                    named("**Asset**", &asset_clean, ""),
                )
            }
        }),
        AlertChannelKind::Feishu => json!({
            "msg_type": "post",
            "content": {
                "post": {
                    "en_us": {
                        "title": line,
                        "content": [[{
                            "tag": "text",
                            "text": format!(
                                "{sev} · {} · {}",
                                non_empty_field_value(&vuln_clean, MAX_FIELD_VALUE_CHARS),
                                non_empty_field_value(&asset_clean, MAX_FIELD_VALUE_CHARS),
                            )
                        }]]
                    }
                }
            }
        }),
        AlertChannelKind::WeCom => json!({
            "msgtype": "markdown",
            "markdown": {
                "content": format!(
                    "**{}**\n> {}\n> {}\n> {}",
                    sanitize_markdown(&line),
                    named("Severity", &sev, "`"),
                    named("Class", &vuln_clean, "`"),
                    named("Asset", &asset_clean, "`"),
                )
            }
        }),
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
            "https://•••.example.com:8443/•••"
        );
        assert_eq!(
            mask_alert_endpoint("https://api.example.com?access_token=topsecret"),
            "https://•••.example.com/•••"
        );
        assert_eq!(
            mask_alert_endpoint("https://[::1]:8443/webhook?secret=1"),
            "https://[::1]:8443/•••"
        );
        assert_eq!(
            mask_alert_endpoint("https://hooks.example.com:443/secret"),
            "https://•••.example.com/•••"
        );
        assert_eq!(
            mask_alert_endpoint("https://s3cr3t.eu.relay.test/in"),
            "https://•••.relay.test/•••"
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
            title: format!(
                "<!channel> [phish](https://evil.test) ![track](https://evil.test/px)\n{}",
                "A".repeat(2_400)
            ),
            severity: "critical".to_string(),
            vuln_class: "CWE-79".to_string(),
            asset: "victim.example".to_string(),
        };

        let discord = render_alert_payload(AlertChannelKind::Discord, &hostile);
        let embed = &discord["embeds"][0];
        let title = embed["title"].as_str().ok_or("missing title")?;
        let content = discord["content"].as_str().ok_or("missing content")?;
        assert!(title.chars().count() <= DISCORD_MAX_TITLE_CHARS);
        assert!(content.chars().count() <= DISCORD_MAX_CONTENT_CHARS);
        assert!(
            !content.contains("[phish](") && !title.contains("[phish]("),
            "a title must not become a link in Discord"
        );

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
