//! Outbound alert channel definitions, severity filtering, secret masking, and payload
//! rendering for Slack, Discord, Telegram, DingTalk, Feishu/Lark, WeCom, and generic webhooks
//! inspired by ARTEX (`notify/`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertChannelConfig {
    pub id: String,
    pub name: String,
    pub kind: AlertChannelKind,
    pub endpoint_url: String,
    #[serde(default)]
    pub min_severity: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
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

/// Rank severities so channels can drop alerts below their configured `min_severity`.
#[must_use]
pub fn severity_rank(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Check whether an alert meets a channel's `enabled` flag and `min_severity` threshold.
#[must_use]
pub fn should_dispatch_alert(channel: &AlertChannelConfig, alert: &AlertSnapshot) -> bool {
    channel.enabled && severity_rank(&alert.severity) >= severity_rank(&channel.min_severity)
}

/// Mask webhook URL tokens for safe display in UI and event logs.
#[must_use]
pub fn mask_alert_endpoint(url: &str) -> String {
    if let Some((prefix, rest)) = url.split_once("://")
        && let Some((host, _path)) = rest.split_once('/')
    {
        return format!("{prefix}://{host}/•••");
    }
    "•••".to_string()
}

/// Render a channel-specific JSON payload from an immutable `AlertSnapshot`.
#[must_use]
pub fn render_alert_payload(kind: AlertChannelKind, alert: &AlertSnapshot) -> Value {
    let sev = alert.severity.to_ascii_uppercase();
    let line = format!(
        "[Penta · {sev}] {} ({}) on {}",
        alert.title, alert.vuln_class, alert.asset
    );
    match kind {
        AlertChannelKind::Slack => json!({
            "text": line,
            "blocks": [
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": format!("*{line}*\n{}", alert.summary)
                    }
                }
            ]
        }),
        AlertChannelKind::Discord => json!({
            "content": line,
            "embeds": [{
                "title": alert.title,
                "description": alert.summary,
                "fields": [
                    { "name": "Severity", "value": sev, "inline": true },
                    { "name": "Class", "value": alert.vuln_class, "inline": true },
                    { "name": "Asset", "value": alert.asset, "inline": true }
                ]
            }]
        }),
        AlertChannelKind::Telegram => json!({
            "text": format!("{line}\n\n{}", alert.summary),
            "disable_web_page_preview": true
        }),
        AlertChannelKind::DingTalk => json!({
            "msgtype": "markdown",
            "markdown": {
                "title": line,
                "text": format!("### {line}\n\n- **Severity:** {sev}\n- **Class:** {}\n- **Asset:** {}\n\n{}", alert.vuln_class, alert.asset, alert.summary)
            }
        }),
        AlertChannelKind::Feishu => json!({
            "msg_type": "post",
            "content": {
                "post": {
                    "en_us": {
                        "title": line,
                        "content": [[
                            { "tag": "text", "text": format!("[{sev}] {} on {} — {}", alert.vuln_class, alert.asset, alert.summary) }
                        ]]
                    }
                }
            }
        }),
        AlertChannelKind::WeCom => json!({
            "msgtype": "markdown",
            "markdown": {
                "content": format!("**{line}**\n> Severity: `{sev}`\n> Class: `{}`\n> Asset: `{}`\n\n{}", alert.vuln_class, alert.asset, alert.summary)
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

    #[test]
    fn filters_by_severity_masks_urls_and_renders_provider_payloads() {
        let ch = AlertChannelConfig {
            id: "ch-1".to_string(),
            name: "SecOps Slack".to_string(),
            kind: AlertChannelKind::Slack,
            endpoint_url: "https://hooks.slack.com/services/T000/B000/SECRETTOKEN".to_string(),
            min_severity: "high".to_string(),
            enabled: true,
        };
        let high = AlertSnapshot {
            title: "IDOR on /api/invoices".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            asset: "api.lab.local".to_string(),
            summary: "Cross-user invoice read confirmed.".to_string(),
        };
        let low = AlertSnapshot {
            severity: "low".to_string(),
            ..high.clone()
        };

        assert!(should_dispatch_alert(&ch, &high));
        assert!(!should_dispatch_alert(&ch, &low));
        assert_eq!(
            mask_alert_endpoint(&ch.endpoint_url),
            "https://hooks.slack.com/•••"
        );

        let payload = render_alert_payload(AlertChannelKind::Discord, &high);
        assert!(payload["embeds"][0]["title"].as_str().is_some());
    }
}
