//! SSRF-guarded async Outbound Alert Delivery Engine (ARTEX `notify/` parity).
//!
//! Dispatches severity-filtered payloads to Slack, Discord, Telegram, DingTalk, Feishu/Lark,
//! WeCom, and custom webhooks while enforcing `PinnedResolver` SSRF protection and recording
//! delivery status/latency/errors in SQLite `alert_deliveries`.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use penta_core::{
    AlertChannelConfig, AlertDeliveryRecord, AlertSnapshot, WorkspaceStore, render_alert_payload,
    should_dispatch_alert,
};
use penta_policy::{ActionRisk, PinnedResolver, ScopePolicy};
use url::Url;

/// Dispatch an `AlertSnapshot` to a single configured `AlertChannelConfig`, enforcing
/// dial-time SSRF protection and recording the delivery outcome in `WorkspaceStore`.
pub async fn dispatch_alert_channel(
    channel: &AlertChannelConfig,
    alert: &AlertSnapshot,
    allow_local_webhook: bool,
    store: &WorkspaceStore,
) -> AlertDeliveryRecord {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);
    let payload = render_alert_payload(channel.kind, alert);
    let payload_json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    let started = Instant::now();

    let result = send_pinned_webhook(&channel.endpoint_url, &payload, allow_local_webhook).await;
    let latency_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(0);

    let mut record = match result {
        Ok(status) if (200..300).contains(&status) => AlertDeliveryRecord {
            id: 0,
            channel_id: channel.id.clone(),
            channel_name: channel.name.clone(),
            timestamp_ms: ts,
            status: "sent".to_string(),
            http_status: Some(status),
            latency_ms,
            error_text: String::new(),
            payload_json,
        },
        Ok(status) => AlertDeliveryRecord {
            id: 0,
            channel_id: channel.id.clone(),
            channel_name: channel.name.clone(),
            timestamp_ms: ts,
            status: "failed".to_string(),
            http_status: Some(status),
            latency_ms,
            error_text: format!("Webhook returned HTTP {status}"),
            payload_json,
        },
        Err(err) => AlertDeliveryRecord {
            id: 0,
            channel_id: channel.id.clone(),
            channel_name: channel.name.clone(),
            timestamp_ms: ts,
            status: "failed".to_string(),
            http_status: None,
            latency_ms,
            error_text: err,
            payload_json,
        },
    };

    if let Ok(id) = store.record_alert_delivery(&record) {
        record.id = id;
    }
    record
}

/// Dispatch an alert to every enabled channel whose `min_severity` threshold is satisfied.
pub async fn dispatch_matching_alerts(
    channels: &[AlertChannelConfig],
    alert: &AlertSnapshot,
    allow_local_webhook: bool,
    store: &WorkspaceStore,
) -> Vec<AlertDeliveryRecord> {
    let mut records = Vec::new();
    for ch in channels {
        if should_dispatch_alert(ch, alert) {
            records.push(dispatch_alert_channel(ch, alert, allow_local_webhook, store).await);
        }
    }
    records
}

async fn send_pinned_webhook(
    endpoint_url: &str,
    payload: &serde_json::Value,
    allow_local: bool,
) -> Result<u16, String> {
    let parsed = Url::parse(endpoint_url.trim()).map_err(|e| format!("Invalid URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Only http/https alert webhooks are permitted".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Missing host in webhook URL".to_string())?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    let scope_entry = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };

    let policy = ScopePolicy::new(vec![scope_entry], vec![], allow_local);
    let resolver =
        PinnedResolver::from_system().map_err(|e| format!("DNS resolver init failed: {e}"))?;
    let pinned = resolver
        .resolve_and_pin(&policy, host, port, ActionRisk::Passive)
        .await
        .map_err(|e| format!("SSRF guard blocked webhook host: {e}"))?;

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(addr) = pinned.first().copied() {
        builder = builder.resolve(host, addr);
    }
    let client = builder
        .build()
        .map_err(|e| format!("HTTP client build failed: {e}"))?;
    let resp = client
        .post(parsed.as_str())
        .json(payload)
        .send()
        .await
        .map_err(|e| format!("Webhook delivery failed: {e}"))?;
    Ok(resp.status().as_u16())
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::AlertChannelKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn blocks_ssrf_and_delivers_and_logs_local_webhook()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let alert = AlertSnapshot {
            title: "Verified IDOR".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            asset: "lab.local".to_string(),
            summary: "Confirmed cross-tenant read.".to_string(),
        };

        // 1. Metadata SSRF blocked and logged
        let bad = AlertChannelConfig {
            id: "bad".to_string(),
            name: "Bad".to_string(),
            kind: AlertChannelKind::Webhook,
            endpoint_url: "http://169.254.169.254/hook".to_string(),
            min_severity: "low".to_string(),
            enabled: true,
        };
        let blocked = dispatch_alert_channel(&bad, &alert, false, &store).await;
        assert_eq!(blocked.status, "failed");
        assert!(blocked.error_text.contains("SSRF"));

        // 2. Local test webhook succeeds and logs HTTP 200
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        let good = AlertChannelConfig {
            id: "feishu-1".to_string(),
            name: "SecOps Feishu".to_string(),
            kind: AlertChannelKind::Feishu,
            endpoint_url: format!("http://{addr}/hook"),
            min_severity: "high".to_string(),
            enabled: true,
        };
        let sent = dispatch_alert_channel(&good, &alert, true, &store).await;
        assert_eq!(sent.status, "sent");
        assert_eq!(sent.http_status, Some(200));
        assert_eq!(store.list_alert_deliveries(10)?.len(), 2);
        Ok(())
    }
}
