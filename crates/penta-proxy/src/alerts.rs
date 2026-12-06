//! SSRF-guarded async Outbound Alert Delivery Engine (ARTEX `notify/` parity).
//!
//! Dispatches severity-filtered payloads to Slack, Discord, Telegram, DingTalk, Feishu/Lark,
//! WeCom, and custom webhooks while enforcing `PinnedResolver` SSRF protection and recording
//! delivery status/latency/errors in SQLite `alert_deliveries`.

use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use penta_core::{
    AlertChannelConfig, AlertDeliveryRecord, AlertSnapshot, WorkspaceStore, mask_alert_endpoint,
    render_alert_payload, should_dispatch_alert,
};
use penta_policy::{ActionRisk, PinnedResolver, ScopePolicy};
use url::Url;

const WEBHOOK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WEBHOOK_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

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

fn mask_webhook_endpoint(endpoint_url: &str) -> String {
    let trimmed = endpoint_url.trim();
    if let Ok(mut parsed) = Url::parse(trimmed) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
        }
        return mask_alert_endpoint(parsed.as_str());
    }
    mask_alert_endpoint(trimmed)
}

async fn send_pinned_webhook(
    endpoint_url: &str,
    payload: &serde_json::Value,
    allow_local: bool,
) -> Result<u16, String> {
    let masked_endpoint = mask_webhook_endpoint(endpoint_url);
    let parsed = Url::parse(endpoint_url.trim())
        .map_err(|e| format!("Invalid webhook URL ({masked_endpoint}): {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Only http/https alert webhooks are permitted".to_string());
    }
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| "Missing host in webhook URL".to_string())?;
    let bare_host = raw_host.trim_matches(['[', ']']);
    let is_ipv6 = bare_host.contains(':');
    let port = parsed.port_or_known_default().unwrap_or(443);

    let resolve_host = if is_ipv6 {
        format!("[{bare_host}]")
    } else {
        bare_host.to_string()
    };
    let scope_entry = if is_ipv6 {
        format!("[{bare_host}]:{port}")
    } else {
        match parsed.port() {
            Some(p) => format!("{bare_host}:{p}"),
            None => bare_host.to_string(),
        }
    };

    let policy = ScopePolicy::new(vec![scope_entry], vec![], allow_local);
    let resolver =
        PinnedResolver::from_system().map_err(|e| format!("DNS resolver init failed: {e}"))?;
    let pinned = resolver
        .resolve_and_pin(&policy, &resolve_host, port, ActionRisk::Passive)
        .await
        .map_err(|e| format!("SSRF guard blocked webhook host ({masked_endpoint}): {e}"))?;
    let addr = pinned
        .first()
        .copied()
        .ok_or_else(|| format!("SSRF guard returned no addresses for {masked_endpoint}"))?;

    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(WEBHOOK_CONNECT_TIMEOUT)
        .timeout(WEBHOOK_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    if bare_host.parse::<IpAddr>().is_err() {
        builder = builder.resolve(bare_host, addr);
    }
    let client = builder
        .build()
        .map_err(|e| format!("HTTP client build failed: {}", e.without_url()))?;
    let resp = client
        .post(parsed.as_str())
        .json(payload)
        .send()
        .await
        .map_err(|e| {
            format!(
                "Webhook delivery to {masked_endpoint} failed: {}",
                e.without_url()
            )
        })?;
    Ok(resp.status().as_u16())
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::AlertChannelKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_alert() -> AlertSnapshot {
        AlertSnapshot {
            title: "Verified IDOR".to_string(),
            severity: "high".to_string(),
            vuln_class: "CWE-639".to_string(),
            asset: "lab.local".to_string(),
            summary: "Confirmed cross-tenant read.".to_string(),
        }
    }

    #[tokio::test]
    async fn blocks_ssrf_and_delivers_and_logs_local_webhook()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let alert = sample_alert();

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

    #[tokio::test]
    async fn strips_secret_webhook_tokens_from_persisted_errors_and_rejects_redirects_and_schemes()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let alert = sample_alert();

        // 1. Disallowed scheme rejected
        let file_chan = AlertChannelConfig {
            id: "file-1".to_string(),
            name: "Bad Scheme".to_string(),
            kind: AlertChannelKind::Webhook,
            endpoint_url: "file:///etc/passwd".to_string(),
            min_severity: "low".to_string(),
            enabled: true,
        };
        let scheme_res = dispatch_alert_channel(&file_chan, &alert, true, &store).await;
        assert_eq!(scheme_res.status, "failed");
        assert!(scheme_res.error_text.contains("http/https"));

        // 2. HTTP 302 redirect is NOT followed
        let redir_listener = TcpListener::bind("127.0.0.1:0").await?;
        let redir_addr = redir_listener.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = redir_listener.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let redir_chan = AlertChannelConfig {
            id: "redir-1".to_string(),
            name: "Redirect Hook".to_string(),
            kind: AlertChannelKind::Webhook,
            endpoint_url: format!("http://{redir_addr}/services/T00/B00/SECRET_REDIR_TOK"),
            min_severity: "low".to_string(),
            enabled: true,
        };
        let redir_res = dispatch_alert_channel(&redir_chan, &alert, true, &store).await;
        assert_eq!(redir_res.status, "failed");
        assert_eq!(redir_res.http_status, Some(302));
        assert!(!redir_res.error_text.contains("SECRET_REDIR_TOK"));

        // 3. Connection error to closed port must NOT leak secret path/query/userinfo
        let closed_listener = TcpListener::bind("127.0.0.1:0").await?;
        let closed_addr = closed_listener.local_addr()?;
        drop(closed_listener);

        let secret_chan = AlertChannelConfig {
            id: "secret-1".to_string(),
            name: "Secret Hook".to_string(),
            kind: AlertChannelKind::Slack,
            endpoint_url: format!(
                "http://botuser:botpass@{closed_addr}/services/T11/B22/SUPER_SECRET_SLACK_TOKEN?token=QUERY_SECRET"
            ),
            min_severity: "low".to_string(),
            enabled: true,
        };
        let fail_res = dispatch_alert_channel(&secret_chan, &alert, true, &store).await;
        assert_eq!(fail_res.status, "failed");
        assert!(fail_res.error_text.contains("•••"));
        for leaked in ["SUPER_SECRET_SLACK_TOKEN", "QUERY_SECRET", "botpass"] {
            assert!(
                !fail_res.error_text.contains(leaked),
                "webhook secret '{leaked}' leaked in error_text: {}",
                fail_res.error_text
            );
        }
        let persisted = store.list_alert_deliveries(10)?;
        assert!(
            persisted
                .iter()
                .all(|d| !d.error_text.contains("SUPER_SECRET_SLACK_TOKEN")
                    && !d.error_text.contains("QUERY_SECRET")
                    && !d.error_text.contains("botpass"))
        );

        // 4. IPv6 loopback webhook formatting & delivery
        if let Ok(v6_listener) = TcpListener::bind("[::1]:0").await {
            let v6_addr = v6_listener.local_addr()?;
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = v6_listener.accept().await {
                    let mut buf = vec![0_u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                }
            });
            let v6_chan = AlertChannelConfig {
                id: "v6-1".to_string(),
                name: "IPv6 Hook".to_string(),
                kind: AlertChannelKind::Webhook,
                endpoint_url: format!("http://{v6_addr}/hook"),
                min_severity: "low".to_string(),
                enabled: true,
            };
            let v6_blocked = dispatch_alert_channel(&v6_chan, &alert, false, &store).await;
            assert_eq!(v6_blocked.status, "failed");
            assert!(v6_blocked.error_text.contains("SSRF"));

            let v6_sent = dispatch_alert_channel(&v6_chan, &alert, true, &store).await;
            assert_eq!(v6_sent.status, "sent");
            assert_eq!(v6_sent.http_status, Some(200));
        }

        Ok(())
    }
}
