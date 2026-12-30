//! DNS callback catcher: an authoritative UDP responder for one zone. Every query for a name
//! inside the zone is stored as an [`OastCallbackRecord`] (label `dns`, method `DNS <type>`,
//! path = the queried name, token = the label just left of the zone), so payloads like `<identifier>.<zone>`
//! reveal a lookup even when the target cannot make outbound HTTP requests.
//!
//! To receive lookups from the internet, delegate the zone (an `NS` record) to a host running
//! this catcher on UDP port 53.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use domain::{Actor, EventBus, EventKind, OastCallbackRecord, WorkspaceStore};
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

use crate::listener_task::ListenerTask;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const RCODE_REFUSED: u8 = 5;
const RCODE_FORMERR: u8 = 1;

#[derive(Debug)]
pub struct RunningDnsCatcher {
    pub listen_addr: SocketAddr,
    pub zone: String,
    pub hits_total: Arc<AtomicU64>,
    listening: ListenerTask,
}

impl RunningDnsCatcher {
    /// Stop listening and wait until the socket is closed, so its port can be bound again.
    pub async fn shutdown(&mut self) {
        self.listening.stop().await;
    }
}

/// Lower-case zone without leading/trailing dots; `Err` when it is not a valid DNS name.
pub fn normalize_dns_zone(zone: &str) -> Result<String, String> {
    let zone = zone.trim().trim_matches('.').to_ascii_lowercase();
    let valid = !zone.is_empty()
        && zone.len() <= 200
        && zone.contains('.')
        && zone.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    if valid {
        Ok(zone)
    } else {
        Err(format!("'{zone}' is not a DNS zone like oast.example.com"))
    }
}

/// Start answering queries for `zone` on `bind_addr` (UDP). `A` queries get `answer_ip`.
/// A non-loopback address needs `allow_non_loopback`.
pub async fn start_dns_catcher(
    bind_addr: &str,
    allow_non_loopback: bool,
    zone: &str,
    answer_ip: Ipv4Addr,
    store: WorkspaceStore,
    bus: EventBus,
) -> Result<RunningDnsCatcher, String> {
    let zone = normalize_dns_zone(zone)?;
    let parsed: SocketAddr = bind_addr
        .parse()
        .map_err(|e| format!("Invalid DNS bind address '{bind_addr}': {e}"))?;
    if !parsed.ip().is_loopback() && !allow_non_loopback {
        return Err(format!(
            "Binding the DNS catcher to {} exposes it to the network; confirm network access to allow it",
            parsed.ip()
        ));
    }
    let socket = UdpSocket::bind(parsed)
        .await
        .map_err(|e| format!("Failed to bind DNS listener on {parsed}: {e}"))?;
    let listen_addr = socket.local_addr().map_err(|e| e.to_string())?;
    let hits_total = Arc::new(AtomicU64::new(0));
    let hits = Arc::clone(&hits_total);
    let (tx, mut rx) = oneshot::channel::<()>();
    let task_zone = zone.clone();
    let task = tokio::spawn(async move {
        let mut buf = [0_u8; 1500];
        loop {
            let (len, peer) = tokio::select! {
                _ = &mut rx => break,
                received = socket.recv_from(&mut buf) => match received {
                    Ok(r) => r,
                    Err(_) => continue,
                },
            };
            let Some(query) = parse_query(&buf[..len]) else {
                if len >= 12 {
                    let _ = socket
                        .send_to(&error_response(&buf[..len], RCODE_FORMERR), peer)
                        .await;
                }
                continue;
            };
            let in_zone = query.name == task_zone || query.name.ends_with(&format!(".{task_zone}"));
            if !in_zone {
                let _ = socket
                    .send_to(&error_response(&buf[..len], RCODE_REFUSED), peer)
                    .await;
                continue;
            }
            let _ = socket
                .send_to(&answer(&buf[..len], &query, answer_ip), peer)
                .await;
            hits.fetch_add(1, Ordering::Relaxed);
            let qtype = type_name(query.qtype);
            let token = query
                .name
                .strip_suffix(&format!(".{task_zone}"))
                .and_then(|sub| sub.rsplit('.').next())
                .unwrap_or_default()
                .to_string();
            let record = OastCallbackRecord {
                id: 0,
                token,
                label: "dns".into(),
                method: format!("DNS {qtype}"),
                path: query.name.clone(),
                headers_json: json!({ "qtype": qtype }).to_string(),
                body_preview: String::new(),
                remote_addr: peer.to_string(),
                timestamp_ms: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0)),
            };
            let _ = store.record_oast_callback(&record);
            bus.publish_with_payload(
                Actor::System,
                EventKind::TrafficExchangeCaptured,
                format!("DNS callback {qtype} {} from {peer}", query.name),
                json!({ "oast": true, "dns": true, "name": query.name, "qtype": qtype }),
            );
        }
    });
    Ok(RunningDnsCatcher {
        listen_addr,
        zone,
        hits_total,
        listening: ListenerTask::new(tx, task),
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Query {
    name: String,
    qtype: u16,
    /// End of the question section.
    question_end: usize,
}

fn parse_query(msg: &[u8]) -> Option<Query> {
    if msg.len() < 12 || msg[2] & 0x80 != 0 || u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return None;
    }
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*msg.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        // Compression pointers never appear in a question name sent by a resolver.
        if len > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(msg.get(at..at + len)?).to_ascii_lowercase());
        at += len;
    }
    let qtype = u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]);
    msg.get(at + 3)?;
    Some(Query {
        name: labels.join("."),
        qtype,
        question_end: at + 4,
    })
}

/// Authoritative answer: one `A` record (TTL 0) for `A` queries, an empty answer otherwise.
fn answer(msg: &[u8], query: &Query, ip: Ipv4Addr) -> Vec<u8> {
    let with_a = query.qtype == TYPE_A;
    let mut out = Vec::with_capacity(query.question_end + 16);
    out.extend_from_slice(&msg[..2]);
    // QR, AA, and the client's RD bit; RA clear; NOERROR.
    out.push(0x84 | (msg[2] & 0x01));
    out.push(0x00);
    out.extend_from_slice(&[0, 1, 0, u8::from(with_a), 0, 0, 0, 0]);
    out.extend_from_slice(&msg[12..query.question_end]);
    if with_a {
        out.extend_from_slice(&[0xC0, 12]); // name: pointer to the question
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 4]); // class IN, TTL 0, length 4
        out.extend_from_slice(&ip.octets());
    }
    out
}

fn error_response(msg: &[u8], rcode: u8) -> Vec<u8> {
    let mut out = msg[..12].to_vec();
    out[2] = 0x80 | (msg[2] & 0x01);
    out[3] = rcode;
    // Drop every section; only the header goes back.
    out[4..12].fill(0);
    out
}

fn type_name(qtype: u16) -> String {
    match qtype {
        TYPE_A => "A".into(),
        TYPE_AAAA => "AAAA".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        255 => "ANY".into(),
        other => format!("TYPE{other}"),
    }
}

/// The IPv4 address `A` answers should carry when none is configured: this machine's outbound
/// interface for a wildcard bind, else the bind address.
#[must_use]
pub fn default_answer_ip(listen_ip: IpAddr) -> Ipv4Addr {
    match crate::oast::reachable_callback_addr(SocketAddr::new(listen_ip, 0)).ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut msg = id.to_be_bytes().to_vec();
        msg.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            msg.push(u8::try_from(label.len()).unwrap_or(0));
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&[0, 1]);
        msg
    }

    #[tokio::test]
    async fn in_zone_lookups_are_answered_and_recorded() -> Result<(), Box<dyn std::error::Error>> {
        let store = WorkspaceStore::open_in_memory()?;
        let catcher = start_dns_catcher(
            "127.0.0.1:0",
            false,
            "OAST.Example.com.",
            Ipv4Addr::new(203, 0, 113, 7),
            store.clone(),
            EventBus::new(),
        )
        .await?;
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        client.connect(catcher.listen_addr).await?;
        let mut buf = [0_u8; 512];

        client
            .send(&query(0xBEEF, "x.Abc123.oast.example.com", TYPE_A))
            .await?;
        let n = client.recv(&mut buf).await?;
        let resp = &buf[..n];
        assert_eq!(&resp[..2], &[0xBE, 0xEF]);
        assert_eq!(resp[3] & 0x0F, 0, "NOERROR");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1, "one answer");
        assert_eq!(&resp[n - 4..], &[203, 0, 113, 7]);

        client.send(&query(2, "evil.test", TYPE_A)).await?;
        let n = client.recv(&mut buf).await?;
        assert_eq!(buf[3] & 0x0F, RCODE_REFUSED);
        assert_eq!(n, 12);

        client
            .send(&query(3, "abc123.oast.example.com", TYPE_AAAA))
            .await?;
        let n = client.recv(&mut buf).await?;
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0, "no AAAA answer");
        assert!(n > 12);

        let records = store.list_oast_callbacks(10)?;
        assert_eq!(records.len(), 2, "out-of-zone queries are not recorded");
        let a = records
            .iter()
            .find(|r| r.method == "DNS A")
            .ok_or("A record missing")?;
        assert_eq!(a.token, "abc123");
        assert_eq!(a.path, "x.abc123.oast.example.com");
        assert_eq!(a.label, "dns");
        assert_eq!(catcher.hits_total.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[tokio::test]
    async fn a_stopped_catchers_port_can_be_bound_at_once() -> Result<(), Box<dyn std::error::Error>>
    {
        let (zone, ip) = ("oast.example.com", Ipv4Addr::LOCALHOST);
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let mut catcher =
            start_dns_catcher("127.0.0.1:0", false, zone, ip, store.clone(), bus.clone()).await?;
        let addr = catcher.listen_addr;
        catcher.shutdown().await;
        let again = start_dns_catcher(&addr.to_string(), false, zone, ip, store, bus).await?;
        assert_eq!(again.listen_addr, addr);
        Ok(())
    }

    #[test]
    fn zones_are_validated() {
        assert_eq!(
            normalize_dns_zone(" .Oast.Example.COM. ").as_deref(),
            Ok("oast.example.com")
        );
        assert!(normalize_dns_zone("localhost").is_err());
        assert!(normalize_dns_zone("bad_label.example.com").is_err());
        assert!(normalize_dns_zone("-x.example.com").is_err());
    }

    #[test]
    fn truncated_or_response_packets_are_not_parsed() {
        let q = query(1, "a.b.c", TYPE_A);
        assert!(parse_query(&q[..q.len() - 1]).is_none());
        let mut resp = q.clone();
        resp[2] |= 0x80;
        assert!(parse_query(&resp).is_none());
        assert_eq!(parse_query(&q).map(|p| p.name), Some("a.b.c".into()));
    }
}
