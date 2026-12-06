//! Opt-in loopback RFC 1928 SOCKS5 CONNECT proxy routed through `ScopePolicy` and
//! `PinnedResolver` SSRF protection inspired by ARTEX (`traffic/socks5.go`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use penta_core::{Actor, EventBus, EventKind};
use penta_policy::{ActionRisk, PinnedResolver, ScopePolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Running loopback SOCKS5 proxy handle with live connection counter and clean shutdown.
#[derive(Debug)]
pub struct RunningSocks5Proxy {
    pub listen_addr: SocketAddr,
    pub connections_total: Arc<AtomicU64>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningSocks5Proxy {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for RunningSocks5Proxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Bind a loopback-only RFC 1928 SOCKS5 CONNECT listener enforcing `ScopePolicy` + `PinnedResolver`.
pub async fn start_socks5_proxy(
    listen_addr: &str,
    scope: Arc<ScopePolicy>,
    bus: EventBus,
) -> Result<RunningSocks5Proxy, std::io::Error> {
    let listener = TcpListener::bind(listen_addr).await?;
    let bound = listener.local_addr()?;
    if !bound.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "SOCKS5 listener must bind strictly to a loopback interface",
        ));
    }

    let (tx, mut rx) = oneshot::channel::<()>();
    let connections_total = Arc::new(AtomicU64::new(0));
    let conn_counter = Arc::clone(&connections_total);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { break };
                    let policy = Arc::clone(&scope);
                    let ev_bus = bus.clone();
                    let counter = Arc::clone(&conn_counter);
                    tokio::spawn(async move {
                        let _ = handle_socks5_client(stream, policy, ev_bus, counter).await;
                    });
                }
            }
        }
    });

    Ok(RunningSocks5Proxy {
        listen_addr: bound,
        connections_total,
        shutdown_tx: Some(tx),
    })
}

async fn handle_socks5_client(
    mut client: TcpStream,
    policy: Arc<ScopePolicy>,
    bus: EventBus,
    counter: Arc<AtomicU64>,
) -> Result<(), std::io::Error> {
    // 1. Greeting: VER(1) | NMETHODS(1) | METHODS(N)
    let mut head = [0_u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let nmethods = usize::from(head[1]);
    let mut methods = vec![0_u8; nmethods];
    client.read_exact(&mut methods).await?;
    // Respond: VER=5, METHOD=0x00 (No Authentication Required — loopback only)
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER(1) | CMD(1) | RSV(1) | ATYP(1) | DST.ADDR | DST.PORT(2)
    let mut req_head = [0_u8; 4];
    client.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 || req_head[1] != 0x01 {
        // 0x07 Command not supported
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    let host = match req_head[3] {
        0x01 => {
            let mut b = [0_u8; 4];
            client.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b)).to_string()
        }
        0x03 => {
            let mut len_b = [0_u8; 1];
            client.read_exact(&mut len_b).await?;
            let mut domain = vec![0_u8; usize::from(len_b[0])];
            client.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).to_string()
        }
        0x04 => {
            let mut b = [0_u8; 16];
            client.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b)).to_string()
        }
        _ => {
            // 0x08 Address type not supported
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    let mut port_b = [0_u8; 2];
    client.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);

    // 3. Enforce ScopePolicy + PinnedResolver SSRF guard
    let resolver =
        PinnedResolver::from_system().map_err(|e| std::io::Error::other(e.to_string()))?;
    let pinned = match resolver
        .resolve_and_pin(&policy, &host, port, ActionRisk::Active)
        .await
    {
        Ok(addrs) if !addrs.is_empty() => addrs[0],
        Ok(_) | Err(_) => {
            // 0x02 Connection not allowed by ruleset
            let _ = client
                .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bus.publish(
                Actor::System,
                EventKind::TrafficExchangeCaptured,
                format!("SOCKS5 blocked out-of-scope target {host}:{port}"),
            );
            return Ok(());
        }
    };

    let mut upstream = match TcpStream::connect(pinned).await {
        Ok(s) => s,
        Err(_) => {
            // 0x05 Connection refused
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    counter.fetch_add(1, Ordering::Relaxed);
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;

    let (to_up, to_client) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    bus.publish(
        Actor::System,
        EventKind::TrafficExchangeCaptured,
        format!("SOCKS5 tunnel {host}:{port} ({to_up}B tx / {to_client}B rx)"),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn socks5_relays_scoped_loopback_and_rejects_out_of_scope()
    -> Result<(), Box<dyn std::error::Error>> {
        // Echo server on loopback
        let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
        let echo_addr = echo_listener.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0_u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let scope = Arc::new(ScopePolicy::new(vec![echo_addr.to_string()], vec![], true));
        let bus = EventBus::new();
        let mut socks = start_socks5_proxy("127.0.0.1:0", scope, bus).await?;

        // 1. Authorized loopback CONNECT succeeds
        let mut c = TcpStream::connect(socks.listen_addr).await?;
        c.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut g = [0_u8; 2];
        c.read_exact(&mut g).await?;
        assert_eq!(g, [0x05, 0x00]);

        let port_bytes = echo_addr.port().to_be_bytes();
        c.write_all(&[
            0x05,
            0x01,
            0x00,
            0x01,
            127,
            0,
            0,
            1,
            port_bytes[0],
            port_bytes[1],
        ])
        .await?;
        let mut rep = [0_u8; 10];
        c.read_exact(&mut rep).await?;
        assert_eq!(rep[1], 0x00);

        c.write_all(b"ping-socks5").await?;
        let mut echoed = [0_u8; 11];
        c.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, b"ping-socks5");

        // 2. Out-of-scope metadata IP is blocked with RFC 1928 0x02
        let mut c2 = TcpStream::connect(socks.listen_addr).await?;
        c2.write_all(&[0x05, 0x01, 0x00]).await?;
        c2.read_exact(&mut g).await?;
        c2.write_all(&[0x05, 0x01, 0x00, 0x01, 169, 254, 169, 254, 0, 80])
            .await?;
        c2.read_exact(&mut rep).await?;
        assert_eq!(rep[1], 0x02);

        socks.shutdown();
        Ok(())
    }
}
