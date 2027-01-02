//! Opt-in loopback RFC 1928 SOCKS5 CONNECT proxy routed through `ScopePolicy` and
//! `PinnedResolver` SSRF protection with Slowloris timeouts and concurrency bounds.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use crate::ProxyError;
use crate::dial;
use crate::listener_task::{ListenerTask, STOPPED, Stopped};
use crate::reach::{TimedStream, WaitedTooLong};
use crate::upstream::Upstream;
use domain::{Actor, EventBus, EventKind};
use policy::{ActionRisk, PinnedResolver, ScopePolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::time::timeout;

pub const DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_SOCKS5_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_SOCKS5_MAX_CONNECTIONS: usize = 128;

/// Hardening limits for the loopback SOCKS5 proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Socks5Config {
    pub handshake_timeout: Duration,
    pub connect_timeout: Duration,
    pub max_connections: usize,
}

impl Default for Socks5Config {
    fn default() -> Self {
        Self {
            handshake_timeout: DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT,
            connect_timeout: DEFAULT_SOCKS5_CONNECT_TIMEOUT,
            max_connections: DEFAULT_SOCKS5_MAX_CONNECTIONS,
        }
    }
}

/// Running loopback SOCKS5 proxy handle with live connection counter and clean shutdown.
#[derive(Debug)]
pub struct RunningSocks5Proxy {
    pub listen_addr: SocketAddr,
    pub connections_total: Arc<AtomicU64>,
    scope: Arc<RwLock<Arc<ScopePolicy>>>,
    upstream: Arc<RwLock<Arc<Upstream>>>,
    listening: ListenerTask,
    /// What is open ends when this is gone.
    running: Option<watch::Sender<()>>,
    stopped: Stopped,
}

impl RunningSocks5Proxy {
    /// Replace the scope for new connections; an open one that it no longer allows is closed.
    pub fn update_scope(&self, scope: ScopePolicy) {
        *self.scope.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(scope);
    }

    /// Replace how targets are reached for new connections.
    ///
    /// # Errors
    /// A proxy rule names this listener. The running value is left as it was.
    pub fn update_upstream(&self, upstream: Upstream) -> Result<(), ProxyError> {
        upstream
            .check_listener(self.listen_addr)
            .map_err(ProxyError::Upstream)?;
        *self
            .upstream
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(upstream);
        Ok(())
    }

    /// Stop listening and wait until the socket is closed, so its port can be bound again. What
    /// is open ends, as no change of the scope would reach it any more.
    pub async fn shutdown(&mut self) {
        self.running = None;
        self.listening.stop().await;
        self.stopped.relays_ended().await;
    }
}

/// Bind a loopback-only RFC 1928 SOCKS5 CONNECT listener enforcing `ScopePolicy` + `PinnedResolver`,
/// reaching targets the way `upstream` says.
pub async fn start_socks5_proxy(
    listen_addr: &str,
    scope: Arc<ScopePolicy>,
    upstream: Upstream,
    bus: EventBus,
) -> Result<RunningSocks5Proxy, std::io::Error> {
    start_socks5_proxy_with_config(listen_addr, scope, upstream, bus, Socks5Config::default()).await
}

/// Bind a loopback-only RFC 1928 SOCKS5 CONNECT listener with explicit timeout and concurrency bounds.
pub async fn start_socks5_proxy_with_config(
    listen_addr: &str,
    scope: Arc<ScopePolicy>,
    upstream: Upstream,
    bus: EventBus,
    config: Socks5Config,
) -> Result<RunningSocks5Proxy, std::io::Error> {
    let listener = TcpListener::bind(listen_addr).await?;
    let bound = listener.local_addr()?;
    if !bound.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "SOCKS5 listener must bind strictly to a loopback interface",
        ));
    }

    upstream
        .check_listener(bound)
        .map_err(std::io::Error::other)?;

    let resolver =
        Arc::new(PinnedResolver::from_system().map_err(|e| std::io::Error::other(e.to_string()))?);
    let semaphore = Arc::new(Semaphore::new(config.max_connections));
    let upstream = Arc::new(RwLock::new(Arc::new(upstream)));
    let current = Arc::clone(&upstream);
    let scope = Arc::new(RwLock::new(scope));
    let scope_now = Arc::clone(&scope);

    let (running, stopped) = Stopped::new();
    let following = stopped.clone();
    let (tx, mut rx) = oneshot::channel::<()>();
    let connections_total = Arc::new(AtomicU64::new(0));
    let conn_counter = Arc::clone(&connections_total);

    let port = dial::OwnPort::proxy(bound);
    let task = tokio::spawn(async move {
        // Held until the listener has closed.
        let _port = port;
        loop {
            tokio::select! {
                _ = &mut rx => break,
                stream = next_client(|| listener.accept()) => {
                    let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let scope = Arc::clone(&scope_now);
                    let shared_resolver = Arc::clone(&resolver);
                    let shared_upstream =
                        Arc::clone(&current.read().unwrap_or_else(PoisonError::into_inner));
                    let ev_bus = bus.clone();
                    let counter = Arc::clone(&conn_counter);
                    let stopped = following.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_socks5_client(
                            stream,
                            scope,
                            shared_resolver,
                            shared_upstream,
                            (ev_bus, stopped),
                            counter,
                            config,
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok(RunningSocks5Proxy {
        listen_addr: bound,
        connections_total,
        scope,
        upstream,
        listening: ListenerTask::new(tx, task),
        running: Some(running),
        stopped,
    })
}

/// The next connection `accept` gives. An error of it does not end the listener.
async fn next_client<F>(mut accept: impl FnMut() -> F) -> TcpStream
where
    F: Future<Output = std::io::Result<(TcpStream, SocketAddr)>>,
{
    loop {
        if let Ok((stream, _peer)) = accept().await {
            return stream;
        }
        // Out of descriptors, most likely: it fails again until some are closed.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn flush_and_close_reply(client: &mut TcpStream, bytes: &[u8]) {
    let _ = client.write_all(bytes).await;
    let _ = client.shutdown().await;
    // Drain any already-buffered trailing request bytes briefly before dropping the socket
    // so Windows Winsock sends a clean FIN instead of a TCP RST that wipes the client's reply.
    let mut drain = [0_u8; 256];
    let _ = timeout(Duration::from_millis(50), async {
        while let Ok(n) = client.read(&mut drain).await {
            if n == 0 {
                break;
            }
        }
    })
    .await;
}

async fn send_reply(client: &mut TcpStream, reply_code: u8) {
    flush_and_close_reply(client, &[0x05, reply_code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
}

async fn read_socks5_handshake(
    client: &mut TcpStream,
) -> Result<Option<(String, u16)>, std::io::Error> {
    // 1. RFC 1928 §3 Greeting: VER(1) | NMETHODS(1) | METHODS(N)
    let mut head = [0_u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(None);
    }
    let nmethods = usize::from(head[1]);
    if nmethods == 0 {
        flush_and_close_reply(client, &[0x05, 0xFF]).await;
        return Ok(None);
    }
    let mut methods = vec![0_u8; nmethods];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        // 0xFF: No acceptable authentication methods
        flush_and_close_reply(client, &[0x05, 0xFF]).await;
        return Ok(None);
    }
    // Respond: VER=5, METHOD=0x00 (No Authentication Required — loopback only)
    client.write_all(&[0x05, 0x00]).await?;

    // 2. RFC 1928 §4 Request: VER(1) | CMD(1) | RSV(1) | ATYP(1) | DST.ADDR | DST.PORT(2)
    let mut req_head = [0_u8; 4];
    client.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 || req_head[2] != 0x00 {
        // 0x01 General SOCKS server failure (invalid version or non-zero RSV)
        send_reply(client, 0x01).await;
        return Ok(None);
    }
    if req_head[1] != 0x01 {
        // 0x07 Command not supported
        send_reply(client, 0x07).await;
        return Ok(None);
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
            let domain_len = usize::from(len_b[0]);
            if domain_len == 0 {
                send_reply(client, 0x01).await;
                return Ok(None);
            }
            let mut domain = vec![0_u8; domain_len];
            client.read_exact(&mut domain).await?;
            let Ok(domain_str) = String::from_utf8(domain) else {
                send_reply(client, 0x01).await;
                return Ok(None);
            };
            // A name in another script is checked and sent in its ASCII (punycode) form.
            match url::Host::parse(&domain_str) {
                Ok(url::Host::Domain(ascii)) if !domain_str.is_ascii() => ascii,
                _ => domain_str,
            }
        }
        0x04 => {
            let mut b = [0_u8; 16];
            client.read_exact(&mut b).await?;
            let ip = Ipv6Addr::from(b);
            format!("[{ip}]")
        }
        _ => {
            // 0x08 Address type not supported
            send_reply(client, 0x08).await;
            return Ok(None);
        }
    };

    let mut port_b = [0_u8; 2];
    client.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);
    if port == 0 {
        send_reply(client, 0x01).await;
        return Ok(None);
    }

    Ok(Some((host, port)))
}

async fn handle_socks5_client(
    mut client: TcpStream,
    scope: Arc<RwLock<Arc<ScopePolicy>>>,
    resolver: Arc<PinnedResolver>,
    upstream: Arc<Upstream>,
    (bus, stopped): (EventBus, Stopped),
    counter: Arc<AtomicU64>,
    config: Socks5Config,
) -> Result<(), std::io::Error> {
    let target = match timeout(config.handshake_timeout, read_socks5_handshake(&mut client)).await {
        Ok(Ok(Some(pair))) => pair,
        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return Ok(()),
    };
    if stopped.is_now() {
        return Ok(());
    }
    let (host, port) = target;
    let scope_now = || Arc::clone(&scope.read().unwrap_or_else(PoisonError::into_inner));
    let policy = scope_now();

    // 3. Enforce ScopePolicy + shared PinnedResolver SSRF guard under connect timeout
    let routed = timeout(
        config.connect_timeout,
        dial::route(
            &policy,
            &resolver,
            None,
            &upstream,
            &host,
            port,
            ActionRisk::Active,
        ),
    )
    .await;
    let route = match routed {
        Ok(Ok(route)) => route,
        Ok(Err(refused)) => {
            // 0x02 Connection not allowed by ruleset
            send_reply(&mut client, 0x02).await;
            bus.publish(
                Actor::System,
                EventKind::TrafficExchangeCaptured,
                format!("SOCKS5 blocked {host}:{port}: {refused}"),
            );
            return Ok(());
        }
        Err(_) => {
            // 0x04 Host unreachable (DNS resolution timed out)
            send_reply(&mut client, 0x04).await;
            return Ok(());
        }
    };

    let upstream = match route.connect_within(config.connect_timeout, true).await {
        Ok(s) => s,
        Err(err) => {
            // 0x06 TTL expired / connect timed out, 0x05 Connection refused
            let late = err.kind() == std::io::ErrorKind::TimedOut;
            send_reply(&mut client, if late { 0x06 } else { 0x05 }).await;
            return Ok(());
        }
    };
    let mut upstream = TimedStream::new(upstream, route.timeouts());

    counter.fetch_add(1, Ordering::Relaxed);
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;

    let _relay = stopped.relay();
    let opened = route.opened();
    let target = opened.target();
    let no_longer_allowed = policy::until_refused(|| opened.no_longer_allowed(&scope_now(), false));
    let ended = tokio::select! {
        copied = tokio::io::copy_bidirectional(&mut client, &mut upstream) => match copied {
            Ok((to_up, to_client)) => {
                format!("SOCKS5 tunnel {target} ({to_up}B tx / {to_client}B rx)")
            }
            Err(err) => {
                let late = WaitedTooLong::behind(&err).ok_or(err)?;
                format!("SOCKS5 closed {target}: {late}")
            }
        },
        reason = no_longer_allowed => format!("SOCKS5 closed {target}: {reason}"),
        () = stopped.wait() => format!("SOCKS5 closed {target}: {STOPPED}"),
    };
    bus.publish(Actor::System, EventKind::TrafficExchangeCaptured, ended);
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
        let mut socks = start_socks5_proxy("127.0.0.1:0", scope, Upstream::direct(), bus).await?;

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

        socks.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn socks5_enforces_rfc1928_auth_negotiation_and_request_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        let scope = Arc::new(ScopePolicy::new(
            vec!["127.0.0.1:80".to_string()],
            vec![],
            true,
        ));
        let bus = EventBus::new();
        let mut socks = start_socks5_proxy("127.0.0.1:0", scope, Upstream::direct(), bus).await?;

        // 1. nmethods == 0 -> [0x05, 0xFF]
        let mut c = TcpStream::connect(socks.listen_addr).await?;
        c.write_all(&[0x05, 0x00]).await?;
        let mut g = [0_u8; 2];
        c.read_exact(&mut g).await?;
        assert_eq!(g, [0x05, 0xFF]);

        // 2. Offered methods omit 0x00 (only username/password 0x02) -> [0x05, 0xFF]
        let mut c = TcpStream::connect(socks.listen_addr).await?;
        c.write_all(&[0x05, 0x01, 0x02]).await?;
        c.read_exact(&mut g).await?;
        assert_eq!(g, [0x05, 0xFF]);

        // 3. Non-zero RSV byte rejected with error reply
        let mut c = TcpStream::connect(socks.listen_addr).await?;
        c.write_all(&[0x05, 0x01, 0x00]).await?;
        c.read_exact(&mut g).await?;
        assert_eq!(g, [0x05, 0x00]);
        c.write_all(&[0x05, 0x01, 0x09, 0x01, 127, 0, 0, 1, 0, 80])
            .await?;
        let mut rep = [0_u8; 10];
        c.read_exact(&mut rep).await?;
        assert_eq!(rep[1], 0x01);

        // 4. Zero-length domain (ATYP 0x03, len 0) rejected with error reply
        let mut c = TcpStream::connect(socks.listen_addr).await?;
        c.write_all(&[0x05, 0x01, 0x00]).await?;
        c.read_exact(&mut g).await?;
        c.write_all(&[0x05, 0x01, 0x00, 0x03, 0x00, 0, 80]).await?;
        c.read_exact(&mut rep).await?;
        assert_eq!(rep[1], 0x01);

        // 5. Port 0 rejected with error reply
        let mut c = TcpStream::connect(socks.listen_addr).await?;
        c.write_all(&[0x05, 0x01, 0x00]).await?;
        c.read_exact(&mut g).await?;
        c.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await?;
        c.read_exact(&mut rep).await?;
        assert_eq!(rep[1], 0x01);

        socks.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn socks5_brackets_ipv6_for_the_scope_check() -> Result<(), Box<dyn std::error::Error>> {
        let echo_v6 = match TcpListener::bind("[::1]:0").await {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!("IPv6 loopback cannot be bound ({err}); skipping");
                return Ok(());
            }
        };
        let echo_addr = echo_v6.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_v6.accept().await {
                let mut buf = [0_u8; 32];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // ScopePolicy contains bracketed IPv6 literal "[::1]:<port>"
        let scope = Arc::new(ScopePolicy::new(vec![echo_addr.to_string()], vec![], true));
        let bus = EventBus::new();
        let mut socks = start_socks5_proxy("127.0.0.1:0", scope, Upstream::direct(), bus).await?;

        let mut c = TcpStream::connect(socks.listen_addr).await?;
        c.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut g = [0_u8; 2];
        c.read_exact(&mut g).await?;
        assert_eq!(g, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x04];
        req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        c.write_all(&req).await?;
        let mut rep = [0_u8; 10];
        c.read_exact(&mut rep).await?;
        assert_eq!(rep[1], 0x00);

        c.write_all(b"ipv6-ok").await?;
        let mut echoed = [0_u8; 7];
        c.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, b"ipv6-ok");

        socks.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn socks5_refuses_a_link_local_ipv6_target() -> Result<(), Box<dyn std::error::Error>> {
        let scope = Arc::new(ScopePolicy::new(vec!["[::1]:80".to_string()], vec![], true));
        let bus = EventBus::new();
        let mut socks = start_socks5_proxy("127.0.0.1:0", scope, Upstream::direct(), bus).await?;
        let mut g = [0_u8; 2];
        let mut rep = [0_u8; 10];
        let mut c2 = TcpStream::connect(socks.listen_addr).await?;
        c2.write_all(&[0x05, 0x01, 0x00]).await?;
        c2.read_exact(&mut g).await?;
        let mut blocked_req = vec![0x05, 0x01, 0x00, 0x04];
        blocked_req.extend_from_slice(&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets());
        blocked_req.extend_from_slice(&80_u16.to_be_bytes());
        c2.write_all(&blocked_req).await?;
        c2.read_exact(&mut rep).await?;
        assert_eq!(rep[1], 0x02);

        socks.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_accept_does_not_end_the_listener() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let _client = TcpStream::connect(listener.local_addr()?).await?;
        let listener = &listener;
        let mut failures = 1;
        let next = next_client(move || {
            let fails = failures > 0;
            failures = 0;
            async move {
                if fails {
                    return Err(std::io::Error::other("no descriptors left"));
                }
                listener.accept().await
            }
        });
        timeout(LONG, next).await?;
        Ok(())
    }

    /// Ends a test that hangs; no result depends on it.
    const LONG: Duration = Duration::from_secs(60);

    async fn limited(
        config: Socks5Config,
    ) -> Result<RunningSocks5Proxy, Box<dyn std::error::Error>> {
        let scope = Arc::new(ScopePolicy::new(
            vec!["127.0.0.1:80".to_string()],
            vec![],
            true,
        ));
        let (upstream, bus) = (Upstream::direct(), EventBus::new());
        Ok(start_socks5_proxy_with_config("127.0.0.1:0", scope, upstream, bus, config).await?)
    }

    #[tokio::test]
    async fn socks5_turns_away_connections_over_its_limit() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut socks = limited(Socks5Config {
            handshake_timeout: LONG * 10,
            max_connections: 1,
            ..Socks5Config::default()
        })
        .await?;
        // Connections are taken in the order they came, so the first has the one place.
        let mut first = TcpStream::connect(socks.listen_addr).await?;
        first.write_all(&[0x05]).await?;
        let mut excess = TcpStream::connect(socks.listen_addr).await?;
        let read = timeout(LONG, excess.read(&mut [0_u8; 1])).await?;
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        socks.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn socks5_ends_a_handshake_that_takes_too_long() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut socks = limited(Socks5Config {
            handshake_timeout: Duration::from_millis(80),
            ..Socks5Config::default()
        })
        .await?;
        let mut slow = TcpStream::connect(socks.listen_addr).await?;
        slow.write_all(&[0x05]).await?;
        let read = timeout(LONG, slow.read(&mut [0_u8; 1])).await?;
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        socks.shutdown().await;
        Ok(())
    }
}
