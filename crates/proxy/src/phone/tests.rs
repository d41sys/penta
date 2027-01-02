use super::*;

use std::time::SystemTime;

use base64::Engine as _;
use domain::{BlobStore, EventBus, WorkspaceStore};
use policy::{PinnedResolver, ScopePolicy};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket as AsyncUdp};
use tokio::sync::mpsc;

use crate::{
    HostPattern, ListenerRouting, ProxyConfig, ProxyStartOptions, RunningProxy, Upstream,
    UpstreamHop, UpstreamProxy, UpstreamProxyKind, UpstreamRule, start_proxy,
    start_proxy_with_options,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn only_private_and_loopback_addresses_are_taken() {
    let private = [
        "10.0.0.1",
        "172.16.5.5",
        "192.168.1.20",
        "169.254.3.4",
        "127.0.0.1",
        "::1",
        "fd12::1",
        "::ffff:192.168.1.20",
    ];
    let other = [
        "0.0.0.0",
        "::",
        "8.8.8.8",
        "93.184.216.34",
        "100.64.0.1",
        "172.32.0.1",
        "192.169.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "2001:db8::1",
        "::ffff:8.8.8.8",
        "fe80::1",
    ];
    for address in private {
        assert!(address.parse().is_ok_and(is_private_address), "{address}");
    }
    for address in other {
        assert!(
            address.parse().is_ok_and(|ip| !is_private_address(ip)),
            "{address}"
        );
    }
}

#[test]
fn this_computer_is_known_in_every_spelling() {
    for address in [
        "127.0.0.1",
        "127.9.9.9",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "0.1.2.3",
    ] {
        assert!(
            address.parse().is_ok_and(dial::is_this_computer),
            "{address}"
        );
    }
    assert!(!dial::is_this_computer(IpAddr::from([93, 184, 216, 34])));
}

#[tokio::test]
async fn the_port_closes_when_its_address_is_gone_or_nothing_used_it() -> TestResult {
    let dir = tempfile::tempdir()?;
    let proxy = start_proxy(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        ScopePolicy::default(),
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.path().join("blobs"))?,
        EventBus::new(),
        "phone",
    )
    .await?;
    let mut options = PhoneOptions::new("127.0.0.1".parse()?, 0);
    let capture = proxy.phone_listener(options.clone()).await?;
    let now = SystemTime::now();
    assert_eq!(capture.shared.over(|_| true, now), None);
    // The computer joined another network.
    assert_eq!(
        capture.shared.over(|_| false, now),
        Some(Ended::AddressGone)
    );
    // It slept: the wall clock went on and the other did not.
    let later = now + Duration::from_secs(3600);
    assert_eq!(capture.shared.over(|_| true, later), Some(Ended::Slept));
    // Unused by the wall clock, whatever the other one says.
    assert!(capture.shared.unused_for(later) >= Duration::from_secs(3500));

    options.idle = Duration::ZERO;
    let idle = proxy.phone_listener(options).await?;
    // The first check comes at once.
    let mut closed = idle.shared.closed.subscribe();
    tokio::time::timeout(Duration::from_secs(5), closed.wait_for(|c| *c)).await??;
    assert_eq!(idle.status().ended, Some(Ended::Idle));
    proxy.shutdown().await;
    Ok(())
}

async fn running(
    policy: ScopePolicy,
    options: ProxyStartOptions,
    dir: &std::path::Path,
) -> Result<RunningProxy, Box<dyn std::error::Error>> {
    Ok(start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..ProxyConfig::default()
        },
        policy,
        WorkspaceStore::open_in_memory()?,
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "phone",
        options,
    )
    .await?)
}

/// A device paired from `ip` as `name`: its id and password.
fn paired(capture: &PhoneCapture, ip: IpAddr, name: &str) -> Option<(u32, String)> {
    capture.new_code().ok()?;
    let code = capture.shared.inner().code.as_ref()?.0.clone();
    capture.shared.claim(&code, ip, "test", true)?;
    let id = capture.status().waiting.last()?.id;
    capture.allow(id, name).ok()?;
    let devices = capture.status().devices;
    let device = devices.into_iter().find(|d| d.id == id)?;
    Some((id, device.password))
}

fn credential(password: &str) -> String {
    let pair = base64::engine::general_purpose::STANDARD.encode(format!("penta:{password}"));
    format!("Proxy-Authorization: Basic {pair}\r\n")
}

/// Send `request` and read what comes back until the other end closes.
async fn ask(at: SocketAddr, request: String) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(at).await?;
    stream.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer)).await;
    Ok(String::from_utf8_lossy(&answer).into_owned())
}

/// A DNS server that says every name is at a public address.
async fn dns() -> std::io::Result<SocketAddr> {
    let socket = AsyncUdp::bind("127.0.0.1:0").await?;
    let at = socket.local_addr()?;
    tokio::spawn(async move {
        let mut buf = [0_u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            // The question ends after the name's zero, its type and its class.
            let Some(end) = buf[12..n]
                .iter()
                .position(|b| *b == 0)
                .map(|at| at + 12 + 5)
            else {
                continue;
            };
            let a = buf[end - 4..end - 2] == [0, 1];
            let mut reply = buf[..end].to_vec();
            reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(a), 0, 0, 0, 0]);
            if a {
                reply
                    .extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 93, 184, 216, 34]);
            }
            let _ = socket.send_to(&reply, from).await;
        }
    });
    Ok(at)
}

/// An upstream HTTP proxy on this computer. It says what it was asked for, and what came
/// through each tunnel; `tunnels` says whether it opens one.
async fn upstream(tunnels: bool) -> std::io::Result<(SocketAddr, mpsc::UnboundedReceiver<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let at = listener.local_addr()?;
    let (seen, heard) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let mut n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = seen.send(head.clone());
                if head.starts_with("CONNECT ") {
                    if !tunnels {
                        let _ = sock
                            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        return;
                    }
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                    n = sock.read(&mut buf).await.unwrap_or(0);
                    let _ = seen.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                    // A TLS hello is answered by closing.
                    if buf.first() == Some(&0x16) {
                        return;
                    }
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    Ok((at, heard))
}

fn through(proxy: SocketAddr) -> Result<Upstream, String> {
    let hop = UpstreamProxy::new(UpstreamProxyKind::Http, "127.0.0.1", proxy.port())?;
    Ok(Upstream::new(ListenerRouting {
        upstream_rules: vec![UpstreamRule {
            destination: HostPattern::parse("*")?,
            hop: UpstreamHop::Proxy(hop),
        }],
        ..ListenerRouting::default()
    }))
}

/// A proxy that sends through `upstream`, resolving names by [`dns`], and a phone paired with
/// its port.
async fn behind(
    upstream: SocketAddr,
    dir: &std::path::Path,
) -> Result<(RunningProxy, PhoneCapture, u32, String), Box<dyn std::error::Error>> {
    let policy = ScopePolicy::new(vec!["rebind.test".to_string()], vec![], true).for_operator();
    let options = ProxyStartOptions::default().with_upstream(through(upstream)?);
    let mut proxy = running(policy, options, dir).await?;
    let mut state = (*proxy.state).clone();
    state.resolver = PinnedResolver::asking(dns().await?)?;
    proxy.state = Arc::new(state);
    let capture = proxy
        .phone_listener(PhoneOptions::new("127.0.0.1".parse()?, 0))
        .await?;
    let (id, password) = paired(&capture, "127.0.0.1".parse()?, "Phone").ok_or("not paired")?;
    Ok((proxy, capture, id, password))
}

const CHECKED: &str = "CONNECT 93.184.216.34";

#[tokio::test]
async fn an_upstream_here_is_given_the_checked_address_never_the_name() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (hop, mut heard) = upstream(true).await?;
    let (proxy, capture, id, password) = behind(hop, dir.path()).await?;
    let at = capture.addr();
    let auth = credential(&password);
    let mut next = async || {
        tokio::time::timeout(Duration::from_secs(10), heard.recv())
            .await
            .ok()
            .flatten()
            .ok_or("the upstream was not asked")
    };

    // Plain HTTP, and a WebSocket.
    for headers in [
        "Connection: close\r\n",
        "Connection: Upgrade\r\nUpgrade: websocket\r\n",
    ] {
        ask(
            at,
            format!(
                "GET http://rebind.test/x HTTP/1.1\r\nHost: rebind.test\r\n{auth}{headers}\r\n"
            ),
        )
        .await?;
        let asked = next().await?;
        assert!(asked.starts_with(&format!("{CHECKED}:80 ")), "{asked}");
        let inside = next().await?;
        assert!(inside.starts_with("GET /x "), "{inside}");
        assert!(
            inside.to_ascii_lowercase().contains("host: rebind.test"),
            "{inside}"
        );
    }

    // A tunnel the proxy decrypts: the handshake still names the host.
    let mut tcp = TcpStream::connect(at).await?;
    tcp.write_all(
        format!("CONNECT rebind.test:443 HTTP/1.1\r\nHost: rebind.test:443\r\n{auth}\r\n")
            .as_bytes(),
    )
    .await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await?);
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(proxy.ca_pem.as_bytes())?)?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(rustls::pki_types::ServerName::try_from("rebind.test")?, tcp)
        .await?;
    tls.write_all(b"GET /y HTTP/1.1\r\nHost: rebind.test\r\nConnection: close\r\n\r\n")
        .await?;
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    let asked = next().await?;
    assert!(asked.starts_with(&format!("{CHECKED}:443 ")), "{asked}");
    let hello = next().await?;
    assert!(hello.contains("rebind.test"), "no server name");

    // A device that may reach this computer is sent the usual way.
    capture.set_reaches_this_computer(id, true);
    ask(
        at,
        format!("GET http://rebind.test/z HTTP/1.1\r\nHost: rebind.test\r\n{auth}Connection: close\r\n\r\n"),
    )
    .await?;
    let asked = next().await?;
    assert!(asked.starts_with("GET http://rebind.test:80/z "), "{asked}");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn an_upstream_here_that_opens_no_tunnel_is_refused_and_the_reason_said() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (hop, mut heard) = upstream(false).await?;
    let (proxy, capture, _, password) = behind(hop, dir.path()).await?;
    let answer = ask(
        capture.addr(),
        format!(
            "GET http://rebind.test/x HTTP/1.1\r\nHost: rebind.test\r\n{}Connection: close\r\n\r\n",
            credential(&password)
        ),
    )
    .await?;
    assert!(
        answer.contains("only by a tunnel to the checked address"),
        "{answer}"
    );
    let asked = heard.try_recv()?;
    assert!(asked.starts_with(CHECKED), "{asked}");
    assert!(heard.try_recv().is_err(), "it was asked again");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn no_password_holds_for_one_address_and_ends_when_turned_off() -> TestResult {
    let dir = tempfile::tempdir()?;
    let proxy = running(
        ScopePolicy::default(),
        ProxyStartOptions::default(),
        dir.path(),
    )
    .await?;
    let capture = proxy
        .phone_listener(PhoneOptions::new("127.0.0.1".parse()?, 0))
        .await?;
    let at = capture.addr();
    let (id, _) = paired(&capture, "192.168.1.9".parse()?, "Phone").ok_or("not paired")?;
    let bare = || "GET http://penta-show/x HTTP/1.1\r\nHost: penta-show\r\n\r\n".to_string();

    let closing = || bare().replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");

    // Another address than the device's.
    capture.set_address_only(id, true);
    let answer = ask(at, closing()).await?;
    assert!(answer.starts_with("HTTP/1.1 407"), "{answer}");

    // The device's own, which passes until it is turned off again.
    capture.set_address_only(id, false);
    capture.shared.inner().devices[0].shown.ip = "127.0.0.1".parse()?;
    capture.set_address_only(id, true);
    let mut open = TcpStream::connect(at).await?;
    open.write_all(bare().as_bytes()).await?;
    let mut buf = [0_u8; 4096];
    let n = open.read(&mut buf).await?;
    assert!(
        !buf[..n].starts_with(b"HTTP/1.1 407"),
        "{}",
        String::from_utf8_lossy(&buf[..n])
    );
    capture.set_address_only(id, false);
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        while matches!(open.read(&mut buf).await, Ok(n) if n > 0) {}
    })
    .await;
    assert!(ended.is_ok(), "its connection stayed open");
    let answer = ask(at, closing()).await?;
    assert!(answer.starts_with("HTTP/1.1 407"), "{answer}");

    // Never together with the person's sessions.
    capture.set_sessions(id, true);
    capture.set_address_only(id, true);
    let device = capture.status().devices[0].clone();
    assert!(device.address_only.is_some() && !device.sessions);
    capture.set_sessions(id, true);
    let device = capture.status().devices[0].clone();
    assert!(device.address_only.is_none() && device.sessions);
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn waiting_and_paired_devices_are_few() -> TestResult {
    let dir = tempfile::tempdir()?;
    let proxy = running(
        ScopePolicy::default(),
        ProxyStartOptions::default(),
        dir.path(),
    )
    .await?;
    let capture = proxy
        .phone_listener(PhoneOptions::new("127.0.0.1".parse()?, 0))
        .await?;
    let address = |n: usize| IpAddr::from([192, 168, 1, u8::try_from(n).unwrap_or(0)]);
    for n in 0..MAX_DEVICES {
        paired(&capture, address(n), &format!("Phone {n}")).ok_or("not paired")?;
    }
    let claim = |n: usize| -> Result<bool, Box<dyn std::error::Error>> {
        capture.new_code()?;
        let code = capture
            .shared
            .inner()
            .code
            .as_ref()
            .ok_or("no code")?
            .0
            .clone();
        Ok(capture
            .shared
            .claim(&code, address(n), "test", true)
            .is_some())
    };
    for n in 0..MAX_WAITING {
        assert!(claim(20 + n)?, "{n}");
    }
    assert!(!claim(40)?, "one more was let in to wait");
    let waiting = capture.status().waiting[0].id;
    assert!(matches!(
        capture.allow(waiting, "One more"),
        Err(PhoneError::TooMany)
    ));

    // Guesses no page load gave do not withdraw the code until there are very many.
    capture.new_code()?;
    for _ in 0..MAX_CODE_TRIES - 1 {
        capture.shared.claim("guess", address(50), "test", false);
    }
    assert!(capture.status().pairing.is_some() && !capture.status().withdrawn);
    capture.shared.claim("guess", address(50), "test", false);
    assert!(capture.status().pairing.is_none() && capture.status().withdrawn);
    proxy.shutdown().await;
    Ok(())
}

#[test]
fn the_likeliest_address_is_the_default_and_a_tunnel_never() {
    let ip = |text: &str| text.parse::<IpAddr>().ok();
    let found = [
        ("utun4", "10.8.0.2"),
        ("bridge100", "192.168.64.1"),
        ("en5", "192.168.2.5"),
        ("en0", "192.168.1.20"),
        ("vmnet1", "192.168.99.1"),
    ];
    let order = |default: &str| {
        let list = found
            .iter()
            .filter_map(|(name, at)| Some((ip(at)?, (*name).to_string())));
        likeliest_first(list, ip(default))
            .into_iter()
            .map(|a| (a.interface, a.usual))
            .collect::<Vec<_>>()
    };
    let names = |default: &str| {
        order(default)
            .into_iter()
            .map(|(n, _)| n)
            .collect::<Vec<_>>()
    };
    // A VPN carries the default route: it is not chosen.
    assert_eq!(
        names("10.8.0.2"),
        ["en0", "en5", "utun4", "bridge100", "vmnet1"]
    );
    assert_eq!(names("192.168.2.5")[0], "en5");
    assert!(
        order("10.8.0.2")
            .iter()
            .all(|(n, usual)| *usual == n.starts_with("en"))
    );
}

#[test]
fn the_number_of_connections_follows_the_descriptor_limit() {
    assert_eq!(capacity(256), (48, 30));
    assert_eq!(capacity(4096), (256, 160));
    assert_eq!(capacity(u64::MAX), (256, 160));
    assert_eq!(capacity(0), (16, 10));
}

#[tokio::test]
async fn paired_devices_leave_places_for_a_new_phone() -> TestResult {
    let dir = tempfile::tempdir()?;
    let proxy = running(
        ScopePolicy::default(),
        ProxyStartOptions::default(),
        dir.path(),
    )
    .await?;
    let mut options = PhoneOptions::new("127.0.0.1".parse()?, 0);
    options.open_files = 256;
    let capture = proxy.phone_listener(options).await?;
    let at = capture.addr();
    paired(&capture, "127.0.0.1".parse()?, "Phone").ok_or("not paired")?;

    // Loopback is the only address a test has: what one phone holds is moved to another.
    let moved = |device: usize, to: u8| {
        let to = IpAddr::from([192, 168, 1, to]);
        let mut inner = capture.shared.inner();
        let from = std::mem::replace(&mut inner.devices[device].shown.ip, to);
        for connection in inner.connections.values_mut() {
            if connection.ip == from {
                connection.ip = to;
            }
        }
    };
    let open = || capture.shared.inner().connections.len();
    let mut held = Vec::new();
    let mut hold = async || -> std::io::Result<usize> {
        let before = open();
        let mut new = Vec::new();
        for _ in 0..60 {
            new.push(TcpStream::connect(at).await?);
        }
        // The port is through with them once all it did not take are closed.
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                new.retain(|stream| {
                    let read = stream.try_read(&mut [0_u8; 1]);
                    read.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
                });
                if before + new.len() == open() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        held.append(&mut new);
        Ok(open())
    };
    // One phone holds all it is let, which is not all there is.
    assert_eq!(hold().await?, 30);
    assert!(capture.status().full);
    moved(0, 9);
    // A second one gets what paired devices are left: eight places stay for a new phone.
    paired(&capture, "127.0.0.1".parse()?, "Second").ok_or("not paired")?;
    assert_eq!(hold().await?, 40);
    moved(1, 10);
    capture.new_code()?;
    let code = capture
        .shared
        .inner()
        .code
        .as_ref()
        .ok_or("no code")?
        .0
        .clone();
    let page = ask(
        at,
        format!("GET /pair/{code} HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"),
    )
    .await?;
    assert!(page.starts_with("HTTP/1.1 303"), "{page}");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_silent_connection_ends() -> TestResult {
    let dir = tempfile::tempdir()?;
    let proxy = running(
        ScopePolicy::default(),
        ProxyStartOptions::default(),
        dir.path(),
    )
    .await?;
    let mut options = PhoneOptions::new("127.0.0.1".parse()?, 0);
    options.connection_idle = Duration::ZERO;
    let capture = proxy.phone_listener(options).await?;
    let mut silent = TcpStream::connect(capture.addr()).await?;
    // Less than the time a request's headers may take, which ends it too.
    let read = tokio::time::timeout(HEAD_TIMEOUT / 2, silent.read(&mut [0_u8; 1])).await?;
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_kept_connection_closed_under_a_phone_is_dialled_again() -> TestResult {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let server = origin.local_addr()?;
    // Answers one request on each connection and closes at the next.
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = sock.read(&mut buf).await;
            });
        }
    });
    let dir = tempfile::tempdir()?;
    let policy = ScopePolicy::new(vec![server.to_string()], vec![], true).for_operator();
    let jar = crate::SessionJarStore::new();
    let options = ProxyStartOptions::default().with_pipeline(
        crate::ProxyPipelineControls::default().with_saved_session_jar(Arc::new(jar)),
    );
    let proxy = running(policy, options, dir.path()).await?;
    let capture = proxy
        .phone_listener(PhoneOptions::new("127.0.0.1".parse()?, 0))
        .await?;
    let (id, password) = paired(&capture, "127.0.0.1".parse()?, "Phone").ok_or("not paired")?;
    capture.set_reaches_this_computer(id, true);
    let auth = credential(&password);
    let mut phone = TcpStream::connect(capture.addr()).await?;
    for n in 0..2 {
        phone
            .write_all(
                format!("GET http://{server}/{n} HTTP/1.1\r\nHost: {server}\r\n{auth}\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\nok") {
            let mut buf = [0_u8; 4096];
            let read = tokio::time::timeout(Duration::from_secs(5), phone.read(&mut buf)).await??;
            answer.extend_from_slice(&buf[..read]);
            let text = String::from_utf8_lossy(&answer);
            assert!(read > 0 && text.starts_with("HTTP/1.1 200"), "{n}: {text}");
        }
    }
    proxy.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn a_request_with_a_list_of_passwords_is_refused_and_counted() -> TestResult {
    let dir = tempfile::tempdir()?;
    let proxy = running(
        ScopePolicy::default(),
        ProxyStartOptions::default(),
        dir.path(),
    )
    .await?;
    let capture = proxy
        .phone_listener(PhoneOptions::new("127.0.0.1".parse()?, 0))
        .await?;
    let at = capture.addr();
    let (_, password) = paired(&capture, "127.0.0.1".parse()?, "Phone").ok_or("not paired")?;
    let asked = |headers: String| {
        ask(
            at,
            format!(
                "GET http://penta-show/x HTTP/1.1\r\nHost: penta-show\r\n{headers}Connection: close\r\n\r\n"
            ),
        )
    };
    // The right one does not pass from a list.
    let list = format!("{}{}", credential("junk"), credential(&password));
    for _ in 0..MAX_FAILURES {
        let answer = asked(list.clone()).await?;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    }
    let answer = asked(credential(&password)).await?;
    assert!(answer.starts_with("HTTP/1.1 429"), "{answer}");
    proxy.shutdown().await;
    Ok(())
}
