//! Listener routing: hosts whose TLS is relayed untouched, and ordered upstream proxy rules.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::upstream_tls::{connect_proxy_tls, proxy_roots};

const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONNECT_RESPONSE_HEAD: usize = 8 * 1024;

/// Destination matcher: `*` (anything), `example.com` (exact) or `*.example.com` (any
/// subdomain), each optionally restricted to one port with a `:port` suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPattern {
    host: HostMatch,
    port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostMatch {
    Any,
    /// An address, which has several spellings.
    Address(IpAddr),
    Exact(String),
    /// Stored with the leading dot, e.g. `.example.com`.
    Suffix(String),
}

impl std::fmt::Display for HostPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.host {
            HostMatch::Any => f.write_str("*")?,
            HostMatch::Address(IpAddr::V6(ip)) if self.port.is_some() => write!(f, "[{ip}]")?,
            HostMatch::Address(ip) => write!(f, "{ip}")?,
            HostMatch::Exact(host) => f.write_str(host)?,
            HostMatch::Suffix(suffix) => write!(f, "*{suffix}")?,
        }
        match self.port {
            Some(port) => write!(f, ":{port}"),
            None => Ok(()),
        }
    }
}

impl HostPattern {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return Err("host pattern is empty".to_string());
        }
        let (host, port) = split_port(&trimmed)?;
        if host.is_empty() {
            return Err(format!("host pattern '{raw}' has no host"));
        }
        let host = if host == "*" {
            HostMatch::Any
        } else if let Some(rest) = host.strip_prefix("*.") {
            check_host_chars(raw, rest)?;
            HostMatch::Suffix(format!(".{rest}"))
        } else if let Ok(ip) = host.parse() {
            HostMatch::Address(ip)
        } else {
            check_host_chars(raw, host)?;
            HostMatch::Exact(host.to_string())
        };
        Ok(Self { host, port })
    }

    /// What sorts a more exact pattern before a wider one.
    pub(crate) fn breadth(&self) -> impl Ord + use<> {
        let domain = match &self.host {
            HostMatch::Address(_) | HostMatch::Exact(_) => (0, 0),
            HostMatch::Suffix(suffix) => (1, usize::MAX - suffix.len()),
            HostMatch::Any => (2, 0),
        };
        (domain, self.port.is_none())
    }

    /// Whether it names hosts: not `*`, and not an address in any spelling.
    pub(crate) fn is_for_names(&self) -> bool {
        match &self.host {
            HostMatch::Any | HostMatch::Address(_) => false,
            HostMatch::Exact(host) => {
                !host.contains(':') && matches!(url::Host::parse(host), Ok(url::Host::Domain(_)))
            }
            HostMatch::Suffix(_) => true,
        }
    }

    #[must_use]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        if self.port.is_some_and(|p| p != port) {
            return false;
        }
        let host = host.trim_matches(['[', ']']).trim_end_matches('.');
        match &self.host {
            HostMatch::Any => true,
            HostMatch::Address(want) => host.parse::<IpAddr>() == Ok(*want),
            HostMatch::Exact(want) => host.eq_ignore_ascii_case(want),
            HostMatch::Suffix(suffix) => {
                host.len() > suffix.len()
                    && host
                        .get(host.len() - suffix.len()..)
                        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
            }
        }
    }
}

fn split_port(pattern: &str) -> Result<(&str, Option<u16>), String> {
    let (host, port) = if let Some(rest) = pattern.strip_prefix('[') {
        let Some((inner, tail)) = rest.split_once(']') else {
            return Err(format!("host pattern '{pattern}' has an unclosed '['"));
        };
        let port = tail.strip_prefix(':');
        if port.is_none() && !tail.is_empty() {
            return Err(format!(
                "host pattern '{pattern}' has something other than a ':port' after the ']'"
            ));
        }
        (inner, port)
    } else if pattern.matches(':').count() == 1 {
        let (host, port) = pattern.split_once(':').unwrap_or((pattern, ""));
        (host, Some(port))
    } else {
        (pattern, None)
    };
    let port = port
        .map(|p| {
            p.parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("host pattern '{pattern}' has an invalid port"))
        })
        .transpose()?;
    Ok((host, port))
}

fn check_host_chars(raw: &str, host: &str) -> Result<(), String> {
    let ok = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if ok && !host.starts_with('.') && !host.ends_with('.') {
        Ok(())
    } else {
        Err(format!(
            "host pattern '{raw}' must be a host name, '*.domain' or '*'"
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamProxyKind {
    Http,
    /// An HTTP proxy reached over TLS; its certificate is always verified.
    Https,
    Socks5,
}

/// An upstream proxy the listener forwards through. `Debug` never shows the password.
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamProxy {
    kind: UpstreamProxyKind,
    host: String,
    port: u16,
    credentials: Option<(String, String)>,
    /// Certificate authorities trusted for this proxy's own certificate, beside the public ones.
    ca: Vec<CertificateDer<'static>>,
}

impl fmt::Debug for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxy")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.credentials.as_ref().map(|(user, _)| user))
            .finish()
    }
}

impl fmt::Display for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.kind {
            UpstreamProxyKind::Http => "http",
            UpstreamProxyKind::Https => "https",
            UpstreamProxyKind::Socks5 => "socks5",
        };
        if self.host.contains(':') {
            write!(f, "{scheme}://[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{scheme}://{}:{}", self.host, self.port)
        }
    }
}

impl UpstreamProxy {
    pub fn new(kind: UpstreamProxyKind, host: &str, port: u16) -> Result<Self, String> {
        let host = host.trim().trim_matches(['[', ']']);
        if host.is_empty()
            || host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | '\\'))
        {
            return Err(format!("upstream proxy host '{host}' is invalid"));
        }
        if port == 0 {
            return Err("upstream proxy port must be non-zero".to_string());
        }
        Ok(Self {
            kind,
            host: host.to_string(),
            port,
            credentials: None,
            ca: Vec::new(),
        })
    }

    /// Also trust the certificate authorities in `pem` for this proxy's own certificate, as for a
    /// company proxy that signs with a private one. Only an HTTPS proxy has a certificate.
    pub fn with_ca_pem(mut self, pem: &str) -> Result<Self, String> {
        let unusable = |why: &str| {
            format!("the CA certificate of upstream proxy {self} cannot be used: {why}")
        };
        if self.kind != UpstreamProxyKind::Https {
            return Err(unusable("only an HTTPS proxy takes one"));
        }
        // What is given here is saved in the settings, which hold no secrets.
        if pem.contains("PRIVATE KEY") {
            return Err(unusable(
                "it holds a private key; give the certificate alone",
            ));
        }
        let ca = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| unusable(&e.to_string()))?;
        if ca.is_empty() {
            return Err(unusable("no PEM certificate in it"));
        }
        proxy_roots(&ca).map_err(|e| unusable(&e.to_string()))?;
        self.ca = ca;
        Ok(self)
    }

    pub(crate) fn ca(&self) -> &[CertificateDer<'static>] {
        &self.ca
    }

    /// Attach username/password authentication (HTTP Basic, or SOCKS5 RFC 1929).
    pub fn with_credentials(mut self, user: &str, password: &str) -> Result<Self, String> {
        if self.kind == UpstreamProxyKind::Socks5 && (user.len() > 255 || password.len() > 255) {
            return Err("SOCKS5 username and password are limited to 255 bytes".to_string());
        }
        self.credentials = Some((user.to_string(), password.to_string()));
        Ok(self)
    }

    #[must_use]
    pub const fn kind(&self) -> UpstreamProxyKind {
        self.kind
    }

    /// Plain HTTP through an HTTP proxy uses an absolute-form request on the proxy connection;
    /// everything else gets a tunnel to the destination first.
    pub(crate) fn forwards_absolute_form(&self, tunnel: bool) -> bool {
        self.kind != UpstreamProxyKind::Socks5 && !tunnel
    }

    pub(crate) fn proxy_authorization(&self) -> Option<String> {
        let (user, password) = self.credentials.as_ref()?;
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        Some(format!("Basic {encoded}"))
    }

    /// The proxy's own host (unbracketed) and port, to be resolved and pinned before a dial.
    pub(crate) fn endpoint(&self) -> (&str, u16) {
        (&self.host, self.port)
    }

    pub(crate) fn credentials(&self) -> Option<(&str, &str)> {
        let (user, password) = self.credentials.as_ref()?;
        Some((user, password))
    }

    async fn handshake(
        &self,
        tcp: TcpStream,
        host: &str,
        port: u16,
        tunnel: bool,
    ) -> std::io::Result<RouteStream> {
        let host = host.trim_matches(['[', ']']);
        // The host goes into the request as written: nothing but a name or an address.
        if !is_host_name(host) && host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(proxy_error(&format!(
                "{host:?} is not a host name or address to ask an upstream proxy for"
            )));
        }
        // TLS comes first: the sign-in below goes only to a proxy whose certificate verified.
        let mut stream = match self.kind {
            UpstreamProxyKind::Https => RouteStream::Tls(Box::new(
                connect_proxy_tls(tcp, &self.host, &self.ca).await?,
            )),
            UpstreamProxyKind::Http | UpstreamProxyKind::Socks5 => RouteStream::Plain(tcp),
        };
        match self.kind {
            UpstreamProxyKind::Http | UpstreamProxyKind::Https if tunnel => {
                self.http_connect(&mut stream, host, port).await?;
            }
            UpstreamProxyKind::Http | UpstreamProxyKind::Https => {}
            UpstreamProxyKind::Socks5 => self.socks5_connect(&mut stream, host, port).await?,
        }
        Ok(stream)
    }

    async fn http_connect(
        &self,
        stream: &mut RouteStream,
        host: &str,
        port: u16,
    ) -> std::io::Result<()> {
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(auth) = self.proxy_authorization() {
            head.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await?;

        // Byte-at-a-time so nothing after the header (the destination's first bytes) is consumed.
        let mut response = Vec::with_capacity(256);
        while !response.ends_with(b"\r\n\r\n") {
            if response.len() >= MAX_CONNECT_RESPONSE_HEAD {
                return Err(proxy_error(
                    "upstream proxy CONNECT response header is too large",
                ));
            }
            response.push(stream.read_u8().await?);
        }
        let status_line = String::from_utf8_lossy(&response);
        let status_line = status_line.lines().next().unwrap_or_default();
        let status = status_line.split_whitespace().nth(1).unwrap_or_default();
        if status.starts_with('2') {
            Ok(())
        } else {
            Err(proxy_error(&format!(
                "upstream proxy refused CONNECT {authority}: {status_line}"
            )))
        }
    }

    async fn socks5_connect(
        &self,
        stream: &mut RouteStream,
        host: &str,
        port: u16,
    ) -> std::io::Result<()> {
        let methods: &[u8] = if self.credentials.is_some() {
            &[0x00, 0x02]
        } else {
            &[0x00]
        };
        let mut greeting = vec![0x05, u8::try_from(methods.len()).unwrap_or(1)];
        greeting.extend_from_slice(methods);
        stream.write_all(&greeting).await?;
        let mut choice = [0_u8; 2];
        stream.read_exact(&mut choice).await?;
        match choice {
            [0x05, 0x00] => {}
            [0x05, 0x02] => {
                let Some((user, password)) = &self.credentials else {
                    return Err(proxy_error(
                        "SOCKS5 proxy asked for credentials that are not set",
                    ));
                };
                let mut auth = vec![0x01, u8::try_from(user.len()).unwrap_or(u8::MAX)];
                auth.extend_from_slice(user.as_bytes());
                auth.push(u8::try_from(password.len()).unwrap_or(u8::MAX));
                auth.extend_from_slice(password.as_bytes());
                stream.write_all(&auth).await?;
                let mut status = [0_u8; 2];
                stream.read_exact(&mut status).await?;
                if status[1] != 0x00 {
                    return Err(proxy_error(
                        "SOCKS5 proxy rejected the username or password",
                    ));
                }
            }
            _ => {
                return Err(proxy_error(
                    "SOCKS5 proxy offered no acceptable authentication method",
                ));
            }
        }

        let mut request = vec![0x05, 0x01, 0x00];
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                request.push(0x01);
                request.extend_from_slice(&ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                request.push(0x04);
                request.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                let len = u8::try_from(host.len())
                    .map_err(|_| proxy_error("destination host name is too long for SOCKS5"))?;
                request.push(0x03);
                request.push(len);
                request.extend_from_slice(host.as_bytes());
            }
        }
        request.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&request).await?;

        let mut reply = [0_u8; 4];
        stream.read_exact(&mut reply).await?;
        if reply[1] != 0x00 {
            return Err(proxy_error(&format!(
                "SOCKS5 proxy could not reach {host}:{port} (reply code {})",
                reply[1]
            )));
        }
        let bound_len = match reply[3] {
            0x01 => 4,
            0x04 => 16,
            0x03 => usize::from(stream.read_u8().await?),
            _ => return Err(proxy_error("SOCKS5 proxy sent an unknown address type")),
        };
        let mut bound = vec![0_u8; bound_len + 2];
        stream.read_exact(&mut bound).await?;
        Ok(())
    }
}

/// The connection a [`crate::Route`] gives: the socket itself, or TLS to an HTTPS proxy around
/// it. What goes over it reaches the destination or the proxy.
#[derive(Debug)]
pub enum RouteStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl RouteStream {
    /// The socket underneath.
    #[must_use]
    pub fn tcp(&self) -> &TcpStream {
        match self {
            Self::Plain(tcp) => tcp,
            Self::Tls(tls) => tls.get_ref().0,
        }
    }
}

impl AsyncRead for RouteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(tcp) => Pin::new(tcp).poll_read(cx, buf),
            Self::Tls(tls) => Pin::new(tls).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RouteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(tcp) => Pin::new(tcp).poll_write(cx, buf),
            Self::Tls(tls) => Pin::new(tls).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(tcp) => Pin::new(tcp).poll_flush(cx),
            Self::Tls(tls) => Pin::new(tls).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(tcp) => Pin::new(tcp).poll_shutdown(cx),
            Self::Tls(tls) => Pin::new(tls).poll_shutdown(cx),
        }
    }
}

/// An upstream proxy whose own address was resolved and passed the SSRF rules; the only way
/// to dial one. Built by `ProxyPipelineControls::pin_routed_proxy`.
#[derive(Debug, Clone)]
pub(crate) struct PinnedProxy {
    proxy: UpstreamProxy,
    addrs: Vec<SocketAddr>,
}

impl PinnedProxy {
    pub(crate) const fn new(proxy: UpstreamProxy, addrs: Vec<SocketAddr>) -> Self {
        Self { proxy, addrs }
    }

    pub(crate) const fn proxy(&self) -> &UpstreamProxy {
        &self.proxy
    }

    pub(crate) fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// Connect to the proxy's pinned address and, when `tunnel` is set or the proxy is SOCKS5,
    /// open a tunnel to `host:port`. The destination name is handed to the proxy, which
    /// resolves it. `limit` replaces the time this may take.
    pub(crate) async fn dial(
        &self,
        host: &str,
        port: u16,
        tunnel: bool,
        limit: Option<Duration>,
    ) -> std::io::Result<RouteStream> {
        tokio::time::timeout(limit.unwrap_or(UPSTREAM_DIAL_TIMEOUT), async {
            let stream = TcpStream::connect(self.addrs.as_slice()).await?;
            self.proxy.handshake(stream, host, port, tunnel).await
        })
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream proxy timed out")
        })?
    }
}

/// ASCII letters, digits, `.`, `-` and `_` only: a DNS name (IDNs as punycode) or an IPv4
/// address.
pub(crate) fn is_host_name(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn proxy_error(msg: &str) -> std::io::Error {
    std::io::Error::other(msg.to_string())
}

/// Where a rule sends matching destinations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamHop {
    Direct,
    Proxy(UpstreamProxy),
    /// Nowhere, for this reason: the proxy the rule names cannot be used.
    Refuse(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamRule {
    pub destination: HostPattern,
    pub hop: UpstreamHop,
}

/// Port a TLS client that connects to the listener directly (invisible proxying, no CONNECT)
/// is forwarded to; the host comes from the ClientHello's SNI.
pub const DEFAULT_INVISIBLE_TLS_PORT: u16 = 443;

/// Listener routing applied to every connection; replaceable while the proxy runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerRouting {
    /// CONNECT targets (and invisible TLS SNI hosts) matching any pattern are tunneled without
    /// TLS interception or recording.
    pub tls_passthrough: Vec<HostPattern>,
    /// Ordered rules; the first matching destination wins, and no match means a direct dial.
    pub upstream_rules: Vec<UpstreamRule>,
    /// Target port for invisible TLS clients; see [`DEFAULT_INVISIBLE_TLS_PORT`].
    pub invisible_tls_port: u16,
}

impl Default for ListenerRouting {
    fn default() -> Self {
        Self {
            tls_passthrough: Vec::new(),
            upstream_rules: Vec::new(),
            invisible_tls_port: DEFAULT_INVISIBLE_TLS_PORT,
        }
    }
}

impl ListenerRouting {
    #[must_use]
    pub fn is_tls_passthrough(&self, host: &str, port: u16) -> bool {
        self.tls_passthrough.iter().any(|p| p.matches(host, port))
    }

    /// Whether any rule sends traffic through an upstream proxy.
    #[must_use]
    pub fn uses_upstream_proxy(&self) -> bool {
        self.upstream_rules
            .iter()
            .any(|rule| matches!(rule.hop, UpstreamHop::Proxy(_) | UpstreamHop::Refuse(_)))
    }

    /// The upstream proxy for `host:port`, or `None` to connect directly.
    ///
    /// # Errors
    /// The reason of the matching rule that refuses.
    pub fn upstream_for(&self, host: &str, port: u16) -> Result<Option<&UpstreamProxy>, &str> {
        let rule = self
            .upstream_rules
            .iter()
            .find(|rule| rule.destination.matches(host, port));
        match rule.map(|rule| &rule.hop) {
            None | Some(UpstreamHop::Direct) => Ok(None),
            Some(UpstreamHop::Proxy(proxy)) => Ok(Some(proxy)),
            Some(UpstreamHop::Refuse(reason)) => Err(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_proxy_request_is_never_written_for_a_malformed_host() -> std::io::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let proxy = UpstreamProxy::new(UpstreamProxyKind::Http, "127.0.0.1", addr.port())
            .map_err(std::io::Error::other)?;
        let stream = TcpStream::connect(addr).await?;
        let (mut accepted, _) = listener.accept().await?;
        let host = "a.test\r\nX-Injected: 1";
        assert!(proxy.handshake(stream, host, 80, true).await.is_err());
        let mut sent = Vec::new();
        accepted.read_to_end(&mut sent).await?;
        assert!(sent.is_empty(), "{sent:?}");
        Ok(())
    }

    fn rule(pattern: &str, hop: UpstreamHop) -> UpstreamRule {
        UpstreamRule {
            destination: HostPattern::parse(pattern).unwrap_or_else(|e| panic!("{e}")),
            hop,
        }
    }

    #[test]
    fn patterns_match_exact_wildcard_and_port() -> Result<(), String> {
        let exact = HostPattern::parse("Api.Example.com")?;
        assert!(exact.matches("api.example.com", 443));
        assert!(!exact.matches("x.api.example.com", 443));

        let wild = HostPattern::parse("*.example.com")?;
        assert!(wild.matches("a.b.example.com", 80));
        assert!(!wild.matches("example.com", 80));
        assert!(!wild.matches("badexample.com", 80));

        let ported = HostPattern::parse("*.example.com:8443")?;
        assert!(ported.matches("a.example.com", 8443));
        assert!(!ported.matches("a.example.com", 443));

        assert!(HostPattern::parse("[::1]:8080")?.matches("[::1]", 8080));
        assert!(HostPattern::parse("[::1]8080").is_err());
        for spelling in ["2001:0db8:0::1", "[2001:DB8::0:1]", "[2001:db8::1]:443"] {
            let address = HostPattern::parse(spelling)?;
            assert!(address.matches("[2001:db8::1]", 443), "{spelling}");
            assert!(address.matches("2001:db8:0:0::1", 443), "{spelling}");
            assert!(!address.matches("[2001:db8::2]", 443), "{spelling}");
            assert_eq!(HostPattern::parse(&address.to_string())?, address);
        }
        assert!(HostPattern::parse("*")?.matches("anything.test", 1));
        assert!(HostPattern::parse("exa mple.com").is_err());
        assert!(HostPattern::parse("host:0").is_err());
        Ok(())
    }

    #[test]
    fn first_matching_rule_wins_and_unmatched_hosts_go_direct() -> Result<(), String> {
        let corp = UpstreamProxy::new(UpstreamProxyKind::Http, "10.0.0.5", 3128)?;
        let tor = UpstreamProxy::new(UpstreamProxyKind::Socks5, "127.0.0.1", 9050)?;
        let routing = ListenerRouting {
            tls_passthrough: Vec::new(),
            upstream_rules: vec![
                rule("intranet.corp", UpstreamHop::Direct),
                rule("*.corp", UpstreamHop::Proxy(corp.clone())),
                rule("*.onion", UpstreamHop::Proxy(tor.clone())),
                rule("*.corp", UpstreamHop::Proxy(tor)),
            ],
            ..ListenerRouting::default()
        };
        assert_eq!(routing.upstream_for("intranet.corp", 443), Ok(None));
        assert_eq!(routing.upstream_for("git.corp", 443), Ok(Some(&corp)));
        assert_eq!(routing.upstream_for("example.com", 443), Ok(None));
        Ok(())
    }

    #[test]
    fn debug_output_hides_the_password() -> Result<(), String> {
        let proxy = UpstreamProxy::new(UpstreamProxyKind::Http, "proxy.test", 8080)?
            .with_credentials("alice", "hunter2")?;
        let shown = format!("{proxy:?} {proxy}");
        assert!(shown.contains("alice"));
        assert!(!shown.contains("hunter2"));
        Ok(())
    }
}
