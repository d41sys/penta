//! The one way out to a target: [`route`] checks and pins where a send goes, [`Route`] connects
//! it. Both apply the workspace's [`Upstream`].

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};

use domain::HeaderList;
use policy::{
    ActionRisk, AssetInterceptRule, DnsPinError, PinnedResolver, ScopePolicy,
    check_asset_intercept_rules, is_denied_metadata_hostname,
};
use thiserror::Error;
use tokio::net::TcpStream;

use crate::ca::ClientIdentity;
use crate::egress::ProxyPipelineControls;
use crate::routing::{PinnedProxy, RouteStream, UpstreamProxy, UpstreamProxyKind};
use crate::upstream::{Upstream, is_interface_address, reaches_ip};
use crate::upstream_tls::{UpstreamTls, config_trusting_proxy_ca, connect_upstream_tls};

#[derive(Debug, Error)]
pub enum RouteError {
    /// The scope or the address rules refused the destination, or its name did not resolve.
    #[error(transparent)]
    Target(#[from] DnsPinError),
    /// An asset rule blocked the destination, or the upstream proxy may not be used.
    #[error("{0}")]
    Refused(String),
    /// The destination is a port Penta itself listens at.
    #[error("{0}")]
    Own(String),
}

impl RouteError {
    /// The destination's name has no address here: the send failed, nothing refused it.
    pub(crate) fn is_unresolved(&self) -> bool {
        matches!(
            self,
            Self::Target(DnsPinError::ResolveFailed { .. } | DnsPinError::NoAddresses { .. })
        )
    }
}

/// What a paired device's requests may use of this computer and of the person.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Grant {
    /// Services that run on this computer.
    pub this_computer: bool,
    /// The person's saved session cookies, vault values and client certificates.
    pub sessions: bool,
}

/// Whether a connection to `ip` stays on this computer.
pub(crate) fn is_this_computer(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback()
        || ip.is_unspecified()
        // "This network": some systems take it for themselves.
        || matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 0)
        || is_interface_address(ip)
}

/// What a port this process listens at is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Listens {
    /// A browser crawl's way in: relayed to it, any client would pass for the crawler and get
    /// round Intercept.
    Crawl,
    /// A proxy: a request relayed to it comes back, again and again.
    Proxy,
}

/// The listeners this process has open.
static OWN_PORTS: RwLock<Vec<(Listens, SocketAddr)>> = RwLock::new(Vec::new());

/// A port this process listens at. While this is held no [`Route`] leads there.
#[derive(Debug)]
pub(crate) struct OwnPort((Listens, SocketAddr));

impl OwnPort {
    /// The port of one browser crawl.
    pub(crate) fn crawl(addr: SocketAddr) -> Self {
        Self::claim((Listens::Crawl, addr))
    }

    /// A proxy listener bound to `addr`.
    pub(crate) fn proxy(addr: SocketAddr) -> Self {
        Self::claim((Listens::Proxy, addr))
    }

    fn claim(own: (Listens, SocketAddr)) -> Self {
        OWN_PORTS
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(own);
        Self(own)
    }
}

impl Drop for OwnPort {
    fn drop(&mut self) {
        let mut ports = OWN_PORTS.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = ports.iter().position(|own| *own == self.0) {
            ports.swap_remove(at);
        }
    }
}

/// Why a connection to `addr` would arrive at one of this process's own listeners.
fn own_listener_at(addr: SocketAddr) -> Option<String> {
    let ip = addr.ip().to_canonical();
    let ports = OWN_PORTS.read().unwrap_or_else(PoisonError::into_inner);
    ports
        .iter()
        .filter(|(_, bound)| bound.port() == addr.port())
        .find_map(|&(what, bound)| match what {
            Listens::Crawl => (ip.is_loopback() || ip.is_unspecified())
                .then(|| format!("{addr} is a port Penta opened for its browser crawl")),
            Listens::Proxy => reaches_ip(ip, bound.ip()).then(|| {
                format!("{addr} is Penta's own proxy: a request to it would come back to Penta")
            }),
        })
}

fn check_not_own(addrs: &[SocketAddr]) -> Result<(), String> {
    addrs
        .iter()
        .find_map(|&addr| own_listener_at(addr))
        .map_or(Ok(()), Err)
}

/// What a kept connection must have in common with a [`Route`] for a request to go out on it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ReuseKey {
    host: String,
    port: u16,
    proxy: Option<String>,
    /// The certificate presented, by its digest.
    client_cert: Option<String>,
    strict_tls: bool,
    named: Option<String>,
}

/// A checked, pinned way to one `host:port`.
#[derive(Debug, Clone)]
pub struct Route {
    /// Unbracketed.
    host: String,
    port: u16,
    /// The destination's pinned addresses; empty when only the upstream proxy resolves it.
    addrs: Vec<SocketAddr>,
    via: Option<PinnedProxy>,
    identity: Option<Arc<ClientIdentity>>,
    strict_tls: bool,
    /// Hosts nothing may name, though this route goes elsewhere.
    host_rules: Vec<AssetInterceptRule>,
    /// The upstream proxy is asked for the checked address, not the name (see
    /// [`Self::asking_for_checked_address`]).
    checked_address: bool,
    /// The host the TLS handshake asks for instead of `host` (see [`Self::naming`]).
    named: Option<String>,
}

/// `pipeline` with the host rules `upstream` carries added to its own.
fn with_host_rules<'a>(
    pipeline: Option<&'a ProxyPipelineControls>,
    upstream: &Upstream,
) -> Cow<'a, ProxyPipelineControls> {
    let mut pipeline = pipeline.map_or_else(Cow::default, Cow::Borrowed);
    if !upstream.host_rules.is_empty() {
        pipeline
            .to_mut()
            .intercept_rules
            .extend_from_slice(&upstream.host_rules);
    }
    pipeline
}

/// Where a send to `host:port` goes under `policy`, `pipeline`'s asset rules and `upstream`.
///
/// A name the policy allows that does not resolve here is still sent to an upstream proxy, which
/// resolves it on its side (an internal name, say). Every other refusal stops the send.
///
/// # Errors
/// The destination or the upstream proxy is refused.
pub async fn route(
    policy: &ScopePolicy,
    resolver: &PinnedResolver,
    pipeline: Option<&ProxyPipelineControls>,
    upstream: &Upstream,
    host: &str,
    port: u16,
    risk: ActionRisk,
) -> Result<Route, RouteError> {
    let bare = host.trim_matches(['[', ']']);
    let host_port = host_port(bare, port);
    let pipeline = &*with_host_rules(pipeline, upstream);
    let asset = |ip: Option<IpAddr>| {
        pipeline
            .check_asset_intercept(&host_port, ip)
            .map_err(RouteError::Refused)
    };
    asset(None)?;
    let way = Way::to(upstream, bare, port)?;
    let addrs = match resolver.resolve_and_pin(policy, host, port, risk).await {
        Ok(addrs) => addrs,
        Err(DnsPinError::ResolveFailed { .. } | DnsPinError::NoAddresses { .. })
            if way.proxy.is_some() && proxy_may_resolve(bare) =>
        {
            Vec::new()
        }
        Err(err) => return Err(err.into()),
    };
    for addr in &addrs {
        asset(Some(addr.ip()))?;
    }
    finish(policy, resolver, pipeline, way, bare, port, addrs).await
}

/// Why a connection to `target` (`host:port`) that was let through when it was opened may not
/// stay open under `policy`, the scope in force now. `browsing`: hosts outside the scope are
/// relayed, and a signed scope's dates are not about them.
pub(crate) fn no_longer_allowed(
    policy: &ScopePolicy,
    target: &str,
    browsing: bool,
) -> Option<String> {
    if policy.denies(target) {
        return Some(format!("target '{target}' matches workspace denylist"));
    }
    let bare = target.rsplit_once(':').map_or(target, |(host, _)| host);
    if policy.in_scope(target) || policy.in_scope(bare) {
        return policy.signed_refusal();
    }
    (!browsing).then(|| format!("target '{target}' is outside workspace scope"))
}

/// Where the traffic of a host outside the scope goes when it is only relayed, never recorded:
/// the address rules of authorized browsing, then the upstream proxy whose rule matches, if any.
/// Such a name must resolve here; it is never left to the proxy. The proxy still resolves the
/// name it is given itself, so its answer can differ from the one checked here.
pub(crate) async fn browse(
    policy: &ScopePolicy,
    resolver: &PinnedResolver,
    pipeline: &ProxyPipelineControls,
    upstream: &Upstream,
    host: &str,
    port: u16,
) -> Result<Route, RouteError> {
    let bare = host.trim_matches(['[', ']']);
    let host_port = host_port(bare, port);
    let pipeline = &*with_host_rules(Some(pipeline), upstream);
    let way = Way::to(upstream, bare, port)?;
    let addrs = resolver
        .resolve_for_authorized_browsing(policy, &pipeline.intercept_rules, host, port)
        .await?;
    for addr in &addrs {
        pipeline
            .check_asset_intercept(&host_port, Some(addr.ip()))
            .map_err(RouteError::Refused)?;
    }
    finish(policy, resolver, pipeline, way, bare, port, addrs).await
}

/// What [`Upstream`] saves for one destination, read before anything is resolved or sent.
struct Way<'a> {
    proxy: Option<&'a UpstreamProxy>,
    identity: Option<&'a Arc<ClientIdentity>>,
    strict_tls: bool,
}

impl<'a> Way<'a> {
    fn to(upstream: &'a Upstream, bare: &str, port: u16) -> Result<Self, RouteError> {
        let refused = |reason: &str| RouteError::Refused(reason.to_string());
        Ok(Self {
            proxy: upstream.proxy_for(bare, port).map_err(refused)?,
            identity: upstream.client_identity_for(bare, port).map_err(refused)?,
            strict_tls: upstream.verifies_tls(),
        })
    }
}

fn host_port(bare: &str, port: u16) -> String {
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

/// The route to a destination already checked: its upstream proxy pinned, if a rule matches.
async fn finish(
    policy: &ScopePolicy,
    resolver: &PinnedResolver,
    pipeline: &ProxyPipelineControls,
    way: Way<'_>,
    bare: &str,
    port: u16,
    addrs: Vec<SocketAddr>,
) -> Result<Route, RouteError> {
    check_not_own(&addrs).map_err(RouteError::Own)?;
    let via = match way.proxy {
        Some(proxy) => Some(
            pipeline
                .pin_routed_proxy(resolver, policy, proxy)
                .await
                .map_err(RouteError::Refused)?,
        ),
        None => None,
    };
    Ok(Route {
        host: bare.to_string(),
        port,
        addrs,
        via,
        identity: way.identity.cloned(),
        strict_tls: way.strict_tls,
        host_rules: pipeline.intercept_rules.clone(),
        checked_address: false,
        named: None,
    })
}

/// Whether a name that does not resolve here may be left to the proxy: a plain host name (no
/// byte that could write into the proxy's request), not a metadata name, and not an address in a short or numeric spelling the proxy could read as one.
#[must_use]
pub fn proxy_may_resolve(host: &str) -> bool {
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    let numeric = !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || last.starts_with("0x")
            || last.starts_with("0X"));
    !numeric && crate::routing::is_host_name(host) && !is_denied_metadata_hostname(host)
}

impl Route {
    /// Whether this route ends, or may end, on this computer: by its name, by an address it
    /// resolved to, or because an upstream proxy here is left to resolve it.
    pub(crate) fn reaches_this_computer(&self) -> bool {
        let here = |host: &str| {
            crate::upstream::is_this_machine(host, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
                || host
                    .trim_matches(['[', ']'])
                    .parse()
                    .is_ok_and(is_this_computer)
        };
        here(&self.host)
            || self.addrs.iter().any(|addr| is_this_computer(addr.ip()))
            || self.addrs.is_empty() && self.proxy_is_here()
    }

    /// Whether the upstream proxy of this route runs on this computer.
    pub(crate) fn proxy_is_here(&self) -> bool {
        self.via.as_ref().is_some_and(|via| {
            let name = via.proxy().endpoint().0;
            crate::upstream::is_this_machine(name, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
                || name
                    .trim_matches(['[', ']'])
                    .parse()
                    .is_ok_and(is_this_computer)
                || via.addrs().iter().any(|addr| is_this_computer(addr.ip()))
        })
    }

    /// This route asking its upstream proxy for the address checked here. A proxy given the name
    /// resolves it again, and on this computer that answer could name a service of this
    /// computer. The name stays in `Host` and in the TLS handshake, so the proxy is asked for a
    /// tunnel: it would put the address into `Host` of a request it forwards itself.
    #[must_use]
    pub(crate) fn asking_for_checked_address(mut self) -> Self {
        self.checked_address = true;
        self
    }

    /// The upstream proxy that is sent the request in absolute form, when one is.
    pub(crate) fn absolute_form_proxy(&self, tunnel: bool) -> Option<&UpstreamProxy> {
        self.proxy()
            .filter(|proxy| !self.checked_address && proxy.forwards_absolute_form(tunnel))
    }

    /// Whether a request on this route may carry `headers`: the server may answer for the host
    /// its `Host` names instead of the one connected to.
    pub(crate) fn check_asked_host(&self, headers: &HeaderList) -> Result<(), RouteError> {
        headers
            .get_all("host")
            .try_for_each(|named| self.check_named(named))
    }

    /// Whether a request on this route may name `host`.
    pub(crate) fn check_named(&self, host: &str) -> Result<(), RouteError> {
        check_asset_intercept_rules(&self.host_rules, host.trim(), None)
            .map_err(RouteError::Refused)
    }

    /// The destination's host (unbracketed) and port.
    /// Read from this route and nothing else, so a connection is reused only by a request that
    /// would have opened it the same way.
    pub(crate) fn reuse_key(&self) -> ReuseKey {
        ReuseKey {
            host: self.host.clone(),
            port: self.port,
            proxy: self.proxy().map(ToString::to_string),
            client_cert: self.identity().map(|i| i.leaf_sha256().to_string()),
            strict_tls: self.strict_tls(),
            named: self.named.clone(),
        }
    }

    /// The destination's pinned addresses; empty when only the upstream proxy knows them.
    #[must_use]
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// The destination's first pinned address; `None` when only the upstream proxy knows it.
    #[must_use]
    pub fn addr(&self) -> Option<SocketAddr> {
        self.addrs.first().copied()
    }

    /// The upstream proxy that carries this route.
    #[must_use]
    pub fn proxy(&self) -> Option<&UpstreamProxy> {
        self.via.as_ref().map(PinnedProxy::proxy)
    }

    /// This route without the client certificate saved for its destination, for a request that
    /// asks for another host.
    #[must_use]
    pub(crate) fn without_identity(mut self) -> Self {
        self.identity = None;
        self
    }

    /// This route asking the server it goes to for `host` in the TLS handshake, as a client of
    /// that virtual host does; the certificate is checked for that name. The client certificate
    /// saved for the destination is not shown to it. The caller has checked `host`.
    #[must_use]
    pub(crate) fn naming(self, host: &str) -> Self {
        Self {
            named: Some(host.to_string()),
            ..self.without_identity()
        }
    }

    pub(crate) fn identity(&self) -> Option<&Arc<ClientIdentity>> {
        self.identity.as_ref()
    }

    pub(crate) const fn strict_tls(&self) -> bool {
        self.strict_tls
    }

    /// The address of the destination `stream` reaches, as History records it: empty when only
    /// the upstream proxy knows it.
    #[must_use]
    pub fn remote_ip(&self, stream: &RouteStream) -> String {
        let addr = match &self.via {
            Some(_) => self.addr(),
            None => stream.tcp().peer_addr().ok(),
        };
        addr.map(|a| a.ip().to_string()).unwrap_or_default()
    }

    /// A stream to the destination: to a pinned address, or through the upstream proxy. With
    /// `tunnel` false an HTTP proxy connection is left open for an absolute-form request.
    ///
    /// # Errors
    /// The connection failed; a proxy failure names the proxy.
    pub async fn connect(&self, tunnel: bool) -> std::io::Result<RouteStream> {
        // Again: a listener may have opened since this route was made.
        check_not_own(&self.addrs)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
        match &self.via {
            Some(via) => {
                let address = self.addr().filter(|_| self.checked_address);
                let (host, tunnel) = match address {
                    Some(address) => (address.ip().to_string(), true),
                    None => (self.host.clone(), tunnel),
                };
                via.dial(&host, self.port, tunnel).await.map_err(|e| {
                    let why = if address.is_some() {
                        ": a device that may not reach this computer is sent through a proxy on this computer only by a tunnel to the checked address"
                    } else {
                        ""
                    };
                    std::io::Error::new(
                        e.kind(),
                        format!("upstream proxy {} failed: {e}{why}", via.proxy()),
                    )
                })
            }
            None => TcpStream::connect(self.addrs.as_slice())
                .await
                .map(RouteStream::Plain),
        }
    }

    /// TLS over `tcp` with the workspace's client certificate and certificate checking.
    pub(crate) async fn tls(
        &self,
        tcp: RouteStream,
        alpn: &[&[u8]],
    ) -> std::io::Result<UpstreamTls> {
        connect_upstream_tls(
            tcp,
            self.named.as_deref().unwrap_or(&self.host),
            alpn,
            self.identity.as_deref(),
            self.strict_tls,
        )
        .await
    }

    /// An HTTP client that can only reach this route: pinned addresses, the upstream proxy and
    /// its sign-in, the client certificate, no redirects and no proxy from the environment. It
    /// verifies the server certificate, whatever the workspace setting says, and an HTTPS proxy's.
    ///
    /// # Errors
    /// The proxy or the client certificate cannot be used.
    pub fn http_client(&self) -> Result<reqwest::ClientBuilder, String> {
        let mut client = reqwest::Client::builder()
            .use_rustls_tls()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        if !self.addrs.is_empty() {
            client = client.resolve_to_addrs(&self.host, &self.addrs);
        }
        if let Some(via) = &self.via {
            let proxy = via.proxy();
            let (host, port) = proxy.endpoint();
            // `socks5h` hands the proxy the name, never an address resolved here.
            let scheme = match proxy.kind() {
                UpstreamProxyKind::Http => "http",
                UpstreamProxyKind::Https => "https",
                UpstreamProxyKind::Socks5 => "socks5h",
            };
            let authority = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let mut hop = reqwest::Proxy::all(format!("{scheme}://{authority}"))
                .map_err(|e| format!("upstream proxy {proxy} cannot be used: {e}"))?;
            if let Some((user, password)) = proxy.credentials() {
                hop = hop.basic_auth(user, password);
            }
            client = client.resolve_to_addrs(host, via.addrs()).proxy(hop);
            if proxy.kind() == UpstreamProxyKind::Https {
                // reqwest has one TLS config for the proxy and the target.
                if self.identity.is_some() {
                    return Err(format!(
                        "the client certificate for {} would also be shown to the upstream proxy \
                         {proxy}",
                        self.host
                    ));
                }
                if !proxy.ca().is_empty() {
                    let tls = config_trusting_proxy_ca(host, proxy.ca(), &self.host)
                        .map_err(|e| format!("upstream proxy {proxy} cannot be used: {e}"))?;
                    client = client.use_preconfigured_tls(tls);
                }
            }
        }
        if let Some(identity) = &self.identity {
            let identity = reqwest::Identity::from_pem(identity.to_combined_pem().as_bytes())
                .map_err(|_| "the client certificate cannot be used".to_string())?;
            client = client.identity(identity);
        }
        Ok(client)
    }
}
