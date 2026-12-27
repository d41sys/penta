//! The host a request asks for. A request is sent to one host and names one in its `Host` line,
//! and a server shared by many sites answers for the one named. What a person allowed or denied
//! is a site, so the proxy judges both.

use domain::HeaderList;
use hyper::Uri;
use policy::{PolicyDecision, ScopePolicy};

use crate::egress::ProxyPipelineControls;
use crate::replay::{asks_for_host, bare_authority, names_host};

/// Write the site an HTTP/2 client names in `:authority` as the `Host` line it stands for, when
/// it is not the host connected to. Without it the request reads as one for that host.
pub(crate) fn name_authority(headers: &mut HeaderList, uri: &Uri, host: &str, port: u16) {
    if !headers.contains("host")
        && let Some(authority) = uri.authority()
    {
        let named = HeaderList::from_iter([("host", authority.as_str())]);
        if !asks_for_host(&named, host, port) {
            headers.push("host", authority.as_str());
        }
    }
}

/// The hosts, as `host:port`, that a request asks for beside the one it is sent to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AskedHosts(Vec<String>);

impl AskedHosts {
    /// The hosts in the `Host` lines of `headers`, sent to `host` at `port`; an empty line names
    /// none. A server may go by the port named or the one connected to, so both are listed.
    /// Fails on a line that is not a `host[:port]`: nothing says what a server makes of it.
    pub(crate) fn of(headers: &HeaderList, host: &str, port: u16) -> Result<Self, String> {
        let mut hosts = Vec::new();
        for value in headers.get_all("host").map(str::trim) {
            if value.is_empty() || names_host(value, host, port) {
                continue;
            }
            let named = bare_authority(value)
                .ok_or_else(|| format!("Host '{value}' is not a host[:port]"))?;
            hosts.push(format!("{}:{port}", named.host()));
            if let Some(own) = named.port_u16().filter(|own| *own != port) {
                hosts.push(format!("{}:{own}", named.host()));
            }
        }
        Ok(Self(hosts))
    }

    /// Why a request for `path` must not go out: a host here is denied, blocked by an asset
    /// rule or, unless `passthrough` lets such traffic through, outside scope.
    pub(crate) fn check(
        &self,
        policy: &ScopePolicy,
        pipeline: &ProxyPipelineControls,
        passthrough: bool,
        method: &str,
        path: &str,
    ) -> Result<(), String> {
        for asked in &self.0 {
            let refused = |reason: String| format!("the Host header asks for it: {reason}");
            if policy.denies(asked) {
                return Err(refused(format!(
                    "target '{asked}' matches workspace denylist"
                )));
            }
            pipeline
                .check_asset_intercept(asked, None)
                .map_err(refused)?;
            if passthrough && !policy.in_scope(asked) {
                continue;
            }
            if let PolicyDecision::Deny { reason } | PolicyDecision::RequireApproval { reason } =
                policy.evaluate_http_request(asked, path, method)
            {
                return Err(refused(reason));
            }
        }
        Ok(())
    }

    /// Whether `judge` holds for the URL of `path` on every host here.
    pub(crate) fn all_urls(&self, scheme: &str, path: &str, judge: impl Fn(&str) -> bool) -> bool {
        self.0
            .iter()
            .all(|asked| judge(&format!("{scheme}://{asked}{path}")))
    }

    /// Whether scope leaves out a host here.
    pub(crate) fn any_outside(&self, policy: &ScopePolicy) -> bool {
        self.0.iter().any(|asked| !policy.in_scope(asked))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
