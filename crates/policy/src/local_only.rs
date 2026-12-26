//! Where something may go when a workspace's data stays local: this machine, or a host the
//! person named as theirs. A pure decision over the addresses a name resolved to; the caller
//! resolves, and dials only the addresses it is handed back.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use thiserror::Error;
use url::Url;

use crate::host_policy::is_denied_metadata_ip;

/// Why a destination is not one the data may go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LocalOnlyRefusal {
    #[error("the name resolves to no address")]
    NoAddresses,
    #[error("{0} is not an address of this machine, and the host is not one you named")]
    NotHere(IpAddr),
    #[error("{0} is a cloud metadata address")]
    Metadata(IpAddr),
}

/// `raw` as a host is named: `host:port`, the host in the one way destinations are compared.
///
/// # Errors
/// It is not a host with a port.
pub fn named_host(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    let wrong = || format!("'{raw}' is not a host and a port, such as gpu.lan:8000");
    let url = Url::parse(&format!("http://{raw}")).map_err(|_| wrong())?;
    // Parsed as a URL, which drops a default port: the port has to be written.
    let port = raw
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .ok_or_else(wrong)?;
    let bare = url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    match url.host_str() {
        Some(host) if bare => Ok(format!("{host}:{port}")),
        _ => Err(wrong()),
    }
}

/// The addresses a request for `host` (as a URL writes it) and `port` is held to, given what
/// the name resolved to. Every address has to be of this machine, unless `host:port` is one of
/// `named`, which [`named_host`] wrote.
///
/// # Errors
/// Why it may not go.
pub fn local_addresses(
    host: &str,
    port: u16,
    resolved: &[IpAddr],
    named: &BTreeSet<String>,
) -> Result<Vec<SocketAddr>, LocalOnlyRefusal> {
    if resolved.is_empty() {
        return Err(LocalOnlyRefusal::NoAddresses);
    }
    let named = named.contains(&format!("{}:{port}", host.to_ascii_lowercase()));
    for &address in resolved {
        if is_denied_metadata_ip(address) {
            return Err(LocalOnlyRefusal::Metadata(address));
        }
        // The unspecified address is not taken for this machine, though dialling it reaches it.
        if !named && !address.to_canonical().is_loopback() {
            return Err(LocalOnlyRefusal::NotHere(address));
        }
    }
    Ok(resolved
        .iter()
        .map(|&address| SocketAddr::new(address, port))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decide(
        host: &str,
        port: u16,
        resolved: &[&str],
        named: &[&str],
    ) -> Result<usize, LocalOnlyRefusal> {
        let resolved: Vec<IpAddr> = resolved.iter().filter_map(|a| a.parse().ok()).collect();
        let named = named.iter().filter_map(|n| named_host(n).ok()).collect();
        local_addresses(host, port, &resolved, &named).map(|held| held.len())
    }

    #[test]
    fn this_machine_in_every_spelling_of_it() {
        for address in ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(decide("x", 1, &[address], &[]), Ok(1), "{address}");
        }
    }

    #[test]
    fn a_name_says_nothing_of_where_it_goes() {
        let public = "93.184.216.34";
        assert!(matches!(
            decide("localhost", 11434, &[public], &[]),
            Err(LocalOnlyRefusal::NotHere(_))
        ));
        // One local answer does not carry the other: either may be the one dialled.
        assert!(matches!(
            decide("split.test", 80, &["127.0.0.1", public], &[]),
            Err(LocalOnlyRefusal::NotHere(_))
        ));
        assert_eq!(decide("x", 1, &[], &[]), Err(LocalOnlyRefusal::NoAddresses));
        for address in ["0.0.0.0", "192.168.1.9", "::ffff:8.8.8.8"] {
            assert!(
                decide("lan.test", 80, &[address], &[]).is_err(),
                "{address}"
            );
        }
    }

    #[test]
    fn a_named_host_is_named_with_its_port() {
        let named = ["GPU.lan:8000", "[fd00::2]:80"];
        assert_eq!(decide("gpu.lan", 8000, &["192.168.1.9"], &named), Ok(1));
        assert_eq!(decide("[fd00::2]", 80, &["fd00::2"], &named), Ok(1));
        assert!(decide("gpu.lan", 8001, &["192.168.1.9"], &named).is_err());
        assert!(decide("other.lan", 8000, &["192.168.1.9"], &named).is_err());
        // Naming a host does not open the metadata service of a cloud machine.
        assert!(matches!(
            decide("gpu.lan", 8000, &["169.254.169.254"], &named),
            Err(LocalOnlyRefusal::Metadata(_))
        ));
    }

    #[test]
    fn a_named_host_takes_a_port_and_nothing_else() {
        assert_eq!(named_host(" Gpu.Lan:80 "), Ok("gpu.lan:80".to_string()));
        for wrong in [
            "gpu.lan",
            "http://gpu.lan:80",
            "u@gpu.lan:80",
            "gpu.lan:80/v1",
            "",
        ] {
            assert!(named_host(wrong).is_err(), "{wrong}");
        }
    }
}
