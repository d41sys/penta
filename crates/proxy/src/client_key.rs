//! The key a client gives to have the vault fill the handles it writes. A page open in a browser
//! writes requests too, and nothing in a request tells the two apart but what a script cannot
//! set: `Proxy-Authorization`.

use base64::Engine as _;
use hyper::HeaderMap;
use hyper::header::{HeaderValue, PROXY_AUTHORIZATION};

/// The name in the proxy address; a client has to send one, and any is taken.
const USER: &str = "penta";

/// The key of one run of a proxy that has a vault.
#[derive(Clone)]
pub(crate) struct ClientKey(String);

impl std::fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientKey(..)")
    }
}

impl ClientKey {
    /// # Errors
    /// The system gave no random bytes.
    pub(crate) fn generate() -> std::io::Result<Self> {
        let mut bytes = [0_u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
            .map_err(|_| std::io::Error::other("no random bytes for the proxy's key"))?;
        Ok(Self(format!("{:032x}", u128::from_be_bytes(bytes))))
    }

    /// The proxy address that gives the key.
    pub(crate) fn proxy_url(&self, addr: std::net::SocketAddr) -> String {
        format!("http://{USER}:{}@{addr}", self.0)
    }

    /// Whether the client that sent `headers` gave this key.
    pub(crate) fn is_in(&self, headers: &HeaderMap) -> bool {
        headers
            .get_all(PROXY_AUTHORIZATION)
            .iter()
            .filter_map(password)
            // Hashes compare in constant time.
            .any(|given| blake3::hash(&given) == blake3::hash(self.0.as_bytes()))
    }
}

pub(crate) fn password(value: &HeaderValue) -> Option<Vec<u8>> {
    let (scheme, encoded) = value.to_str().ok()?.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let pair = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let colon = pair.iter().position(|byte| *byte == b':')?;
    Some(pair[colon + 1..].to_vec())
}
