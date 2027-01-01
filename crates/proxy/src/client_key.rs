//! The key a client gives to have the vault fill the handles it writes. A page open in a browser
//! writes requests too, and nothing in a request tells the two apart but what a script cannot
//! set: `Proxy-Authorization`. A program that is not the person's own signs in there as a machine
//! identity instead and has the secrets lent to it.

use std::sync::Arc;

use base64::Engine as _;
use hyper::HeaderMap;
use hyper::header::{HeaderValue, PROXY_AUTHORIZATION};
use protect::{AgentVaultBroker, LeaseBroker};
use zeroize::Zeroizing;

/// The name in the proxy address; a client has to send one, and any is taken.
const USER: &str = "penta";

/// Who a request is from, as far as the vault is concerned.
#[derive(Clone)]
pub(crate) enum Sender {
    /// Anyone: a page in a browser, say. Its handles are not filled.
    Unknown,
    /// It gave the key of this run.
    Person,
    /// It signed in as a machine identity: the vault, as far as it is lent to that one.
    Machine(Arc<AgentVaultBroker>),
    /// It names a machine identity and may not sign in as that: it was revoked, say. Taken for
    /// anyone, it would get what a rule fills in for everyone.
    Refused(NotSignedIn),
}

/// Why a machine identity does not sign in.
#[derive(Clone, Copy)]
pub(crate) enum NotSignedIn {
    /// It was revoked, is not known, or its secret is wrong.
    Credentials,
    /// The workspace could not be read, so nobody can say.
    Unreadable,
}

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

    /// Who sent `headers` to a proxy with `vault`.
    pub(crate) async fn sender(
        &self,
        headers: &HeaderMap,
        vault: Option<&AgentVaultBroker>,
    ) -> Sender {
        let mut named = None;
        for (user, password) in headers
            .get_all(PROXY_AUTHORIZATION)
            .iter()
            .filter_map(credentials)
        {
            // Hashes compare in constant time.
            if blake3::hash(&password) == blake3::hash(self.0.as_bytes()) {
                return Sender::Person;
            }
            if let (Ok(id), Ok(secret)) = (String::from_utf8(user), String::from_utf8(password))
                && LeaseBroker::is_client_id(&id)
            {
                named = Some((id, Zeroizing::new(secret)));
            }
        }
        let (Some((id, secret)), Some(vault)) = (named, vault.filter(|v| v.leases().is_some()))
        else {
            return Sender::Unknown;
        };
        let vault = vault.clone();
        // Reads the workspace.
        match tokio::task::spawn_blocking(move || vault.for_machine(&id, &secret)).await {
            Ok(Ok(Some(lent))) => Sender::Machine(Arc::new(lent)),
            Ok(Ok(None)) => Sender::Refused(NotSignedIn::Credentials),
            Ok(Err(_)) | Err(_) => Sender::Refused(NotSignedIn::Unreadable),
        }
    }
}

/// The password of a Basic credential.
pub(crate) fn password(value: &HeaderValue) -> Option<Vec<u8>> {
    credentials(value).map(|(_, password)| password)
}

/// The name and the password of a Basic credential.
fn credentials(value: &HeaderValue) -> Option<(Vec<u8>, Vec<u8>)> {
    let (scheme, encoded) = value.to_str().ok()?.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let pair = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let colon = pair.iter().position(|byte| *byte == b':')?;
    Some((pair[..colon].to_vec(), pair[colon + 1..].to_vec()))
}
