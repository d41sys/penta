//! Why there is no traffic: clients that would not accept Penta's certificate. Such a
//! connection ends in the handshake, so History has nothing to show for it.

use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};

use domain::{Actor, EventBus, EventKind};
use rustls::AlertDescription;
use serde_json::json;

/// Most host and client pairs remembered; a new one then takes the oldest one's place.
const MAX_ENTRIES: usize = 256;

/// One client's refusals of the certificate Penta made for one host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsRefusal {
    /// Unbracketed.
    pub host: String,
    pub port: u16,
    /// The client's `User-Agent` on its `CONNECT`, else its address.
    pub client: String,
    /// The TLS alert it sent.
    pub reason: String,
    pub count: u64,
}

impl TlsRefusal {
    /// The entry that leaves this host encrypted in the TLS pass-through list.
    #[must_use]
    pub fn passthrough_pattern(&self) -> String {
        // Always with the port: a bare name would leave the host's other ports encrypted too.
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// The alert of a handshake the client ended because of the certificate. `None` for anything
/// else: a client that only closed, as browsers do with connections opened ahead of need, has
/// said nothing about the certificate.
fn certificate_alert(error: &io::Error) -> Option<AlertDescription> {
    let rustls::Error::AlertReceived(alert) = error.get_ref()?.downcast_ref::<rustls::Error>()?
    else {
        return None;
    };
    matches!(
        alert,
        AlertDescription::UnknownCA
            | AlertDescription::BadCertificate
            | AlertDescription::CertificateUnknown
            | AlertDescription::UnsupportedCertificate
            | AlertDescription::CertificateExpired
            | AlertDescription::CertificateRevoked
    )
    .then_some(*alert)
}

#[derive(Debug, Default)]
pub(crate) struct TlsRefusals(Mutex<Vec<TlsRefusal>>);

impl TlsRefusals {
    fn lock(&self) -> MutexGuard<'_, Vec<TlsRefusal>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count the failed handshake of `client` for `host:port` if it refused the certificate.
    pub(crate) fn note(
        &self,
        host: &str,
        port: u16,
        client: &str,
        error: &io::Error,
        bus: &EventBus,
    ) {
        let Some(alert) = certificate_alert(error) else {
            return;
        };
        let reason = format!("{alert:?}");
        let count = {
            let mut entries = self.lock();
            let at = entries
                .iter()
                .position(|e| e.host == host && e.port == port && e.client == client);
            if let Some(at) = at {
                entries[at].count += 1;
                entries[at].reason.clone_from(&reason);
                entries[at].count
            } else {
                if entries.len() >= MAX_ENTRIES {
                    entries.remove(0);
                }
                entries.push(TlsRefusal {
                    host: host.to_string(),
                    port,
                    client: client.to_string(),
                    reason: reason.clone(),
                    count: 1,
                });
                1
            }
        };
        bus.publish_with_payload(
            Actor::System,
            EventKind::AssetUpdated,
            format!("{client} refused Penta's certificate for {host}:{port} ({reason})"),
            json!({
                "tls_refused": true,
                "host": host,
                "port": port,
                "client": client,
                "reason": reason,
                "count": count,
            }),
        );
    }

    /// `client` has accepted the certificate for `host:port`: what it refused before is past.
    pub(crate) fn accepted(&self, host: &str, port: u16, client: &str) {
        self.lock()
            .retain(|e| !(e.host == host && e.port == port && e.client == client));
    }

    pub(crate) fn list(&self) -> Vec<TlsRefusal> {
        self.lock().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaving_a_host_encrypted_covers_the_refused_port_only() {
        let refusal = TlsRefusal {
            host: "app.example".to_string(),
            port: 443,
            client: "c".to_string(),
            reason: "UnknownCA".to_string(),
            count: 1,
        };
        assert_eq!(refusal.passthrough_pattern(), "app.example:443");
    }
}
