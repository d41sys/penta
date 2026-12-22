//! Authorization testing: replay a captured request as other identities (and with no session)
//! and compare each response with the original to flag broken access control.
//!
//! A variant counts as **enforced** when the server refuses it (401/403, a configured denial
//! marker, or a redirect the original did not get), as **bypassed** when it gets the original's
//! status and a near-identical body, and as **uncertain** otherwise.

use std::collections::BTreeMap;

use domain::HeaderList;
use policy::PolicyDecision;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::audit_config::action_risk_for_method;
use crate::intruder::{AttackContext, AttackControl};
use crate::is_withheld_body;
use crate::replay::{
    ReplayError, ReplayOptions, ReplayRequest, replay_with_options, token_jaccard_similarity,
};
use crate::suite::ToolSource;

/// Session headers replaced or removed when no list is configured.
pub const DEFAULT_SESSION_HEADERS: &[&str] = &["Cookie", "Authorization"];
/// Body similarity at or above which a same-status variant counts as a bypass.
pub const DEFAULT_SIMILARITY_THRESHOLD: f64 = 0.9;
/// Only this much of each body is compared.
const MAX_COMPARED_BODY_BYTES: usize = 512 * 1024;

/// Another user's session: the headers to send instead of the original session headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthzIdentity {
    pub name: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthzConfig {
    pub identities: Vec<AuthzIdentity>,
    /// Also replay with every session header removed.
    pub test_unauthenticated: bool,
    /// Headers that carry the session; empty means [`DEFAULT_SESSION_HEADERS`].
    pub session_headers: Vec<String>,
    /// Case-insensitive text that marks a refusal when found in the body or `Location`.
    pub enforced_markers: Vec<String>,
    pub similarity_threshold: f64,
    /// Replay methods other than GET, HEAD and OPTIONS (they may change server state).
    pub include_unsafe_methods: bool,
}

impl Default for AuthzConfig {
    fn default() -> Self {
        Self {
            identities: Vec::new(),
            test_unauthenticated: true,
            session_headers: Vec::new(),
            enforced_markers: Vec::new(),
            similarity_threshold: DEFAULT_SIMILARITY_THRESHOLD,
            include_unsafe_methods: false,
        }
    }
}

impl AuthzConfig {
    fn session_headers(&self) -> Vec<&str> {
        if self.session_headers.is_empty() {
            DEFAULT_SESSION_HEADERS.to_vec()
        } else {
            self.session_headers.iter().map(String::as_str).collect()
        }
    }

    /// Whether `method` may be replayed under this config.
    #[must_use]
    pub fn allows_method(&self, method: &str) -> bool {
        self.include_unsafe_methods
            || matches!(
                method.trim().to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "OPTIONS"
            )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthzVerdict {
    Bypassed,
    Enforced,
    Uncertain,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthzVariant {
    /// Identity name, or `Unauthenticated`.
    pub identity: String,
    pub status: u16,
    pub length: usize,
    pub similarity: f64,
    pub verdict: AuthzVerdict,
    pub traffic_id: i64,
    /// Why the responses could not be compared, when they could not be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthzResult {
    pub original_traffic_id: Option<i64>,
    pub method: String,
    pub url: String,
    pub original_status: u16,
    pub original_length: usize,
    pub variants: Vec<AuthzVariant>,
    pub checked_at_ms: i64,
}

impl AuthzResult {
    /// The worst verdict across variants: bypassed over uncertain over enforced.
    #[must_use]
    pub fn worst(&self) -> Option<AuthzVerdict> {
        let rank = |v: AuthzVerdict| match v {
            AuthzVerdict::Bypassed => 2,
            AuthzVerdict::Uncertain => 1,
            AuthzVerdict::Enforced => 0,
        };
        self.variants
            .iter()
            .map(|v| v.verdict)
            .max_by_key(|v| rank(*v))
    }
}

/// A captured exchange to test.
#[derive(Debug, Clone)]
pub struct AuthzOriginal<'a> {
    pub request: &'a ReplayRequest,
    pub status: u16,
    pub body: &'a [u8],
    pub traffic_id: Option<i64>,
}

/// `original` with its session headers removed, then `identity`'s headers set.
#[must_use]
pub fn variant_request(
    original: &ReplayRequest,
    identity: Option<&AuthzIdentity>,
    session_headers: &[&str],
) -> ReplayRequest {
    let mut req = original.clone();
    let replaced = identity.into_iter().flat_map(|i| i.headers.keys());
    let strip: Vec<&str> = session_headers
        .iter()
        .copied()
        .chain(replaced.map(String::as_str))
        .collect();
    req.headers
        .retain(|name, _| !strip.iter().any(|s| s.eq_ignore_ascii_case(name)));
    if let Some(identity) = identity {
        for (name, value) in &identity.headers {
            req.headers.push(name.as_str(), value.as_str());
        }
    }
    req
}

fn compared(body: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(&body[..body.len().min(MAX_COMPARED_BODY_BYTES)])
}

/// Classify one variant response against the original.
#[must_use]
pub fn classify(
    original_status: u16,
    original_body: &[u8],
    status: u16,
    headers: &HeaderList,
    body: &[u8],
    config: &AuthzConfig,
) -> (AuthzVerdict, f64) {
    let similarity = token_jaccard_similarity(&compared(original_body), &compared(body));
    let location = headers.get("location").unwrap_or_default();
    let text = compared(body).to_ascii_lowercase();
    let marker_hit = config.enforced_markers.iter().any(|m| {
        let m = m.trim().to_ascii_lowercase();
        !m.is_empty() && (text.contains(&m) || location.to_ascii_lowercase().contains(&m))
    });
    let refused_redirect = (300..400).contains(&status) && !(300..400).contains(&original_status);
    let verdict = if matches!(status, 401 | 403) || marker_hit || refused_redirect {
        AuthzVerdict::Enforced
    } else if is_withheld_body(original_body) || is_withheld_body(body) {
        // Placeholders match each other whatever the server sent.
        return (AuthzVerdict::Uncertain, 0.0);
    } else if status == original_status && similarity >= config.similarity_threshold {
        AuthzVerdict::Bypassed
    } else {
        AuthzVerdict::Uncertain
    };
    (verdict, similarity)
}

/// Replay `original` once per identity (and once unauthenticated, if enabled) and classify each
/// response. Returns `None` when the original is not a successful response, its method is not
/// allowed, nothing is configured to test, or the run was stopped before any variant was sent.
///
/// # Errors
/// [`ReplayError::Unrecorded`] when a variant was sent but History could not record it, and
/// [`ReplayError::Vault`] when a handle names no credential; the variants after it are not sent.
/// `vault` fills in the `{{vault:...}}` handles that identity headers carry.
pub async fn check_authorization(
    original: AuthzOriginal<'_>,
    identities: &[AuthzIdentity],
    vault: Option<&protect::AgentVaultBroker>,
    config: &AuthzConfig,
    ctx: AttackContext<'_>,
    control: &AttackControl,
) -> Result<Option<AuthzResult>, ReplayError> {
    if !(200..300).contains(&original.status) || !config.allows_method(&original.request.method) {
        return Ok(None);
    }
    let session = config.session_headers();
    let mut runs: Vec<(String, ReplayRequest)> = identities
        .iter()
        .map(|i| {
            (
                i.name.clone(),
                variant_request(original.request, Some(i), &session),
            )
        })
        .collect();
    if config.test_unauthenticated {
        runs.push((
            "Unauthenticated".to_string(),
            variant_request(original.request, None, &session),
        ));
    }
    if runs.is_empty() {
        return Ok(None);
    }
    let risk = action_risk_for_method(&original.request.method);
    if !matches!(
        ctx.policy.evaluate_url(&original.request.url, risk),
        PolicyDecision::Allow
    ) {
        return Ok(None);
    }
    let host = Url::parse(&original.request.url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string));
    let mut variants = Vec::with_capacity(runs.len());
    for (name, req) in runs {
        if !control.proceed().await {
            break;
        }
        if let Some(host) = &host {
            ctx.pacer.acquire(host).await;
        }
        let options = ReplayOptions {
            blobs: ctx.blobs,
            bus: ctx.bus,
            tool_source: ToolSource::Authz,
            vault_broker: vault,
            actor_label: "authz",
            ..ReplayOptions::default()
        };
        let resp = match replay_with_options(&req, ctx.policy, ctx.store, options).await {
            Ok(resp) => resp,
            Err(err @ (ReplayError::Unrecorded { .. } | ReplayError::Vault(_))) => return Err(err),
            Err(_) => continue,
        };
        if let Some(host) = &host {
            ctx.pacer
                .record_status(host, resp.status_code, resp.headers.get("retry-after"));
        }
        let (verdict, similarity) = classify(
            original.status,
            original.body,
            resp.status_code,
            &resp.headers,
            &resp.body,
            config,
        );
        let note = (is_withheld_body(original.body) || is_withheld_body(&resp.body))
            .then(|| "a response body was withheld, so the two cannot be compared".to_string());
        variants.push(AuthzVariant {
            note,
            identity: name,
            status: resp.status_code,
            length: resp.body.len(),
            similarity,
            verdict,
            traffic_id: resp.traffic_id,
        });
    }
    if variants.is_empty() {
        return Ok(None);
    }
    Ok(Some(AuthzResult {
        original_traffic_id: original.traffic_id,
        method: original.request.method.clone(),
        url: original.request.url.clone(),
        original_status: original.status,
        original_length: original.body.len(),
        variants,
        checked_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(headers: &[(&str, &str)]) -> ReplayRequest {
        ReplayRequest {
            method: "POST".into(),
            url: "https://shop.test/api/orders/7".into(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body: b"{\"note\":\"x\"}".to_vec(),
        }
    }

    #[test]
    fn variant_swaps_only_the_session_and_keeps_the_rest_of_the_request() {
        let original = req(&[
            ("cookie", "sid=admin"),
            ("Authorization", "Bearer admin"),
            ("X-CSRF-Token", "t1"),
            ("Content-Type", "application/json"),
        ]);
        let user = AuthzIdentity {
            name: "user".into(),
            headers: BTreeMap::from([("Cookie".into(), "sid=user".into())]),
        };
        let v = variant_request(&original, Some(&user), DEFAULT_SESSION_HEADERS);
        assert_eq!(
            v.headers.get_all("cookie").collect::<Vec<_>>(),
            vec!["sid=user"]
        );
        assert!(!v.headers.contains("Authorization"));
        assert_eq!(v.headers.get("X-CSRF-Token"), Some("t1"));
        assert_eq!(v.body, original.body);
        assert_eq!(v.method, "POST");

        let anon = variant_request(&original, None, DEFAULT_SESSION_HEADERS);
        assert_eq!(anon.headers.len(), 2);
    }

    #[test]
    fn classification_covers_refusals_bypasses_and_differences() {
        let cfg = AuthzConfig {
            enforced_markers: vec!["please log in".into()],
            ..AuthzConfig::default()
        };
        let none = HeaderList::new();
        let body = br#"{"id":7,"owner":"alice","total":42}"#;
        assert_eq!(
            classify(200, body, 403, &none, b"no", &cfg).0,
            AuthzVerdict::Enforced
        );
        assert_eq!(
            classify(200, body, 200, &none, body, &cfg).0,
            AuthzVerdict::Bypassed
        );
        assert_eq!(
            classify(200, body, 200, &none, b"<p>Please log in</p>", &cfg).0,
            AuthzVerdict::Enforced
        );
        let login = HeaderList::from_iter([("Location", "/login")]);
        assert_eq!(
            classify(200, body, 302, &login, b"", &cfg).0,
            AuthzVerdict::Enforced
        );
        assert_eq!(
            classify(
                200,
                body,
                200,
                &none,
                br#"{"id":8,"owner":"bob","total":1,"x":2}"#,
                &cfg
            )
            .0,
            AuthzVerdict::Uncertain
        );
    }

    #[test]
    fn unsafe_methods_need_opt_in() {
        let cfg = AuthzConfig::default();
        assert!(cfg.allows_method("get"));
        assert!(!cfg.allows_method("DELETE"));
        let cfg = AuthzConfig {
            include_unsafe_methods: true,
            ..cfg
        };
        assert!(cfg.allows_method("DELETE"));
    }
}
