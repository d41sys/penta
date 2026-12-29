//! The `diff_auth_roles` tool: Authorization's check, with one role's answer as the original.

use std::collections::BTreeMap;

use crate::verifier::has_password_field;
use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use policy::{EgressPacer, ScopePolicy};
use protect::AgentVaultBroker;
use proxy::authz::{
    AuthzAccount, AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzSessions, check_authorization,
    roles, saved_config,
};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::{ReplayOptions, ReplayRequest, ToolSource, replay_with_options};
use serde_json::{Value, json};

/// What the tool is told it does.
pub(crate) const DESCRIPTION: &str = "Send a URL as baseline_role, take that answer as the \
    original, then check what test_role gets, and for GET, HEAD and OPTIONS what a visitor with \
    no login gets. Name both roles ('anon' is no login). Verdicts: 'bypassed' = the answer holds \
    the baseline account's data and should not; 'public' = anyone gets it without a login; \
    'enforced' = turned away with a login known to work; 'expired' = the login no longer works; \
    'no_answer' = the server gave none; 'uncertain' = NOT a finding: the reason says what could \
    not be told and what would settle it. Values and check pages are those the person saved in \
    Authorization under the role names.";

/// The services a run sends with.
pub(crate) struct Services<'a> {
    pub policy: &'a ScopePolicy,
    pub pacer: &'a EgressPacer,
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    pub bus: &'a EventBus,
    pub vault: &'a AgentVaultBroker,
    pub sessions: &'a AuthzSessions,
}

/// What the call found, and the History records it shows.
pub(crate) struct Compared {
    pub answer: Value,
    pub shown: Vec<i64>,
}

fn role<'a>(arguments: &'a Value, key: &str) -> Result<&'a str, String> {
    arguments[key]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| format!("missing '{key}': name both roles ('anon' is no login)"))
}

pub(crate) async fn diff_auth_roles(
    arguments: &Value,
    services: Services<'_>,
) -> Result<Compared, String> {
    let Services {
        policy,
        pacer,
        store,
        blobs,
        bus,
        vault,
        sessions,
    } = services;
    let url = arguments["url"].as_str().ok_or("missing 'url'")?;
    let method = arguments["method"].as_str().unwrap_or("GET");
    let baseline_role = role(arguments, "baseline_role")?;
    let test_role = role(arguments, "test_role")?;
    if baseline_role.eq_ignore_ascii_case(test_role) {
        return Err(format!(
            "baseline_role and test_role are both '{test_role}': name two different roles"
        ));
    }
    let saved = saved_config(store);
    if !saved.allows_method(method) {
        return Err(format!(
            "{method} may change data: it is compared only when the person allows such methods \
             in Authorization's options; nothing was sent"
        ));
    }
    // Both are made ready before anything is sent.
    let baseline = roles::apply(store, vault, baseline_role, url)?;
    let test = roles::apply(store, vault, test_role, url)?;
    let handles: Vec<&str> = baseline
        .headers
        .iter()
        .chain(&test.headers)
        .map(|(_, handle)| handle.as_str())
        .collect();
    let both = vault.granting(&handles);

    let mut request = ReplayRequest {
        method: method.to_string(),
        url: url.to_string(),
        headers: HeaderList::new(),
        body: Vec::new(),
    };
    let mut as_baseline = request.clone();
    baseline.put(&mut as_baseline.headers)?;
    let host = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string));
    let slot = match &host {
        Some(host) => Some(pacer.acquire(host).await),
        None => None,
    };
    let original = replay_with_options(
        &as_baseline,
        policy,
        store,
        ReplayOptions {
            blobs,
            bus: Some(bus),
            vault_broker: Some(&both),
            actor_label: "autonomous-agent",
            tool_source: ToolSource::Authz,
            ..ReplayOptions::default()
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    // The comparison below takes its own room on the host.
    drop(slot);
    if let Some(host) = &host {
        pacer.record_status(
            host,
            original.status_code,
            original.headers.get("retry-after"),
        );
    }
    if baseline.name == roles::ANONYMOUS {
        vault.note_anonymous(original.traffic_id);
    }
    let body = proxy::decode_http_body(
        original.headers.get_joined("content-encoding").as_deref(),
        &original.body,
        proxy::DEFAULT_MAX_DECODED_BYTES,
    )
    .map(|decoded| decoded.bytes)
    .map_err(|e| format!("the baseline answer cannot be read: {e}"))?;
    let mut answer = json!({
        "baseline_role": baseline.name,
        "baseline_status": original.status_code,
        "baseline_len": body.len(),
        "baseline_traffic_id": original.traffic_id,
        "test_role": test.name,
    });
    let mut shown = vec![original.traffic_id];
    if !(200..300).contains(&original.status_code) {
        answer["reason"] = json!(format!(
            "the baseline role was answered {}, so there is nothing to compare: no verdict",
            original.status_code
        ));
        return Ok(Compared { answer, shown });
    }

    // A dead login is often answered with the sign-in page and 200.
    if baseline.looks_expired(original.status_code, &original.headers)
        || (!baseline.headers.is_empty() && has_password_field(&body))
    {
        answer["reason"] = json!(
            "the baseline role's answer looks signed out (its login has expired, or the page asks \
             for a password), so there is nothing to compare: no verdict"
        );
        return Ok(Compared { answer, shown });
    }

    let visitor_tests = test.name == roles::ANONYMOUS;
    let identity = (!visitor_tests).then(|| AuthzIdentity {
        name: test.name.clone(),
        headers: test.headers.iter().cloned().collect::<BTreeMap<_, _>>(),
    });
    let config = AuthzConfig {
        original_values: saved
            .accounts
            .get(&baseline.name)
            .map(|account: &AuthzAccount| account.values.clone())
            .unwrap_or_default(),
        test_unauthenticated: visitor_tests || saved.test_unauthenticated,
        ..saved
    };
    request.headers = HeaderList::new();
    let result = check_authorization(
        AuthzOriginal {
            request: &request,
            status: original.status_code,
            body: &body,
            traffic_id: Some(original.traffic_id),
        },
        identity.as_slice(),
        Some(&both),
        sessions,
        &config,
        AttackContext {
            policy,
            pacer,
            store,
            blobs,
            bus: Some(bus),
        },
        &AttackControl::default(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let row = result
        .and_then(|result| result.variants.into_iter().next())
        .ok_or("the check did not run: it was blocked by scope or stopped")?;
    if let Some(id) = row.traffic_id {
        if visitor_tests {
            vault.note_anonymous(id);
        }
        shown.push(id);
    }
    answer["test_status"] = json!(row.status);
    answer["test_len"] = json!(row.length);
    answer["test_traffic_id"] = json!(row.traffic_id);
    answer["verdict"] = json!(row.verdict);
    answer["reason"] = json!(row.note);
    Ok(Compared { answer, shown })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use protect::AuthRole;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// `/orders/7` answers any login with alice's order, `/gone` answers nobody, and a request
    /// with no login is refused. Every request line and its login is kept.
    async fn app() -> Result<(std::net::SocketAddr, Arc<Mutex<Vec<String>>>), std::io::Error> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0_u8; 8192];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                let login = request.contains("Bearer ");
                let (status, body) = if request.starts_with("GET /lapsed ") {
                    ("200 OK", r#"<form><input type="password"></form>"#)
                } else if request.starts_with("POST /search ") {
                    ("200 OK", r#"{"results":["lamp","desk"]}"#)
                } else if request.starts_with("GET /gone ") {
                    ("404 Not Found", "")
                } else if login {
                    ("200 OK", r#"{"id":7,"owner":"alice.lee","total":120}"#)
                } else {
                    ("401 Unauthorized", "login required")
                };
                log.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(request);
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        Ok((addr, seen))
    }

    struct Rig {
        base: String,
        seen: Arc<Mutex<Vec<String>>>,
        policy: ScopePolicy,
        pacer: EgressPacer,
        store: WorkspaceStore,
        bus: EventBus,
        vault: AgentVaultBroker,
        sessions: AuthzSessions,
    }

    impl Rig {
        /// `user_a` and `user_b` have a login bound to the app, `admin` has none.
        async fn new(accounts: Value) -> Result<Self, Box<dyn std::error::Error>> {
            let (addr, seen) = app().await?;
            let store = WorkspaceStore::open_in_memory()?;
            let hosts = [format!("http://{addr}")];
            store.set_kv(
                domain::AUTHZ_SETTINGS_KEY,
                &json!({ "config": {
                    "roleHosts": { "user_a": hosts, "user_b": hosts, "admin": hosts },
                    "accounts": accounts,
                }})
                .to_string(),
                1,
            )?;
            let vault = AgentVaultBroker::ephemeral();
            vault.set_role_credential(AuthRole::UserA, "Authorization", "Bearer token-alice")?;
            vault.set_role_credential(AuthRole::UserB, "Authorization", "Bearer token-bob")?;
            Ok(Self {
                base: format!("http://{addr}"),
                seen,
                policy: ScopePolicy::new(vec![addr.to_string()], vec![], true),
                pacer: EgressPacer::from_profile(policy::NoiseProfile::Balanced),
                store,
                bus: EventBus::new(),
                vault,
                sessions: AuthzSessions::default(),
            })
        }

        async fn run(&self, arguments: Value) -> Result<Compared, String> {
            diff_auth_roles(
                &arguments,
                Services {
                    policy: &self.policy,
                    pacer: &self.pacer,
                    store: &self.store,
                    blobs: None,
                    bus: &self.bus,
                    vault: &self.vault,
                    sessions: &self.sessions,
                },
            )
            .await
        }

        fn sent(&self) -> usize {
            self.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
        }
    }

    #[tokio::test]
    async fn a_call_that_cannot_be_compared_sends_nothing() -> TestResult {
        let rig = Rig::new(json!({})).await?;
        let url = format!("{}/orders/7", rig.base);
        for (arguments, said) in [
            (json!({ "url": url }), "baseline_role"),
            (
                json!({ "url": url, "baseline_role": "user_a" }),
                "test_role",
            ),
            (
                json!({ "url": url, "baseline_role": "user_a", "test_role": "USER_A" }),
                "two different roles",
            ),
            (
                json!({ "url": url, "baseline_role": "user_a", "test_role": "admin" }),
                "admin",
            ),
            (
                json!({ "url": url, "baseline_role": "admin", "test_role": "user_a" }),
                "admin",
            ),
            (
                json!({ "url": "http://elsewhere.test/", "baseline_role": "user_a",
                        "test_role": "user_b" }),
                "bound to",
            ),
            (
                json!({ "url": url, "method": "DELETE", "baseline_role": "user_a",
                        "test_role": "user_b" }),
                "may change data",
            ),
        ] {
            let why = rig.run(arguments.clone()).await.err().unwrap_or_default();
            assert!(why.contains(said), "{arguments}: {why}");
        }
        assert_eq!(rig.sent(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn the_verdict_and_reason_are_those_of_the_authorization_check() -> TestResult {
        // The owner comes back to the other role and not to a visitor.
        let rig = Rig::new(json!({})).await?;
        let url = format!("{}/orders/7", rig.base);
        let found = rig
            .run(json!({ "url": url, "baseline_role": "user_a", "test_role": "user_b" }))
            .await?;
        assert_eq!(found.answer["verdict"], "bypassed", "{}", found.answer);
        assert_eq!(found.answer["baseline_status"], 200);
        assert_eq!(found.answer["test_status"], 200);
        assert_eq!(found.shown.len(), 2);
        assert_eq!(rig.sent(), 3, "the visitor, then each role");

        // A value saved for the baseline role counts, under its name.
        let rig = Rig::new(json!({ "user_a": { "values": ["no-such-value"] } })).await?;
        let found = rig
            .run(json!({ "url": format!("{}/orders/7", rig.base),
                         "baseline_role": "user_a", "test_role": "user_b" }))
            .await?;
        assert_eq!(found.answer["verdict"], "uncertain", "{}", found.answer);

        // `anon` is the visitor.
        let rig = Rig::new(json!({})).await?;
        let found = rig
            .run(json!({ "url": format!("{}/orders/7", rig.base),
                         "baseline_role": "user_a", "test_role": "anon" }))
            .await?;
        assert_eq!(found.answer["verdict"], "enforced", "{}", found.answer);
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_baseline_gives_no_verdict() -> TestResult {
        let rig = Rig::new(json!({})).await?;
        let found = rig
            .run(json!({ "url": format!("{}/gone", rig.base),
                         "baseline_role": "user_a", "test_role": "user_b" }))
            .await?;
        assert_eq!(found.answer["verdict"], Value::Null);
        assert!(
            found.answer["reason"]
                .as_str()
                .is_some_and(|why| why.contains("no verdict")),
            "{}",
            found.answer
        );
        assert_eq!(rig.sent(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_baseline_that_looks_signed_out_gives_no_verdict() -> TestResult {
        let rig = Rig::new(json!({})).await?;
        let found = rig
            .run(json!({ "url": format!("{}/lapsed", rig.base),
                         "baseline_role": "user_a", "test_role": "user_b" }))
            .await?;
        assert_eq!(found.answer["verdict"], Value::Null, "{}", found.answer);
        assert!(
            found.answer["reason"]
                .as_str()
                .is_some_and(|why| why.contains("signed out")),
            "{}",
            found.answer
        );
        assert_eq!(rig.sent(), 1);
        Ok(())
    }

    /// An answer to a token that has run out is not the account's page.
    #[tokio::test]
    async fn a_baseline_whose_token_has_run_out_gives_no_verdict() -> TestResult {
        let rig = Rig::new(json!({})).await?;
        // `exp` is 1970.
        rig.vault.set_role_credential(
            AuthRole::UserA,
            "Authorization",
            "Bearer eyJhbGciOiJub25lIn0.eyJleHAiOjF9.c2ln",
        )?;
        let found = rig
            .run(json!({ "url": format!("{}/orders/7", rig.base),
                         "baseline_role": "user_a", "test_role": "user_b" }))
            .await?;
        assert_eq!(found.answer["verdict"], Value::Null, "{}", found.answer);
        Ok(())
    }

    /// The person's "also without a login" holds for a write too.
    #[tokio::test]
    async fn a_write_is_checked_without_a_login_when_the_person_allows_it() -> TestResult {
        let rig = Rig::new(json!({})).await?;
        rig.store.set_kv(
            domain::AUTHZ_SETTINGS_KEY,
            &json!({ "config": {
                "roleHosts": { "user_a": [rig.base], "user_b": [rig.base] },
                "includeUnsafeMethods": true,
                "testUnauthenticated": true,
            }})
            .to_string(),
            2,
        )?;
        let found = rig
            .run(
                json!({ "url": format!("{}/search", rig.base), "method": "POST",
                         "baseline_role": "user_a", "test_role": "user_b" }),
            )
            .await?;
        assert_eq!(
            rig.sent(),
            3,
            "each role, then the visitor: {}",
            found.answer
        );
        assert_eq!(found.answer["verdict"], "public", "{}", found.answer);
        Ok(())
    }
}
