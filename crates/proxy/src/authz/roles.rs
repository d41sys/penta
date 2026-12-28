//! Roles: the logged-in accounts a test can act as, by name. A role is a saved identity of
//! Authz, or one of the Vault roles of the running app. Which hosts each role's credential may
//! go to is saved with the identities (`roleHosts`), and is a permission: in a workspace from
//! elsewhere it is off.
//!
//! A credential reaches a request as a vault handle that names its role, and the vault fills it
//! in only for a URL the role is bound to, read again for every request and every redirect.

use std::collections::BTreeMap;
use std::sync::Arc;

use domain::{AUTHZ_SETTINGS_KEY, HeaderList, WorkspaceStore};
use protect::{AgentVaultBroker, AuthRole, HostCertificate};
use serde::{Deserialize, Serialize};
use url::Url;

use super::AuthzIdentity;
use crate::login::{AccountLogin, SessionRegistry, account_login, account_rules, account_state};
use crate::routing::HostPattern;

/// The role that carries no credential.
pub const ANONYMOUS: &str = "anon";

/// Where a person binds a role, said in every refusal that needs it.
pub const BIND_HINT: &str = "bind it to hosts in Authorization > Options > Role hosts";

/// The host list of the role `name`, when it has one.
pub(super) fn hosts_of<'a>(
    role_hosts: &'a BTreeMap<String, Vec<String>>,
    name: &str,
) -> Option<&'a [String]> {
    role_hosts
        .iter()
        .find(|(role, hosts)| role.eq_ignore_ascii_case(name) && !hosts.is_empty())
        .map(|(_, hosts)| hosts.as_slice())
}

/// What is saved of the roles.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Saved {
    config: SavedConfig,
    vault_roles: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct SavedConfig {
    identities: Vec<AuthzIdentity>,
    role_hosts: BTreeMap<String, Vec<String>>,
    session_headers: Vec<String>,
}

pub(crate) fn saved(store: &WorkspaceStore) -> Result<Saved, String> {
    let raw = store
        .get_kv(AUTHZ_SETTINGS_KEY)
        .map_err(|e| format!("cannot read the saved roles: {e}"))?;
    raw.map_or_else(
        || Ok(Saved::default()),
        |raw| serde_json::from_str(&raw).map_err(|e| format!("cannot read the saved roles: {e}")),
    )
}

/// The headers of every saved identity, so that their values are known as secrets.
///
/// # Errors
/// The saved roles cannot be read.
pub fn saved_headers(store: &WorkspaceStore) -> Result<Vec<HeaderList>, String> {
    Ok(saved(store)?
        .config
        .identities
        .into_iter()
        .map(|identity| identity.headers.into_iter().collect())
        .collect())
}

impl Saved {
    pub(crate) fn hosts(&self, name: &str) -> &[String] {
        hosts_of(&self.config.role_hosts, name).unwrap_or_default()
    }

    pub(crate) fn identities(&self) -> &[AuthzIdentity] {
        &self.config.identities
    }

    /// The headers listed as carrying a session.
    pub(crate) fn session_headers(&self) -> &[String] {
        &self.config.session_headers
    }
}

/// One entry of a role's host list: `[http://|https://|https+insecure://]host[:port]` or
/// `*.host`.
#[derive(Debug)]
pub struct Binding {
    scheme: &'static str,
    /// Written `https+insecure://`: the role goes there whatever the certificate says.
    insecure: bool,
    host: HostPattern,
    /// The one port of this service: the scheme's own unless the entry names another.
    port: u16,
}

impl Binding {
    #[must_use]
    pub fn allows(&self, url: &Url) -> bool {
        url.scheme() == self.scheme
            && url.port_or_known_default() == Some(self.port)
            && url
                .host_str()
                .is_some_and(|host| self.host.matches(host, self.port))
    }
}

/// Read an entry of a role's host list. Without a scheme it is for HTTPS only, and without a
/// port for the scheme's default port only: another port of a host is another service.
///
/// # Errors
/// What is wrong with the entry.
pub fn parse_binding(entry: &str) -> Result<Binding, String> {
    let entry = entry.trim();
    let mut insecure = false;
    let (scheme, host) = match entry.split_once("://") {
        Some((scheme, host)) if scheme.eq_ignore_ascii_case("https+insecure") => {
            insecure = true;
            ("https", host)
        }
        Some((scheme, host)) if scheme.eq_ignore_ascii_case("http") => ("http", host),
        Some((scheme, host)) if scheme.eq_ignore_ascii_case("https") => ("https", host),
        Some(_) => return Err(format!("'{entry}' must be http or https")),
        None => ("https", entry),
    };
    let host = host.strip_suffix('/').unwrap_or(host);
    let bare = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next(),
        None => host.split(':').next(),
    };
    if bare == Some("*") {
        return Err("'*' would send the credential anywhere".to_string());
    }
    let pattern = HostPattern::parse(host)?;
    // Parsed above, so the digits after the colon are a port.
    let written = match host.strip_prefix('[') {
        Some(rest) => rest.split_once("]:").map(|(_, port)| port),
        None => host
            .split_once(':')
            .filter(|(_, port)| !port.contains(':'))
            .map(|(_, port)| port),
    };
    let port = written
        .and_then(|port| port.parse().ok())
        .unwrap_or(if scheme == "http" { 80 } else { 443 });
    Ok(Binding {
        scheme,
        insecure,
        host: pattern,
        port,
    })
}

/// What the entries of a role's host list say of `url`: not allowed, or what its certificate
/// has to be. An `https+insecure://` entry that allows it wins.
#[must_use]
pub fn fits(entries: &[String], url: &Url) -> Option<HostCertificate> {
    let mut allowing = entries
        .iter()
        .filter_map(|entry| parse_binding(entry).ok())
        .filter(|binding| binding.allows(url))
        .peekable();
    allowing.peek()?;
    Some(if allowing.any(|binding| binding.insecure) {
        HostCertificate::Any
    } else {
        HostCertificate::MustVerify
    })
}

/// A role as it may be listed: never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoleSummary {
    pub name: String,
    pub hosts: Vec<String>,
    /// The headers it sends, by name.
    pub headers: Vec<String>,
    /// Why it cannot be used, when it cannot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unusable: Option<String>,
    /// Set for an account that signs in by itself and can be used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<&'static str>,
}

/// The header names and values a role sends, the values as stored or as vault handles.
fn credentials(
    saved: &Saved,
    vault: &AgentVaultBroker,
    name: &str,
) -> Option<(String, Vec<(String, String)>)> {
    let typed = saved
        .config
        .identities
        .iter()
        .find(|identity| identity.name.eq_ignore_ascii_case(name));
    if let Some(identity) = typed {
        let headers = identity
            .headers
            .iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(header, value)| (header.clone(), value.clone()))
            .collect();
        return Some((identity.name.clone(), headers));
    }
    let role = vault_role(name)?;
    let header = vault.role_header(role);
    // A Vault role the running app holds nothing for still is a role, without a credential.
    (header.is_some()
        || saved
            .vault_roles
            .iter()
            .any(|r| r.eq_ignore_ascii_case(role.as_str())))
    .then(|| (role.as_str().to_string(), header.into_iter().collect()))
}

fn vault_role(name: &str) -> Option<AuthRole> {
    [AuthRole::UserA, AuthRole::UserB, AuthRole::Admin]
        .into_iter()
        .find(|role| role.as_str().eq_ignore_ascii_case(name))
}

fn unusable(hosts: &[String], headers: &[(String, String)]) -> Option<String> {
    if headers.is_empty() {
        Some("no credential is stored for it here".to_string())
    } else if hosts.is_empty() {
        Some(format!("it is bound to no host; {BIND_HINT}"))
    } else {
        None
    }
}

/// Every role of the workspace. One a login names signs in by itself: its stored credential
/// is not what it sends, and `sessions` says where its login stands.
///
/// # Errors
/// The saved roles or session rules cannot be read.
pub fn list(
    store: &WorkspaceStore,
    vault: &AgentVaultBroker,
    sessions: &SessionRegistry,
) -> Result<Vec<RoleSummary>, String> {
    let saved = saved(store)?;
    let accounts = account_rules(store)?;
    let mut names: Vec<&str> = saved
        .config
        .identities
        .iter()
        .map(|identity| identity.name.as_str())
        .collect();
    let others = [AuthRole::UserA, AuthRole::UserB, AuthRole::Admin]
        .map(|role| role.as_str())
        .into_iter()
        .chain(accounts.iter().map(|rule| rule.account.as_str()));
    for name in others {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            names.push(name);
        }
    }
    let mut roles = Vec::new();
    for name in names {
        let Some(state) = account_state(store, sessions, name)? else {
            if let Some((name, headers)) = credentials(&saved, vault, name) {
                let hosts = saved.hosts(&name).to_vec();
                roles.push(RoleSummary {
                    unusable: unusable(&hosts, &headers),
                    headers: headers.into_iter().map(|(header, _)| header).collect(),
                    name,
                    hosts,
                    login: None,
                });
            }
            continue;
        };
        let name = credentials(&saved, vault, name).map_or_else(|| name.to_string(), |(n, _)| n);
        let mut hosts = saved.hosts(&name).to_vec();
        let mut headers = Vec::new();
        // Its own headers and hosts are read from a URL it reaches, when it can be taken up.
        if let Some(account) = hosts_url(store, &name) {
            hosts = account.hosts().to_vec();
            headers = account.header_names();
        }
        roles.push(RoleSummary {
            login: state.is_ok().then_some("signs in by itself"),
            unusable: state.err(),
            name,
            hosts,
            headers,
        });
    }
    Ok(roles)
}

/// The account `name`, taken up for its login's check page.
fn hosts_url(store: &WorkspaceStore, name: &str) -> Option<AccountLogin> {
    let rules = crate::session_rules::load_session_rules(store).ok()?;
    let page = rules.iter().find_map(|rule| {
        rule.actions.iter().find_map(|action| match action {
            crate::session_rules::SessionAction::LoginMacro {
                account: Some(held),
                check,
                ..
            } if held.eq_ignore_ascii_case(name) => Url::parse(&check.page.as_ref()?.url).ok(),
            _ => None,
        })
    })?;
    account_login(store, name, &page).ok().flatten()
}

/// A role ready to be put on a request.
#[derive(Debug, Clone)]
pub struct Applied {
    /// The role's name as saved.
    pub name: String,
    /// Header names with the vault handle that stands for each value.
    pub headers: Vec<(String, String)>,
    /// The vault that fills those handles in: the call that named the role sends with this
    /// one, and every other copy refuses them.
    pub vault: AgentVaultBroker,
    /// Set when a login names the role: it has no `headers`, and is sent by
    /// [`crate::send_as`].
    pub account: Option<Arc<AccountLogin>>,
}

/// Whether any text or name in `value` passes `test`.
fn any_text(value: &serde_json::Value, test: &dyn Fn(&str) -> bool) -> bool {
    match value {
        serde_json::Value::String(text) => test(text),
        serde_json::Value::Array(items) => items.iter().any(|item| any_text(item, test)),
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(key, value)| test(key) || any_text(value, test)),
        _ => false,
    }
}

/// Whether the arguments of a tool call spell out a role's handle. A role is used by naming
/// it; a handle that was read in History and written back is not.
fn writes_role_handle(arguments: &serde_json::Value) -> bool {
    any_text(arguments, &|text| {
        text.to_ascii_lowercase().contains("{{vault:role/")
    })
}

/// Why a call of the tool `name` may not run at all, when its arguments say so: a role's
/// handle written by hand, or a stand-in for a masked value in something that would be sent.
#[must_use]
pub fn unsendable(name: &str, arguments: &serde_json::Value) -> Option<&'static str> {
    if writes_role_handle(arguments) {
        return Some(
            "a role's handle cannot be written into a call; name the role in `role` instead. \
             Nothing was sent",
        );
    }
    // Every stand-in this program writes, the unlabelled ones too.
    let masked = |value: &serde_json::Value| {
        any_text(value, &|t| {
            ["[REDACTED:", "[REDACTED]", "[REDACTED_VAULT_SECRET]"]
                .iter()
                .any(|stand_in| t.contains(stand_in))
        })
    };
    let sends_masked = match name {
        "send_http" | "repeat_request" | "http_request" | "diff_auth_roles"
        | "run_plugin_action" => masked(arguments),
        // The rest of a proof is words about it, which may quote a stand-in.
        "verify_poc" => masked(&arguments["attack"]) || masked(&arguments["control"]),
        _ => false,
    };
    sends_masked.then_some(
        "the request holds '[REDACTED', which stands for a value you were not shown and would \
         be sent as that text. Name a `role` for a credential, or leave the value out. Nothing \
         was sent",
    )
}

/// Whether the header `name` says who sent a request. An anti-forgery token does not.
fn says_who(name: &str) -> bool {
    domain::is_credential_header(name)
        || crate::credential_names::is_credential_name(name) && !domain::is_csrf_name(name)
}

/// Why an agent may not ask for part of an answer to `url` with `headers`: a part can cut a
/// secret in two, and no half of one is recognised, so a request that carries a credential
/// asks for the whole.
#[must_use]
pub fn refused_range(url: &str, headers: &HeaderList) -> Option<&'static str> {
    // `Request-Range` is the old name, which some servers still honour.
    let ranged = ["range", "if-range", "request-range"]
        .iter()
        .any(|name| headers.contains(name));
    let signed = || {
        headers
            .iter()
            .any(|(name, value)| says_who(name) || value.contains("{{vault:"))
            || Url::parse(url).is_ok_and(|url| {
                url.query_pairs()
                    .any(|(name, value)| crate::credential_names::is_secret_in_url(&name, &value))
            })
    };
    (ranged && signed()).then_some(
        "a request with a credential cannot ask for a part of the answer (Range, If-Range): \
         a part can cut a secret in two. Leave those headers out. Nothing was sent",
    )
}

/// Take out of `request` every header that says who sent it: credential headers and names,
/// every saved identity's headers and any role handle.
///
/// # Errors
/// The saved roles cannot be read.
pub fn strip_credentials(store: &WorkspaceStore, request: &mut HeaderList) -> Result<(), String> {
    let identities = saved_headers(store)?;
    request.retain(|name, value| {
        !(value.contains("{{vault:role/")
            || says_who(name)
            || identities
                .iter()
                .any(|headers| headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))))
    });
    Ok(())
}

/// Take out the headers of `request` that carry a role's handle, as a request repeated from
/// History does, and say whether there were any.
pub fn strip_role_handles(request: &mut HeaderList) -> bool {
    let before = request.len();
    request.retain(|_, value| !value.contains("{{vault:role/"));
    request.len() != before
}

/// The anti-forgery cookies of a `Cookie` header, when it holds nothing else.
fn only_csrf_cookies(value: &str) -> bool {
    value
        .split(';')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .all(|pair| {
            pair.split_once('=')
                .is_some_and(|(name, _)| domain::is_csrf_name(name.trim()))
        })
}

impl Applied {
    /// Whether the role carries a credential; `anon` does not.
    fn signs_in(&self) -> bool {
        self.name != ANONYMOUS
    }

    /// # Errors
    /// `headers`, those a call sets itself, hold a credential: a role is sent with its own and
    /// no other, `anon` with none. A `Cookie` of anti-forgery tokens only is not one, and the
    /// role's own goes beside it.
    pub fn refuse_conflict<'h>(
        &self,
        headers: impl IntoIterator<Item = (&'h str, &'h str)>,
    ) -> Result<(), String> {
        for (name, value) in headers {
            if let Some(account) = &self.account {
                if account.refuses_header(name, value) {
                    return Err(format!(
                        "role '{}' signs in by itself, and this call also sets '{name}'; leave \
                         it out. Nothing was sent",
                        self.name
                    ));
                }
                continue;
            }
            if name.eq_ignore_ascii_case("cookie") && only_csrf_cookies(value) {
                continue;
            }
            let own = self
                .headers
                .iter()
                .any(|(header, _)| header.eq_ignore_ascii_case(name));
            if own || says_who(name) {
                return Err(if self.signs_in() {
                    format!(
                        "role '{}' is sent with its own credential only, and this call also \
                         sets '{name}'; leave one of the two out",
                        self.name
                    )
                } else {
                    format!(
                        "'{ANONYMOUS}' sends no credential, and this call sets '{name}'; leave \
                         one of the two out"
                    )
                });
            }
        }
        Ok(())
    }

    /// Whether the token itself says its time is over.
    #[must_use]
    pub fn expired(&self) -> bool {
        self.headers
            .iter()
            .any(|(_, handle)| self.vault.credential_expired(handle))
    }

    /// Put the role's headers on `request`.
    ///
    /// # Errors
    /// The request already has one of them: which credential it meant is not for Penta to pick.
    pub fn put(&self, request: &mut HeaderList) -> Result<(), String> {
        self.refuse_conflict(request.iter())?;
        for (header, handle) in &self.headers {
            match request.get(header) {
                // The call's anti-forgery cookies, which the conflict check let through.
                Some(own) if header.eq_ignore_ascii_case("cookie") => {
                    let both = format!("{handle}; {own}");
                    request.set(header, both);
                }
                _ => request.push(header.as_str(), handle.as_str()),
            }
        }
        Ok(())
    }

    /// Whether the server's answer, or the token itself, says the session is over.
    #[must_use]
    pub fn looks_expired(&self, status: u16, response: &HeaderList) -> bool {
        // What an account's answers say of its session, [`crate::send_as`] reads.
        self.account.is_none()
            && self.signs_in()
            && (super::says_token_invalid(status, response) || self.expired())
    }
}

/// The role `name`, to be sent to `url`. [`ANONYMOUS`] puts nothing on the request.
///
/// # Errors
/// The role is unknown, has no credential, is bound to no host, or not to this one, or its
/// login cannot be used. Nothing may be sent then: a request without the role would answer
/// another question.
pub fn apply(
    store: &WorkspaceStore,
    vault: &AgentVaultBroker,
    name: &str,
    url: &str,
) -> Result<Applied, String> {
    let name = name.trim();
    if name.eq_ignore_ascii_case(ANONYMOUS) {
        return Ok(Applied {
            name: ANONYMOUS.to_string(),
            headers: Vec::new(),
            vault: vault.granting(&[]),
            account: None,
        });
    }
    let saved = saved(store)?;
    let parsed = Url::parse(url).map_err(|e| format!("invalid url: {e}"))?;
    let account = account_login(store, name, &parsed)
        .map_err(|why| format!("role '{name}' cannot be used: {why}; nothing was sent"))?;
    if let Some(account) = account {
        let name = credentials(&saved, vault, name)
            .map_or_else(|| account.name().to_string(), |(name, _)| name);
        return Ok(Applied {
            name,
            headers: Vec::new(),
            vault: vault.granting(&[]),
            account: Some(Arc::new(account)),
        });
    }
    let (name, headers) = credentials(&saved, vault, name)
        .ok_or_else(|| format!("unknown role '{name}'; list_roles names them"))?;
    let hosts = saved.hosts(&name);
    if let Some(why) = unusable(hosts, &headers) {
        return Err(format!("role '{name}' cannot be used: {why}"));
    }
    if fits(hosts, &parsed).is_none() {
        return Err(format!(
            "role '{name}' is bound to {}, not to {}; nothing was sent",
            hosts.join(", "),
            parsed.origin().ascii_serialization()
        ));
    }
    let allowed: protect::HostCheck = {
        let (store, role) = (store.clone(), name.clone());
        Arc::new(move |url: &Url| saved_fits(&store, &role, url))
    };
    let headers = headers
        .into_iter()
        .map(|(header, value)| {
            // A Vault role already is a handle: bind that one.
            let handle = if value.starts_with("{{vault:") {
                vault.bind_hosts(&value, Arc::clone(&allowed));
                value
            } else {
                vault
                    .seal_role(&name, &header, &value, Arc::clone(&allowed))
                    .map_err(|e| format!("role '{name}' cannot be used: {e}"))?
            };
            Ok((header, handle))
        })
        .collect::<Result<Vec<(String, String)>, String>>()?;
    let handles: Vec<&str> = headers.iter().map(|(_, handle)| handle.as_str()).collect();
    let vault = vault.granting(&handles);
    Ok(Applied {
        name,
        headers,
        vault,
        account: None,
    })
}

/// Whether the binding of `role`, as saved now, allows `url`.
fn saved_fits(store: &WorkspaceStore, role: &str, url: &Url) -> Option<HostCertificate> {
    saved(store)
        .ok()
        .and_then(|saved| fits(saved.hosts(role), url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_spelling_of_any_host_is_a_binding() {
        for entry in ["*", "*:443", "http://*", "[*]", "https://[*]:8443"] {
            assert!(parse_binding(entry).is_err(), "{entry}");
        }
        assert!(parse_binding("*.example.test").is_ok());
        assert!(parse_binding("https+insecure://*").is_err());
    }
}
