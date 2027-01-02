//! How a workspace reaches its targets: the upstream proxy rules, client certificates, TLS
//! passthrough hosts, upstream certificate checking, host overrides, time limits and TLS versions
//! saved in the workspace.
//!
//! It also carries the hosts and addresses the person blocked, so that no sender reaches them.
//!
//! Every sender takes an [`Upstream`] or loads one from its [`WorkspaceStore`]. Settings that
//! cannot be read, or are invalid, are an error. A rule or certificate that misses its secret
//! refuses the destinations it matches: a send never falls back to going direct, or without its
//! certificate.
//! Proxy passwords and client keys live in owner-only files beside the database, not in it.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use domain::WorkspaceStore;
use policy::{AssetInterceptRule, check_asset_intercept_rules};

use crate::secret_file::{
    BINDING_SUFFIX, CERT_PREFIX, PROXY_PASSWORDS, SAVED_ELSEWHERE, Secrets, secrets_saved_elsewhere,
};
use serde::{Deserialize, Serialize};

use crate::ca::ClientIdentity;
use crate::reach::{HostOverrideSetting, TargetTimeouts, TlsVersions};
use crate::routing::{
    DEFAULT_INVISIBLE_TLS_PORT, HostPattern, ListenerRouting, UpstreamHop, UpstreamProxy,
    UpstreamProxyKind, UpstreamRule,
};

/// The workspace key the listener settings are saved under.
pub const LISTENER_SETTINGS_KEY: &str = "proxy_listener_json";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamKind {
    #[default]
    Direct,
    Http,
    Https,
    Socks5,
}

impl UpstreamKind {
    /// The kind of proxy a rule dials; `None` to go direct.
    #[must_use]
    pub const fn proxy_kind(self) -> Option<UpstreamProxyKind> {
        match self {
            Self::Direct => None,
            Self::Http => Some(UpstreamProxyKind::Http),
            Self::Https => Some(UpstreamProxyKind::Https),
            Self::Socks5 => Some(UpstreamProxyKind::Socks5),
        }
    }
}

/// One upstream rule as saved; the first enabled rule that matches a destination wins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamRuleSetting {
    /// Names the rule's password; letters, digits, `-` and `_`.
    pub id: String,
    pub enabled: bool,
    pub destination: String,
    pub kind: UpstreamKind,
    pub proxy_host: String,
    pub proxy_port: u16,
    /// Empty for a proxy that asks for no sign-in.
    pub username: String,
    /// PEM certificate authorities trusted for an HTTPS proxy's own certificate, beside the
    /// public ones. Not a secret.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub proxy_ca: String,
}

impl UpstreamRuleSetting {
    /// The proxy this rule dials, without its sign-in; `None` to go direct.
    ///
    /// # Errors
    /// The host, the port or the CA certificate cannot be used.
    pub fn proxy(&self) -> Result<Option<UpstreamProxy>, String> {
        let Some(kind) = self.kind.proxy_kind() else {
            return Ok(None);
        };
        let proxy = UpstreamProxy::new(kind, &self.proxy_host, self.proxy_port)?;
        if kind == UpstreamProxyKind::Https && !self.proxy_ca.is_empty() {
            proxy.with_ca_pem(&self.proxy_ca).map(Some)
        } else {
            Ok(Some(proxy))
        }
    }
}

/// A client certificate presented to the hosts `destination` matches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientCertSetting {
    /// Names the certificate's file; letters, digits, `-` and `_`.
    pub id: String,
    pub enabled: bool,
    pub destination: String,
    /// Shown to the person; not used to connect.
    pub subject: String,
}

/// A saved proxy password and the proxy it was typed for: it is sent to no other.
#[derive(Clone, Serialize, Deserialize)]
struct SavedPassword {
    host: String,
    port: u16,
    /// Typed for a proxy reached over TLS: it is not sent to one in the clear.
    #[serde(default)]
    tls: bool,
    password: String,
}

impl SavedPassword {
    fn new(rule: &UpstreamRuleSetting, password: String) -> Self {
        Self {
            host: proxy_host_key(&rule.proxy_host),
            port: rule.proxy_port,
            tls: rule.kind == UpstreamKind::Https,
            password,
        }
    }

    fn is_for(&self, rule: &UpstreamRuleSetting) -> bool {
        self.port == rule.proxy_port
            && self.host == proxy_host_key(&rule.proxy_host)
            && (!self.tls || rule.kind == UpstreamKind::Https)
    }
}

fn proxy_host_key(host: &str) -> String {
    host.trim().trim_matches(['[', ']']).to_ascii_lowercase()
}

fn type_password_again(rule: &UpstreamRuleSetting, elsewhere: bool) -> String {
    let why = match elsewhere {
        true => SAVED_ELSEWHERE,
        false => "none is saved for this type, host and port",
    };
    format!(
        "type the password for the upstream proxy {}:{} of rule '{}' again: {why}",
        rule.proxy_host.trim(),
        rule.proxy_port,
        rule.destination
    )
}

/// The listener settings a workspace saves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListenerSettings {
    pub bind_address: String,
    pub port: u16,
    pub tls_passthrough: Vec<String>,
    pub upstream_rules: Vec<UpstreamRuleSetting>,
    pub client_certs: Vec<ClientCertSetting>,
    pub verify_upstream_tls: bool,
    pub invisible_tls_port: u16,
    /// The enabled one that names a host most exactly wins.
    pub host_overrides: Vec<HostOverrideSetting>,
    pub timeouts: TargetTimeouts,
    pub tls_versions: TlsVersions,
    /// The host overrides that were off here when these were read: they came with the workspace
    /// and wait to be allowed, so `host_overrides` shows none of them. Never written.
    #[serde(skip)]
    pub waiting_overrides: Vec<HostOverrideSetting>,
}

impl Default for ListenerSettings {
    fn default() -> Self {
        Self {
            bind_address: Ipv4Addr::LOCALHOST.to_string(),
            port: 8788,
            tls_passthrough: Vec::new(),
            upstream_rules: Vec::new(),
            client_certs: Vec::new(),
            verify_upstream_tls: false,
            invisible_tls_port: DEFAULT_INVISIBLE_TLS_PORT,
            host_overrides: Vec::new(),
            timeouts: TargetTimeouts::default(),
            tls_versions: TlsVersions::default(),
            waiting_overrides: Vec::new(),
        }
    }
}

/// Secrets to write with [`ListenerSettings::save`]. A rule or certificate left out keeps the
/// secret it already has.
#[derive(Default)]
pub struct SecretChanges {
    /// Rule id to proxy password; an empty one removes the saved password.
    pub passwords: BTreeMap<String, String>,
    /// Certificate id to the identity imported from PEM or PKCS#12.
    pub client_certs: BTreeMap<String, ClientIdentity>,
}

impl fmt::Debug for SecretChanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretChanges")
            .field("passwords", &self.passwords.keys().collect::<Vec<_>>())
            .field("client_certs", &self.client_certs)
            .finish()
    }
}

impl ListenerSettings {
    /// The saved settings, or the defaults when the workspace saved none.
    ///
    /// # Errors
    /// The store cannot be read, or what it holds is not listener settings.
    pub fn load(store: &WorkspaceStore) -> Result<Self, String> {
        // Before the settings: what is allowed between the two reads then shows in them.
        let waited = stored_waiting(store)?;
        let raw = store
            .get_kv(LISTENER_SETTINGS_KEY)
            .map_err(|e| format!("cannot read the saved proxy listener settings: {e}"))?;
        let mut settings: Self = match raw {
            Some(raw) => serde_json::from_str(&raw).map_err(unreadable)?,
            None => Self::default(),
        };
        if settings.host_overrides.is_empty() {
            settings.waiting_overrides = match waited {
                Some(waited) => waited,
                None => stored_waiting(store)?.unwrap_or_default(),
            };
        }
        // One whose host cannot be read leaves open which name to refuse, so all are.
        let overrides = settings.host_overrides.iter();
        for host in overrides.chain(&settings.waiting_overrides) {
            if host.enabled {
                host.names().map_err(unreadable)?;
            }
        }
        Ok(settings)
    }

    /// What the enabled rules and certificates need that no saved secret holds for the
    /// workspace folder `root`, as after restoring an archive, which never carries secrets.
    #[must_use]
    pub fn missing_secrets(&self, root: &std::path::Path) -> Vec<String> {
        let secrets = Secrets::at(os::penta_home().as_deref(), root).ok();
        let saved = |name: &str| secrets.as_ref().is_some_and(|secrets| secrets.exists(name));
        let no_passwords = !saved(PROXY_PASSWORDS);
        let passwords = self
            .upstream_rules
            .iter()
            .filter(|rule| no_passwords && rule.enabled && !rule.username.is_empty())
            .map(|rule| {
                format!(
                    "the proxy password of '{}' for {}",
                    rule.username, rule.destination
                )
            });
        let certificates = self
            .client_certs
            .iter()
            .filter(|cert| cert.enabled && !saved(&cert_file(&cert.id)))
            .map(|cert| format!("the client certificate for {}", cert.destination));
        passwords.chain(certificates).collect()
    }

    /// Put the saved settings back to the defaults: no upstream proxy, no client certificate.
    /// The way out when they cannot be read.
    ///
    /// # Errors
    /// The store cannot be written.
    pub fn reset(store: &WorkspaceStore) -> Result<(), String> {
        store
            .delete_kv(LISTENER_SETTINGS_KEY)
            .map_err(|e| format!("cannot reset the proxy settings: {e}"))
    }

    /// Where the listener binds.
    ///
    /// # Errors
    /// The address is not an IP address, or the port is 0.
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        let ip: IpAddr =
            self.bind_address.trim().parse().map_err(|_| {
                format!("bind address '{}' is not an IP address", self.bind_address)
            })?;
        if self.port == 0 {
            return Err("proxy port must be between 1 and 65535".to_string());
        }
        Ok(SocketAddr::new(ip, self.port))
    }

    /// Refuse an enabled proxy rule that names the listener at `bound`, which would then call
    /// itself without end. [`Self::save`] and [`Upstream::load`] check the saved port; check a
    /// running listener's own address before saving, since it may be bound elsewhere.
    ///
    /// # Errors
    /// The refusal, naming the rule's destination.
    pub fn check_listener(&self, bound: SocketAddr) -> Result<(), String> {
        self.upstream_rules
            .iter()
            .filter(|r| r.enabled && r.kind != UpstreamKind::Direct)
            .try_for_each(|r| {
                refuse_own_listener(&r.destination, &r.proxy_host, r.proxy_port, bound)
            })
    }

    /// Check everything, write the secrets to their owner-only files, save the settings and
    /// return what they make. Fields another version saved are kept.
    ///
    /// A rule or certificate that this save adds or changes, its secret included, must have its
    /// secret. One left as it was does not stop the save, and goes on refusing what it matches.
    ///
    /// # Errors
    /// Invalid settings (nothing is written), or a failed write.
    pub fn save(&self, store: &WorkspaceStore, secrets: SecretChanges) -> Result<Upstream, String> {
        self.listen_addr()?;
        check_ids(self.upstream_rules.iter().map(|r| r.id.as_str()))?;
        check_ids(self.client_certs.iter().map(|c| c.id.as_str()))?;
        for rule in &self.upstream_rules {
            HostPattern::parse(&rule.destination)?;
        }
        for cert in &self.client_certs {
            HostPattern::parse(&cert.destination)?;
        }
        check_ids(self.host_overrides.iter().map(|o| o.id.as_str()))?;

        // The list a person was shown holds none of those that wait: a new one written over
        // them, or an empty one once they are allowed, would drop them, and their names would
        // go where DNS says.
        let waiting = stored_waiting(store)?;
        if !self.waiting_overrides.is_empty() && waiting.is_none() {
            return Err(OVERRIDES_CHANGED.to_string());
        }
        if !self.host_overrides.is_empty()
            && let Some(waiting) = &waiting
            && !waiting.iter().all(|o| self.host_overrides.contains(o))
        {
            return Err(
                "host overrides that came with this workspace were not allowed on this computer, \
                 and another cannot be added until they are: allow them in Settings > Agents, or \
                 with `penta-cli trust`, then remove in Settings > Proxy and TLS those you do not \
                 want"
                    .to_string(),
            );
        }
        // Refused before any secret is touched. Rules and certificates that are off are not in
        // `self`, so their secrets are not taken for leftovers while any part is off.
        let json = self.merged_json(store)?;
        let some_off = store
            .check_kv_write(LISTENER_SETTINGS_KEY, &json)
            .map_err(save_failed)?;
        // What is saved now; unreadable settings make every item a new one.
        let before = Self::load(store).unwrap_or_default();
        for host in &self.host_overrides {
            // One that was saved before stops no other change, and refuses its name.
            if before.host_overrides.contains(host) {
                continue;
            }
            host.parse().map_err(|e| e.to_string())?;
            if host.enabled
                && let Some(other) = self.other_override(host)
            {
                return Err(format!(
                    "'{}' is already sent to {}: remove that host override or turn it off first",
                    other.host.trim(),
                    other.address.trim()
                ));
            }
        }
        let retyped: HashSet<String> = secrets.passwords.keys().cloned().collect();
        let files = Secrets::of(store)?;
        let old_passwords = files.as_ref().map(read_passwords).transpose();
        let mut passwords = old_passwords.unwrap_or_default().unwrap_or_default();
        let changed_passwords = !secrets.passwords.is_empty();
        for (id, password) in secrets.passwords {
            match self.upstream_rules.iter().find(|r| r.id == id) {
                Some(rule) if !password.is_empty() => {
                    passwords.insert(id, SavedPassword::new(rule, password));
                }
                _ => {
                    passwords.remove(&id);
                }
            }
        }
        let listed = passwords.len();
        passwords.retain(
            |id, _| match self.upstream_rules.iter().find(|r| &r.id == id) {
                Some(rule) => !rule.username.is_empty(),
                None => some_off,
            },
        );
        let changed_passwords = changed_passwords || listed != passwords.len();
        // A password does not follow its rule to another proxy, switched on or not.
        if let Some(moved) = self.upstream_rules.iter().find(|r| {
            r.kind != UpstreamKind::Direct
                && passwords.get(&r.id).is_some_and(|s| !s.is_for(r))
                && !before.upstream_rules.iter().any(|old| {
                    old.id == r.id
                        && old.kind == r.kind
                        && old.proxy_port == r.proxy_port
                        && proxy_host_key(&old.proxy_host) == proxy_host_key(&r.proxy_host)
                })
        }) {
            return Err(type_password_again(moved, false));
        }

        let mut imported: BTreeMap<String, Arc<ClientIdentity>> = secrets
            .client_certs
            .into_iter()
            .map(|(id, identity)| (id, Arc::new(identity)))
            .collect();
        imported.retain(|id, _| self.client_certs.iter().any(|c| &c.id == id));
        let upstream = self.build(
            || Ok(passwords.clone()),
            |cert| match imported.get(&cert.id) {
                Some(identity) => Ok(Arc::clone(identity)),
                // Saved again below for the destination it now names.
                None if before.certificate_moved(cert) => {
                    read_identity(files.as_ref(), &before.certificate(&cert.id))
                }
                None => read_identity(files.as_ref(), cert),
            },
            |rule| retyped.contains(&rule.id) || !before.upstream_rules.contains(rule),
            |cert| !before.client_certs.contains(cert),
            false,
        )?;
        let mut upstream = Upstream {
            host_rules: saved_host_rules(store)?,
            workspace: store.folder(),
            ..upstream
        };
        // Written back empty, what waits to be allowed stays stored and goes on waiting.
        if self.host_overrides.is_empty() {
            upstream.host_overrides = refused_overrides(waiting.as_deref().unwrap_or_default())?;
        }
        let write = || {
            if waiting.is_some() && stored_waiting(store)?.is_none() {
                return Err(OVERRIDES_CHANGED.to_string());
            }
            write_kv(store, &json)
        };

        let Some(files) = files else {
            if !passwords.is_empty() || !imported.is_empty() {
                return Err("this workspace has no folder to keep secrets in".to_string());
            }
            write()?;
            return Ok(upstream);
        };
        // Refused before anything is removed.
        if (changed_passwords && !passwords.is_empty()) || !imported.is_empty() {
            files.can_save()?;
        }
        // The order keeps a save cut short from sending anything to the wrong place. A password
        // names its proxy, so it may be written first. A certificate being replaced is removed
        // first and written last: until then the settings, old or new, refuse.
        for id in imported.keys() {
            files.remove(&cert_file(id))?;
        }
        if changed_passwords {
            if passwords.is_empty() {
                files.remove(PROXY_PASSWORDS)?;
            } else {
                let json = serde_json::to_vec(&passwords)
                    .map_err(|_| "cannot write the proxy passwords".to_string())?;
                files.write(PROXY_PASSWORDS, &json)?;
            }
        }
        write()?;
        for (id, identity) in &imported {
            files.write(&cert_file(id), identity.to_combined_pem().as_bytes())?;
        }
        // A certificate goes to the destination it was saved for; a person who changes that
        // here has said so.
        for cert in &self.client_certs {
            let chosen = imported.contains_key(&cert.id)
                || before.certificate_moved(cert)
                    && bound_to(&files, &cert.id)?
                        == Some(before.certificate(&cert.id).destination);
            if chosen {
                files.write(&binding_file(&cert.id), cert.destination.as_bytes())?;
            }
        }
        if !some_off {
            self.remove_unlisted_secrets(&files);
        }
        Ok(upstream)
    }

    /// Another enabled override for the very names `of` is for: only one of them can hold.
    #[must_use]
    pub fn other_override(&self, of: &HostOverrideSetting) -> Option<&HostOverrideSetting> {
        let names = of.names().ok()?;
        self.host_overrides
            .iter()
            .find(|o| o.enabled && o.id != of.id && o.names().as_ref() == Ok(&names))
    }

    /// The certificate `id` as these settings list it.
    fn certificate(&self, id: &str) -> ClientCertSetting {
        self.client_certs
            .iter()
            .find(|cert| cert.id == id)
            .cloned()
            .unwrap_or_default()
    }

    /// Whether `cert` is one of these that now names another destination.
    fn certificate_moved(&self, cert: &ClientCertSetting) -> bool {
        self.client_certs
            .iter()
            .any(|old| old.id == cert.id && old.destination != cert.destination)
    }

    /// Remove every certificate file, and every unfinished secret file, that these settings do
    /// not list: what an earlier save that was cut short, or a removed certificate, left behind.
    /// Best effort, since the settings are saved by now: the next save tries again.
    fn remove_unlisted_secrets(&self, files: &Secrets<'_>) {
        let listed: HashSet<String> = self
            .client_certs
            .iter()
            .flat_map(|c| [cert_file(&c.id), binding_file(&c.id)])
            .map(|name| name.to_ascii_lowercase())
            .collect();
        let unfinished_passwords = format!("{PROXY_PASSWORDS}.tmp-");
        for name in files.names() {
            let left_over = (name.starts_with(CERT_PREFIX)
                && !listed.contains(&name.to_ascii_lowercase()))
                || name.starts_with(&unfinished_passwords);
            if left_over {
                // The crate keeps no log to report a failure in.
                let _ = files.remove(&name);
            }
        }
    }

    /// These settings over what is stored, so that fields of a newer version are kept.
    fn merged_json(&self, store: &WorkspaceStore) -> Result<String, String> {
        let saved = store.get_kv(LISTENER_SETTINGS_KEY).map_err(save_failed)?;
        let mut merged = saved
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|value| match value {
                serde_json::Value::Object(map) => Some(map),
                _ => None,
            })
            .unwrap_or_default();
        if let serde_json::Value::Object(map) = serde_json::to_value(self).map_err(save_failed)? {
            merged.extend(map);
        }
        Ok(serde_json::Value::Object(merged).to_string())
    }

    /// What the settings make. An enabled rule or certificate without its secret is an error
    /// where `rule_needed` or `cert_needed` says so, and otherwise refuses what it matches.
    fn build(
        &self,
        passwords: impl Fn() -> Result<BTreeMap<String, SavedPassword>, String>,
        identity: impl Fn(&ClientCertSetting) -> Result<Arc<ClientIdentity>, String>,
        rule_needed: impl Fn(&UpstreamRuleSetting) -> bool,
        cert_needed: impl Fn(&ClientCertSetting) -> bool,
        elsewhere: bool,
    ) -> Result<Upstream, String> {
        if self.invisible_tls_port == 0 {
            return Err("the invisible TLS port must be between 1 and 65535".to_string());
        }
        let mut routing = ListenerRouting {
            tls_passthrough: Vec::new(),
            upstream_rules: Vec::new(),
            invisible_tls_port: self.invisible_tls_port,
        };
        for pattern in self.tls_passthrough.iter().filter(|p| !p.trim().is_empty()) {
            routing.tls_passthrough.push(HostPattern::parse(pattern)?);
        }
        let mut saved_passwords = None;
        for rule in self.upstream_rules.iter().filter(|r| r.enabled) {
            let destination = HostPattern::parse(&rule.destination)?;
            let hop = match rule.proxy()? {
                None => UpstreamHop::Direct,
                Some(proxy) => {
                    if rule.username.is_empty() {
                        UpstreamHop::Proxy(proxy)
                    } else {
                        check_id(&rule.id)?;
                        let signed_in = match saved_passwords.get_or_insert_with(&passwords) {
                            Ok(all) => all
                                .get(&rule.id)
                                .filter(|saved| saved.is_for(rule))
                                .ok_or_else(|| type_password_again(rule, elsewhere))
                                .and_then(|saved| {
                                    proxy.with_credentials(&rule.username, &saved.password)
                                }),
                            Err(reason) => Err(reason.clone()),
                        };
                        match signed_in {
                            Ok(proxy) => UpstreamHop::Proxy(proxy),
                            Err(reason) if rule_needed(rule) => return Err(reason),
                            Err(reason) => UpstreamHop::Refuse(reason),
                        }
                    }
                }
            };
            routing
                .upstream_rules
                .push(UpstreamRule { destination, hop });
        }
        let mut upstream = Upstream::new(routing).with_strict_tls(self.verify_upstream_tls);
        for cert in self.client_certs.iter().filter(|c| c.enabled) {
            check_id(&cert.id)?;
            let pattern = HostPattern::parse(&cert.destination)?;
            let identity = identity(cert);
            match &identity {
                Err(reason) if cert_needed(cert) => return Err(reason.clone()),
                _ => upstream.client_certs.push((pattern, identity)),
            }
        }
        for host in self.host_overrides.iter().filter(|o| o.enabled) {
            let names = host.names().map_err(unreadable)?;
            let to = host.parse().map(|(_, ip)| ip).map_err(|_| {
                format!(
                    "the host override for '{names}' has no valid address, so nothing is sent to \
                     it: remove it in Settings > Proxy and TLS"
                )
            });
            let mut saved = upstream.host_overrides.iter_mut();
            match saved.find(|(other, _)| *other == names) {
                // Which one was meant is not for Penta to guess.
                Some((_, other)) if *other != to => {
                    *other = Err(format!(
                        "two host overrides send '{names}' to different addresses, so nothing is \
                         sent to it: turn one off in Settings > Proxy and TLS"
                    ));
                }
                Some(_) => {}
                None => upstream.host_overrides.push((names, to)),
            }
        }
        sort_overrides(&mut upstream.host_overrides);
        self.timeouts.check()?;
        upstream.timeouts = self.timeouts;
        upstream.tls_versions = self.tls_versions;
        self.check_listener(self.listen_addr()?)?;
        Ok(upstream)
    }
}

/// The names of a host override, and the address they are sent to or why nothing is.
type HostOverride = (HostPattern, Result<IpAddr, String>);

fn sort_overrides(overrides: &mut [HostOverride]) {
    overrides.sort_by_key(|(names, _)| names.breadth());
}

const OVERRIDES_CHANGED: &str = "the host overrides that came with this workspace were allowed or \
                                 removed in the meantime, so nothing was saved: try again";

fn unreadable(why: impl std::fmt::Display) -> String {
    format!(
        "saved proxy listener settings are unreadable: {why}. Nothing is sent until they are \
         reset: Settings > Proxy and TLS > Reset, or `penta-cli proxy --workspace <dir> \
         --reset-settings`"
    )
}

/// The host overrides that came with the workspace and were not allowed on this computer.
fn stored_waiting(store: &WorkspaceStore) -> Result<Option<Vec<HostOverrideSetting>>, String> {
    store
        .inactive_kv_field(LISTENER_SETTINGS_KEY, "/host_overrides")
        .map_err(|e| format!("cannot read the saved host overrides: {e}"))?
        .map(serde_json::from_value)
        .transpose()
        .map_err(unreadable)
}

/// What overrides that wait to be allowed do meanwhile: their names are refused, because what
/// DNS says is not where whoever saved them meant to send.
fn refused_overrides(stored: &[HostOverrideSetting]) -> Result<Vec<HostOverride>, String> {
    let mut waiting = Vec::new();
    for host in stored.iter().filter(|o| o.enabled) {
        let names = host.names().map_err(unreadable)?;
        let why = format!(
            "the host override for '{names}' was not allowed on this computer, so nothing is sent \
             to it: allow it in Settings > Agents, or with `penta-cli trust`. One you do not want \
             can then be removed in Settings > Proxy and TLS"
        );
        waiting.push((names, Err(why)));
    }
    sort_overrides(&mut waiting);
    Ok(waiting)
}

/// What a send needs to know to reach a destination. The default goes direct, with no client
/// certificate, recording rather than refusing an unverified server certificate.
#[derive(Debug, Clone, Default)]
pub struct Upstream {
    routing: ListenerRouting,
    /// The identity to present, or why the destinations it matches are refused.
    client_certs: Vec<(HostPattern, Result<Arc<ClientIdentity>, String>)>,
    strict_tls: bool,
    /// Hosts and addresses nothing is sent to.
    pub(crate) host_rules: Vec<AssetInterceptRule>,
    /// The most exact first.
    host_overrides: Vec<HostOverride>,
    pub(crate) timeouts: TargetTimeouts,
    pub(crate) tls_versions: TlsVersions,
    /// The workspace these are from, when it is in a folder.
    workspace: Option<std::path::PathBuf>,
}

/// The host rules the workspace has on.
///
/// # Errors
/// The store could not be read, or a saved rule cannot be: nothing is to be sent then.
pub fn saved_host_rules(store: &WorkspaceStore) -> Result<Vec<AssetInterceptRule>, String> {
    store
        .list_asset_intercept_rules()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|r| r.enabled)
        .map(|r| {
            AssetInterceptRule::parse(&r.id, &r.name, true, &r.match_kind, &r.pattern, &r.action)
                .map_err(|e| format!("saved host rule '{}' cannot be applied: {e}", r.name))
        })
        .collect()
}

impl Upstream {
    #[must_use]
    pub fn direct() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn new(routing: ListenerRouting) -> Self {
        Self {
            routing,
            ..Self::default()
        }
    }

    /// Also present `identity` to the destinations `pattern` matches; the first match wins.
    #[must_use]
    pub fn with_client_identity(
        mut self,
        pattern: HostPattern,
        identity: Arc<ClientIdentity>,
    ) -> Self {
        self.client_certs.push((pattern, Ok(identity)));
        self
    }

    /// Refuse a server certificate that fails verification instead of recording why.
    #[must_use]
    pub const fn with_strict_tls(mut self, strict: bool) -> Self {
        self.strict_tls = strict;
        self
    }

    /// [`ListenerSettings::check_listener`] for a value already built.
    pub(crate) fn check_listener(&self, bound: SocketAddr) -> Result<(), String> {
        for rule in &self.routing.upstream_rules {
            if let UpstreamHop::Proxy(proxy) = &rule.hop {
                let (host, port) = proxy.endpoint();
                refuse_own_listener(&rule.destination.to_string(), host, port, bound)?;
            }
        }
        Ok(())
    }

    /// What the workspace saved. A rule or certificate whose secret is missing, unreadable or
    /// typed for another proxy refuses the destinations it matches.
    ///
    /// # Errors
    /// The settings are unreadable or invalid. Send nothing then.
    pub fn load(store: &WorkspaceStore) -> Result<Self, String> {
        let settings = ListenerSettings::load(store)?;
        let host_rules = saved_host_rules(store)?;
        let upstream = settings.build(
            || match Secrets::of(store)? {
                Some(files) => read_passwords(&files),
                None => Ok(BTreeMap::new()),
            },
            |cert| {
                read_identity(Secrets::of(store)?.as_ref(), cert).map_err(|why| {
                    match secrets_saved_elsewhere(store) {
                        true => format!("{why}; {SAVED_ELSEWHERE}"),
                        false => why,
                    }
                })
            },
            |_| false,
            |_| false,
            secrets_saved_elsewhere(store),
        )?;
        let mut upstream = Self {
            host_rules,
            workspace: store.folder(),
            ..upstream
        };
        // They are off as one, so none is in force beside them.
        if settings.host_overrides.is_empty() {
            upstream.host_overrides = refused_overrides(&settings.waiting_overrides)?;
        }
        Ok(upstream)
    }

    /// These settings for what Penta fetches for itself: the same way out, and nothing of what
    /// the workspace says about its targets.
    #[must_use]
    pub fn for_own_traffic(mut self) -> Self {
        self.host_overrides.clear();
        self.timeouts = TargetTimeouts::default();
        self.tls_versions = TlsVersions::default();
        self
    }

    /// The workspace's time limits for targets.
    #[must_use]
    pub const fn timeouts(&self) -> TargetTimeouts {
        self.timeouts
    }

    /// Whether `proxy_url` is a listener of the workspace these settings are from.
    pub(crate) fn is_own_listener(&self, proxy_url: &str) -> bool {
        self.workspace
            .as_deref()
            .is_some_and(|workspace| is_own_listener(workspace, proxy_url))
    }

    /// Whether a send may go to, or name, `host`, reached at `ip` when that is known.
    ///
    /// # Errors
    /// The person blocked it.
    pub fn check_host(&self, host: &str, ip: Option<IpAddr>) -> Result<(), String> {
        check_asset_intercept_rules(&self.host_rules, host, ip)
    }

    /// `given`, or what the workspace saved when the caller gave none.
    ///
    /// # Errors
    /// As [`Self::load`].
    pub(crate) fn given_or_saved<'a>(
        given: Option<&'a Self>,
        store: &WorkspaceStore,
    ) -> Result<Cow<'a, Self>, String> {
        match given {
            Some(upstream) => Ok(Cow::Borrowed(upstream)),
            None => Self::load(store).map(Cow::Owned),
        }
    }

    /// The upstream proxy that carries traffic to `host:port`, or `None` to go direct.
    ///
    /// # Errors
    /// Why nothing may be sent there: the rule that matches misses its password.
    pub fn proxy_for(&self, host: &str, port: u16) -> Result<Option<&UpstreamProxy>, &str> {
        self.routing.upstream_for(host, port)
    }

    /// The client certificate to present to `host:port`.
    ///
    /// # Errors
    /// Why nothing may be sent there: the certificate that matches cannot be read.
    pub fn client_identity_for(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Option<&Arc<ClientIdentity>>, &str> {
        match self
            .client_certs
            .iter()
            .find(|(pattern, _)| pattern.matches(host, port))
        {
            None => Ok(None),
            Some((_, Ok(identity))) => Ok(Some(identity)),
            Some((_, Err(reason))) => Err(reason),
        }
    }

    /// The address the workspace sends the name `host` to instead of resolving it. An address is
    /// never sent to another.
    ///
    /// # Errors
    /// Why nothing may be sent there: the override waits to be allowed, or two contradict.
    pub(crate) fn host_override(&self, host: &str, port: u16) -> Result<Option<IpAddr>, &str> {
        let found = self
            .host_overrides
            .iter()
            .find(|(names, _)| names.matches(host, port));
        match found {
            Some((_, to)) if host.trim_matches(['[', ']']).parse::<IpAddr>().is_err() => {
                to.as_ref().map(|ip| Some(*ip)).map_err(String::as_str)
            }
            _ => Ok(None),
        }
    }

    #[must_use]
    pub fn is_tls_passthrough(&self, host: &str, port: u16) -> bool {
        self.routing.is_tls_passthrough(host, port)
    }

    /// Whether any destination goes through an upstream proxy.
    #[must_use]
    pub fn chains(&self) -> bool {
        self.routing.uses_upstream_proxy()
    }

    #[must_use]
    pub const fn verifies_tls(&self) -> bool {
        self.strict_tls
    }

    #[must_use]
    pub const fn invisible_tls_port(&self) -> u16 {
        self.routing.invisible_tls_port
    }
}

fn refuse_own_listener(
    destination: &str,
    host: &str,
    port: u16,
    bound: SocketAddr,
) -> Result<(), String> {
    if port == bound.port() && is_this_machine(host, bound.ip()) {
        return Err(format!(
            "the upstream proxy {host}:{port} of the rule for '{destination}' is Penta itself"
        ));
    }
    Ok(())
}

/// Whether `proxy_url` names a listener of `workspace` that lives now, in any spelling of its
/// address. What is sent there on the workspace's behalf is paced and hooked there again.
#[must_use]
pub fn is_own_listener(workspace: &std::path::Path, proxy_url: &str) -> bool {
    let Ok(url) = url::Url::parse(proxy_url.trim()) else {
        return false;
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return false;
    };
    let bound = policy::live_listeners(workspace, port);
    bound.iter().any(|&ip| reaches(host, ip)) && !(is_localhost(host) && other_at(port, &bound))
}

fn is_localhost(host: &str) -> bool {
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    name == "localhost" || name.ends_with(".localhost")
}

/// Whether something that is none of `ours` answers at `port` of this machine. `localhost` names
/// the IPv4 and the IPv6 address, so it may mean that one.
fn other_at(port: u16, ours: &[IpAddr]) -> bool {
    const WAIT: std::time::Duration = std::time::Duration::from_millis(200);
    [
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
    ]
    .into_iter()
    .filter(|ip| !ours.iter().any(|&bound| reaches(&ip.to_string(), bound)))
    .any(|ip| std::net::TcpStream::connect_timeout(&(ip, port).into(), WAIT).is_ok())
}

/// Whether a connection to `host` arrives at a listener bound to `bound`.
fn reaches(host: &str, bound: IpAddr) -> bool {
    let host = host.trim_matches(['[', ']']).trim_end_matches('.');
    let local = bound.is_loopback() || bound.is_unspecified();
    if is_localhost(host) {
        return local;
    }
    // `Url` also reads the short and numeric spellings of an IPv4 address.
    let ip = host.parse().ok().or_else(|| match url::Host::parse(host) {
        Ok(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
        _ => None,
    });
    ip.is_some_and(|ip| reaches_ip(ip, bound))
}

/// Whether a connection to `ip` arrives at a listener bound to `bound`.
pub(crate) fn reaches_ip(ip: IpAddr, bound: IpAddr) -> bool {
    let ip = ip.to_canonical();
    // A listener on `::` takes IPv4 too.
    let family = ip.is_ipv4() == bound.is_ipv4() || (bound.is_ipv6() && bound.is_unspecified());
    let local = bound.is_loopback() || bound.is_unspecified();
    ip == bound
        || (family
            && (ip.is_unspecified() && local
                || bound.is_unspecified() && (ip.is_loopback() || is_interface_address(ip))))
}

/// Whether `ip` is an address of one of this machine's interfaces: only such an address can be
/// bound. Nothing is sent. Another failure, as when no descriptor is left, says nothing about the
/// address and is not read as "not ours": callers refuse a target, or keep a port, on `true`.
pub(crate) fn is_interface_address(ip: IpAddr) -> bool {
    !ip.is_multicast() && binds(std::net::UdpSocket::bind((ip, 0)))
}

fn binds<T>(bound: std::io::Result<T>) -> bool {
    bound.map_or_else(
        |e| e.kind() != std::io::ErrorKind::AddrNotAvailable,
        |_| true,
    )
}

/// Whether `host` is this machine as a listener bound to `bind` sees it: a loopback or
/// unspecified address in any spelling, `localhost`, or `bind` itself.
pub(crate) fn is_this_machine(host: &str, bind: IpAddr) -> bool {
    let host = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if is_localhost(host) {
        return true;
    }
    // `Url` also reads the short and numeric spellings of an IPv4 address.
    let ip = host.parse().ok().or_else(|| match url::Host::parse(host) {
        Ok(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
        _ => None,
    });
    ip.is_some_and(|ip: IpAddr| {
        let ip = ip.to_canonical();
        ip.is_loopback() || ip.is_unspecified() || ip == bind.to_canonical()
    })
}

fn check_id(id: &str) -> Result<(), String> {
    let ok = (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "id '{id}' must be 1 to 64 letters, digits, '-' or '_'"
        ))
    }
}

fn check_ids<'a>(ids: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let mut seen = HashSet::new();
    for id in ids {
        check_id(id)?;
        // Files named after ids share a folder that may not tell case apart.
        if !seen.insert(id.to_ascii_lowercase()) {
            return Err(format!("id '{id}' is used twice"));
        }
    }
    Ok(())
}

fn cert_file(id: &str) -> String {
    format!("{CERT_PREFIX}{id}.pem")
}

/// The file naming the destination a certificate was saved for.
fn binding_file(id: &str) -> String {
    format!("{}{BINDING_SUFFIX}", cert_file(id))
}

fn bound_to(files: &Secrets<'_>, id: &str) -> Result<Option<String>, String> {
    Ok(files
        .read(&binding_file(id))?
        .map(|held| String::from_utf8_lossy(&held).into_owned()))
}

/// The file names of the certificates the settings in effect list, on or off.
pub(crate) fn certificate_files(store: &WorkspaceStore) -> Vec<String> {
    let settings = ListenerSettings::load(store).unwrap_or_default();
    let certs = settings.client_certs.iter();
    certs
        .filter(|cert| check_id(&cert.id).is_ok())
        .map(|cert| cert_file(&cert.id))
        .collect()
}

/// The destination the settings in effect name for the certificate `id`, on or off.
pub(crate) fn certificate_destination(store: &WorkspaceStore, id: &str) -> Option<String> {
    ListenerSettings::load(store)
        .ok()?
        .client_certs
        .into_iter()
        .find(|cert| cert.id == id)
        .map(|cert| cert.destination)
}

fn save_failed(e: impl std::fmt::Display) -> String {
    format!("cannot save the proxy listener settings: {e}")
}

fn write_kv(store: &WorkspaceStore, json: &str) -> Result<(), String> {
    store
        .set_kv(LISTENER_SETTINGS_KEY, json, crate::now_ms())
        .map_err(save_failed)
}

/// The saved passwords. An entry from before the proxy was recorded with it names no proxy, so
/// it is left out and asked for again.
fn read_passwords(files: &Secrets<'_>) -> Result<BTreeMap<String, SavedPassword>, String> {
    match files.read(PROXY_PASSWORDS)? {
        // The parser's message could quote a password, so it is not passed on.
        Some(bytes) => serde_json::from_slice::<BTreeMap<String, serde_json::Value>>(&bytes)
            .map(|entries| {
                entries
                    .into_iter()
                    .filter_map(|(id, entry)| Some((id, serde_json::from_value(entry).ok()?)))
                    .collect()
            })
            .map_err(|_| "the saved proxy passwords are unreadable".to_string()),
        None => Ok(BTreeMap::new()),
    }
}

fn read_identity(
    files: Option<&Secrets<'_>>,
    cert: &ClientCertSetting,
) -> Result<Arc<ClientIdentity>, String> {
    let id = &cert.id;
    let missing = || format!("no client certificate is saved for '{id}'");
    let files = files.ok_or_else(missing)?;
    let bytes = files.read(&cert_file(id))?.ok_or_else(missing)?;
    match bound_to(files, id)? {
        Some(bound) if bound == cert.destination => {}
        bound => {
            let saved = bound.map_or_else(
                || "without a destination".to_string(),
                |bound| format!("for {bound}"),
            );
            return Err(format!(
                "the client certificate '{id}' was saved {saved}: import it again for {}",
                cert.destination
            ));
        }
    }
    ClientIdentity::from_combined_pem(&bytes)
        .map(Arc::new)
        .map_err(|_| format!("the saved client certificate '{id}' is unreadable"))
}

#[cfg(test)]
mod tests {
    use super::{Upstream, is_own_listener};
    use domain::WorkspaceStore;

    /// Whether `done` comes true within a moment. A process another test starts holds copies of
    /// this one's locks and sockets until it runs its own program.
    fn soon(done: impl Fn() -> bool) -> bool {
        (0..200).any(|_| {
            done() || {
                std::thread::sleep(std::time::Duration::from_millis(10));
                false
            }
        })
    }

    #[test]
    fn an_allow_during_a_read_never_leaves_the_name_to_dns()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("workspace.sqlite");
        let store = WorkspaceStore::open(&db)?;
        for last in 1..=20 {
            let json = serde_json::json!({"host_overrides": [{
                "id": "host-1", "enabled": true, "host": "shop.example",
                "address": format!("10.0.0.{last}"),
            }]});
            // As another person's Penta wrote it.
            rusqlite::Connection::open(&db)?.execute(
                "INSERT OR REPLACE INTO workspace_kv (key, value, updated_at_ms)
                 VALUES ('proxy_listener_json', ?1, 1)",
                [json.to_string()],
            )?;
            let waits = store.inactive_grants()?;
            let goes_to = || {
                Upstream::load(&store).map(|upstream| {
                    upstream
                        .host_override("shop.example", 80)
                        .map_err(str::to_string)
                })
            };
            assert!(goes_to()?.is_err());
            std::thread::scope(|scope| {
                let allow = scope.spawn(|| {
                    waits
                        .iter()
                        .all(|g| store.accept_grant(&g.digest).is_ok_and(|found| found))
                });
                while !allow.is_finished() {
                    assert_ne!(goes_to(), Ok(Ok(None)));
                }
                assert!(allow.join().is_ok_and(|allowed| allowed));
            });
            assert!(goes_to()?.is_ok_and(|to| to.is_some()));
        }
        Ok(())
    }

    #[test]
    fn a_listener_is_reached_by_every_spelling_of_its_address() -> std::io::Result<()> {
        let workspace = tempfile::tempdir()?;
        let here = |url: &str| is_own_listener(workspace.path(), url);
        let v4 = policy::announce_listener(workspace.path(), ([127, 0, 0, 1], 18788).into())?;
        for url in [
            "http://127.0.0.1:18788",
            "HTTP://LocalHost:18788/",
            "http://localhost.:18788",
            "http://127.1:18788",
            "http://[::ffff:127.0.0.1]:18788",
            "http://0.0.0.0:18788",
        ] {
            assert!(here(url), "{url}");
        }
        for url in [
            "http://[::1]:18788",
            "http://127.0.0.1:18789",
            "http://10.0.0.1:18788",
            "http://proxy.example:18788",
        ] {
            assert!(!here(url), "{url}");
        }
        // What is no longer held is not believed.
        drop(v4);
        assert!(soon(|| !here("http://127.0.0.1:18788")));
        let any = policy::announce_listener(workspace.path(), ([0_u16; 8], 18788).into())?;
        for url in ["http://127.0.0.1:18788", "http://[::1]:18788"] {
            assert!(here(url), "{url}");
        }
        drop(any);
        Ok(())
    }

    #[test]
    fn localhost_is_not_the_listener_when_another_proxy_has_the_other_address()
    -> std::io::Result<()> {
        let workspace = tempfile::tempdir()?;
        let Ok(other) = std::net::TcpListener::bind("[::1]:0") else {
            return Ok(()); // This machine has no IPv6.
        };
        let port = other.local_addr()?.port();
        let _own = policy::announce_listener(workspace.path(), ([127, 0, 0, 1], port).into())?;
        let here = |host: &str| is_own_listener(workspace.path(), &format!("http://{host}:{port}"));
        assert!(!here("localhost"));
        assert!(here("127.0.0.1"));
        drop(other);
        assert!(soon(|| here("localhost")));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_pipe_or_a_link_planted_as_a_note_is_passed_over() -> std::io::Result<()> {
        let workspace = tempfile::tempdir()?;
        let elsewhere = tempfile::tempdir()?;
        let _real = policy::announce_listener(elsewhere.path(), ([127, 0, 0, 1], 18788).into())?;
        let notes = workspace.path().join(".penta-pace");
        std::fs::create_dir(&notes)?;
        let made = std::process::Command::new("mkfifo")
            .arg(notes.join("listen-18789-127.0.0.1"))
            .status()?;
        assert!(made.success());
        std::os::unix::fs::symlink(
            elsewhere.path().join(".penta-pace/listen-18788-127.0.0.1"),
            notes.join("listen-18788-127.0.0.1"),
        )?;
        let (said, answer) = std::sync::mpsc::channel();
        let dir = workspace.path().to_path_buf();
        std::thread::spawn(move || {
            for port in [18788, 18789] {
                let _ = said.send(is_own_listener(&dir, &format!("http://127.0.0.1:{port}")));
            }
        });
        for _ in 0..2 {
            assert_eq!(
                answer.recv_timeout(std::time::Duration::from_secs(5)),
                Ok(false)
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_notes_folder_lends_no_listener_of_another_workspace() -> std::io::Result<()> {
        let (workspace, other) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let _theirs = policy::announce_listener(other.path(), ([127, 0, 0, 1], 18788).into())?;
        std::os::unix::fs::symlink(
            other.path().join(".penta-pace"),
            workspace.path().join(".penta-pace"),
        )?;
        let url = "http://127.0.0.1:18788";
        assert!(is_own_listener(other.path(), url));
        assert!(!is_own_listener(workspace.path(), url));
        Ok(())
    }
}

#[cfg(test)]
mod interface_tests {
    #[test]
    fn running_out_of_descriptors_does_not_say_the_address_is_gone() {
        let failed = |kind| super::binds::<()>(Err(std::io::Error::from(kind)));
        assert!(failed(std::io::ErrorKind::Other));
        assert!(!failed(std::io::ErrorKind::AddrNotAvailable));
    }
}
