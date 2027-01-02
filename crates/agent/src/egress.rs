//! The one way a model is reached, and where "this workspace's data stays local" is held. Every
//! backend is made with a [`ModelGate`]; only this module builds a client for a model, so a new
//! caller cannot forget either the switch or the record.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use domain::{LocalOnly, ModelSend, SendOutcome, SentRefs, WorkspaceStore};
use policy::local_addresses;
use sha2::{Digest, Sha256};
use url::{Host, Url};

use crate::llm::{LlmError, ModelProfile};

/// The longest a model may send nothing: one that thinks, or is loaded first, is silent for
/// minutes. A reply that keeps coming takes as long as it needs.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Where to change what a refusal refused.
const WHERE: &str = "See Settings > Agent > Keep data local, or `penta-cli local-only <workspace>`";

/// Who is sending, and for which workspace. Cloned cheaply; the clones share what was put in.
#[derive(Clone)]
pub struct ModelGate {
    inner: Arc<Inner>,
}

struct Inner {
    store: Option<WorkspaceStore>,
    feature: &'static str,
    run: String,
    refs: Mutex<SentRefs>,
    /// The client of a workspace that is not held local, which goes where the URL says.
    open: Mutex<Option<reqwest::Client>>,
    /// The client held to the addresses the last local send was checked against.
    held: Mutex<Option<Held>>,
}

struct Held {
    host: String,
    addresses: Vec<SocketAddr>,
    client: reqwest::Client,
}

impl std::fmt::Debug for ModelGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelGate")
            .field("feature", &self.inner.feature)
            .field("run", &self.inner.run)
            .finish_non_exhaustive()
    }
}

fn client(
    hold: Option<(&str, &[SocketAddr])>,
    idle: Duration,
) -> Result<reqwest::Client, LlmError> {
    #[allow(clippy::disallowed_methods)]
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .read_timeout(idle);
    if let Some((host, addresses)) = hold {
        // No proxy of the environment: it would carry the request wherever it likes.
        builder = builder.no_proxy().resolve_to_addrs(host, addresses);
    }
    builder
        .build()
        .map_err(|e| LlmError::InvalidResponse(format!("cannot make an HTTP client: {e}")))
}

/// Where a URL goes.
struct Destination {
    host: Host<String>,
    /// The host as the URL writes it, IPv6 in brackets.
    text: String,
    port: u16,
    /// `host:port`, as the person names it.
    name: String,
}

fn destination(url: &str) -> Result<Destination, LlmError> {
    let parsed = Url::parse(url).map_err(|e| LlmError::InvalidBaseUrl(e.to_string()))?;
    match (
        parsed.host(),
        parsed.host_str(),
        parsed.port_or_known_default(),
    ) {
        (Some(host), Some(text), Some(port)) => Ok(Destination {
            host: host.to_owned(),
            text: text.to_string(),
            port,
            name: format!("{text}:{port}"),
        }),
        _ => Err(LlmError::InvalidBaseUrl(format!("'{url}' names no host"))),
    }
}

/// A model that a server on this machine or a named host passes on to a cloud, by its name.
fn is_cloud_name(model: &str) -> bool {
    let model = model.to_ascii_lowercase();
    model.ends_with("-cloud") || model.ends_with(":cloud")
}

/// The addresses a request to `to` is held to, or why it may not go. The policy crate decides;
/// this only resolves the name for it.
async fn admit(to: &Destination, switch: &LocalOnly) -> Result<Vec<SocketAddr>, String> {
    let refused = |why: String| {
        format!(
            "This workspace's data stays local, so nothing was sent to {}: {why}. {WHERE}",
            to.name
        )
    };
    let resolved: Vec<IpAddr> = match &to.host {
        Host::Ipv4(ip) => vec![(*ip).into()],
        Host::Ipv6(ip) => vec![(*ip).into()],
        Host::Domain(name) => tokio::net::lookup_host((name.as_str(), to.port))
            .await
            .map_err(|e| refused(format!("the name could not be resolved ({e})")))?
            .map(|address| address.ip())
            .collect(),
    };
    local_addresses(&to.text, to.port, &resolved, &switch.allowed.hosts)
        .map_err(|why| refused(why.to_string()))
}

impl ModelGate {
    /// The gate of `feature` (`agent`, `code_review`, ...) in the workspace of `store`, for
    /// the run `run`.
    #[must_use]
    pub fn for_workspace(
        store: &WorkspaceStore,
        feature: &'static str,
        run: impl Into<String>,
    ) -> Self {
        Self::new(Some(store.clone()), feature, run.into())
    }

    /// For a command that opens no workspace, whose data is therefore nobody's: a benchmark
    /// of Penta's own cases. Nothing is held back and nothing is recorded.
    #[must_use]
    pub fn outside_any_workspace(feature: &'static str) -> Self {
        Self::new(None, feature, String::new())
    }

    fn new(store: Option<WorkspaceStore>, feature: &'static str, run: String) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                feature,
                run,
                refs: Mutex::default(),
                open: Mutex::default(),
                held: Mutex::default(),
            }),
        }
    }

    /// Say what Penta has put into what is sent from here on. Only ids the code knows.
    pub fn put_in(&self, refs: SentRefs) {
        let mut all = self
            .inner
            .refs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        all.history_ids.extend(refs.history_ids);
        all.finding_ids.extend(refs.finding_ids);
        all.files.extend(refs.files);
        all.complete = refs.complete;
    }

    fn switch(&self) -> Option<LocalOnly> {
        self.inner.store.as_ref().map(WorkspaceStore::local_only)
    }

    /// Write the row of a send. What cannot be recorded is not sent.
    fn record(&self, send: ModelSend) -> Result<(), LlmError> {
        let Some(store) = &self.inner.store else {
            return Ok(());
        };
        store.record_model_send(&send).map_err(|e| {
            LlmError::Unrecorded(format!(
                "Nothing was sent to the model: what goes to a model is recorded first, and \
                 this workspace could not be written ({e}). Free disk space or make the \
                 workspace writable"
            ))
        })
    }

    fn row(
        &self,
        provider: String,
        model: String,
        host: String,
        body: &[u8],
        local_only: bool,
    ) -> ModelSend {
        ModelSend {
            id: 0,
            at_ms: 0,
            outcome: SendOutcome::Attempted,
            reason: String::new(),
            feature: self.inner.feature.to_string(),
            run: self.inner.run.clone(),
            provider,
            host,
            address: String::new(),
            model,
            bytes: body.len() as u64,
            sha256: hex::encode(Sha256::digest(body)),
            refs: self
                .inner
                .refs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            local_only,
        }
    }

    /// POST `body` to the model of `profile`, with the headers `headers` adds.
    ///
    /// # Errors
    /// The switch refuses where it goes ([`LlmError::LocalOnly`]), the record cannot be
    /// written ([`LlmError::Unrecorded`]), or the request fails.
    pub(crate) async fn post(
        &self,
        profile: &ModelProfile,
        body: &serde_json::Value,
        headers: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, LlmError> {
        let body = serde_json::to_vec(body)
            .map_err(|e| LlmError::InvalidResponse(format!("cannot write the request: {e}")))?;
        let switch = self.switch().filter(|switch| switch.on);
        let to = destination(&profile.base_url)?;
        let mut row = self.row(
            format!("{:?}", profile.provider).to_ascii_lowercase(),
            profile.model.clone(),
            to.name.clone(),
            &body,
            switch.is_some(),
        );
        let client = match &switch {
            None => self.open_client()?,
            Some(switch) => {
                let admitted = if is_cloud_name(&profile.model) {
                    Err(format!(
                        "This workspace's data stays local: the model '{}' is named as one a \
                         server passes on to a cloud. Nothing was sent. {WHERE}",
                        profile.model
                    ))
                } else {
                    admit(&to, switch).await
                };
                match admitted {
                    Ok(addresses) => {
                        row.address = addresses_text(&addresses);
                        self.held_client(&to, addresses)?
                    }
                    Err(why) => return Err(self.refuse(row, why)),
                }
            }
        };
        self.record(row)?;
        Ok(headers(client.post(&profile.base_url))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await?)
    }

    fn open_client(&self) -> Result<reqwest::Client, LlmError> {
        let mut open = self
            .inner
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(made) = open.as_ref() {
            return Ok(made.clone());
        }
        let made = client(None, IDLE_TIMEOUT)?;
        *open = Some(made.clone());
        Ok(made)
    }

    fn held_client(
        &self,
        to: &Destination,
        addresses: Vec<SocketAddr>,
    ) -> Result<reqwest::Client, LlmError> {
        let host = match &to.host {
            Host::Domain(name) => name.clone(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        };
        let mut held = self
            .inner
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(made) = held.as_ref()
            && made.host == host
            && made.addresses == addresses
        {
            return Ok(made.client.clone());
        }
        let made = client(Some((&host, &addresses)), IDLE_TIMEOUT)?;
        *held = Some(Held {
            host,
            addresses,
            client: made.clone(),
        });
        Ok(made)
    }

    /// An agent that runs outside Penta, `agent` if it has a name, is about to be given the
    /// workspace of `store`, through `by`. What model it talks to cannot be seen, so a workspace whose data stays local takes
    /// it only when the person lets outside agents through, and records that it was let in.
    ///
    /// # Errors
    /// The switch refuses, or the record cannot be written.
    pub fn admit_outside_agent(
        store: &WorkspaceStore,
        by: &'static str,
        agent: &str,
    ) -> Result<(), LlmError> {
        let switch = store.local_only();
        if !switch.on {
            return Ok(());
        }
        let gate = Self::for_workspace(store, by, agent);
        let mut row = gate.row(String::new(), String::new(), String::new(), &[], true);
        if switch.allowed.outside_agents {
            row.outcome = SendOutcome::OutsideAgent;
            gate.record(row)
        } else {
            Err(gate.refuse(row, outside_agent_refusal()))
        }
    }

    /// Why an agent outside Penta may not read the workspace now, if it may not. Asked on
    /// every request of one already let in, which the switch may have been turned on under.
    #[must_use]
    pub fn outside_agent_refused(store: &WorkspaceStore) -> Option<String> {
        let switch = store.local_only();
        (switch.on && !switch.allowed.outside_agents).then(outside_agent_refusal)
    }

    /// Whether the agent may use the MCP server `server` here at all: always, unless the
    /// workspace's data stays local and the person has not named it.
    #[must_use]
    pub fn mcp_server_allowed(switch: &LocalOnly, server: &str) -> bool {
        !switch.on || switch.allowed.mcp_servers.contains(server)
    }

    /// Record that `arguments` are about to be handed to the tool `tool` of the MCP server
    /// `server` at `url`, or refuse. In a workspace whose data stays local the server has to be
    /// named, and its address is judged as a model's is: the addresses to hold the call to are
    /// handed back.
    ///
    /// # Errors
    /// The switch refuses, or the record cannot be written.
    pub async fn admit_mcp(
        &self,
        server: &str,
        url: &str,
        tool: &str,
        arguments: &serde_json::Value,
    ) -> Result<Option<Vec<SocketAddr>>, LlmError> {
        let switch = self.switch().filter(|switch| switch.on);
        let body = serde_json::to_vec(arguments)
            .map_err(|e| LlmError::InvalidResponse(format!("cannot write the arguments: {e}")))?;
        let to = destination(url)?;
        let mut row = self.row(
            "mcp".to_string(),
            format!("{server}/{tool}"),
            to.name.clone(),
            &body,
            switch.is_some(),
        );
        let held = match &switch {
            None => Ok(None),
            Some(switch) if !Self::mcp_server_allowed(switch, server) => Err(format!(
                "This workspace's data stays local: the MCP server '{server}' is not one you \
                 named. Nothing was sent. {WHERE}"
            )),
            Some(switch) => admit(&to, switch).await.map(Some),
        };
        match held {
            Ok(held) => {
                if let Some(held) = &held {
                    row.address = addresses_text(held);
                }
                self.record(row)?;
                Ok(held)
            }
            Err(why) => Err(self.refuse(row, why)),
        }
    }

    /// Record a refusal. Refused either way: a row that cannot be written changes nothing.
    fn refuse(&self, mut row: ModelSend, why: String) -> LlmError {
        row.outcome = SendOutcome::Refused;
        row.reason.clone_from(&why);
        LlmError::LocalOnly(match self.record(row) {
            Ok(()) => why,
            Err(e) => format!("{why}. {e}"),
        })
    }
}

fn outside_agent_refusal() -> String {
    format!(
        "This workspace's data stays local, and Penta cannot see which model an agent outside \
         it uses. Nothing was shown to it. If you know its model runs where you say, let \
         outside agents through: {WHERE}"
    )
}

fn addresses_text(addresses: &[SocketAddr]) -> String {
    addresses
        .iter()
        .map(|a| a.ip().to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use domain::LetThroughEntry;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn a_reply_that_keeps_coming_is_not_cut_and_one_that_stalls_is()
    -> Result<(), Box<dyn std::error::Error>> {
        const IDLE: Duration = Duration::from_secs(1);
        const PARTS: usize = 15;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.read(&mut [0_u8; 4096]).await;
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", PARTS + 1);
                let _ = sock.write_all(head.as_bytes()).await;
                for _ in 0..PARTS {
                    tokio::time::sleep(IDLE / 10).await;
                    let _ = sock.write_all(b"x").await;
                }
                // One byte short: the last one never comes.
                let _ = sock.read(&mut [0_u8; 1]).await;
            }
        });
        let mut reply = client(None, IDLE)?
            .get(format!("http://{addr}/"))
            .send()
            .await?;
        let mut came = 0;
        let stalled = loop {
            match reply.chunk().await {
                Ok(Some(part)) => came += part.len(),
                Ok(None) => break false,
                Err(e) => break e.is_timeout(),
            }
        };
        assert_eq!((came, stalled), (PARTS, true));
        Ok(())
    }

    #[tokio::test]
    async fn an_mcp_server_is_handed_nothing_until_named_and_then_only_here()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-egress-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let store = WorkspaceStore::open(dir.join("workspace.sqlite"))?;
        store.set_local_only(true)?;
        let gate = ModelGate::for_workspace(&store, "mcp", "r");
        let arguments = serde_json::json!({ "q": "customer" });
        let call = |url| gate.admit_mcp("notes", url, "add", &arguments);
        let here = "http://127.0.0.1:9/mcp";

        assert!(matches!(call(here).await, Err(LlmError::LocalOnly(_))));
        store.let_through(&LetThroughEntry::McpServer("notes".into()), true)?;
        assert!(call(here).await?.is_some_and(|held| !held.is_empty()));
        // Named, it is still judged by where it is.
        assert!(call("http://192.0.2.1:9/mcp").await.is_err());
        let outcomes: Vec<SendOutcome> = store
            .model_sends(10, false)?
            .into_iter()
            .map(|row| row.outcome)
            .collect();
        assert_eq!(
            outcomes,
            [
                SendOutcome::Refused,
                SendOutcome::Attempted,
                SendOutcome::Refused
            ]
        );
        Ok(())
    }
}
