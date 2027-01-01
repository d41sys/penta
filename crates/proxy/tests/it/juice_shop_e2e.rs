//! What the tests against a live OWASP Juice Shop share (`juice_lab`, `lab_score`). They need
//! `PENTA_JUICE` and are run by `just juice-test` and `just juice-score`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use domain::{BlobStore, EventBus, HeaderList, WorkspaceStore};
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use proxy::intruder::AttackContext;
use proxy::replay::{ReplayOptions, replay_with_options};
use proxy::{
    ProxyConfig, ProxyStartOptions, ReplayRequest, ReplayResponse, RunningProxy, ToolSource,
    start_proxy_with_options,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;
/// Base URL of the Juice Shop under test, or `None` to skip.
pub(super) fn juice() -> Option<String> {
    std::env::var("PENTA_JUICE")
        .ok()
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
}

/// `host:port` of the Juice Shop base URL.
pub(super) fn authority(base: &str) -> String {
    base.split_once("://")
        .map_or(base, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// One workspace: store, blobs, the operator scope for Juice Shop and a fast pacer.
pub(super) struct Workspace {
    base: String,
    pub(super) store: WorkspaceStore,
    pub(super) blobs: BlobStore,
    pub(super) bus: EventBus,
    pub(super) policy: ScopePolicy,
    pub(super) pacer: EgressPacer,
    _dir: tempfile::TempDir,
}

impl Workspace {
    pub(super) fn new(base: &str, label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::Builder::new().prefix(label).tempdir()?;
        Ok(Self {
            base: base.to_string(),
            store: WorkspaceStore::open_in_memory()?,
            blobs: BlobStore::open(dir.path().join("blobs"))?,
            bus: EventBus::new(),
            policy: ScopePolicy::new(vec![authority(base)], vec![], true),
            pacer: EgressPacer::new(PaceConfig {
                requests_per_second: 200.0,
                burst: 200.0,
            }),
            _dir: dir,
        })
    }

    pub(super) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub(super) fn ctx(&self) -> AttackContext<'_> {
        AttackContext {
            policy: &self.policy,
            pacer: &self.pacer,
            store: &self.store,
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            sessions: None,
        }
    }

    fn options(&self, tool: ToolSource) -> ReplayOptions<'_> {
        ReplayOptions {
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            tool_source: tool,
            ..ReplayOptions::default()
        }
    }

    pub(super) async fn send(
        &self,
        req: &ReplayRequest,
    ) -> Result<ReplayResponse, Box<dyn std::error::Error>> {
        Ok(replay_with_options(
            req,
            &self.policy,
            &self.store,
            self.options(ToolSource::Repeater),
        )
        .await?)
    }

    pub(super) async fn start_proxy(&self) -> Result<RunningProxy, Box<dyn std::error::Error>> {
        Ok(start_proxy_with_options(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                ..ProxyConfig::default()
            },
            self.policy.clone(),
            self.store.clone(),
            self.blobs.clone(),
            self.bus.clone(),
            "juice-e2e",
            ProxyStartOptions::default(),
        )
        .await?)
    }
}

pub(super) fn headers(pairs: &[(&str, &str)]) -> HeaderList {
    let mut list = HeaderList::new();
    for (name, value) in pairs {
        list.push(*name, *value);
    }
    list
}

pub(super) fn get(url: String, pairs: &[(&str, &str)]) -> ReplayRequest {
    ReplayRequest {
        method: "GET".to_string(),
        url,
        headers: headers(pairs),
        body: Vec::new(),
    }
}

/// Send `raw` through the proxy at `proxy` and read the whole answer (the request must close).
pub(super) async fn via_proxy(
    proxy: SocketAddr,
    raw: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(raw.as_bytes()).await?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), client.read_to_end(&mut buf)).await??;
    Ok(buf)
}

pub(super) fn proxy_get(base: &str, path: &str, extra: &str) -> String {
    let host = authority(base);
    format!("GET {base}{path} HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: close\r\n\r\n")
}

pub(super) async fn wait_for<T>(
    mut probe: impl FnMut() -> Option<T>,
    what: &str,
) -> Result<T, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(v) = probe() {
            return Ok(v);
        }
        if Instant::now() > deadline {
            return Err(format!("timed out waiting for {what}"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
