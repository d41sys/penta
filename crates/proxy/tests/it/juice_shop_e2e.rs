//! End-to-end checks of every Burp-equivalent tool against a live OWASP Juice Shop.
//!
//! Run with `PENTA_JUICE=http://127.0.0.1:3000 cargo test -p proxy --test it juice_shop_e2e
//! -- --ignored`. Each test returns early when `PENTA_JUICE` is unset.
//!
//! Every test drives the same engine entry points the desktop commands call, so a pass here
//! means the tool does what its pane shows against a real application.

use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use domain::{BlobStore, EventBus, HeaderList, TrafficRecord, TrafficState, WorkspaceStore};
use policy::{EgressPacer, PaceConfig, ScopePolicy};
use proxy::active::AuditRequest;
use proxy::intruder::{AttackContext, AttackControl};
use proxy::replay::{
    HttpVersion, RedirectMode, ReplayInput, ReplayOptions, replay_following_redirects,
    replay_with_options,
};
use proxy::{
    InterceptResolution, ProxyConfig, ProxyStartOptions, ReplayRequest, ReplayResponse,
    RunningProxy, ToolSource, start_proxy_with_options,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

const ADMIN: (&str, &str) = ("admin@juice-sh.op", "admin123");
const JIM: (&str, &str) = ("jim@juice-sh.op", "ncc-1701");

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

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("penta-juice-{label}-{nanos}"))
}

/// One workspace: store, blobs, the operator scope for Juice Shop and a fast pacer.
pub(super) struct Workspace {
    base: String,
    pub(super) store: WorkspaceStore,
    pub(super) blobs: BlobStore,
    pub(super) bus: EventBus,
    pub(super) policy: ScopePolicy,
    pub(super) pacer: EgressPacer,
    dir: PathBuf,
}

impl Workspace {
    pub(super) fn new(base: &str, label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = temp_dir(label);
        Ok(Self {
            base: base.to_string(),
            store: WorkspaceStore::open_in_memory()?,
            blobs: BlobStore::open(dir.join("blobs"))?,
            bus: EventBus::new(),
            policy: ScopePolicy::new(vec![authority(base)], vec![], true),
            pacer: EgressPacer::new(PaceConfig {
                requests_per_second: 200.0,
                burst: 200.0,
            }),
            dir,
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

    async fn login(
        &self,
        (email, password): (&str, &str),
    ) -> Result<String, Box<dyn std::error::Error>> {
        let resp = self
            .send(&login_request(&self.base, email, password))
            .await?;
        assert_eq!(resp.status_code, 200, "login {email}: {}", resp.body_utf8);
        let json: serde_json::Value = serde_json::from_str(&resp.body_utf8)?;
        Ok(json["authentication"]["token"]
            .as_str()
            .ok_or("login answer has no token")?
            .to_string())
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

    fn traffic(&self) -> Result<Vec<TrafficRecord>, Box<dyn std::error::Error>> {
        Ok(self.store.list_traffic(5_000)?)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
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

fn login_request(base: &str, email: &str, password: &str) -> ReplayRequest {
    ReplayRequest {
        method: "POST".to_string(),
        url: format!("{base}/rest/user/login"),
        headers: headers(&[("Content-Type", "application/json")]),
        body: serde_json::json!({ "email": email, "password": password })
            .to_string()
            .into_bytes(),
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

/// Head (as text) and de-chunked, decompressed body of a raw HTTP/1.1 response.
fn split_response(raw: &[u8]) -> Result<(String, Vec<u8>), Box<dyn std::error::Error>> {
    let pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("response has no header end")?;
    let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
    let mut body = raw[pos + 4..].to_vec();
    let lower = head.to_ascii_lowercase();
    if lower.contains("transfer-encoding: chunked") {
        body = dechunk(&body)?;
    }
    if lower.contains("content-encoding: gzip") {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(body.as_slice()).read_to_end(&mut out)?;
        body = out;
    }
    Ok((head, body))
}

fn dechunk(mut data: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("bad chunk size line")?;
        let size_text = String::from_utf8_lossy(&data[..line_end]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        out.extend_from_slice(data.get(..size).ok_or("short chunk")?);
        data = data.get(size + 2..).ok_or("short chunk trailer")?;
    }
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

macro_rules! juice_or_skip {
    () => {
        match juice() {
            Some(base) => base,
            None => {
                eprintln!("PENTA_JUICE unset; skipping");
                return Ok(());
            }
        }
    };
}

// ---------------------------------------------------------------- Proxy History

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn proxy_history_rows_are_complete() -> TestResult {
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "history")?;
    let proxy = ws.start_proxy().await?;
    let raw = via_proxy(
        proxy.addr,
        &proxy_get(&base, "/rest/products/search?q=apple", ""),
    )
    .await?;
    let (head, body) = split_response(&raw)?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(String::from_utf8_lossy(&body).contains("Apple Juice"));

    let row = wait_for(
        || {
            ws.traffic().ok()?.into_iter().find(|r| {
                r.path == "/rest/products/search?q=apple" && r.state == TrafficState::Complete
            })
        },
        "history row",
    )
    .await?;
    assert_eq!(row.method, "GET");
    assert_eq!(row.host, authority(&base));
    assert_eq!(row.status_code, 200);
    assert_eq!(row.http_version, "HTTP/1.1");
    assert!(row.state_reason.is_empty());
    let resp_hash = row
        .response_blob_hash
        .as_deref()
        .ok_or("no response blob")?;
    let stored = String::from_utf8_lossy(&ws.blobs.get(resp_hash)?).into_owned();
    assert!(stored.contains("Apple Juice"), "stored body: {stored:.200}");
    assert!(
        row.response_headers_json
            .to_ascii_lowercase()
            .contains("content-type")
    );
    proxy.shutdown();
    Ok(())
}

// ---------------------------------------------------------------- Intercept

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn intercept_holds_modifies_drops_and_master_switch_releases() -> TestResult {
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "intercept")?;
    let proxy = ws.start_proxy().await?;
    let addr = proxy.addr;
    let intercept = proxy.intercept.clone();

    // Off: passes straight through.
    let raw = via_proxy(addr, &proxy_get(&base, "/rest/products/search?q=apple", "")).await?;
    assert!(String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 200"));
    assert!(intercept.list_pending().is_empty());

    intercept.set_enabled(true);

    // Modify: the held search for "apple" is rewritten to "banana" before it leaves.
    let req = proxy_get(&base, "/rest/products/search?q=apple", "");
    let send = tokio::spawn(async move { via_proxy(addr, &req).await.map_err(|e| e.to_string()) });
    let held = wait_for(
        || intercept.list_pending().into_iter().next(),
        "held request",
    )
    .await?;
    assert_eq!(held.path, "/rest/products/search?q=apple");
    assert_eq!(held.http_version, "HTTP/1.1");
    intercept.resolve(
        held.id,
        InterceptResolution::Modify {
            method: None,
            path: Some("/rest/products/search?q=banana".to_string()),
            status_code: None,
            headers: held.headers.clone(),
            body_b64: None,
            intercept_response: false,
        },
    )?;
    let (head, body) = split_response(&send.await??)?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("Banana Juice") && !text.contains("Apple Juice"),
        "{text:.300}"
    );

    // Drop: the client gets Penta's 502 page and History records the drop.
    let req = proxy_get(&base, "/rest/products/search?q=drop-me", "");
    let send = tokio::spawn(async move { via_proxy(addr, &req).await.map_err(|e| e.to_string()) });
    let held = wait_for(
        || intercept.list_pending().into_iter().next(),
        "held request",
    )
    .await?;
    intercept.resolve(
        held.id,
        InterceptResolution::Drop {
            reason: "e2e".to_string(),
        },
    )?;
    let raw = send.await??;
    assert!(String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 502"));
    wait_for(
        || {
            ws.traffic()
                .ok()?
                .into_iter()
                .find(|r| r.path.ends_with("q=drop-me") && r.state == TrafficState::Dropped)
        },
        "dropped history row",
    )
    .await?;

    // Master switch off releases the held request unchanged.
    let req = proxy_get(&base, "/rest/products/search?q=apple", "");
    let send = tokio::spawn(async move { via_proxy(addr, &req).await.map_err(|e| e.to_string()) });
    wait_for(
        || intercept.list_pending().into_iter().next(),
        "held request",
    )
    .await?;
    intercept.set_enabled(false);
    let (head, body) = split_response(&send.await??)?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(String::from_utf8_lossy(&body).contains("Apple Juice"));
    assert!(intercept.list_pending().is_empty());
    proxy.shutdown();
    Ok(())
}

// ---------------------------------------------------------------- Match & replace

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn match_and_replace_rewrites_gzip_response_body() -> TestResult {
    use proxy::{RewriteAction, RewriteMatcher, RewritePhase, RewriteRule};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "rewrite")?;
    let proxy = ws.start_proxy().await?;
    proxy.rewrite.upsert_rule(RewriteRule {
        id: "juice".to_string(),
        name: "Rename juice".to_string(),
        enabled: true,
        priority: 10,
        phase: RewritePhase::Response,
        matcher: RewriteMatcher {
            path_regex: Some("^/rest/products/search".to_string()),
            ..RewriteMatcher::default()
        },
        actions: vec![RewriteAction::ReplaceBodyRegex {
            pattern: "Apple Juice".to_string(),
            replacement: "Penta Juice".to_string(),
            literal: true,
        }],
    })?;
    proxy.rewrite.upsert_rule(RewriteRule {
        id: "hdr".to_string(),
        name: "Tag request".to_string(),
        enabled: true,
        priority: 10,
        phase: RewritePhase::Request,
        matcher: RewriteMatcher::default(),
        actions: vec![RewriteAction::SetHeader {
            name: "X-Penta-E2E".to_string(),
            value: "1".to_string(),
        }],
    })?;
    let raw = via_proxy(
        proxy.addr,
        &proxy_get(
            &base,
            "/rest/products/search?q=",
            "Accept-Encoding: gzip\r\n",
        ),
    )
    .await?;
    let (head, body) = split_response(&raw)?;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("Penta Juice"),
        "rewrite missed the gzip body: {text:.300}"
    );
    assert!(!text.contains("Apple Juice"));
    let row = wait_for(
        || {
            ws.traffic()
                .ok()?
                .into_iter()
                .find(|r| r.path == "/rest/products/search?q=" && r.state == TrafficState::Complete)
        },
        "history row",
    )
    .await?;
    assert!(
        row.request_headers_json.contains("X-Penta-E2E")
            || row.request_headers_json.contains("x-penta-e2e")
    );
    proxy.shutdown();
    Ok(())
}

// ---------------------------------------------------------------- Repeater

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn repeater_replays_framed_and_verbatim() -> TestResult {
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "repeater")?;
    let token = ws.login(ADMIN).await?;
    let auth = format!("Bearer {token}");
    let cookie = format!("token={token}");
    let whoami = get(
        ws.url("/rest/user/whoami"),
        &[("Authorization", &auth), ("Cookie", &cookie)],
    );
    let chain = replay_following_redirects(
        ReplayInput::Framed(&whoami),
        &ws.policy,
        &ws.store,
        ws.options(ToolSource::Repeater),
        RedirectMode::Never,
        10,
    )
    .await?;
    let hop = chain.hops.last().ok_or("no hop")?;
    assert_eq!(hop.response.status_code, 200);
    assert!(
        hop.response.body_utf8.contains("admin@juice-sh.op"),
        "{}",
        hop.response.body_utf8
    );
    assert_eq!(hop.response.http_version, HttpVersion::Http11);

    // Verbatim: odd header casing and an explicit Content-Length go out exactly as typed.
    let host = authority(&base);
    let body = r#"{"email":"admin@juice-sh.op","password":"admin123"}"#;
    let raw = format!(
        "POST /rest/user/login HTTP/1.1\r\nhOsT: {host}\r\ncontent-TYPE: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let chain = replay_following_redirects(
        ReplayInput::Verbatim {
            url: &ws.url("/rest/user/login"),
            raw: raw.as_bytes(),
        },
        &ws.policy,
        &ws.store,
        ws.options(ToolSource::Repeater),
        RedirectMode::Never,
        10,
    )
    .await?;
    let hop = chain.hops.last().ok_or("no hop")?;
    assert_eq!(hop.response.status_code, 200, "{}", hop.response.body_utf8);
    assert!(hop.response.body_utf8.contains("\"token\""));
    let row = ws
        .store
        .get_traffic_by_id(hop.response.traffic_id)?
        .ok_or("verbatim send not in History")?;
    let req_hash = row.request_blob_hash.as_deref().ok_or("no request blob")?;
    assert_eq!(ws.blobs.get(req_hash)?, body.as_bytes());
    let sent = &row.request_headers_json;
    assert!(
        sent.contains("hOsT") && sent.contains("content-TYPE"),
        "{sent}"
    );
    Ok(())
}

// ---------------------------------------------------------------- Passive checks

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn passive_checks_flag_proxied_responses() -> TestResult {
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "passive")?;
    let proxy = ws.start_proxy().await?;
    via_proxy(
        proxy.addr,
        &proxy_get(&base, "/rest/products/search?q=apple", ""),
    )
    .await?;
    via_proxy(proxy.addr, &proxy_get(&base, "/", "")).await?;
    let alerts = wait_for(
        || {
            let alerts = ws.store.list_passive_alerts(500).ok()?;
            (!alerts.is_empty()).then_some(alerts)
        },
        "passive alerts",
    )
    .await?;
    for alert in &alerts {
        eprintln!(
            "passive: [{}] {} {} {}",
            alert.severity, alert.rule_id, alert.path, alert.title
        );
        assert!(
            alert.traffic_id.is_some(),
            "alert without its exchange: {alert:?}"
        );
        assert_eq!(alert.host, authority(&base));
    }
    proxy.shutdown();
    Ok(())
}

// ---------------------------------------------------------------- Intruder

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn intruder_sniper_finds_the_admin_password() -> TestResult {
    use proxy::intruder::{
        GrepSettings, IntruderAttack, IntruderConfig, IntruderMode, ResourcePool,
        preview_intruder_attack, run_intruder_attack,
    };
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "intruder")?;
    let attack = IntruderAttack {
        request: IntruderConfig {
            method: "POST".to_string(),
            url_template: ws.url("/rest/user/login"),
            headers: headers(&[("Content-Type", "application/json")]),
            body_template: r#"{"email":"admin@juice-sh.op","password":"§guess§"}"#.to_string(),
            mode: IntruderMode::Sniper,
            payload_lists: vec![vec![
                "password".to_string(),
                "admin".to_string(),
                "admin123".to_string(),
                "letmein".to_string(),
            ]],
            max_requests: 50,
        },
        payload_sets: Vec::new(),
        grep: GrepSettings {
            match_terms: vec!["\"token\"".to_string()],
            ..GrepSettings::default()
        },
        pool: ResourcePool::default(),
        send_baseline: false,
    };
    let preview = preview_intruder_attack(&attack);
    assert_eq!(preview.error, None);
    assert_eq!(preview.planned_requests, 4);
    let mut live = 0;
    let result =
        run_intruder_attack(&attack, ws.ctx(), &AttackControl::default(), |_| live += 1).await;
    assert_eq!(result.total_sent, 4);
    assert_eq!(live, 4);
    let hits: Vec<_> = result
        .rows
        .iter()
        .filter(|r| r.status_code == Some(200))
        .collect();
    assert_eq!(hits.len(), 1, "rows: {:#?}", result.rows);
    assert_eq!(hits[0].payloads, ["admin123"]);
    assert_eq!(hits[0].matches, [true]);
    assert!(hits[0].traffic_id.is_some());
    for row in result.rows.iter().filter(|r| r.payloads != ["admin123"]) {
        assert_eq!(row.status_code, Some(401), "{row:?}");
        assert_eq!(row.matches, [false]);
    }
    Ok(())
}

// ---------------------------------------------------------------- Sequencer

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn sequencer_captures_login_tokens_and_grades_them() -> TestResult {
    use proxy::{CompiledTokenLocation, TokenLocation, analyze_token_samples};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "sequencer")?;
    let extractor = CompiledTokenLocation::new(TokenLocation::BodyRegex {
        pattern: r#""token":"([^"]+)""#.to_string(),
    })?;
    let req = login_request(&base, ADMIN.0, ADMIN.1);
    let mut tokens = Vec::new();
    for _ in 0..30 {
        let resp = replay_with_options(
            &req,
            &ws.policy,
            &ws.store,
            ws.options(ToolSource::Sequencer),
        )
        .await?;
        tokens.push(
            extractor
                .extract(&resp.headers, &resp.body_utf8)
                .ok_or("no token in login answer")?,
        );
    }
    let report = analyze_token_samples(&tokens);
    eprintln!(
        "sequencer: samples={} unique={} grade={} verdict={} effective_bits={:.1} findings={:?}",
        report.sample_count,
        report.unique_count,
        report.grade,
        report.verdict,
        report.effective_bits,
        report.findings
    );
    assert_eq!(report.sample_count, 30);
    assert!(!report.verdict.is_empty() && !report.grade.is_empty());
    // Juice Shop signs a deterministic RS256 JWT whose only varying claim is `iat` (seconds):
    // the tokens share long constant runs and repeat within a second, so they must not grade
    // as strong randomness.
    assert!(!report.grade.starts_with('A'), "grade {}", report.grade);
    let sequencer_rows = ws
        .traffic()?
        .into_iter()
        .filter(|r| r.tool == domain::TrafficTool::Sequencer)
        .count();
    assert_eq!(sequencer_rows, 30);
    Ok(())
}

// ---------------------------------------------------------------- Decoder

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn decoder_chain_round_trips_and_smart_decodes_a_jwt() -> TestResult {
    use proxy::{DecoderStep, run_decoder_pipeline, smart_decode};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "decoder")?;
    let token = ws.login(ADMIN).await?;
    let input = format!("q=' OR 1=1--&token={token}");
    let encode = [
        DecoderStep::UrlEncode,
        DecoderStep::Base64Encode,
        DecoderStep::GzipCompress,
        DecoderStep::HexEncode,
    ];
    let encoded = run_decoder_pipeline(input.as_bytes(), &encode);
    assert!(
        encoded.steps.iter().all(|s| s.error.is_none()),
        "{:?}",
        encoded.steps
    );
    let decode = [
        DecoderStep::HexDecode,
        DecoderStep::GzipDecompress,
        DecoderStep::Base64Decode,
        DecoderStep::UrlDecode,
    ];
    let decoded = run_decoder_pipeline(&encoded.final_output.0, &decode);
    assert!(
        decoded.steps.iter().all(|s| s.error.is_none()),
        "{:?}",
        decoded.steps
    );
    assert_eq!(decoded.final_output.0, input.as_bytes());

    let payload = token.split('.').nth(1).ok_or("token has no payload")?;
    let smart = smart_decode(payload.as_bytes());
    assert!(!smart.detected.is_empty(), "nothing detected in {payload}");
    let text = smart.pipeline.final_output.into_text_lossy();
    assert!(text.contains("admin@juice-sh.op"), "{text}");
    Ok(())
}

// ---------------------------------------------------------------- Comparer

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn comparer_counts_differences_between_users() -> TestResult {
    use proxy::{compute_byte_diff, compute_text_diff, compute_word_diff};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "comparer")?;
    let mut bodies = Vec::new();
    for creds in [ADMIN, JIM] {
        let token = ws.login(creds).await?;
        let cookie = format!("token={token}");
        let resp = ws
            .send(&get(ws.url("/rest/user/whoami"), &[("Cookie", &cookie)]))
            .await?;
        bodies.push(resp.body_utf8);
    }
    let (admin, jim) = (&bodies[0], &bodies[1]);
    assert!(admin.contains("admin@juice-sh.op") && jim.contains("jim@juice-sh.op"));

    let same = compute_word_diff(admin, admin, false);
    assert_eq!((same.added_words, same.removed_words), (0, 0));
    let words = compute_word_diff(admin, jim, false);
    assert!(
        words.added_words > 0 && words.removed_words > 0,
        "{words:?}"
    );
    assert!(words.equal_words > 0);
    let bytes = compute_byte_diff(admin.as_bytes(), jim.as_bytes());
    assert_eq!(bytes.left_len, admin.len());
    assert_eq!(bytes.right_len, jim.len());
    assert_eq!(bytes.equal_bytes + bytes.removed_bytes, admin.len());
    assert_eq!(bytes.equal_bytes + bytes.added_bytes, jim.len());
    let lines = compute_text_diff(&admin.replace(',', ",\n"), &jim.replace(',', ",\n"), false);
    assert!(
        lines.added_lines > 0 && lines.removed_lines > 0 && lines.equal_lines > 0,
        "{lines:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------- JWT attacks

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn jwt_forgeries_are_tried_and_alg_none_is_caught() -> TestResult {
    use proxy::jwt_attack::{JwtForgeOptions, forge_jwt_variants, run_jwt_attack};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "jwt")?;
    let token = ws.login(ADMIN).await?;
    let public_key = ws
        .send(&get(ws.url("/encryptionkeys/jwt.pub"), &[]))
        .await?;
    let forged = forge_jwt_variants(
        &token,
        &JwtForgeOptions {
            public_key_pem: Some(public_key.body_utf8.clone()),
            ..JwtForgeOptions::default()
        },
    )?;
    let ids: Vec<&str> = forged.variants.iter().map(|v| v.id.as_str()).collect();
    eprintln!("jwt variants: {ids:?}");
    assert!(ids.iter().any(|id| id.starts_with("alg-none")));
    assert!(
        ids.iter().any(|id| id.starts_with("key-confusion")),
        "{ids:?}"
    );

    // Juice Shop verifies with a jsonwebtoken release that honours `alg: none` and HMAC-signed
    // tokens keyed with its RSA public key, on both the session cookie and the bearer header.
    let targets = [
        ("/rest/user/whoami", "Cookie", format!("token={token}")),
        ("/api/Users", "Authorization", format!("Bearer {token}")),
    ];
    for (path, header, value) in targets {
        let req = AuditRequest {
            method: "GET".to_string(),
            url: ws.url(path),
            headers: headers(&[(header, &value)]),
            body: String::new(),
        };
        let report = run_jwt_attack(
            &req,
            &token,
            &forged.variants,
            ws.ctx(),
            &AttackControl::default(),
        )
        .await;
        assert_eq!(report.error, None);
        assert!(
            !report.inconclusive,
            "{path}: valid and tampered tokens answered alike"
        );
        let accepted: Vec<&str> = report
            .results
            .iter()
            .filter(|r| r.accepted)
            .map(|r| r.id.as_str())
            .collect();
        eprintln!("jwt {path} accepted: {accepted:?}");
        assert!(accepted.contains(&"alg-none-none"), "{path}: {accepted:?}");
        assert!(accepted.contains(&"key-confusion"), "{path}: {accepted:?}");
        // A stripped signature under the original RS256 header must still be refused.
        assert!(
            !accepted.contains(&"signature-stripped"),
            "{path}: {accepted:?}"
        );
        assert_eq!(
            report.findings.len(),
            accepted.len(),
            "{path}: one finding per accepted variant"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- Active scan

async fn audit_search(ws: &Workspace) -> proxy::active::AuditReport {
    use proxy::active::{ActiveAuditConfig, CheckId, run_active_audit};
    let cfg = ActiveAuditConfig {
        checks: vec![
            CheckId::SqlError,
            CheckId::SqlBoolean,
            CheckId::XssReflected,
        ],
        ..ActiveAuditConfig::default()
    };
    let req = AuditRequest {
        method: "GET".to_string(),
        url: ws.url("/rest/products/search?q=apple"),
        headers: HeaderList::new(),
        body: String::new(),
    };
    run_active_audit(&[req], &cfg, ws.ctx(), &AttackControl::default(), |_| {}).await
}

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn active_scan_confirms_search_sql_injection() -> TestResult {
    use proxy::scan_report::ScanEnding;
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "active")?;
    let report = audit_search(&ws).await;
    assert_eq!(report.ending, ScanEnding::Completed);
    for issue in &report.issues {
        eprintln!(
            "active: {:?} {} [{}] {} payload={:?}",
            issue.check, issue.title, issue.severity, issue.insertion_point.name, issue.payload
        );
    }
    assert!(report.requests_sent > 0);
    let sqli: Vec<_> = report
        .issues
        .iter()
        .filter(|i| i.title.to_ascii_lowercase().contains("sql"))
        .collect();
    assert!(
        !sqli.is_empty(),
        "no SQL injection on /rest/products/search: {:#?}",
        report.issues
    );
    assert!(sqli.iter().all(|i| i.insertion_point.name == "q"));
    assert!(
        sqli.iter()
            .all(|i| !i.exchanges.is_empty() && i.finding_id.is_some())
    );
    Ok(())
}

// ---------------------------------------------------------------- Reports

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn findings_report_lists_scan_findings() -> TestResult {
    use domain::{
        enrich_findings, export_executive_report_html, export_findings_markdown,
        export_findings_sarif,
    };
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "report")?;
    let report = audit_search(&ws).await;
    assert!(!report.issues.is_empty());
    let findings = ws.store.list_findings()?;
    assert!(!findings.is_empty());
    let enriched = enrich_findings(
        &findings,
        &ws.store.list_finding_triages()?,
        &ws.store.list_finding_evidence(None)?,
        &ws.store.list_finding_cvss4_vectors()?,
    );
    let md = export_findings_markdown(&enriched);
    let sarif: serde_json::Value = serde_json::from_str(&export_findings_sarif(&enriched))?;
    let html = export_executive_report_html("juice-e2e", &enriched, &[], &[]);
    for f in &findings {
        assert!(md.contains(&f.title), "markdown misses {}", f.title);
        assert!(
            html.contains(&f.title.replace('\'', "&#39;")) || html.contains(&f.title),
            "html misses {}",
            f.title
        );
    }
    let results = sarif["runs"][0]["results"]
        .as_array()
        .ok_or("sarif has no results")?;
    assert_eq!(results.len(), findings.len());
    Ok(())
}

// ---------------------------------------------------------------- Crawler + site map

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn crawler_finds_the_api_endpoints() -> TestResult {
    use proxy::crawler::{CrawlConfig, CrawlOptions, crawl_targets};
    use std::sync::Arc;
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "crawl")?;
    let config = CrawlConfig {
        max_depth: 3,
        max_pages: 60,
        ..CrawlConfig::default()
    };
    let options = CrawlOptions::default().with_pacer(Arc::new(ws.pacer.clone()));
    let report = crawl_targets(
        &[ws.url("/")],
        &ws.policy,
        &proxy::Upstream::direct(),
        &config,
        &options,
    )
    .await?;
    eprintln!(
        "crawl: pages={} urls={} js_endpoints={:?} routes={}",
        report.pages_crawled,
        report.discovered_urls.len(),
        report.js_endpoints.iter().take(40).collect::<Vec<_>>(),
        report.fragment_routes.len()
    );
    assert!(report.pages_crawled > 1);
    let everything: Vec<&String> = report
        .discovered_urls
        .iter()
        .chain(&report.js_endpoints)
        .collect();
    for wanted in ["/api/Products", "/rest/products/search", "/rest/user/login"] {
        assert!(
            everything.iter().any(|u| u.contains(wanted)),
            "crawl missed {wanted}"
        );
    }
    assert!(report.discovered_urls.iter().any(|u| u.contains("main.js")));
    Ok(())
}

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn site_map_groups_proxied_traffic_by_host_and_path() -> TestResult {
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "sitemap")?;
    let proxy = ws.start_proxy().await?;
    for path in [
        "/rest/products/search?q=apple",
        "/rest/products/search?q=banana",
        "/api/Products",
    ] {
        via_proxy(proxy.addr, &proxy_get(&base, path, "")).await?;
    }
    let traffic = wait_for(
        || {
            let t = ws.traffic().ok()?;
            (t.iter()
                .filter(|r| r.state == TrafficState::Complete)
                .count()
                >= 3)
                .then_some(t)
        },
        "three complete rows",
    )
    .await?;
    let map = domain::build_site_map(&traffic);
    let host = map
        .iter()
        .find(|h| h.host == authority(&base))
        .ok_or("host missing from the site map")?;
    assert_eq!(host.total_requests, 3);
    let paths: Vec<&str> = host.endpoints.iter().map(|e| e.path.as_str()).collect();
    assert!(
        paths.iter().any(|p| p.starts_with("/rest/products/search")),
        "{paths:?}"
    );
    assert!(paths.contains(&"/api/Products"), "{paths:?}");
    proxy.shutdown();
    Ok(())
}

// ---------------------------------------------------------------- API scan

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn api_scan_flags_sequential_user_ids_only() -> TestResult {
    use proxy::api_scan::{ApiScanEvent, ApiScanOptions, run_api_scan};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "api")?;
    let token = ws.login(ADMIN).await?;
    let auth = format!("Bearer {token}");
    let reqs = [
        AuditRequest {
            method: "GET".to_string(),
            url: ws.url("/api/Products"),
            headers: HeaderList::new(),
            body: String::new(),
        },
        AuditRequest {
            method: "GET".to_string(),
            url: ws.url("/api/Users/1"),
            headers: headers(&[("Authorization", &auth)]),
            body: String::new(),
        },
    ];
    let mut findings = Vec::new();
    let report = run_api_scan(
        &reqs,
        ApiScanOptions::default(),
        ws.ctx(),
        &AttackControl::default(),
        |e| {
            if let ApiScanEvent::Finding { finding } = e {
                findings.push(*finding);
            }
        },
    )
    .await;
    for f in &findings {
        eprintln!(
            "api: {} {} {:?} {}",
            f.rule_id, f.title, f.severity, f.evidence
        );
    }
    assert_eq!(report.items_done, 2);
    assert_eq!(report.not_sent, 0);
    assert!(report.requests_sent > 1);
    assert_eq!(report.findings, findings.len());
    assert!(findings.iter().all(|f| f.traffic_id.is_some()));
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "API1-BOLA-SEQUENTIAL-ID" && f.url.ends_with("/api/Users/1")),
        "{findings:#?}"
    );
    // 36 public products, no credentials: nothing to report there.
    assert!(
        !findings.iter().any(|f| f.url.ends_with("/api/Products")),
        "{findings:#?}"
    );
    Ok(())
}

// ---------------------------------------------------------------- Param discovery

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn param_discovery_finds_search_query_parameter() -> TestResult {
    use proxy::param_miner::{ParamMinerConfig, run_param_miner};
    use proxy::scan_report::ScanEnding;
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "params")?;
    let req = AuditRequest {
        method: "GET".to_string(),
        url: ws.url("/rest/products/search"),
        headers: HeaderList::new(),
        body: String::new(),
    };
    let report = run_param_miner(
        &[req],
        &ParamMinerConfig::default(),
        ws.ctx(),
        &AttackControl::default(),
        |_| {},
    )
    .await;
    for p in &report.discovered {
        eprintln!(
            "param: {:?} {} {} {}",
            p.location, p.name, p.reason, p.detail
        );
    }
    assert_eq!(report.ending, ScanEnding::Completed);
    assert!(report.requests_sent > 1);
    assert!(
        report.discovered.iter().any(|p| p.name == "q"),
        "q not found: {:?}",
        report.discovered
    );
    Ok(())
}

// ---------------------------------------------------------------- Desync

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn desync_scan_reports_no_false_positives() -> TestResult {
    use proxy::desync::{DesyncEvent, DesyncOptions, run_desync_scan};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "desync")?;
    let targets = [
        get(ws.url("/"), &[]),
        get(ws.url("/rest/products/search?q=apple"), &[]),
    ];
    let mut events = Vec::new();
    let report = run_desync_scan(
        &targets,
        DesyncOptions {
            timeout_ms: 4_000,
            ..DesyncOptions::default()
        },
        ws.ctx(),
        &AttackControl::default(),
        |e| match e {
            DesyncEvent::Finding { finding } => {
                events.push(format!("finding {}: {}", finding.title, finding.evidence))
            }
            DesyncEvent::Skipped { url, reason } => events.push(format!("skipped {url}: {reason}")),
            _ => {}
        },
    )
    .await;
    eprintln!("desync: {report:?} {events:?}");
    assert_eq!(report.items_done, 2);
    assert_eq!(report.skipped, 0, "{events:?}");
    assert!(report.requests_sent > 0);
    assert_eq!(report.findings, 0, "{events:?}");
    Ok(())
}

// ---------------------------------------------------------------- Authorization checks

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn authz_compares_admin_jim_and_anonymous() -> TestResult {
    use proxy::authz::{
        AuthzConfig, AuthzIdentity, AuthzOriginal, AuthzSessions, AuthzVerdict, check_authorization,
    };
    use std::collections::BTreeMap;
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "authz")?;
    let admin = ws.login(ADMIN).await?;
    let jim = ws.login(JIM).await?;
    let identities = vec![AuthzIdentity {
        name: "jim".to_string(),
        headers: BTreeMap::from([
            ("Authorization".to_string(), format!("Bearer {jim}")),
            ("Cookie".to_string(), format!("token={jim}")),
        ]),
    }];
    let config = AuthzConfig {
        identities: identities.clone(),
        ..AuthzConfig::default()
    };
    let verdicts = |r: &proxy::authz::AuthzResult| -> BTreeMap<String, AuthzVerdict> {
        r.variants
            .iter()
            .map(|v| (v.identity.clone(), v.verdict))
            .collect()
    };

    // /api/Users: any signed-in user lists every account; anonymous is refused.
    let users = get(
        ws.url("/api/Users"),
        &[
            ("Authorization", &format!("Bearer {admin}")),
            ("Cookie", &format!("token={admin}")),
        ],
    );
    let original = ws.send(&users).await?;
    assert_eq!(original.status_code, 200);
    let result = check_authorization(
        AuthzOriginal {
            request: &users,
            status: original.status_code,
            body: &original.body,
            traffic_id: Some(original.traffic_id),
        },
        &identities,
        None,
        &AuthzSessions::default(),
        &config,
        ws.ctx(),
        &AttackControl::default(),
    )
    .await?
    .ok_or("no authz result")?;
    eprintln!("authz /api/Users: {:?}", result.variants);
    let v = verdicts(&result);
    assert_eq!(v.get("jim"), Some(&AuthzVerdict::Bypassed));
    assert_eq!(v.get("Unauthenticated"), Some(&AuthzVerdict::Enforced));

    // whoami answers each caller with their own account: nothing is bypassed.
    let whoami = get(
        ws.url("/rest/user/whoami"),
        &[("Cookie", &format!("token={admin}"))],
    );
    let original = ws.send(&whoami).await?;
    assert!(original.body_utf8.contains("admin@juice-sh.op"));
    let result = check_authorization(
        AuthzOriginal {
            request: &whoami,
            status: original.status_code,
            body: &original.body,
            traffic_id: Some(original.traffic_id),
        },
        &identities,
        None,
        &AuthzSessions::default(),
        &config,
        ws.ctx(),
        &AttackControl::default(),
    )
    .await?
    .ok_or("no authz result")?;
    eprintln!("authz whoami: {:?}", result.variants);
    let v = verdicts(&result);
    assert_ne!(v.get("jim"), Some(&AuthzVerdict::Bypassed));
    assert_ne!(v.get("Unauthenticated"), Some(&AuthzVerdict::Bypassed));
    Ok(())
}

// ---------------------------------------------------------------- Session handling

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn session_rule_injects_header_on_replay() -> TestResult {
    use proxy::session_rules::{SessionAction, SessionRule, SessionRuleTool, save_session_rules};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "session")?;
    let token = ws.login(ADMIN).await?;
    let whoami = get(ws.url("/rest/user/whoami"), &[]);
    let before = ws.send(&whoami).await?;
    assert!(!before.body_utf8.contains("admin@juice-sh.op"));
    save_session_rules(
        &ws.store,
        &[SessionRule {
            id: "juice-cookie".to_string(),
            name: "Juice session".to_string(),
            enabled: true,
            tools: vec![SessionRuleTool::Repeater],
            url_scope: "/rest/user/".to_string(),
            actions: vec![SessionAction::SetHeader {
                name: "Cookie".to_string(),
                value: format!("token={token}"),
            }],
        }],
    )?;
    let after = ws.send(&whoami).await?;
    assert!(
        after.body_utf8.contains("admin@juice-sh.op"),
        "{}",
        after.body_utf8
    );
    // Proxy traffic is not a session-rule tool: History must show what Repeater actually sent.
    let row = ws
        .store
        .get_traffic_by_id(after.traffic_id)?
        .ok_or("row missing")?;
    assert!(
        row.request_headers_json.contains("token="),
        "{}",
        row.request_headers_json
    );
    // Tools outside the rule are untouched.
    let intruder = replay_with_options(
        &whoami,
        &ws.policy,
        &ws.store,
        ws.options(ToolSource::Intruder),
    )
    .await?;
    assert!(!intruder.body_utf8.contains("admin@juice-sh.op"));
    Ok(())
}

// ---------------------------------------------------------------- Collaborator

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn collaborator_catches_and_attributes_a_curl_hit() -> TestResult {
    use proxy::{attribute_oast_callback, generate_oast_identifier, start_oast_catcher};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "oast")?;
    let mut catcher = start_oast_catcher(
        "127.0.0.1:0",
        false,
        ws.store.clone(),
        ws.bus.clone(),
        None,
        None,
    )
    .await?;
    let id = generate_oast_identifier();
    let url = format!("http://{}/cb/{id}?from=curl", catcher.reachable_addr);
    let status = tokio::process::Command::new("curl")
        .args(["-s", "-o", "/dev/null", "-H", "X-Probe: e2e", &url])
        .status()
        .await?;
    assert!(status.success());
    let hit = wait_for(
        || {
            ws.store
                .list_oast_callbacks(10)
                .ok()?
                .into_iter()
                .find(|c| c.token == id)
        },
        "callback",
    )
    .await?;
    assert_eq!(hit.method, "GET");
    assert!(hit.path.contains("from=curl"));
    assert!(hit.headers_json.to_ascii_lowercase().contains("x-probe"));
    assert_eq!(
        attribute_oast_callback(&hit, [id.as_str(), "other"]),
        Some(id.as_str())
    );
    assert!(
        catcher
            .hits_total
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    catcher.shutdown();
    Ok(())
}

// ---------------------------------------------------------------- Organizer

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn organizer_stashes_a_repeater_exchange() -> TestResult {
    use domain::store::{NewOrganizerItem, OrganizerFilter};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "organizer")?;
    let resp = ws.send(&get(ws.url("/api/Products/1"), &[])).await?;
    let row = ws
        .store
        .get_traffic_by_id(resp.traffic_id)?
        .ok_or("row missing")?;
    // The pane stashes the raw messages as text under their own blobs.
    let host = authority(&base);
    let request_raw = format!("GET {} HTTP/1.1\r\nHost: {host}\r\n\r\n", row.path);
    let response_raw = format!("HTTP/1.1 {} OK\r\n\r\n{}", resp.status_code, resp.body_utf8);
    let collection = ws.store.create_organizer_collection("Juice evidence")?;
    let item = ws.store.stash_organizer_item(&NewOrganizerItem {
        collection_id: collection.id,
        tool: "repeater".to_string(),
        method: row.method.clone(),
        url: ws.url(&row.path),
        status_code: Some(row.status_code),
        response_len: Some(i64::try_from(response_raw.len())?),
        request_blob_hash: ws
            .blobs
            .put(request_raw.as_bytes(), &domain::blobs::pin())?,
        response_blob_hash: Some(
            ws.blobs
                .put(response_raw.as_bytes(), &domain::blobs::pin())?,
        ),
        source_traffic_id: Some(row.id),
    })?;
    let items = ws.store.list_organizer_items(
        &OrganizerFilter {
            collection_id: Some(collection.id),
            ..OrganizerFilter::default()
        },
        100,
    )?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, item.id);
    assert_eq!(items[0].status_code, Some(200));
    let stored = ws.blobs.get(
        items[0]
            .response_blob_hash
            .as_deref()
            .ok_or("no response")?,
    )?;
    assert!(String::from_utf8_lossy(&stored).contains("Apple Juice"));
    Ok(())
}

// ---------------------------------------------------------------- HAR

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn har_export_round_trips_through_import() -> TestResult {
    use domain::{ImportLimits, export_traffic_har, import_traffic_har};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "har")?;
    ws.send(&get(ws.url("/rest/products/search?q=apple"), &[]))
        .await?;
    ws.send(&login_request(&base, ADMIN.0, ADMIN.1)).await?;
    let records = ws.traffic()?;
    assert_eq!(records.len(), 2);
    let har = export_traffic_har(&records, Some(&ws.blobs));
    let json = serde_json::to_string(&har)?;

    let target = Workspace::new(&base, "har-import")?;
    let report = import_traffic_har(
        json.as_bytes(),
        &target.store,
        &target.blobs,
        &ImportLimits::default(),
    )?;
    assert_eq!(report.imported, 2, "{report:?}");
    let imported = target.traffic()?;
    assert_eq!(imported.len(), 2);
    for orig in &records {
        let copy = imported
            .iter()
            .find(|r| r.path == orig.path && r.method == orig.method)
            .ok_or("imported row missing")?;
        assert_eq!(copy.status_code, orig.status_code);
        assert_eq!(copy.host, orig.host);
        assert_eq!(copy.http_version, orig.http_version);
        let body = |ws: &Workspace,
                    hash: &Option<String>|
         -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            Ok(match hash {
                Some(hash) => ws.blobs.get(hash)?,
                None => Vec::new(),
            })
        };
        assert_eq!(
            body(&target, &copy.response_blob_hash)?,
            body(&ws, &orig.response_blob_hash)?,
            "response body changed for {}",
            orig.path
        );
        assert_eq!(
            body(&target, &copy.request_blob_hash)?,
            body(&ws, &orig.request_blob_hash)?
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- WebSocket workbench

#[tokio::test]
#[ignore = "needs a live Juice Shop (PENTA_JUICE)"]
async fn websocket_repeater_talks_socket_io() -> TestResult {
    use policy::PinnedResolver;
    use proxy::{WsOpcode, WsRepeaterRecorder, WsRepeaterTarget, open_ws_repeater};
    let base = juice_or_skip!();
    let ws = Workspace::new(&base, "ws")?;
    let url = format!(
        "ws://{}/socket.io/?EIO=4&transport=websocket",
        authority(&base)
    );
    let session = open_ws_repeater(
        &WsRepeaterTarget {
            url,
            headers: HeaderList::new(),
            connect_timeout_ms: 5_000,
        },
        &ws.policy,
        &PinnedResolver::from_system()?,
        WsRepeaterRecorder {
            store: ws.store.clone(),
            blobs: ws.blobs.clone(),
            bus: ws.bus.clone(),
            source_connection_id: None,
        },
    )
    .await?;
    assert_eq!(session.handshake_status(), 101);
    // Engine.IO greets with an open packet (`0{...}`); Socket.IO connect (`40`) is answered.
    session.send(WsOpcode::Text, b"40".to_vec()).await?;
    let frames = wait_for(
        || {
            let frames = ws.store.list_ws_frames(None, 50).ok()?;
            frames
                .iter()
                .any(|f| f.payload_preview.starts_with("40{"))
                .then_some(frames)
        },
        "socket.io connect answer",
    )
    .await?;
    assert!(frames.iter().any(|f| f.payload_preview.starts_with("0{")));
    assert!(frames.iter().any(|f| f.payload_preview == "40"));
    assert!(
        frames
            .iter()
            .all(|f| f.connection_id == Some(session.connection_id()))
    );
    session.close().await;
    Ok(())
}
