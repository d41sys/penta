//! Per-job egress: every proxy decision for a job's connections lands in the egress log with the
//! job and tool call, exactly once, and an allowed request links to its History row.

#![cfg(unix)]

use std::path::PathBuf;
use std::sync::Arc;

use domain::{BlobStore, EventBus, WorkspaceStore};
use policy::{EgressDecision, EgressTag, MemoryEgressSink, ScopePolicy};
use proxy::{ProxyConfig, ProxyStartOptions, RunningProxy, start_proxy_with_options};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};

struct Harness {
    proxy: RunningProxy,
    store: WorkspaceStore,
    sink: Arc<MemoryEgressSink>,
    dir: PathBuf,
}

async fn harness(label: &str, policy: ScopePolicy) -> Result<Harness, Box<dyn std::error::Error>> {
    harness_with(label, policy, ProxyStartOptions::default()).await
}

async fn harness_with(
    label: &str,
    policy: ScopePolicy,
    options: ProxyStartOptions,
) -> Result<Harness, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("penta-job-egress-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open_in_memory()?;
    let sink = Arc::new(MemoryEgressSink::default());
    let proxy = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        policy,
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "job-egress",
        options.with_egress_sink(sink.clone()),
    )
    .await?;
    Ok(Harness {
        proxy,
        store,
        sink,
        dir,
    })
}

fn tag(job: &str, call: &str) -> EgressTag {
    EgressTag {
        job_id: job.to_string(),
        tool_call_id: Some(call.to_string()),
    }
}

async fn lab_server() -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlab!",
                    )
                    .await;
            });
        }
    });
    Ok(addr)
}

async fn send_over_socket(
    path: &std::path::Path,
    raw: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut client = UnixStream::connect(path).await?;
    client.write_all(raw.as_bytes()).await?;
    let mut out = Vec::new();
    client.read_to_end(&mut out).await?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn get(url: &str, host: &str) -> String {
    format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}

#[tokio::test]
async fn allowed_request_is_logged_with_job_call_and_history_row()
-> Result<(), Box<dyn std::error::Error>> {
    let lab = lab_server().await?;
    let h = harness(
        "allowed",
        ScopePolicy::new(vec![lab.to_string()], vec![], true),
    )
    .await?;
    let socket = h
        .proxy
        .bind_job_socket(tag("job-ok", "call-1"), &[], &h.dir)?;

    let resp = send_over_socket(
        socket.path().ok_or("unix binding")?,
        &get(&format!("http://{lab}/hello"), &lab.to_string()),
    )
    .await?;
    assert!(resp.contains("200 OK") && resp.contains("lab!"), "{resp}");

    let rows = h.store.egress_for_job("job-ok")?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row.decision, "allowed");
    assert_eq!(row.tool_call_id.as_deref(), Some("call-1"));
    assert_eq!(row.method.as_deref(), Some("GET"));
    assert_eq!(row.path.as_deref(), Some("/hello"));
    assert_eq!(row.addrs, ["127.0.0.1"]);
    let history = h.store.list_traffic(10)?;
    assert_eq!(history.len(), 1);
    assert_eq!(
        row.traffic_id,
        Some(history[0].id),
        "the record links to the History row"
    );
    assert_eq!(h.store.traffic_ids_for_job("job-ok")?, [history[0].id]);
    assert_eq!(h.sink.records().len(), 1, "the extra sink sees it too");
    h.proxy.shutdown();
    std::fs::remove_dir_all(&h.dir).ok();
    Ok(())
}

/// Every refusal and failure path of the proxy writes exactly one record, with the right decision.
#[tokio::test]
async fn every_branch_writes_exactly_one_record() -> Result<(), Box<dyn std::error::Error>> {
    let lab = lab_server().await?;
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        l.local_addr()?
    };
    let scope = ScopePolicy::new(
        vec![lab.to_string(), closed.to_string(), "10.0.0.5".to_string()],
        vec![],
        true,
    );
    let h = harness("branches", scope).await?;

    struct Case {
        job: &'static str,
        request: String,
        want: EgressDecision,
    }
    let cases = vec![
        Case {
            job: "scope",
            request: get("http://evil.example/x", "evil.example"),
            want: EgressDecision::BlockedScope,
        },
        Case {
            job: "pin",
            request: get("http://10.0.0.5/x", "10.0.0.5"),
            want: EgressDecision::BlockedDnsPin,
        },
        Case {
            job: "upstream",
            request: get(&format!("http://{closed}/x"), &closed.to_string()),
            want: EgressDecision::UpstreamError,
        },
        Case {
            job: "connect",
            request: "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\nConnection: close\r\n\r\n".to_string(),
            want: EgressDecision::BlockedScope,
        },
    ];
    for case in &cases {
        let socket = h.proxy.bind_job_socket(tag(case.job, "c"), &[], &h.dir)?;
        send_over_socket(socket.path().ok_or("unix binding")?, &case.request).await?;
        let rows = h.store.egress_for_job(case.job)?;
        assert_eq!(rows.len(), 1, "{}: {rows:?}", case.job);
        assert_eq!(rows[0].decision, case.want.as_str(), "{}", case.job);
        assert!(rows[0].reason.is_some(), "{}", case.job);
        assert!(rows[0].traffic_id.is_none() || case.job == "upstream");
    }

    // Invisible TLS to an out-of-scope name is refused and logged once.
    let socket = h.proxy.bind_job_socket(tag("tls", "c"), &[], &h.dir)?;
    let stream = UnixStream::connect(socket.path().ok_or("unix binding")?).await?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("evil.example")?;
    assert!(connector.connect(name, stream).await.is_err());
    let rows = h.store.egress_for_job("tls")?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].decision, "blocked_scope");
    h.proxy.shutdown();
    std::fs::remove_dir_all(&h.dir).ok();
    Ok(())
}

#[tokio::test]
async fn a_job_running_past_the_engagement_is_cut_off() -> Result<(), Box<dyn std::error::Error>> {
    let lab = lab_server().await?;
    let expired = ScopePolicy::new(vec![lab.to_string()], vec![], true).with_expiry(1);
    let h = harness("expired", expired).await?;
    let socket = h.proxy.bind_job_socket(tag("job-late", "c"), &[], &h.dir)?;
    let resp = send_over_socket(
        socket.path().ok_or("unix binding")?,
        &get(&format!("http://{lab}/"), &lab.to_string()),
    )
    .await?;
    assert!(resp.contains("403"), "{resp}");
    let rows = h.store.egress_for_job("job-late")?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].decision, "blocked_engagement");
    assert!(
        h.store.list_traffic(10)?.is_empty(),
        "nothing was sent upstream"
    );

    // The same engagement over a CONNECT.
    let socket = h
        .proxy
        .bind_job_socket(tag("job-late-tls", "c"), &[], &h.dir)?;
    send_over_socket(
        socket.path().ok_or("unix binding")?,
        "CONNECT x.example:443 HTTP/1.1\r\nHost: x.example:443\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let rows = h.store.egress_for_job("job-late-tls")?;
    assert_eq!(
        (rows.len(), rows[0].decision.as_str()),
        (1, "blocked_engagement")
    );
    h.proxy.shutdown();
    std::fs::remove_dir_all(&h.dir).ok();
    Ok(())
}

#[tokio::test]
async fn untagged_connections_are_logged_without_a_job() -> Result<(), Box<dyn std::error::Error>> {
    let h = harness(
        "untagged",
        ScopePolicy::new(vec!["lab.example".to_string()], vec![], false),
    )
    .await?;
    let mut client = TcpStream::connect(h.proxy.addr).await?;
    client
        .write_all(get("http://evil.example/", "evil.example").as_bytes())
        .await?;
    let mut out = Vec::new();
    client.read_to_end(&mut out).await?;
    let records = h.sink.records();
    assert_eq!(records.len(), 1);
    assert!(records[0].tag.is_none());
    assert_eq!(records[0].decision, EgressDecision::BlockedScope);
    h.proxy.shutdown();
    std::fs::remove_dir_all(&h.dir).ok();
    Ok(())
}

/// The system allowlist is for jobs bound with `allow_system`, and even then a name that
/// resolves to a private address is refused.
#[tokio::test]
async fn system_allowlist_is_per_job_and_still_checks_the_address()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("penta-job-egress-system-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open_in_memory()?;
    let proxy = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        ScopePolicy::new(vec!["lab.example".to_string()], vec![], false),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "job-egress",
        ProxyStartOptions::default(),
    )
    .await?;
    let connect =
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\nConnection: close\r\n\r\n";
    let localhost = ["localhost".to_string()];
    for (job, system) in [("plain", &[][..]), ("agent", &localhost[..])] {
        let socket = proxy.bind_job_socket(tag(job, "c"), system, &dir)?;
        let resp = send_over_socket(socket.path().ok_or("unix binding")?, connect).await?;
        assert!(resp.contains("403"), "{job}: {resp}");
        let rows = store.egress_for_job(job)?;
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].system);
    }
    let rows = store.egress_for_job("agent")?;
    assert!(
        rows[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("SSRF") || r.contains("forbidden")),
        "{rows:?}"
    );
    proxy.shutdown();
    std::fs::remove_dir_all(&dir).ok();
    Ok(())
}

/// A sandboxed tool whose only way out is its own job port: its requests are logged with the
/// job, an out-of-scope one is refused, and a direct connection elsewhere never happens.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn sandboxed_tool_can_only_reach_its_job_port() -> Result<(), Box<dyn std::error::Error>> {
    use policy::{SandboxBackend, SandboxProfile, detect_sandbox_backend, wrap_command};

    if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
        println!("skipped: the macOS sandbox is not available here");
        return Ok(());
    }
    let lab = lab_server().await?;
    let decoy = TcpListener::bind("127.0.0.1:0").await?;
    let decoy_addr = decoy.local_addr()?;
    let decoy_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits = Arc::clone(&decoy_hits);
    tokio::spawn(async move {
        while decoy.accept().await.is_ok() {
            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let h = harness(
        "seatbelt",
        ScopePolicy::new(vec![lab.to_string()], vec![], true),
    )
    .await?;
    let job = h
        .proxy
        .bind_job_port(tag("job-sandbox", "call-7"), &[])
        .await?;
    let port = job.addr().ok_or("tcp binding")?.port();

    let work = h.dir.join("work");
    std::fs::create_dir_all(&work)?;
    let mut profile = SandboxProfile::for_workspace(work, Some(format!("http://127.0.0.1:{port}")));
    profile.proxy_only = true;
    // Through the proxy: one in-scope and one out-of-scope request; then straight to the decoy.
    let script = format!(
        r#"
req() {{ exec 3<>/dev/tcp/127.0.0.1/{port} || return 1; printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$1" "$2" >&3; head -c 12 <&3; echo; exec 3<&-; }}
req http://{lab}/a {lab}
req http://evil.example/b evil.example
if (exec 4<>/dev/tcp/127.0.0.1/{decoy_port}) 2>/dev/null; then echo DIRECT=open; else echo DIRECT=blocked; fi
"#,
        decoy_port = decoy_addr.port()
    );
    let mut cmd = wrap_command("/bin/bash", &["-c".to_string(), script], &profile)?;
    let out = cmd.output().await?;
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("HTTP/1.1 200"), "{text}");
    assert!(text.contains("HTTP/1.1 403"), "{text}");
    assert!(text.contains("DIRECT=blocked"), "{text}");
    assert_eq!(decoy_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    let rows = h.store.egress_for_job("job-sandbox")?;
    let decisions: Vec<&str> = rows.iter().map(|r| r.decision.as_str()).collect();
    assert_eq!(decisions, ["allowed", "blocked_scope"], "{rows:?}");
    assert!(
        rows.iter()
            .all(|r| r.tool_call_id.as_deref() == Some("call-7"))
    );
    assert!(rows[0].traffic_id.is_some());
    h.proxy.shutdown();
    std::fs::remove_dir_all(&h.dir).ok();
    Ok(())
}

/// The operator's browsing proxy passes out-of-scope traffic through; a job's socket never
/// does. A job is held to the scope given for jobs, not the operator's.
#[tokio::test]
async fn a_job_is_never_passed_through_out_of_scope() -> Result<(), Box<dyn std::error::Error>> {
    let lab = lab_server().await?;
    let other = lab_server().await?;
    let operator = ScopePolicy::new(vec![], vec![], true).for_operator();
    let h = harness_with(
        "passthrough",
        operator,
        ProxyStartOptions::default().with_passthrough_out_of_scope(true),
    )
    .await?;
    h.proxy
        .update_job_scope(ScopePolicy::new(vec![lab.to_string()], vec![], true));
    let job = h.proxy.bind_job_socket(tag("job-pt", "c1"), &[], &h.dir)?;
    let path = job.path().ok_or("unix binding")?;

    let ok = send_over_socket(path, &get(&format!("http://{lab}/a"), &lab.to_string())).await?;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let refused =
        send_over_socket(path, &get(&format!("http://{other}/b"), &other.to_string())).await?;
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    let mut tunnel = UnixStream::connect(path).await?;
    tunnel
        .write_all(format!("CONNECT {other} HTTP/1.1\r\nHost: {other}\r\n\r\n").as_bytes())
        .await?;
    let mut first = [0_u8; 64];
    let n =
        tokio::time::timeout(std::time::Duration::from_secs(5), tunnel.read(&mut first)).await??;
    let connect = String::from_utf8_lossy(&first[..n]).into_owned();
    assert!(!connect.starts_with("HTTP/1.1 200"), "{connect}");

    // The operator's own port still passes the same request through.
    let mut client = TcpStream::connect(h.proxy.addr).await?;
    client
        .write_all(get(&format!("http://{other}/b"), &other.to_string()).as_bytes())
        .await?;
    let mut out = Vec::new();
    client.read_to_end(&mut out).await?;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));

    let rows = h.store.egress_for_job("job-pt")?;
    let decisions: Vec<&str> = rows.iter().map(|r| r.decision.as_str()).collect();
    assert_eq!(decisions[0], "allowed", "{rows:?}");
    assert!(
        decisions[1..].iter().all(|d| *d == "blocked_scope"),
        "{rows:?}"
    );
    h.proxy.shutdown();
    std::fs::remove_dir_all(&h.dir).ok();
    Ok(())
}

#[tokio::test]
async fn a_request_the_client_abandons_still_gets_an_egress_row()
-> Result<(), Box<dyn std::error::Error>> {
    // An upstream that accepts and never answers.
    let silent = TcpListener::bind("127.0.0.1:0").await?;
    let addr = silent.local_addr()?;
    let _hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            held.push(stream);
        }
    });
    let h = harness(
        "abandon",
        ScopePolicy::new(vec![addr.to_string()], vec![], true),
    )
    .await?;
    let job = h
        .proxy
        .bind_job_socket(tag("job-gone", "c1"), &[], &h.dir)?;
    let path = job.path().ok_or("unix binding")?;
    let mut client = UnixStream::connect(path).await?;
    client
        .write_all(get(&format!("http://{addr}/slow"), &addr.to_string()).as_bytes())
        .await?;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    drop(client);

    let mut rows = Vec::new();
    for _ in 0..50 {
        rows = h.store.egress_for_job("job-gone")?;
        if !rows.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].path.as_deref(), Some("/slow"));
    assert_eq!(rows[0].decision, "upstream_error");
    h.proxy.shutdown();
    std::fs::remove_dir_all(&h.dir).ok();
    Ok(())
}

/// A job's system hosts are reached on port 443 only, and not at all once the engagement ends.
#[tokio::test]
async fn system_hosts_need_port_443_and_a_running_engagement()
-> Result<(), Box<dyn std::error::Error>> {
    let h = harness(
        "system-limits",
        ScopePolicy::new(vec!["lab.example".to_string()], vec![], false),
    )
    .await?;
    let localhost = ["localhost".to_string()];
    let dial = |job: &'static str, authority: &'static str| {
        let h = &h;
        let localhost = &localhost;
        async move {
            let socket = h.proxy.bind_job_socket(tag(job, "c"), localhost, &h.dir)?;
            let connect = format!(
                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
            );
            send_over_socket(socket.path().ok_or("unix binding")?, &connect).await?;
            Ok::<_, Box<dyn std::error::Error>>(h.store.egress_for_job(job)?)
        }
    };
    let rows = dial("odd-port", "localhost:8443").await?;
    assert_eq!(rows[0].decision, "blocked_scope", "{rows:?}");
    assert!(!rows[0].system);

    h.proxy.update_job_scope(
        ScopePolicy::new(vec!["lab.example".to_string()], vec![], false).with_expiry(1),
    );
    let rows = dial("ended", "localhost:443").await?;
    assert_eq!(rows[0].decision, "blocked_engagement", "{rows:?}");
    h.proxy.shutdown();
    std::fs::remove_dir_all(&h.dir).ok();
    Ok(())
}
