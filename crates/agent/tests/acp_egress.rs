//! An ACP agent session gets its own route to the proxy: what a sandboxed agent sends through it
//! is logged with the session, a direct connection fails, and dropping the client releases the
//! route.

#![cfg(target_os = "macos")]

use std::sync::Arc;
use std::time::Duration;

use agent::{AcpClient, AcpLaunch};
use domain::{BlobStore, EventBus, WorkspaceStore};
use policy::{
    EgressTag, MemoryEgressSink, SandboxBackend, SandboxProfile, ScopePolicy, ShellLaunch,
    detect_sandbox_backend,
};
use proxy::{ProxyConfig, ProxyStartOptions, start_proxy_with_options};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[tokio::test]
async fn a_sandboxed_agent_session_is_tagged_confined_and_released_on_drop()
-> Result<(), Box<dyn std::error::Error>> {
    if detect_sandbox_backend(true) != SandboxBackend::MacOsSeatbelt {
        println!("skipped: the macOS sandbox is not available here");
        return Ok(());
    }
    let lab = TcpListener::bind("127.0.0.1:0").await?;
    let lab_addr = lab.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = lab.accept().await {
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
    let decoy = TcpListener::bind("127.0.0.1:0").await?;
    let decoy_port = decoy.local_addr()?.port();

    let dir = std::env::temp_dir().join(format!("penta-acp-egress-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open_in_memory()?;
    let running = start_proxy_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            record_bodies: true,
            max_body_bytes: 1024 * 1024,
        },
        ScopePolicy::new(vec![lab_addr.to_string()], vec![], true),
        store.clone(),
        BlobStore::open(dir.join("blobs"))?,
        EventBus::new(),
        "acp-egress",
        ProxyStartOptions::default().with_egress_sink(Arc::new(MemoryEgressSink::default())),
    )
    .await?;
    let route = running
        .confine_job(
            EgressTag {
                job_id: "acp-session-1".to_string(),
                tool_call_id: None,
            },
            false,
            &dir,
            &std::env::current_exe()?,
        )
        .await?;
    let port: u16 = route
        .proxy_url
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or("the route has no port")?;

    let out = dir.join("out");
    let script = format!(
        r#"
{{
exec 3<>/dev/tcp/127.0.0.1/{port}; printf 'GET http://{lab_addr}/a HTTP/1.1\r\nHost: {lab_addr}\r\nConnection: close\r\n\r\n' >&3; head -c 12 <&3; echo; exec 3<&-
if (exec 4<>/dev/tcp/127.0.0.1/{decoy_port}) 2>/dev/null; then echo DIRECT=open; else echo DIRECT=blocked; fi
}} > '{out}'
read -r line
printf '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1}}}}\n'
sleep 2
"#,
        out = out.display()
    );
    let mut profile = SandboxProfile::for_workspace(dir.clone(), None);
    profile.proxy_only = true;
    let launch = AcpLaunch {
        command: ShellLaunch {
            program: "/bin/sh".into(),
            args: vec!["-c".to_string(), script],
        },
        env: Default::default(),
        cwd: dir.clone(),
        search_path: Some("/usr/bin:/bin".into()),
        proxy_url: Some(route.proxy_url.clone()),
        ca_cert_path: None,
        sandbox: Some(profile),
        egress: Some(route),
    };
    let (tx, _rx) = mpsc::unbounded_channel();
    let client = AcpClient::spawn(launch, tx)?;
    client.initialize().await?;
    let text = std::fs::read_to_string(&out)?;
    assert!(text.contains("HTTP/1.1 200"), "{text}");
    assert!(text.contains("DIRECT=blocked"), "{text}");
    let rows = store.egress_for_job("acp-session-1")?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].decision, "allowed");

    client.shutdown().await;
    drop(client);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err(),
        "the session's route is still open after the client is gone"
    );
    running.shutdown();
    std::fs::remove_dir_all(&dir).ok();
    Ok(())
}
