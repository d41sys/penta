//! On Linux a proxy-only tool runs in a network namespace with no way out except a relay
//! that forwards to its own socket on the proxy: its requests are logged with the job, an
//! out-of-scope one is refused, and a direct connection to anything else never connects.
//! The relay helper is this crate's binary, as it is in the shipped app.

#![cfg(target_os = "linux")]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use domain::{BlobStore, EventBus, WorkspaceStore};
use policy::{
    EgressTag, MemoryEgressSink, SandboxBackend, SandboxProfile, ScopePolicy,
    detect_sandbox_backend, wrap_command,
};
use proxy::{ProxyConfig, ProxyStartOptions, start_proxy_with_options};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn sandboxed_tool_reaches_only_its_job_socket_through_the_relay()
-> Result<(), Box<dyn std::error::Error>> {
    if detect_sandbox_backend(true) != SandboxBackend::LinuxBubblewrap {
        println!("skipped: bwrap is not available here");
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
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    tokio::spawn(async move {
        while decoy.accept().await.is_ok() {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });

    let dir = std::env::temp_dir().join(format!("penta-linux-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let store = WorkspaceStore::open_in_memory()?;
    let sink = Arc::new(MemoryEgressSink::default());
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
        "linux-confinement",
        ProxyStartOptions::default().with_egress_sink(sink),
    )
    .await?;
    let route = running
        .confine_job(
            EgressTag {
                job_id: "job-linux".to_string(),
                tool_call_id: Some("call-1".to_string()),
            },
            &[],
            &dir,
            Path::new(env!("CARGO_BIN_EXE_cli")),
        )
        .await?;

    // Another job's socket sits in the same folder; the tool must not see it.
    let other = running.bind_job_socket(
        EgressTag {
            job_id: "job-other".to_string(),
            tool_call_id: None,
        },
        &[],
        &dir,
    )?;
    let other_path = other.path().ok_or("unix binding")?.display().to_string();

    let work = dir.join("work");
    std::fs::create_dir_all(&work)?;
    let mut profile = SandboxProfile::for_workspace(work, Some(route.proxy_url.clone()));
    profile.proxy_only = true;
    profile.egress = route.confinement.clone();
    let relay = policy::EGRESS_RELAY_PORT;
    let script = format!(
        r#"
req() {{ exec 3<>/dev/tcp/127.0.0.1/{relay} || return 1; printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$1" "$2" >&3; head -c 12 <&3; echo; exec 3<&-; }}
req http://{lab_addr}/a {lab_addr}
req http://evil.example/b evil.example
if (exec 4<>/dev/tcp/127.0.0.1/{decoy_port}) 2>/dev/null; then echo DIRECT=open; else echo DIRECT=blocked; fi
if [ -e '{other_path}' ]; then echo OTHER=visible; else echo OTHER=hidden; fi
echo HOSTSOCKETS=$(find /run /var/run -type s 2>/dev/null | wc -l)
"#
    );
    let mut cmd = wrap_command("/bin/bash", &["-c".to_string(), script], &profile)?;
    let out = cmd.output().await?;
    let text = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("HTTP/1.1 200"), "{text} / {err}");
    assert!(text.contains("HTTP/1.1 403"), "{text} / {err}");
    assert!(text.contains("DIRECT=blocked"), "{text} / {err}");
    assert!(text.contains("OTHER=hidden"), "{text} / {err}");
    assert!(text.contains("HOSTSOCKETS=0"), "{text} / {err}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let rows = store.egress_for_job("job-linux")?;
    let decisions: Vec<&str> = rows.iter().map(|r| r.decision.as_str()).collect();
    assert_eq!(decisions, ["allowed", "blocked_scope"], "{rows:?}");
    assert!(
        rows.iter()
            .all(|r| r.tool_call_id.as_deref() == Some("call-1"))
    );

    // The pre-run probe holds, and notices a host socket anywhere on the root filesystem.
    let clean = policy::verify_confinement(&profile).await?;
    assert!(clean.holds(), "{clean:?}");
    let stray =
        std::path::PathBuf::from(format!("/var/tmp/penta-stray-{}.sock", std::process::id()));
    let _listener = std::os::unix::net::UnixListener::bind(&stray)?;
    let seen = policy::verify_confinement(&profile).await?;
    std::fs::remove_file(&stray).ok();
    assert!(seen.host_sockets_visible >= 1 && !seen.holds(), "{seen:?}");
    running.shutdown();
    std::fs::remove_dir_all(&dir).ok();
    Ok(())
}
