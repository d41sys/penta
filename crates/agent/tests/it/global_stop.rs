//! A Global Stop ends an agent process.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agent::{AcpClient, AcpLaunch};
use policy::ShellLaunch;
use policy::stop::{WorkKind, stop_all};

#[cfg(unix)]
#[tokio::test]
async fn a_stop_ends_an_agent_process() -> Result<(), Box<dyn std::error::Error>> {
    if !crate::alone::alone()? {
        return Ok(());
    }
    let (events, _keep) = tokio::sync::mpsc::unbounded_channel();
    let agent = Arc::new(AcpClient::spawn(
        AcpLaunch {
            command: ShellLaunch {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_string(), "exec sleep 30".to_string()],
            },
            env: BTreeMap::new(),
            cwd: std::env::temp_dir(),
            search_path: Some("/usr/bin:/bin".into()),
            proxy_url: None,
            ca_cert_path: None,
            prompt_timeout: Duration::from_secs(30),
        },
        events,
    )?);
    let asking = Arc::clone(&agent);
    let asked = tokio::spawn(async move { asking.initialize().await.is_err() });

    let report = stop_all(Duration::from_secs(5)).await;

    assert!(
        report.stopped.contains_key(&WorkKind::AgentProcess),
        "{report:?}"
    );
    let ended = tokio::time::timeout(Duration::from_secs(2), asked).await;
    assert!(ended??, "the agent outlived the stop");
    Ok(())
}
