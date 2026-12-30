//! Output piped into something that stopped reading (`penta-cli proxy | head -1`) is no crash.

use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The writing end of a pipe nobody reads any more.
fn closed() -> std::io::Result<std::io::PipeWriter> {
    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    Ok(writer)
}

#[test]
fn a_closed_pipe_ends_a_command_quietly_and_leaves_the_proxy_running() -> TestResult {
    let temp = std::env::temp_dir().join(format!("penta-pipe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    let (home, workspace) = (temp.join("home"), temp.join("workspace"));

    let init = crate::cli()
        .arg("init")
        .arg(&workspace)
        .env("PENTA_HOME", &home)
        .stdout(closed()?)
        .output()?;
    assert!(init.status.success(), "{init:?}");
    assert!(init.stderr.is_empty(), "{init:?}");

    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let mut proxy = crate::cli()
        .args(["proxy", "--listen", &format!("127.0.0.1:{port}")])
        .arg("--workspace")
        .arg(&workspace)
        .env("PENTA_HOME", &home)
        .stdout(closed()?)
        .stderr(closed()?)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(60);
    while TcpStream::connect(("127.0.0.1", port)).is_err()
        && Instant::now() < deadline
        && proxy.try_wait()?.is_none()
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    // It says it is listening right after it starts to: give that time to go wrong.
    std::thread::sleep(Duration::from_millis(500));
    let ended = proxy.try_wait()?;
    let serving = TcpStream::connect(("127.0.0.1", port)).is_ok();
    let _ = proxy.kill();
    let _ = proxy.wait();
    assert!(ended.is_none() && serving, "the proxy ended: {ended:?}");

    assert!(host::diag::reports(&home.join("logs")).is_empty());
    std::fs::remove_dir_all(temp)?;
    Ok(())
}
