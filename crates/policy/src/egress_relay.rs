//! The relay that runs inside a Linux sandbox's empty network namespace: it listens on a
//! loopback port and forwards every connection, byte for byte, to the proxy's per-job Unix
//! socket. It is the tool's only route out; the proxy decides what passes.

use std::path::{Path, PathBuf};

use tokio::net::{TcpListener, UnixStream};

/// Forward each connection accepted on `listener` to the Unix socket at `socket`, until the
/// listener fails. A connection whose upstream cannot be reached is closed.
pub async fn serve(listener: TcpListener, socket: PathBuf) -> std::io::Result<()> {
    loop {
        let (mut client, _) = listener.accept().await?;
        let socket = socket.clone();
        tokio::spawn(async move {
            if let Ok(mut upstream) = UnixStream::connect(&socket).await {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });
    }
}

/// Bind `listen` and run [`serve`].
pub async fn run(listen: std::net::SocketAddr, socket: &Path) -> std::io::Result<()> {
    serve(TcpListener::bind(listen).await?, socket.to_path_buf()).await
}

/// The subcommand a binary offers as the relay helper: `egress-relay --listen ADDR --unix PATH
/// -- PROGRAM ARGS...`.
pub const HELPER_SUBCOMMAND: &str = "egress-relay";

/// A parsed `egress-relay` command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperArgs {
    pub listen: std::net::SocketAddr,
    pub socket: PathBuf,
    pub program: String,
    pub args: Vec<String>,
}

/// Parse the arguments after the subcommand name.
pub fn parse_helper_args(args: &[String]) -> Result<HelperArgs, String> {
    let mut listen = None;
    let mut socket = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--listen" => {
                let value = rest.next().ok_or("--listen needs an address")?;
                listen = Some(
                    value
                        .parse()
                        .map_err(|e| format!("--listen {value}: {e}"))?,
                );
            }
            "--unix" => socket = Some(PathBuf::from(rest.next().ok_or("--unix needs a path")?)),
            "--" => {
                let program = rest.next().ok_or("no program to run after --")?.clone();
                return Ok(HelperArgs {
                    listen: listen.ok_or("--listen is required")?,
                    socket: socket.ok_or("--unix is required")?,
                    program,
                    args: rest.cloned().collect(),
                });
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Err("no program to run: expected `-- PROGRAM`".to_string())
}

/// Run as the relay helper when the process was started as `<binary> egress-relay ...`:
/// listen on loopback, forward to the proxy's socket, run the program with this process's
/// stdio and return its exit code. `None` when this is not a helper invocation, so `main` can
/// carry on.
#[must_use]
pub fn run_helper_if_invoked() -> Option<i32> {
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) != Some(HELPER_SUBCOMMAND) {
        return None;
    }
    Some(run_helper(&argv[2..]))
}

fn run_helper(args: &[String]) -> i32 {
    let parsed = match parse_helper_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("egress-relay: {err}");
            return 2;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_io()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("egress-relay: {err}");
            return 2;
        }
    };
    // Listening before the program starts: it may connect to the proxy port straight away.
    let listener = match runtime.block_on(TcpListener::bind(parsed.listen)) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("egress-relay: cannot listen on {}: {err}", parsed.listen);
            return 2;
        }
    };
    runtime.spawn(serve(listener, parsed.socket));
    match std::process::Command::new(&parsed.program)
        .args(&parsed.args)
        .status()
    {
        Ok(status) => status.code().unwrap_or(1),
        Err(err) => {
            eprintln!("egress-relay: cannot run {}: {err}", parsed.program);
            127
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    use super::*;

    #[test]
    fn helper_args_parse_and_reject_bad_input() {
        let strings = |a: &[&str]| a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let ok = parse_helper_args(&strings(&[
            "--listen",
            "127.0.0.1:3128",
            "--unix",
            "/tmp/p.sock",
            "--",
            "curl",
            "-s",
            "x",
        ]))
        .expect("parses");
        assert_eq!(ok.listen.port(), 3128);
        assert_eq!((ok.program.as_str(), ok.args.len()), ("curl", 2));
        assert!(parse_helper_args(&strings(&["--unix", "/s", "--", "p"])).is_err());
        assert!(parse_helper_args(&strings(&["--listen", "127.0.0.1:1", "--unix", "/s"])).is_err());
        assert!(parse_helper_args(&strings(&["--bogus"])).is_err());
    }

    #[tokio::test]
    async fn relay_carries_bytes_both_ways_to_the_unix_socket()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-relay-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let sock = dir.join("proxy.sock");
        let upstream = UnixListener::bind(&sock)?;
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 64];
                    if let Ok(n) = conn.read(&mut buf).await {
                        let mut reply = b"echo:".to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        let _ = conn.write_all(&reply).await;
                    }
                });
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(serve(listener, sock.clone()));

        let mut client = tokio::net::TcpStream::connect(addr).await?;
        client.write_all(b"hello").await?;
        let mut got = vec![0_u8; 10];
        client.read_exact(&mut got).await?;
        assert_eq!(got, b"echo:hello");

        // No upstream: the connection is closed, not left hanging.
        std::fs::remove_file(&sock)?;
        let mut orphan = tokio::net::TcpStream::connect(addr).await?;
        let mut rest = Vec::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            orphan.read_to_end(&mut rest),
        )
        .await?;
        assert!(read.is_ok() && rest.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
