//! `penta-cli proxy` signs with the same CA every run: the one the person was told to trust.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::thread;

use crate::several_writers::{Bench, DEADLINE, Proxy, TestResult};

/// The CA certificate the proxy at `addr` hands to its clients.
fn served(addr: SocketAddr) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut socket = TcpStream::connect(addr)?;
    socket.set_read_timeout(Some(DEADLINE))?;
    socket
        .write_all(b"GET http://penta/cert HTTP/1.1\r\nHost: penta\r\nConnection: close\r\n\r\n")?;
    let mut answer = Vec::new();
    socket.read_to_end(&mut answer)?;
    assert!(answer.starts_with(b"HTTP/1.1 200"));
    let body = answer
        .windows(4)
        .position(|end| end == b"\r\n\r\n")
        .ok_or("no body")?;
    Ok(answer.split_off(body + 4))
}

#[test]
fn every_run_of_the_proxy_presents_the_same_ca() -> TestResult {
    let bench = Bench::new()?;
    // Another workspace of the same user: a workspace has one proxy at a time.
    let mut other = Bench::new()?;
    other.home.clone_from(&bench.home);
    // Two first runs at once, before there is any CA.
    let (first, second) = thread::scope(|scope| {
        let start = |bench: &Bench| Proxy::start(bench).map_err(|e| e.to_string());
        let running = scope.spawn(move || start(&other));
        (start(&bench), running.join())
    });
    let first = first?;
    let second = second.map_err(|_| "the second start panicked")??;
    let ca = served(first.addr)?;
    assert_eq!(served(second.addr)?, ca);
    drop((first, second));

    assert_eq!(served(Proxy::start(&bench)?.addr)?, ca);
    // Kept in Penta's own folder, where the desktop app keeps it.
    assert!(bench.home.join("proxy-ca/penta-proxy-ca.pem").is_file());
    Ok(())
}
