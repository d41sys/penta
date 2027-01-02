//! Several processes in one workspace: any number of guests (`mcp serve`, `replay`, `retest`,
//! `agent`, `ingest`) beside at most one main (`proxy`), and what must be alone (imports, storage
//! upkeep, upgrades).

use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Barrier, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use domain::{TrafficRecord, TrafficState, TrafficTool, WorkspaceStore};
use serde_json::{Value, json};

pub(crate) type TestResult = Result<(), Box<dyn Error>>;

/// Longest any one wait of these tests lasts.
pub(crate) const DEADLINE: Duration = Duration::from_secs(30);

/// Poll `ready` until it says something or the deadline passes.
pub(crate) fn wait_for<T>(
    what: &str,
    mut ready: impl FnMut() -> Result<Option<T>, Box<dyn Error>>,
) -> Result<T, Box<dyn Error>> {
    let deadline = Instant::now() + DEADLINE;
    loop {
        if let Some(found) = ready()? {
            return Ok(found);
        }
        if Instant::now() > deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A workspace scoped to 127.0.0.1, a source folder, and a Penta folder that all the processes of
/// one test share.
pub(crate) struct Bench {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) home: PathBuf,
    pub(crate) ws: PathBuf,
    pub(crate) src: PathBuf,
}

/// Lines in the source file findings cite.
const SOURCE_LINES: usize = 400;

impl Bench {
    pub(crate) fn new() -> Result<Self, Box<dyn Error>> {
        Bench::scoped(&["127.0.0.1"])
    }

    pub(crate) fn scoped(hosts: &[&str]) -> Result<Self, Box<dyn Error>> {
        let dir = tempfile::tempdir()?;
        let this = Self {
            home: dir.path().join("home"),
            ws: dir.path().join("ws"),
            src: dir.path().join("src"),
            dir,
        };
        let mut init = this.penta();
        init.arg("init").arg(&this.ws);
        for host in hosts {
            init.args(["--scope", host]);
        }
        let out = init.output()?;
        assert!(out.status.success(), "{out:?}");
        fs::create_dir_all(&this.src)?;
        fs::write(this.src.join("app.js"), "x();\n".repeat(SOURCE_LINES))?;
        Ok(this)
    }

    pub(crate) fn penta(&self) -> Command {
        let mut command = crate::cli();
        command.env("PENTA_HOME", &self.home);
        command
    }

    pub(crate) fn store(&self) -> Result<WorkspaceStore, Box<dyn Error>> {
        Ok(WorkspaceStore::open(self.ws.join("workspace.sqlite"))?)
    }

    pub(crate) fn file(&self, name: &str, content: &str) -> Result<String, Box<dyn Error>> {
        let path = self.dir.path().join(name);
        fs::write(&path, content)?;
        Ok(path.to_string_lossy().into_owned())
    }

    /// Run `penta-cli <args> --workspace <ws>` to its end.
    pub(crate) fn run(&self, args: &[&str]) -> Result<Said, Box<dyn Error>> {
        let mut command = self.penta();
        command.args(args).arg("--workspace").arg(&self.ws);
        Proc::spawn(command)?.finish()
    }

    pub(crate) fn succeeds(&self, args: &[&str]) -> Result<Said, Box<dyn Error>> {
        let said = self.run(args)?;
        assert!(said.status.success(), "{args:?}: {}", said.err);
        Ok(said)
    }

    fn har(&self, name: &str, entries: Vec<Value>) -> Result<String, Box<dyn Error>> {
        self.file(name, &json!({ "log": { "entries": entries } }).to_string())
    }

    fn one_entry_har(&self) -> Result<String, Box<dyn Error>> {
        self.har("one.har", vec![entry("/one", "hello", "none")])
    }

    fn rows(&self) -> Result<Vec<TrafficRecord>, Box<dyn Error>> {
        Ok(WorkspaceStore::open_read_only(self.ws.join("workspace.sqlite"))?.list_traffic(1000)?)
    }

    fn row(&self, path: &str) -> Result<Option<TrafficRecord>, Box<dyn Error>> {
        Ok(self.rows()?.into_iter().find(|row| row.path == path))
    }

    fn row_in_state(&self, path: &str, state: TrafficState) -> Result<(), Box<dyn Error>> {
        wait_for(&format!("{path} to be {state:?}"), || {
            Ok(self.row(path)?.filter(|row| row.state == state).map(drop))
        })
    }
}

fn entry(path: &str, body: &str, cookie: &str) -> Value {
    json!({
        "startedDateTime": "2024-01-02T03:04:05Z",
        "request": { "method": "GET", "url": format!("http://a.test{path}") },
        "response": {
            "status": 200,
            "headers": [{ "name": "Set-Cookie", "value": format!("session={cookie}; HttpOnly") }],
            "content": { "mimeType": "text/plain", "text": body },
        },
    })
}

/// What a finished process said.
pub(crate) struct Said {
    pub(crate) status: ExitStatus,
    pub(crate) out: String,
    pub(crate) err: String,
}

/// A child whose output is read as it comes, so it never blocks on a full pipe. Killed
/// (`SIGKILL`) when dropped.
pub(crate) struct Proc {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    errors: Arc<Mutex<String>>,
    error_reader: Option<std::thread::JoinHandle<()>>,
}

impl Proc {
    pub(crate) fn spawn(mut command: Command) -> Result<Proc, Box<dyn Error>> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let mut stderr = child.stderr.take().ok_or("no stderr")?;
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                // Nobody listens any more: keep draining.
                let _ = tx.send(line);
            }
        });
        let errors = Arc::new(Mutex::new(String::new()));
        let into = Arc::clone(&errors);
        let error_reader = std::thread::spawn(move || {
            let mut buf = [0_u8; 4096];
            while let Ok(n @ 1..) = stderr.read(&mut buf) {
                into.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });
        Ok(Proc {
            stdin: child.stdin.take(),
            child,
            lines,
            errors,
            error_reader: Some(error_reader),
        })
    }

    pub(crate) fn stderr(&self) -> String {
        self.errors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn line(&mut self) -> Result<String, Box<dyn Error>> {
        match self.lines.recv_timeout(DEADLINE) {
            Ok(line) => Ok(line),
            Err(RecvTimeoutError::Timeout) => {
                Err(format!("no output in time: {}", self.stderr()).into())
            }
            Err(RecvTimeoutError::Disconnected) => {
                let status = self.exited()?;
                Err(format!("the process ended ({status}): {}", self.stderr()).into())
            }
        }
    }

    pub(crate) fn exited(&mut self) -> Result<ExitStatus, Box<dyn Error>> {
        let child = &mut self.child;
        let status = wait_for("a process to end", || Ok(child.try_wait()?))?;
        if let Some(reader) = self.error_reader.take() {
            reader.join().map_err(|_| "the stderr reader panicked")?;
        }
        Ok(status)
    }

    /// Close its input and collect everything until it ends.
    pub(crate) fn finish(mut self) -> Result<Said, Box<dyn Error>> {
        self.stdin = None;
        let status = self.exited()?;
        let out = self.lines.iter().collect::<Vec<_>>().join("\n");
        Ok(Said {
            status,
            out,
            err: self.stderr(),
        })
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A `penta-cli proxy` that is serving.
pub(crate) struct Proxy {
    pub(crate) proc: Proc,
    pub(crate) addr: SocketAddr,
}

impl Proxy {
    pub(crate) fn command(bench: &Bench) -> Command {
        let mut command = bench.penta();
        command
            .args(["proxy", "--listen", "127.0.0.1:0", "--workspace"])
            .arg(&bench.ws);
        command
    }

    pub(crate) fn start(bench: &Bench) -> Result<Proxy, Box<dyn Error>> {
        Proxy::run(Proxy::command(bench))
    }

    /// Start the proxy `command` is.
    pub(crate) fn run(command: Command) -> Result<Proxy, Box<dyn Error>> {
        let mut proc = Proc::spawn(command)?;
        let line = proc.line()?;
        let addr = line
            .split_once("listening on http://")
            .ok_or_else(|| line.clone())?
            .1
            .trim()
            .parse()?;
        Ok(Proxy { proc, addr })
    }
}

/// Send a GET for `target` to the proxy at `proxy`, not waiting for the answer.
pub(crate) fn ask(proxy: SocketAddr, target: SocketAddr, path: &str) -> std::io::Result<TcpStream> {
    let mut socket = TcpStream::connect(proxy)?;
    socket.set_read_timeout(Some(DEADLINE))?;
    write!(
        socket,
        "GET http://{target}{path} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    )?;
    Ok(socket)
}

pub(crate) fn get(proxy: SocketAddr, target: SocketAddr, path: &str) -> std::io::Result<()> {
    let mut reply = [0_u8; 12];
    ask(proxy, target, path)?.read_exact(&mut reply)?;
    assert_eq!(&reply, b"HTTP/1.1 200", "{path}");
    Ok(())
}

/// A `penta-cli mcp serve` that answered `initialize`.
pub(crate) struct Mcp {
    pub(crate) proc: Proc,
    id: u64,
}

impl Mcp {
    pub(crate) fn spawn(bench: &Bench) -> Result<Mcp, Box<dyn Error>> {
        Mcp::spawn_with(bench, &[])
    }

    pub(crate) fn spawn_with(bench: &Bench, flags: &[&str]) -> Result<Mcp, Box<dyn Error>> {
        let mut command = bench.penta();
        command
            .args(["mcp", "serve", "--workspace"])
            .arg(&bench.ws)
            .arg("--source")
            .arg(&bench.src)
            .args(flags);
        Ok(Mcp {
            proc: Proc::spawn(command)?,
            id: 0,
        })
    }

    pub(crate) fn start(bench: &Bench) -> Result<Mcp, Box<dyn Error>> {
        Mcp::start_with(bench, &[])
    }

    pub(crate) fn start_with(bench: &Bench, flags: &[&str]) -> Result<Mcp, Box<dyn Error>> {
        let mut this = Mcp::spawn_with(bench, flags)?;
        let reply = this.request("initialize", json!({}))?;
        assert!(reply["result"].is_object(), "{reply}");
        Ok(this)
    }

    pub(crate) fn send(&mut self, method: &str, params: Value) -> TestResult {
        self.id += 1;
        let request =
            json!({ "jsonrpc": "2.0", "id": self.id, "method": method, "params": params });
        let stdin = self.proc.stdin.as_mut().ok_or("no stdin")?;
        if let Err(e) = writeln!(stdin, "{request}") {
            let status = self.proc.exited()?;
            return Err(format!("{e}; mcp serve ended ({status}): {}", self.proc.stderr()).into());
        }
        Ok(())
    }

    pub(crate) fn reply(&mut self) -> Result<Value, Box<dyn Error>> {
        Ok(serde_json::from_str(&self.proc.line()?)?)
    }

    pub(crate) fn request(&mut self, method: &str, params: Value) -> Result<Value, Box<dyn Error>> {
        self.send(method, params)?;
        self.reply()
    }

    /// `(is an error, text)` of one tool call. A JSON-RPC error is an error too.
    pub(crate) fn call(
        &mut self,
        name: &str,
        arguments: Value,
    ) -> Result<(bool, String), Box<dyn Error>> {
        let reply = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )?;
        if !reply["error"].is_null() {
            return Ok((true, reply["error"].to_string()));
        }
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .ok_or_else(|| reply.to_string())?;
        Ok((reply["result"]["isError"] == true, text.to_string()))
    }

    fn record(&mut self, line: usize, title: &str) -> TestResult {
        let (error, text) = self.call(
            "record_finding",
            json!({
                "title": title, "cwe": "CWE-200", "severity": "low", "summary": "s",
                "evidence": [{ "file": "app.js", "line": line }],
                "counterevidence": "none found",
            }),
        )?;
        assert!(!error, "{title}: {text}");
        Ok(())
    }

    /// Close its input: it ends by itself, successfully.
    pub(crate) fn end(self) -> TestResult {
        let said = self.proc.finish()?;
        assert!(said.status.success(), "{}", said.err);
        Ok(())
    }
}

/// A web server on this machine. A path that starts with `/hang` is answered only once
/// [`Target::release`] was called.
struct Target {
    addr: SocketAddr,
    hits: Arc<Mutex<Vec<String>>>,
    released: Arc<(Mutex<bool>, Condvar)>,
}

impl Target {
    fn start() -> Result<Target, Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let target = Target {
            addr: listener.local_addr()?,
            hits: Arc::default(),
            released: Arc::default(),
        };
        let (hits, released) = (Arc::clone(&target.hits), Arc::clone(&target.released));
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                let (hits, released) = (Arc::clone(&hits), Arc::clone(&released));
                std::thread::spawn(move || {
                    let Ok((head, _)) = read_request(&mut socket) else {
                        return;
                    };
                    let path = head.split_whitespace().nth(1).unwrap_or_default();
                    hits.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(path.to_string());
                    if path.starts_with("/hang") {
                        let (done, wake) = &*released;
                        let done = done.lock().unwrap_or_else(PoisonError::into_inner);
                        drop(wake.wait_timeout_while(done, DEADLINE, |done| !*done));
                    }
                    let _ = socket.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                });
            }
        });
        Ok(target)
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn hits(&self) -> Vec<String> {
        self.hits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn release(&self) {
        let (done, wake) = &*self.released;
        *done.lock().unwrap_or_else(PoisonError::into_inner) = true;
        wake.notify_all();
    }
}

/// The head and body of one HTTP request.
pub(crate) fn read_request(socket: &mut TcpStream) -> std::io::Result<(String, String)> {
    socket.set_read_timeout(Some(DEADLINE))?;
    let mut reader = BufReader::new(socket);
    let mut head = String::new();
    let mut length = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap_or(0);
        }
        head.push_str(&line);
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    Ok((head, String::from_utf8_lossy(&body).into_owned()))
}

#[test]
fn a_proxy_and_three_mcp_servers_write_at_once_and_nothing_is_lost() -> TestResult {
    const EACH: usize = 25;
    let bench = Bench::new()?;
    let target = Target::start()?;
    let proxy = Proxy::start(&bench)?;
    let servers = [
        Mcp::start(&bench)?,
        Mcp::start(&bench)?,
        Mcp::start(&bench)?,
    ];

    let done = AtomicBool::new(false);
    let address = proxy.addr;
    let proxied = std::thread::scope(|scope| -> Result<usize, Box<dyn Error>> {
        let traffic = scope.spawn(|| -> Result<usize, String> {
            let mut sent = 0;
            while sent < 5 || !done.load(Ordering::SeqCst) && sent < 500 {
                get(address, target.addr, &format!("/p{sent}")).map_err(|e| e.to_string())?;
                sent += 1;
            }
            Ok(sent)
        });
        let writers: Vec<_> = servers
            .into_iter()
            .enumerate()
            .map(|(n, mut server)| {
                scope.spawn(move || -> Result<(), String> {
                    for k in 0..EACH {
                        server
                            .record(n * 100 + k + 1, &format!("finding-{n}-{k}"))
                            .map_err(|e| e.to_string())?;
                    }
                    server.end().map_err(|e| e.to_string())
                })
            })
            .collect();
        let written: Vec<_> = writers.into_iter().map(|w| w.join()).collect();
        done.store(true, Ordering::SeqCst);
        for result in written {
            result.map_err(|_| "a writer panicked")??;
        }
        Ok(traffic.join().map_err(|_| "the client panicked")??)
    })?;

    let titles: Vec<String> = bench
        .store()?
        .list_findings()?
        .into_iter()
        .map(|f| f.title)
        .collect();
    assert_eq!(titles.len(), 3 * EACH, "{titles:?}");
    for n in 0..3 {
        for k in 0..EACH {
            assert!(titles.contains(&format!("finding-{n}-{k}")), "{titles:?}");
        }
    }
    wait_for("every proxied exchange to be recorded", || {
        let complete = bench
            .rows()?
            .iter()
            .filter(|row| row.path.starts_with("/p") && row.state == TrafficState::Complete)
            .count();
        Ok((complete == proxied).then_some(()))
    })?;
    Ok(())
}

#[test]
fn the_same_finding_from_three_servers_at_once_is_one_finding() -> TestResult {
    const PLACES: usize = 20;
    let bench = Bench::new()?;
    let servers = [
        Mcp::start(&bench)?,
        Mcp::start(&bench)?,
        Mcp::start(&bench)?,
    ];
    let together = Barrier::new(servers.len());
    std::thread::scope(|scope| -> TestResult {
        let writers: Vec<_> = servers
            .into_iter()
            .map(|mut server| {
                let together = &together;
                scope.spawn(move || -> Result<(), String> {
                    let mut failed = Ok(());
                    for place in 0..PLACES {
                        together.wait();
                        // A failure must not leave the others at the barrier.
                        if failed.is_ok() {
                            failed = server.record(place + 1, "same").map_err(|e| e.to_string());
                        }
                    }
                    failed
                })
            })
            .collect();
        for writer in writers {
            writer.join().map_err(|_| "a writer panicked")??;
        }
        Ok(())
    })?;
    assert_eq!(bench.store()?.list_findings()?.len(), PLACES);
    Ok(())
}

#[test]
fn an_mcp_server_goes_on_after_the_proxy_ended_and_a_new_proxy_starts_beside_it() -> TestResult {
    let bench = Bench::new()?;
    let proxy = Proxy::start(&bench)?;
    let mut server = Mcp::start(&bench)?;
    server.record(1, "with the first proxy")?;
    drop(proxy);
    server.record(2, "with no proxy")?;
    let proxy = Proxy::start(&bench)?;
    server.record(3, "with the second proxy")?;

    // One main at a time, as before.
    let second = Proc::spawn(Proxy::command(&bench))?.finish()?;
    assert!(!second.status.success(), "a second proxy ran");
    assert!(
        second.err.contains("already open for writing")
            && second
                .err
                .contains(&format!("pid {}", proxy.proc.child.id()))
            && second.err.contains("Close it"),
        "{}",
        second.err
    );
    server.end()?;
    assert_eq!(bench.store()?.list_findings()?.len(), 3);
    Ok(())
}

#[test]
fn what_must_be_alone_is_refused_while_only_an_mcp_server_runs() -> TestResult {
    let bench = Bench::new()?;
    let har = bench.one_entry_har()?;
    let burp = bench.file(
        "items.xml",
        r#"<?xml version="1.0"?><items><item><time>Tue Jan 10 10:00:00 GMT 2023</time><url>https://a.test/login</url><method>GET</method><request base64="false">GET /login HTTP/1.1</request><status>200</status><response base64="false">HTTP/1.1 200 OK</response></item></items>"#,
    )?;
    bench.succeeds(&["storage", "backup"])?;
    let listed = bench.succeeds(&["storage", "backups"])?.out;
    let backup = listed
        .split_whitespace()
        .find(|word| word.ends_with(".sqlite"))
        .ok_or_else(|| listed.clone())?
        .to_string();
    let archive = bench.dir.path().join("ws.tar.gz");
    let archive = archive.to_string_lossy();
    bench.succeeds(&["archive", "export", "--out", &archive])?;
    let salvaged = bench.dir.path().join("salvaged");
    let salvaged = salvaged.to_string_lossy();
    let alone: [&[&str]; 6] = [
        &["import-har", "--file", &har],
        &["import-burp", "--file", &burp],
        &["storage", "gc"],
        &["storage", "restore", "--from", &backup],
        &["storage", "salvage", "--into", &salvaged],
        &["storage", "purge", "--all"],
    ];
    let refused_for_guests = |args: &[&str], said: &Said| {
        assert!(!said.status.success(), "{args:?} ran beside an agent");
        for word in ["mcp serve", "agent", "penta-cli stop"] {
            assert!(
                said.err.contains(word),
                "{args:?} lacks {word:?}: {}",
                said.err
            );
        }
    };

    let mut server = Mcp::start(&bench)?;
    for args in alone {
        refused_for_guests(args, &bench.run(args)?);
    }
    let mut command = bench.penta();
    command
        .args(["archive", "restore", "--archive", &archive, "--dest"])
        .arg(&bench.ws);
    refused_for_guests(&["archive", "restore"], &Proc::spawn(command)?.finish()?);
    assert!(bench.rows()?.is_empty(), "a refused command wrote");
    server.record(1, "still served")?;
    server.end()?;

    for args in alone {
        bench.succeeds(args)?;
    }
    Ok(())
}

#[test]
fn the_guest_commands_run_beside_a_proxy() -> TestResult {
    let bench = Bench::new()?;
    let target = Target::start()?;
    let _proxy = Proxy::start(&bench)?;
    bench.succeeds(&["replay", "--url", &target.url("/replayed")])?;
    assert_eq!(target.hits(), ["/replayed"]);
    let scan = bench.file(
        "nuclei.jsonl",
        r#"{"template-id":"t","info":{"name":"Probe","severity":"low"},"type":"http","host":"http://127.0.0.1","matched-at":"http://127.0.0.1/x"}"#,
    )?;
    bench.succeeds(&["ingest", "--format", "nuclei", "--input", &scan])?;
    let finding = bench.store()?.list_findings()?.pop().ok_or("no finding")?;
    bench.succeeds(&["retest", "--finding", &finding.id])?;

    let model = Model::start()?;
    let mut agent = model.agent(&bench, &[])?;
    model.turn(&done())?;
    let status = agent.exited()?;
    assert!(status.success(), "{}", agent.stderr());
    Ok(())
}

#[test]
fn a_guest_waits_while_the_workspace_is_being_opened() -> TestResult {
    let bench = Bench::new()?;
    // What a main holds while it opens: both lock files, each alone.
    let mut held = Vec::new();
    for name in [".penta-writer.lock", ".penta-guests.lock"] {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(bench.ws.join(name))?;
        file.try_lock()?;
        held.push(file);
    }
    let mut server = Mcp::spawn(&bench)?;
    server.send("initialize", json!({}))?;
    match server.proc.lines.recv_timeout(Duration::from_secs(2)) {
        Err(RecvTimeoutError::Timeout) => {}
        Ok(line) => return Err(format!("served while the workspace was held: {line}").into()),
        Err(RecvTimeoutError::Disconnected) => {
            server.proc.exited()?;
            return Err(format!("refused instead of waiting: {}", server.proc.stderr()).into());
        }
    }
    drop(held);
    let reply = server.reply()?;
    assert!(reply["result"].is_object(), "{reply}");
    server.end()
}

/// The row a sender other than the proxy leaves while its request is on the way. No guest command
/// writes one today, so the test writes it.
fn pending_of_a_guest(bench: &Bench, path: &str) -> TestResult {
    bench.store()?.begin_traffic(
        &TrafficRecord {
            method: "GET".to_string(),
            host: "127.0.0.1".to_string(),
            path: path.to_string(),
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            tool: TrafficTool::Agent,
            state: TrafficState::Pending,
            ..TrafficRecord::default()
        },
        "",
    )?;
    Ok(())
}

/// Leave an exchange of the proxy pending by killing the proxy under it, and start another.
fn kill_a_proxy_mid_exchange(bench: &Bench, target: &Target) -> Result<Proxy, Box<dyn Error>> {
    let proxy = Proxy::start(bench)?;
    let _client = ask(proxy.addr, target.addr, "/hang-proxy")?;
    bench.row_in_state("/hang-proxy", TrafficState::Pending)?;
    drop(proxy);
    let next = Proxy::start(bench)?;
    bench.row_in_state("/hang-proxy", TrafficState::Interrupted)?;
    Ok(next)
}

#[test]
fn a_starting_proxy_leaves_a_guests_pending_exchange_and_ends_a_dead_proxys() -> TestResult {
    let bench = Bench::new()?;
    let target = Target::start()?;
    let server = Mcp::start(&bench)?;
    pending_of_a_guest(&bench, "/guest")?;
    let _proxy = kill_a_proxy_mid_exchange(&bench, &target)?;
    // Both proxies' starts have run past it.
    assert_eq!(
        bench.row("/guest")?.map(|row| row.state),
        Some(TrafficState::Pending)
    );
    target.release();
    server.end()
}

#[test]
fn a_proxy_alone_in_the_workspace_ends_what_dead_processes_left_pending() -> TestResult {
    let bench = Bench::new()?;
    let target = Target::start()?;
    pending_of_a_guest(&bench, "/guest")?;
    let proxy = Proxy::start(&bench)?;
    bench.row_in_state("/guest", TrafficState::Interrupted)?;
    drop(proxy);
    let _proxy = kill_a_proxy_mid_exchange(&bench, &target)?;
    target.release();
    Ok(())
}

/// The newest migration, which only creates tables: undoing it leaves a database that needs an
/// upgrade, and upgrading it again works.
fn make_old(bench: &Bench) -> TestResult {
    rusqlite::Connection::open(bench.ws.join("workspace.sqlite"))?.execute_batch(
        "BEGIN IMMEDIATE;
         DROP TABLE login_attempts;
         DROP TABLE login_state;
         DELETE FROM schema_migrations WHERE name = '0039_session_logins';
         COMMIT;",
    )?;
    assert!(!is_upgraded(bench)?);
    Ok(())
}

fn is_upgraded(bench: &Bench) -> Result<bool, Box<dyn Error>> {
    let db = rusqlite::Connection::open(bench.ws.join("workspace.sqlite"))?;
    Ok(db.query_row(
        "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = '0039_session_logins')
             OR EXISTS (SELECT 1 FROM sqlite_master WHERE name IN ('login_attempts', 'login_state'))",
        [],
        |row| row.get(0),
    )?)
}

#[test]
fn a_guest_alone_upgrades_an_old_database() -> TestResult {
    let bench = Bench::new()?;
    make_old(&bench)?;
    let server = Mcp::start(&bench)?;
    assert!(is_upgraded(&bench)?);
    server.end()
}

#[test]
fn an_old_database_with_a_guest_in_it_is_not_upgraded() -> TestResult {
    let bench = Bench::new()?;
    let server = Mcp::start(&bench)?;
    make_old(&bench)?;

    let main = Proc::spawn(Proxy::command(&bench))?.finish()?;
    assert!(!main.status.success(), "a proxy started: {}", main.out);
    assert!(main.err.contains("penta-cli stop"), "{}", main.err);
    assert!(
        !is_upgraded(&bench)?,
        "the refused proxy changed the database"
    );

    let guest = Mcp::spawn(&bench)?.proc.finish()?;
    assert!(!guest.status.success(), "a guest served an old database");
    assert!(guest.err.contains("penta-cli stop"), "{}", guest.err);
    assert!(
        !is_upgraded(&bench)?,
        "the refused guest changed the database"
    );
    server.end()
}

/// What the desktop saves when a person denies `host`.
fn deny_host(bench: &Bench, host: &str) -> TestResult {
    let saved = policy::SavedScope {
        hosts: Some(policy::SavedHosts {
            allow: Vec::new(),
            deny: vec![host.to_string()],
            allow_loopback_lab: false,
        }),
        rules: Vec::new(),
    };
    bench
        .store()?
        .set_kv(policy::SAVED_SCOPE_KEY, &serde_json::to_string(&saved)?, 1)?;
    Ok(())
}

#[test]
fn a_host_denied_while_an_mcp_server_runs_gets_no_further_request() -> TestResult {
    let bench = Bench::new()?;
    let target = Target::start()?;
    let mut server = Mcp::start(&bench)?;
    let (error, text) = server.call("send_http", json!({ "url": target.url("/one") }))?;
    assert!(!error, "{text}");
    deny_host(&bench, "127.0.0.1")?;
    let (error, text) = server.call("send_http", json!({ "url": target.url("/two") }))?;
    assert!(error, "{text}");
    assert_eq!(target.hits(), ["/one"]);
    server.end()
}

/// A model server this test answers itself, one turn at a time.
pub(crate) struct Model(TcpListener);

impl Model {
    pub(crate) fn start() -> Result<Model, Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        Ok(Model(listener))
    }

    pub(crate) fn agent(&self, bench: &Bench, extra: &[&str]) -> Result<Proc, Box<dyn Error>> {
        let url = format!("http://{}/v1/chat/completions", self.0.local_addr()?);
        let mut command = bench.penta();
        command
            .args(["agent", "--objective", "look", "--provider", "ollama"])
            .args(["--base-url", &url])
            .args(extra)
            .arg("--workspace")
            .arg(&bench.ws);
        Proc::spawn(command)
    }

    /// Wait for the agent's next request and answer it with `message`.
    pub(crate) fn turn(&self, message: &Value) -> TestResult {
        let mut socket = wait_for("the agent to ask the model", || match self.0.accept() {
            Ok((socket, _)) => Ok(Some(socket)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e.into()),
        })?;
        socket.set_nonblocking(false)?;
        read_request(&mut socket)?;
        let finish = if message["tool_calls"].is_null() {
            "stop"
        } else {
            "tool_calls"
        };
        let reply =
            json!({ "choices": [{ "message": message, "finish_reason": finish }] }).to_string();
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        )?;
        Ok(())
    }
}

pub(crate) fn done() -> Value {
    json!({ "role": "assistant", "content": "done" })
}

pub(crate) fn http_request(method: &str, url: &str) -> Value {
    let arguments = json!({ "method": method, "url": url }).to_string();
    json!({
        "role": "assistant",
        "content": "",
        "tool_calls": [{
            "id": url,
            "type": "function",
            "function": { "name": "http_request", "arguments": arguments },
        }],
    })
}

/// One agent run that sends `/one`, then, after `change`, asks to send `/two`.
fn agent_obeys_a_change(method: &str, change: impl FnOnce(&Bench) -> TestResult) -> TestResult {
    let bench = Bench::new()?;
    let target = Target::start()?;
    let model = Model::start()?;
    let host = target.addr.to_string();
    let mut agent = model.agent(&bench, &["--allow-write", &host])?;
    model.turn(&http_request(method, &target.url("/one")))?;
    wait_for("the first request", || {
        Ok((!target.hits().is_empty()).then_some(()))
    })?;
    change(&bench)?;
    model.turn(&http_request(method, &target.url("/two")))?;
    model.turn(&done())?;
    let status = agent.exited()?;
    assert!(status.success(), "{}", agent.stderr());
    assert_eq!(target.hits(), ["/one"]);
    Ok(())
}

#[test]
fn a_host_denied_while_an_agent_runs_gets_no_further_request() -> TestResult {
    agent_obeys_a_change("GET", |bench| deny_host(bench, "127.0.0.1"))
}

#[test]
fn a_passive_lock_set_while_an_agent_runs_stops_its_next_change() -> TestResult {
    agent_obeys_a_change("POST", |bench| {
        let path = bench.ws.join("penta.yaml");
        let manifest = fs::read_to_string(&path)?;
        let locked = manifest.replace("passive_only_lock: false", "passive_only_lock: true");
        assert_ne!(manifest, locked, "{manifest}");
        fs::write(path, locked)?;
        Ok(())
    })
}

#[test]
fn search_traffic_finds_a_word_of_a_response_body_and_shows_no_secret() -> TestResult {
    const SECRET: &str = "q7Zr2LkV9mXc4TbN8sWd3HyF6gJp1AaE";
    let bench = Bench::new()?;
    let har = bench.har(
        "search.har",
        vec![
            entry("/first", &format!("zebraquartz {SECRET}"), SECRET),
            entry("/other", "nothing to see", "none"),
        ],
    )?;
    bench.succeeds(&["import-har", "--file", &har])?;
    // The excerpt as stored holds the secret, so masking is what keeps it out of the answer.
    let stored = bench.store()?.search_traffic_fts("zebraquartz", 10)?;
    assert!(
        stored
            .iter()
            .any(|hit| hit.matched_excerpt.contains(SECRET)),
        "{stored:?}"
    );
    assert!(plugins::mcp::is_read_tool("search_traffic"));
    assert!(!plugins::mcp::is_write_tool("search_traffic"));

    let mut server = Mcp::start(&bench)?;
    let listed = server.request("tools/list", json!({}))?;
    assert!(
        listed["result"]["tools"]
            .as_array()
            .is_some_and(|tools| tools.iter().any(|t| t["name"] == "search_traffic"
                && t["description"].as_str().is_some_and(|d| !d.is_empty()))),
        "{listed}"
    );
    let (error, text) = server.call("search_traffic", json!({ "query": "zebraquartz" }))?;
    assert!(!error, "{text}");
    assert!(
        text.contains("/first") && !text.contains("/other"),
        "{text}"
    );
    assert!(text.contains("zebraquartz"), "{text}");
    assert!(!text.contains(SECRET), "{text}");

    let (error, text) = server.call("search_traffic", json!({ "query": "absentword" }))?;
    assert!(!error, "{text}");
    assert!(
        !text.contains("/first") && !text.contains("/other"),
        "{text}"
    );
    server.end()
}

#[test]
fn search_traffic_clamps_its_limit() -> TestResult {
    let bench = Bench::new()?;
    let entries = (0..105)
        .map(|n| entry(&format!("/clamp-{n:03}"), "manyhits", "none"))
        .collect();
    let har = bench.har("many.har", entries)?;
    bench.succeeds(&["import-har", "--file", &har])?;
    let mut server = Mcp::start(&bench)?;
    for (limit, most) in [(9999, 100), (1, 1), (0, 1)] {
        let (error, text) = server.call(
            "search_traffic",
            json!({ "query": "manyhits", "limit": limit }),
        )?;
        assert!(!error, "{text}");
        let found = (0..105)
            .filter(|n| text.contains(&format!("/clamp-{n:03}")))
            .count();
        assert_eq!(found, most, "limit {limit}");
    }
    server.end()
}

#[test]
fn a_killed_guest_leaves_the_workspace_free() -> TestResult {
    let bench = Bench::new()?;
    let har = bench.one_entry_har()?;
    let server = Mcp::start(&bench)?;
    drop(server);
    bench.succeeds(&["import-har", "--file", &har])?;
    Ok(())
}

/// A run that used up its turns is told as that, not as finished.
#[test]
fn an_agent_stopped_at_the_turn_limit_does_not_report_success() -> TestResult {
    let bench = Bench::new()?;
    let target = Target::start()?;
    let model = Model::start()?;
    let agent = model.agent(&bench, &[])?;
    // Twelve is every turn a run has; each asks for something new.
    for turn in 0..12 {
        model.turn(&http_request("GET", &target.url(&format!("/{turn}"))))?;
    }
    let said = agent.finish()?;
    assert!(!said.status.success(), "{}", said.err);
    assert!(said.err.contains("turn limit"), "{}", said.err);
    assert!(!said.out.contains("Agent finished"), "{}", said.out);
    assert!(
        said.out.contains("12 turn(s), 12 tool call(s)"),
        "{}",
        said.out
    );
    Ok(())
}
