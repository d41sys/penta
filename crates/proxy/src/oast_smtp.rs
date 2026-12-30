//! SMTP callback catcher: a minimal mail server that takes a mail transaction and never
//! forwards it anywhere. Each transaction is stored as an [`OastCallbackRecord`] with label
//! [`SMTP_LABEL`], method `SMTP`, path = the recipients, token = the first recipient's local
//! part, `headers_json` = the [`SmtpConversation`] and `body_preview` = the message (headers and
//! body, dot-unstuffing undone), so a payload like `<identifier>@<identifier>.<zone>` reveals a
//! delivery attempt even when the target only sends mail.
//!
//! Commands: EHLO, HELO, MAIL, RCPT, DATA, RSET, NOOP, VRFY, QUIT. No AUTH, no STARTTLS and no
//! relay: every recipient is accepted because nothing is ever delivered. Every input is bounded
//! by [`SmtpLimits`]: line length, message size, recipients, transactions per connection,
//! concurrent connections, idle time and session time. A cut-off client gets the SMTP reply
//! that says why before the connection closes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use domain::{Actor, EventBus, EventKind, OastCallbackRecord, WorkspaceStore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout, timeout_at};

use crate::active::canary;
use crate::oast::reachable_callback_addr;

/// `OastCallbackRecord.label` of an SMTP interaction.
pub const SMTP_LABEL: &str = "smtp";
/// Conversation turns kept per record; later ones are dropped and the conversation is marked
/// as cut short.
pub const MAX_SMTP_TRANSCRIPT_TURNS: usize = 64;
/// Rejected commands a connection may send before it is closed.
pub const MAX_SMTP_ERRORS: usize = 10;
/// The name the catcher greets with: random, so it neither names Penta nor equals the client's
/// own name, which a mail server takes for a loop.
static SERVER_NAME: LazyLock<String> = LazyLock::new(|| canary("smtp"));
/// After the last reply, unread input is read and dropped for at most this long and this
/// much, so closing does not reset the connection before the client reads the reply.
const DRAIN_TIME: Duration = Duration::from_secs(1);
const DRAIN_BYTES: usize = 64 * 1024;
/// How long the accept loop waits after a failed accept before trying again.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// Hard limits of one SMTP catcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmtpLimits {
    /// Longest command or message line, its CRLF included (RFC 5321 text line: 1000).
    pub max_line_bytes: usize,
    /// Largest message (after dot-unstuffing, CRLFs included); advertised as `SIZE`.
    pub max_message_bytes: usize,
    pub max_recipients: usize,
    /// Mail transactions one connection may record before it is closed.
    pub max_transactions: usize,
    pub max_connections: usize,
    /// How long the client may stay silent.
    pub idle_timeout: Duration,
    /// How long one connection may last.
    pub session_timeout: Duration,
}

impl Default for SmtpLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: 1000,
            max_message_bytes: 64 * 1024,
            max_recipients: 32,
            max_transactions: 10,
            max_connections: 32,
            idle_timeout: Duration::from_secs(30),
            session_timeout: Duration::from_secs(120),
        }
    }
}

/// How a recorded transaction ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpOutcome {
    /// The message was received and acknowledged.
    Delivered,
    /// The client quit, reset or hung up before a message was received.
    #[default]
    NoMessage,
    MessageTooLarge,
    LineTooLong,
    Idle,
    SessionLimit,
    TooManyErrors,
    /// The catcher was stopped mid-conversation.
    Shutdown,
}

impl SmtpOutcome {
    /// Plain words for the outcome.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::Delivered => "Message received",
            Self::NoMessage => "Ended before a message was sent",
            Self::MessageTooLarge => "Cut off: the message was too large",
            Self::LineTooLong => "Cut off: a line was too long",
            Self::Idle => "Cut off: the client went silent",
            Self::SessionLimit => "Cut off: the session ran too long",
            Self::TooManyErrors => "Cut off: too many rejected commands",
            Self::Shutdown => "Cut off: the listener stopped",
        }
    }
}

/// One turn of the conversation. `Message` marks where the message (stored in
/// `body_preview`) was sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTurn {
    Client(String),
    Server(String),
    Message,
}

/// The envelope and conversation of one SMTP interaction: its `headers_json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SmtpConversation {
    /// The name the client gave in EHLO or HELO.
    pub helo: String,
    /// `MAIL FROM`; empty for the null sender `<>`.
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub outcome: SmtpOutcome,
    /// Message bytes received; more than were stored when the message was cut off.
    pub message_bytes: usize,
    pub turns: Vec<SmtpTurn>,
    /// Turns past [`MAX_SMTP_TRANSCRIPT_TURNS`] were dropped.
    pub turns_cut: bool,
}

impl SmtpConversation {
    /// The conversation of an SMTP interaction; `None` for another kind or a broken record.
    #[must_use]
    pub fn of(record: &OastCallbackRecord) -> Option<Self> {
        if record.label != SMTP_LABEL {
            return None;
        }
        serde_json::from_str(&record.headers_json).ok()
    }
}

/// The address form of a payload: `<identifier>@<identifier>.<zone>` when a DNS zone is set
/// (the lookup and the delivery both name the identifier), else `<identifier>@[<ip>]`.
#[must_use]
pub fn smtp_payload_address(identifier: &str, zone: Option<&str>, ip: IpAddr) -> String {
    match (zone, ip) {
        (Some(zone), _) => format!("{identifier}@{identifier}.{zone}"),
        (None, IpAddr::V4(v4)) => format!("{identifier}@[{v4}]"),
        (None, IpAddr::V6(v6)) => format!("{identifier}@[IPv6:{v6}]"),
    }
}

#[derive(Debug)]
pub struct RunningSmtpCatcher {
    pub listen_addr: SocketAddr,
    /// Address other hosts use to reach the catcher (see [`reachable_callback_addr`]).
    pub reachable_addr: SocketAddr,
    pub hits_total: Arc<AtomicU64>,
    pub limits: SmtpLimits,
    shutdown_tx: Option<oneshot::Sender<()>>,
    /// Accepts connections; it owns the socket, which is closed when it ends.
    accepting: Option<JoinHandle<()>>,
}

impl RunningSmtpCatcher {
    /// Stop accepting and wait until the socket is closed, so its port can be bound again.
    /// Open conversations get `421` and close.
    pub async fn shutdown(&mut self) {
        self.signal_stop();
        if let Some(accepting) = &mut self.accepting {
            let _ = accepting.await;
            self.accepting = None;
        }
    }

    fn signal_stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }

    /// Where a test mail to this catcher goes: its own socket (loopback for an all-interfaces
    /// bind). The target is a copy, so the caller can let go of the catcher before sending.
    #[must_use]
    pub fn test_mail_target(&self) -> TestMailTarget {
        let ip = match self.listen_addr.ip() {
            IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip => ip,
        };
        TestMailTarget {
            addr: SocketAddr::new(ip, self.listen_addr.port()),
            within: self.limits.idle_timeout,
        }
    }
}

/// A catcher's own socket and its idle timeout, from [`RunningSmtpCatcher::test_mail_target`]:
/// the only place a test mail can be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestMailTarget {
    addr: SocketAddr,
    within: Duration,
}

impl TestMailTarget {
    /// Send one short test mail to `recipient`, so the operator sees the catcher record it.
    /// Bounded by the catcher's idle timeout.
    pub async fn send(self, recipient: &str) -> Result<(), String> {
        if recipient.is_empty() || recipient.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(format!("'{recipient}' is not a mail address"));
        }
        timeout(self.within, test_mail(self.addr, recipient))
            .await
            .map_err(|_| "The SMTP listener did not answer in time".to_string())?
    }
}

impl Drop for RunningSmtpCatcher {
    fn drop(&mut self) {
        self.signal_stop();
    }
}

/// Start the SMTP catcher on `bind_addr`. A non-loopback address needs `allow_non_loopback`,
/// because it lets any host that can reach this machine write callback records.
pub async fn start_smtp_catcher(
    bind_addr: &str,
    allow_non_loopback: bool,
    limits: SmtpLimits,
    store: WorkspaceStore,
    bus: EventBus,
) -> Result<RunningSmtpCatcher, String> {
    let parsed: SocketAddr = bind_addr
        .parse()
        .map_err(|e| format!("Invalid SMTP bind address '{bind_addr}': {e}"))?;
    if !parsed.ip().is_loopback() && !allow_non_loopback {
        return Err(format!(
            "Binding the SMTP catcher to {} exposes it to the network; confirm network access to allow it",
            parsed.ip()
        ));
    }
    let listener = TcpListener::bind(parsed)
        .await
        .map_err(|e| format!("Failed to bind SMTP listener on {parsed}: {e}"))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed to read SMTP local addr: {e}"))?;
    let hits_total = Arc::new(AtomicU64::new(0));
    let sink = Arc::new(Sink {
        store,
        bus,
        hits: Arc::clone(&hits_total),
    });
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let (tx, mut rx) = oneshot::channel::<()>();
    let (stop_conns, conns_stopped) = watch::channel(false);
    let accepting = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, remote)) = accepted else {
                        // Running out of descriptors is temporary: pause rather than spin or
                        // stop listening. The crate has no logger; the listener stays up.
                        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                        let _ = stream.try_write(b"421 4.3.2 Too many connections, try again later\r\n");
                        continue;
                    };
                    let sink = Arc::clone(&sink);
                    let stop = conns_stopped.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        Conn::new(stream, remote, limits, sink, stop).serve().await;
                    });
                }
            }
        }
        // Close the socket before telling open conversations, so a client that saw the `421`
        // can no longer connect.
        drop(listener);
        let _ = stop_conns.send(true);
    });
    Ok(RunningSmtpCatcher {
        listen_addr,
        reachable_addr: reachable_callback_addr(listen_addr),
        hits_total,
        limits,
        shutdown_tx: Some(tx),
        accepting: Some(accepting),
    })
}

/// Where a finished transaction goes.
#[derive(Debug)]
struct Sink {
    store: WorkspaceStore,
    bus: EventBus,
    hits: Arc<AtomicU64>,
}

enum Line {
    /// The line, its line ending removed, is in the buffer.
    Text,
    TooLong,
    Eof,
}

/// Read one line of at most `max` bytes (line ending included) into `out`. A longer line is
/// consumed only as far as was read and reported as [`Line::TooLong`]; nothing past `max` is
/// buffered. A partial line at end of input is dropped.
///
/// With `crlf_only` (message text) only CRLF ends a line and a bare LF is part of it, so a
/// bare-LF `.` line cannot end a message early (SMTP smuggling). Without it (commands) a bare
/// LF also ends the line, as lenient servers accept.
async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
    crlf_only: bool,
    out: &mut Vec<u8>,
) -> std::io::Result<Line> {
    out.clear();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(Line::Eof);
        }
        let (n, done) = buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or((buf.len(), false), |at| (at + 1, true));
        if out.len() + n > max {
            reader.consume(n);
            return Ok(Line::TooLong);
        }
        out.extend_from_slice(&buf[..n]);
        reader.consume(n);
        if done {
            let cr = out.len() >= 2 && out[out.len() - 2] == b'\r';
            if crlf_only && !cr {
                continue;
            }
            out.pop();
            if cr {
                out.pop();
            }
            return Ok(Line::Text);
        }
    }
}

/// What waiting for the next line produced.
enum Next {
    Line,
    TooLong,
    Closed,
    Idle,
    SessionOver,
    Shutdown,
}

/// The envelope, message and conversation since the last record.
#[derive(Default)]
struct Pending {
    conversation: SmtpConversation,
    /// `MAIL FROM` was accepted: a transaction is open.
    open: bool,
    message: Vec<u8>,
}

struct Conn {
    reader: BufReader<OwnedReadHalf>,
    writer: BufWriter<OwnedWriteHalf>,
    remote: SocketAddr,
    limits: SmtpLimits,
    sink: Arc<Sink>,
    stop: watch::Receiver<bool>,
    deadline: Instant,
    pending: Pending,
    line: Vec<u8>,
    errors: usize,
    transactions: usize,
}

impl Conn {
    fn new(
        stream: TcpStream,
        remote: SocketAddr,
        limits: SmtpLimits,
        sink: Arc<Sink>,
        stop: watch::Receiver<bool>,
    ) -> Self {
        let (read, write) = stream.into_split();
        Self {
            reader: BufReader::with_capacity(limits.max_line_bytes.clamp(512, 8192), read),
            writer: BufWriter::new(write),
            remote,
            limits,
            sink,
            stop,
            deadline: Instant::now() + limits.session_timeout,
            pending: Pending::default(),
            line: Vec::with_capacity(256),
            errors: 0,
            transactions: 0,
        }
    }

    /// Add a turn to the conversation; `false` when the cap dropped it.
    fn turn(&mut self, turn: SmtpTurn) -> bool {
        let c = &mut self.pending.conversation;
        if c.turns.len() < MAX_SMTP_TRANSCRIPT_TURNS {
            c.turns.push(turn);
            true
        } else {
            c.turns_cut = true;
            false
        }
    }

    /// Queue a reply; replies go out when the client has nothing more buffered (pipelining).
    async fn reply(&mut self, text: &str) -> bool {
        self.turn(SmtpTurn::Server(text.to_string()));
        let mut ok = true;
        for part in [text.as_bytes(), b"\r\n"] {
            ok &= timeout(self.limits.idle_timeout, self.writer.write_all(part))
                .await
                .is_ok_and(|r| r.is_ok());
        }
        ok
    }

    async fn flush(&mut self) -> bool {
        timeout(self.limits.idle_timeout, self.writer.flush())
            .await
            .is_ok_and(|r| r.is_ok())
    }

    /// The next command line, or with `in_data` the next message line (CRLF-terminated).
    async fn next_line(&mut self, in_data: bool) -> Next {
        if self.reader.buffer().is_empty() && !self.flush().await {
            return Next::Closed;
        }
        let deadline = self.deadline;
        let at = (Instant::now() + self.limits.idle_timeout).min(deadline);
        let max = self.limits.max_line_bytes;
        tokio::select! {
            biased;
            _ = self.stop.wait_for(|stopped| *stopped) => Next::Shutdown,
            read = timeout_at(at, read_line(&mut self.reader, max, in_data, &mut self.line)) => match read {
                Err(_) if at == deadline => Next::SessionOver,
                Err(_) => Next::Idle,
                Ok(Ok(Line::Text)) => Next::Line,
                Ok(Ok(Line::TooLong)) => Next::TooLong,
                Ok(Ok(Line::Eof) | Err(_)) => Next::Closed,
            },
        }
    }

    /// Close the pending transaction for the command just read (EHLO, HELO, RSET): the
    /// command opens the next conversation rather than ending the last one. `kept` says
    /// whether the command made it into the old conversation under the turn cap.
    fn restart(&mut self, command: &str, kept: bool) {
        if kept {
            self.pending.conversation.turns.pop();
        }
        self.record(SmtpOutcome::NoMessage);
        self.turn(SmtpTurn::Client(command.to_string()));
    }

    /// Store the pending transaction, if one was opened, and start a fresh one.
    fn record(&mut self, outcome: SmtpOutcome) {
        let helo = self.pending.conversation.helo.clone();
        let pending = std::mem::take(&mut self.pending);
        self.pending.conversation.helo = helo;
        if !pending.open {
            return;
        }
        self.transactions += 1;
        let mut conversation = pending.conversation;
        conversation.outcome = outcome;
        let token = conversation
            .rcpt_to
            .first()
            .map(|r| r.rsplit_once('@').map_or(r.as_str(), |(local, _)| local))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let path = conversation.rcpt_to.join(", ");
        let summary = format!(
            "SMTP callback from {} to {}",
            self.remote,
            if path.is_empty() {
                "no recipient"
            } else {
                &path
            }
        );
        let record = OastCallbackRecord {
            id: 0,
            token,
            label: SMTP_LABEL.to_string(),
            method: "SMTP".to_string(),
            path: path.clone(),
            headers_json: serde_json::to_string(&conversation).unwrap_or_default(),
            body_preview: String::from_utf8_lossy(&pending.message).into_owned(),
            remote_addr: self.remote.to_string(),
            timestamp_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0)),
        };
        let _ = self.sink.store.record_oast_callback(&record);
        self.sink.hits.fetch_add(1, Ordering::Relaxed);
        self.sink.bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            summary,
            json!({ "oast": true, "smtp": true, "recipients": path }),
        );
    }

    /// Reply to a rejected command; `false` once the client has sent too many.
    async fn reject(&mut self, text: &str) -> bool {
        self.errors += 1;
        if self.errors >= MAX_SMTP_ERRORS {
            self.reply("421 4.7.0 Too many errors, closing connection")
                .await;
            self.record(SmtpOutcome::TooManyErrors);
            return false;
        }
        self.reply(text).await
    }

    /// End the conversation the way `next` says it ended.
    async fn cut_off(&mut self, next: Next) {
        let (text, outcome) = match next {
            Next::Line | Next::Closed => {
                self.record(SmtpOutcome::NoMessage);
                return;
            }
            Next::TooLong => ("500 5.5.2 Line too long", SmtpOutcome::LineTooLong),
            Next::Idle => (
                "421 4.4.2 Idle timeout, closing connection",
                SmtpOutcome::Idle,
            ),
            Next::SessionOver => (
                "421 4.4.2 Session time limit reached, closing connection",
                SmtpOutcome::SessionLimit,
            ),
            Next::Shutdown => (
                "421 4.3.2 Service shutting down, closing connection",
                SmtpOutcome::Shutdown,
            ),
        };
        self.reply(text).await;
        self.record(outcome);
    }

    async fn serve(mut self) {
        if self
            .reply(&format!("220 {} ESMTP ready", *SERVER_NAME))
            .await
        {
            self.converse().await;
        }
        if self.flush().await {
            let _ = timeout(self.limits.idle_timeout, self.writer.shutdown()).await;
        }
        let mut scratch = [0_u8; 4096];
        let mut drained = 0;
        let _ = timeout(DRAIN_TIME, async {
            while drained < DRAIN_BYTES {
                match self.reader.read(&mut scratch).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => drained += n,
                }
            }
        })
        .await;
    }

    async fn converse(&mut self) {
        loop {
            let next = self.next_line(false).await;
            if !matches!(next, Next::Line) {
                return self.cut_off(next).await;
            }
            let text = String::from_utf8_lossy(&self.line).into_owned();
            let kept = self.turn(SmtpTurn::Client(text.clone()));
            let (verb, arg) = text
                .split_once(' ')
                .map_or((text.as_str(), ""), |(v, a)| (v, a.trim()));
            let keep_going = match verb.to_ascii_uppercase().as_str() {
                "EHLO" | "HELO" if arg.is_empty() => {
                    self.reject(&format!(
                        "501 5.5.4 Syntax: {} hostname",
                        verb.to_ascii_uppercase()
                    ))
                    .await
                }
                "EHLO" => {
                    self.restart(&text, kept);
                    self.pending.conversation.helo = arg.to_string();
                    let size = self.limits.max_message_bytes;
                    // The client's name is not echoed: it may hold a bare CR.
                    self.reply(&format!("250-{}", *SERVER_NAME)).await
                        && self.reply("250-PIPELINING").await
                        && self.reply(&format!("250-SIZE {size}")).await
                        && self.reply("250 8BITMIME").await
                }
                "HELO" => {
                    self.restart(&text, kept);
                    self.pending.conversation.helo = arg.to_string();
                    self.reply(&format!("250 {}", *SERVER_NAME)).await
                }
                "MAIL" => self.mail(arg).await,
                "RCPT" => self.rcpt(arg).await,
                "DATA" if !arg.is_empty() => self.reject("501 5.5.4 Syntax: DATA").await,
                "DATA" => self.data().await,
                "RSET" => {
                    self.restart(&text, kept);
                    self.reply("250 2.0.0 Ok").await
                }
                "NOOP" => self.reply("250 2.0.0 Ok").await,
                "VRFY" => {
                    self.reply("252 2.1.5 Cannot verify the user, but will take the message")
                        .await
                }
                "QUIT" => {
                    self.reply("221 2.0.0 Bye").await;
                    self.record(SmtpOutcome::NoMessage);
                    return;
                }
                "AUTH" | "STARTTLS" | "EXPN" | "HELP" | "TURN" | "ETRN" | "BDAT" => {
                    self.reject("502 5.5.1 Command not implemented").await
                }
                _ => self.reject("500 5.5.2 Command unrecognized").await,
            };
            if !keep_going {
                self.record(SmtpOutcome::NoMessage);
                return;
            }
        }
    }

    async fn mail(&mut self, arg: &str) -> bool {
        if self.pending.open {
            return self.reject("503 5.5.1 Sender already given").await;
        }
        if self.transactions >= self.limits.max_transactions {
            self.reply("421 4.7.0 Too many messages on one connection, closing")
                .await;
            return false;
        }
        let Some((address, params)) = parse_path(arg, "FROM:") else {
            return self.reject("501 5.5.4 Syntax: MAIL FROM:<address>").await;
        };
        let declared = params.split_whitespace().find_map(|p| {
            let (key, value) = p.split_once('=')?;
            key.eq_ignore_ascii_case("SIZE")
                .then(|| value.parse::<usize>().ok())
                .flatten()
        });
        if declared.is_some_and(|size| size > self.limits.max_message_bytes) {
            return self
                .reply("552 5.3.4 Message size exceeds fixed maximum message size")
                .await;
        }
        self.pending.open = true;
        self.pending.conversation.mail_from = address.to_string();
        self.reply("250 2.1.0 Ok").await
    }

    async fn rcpt(&mut self, arg: &str) -> bool {
        if !self.pending.open {
            return self.reject("503 5.5.1 Need MAIL command").await;
        }
        let Some((address, _)) = parse_path(arg, "TO:").filter(|(a, _)| !a.is_empty()) else {
            return self.reject("501 5.5.4 Syntax: RCPT TO:<address>").await;
        };
        if self.pending.conversation.rcpt_to.len() >= self.limits.max_recipients {
            return self.reply("452 4.5.3 Too many recipients").await;
        }
        self.pending.conversation.rcpt_to.push(address.to_string());
        self.reply("250 2.1.5 Ok").await
    }

    async fn data(&mut self) -> bool {
        if !self.pending.open {
            return self.reject("503 5.5.1 Need MAIL command").await;
        }
        if self.pending.conversation.rcpt_to.is_empty() {
            return self.reject("503 5.5.1 Need RCPT command").await;
        }
        if !self.reply("354 End data with <CR><LF>.<CR><LF>").await {
            return false;
        }
        self.turn(SmtpTurn::Message);
        let max = self.limits.max_message_bytes;
        let mut received = 0_usize;
        loop {
            let next = self.next_line(true).await;
            match next {
                Next::Line if self.line == b"." => break,
                Next::Line => {
                    let content = self.line.strip_prefix(b".").unwrap_or(&self.line);
                    received += content.len() + 2;
                    self.pending.conversation.message_bytes = received;
                    if received > max {
                        self.reply("552 5.3.4 Message size exceeds fixed maximum message size")
                            .await;
                        self.record(SmtpOutcome::MessageTooLarge);
                        return false;
                    }
                    self.pending.message.extend_from_slice(content);
                    self.pending.message.extend_from_slice(b"\r\n");
                }
                Next::TooLong => {
                    self.reply("552 5.3.4 Message line too long").await;
                    self.record(SmtpOutcome::LineTooLong);
                    return false;
                }
                other => {
                    self.cut_off(other).await;
                    return false;
                }
            }
        }
        const RECORDED: &str = "250 2.0.0 Ok: message recorded";
        self.turn(SmtpTurn::Client(".".to_string()));
        // The reply joins this transaction's conversation before it is stored.
        self.turn(SmtpTurn::Server(RECORDED.to_string()));
        self.record(SmtpOutcome::Delivered);
        timeout(
            self.limits.idle_timeout,
            self.writer.write_all(format!("{RECORDED}\r\n").as_bytes()),
        )
        .await
        .is_ok_and(|r| r.is_ok())
    }
}

/// `<address>` and the parameters after it from `FROM:<a> SIZE=1` (`prefix` matched ignoring
/// case, the brackets optional); `None` when the syntax is wrong or the address holds spaces or
/// control characters or is longer than RFC 5321's 256-octet path.
fn parse_path<'a>(arg: &'a str, prefix: &str) -> Option<(&'a str, &'a str)> {
    let head = arg.get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = arg[prefix.len()..].trim_start();
    let (address, params) = match rest.strip_prefix('<') {
        Some(inner) => inner.split_once('>')?,
        None => rest.split_once(' ').unwrap_or((rest, "")),
    };
    let valid = address.len() <= 256
        && !address
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '<' || c == '>');
    valid.then_some((address, params.trim()))
}

/// The client half of [`TestMailTarget::send`].
async fn test_mail(target: SocketAddr, recipient: &str) -> Result<(), String> {
    let stream = TcpStream::connect(target)
        .await
        .map_err(|e| format!("Could not reach the SMTP listener: {e}"))?;
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    let mut line = Vec::new();
    expect_reply(&mut reader, &mut line, "220").await?;
    let steps = [
        ("EHLO penta.invalid\r\n".to_string(), "250"),
        (
            "MAIL FROM:<collaborator-test@penta.invalid>\r\n".to_string(),
            "250",
        ),
        (format!("RCPT TO:<{recipient}>\r\n"), "250"),
        ("DATA\r\n".to_string(), "354"),
        (
            format!(
                "From: collaborator-test@penta.invalid\r\nTo: {recipient}\r\nSubject: Penta Collaborator test\r\n\r\nThis test mail shows the SMTP listener records mail.\r\n.\r\n"
            ),
            "250",
        ),
        ("QUIT\r\n".to_string(), "221"),
    ];
    for (send, code) in steps {
        write
            .write_all(send.as_bytes())
            .await
            .map_err(|e| format!("Could not write to the SMTP listener: {e}"))?;
        expect_reply(&mut reader, &mut line, code).await?;
    }
    Ok(())
}

/// Read one whole reply (continuation lines included); `Err` unless it carries `code`.
async fn expect_reply(
    reader: &mut BufReader<OwnedReadHalf>,
    line: &mut Vec<u8>,
    code: &str,
) -> Result<(), String> {
    loop {
        if !matches!(read_line(reader, 1000, false, line).await, Ok(Line::Text)) {
            return Err("The SMTP listener closed the connection".to_string());
        }
        let text = String::from_utf8_lossy(line);
        if !text.starts_with(code) {
            return Err(format!("The SMTP listener answered: {text}"));
        }
        if text.as_bytes().get(3) != Some(&b'-') {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oast::{attribute_oast_callback, generate_oast_identifier};
    use tokio::io::AsyncReadExt;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    async fn catcher(limits: SmtpLimits) -> Result<(RunningSmtpCatcher, WorkspaceStore), String> {
        let store = WorkspaceStore::open_in_memory().map_err(|e| e.to_string())?;
        let c = start_smtp_catcher("127.0.0.1:0", false, limits, store.clone(), EventBus::new())
            .await?;
        Ok((c, store))
    }

    /// A raw client: send bytes, read reply lines.
    struct Client {
        reader: BufReader<OwnedReadHalf>,
        writer: OwnedWriteHalf,
        line: Vec<u8>,
    }

    impl Client {
        async fn connect(addr: SocketAddr) -> Result<Self, std::io::Error> {
            let (r, w) = TcpStream::connect(addr).await?.into_split();
            Ok(Self {
                reader: BufReader::new(r),
                writer: w,
                line: Vec::new(),
            })
        }

        async fn send(&mut self, bytes: &[u8]) -> TestResult {
            self.writer.write_all(bytes).await?;
            Ok(())
        }

        /// One whole reply (every continuation line), as its lines.
        async fn reply(&mut self) -> Result<Vec<String>, Box<dyn std::error::Error>> {
            let mut lines = Vec::new();
            loop {
                let read = timeout(
                    Duration::from_secs(5),
                    read_line(&mut self.reader, 4096, false, &mut self.line),
                )
                .await??;
                if !matches!(read, Line::Text) {
                    return Err(format!("connection closed after {lines:?}").into());
                }
                let text = String::from_utf8_lossy(&self.line).into_owned();
                let more = text.as_bytes().get(3) == Some(&b'-');
                lines.push(text);
                if !more {
                    return Ok(lines);
                }
            }
        }

        async fn code(&mut self) -> Result<String, Box<dyn std::error::Error>> {
            let reply = self.reply().await?;
            Ok(reply
                .last()
                .map(|l| l.chars().take(3).collect())
                .unwrap_or_default())
        }

        /// The server closed the connection: nothing more to read.
        async fn closed(&mut self) -> Result<bool, Box<dyn std::error::Error>> {
            let mut rest = Vec::new();
            timeout(Duration::from_secs(5), self.reader.read_to_end(&mut rest)).await??;
            Ok(rest.is_empty())
        }
    }

    #[tokio::test]
    async fn a_full_transaction_is_recorded_and_attributed() -> TestResult {
        let (mut c, store) = catcher(SmtpLimits::default()).await?;
        let id = generate_oast_identifier();
        let mut client = Client::connect(c.listen_addr).await?;
        assert_eq!(client.code().await?, "220");
        client.send(b"EHLO target.example\r\n").await?;
        let ehlo = client.reply().await?;
        assert!(ehlo.iter().any(|l| l.ends_with("PIPELINING")), "{ehlo:?}");
        assert!(ehlo.iter().any(|l| l.ends_with("SIZE 65536")), "{ehlo:?}");
        assert!(
            !ehlo
                .iter()
                .any(|l| l.contains("STARTTLS") || l.contains("AUTH"))
        );
        client
            .send(b"MAIL FROM:<app@target.example> SIZE=120\r\n")
            .await?;
        assert_eq!(client.code().await?, "250");
        client
            .send(format!("RCPT TO:<{}@{}.oast.test>\r\n", id.to_ascii_uppercase(), id).as_bytes())
            .await?;
        assert_eq!(client.code().await?, "250");
        client.send(b"RCPT TO:<other@example.org>\r\n").await?;
        assert_eq!(client.code().await?, "250");
        client.send(b"NOOP\r\n").await?;
        assert_eq!(client.code().await?, "250");
        client.send(b"DATA\r\n").await?;
        assert_eq!(client.code().await?, "354");
        client
            .send(b"Subject: reset link\r\n\r\nClick here.\r\n.\r\n")
            .await?;
        assert_eq!(client.code().await?, "250");
        client.send(b"QUIT\r\n").await?;
        assert_eq!(client.code().await?, "221");
        assert!(client.closed().await?);

        let records = store.list_oast_callbacks(10)?;
        assert_eq!(
            records.len(),
            1,
            "QUIT after a delivered message adds nothing"
        );
        let r = &records[0];
        assert_eq!(r.label, SMTP_LABEL);
        assert_eq!(r.method, "SMTP");
        assert_eq!(r.token, id);
        assert_eq!(r.body_preview, "Subject: reset link\r\n\r\nClick here.\r\n");
        let conv = SmtpConversation::of(r).ok_or("no conversation")?;
        assert_eq!(conv.helo, "target.example");
        assert_eq!(conv.mail_from, "app@target.example");
        assert_eq!(conv.rcpt_to.len(), 2);
        assert_eq!(conv.outcome, SmtpOutcome::Delivered);
        assert!(conv.turns.contains(&SmtpTurn::Message));
        assert_eq!(
            conv.turns.last(),
            Some(&SmtpTurn::Server("250 2.0.0 Ok: message recorded".into()))
        );
        assert_eq!(
            attribute_oast_callback(r, ["unrelated", id.as_str()]),
            Some(id.as_str())
        );
        assert_eq!(c.hits_total.load(Ordering::Relaxed), 1);
        c.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn no_reply_names_penta() -> TestResult {
        let (_c, _store) = catcher(SmtpLimits::default()).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        let mut said = client.reply().await?;
        for command in [
            "EHLO",
            "RCPT TO:<b@y>",
            "AUTH PLAIN",
            "EHLO x",
            "HELO x",
            "MAIL FROM:<a@x>",
            "RCPT TO:<b@y>",
            "DATA",
            "hi\r\n.",
            "VRFY b",
            "NOPE",
            "QUIT",
        ] {
            client.send(format!("{command}\r\n").as_bytes()).await?;
            said.extend(client.reply().await?);
        }
        let named: Vec<&String> = said
            .iter()
            .filter(|line| line.to_ascii_lowercase().contains("penta"))
            .collect();
        assert!(named.is_empty(), "{named:?}");
        // One server keeps one name.
        let name = said[0].split(' ').nth(1).ok_or("no name")?;
        assert!(said.contains(&format!("250-{name}")), "{said:?}");
        assert!(said.contains(&format!("250 {name}")), "{said:?}");
        Ok(())
    }

    #[tokio::test]
    async fn an_unknown_identifier_is_recorded_unattributed() -> TestResult {
        let (_c, store) = catcher(SmtpLimits::default()).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        // A recipient but no message: an address check still counts as an interaction.
        client
            .send(b"HELO x\r\nMAIL FROM:<>\r\nRCPT TO:<nobody@example.test>\r\nQUIT\r\n")
            .await?;
        for want in ["250", "250", "250", "221"] {
            assert_eq!(client.code().await?, want);
        }
        assert!(client.closed().await?);
        let records = store.list_oast_callbacks(10)?;
        assert_eq!(records.len(), 1);
        let conv = SmtpConversation::of(&records[0]).ok_or("no conversation")?;
        assert_eq!(conv.outcome, SmtpOutcome::NoMessage);
        assert_eq!(conv.mail_from, "");
        assert_eq!(records[0].token, "nobody");
        let known = generate_oast_identifier();
        assert_eq!(attribute_oast_callback(&records[0], [known.as_str()]), None);
        Ok(())
    }

    #[tokio::test]
    async fn pipelined_commands_and_a_dot_stuffed_body_are_parsed() -> TestResult {
        let (_c, store) = catcher(SmtpLimits::default()).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        // Everything in one write, as a PIPELINING client may send it.
        client
            .send(
                b"EHLO p\r\nMAIL FROM:<a@p>\r\nRCPT TO:<b@q>\r\nRCPT TO:<c@q>\r\nDATA\r\n\
                  Subject: dots\r\n\r\n..leading dot\r\n...two\r\n.\r\nRSET\r\nQUIT\r\n",
            )
            .await?;
        for want in ["250", "250", "250", "250", "354", "250", "250", "221"] {
            assert_eq!(client.code().await?, want);
        }
        let records = store.list_oast_callbacks(10)?;
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].body_preview,
            "Subject: dots\r\n\r\n.leading dot\r\n..two\r\n"
        );
        assert_eq!(records[0].path, "b@q, c@q");
        Ok(())
    }

    #[tokio::test]
    async fn a_bare_lf_dot_line_does_not_end_the_message() -> TestResult {
        let (_c, store) = catcher(SmtpLimits::default()).await?;
        let id = generate_oast_identifier();
        let other = generate_oast_identifier();
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        client
            .send(
                format!("EHLO p\r\nMAIL FROM:<a@p>\r\nRCPT TO:<{id}@oast.test>\r\nDATA\r\n")
                    .as_bytes(),
            )
            .await?;
        for want in ["250", "250", "250", "354"] {
            assert_eq!(client.code().await?, want);
        }
        // The smuggling input: a bare-LF dot line, then a second transaction for another
        // payload, then the real end of data.
        client
            .send(
                format!(
                    "Subject: a\r\n\r\nhello\n.\nMAIL FROM:<x@evil>\r\nRCPT TO:<{other}@oast.test>\r\nDATA\r\nsmuggled\r\n.\r\nQUIT\r\n"
                )
                .as_bytes(),
            )
            .await?;
        assert_eq!(
            client.code().await?,
            "250",
            "one message, ended by CRLF.CRLF"
        );
        assert_eq!(client.code().await?, "221");
        let records = store.list_oast_callbacks(10)?;
        assert_eq!(records.len(), 1, "no smuggled second transaction");
        assert_eq!(records[0].token, id);
        assert_eq!(records[0].path, format!("{id}@oast.test"));
        assert!(
            records[0]
                .body_preview
                .contains("hello\n.\nMAIL FROM:<x@evil>\r\n"),
            "the bare-LF lines are message content: {:?}",
            records[0].body_preview
        );
        let conv = SmtpConversation::of(&records[0]).ok_or("no conversation")?;
        assert_eq!(conv.rcpt_to, [format!("{id}@oast.test")]);
        Ok(())
    }

    #[tokio::test]
    async fn bare_lf_ends_a_command_line() -> TestResult {
        let (_c, _store) = catcher(SmtpLimits::default()).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        client.send(b"HELO x\nNOOP\nQUIT\n").await?;
        for want in ["250", "250", "221"] {
            assert_eq!(client.code().await?, want);
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_transaction_limit_closes_the_connection() -> TestResult {
        let limits = SmtpLimits {
            max_transactions: 2,
            ..SmtpLimits::default()
        };
        let (_c, store) = catcher(limits).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        client
            .send("MAIL FROM:<a@x>\r\nRSET\r\n".repeat(2).as_bytes())
            .await?;
        client.send(b"MAIL FROM:<a@x>\r\n").await?;
        for want in ["250", "250", "250", "250", "421"] {
            assert_eq!(client.code().await?, want);
        }
        assert!(client.closed().await?);
        assert_eq!(store.list_oast_callbacks(10)?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn stopping_during_data_keeps_what_arrived() -> TestResult {
        let (mut c, store) = catcher(SmtpLimits::default()).await?;
        let mut client = Client::connect(c.listen_addr).await?;
        client.code().await?;
        client
            .send(b"MAIL FROM:<a@x>\r\nRCPT TO:<b@y>\r\nDATA\r\n")
            .await?;
        for want in ["250", "250", "354"] {
            assert_eq!(client.code().await?, want);
        }
        client.send(b"Subject: half\r\nno end yet").await?;
        // Let the catcher read the first line before it is stopped.
        tokio::time::sleep(Duration::from_millis(100)).await;
        c.shutdown().await;
        let reply = client.reply().await?;
        assert!(reply[0].starts_with("421 4.3.2"), "{reply:?}");
        assert!(client.closed().await?);
        let records = store.list_oast_callbacks(10)?;
        assert_eq!(records.len(), 1);
        let conv = SmtpConversation::of(&records[0]).ok_or("no conversation")?;
        assert_eq!(conv.outcome, SmtpOutcome::Shutdown);
        assert_eq!(records[0].body_preview, "Subject: half\r\n");
        Ok(())
    }

    #[tokio::test]
    async fn a_reset_at_the_turn_cap_keeps_the_last_kept_turn() -> TestResult {
        let (_c, store) = catcher(SmtpLimits::default()).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        client.send(b"MAIL FROM:<a@x>\r\n").await?;
        client.send("NOOP\r\n".repeat(40).as_bytes()).await?;
        client.send(b"RSET\r\nQUIT\r\n").await?;
        for _ in 0..41 {
            client.code().await?;
        }
        assert_eq!(client.code().await?, "250", "RSET");
        assert_eq!(client.code().await?, "221");
        let records = store.list_oast_callbacks(10)?;
        assert_eq!(records.len(), 1);
        let conv = SmtpConversation::of(&records[0]).ok_or("no conversation")?;
        // Greeting, MAIL and its reply, then 2 turns per NOOP: the cap falls on a NOOP, so RSET
        // never entered this conversation and must not take a turn out of it.
        assert_eq!(conv.turns.len(), MAX_SMTP_TRANSCRIPT_TURNS);
        assert!(conv.turns_cut);
        assert_eq!(conv.turns.last(), Some(&SmtpTurn::Client("NOOP".into())));
        Ok(())
    }

    #[tokio::test]
    async fn oversize_data_is_cut_off_with_552_and_stored_bounded() -> TestResult {
        let limits = SmtpLimits {
            max_message_bytes: 100,
            ..SmtpLimits::default()
        };
        let (_c, store) = catcher(limits).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        client
            .send(b"HELO x\r\nMAIL FROM:<a@x> SIZE=500\r\n")
            .await?;
        assert_eq!(client.code().await?, "250");
        assert_eq!(
            client.code().await?,
            "552",
            "a declared SIZE over the limit"
        );
        client
            .send(b"MAIL FROM:<a@x>\r\nRCPT TO:<b@y>\r\nDATA\r\n")
            .await?;
        for want in ["250", "250", "354"] {
            assert_eq!(client.code().await?, want);
        }
        let line = format!("{}\r\n", "x".repeat(40));
        client.send(line.repeat(5).as_bytes()).await?;
        assert_eq!(client.code().await?, "552");
        assert!(client.closed().await?);
        let records = store.list_oast_callbacks(10)?;
        assert_eq!(records.len(), 1);
        let conv = SmtpConversation::of(&records[0]).ok_or("no conversation")?;
        assert_eq!(conv.outcome, SmtpOutcome::MessageTooLarge);
        assert!(
            records[0].body_preview.len() <= 100,
            "stored message stays within the limit"
        );
        assert!(conv.message_bytes > 100);
        Ok(())
    }

    #[tokio::test]
    async fn an_over_long_line_is_cut_off_with_500() -> TestResult {
        let limits = SmtpLimits {
            max_line_bytes: 64,
            ..SmtpLimits::default()
        };
        let (_c, store) = catcher(limits).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        client.send(b"MAIL FROM:<a@x>\r\n").await?;
        assert_eq!(client.code().await?, "250");
        // Far longer than the limit and with no line ending: never buffered whole.
        client.send(&[b'A'; 10_000]).await?;
        assert_eq!(client.code().await?, "500");
        assert!(client.closed().await?);
        let records = store.list_oast_callbacks(10)?;
        let conv = SmtpConversation::of(&records[0]).ok_or("no conversation")?;
        assert_eq!(conv.outcome, SmtpOutcome::LineTooLong);
        assert!(
            conv.turns.iter().all(|t| match t {
                SmtpTurn::Client(s) | SmtpTurn::Server(s) => s.len() <= 64,
                SmtpTurn::Message => true,
            }),
            "{conv:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn too_many_recipients_get_452_and_are_not_stored() -> TestResult {
        let limits = SmtpLimits {
            max_recipients: 2,
            ..SmtpLimits::default()
        };
        let (_c, store) = catcher(limits).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        client
            .send(b"MAIL FROM:<a@x>\r\nRCPT TO:<1@y>\r\nRCPT TO:<2@y>\r\nRCPT TO:<3@y>\r\nQUIT\r\n")
            .await?;
        for want in ["250", "250", "250", "452", "221"] {
            assert_eq!(client.code().await?, want);
        }
        let records = store.list_oast_callbacks(10)?;
        let conv = SmtpConversation::of(&records[0]).ok_or("no conversation")?;
        assert_eq!(conv.rcpt_to, ["1@y", "2@y"]);
        Ok(())
    }

    #[tokio::test]
    async fn the_stored_conversation_is_capped() -> TestResult {
        let (_c, store) = catcher(SmtpLimits::default()).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        client.send(b"MAIL FROM:<a@x>\r\nRCPT TO:<b@y>\r\n").await?;
        client.send("NOOP\r\n".repeat(100).as_bytes()).await?;
        client.send(b"QUIT\r\n").await?;
        for _ in 0..102 {
            client.code().await?;
        }
        assert_eq!(client.code().await?, "221");
        let records = store.list_oast_callbacks(10)?;
        let conv = SmtpConversation::of(&records[0]).ok_or("no conversation")?;
        assert_eq!(conv.turns.len(), MAX_SMTP_TRANSCRIPT_TURNS);
        assert!(conv.turns_cut);
        Ok(())
    }

    #[tokio::test]
    async fn an_idle_client_is_cut_off_with_421() -> TestResult {
        let limits = SmtpLimits {
            idle_timeout: Duration::from_millis(200),
            ..SmtpLimits::default()
        };
        let (_c, store) = catcher(limits).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        client.send(b"MAIL FROM:<a@x>\r\nRCPT TO:<b@y>\r\n").await?;
        client.code().await?;
        client.code().await?;
        let reply = client.reply().await?;
        assert!(reply[0].starts_with("421 4.4.2"), "{reply:?}");
        assert!(client.closed().await?);
        let records = store.list_oast_callbacks(10)?;
        let conv = SmtpConversation::of(&records[0]).ok_or("no conversation")?;
        assert_eq!(conv.outcome, SmtpOutcome::Idle);
        Ok(())
    }

    #[tokio::test]
    async fn the_session_limit_cuts_off_a_slow_client() -> TestResult {
        let limits = SmtpLimits {
            idle_timeout: Duration::from_secs(5),
            session_timeout: Duration::from_millis(300),
            ..SmtpLimits::default()
        };
        let (_c, _store) = catcher(limits).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        let reply = client.reply().await?;
        assert!(reply[0].contains("Session time limit"), "{reply:?}");
        assert!(client.closed().await?);
        Ok(())
    }

    #[tokio::test]
    async fn repeated_bad_commands_close_the_connection() -> TestResult {
        let (_c, store) = catcher(SmtpLimits::default()).await?;
        let mut client = Client::connect(_c.listen_addr).await?;
        client.code().await?;
        client
            .send(b"AUTH PLAIN x\r\nSTARTTLS\r\nRCPT TO:<a@b>\r\n")
            .await?;
        for want in ["502", "502", "503"] {
            assert_eq!(client.code().await?, want);
        }
        client.send("BOGUS\r\n".repeat(10).as_bytes()).await?;
        let mut last = String::new();
        while let Ok(code) = client.code().await {
            last = code;
        }
        assert_eq!(last, "421");
        assert!(
            store.list_oast_callbacks(10)?.is_empty(),
            "no transaction was opened"
        );
        Ok(())
    }

    #[tokio::test]
    async fn connections_past_the_limit_are_refused_with_421() -> TestResult {
        let limits = SmtpLimits {
            max_connections: 1,
            ..SmtpLimits::default()
        };
        let (_c, _store) = catcher(limits).await?;
        let mut first = Client::connect(_c.listen_addr).await?;
        assert_eq!(first.code().await?, "220");
        let mut second = Client::connect(_c.listen_addr).await?;
        assert_eq!(second.code().await?, "421");
        assert!(second.closed().await?);
        Ok(())
    }

    #[tokio::test]
    async fn stopping_closes_the_listener_and_open_conversations() -> TestResult {
        let (mut c, store) = catcher(SmtpLimits::default()).await?;
        let addr = c.listen_addr;
        let mut client = Client::connect(addr).await?;
        client.code().await?;
        client.send(b"MAIL FROM:<a@x>\r\nRCPT TO:<b@y>\r\n").await?;
        client.code().await?;
        client.code().await?;
        c.shutdown().await;
        let reply = client.reply().await?;
        assert!(reply[0].starts_with("421 4.3.2"), "{reply:?}");
        assert!(client.closed().await?);
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "the listener is closed"
        );
        let records = store.list_oast_callbacks(10)?;
        let conv = SmtpConversation::of(&records[0]).ok_or("no conversation")?;
        assert_eq!(conv.outcome, SmtpOutcome::Shutdown);
        Ok(())
    }

    #[tokio::test]
    async fn a_stopped_catchers_port_can_be_bound_at_once() -> TestResult {
        let (mut c, store) = catcher(SmtpLimits::default()).await?;
        let addr = c.listen_addr.to_string();
        c.shutdown().await;
        let limits = SmtpLimits::default();
        let again = start_smtp_catcher(&addr, false, limits, store, EventBus::new()).await?;
        assert_eq!(again.listen_addr.to_string(), addr);
        Ok(())
    }

    #[tokio::test]
    async fn non_loopback_bind_needs_explicit_opt_in() -> TestResult {
        let store = WorkspaceStore::open_in_memory()?;
        let refused = start_smtp_catcher(
            "0.0.0.0:0",
            false,
            SmtpLimits::default(),
            store.clone(),
            EventBus::new(),
        )
        .await
        .err()
        .ok_or("non-loopback bind accepted without opt-in")?;
        assert!(refused.contains("confirm network access"), "{refused}");
        let c = start_smtp_catcher(
            "0.0.0.0:0",
            true,
            SmtpLimits::default(),
            store,
            EventBus::new(),
        )
        .await?;
        assert!(!c.reachable_addr.ip().is_unspecified());
        assert_eq!(c.reachable_addr.port(), c.listen_addr.port());
        Ok(())
    }

    #[tokio::test]
    async fn a_test_mail_is_recorded() -> TestResult {
        let (c, store) = catcher(SmtpLimits::default()).await?;
        let id = generate_oast_identifier();
        let address = smtp_payload_address(&id, None, c.reachable_addr.ip());
        assert_eq!(address, format!("{id}@[127.0.0.1]"));
        c.test_mail_target().send(&address).await?;
        let records = store.list_oast_callbacks(10)?;
        assert_eq!(records.len(), 1);
        assert_eq!(
            attribute_oast_callback(&records[0], [id.as_str()]),
            Some(id.as_str())
        );
        assert!(c.test_mail_target().send("bad address").await.is_err());
        Ok(())
    }

    #[test]
    fn paths_and_payload_addresses() {
        assert_eq!(
            parse_path("FROM:<a@b> SIZE=10", "FROM:"),
            Some(("a@b", "SIZE=10"))
        );
        assert_eq!(parse_path("from: <>", "FROM:"), Some(("", "")));
        assert_eq!(parse_path("TO:c@d", "TO:"), Some(("c@d", "")));
        assert_eq!(parse_path("TO:<c d@e>", "TO:"), None);
        assert_eq!(parse_path("TO:<c@d", "TO:"), None);
        assert_eq!(parse_path("<c@d>", "TO:"), None);
        assert_eq!(
            smtp_payload_address("abc", Some("oast.test"), IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "abc@abc.oast.test"
        );
        assert_eq!(
            smtp_payload_address("abc", None, IpAddr::V6(Ipv6Addr::LOCALHOST)),
            "abc@[IPv6:::1]"
        );
    }
}
