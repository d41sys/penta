//! Global Stop: the one path that ends everything a process is doing ([`stop_all`]), or only what
//! can send ([`stop_sending`]), for when a signed scope no longer lets it.
//!
//! Work says it is running with [`begin`] (or [`run`]); the [`Work`] it gets is dropped when it
//! has ended, which is how [`stop_all`] knows what really stopped. Work learns that it is to
//! stop from its [`Ticket`], taken when it started or was queued: a stop made since then holds
//! for it, one made before does not, so starting work again needs no reset.
//!
//! Child processes are started as leaders of their own process group and watched with
//! [`watch_group`]: a stop sends the group `TERM`, then `KILL` after [`TERM_GRACE`]. A group is
//! signalled while its leader is unreaped, and once more as soon as its waiter has reaped it,
//! which ends what the command left in its group. A descendant that left the group (`setsid`)
//! is not ended; while it lives, the work it came from stays listed as running. One that was
//! already reparented when the stop came is not seen. On Windows the child and its descendants
//! are ended with `taskkill /T`.
//!
//! A process that ends on a signal ([`on_termination`]) calls [`end_children`] first.
//! `SIGKILL` and a crash run nothing here, so on Unix each watched group also has a [`Guard`]: a
//! small process outside this one that ends the group once this one is gone.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

/// How long a child has to leave after `TERM` before it is killed.
pub const TERM_GRACE: Duration = Duration::from_millis(500);
/// How long [`stop_all`] waits for work to end before it says what did not.
pub const STOP_WAIT: Duration = Duration::from_secs(5);

/// What a piece of running work is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WorkKind {
    Intruder,
    Scan,
    Crawl,
    Authz,
    Replay,
    Retest,
    Request,
    Agent,
    ModelRequest,
    AgentProcess,
    McpServer,
    Command,
    /// A sandboxed command whose sandbox has no network.
    OfflineCommand,
    Browser,
    Remote,
    Terminal,
    Workflow,
    Bench,
    Analysis,
    Script,
    CliCommand,
}

impl WorkKind {
    pub const ALL: [Self; 21] = [
        Self::Intruder,
        Self::Scan,
        Self::Crawl,
        Self::Authz,
        Self::Replay,
        Self::Retest,
        Self::Request,
        Self::Agent,
        Self::ModelRequest,
        Self::AgentProcess,
        Self::McpServer,
        Self::Command,
        Self::OfflineCommand,
        Self::Browser,
        Self::Remote,
        Self::Terminal,
        Self::Workflow,
        Self::Bench,
        Self::Analysis,
        Self::Script,
        Self::CliCommand,
    ];

    /// The words a stop report says it in.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Intruder => "Intruder attack",
            Self::Scan => "scan",
            Self::Crawl => "crawl or discovery",
            Self::Authz => "authorization check",
            Self::Replay => "replay",
            Self::Retest => "retest",
            Self::Request => "request",
            Self::Agent => "agent turn",
            Self::ModelRequest => "model request",
            Self::AgentProcess => "agent process",
            Self::McpServer => "MCP server",
            Self::Command => "sandboxed command",
            Self::OfflineCommand => "sandboxed command without a network",
            Self::Browser => "browser",
            Self::Remote => "SSH command",
            Self::Terminal => "terminal command",
            Self::Workflow => "workflow",
            Self::Bench => "bench run",
            Self::Analysis => "analysis",
            Self::Script => "script",
            Self::CliCommand => "penta command",
        }
    }

    /// Whether the work can reach a target. A model request goes to the model only; an agent
    /// turn it belongs to is work of its own.
    #[must_use]
    pub const fn sends(self) -> bool {
        !matches!(self, Self::ModelRequest | Self::OfflineCommand)
    }
}

/// What a stop is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    Everything,
    /// Only work that can reach a target ([`WorkKind::sends`]).
    Sending,
}

/// The stops made so far.
#[derive(Debug, Clone, Copy)]
struct Stops {
    everything: u64,
    /// Of either reach.
    any: u64,
    last: Reach,
}

impl Stops {
    /// How many of them were for work that `sends`, or does not.
    const fn told(self, sends: bool) -> u64 {
        if sends { self.any } else { self.everything }
    }
}

static EPOCH: LazyLock<watch::Sender<Stops>> = LazyLock::new(|| {
    watch::Sender::new(Stops {
        everything: 0,
        any: 0,
        last: Reach::Everything,
    })
});
static ENDED: LazyLock<Notify> = LazyLock::new(Notify::new);
static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    next: 0,
    work: BTreeMap::new(),
    hooks: BTreeMap::new(),
    groups: BTreeMap::new(),
});

/// What a hook does when a stop is made; it returns what it could not do.
type Hook = Arc<dyn Fn(Reach) -> Vec<String> + Send + Sync>;

struct Registry {
    next: u64,
    work: BTreeMap<u64, Entry>,
    /// With the narrowest stop each is called for.
    hooks: BTreeMap<u64, (Reach, Hook)>,
    /// The process groups being watched, by their work's id.
    groups: BTreeMap<u64, Weak<Group>>,
}

struct Entry {
    kind: WorkKind,
    flag: Option<Arc<AtomicBool>>,
}

fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// When a piece of work started, against the stops made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    at: u64,
    everything: u64,
    sends: bool,
}

impl Default for Ticket {
    fn default() -> Self {
        Self::now()
    }
}

impl Ticket {
    /// For work that sends; what does not has the ticket of its [`Work`].
    #[must_use]
    pub fn now() -> Self {
        Self::of(true)
    }

    /// For a switch that stays on, such as the live checks: only a stop of everything ends it.
    /// What it sends while it is on needs a ticket of its own.
    #[must_use]
    pub fn for_switch() -> Self {
        Self::of(false)
    }

    fn of(sends: bool) -> Self {
        let stops = *EPOCH.borrow();
        Self {
            at: stops.told(sends),
            everything: stops.everything,
            sends,
        }
    }

    /// Whether a stop was made since this ticket was taken.
    #[must_use]
    pub fn is_stopped(self) -> bool {
        EPOCH.borrow().told(self.sends) != self.at
    }

    /// What kind of stop was made since this ticket was taken: a stop of everything is a
    /// person's, one of what sends is the signed scope's. A person's counts when both were made.
    #[must_use]
    pub fn stopped_by(self) -> Option<Reach> {
        let stops = *EPOCH.borrow();
        if stops.everything != self.everything {
            Some(Reach::Everything)
        } else if stops.told(self.sends) != self.at {
            Some(Reach::Sending)
        } else {
            None
        }
    }

    /// Resolves once a stop is made after this ticket was taken.
    pub async fn stopped(self) {
        let mut epoch = EPOCH.subscribe();
        // The sender is a static, so it cannot close.
        let _ = epoch.wait_for(|now| now.told(self.sends) != self.at).await;
    }
}

/// Running work. Dropping it says the work has ended.
#[derive(Debug)]
pub struct Work {
    id: u64,
    ticket: Ticket,
}

/// Say that work of `kind` is running.
#[must_use]
pub fn begin(kind: WorkKind) -> Work {
    let mut reg = registry();
    // Read under the lock `stop_all` bumps the epoch under.
    let ticket = Ticket::of(kind.sends());
    reg.next += 1;
    let id = reg.next;
    reg.work.insert(id, Entry { kind, flag: None });
    Work { id, ticket }
}

impl Work {
    #[must_use]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.ticket.is_stopped()
    }

    pub async fn stopped(&self) {
        self.ticket.stopped().await;
    }

    /// What `future` gives, or [`Stopped`] as soon as a stop is made, which drops it.
    pub async fn unless_stopped<F: Future>(&self, future: F) -> Result<F::Output, Stopped> {
        tokio::select! {
            biased;
            () = self.stopped() => Err(Stopped),
            out = future => Ok(out),
        }
    }

    /// Set `flag`, the work's own cancel switch, when a stop is made.
    pub fn sets(&self, flag: Arc<AtomicBool>) {
        if self.is_stopped() {
            flag.store(true, Ordering::SeqCst);
        } else if let Some(entry) = registry().work.get_mut(&self.id) {
            entry.flag = Some(flag);
        }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let mut reg = registry();
        reg.work.remove(&self.id);
        reg.groups.remove(&self.id);
        drop(reg);
        ENDED.notify_waiters();
    }
}

/// What work ended by a stop answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stopped;

impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match EPOCH.borrow().last {
            Reach::Everything => "Stopped by Stop all.",
            Reach::Sending => "Stopped: the signed scope it ran under no longer holds.",
        })
    }
}

impl std::error::Error for Stopped {}

/// What a stop report can note besides work; a window says these in its own language.
pub const NOTE_UNSEEN: &str = "A step of the stop was not seen to finish.";
pub const NOTE_AUTHZ_OFF: &str = "Live authorization checks are off until you turn them on again.";
/// Followed by the error.
pub const NOTE_AUTHZ_UNSAVED: &str = "Live authorization checks could not be saved as off: ";
pub const NOTE_ENRICH_OFF: &str = "Enriching new hosts is off until you turn it on again.";
pub const NOTE_WINDOWS_TERMINALS: &str = "Terminal commands are not stopped on Windows.";

tokio::task_local! {
    /// Set inside work a stop drops whole: a request it sends is part of it, not work of its own.
    static WITHIN: ();
}

/// Run `future` as work of `kind`; a stop drops it, with every request and retry sleep in it.
/// The work counts from this call, not from the first poll: a stop made while it waits to be
/// run holds for it.
///
/// Children the future started are ended before it is dropped.
pub fn run<F: Future>(
    kind: WorkKind,
    future: F,
) -> impl Future<Output = Result<F::Output, Stopped>> {
    let part = kind == WorkKind::Request && WITHIN.try_with(|()| ()).is_ok();
    let work = (!part).then(|| begin(kind));
    // Boxed: these wrap one another round every send, and unboxed each layer holds the whole
    // future beneath it on the stack.
    let future = Box::pin(future);
    async move {
        let Some(work) = work else {
            return Ok(future.await);
        };
        let mut future = std::pin::pin!(WITHIN.scope((), future));
        tokio::select! {
            biased;
            () = work.stopped() => {
                // Not polled again: nothing more is sent, and a child it holds stays
                // unreaped while its group is ended.
                groups_ended().await;
                Err(Stopped)
            }
            out = &mut future => Ok(out),
        }
    }
}

/// Removes its hook when dropped.
#[derive(Debug)]
pub struct HookGuard(u64);

impl Drop for HookGuard {
    fn drop(&mut self) {
        registry().hooks.remove(&self.0);
    }
}

/// Call `hook` at every stop of everything, before running work is told. It does what a stop
/// means for state that is not a running task (a saved switch, a queue), must not block for
/// long, and returns what it could not do. The hooks run beside one another, in no order. Work a
/// hook begins is reported when it is held until its ticket says stopped.
#[must_use]
pub fn on_stop(hook: impl Fn() -> Vec<String> + Send + Sync + 'static) -> HookGuard {
    add_hook(Reach::Everything, Arc::new(move |_| hook()))
}

/// [`on_stop`], called at a stop of what sends too, and told which it is.
#[must_use]
pub fn on_any_stop(hook: impl Fn(Reach) -> Vec<String> + Send + Sync + 'static) -> HookGuard {
    add_hook(Reach::Sending, Arc::new(hook))
}

fn add_hook(from: Reach, hook: Hook) -> HookGuard {
    let mut reg = registry();
    reg.next += 1;
    let id = reg.next;
    reg.hooks.insert(id, (from, hook));
    HookGuard(id)
}

/// What a stop did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StopReport {
    /// Work that ended, by kind.
    pub stopped: BTreeMap<WorkKind, usize>,
    /// Work that had not ended when the wait ran out.
    pub running: BTreeMap<WorkKind, usize>,
    /// What else could not be done.
    pub notes: Vec<String>,
}

impl StopReport {
    /// `2 scans, 1 agent turn`.
    #[must_use]
    pub fn words(counts: &BTreeMap<WorkKind, usize>) -> Vec<String> {
        counts
            .iter()
            .map(|(kind, n)| format!("{n} {}", kind.words()))
            .collect()
    }
}

/// How long the hooks get before running work is told without waiting for them.
const HOOK_HEAD_START: Duration = Duration::from_millis(500);

/// Stop everything this process is doing and wait up to `wait` for it to end.
pub async fn stop_all(wait: Duration) -> StopReport {
    stop(Reach::Everything, wait).await
}

/// [`stop_all`] for the work that can reach a target. The rest goes on, and the switches a stop
/// of everything turns off stay as they are.
pub async fn stop_sending(wait: Duration) -> StopReport {
    stop(Reach::Sending, wait).await
}

async fn stop(reach: Reach, wait: Duration) -> StopReport {
    let deadline = Instant::now() + wait;
    let hooks: Vec<Hook> = registry()
        .hooks
        .values()
        .filter(|(from, _)| reach == Reach::Everything || *from == reach)
        .map(|(_, hook)| Arc::clone(hook))
        .collect();
    // A hook writes to disk, which may be busy: it goes first, but holds nothing back. Each has
    // a thread of its own, so work another one begins, such as ending a terminal's command, is
    // there to be listed below.
    let mut hooking = JoinSet::new();
    for hook in hooks {
        hooking.spawn_blocking(move || hook(reach));
    }
    let mut notes = Vec::new();
    let head_start = Instant::now() + HOOK_HEAD_START.min(wait);
    let mut all_seen = hooks_done(&mut hooking, head_start, &mut notes).await;
    // Whoever left a group is found while its parent is still there to lead to it.
    note_descendants();
    // What is running now. Its switches are set before its tickets say stopped, so whoever
    // sees a stopped ticket sees the switch too.
    let waited: Vec<(u64, WorkKind)> = {
        let reg = registry();
        let told = || {
            let work = reg.work.iter();
            work.filter(move |(_, e)| reach == Reach::Everything || e.kind.sends())
        };
        for flag in told().filter_map(|(_, e)| e.flag.as_ref()) {
            flag.store(true, Ordering::SeqCst);
        }
        EPOCH.send_modify(|stops| {
            stops.any += 1;
            stops.everything += u64::from(reach == Reach::Everything);
            stops.last = reach;
        });
        told().map(|(id, e)| (*id, e.kind)).collect()
    };
    until(deadline, || {
        let reg = registry();
        !waited.iter().any(|(id, _)| reg.work.contains_key(id))
    })
    .await;
    all_seen &= hooks_done(&mut hooking, deadline, &mut notes).await;
    if !all_seen || !hooking.is_empty() {
        notes.push(NOTE_UNSEEN.to_string());
    }
    // One that has not even started still has to run.
    hooking.detach_all();
    let mut report = StopReport {
        notes,
        ..StopReport::default()
    };
    let reg = registry();
    for (id, kind) in waited {
        let counts = if reg.work.contains_key(&id) {
            &mut report.running
        } else {
            &mut report.stopped
        };
        *counts.entry(kind).or_default() += 1;
    }
    report
}

/// Collect what the hooks return, up to `deadline`; `false` when one of them panicked.
async fn hooks_done(
    hooking: &mut JoinSet<Vec<String>>,
    deadline: Instant,
    notes: &mut Vec<String>,
) -> bool {
    let mut whole = true;
    while let Ok(Some(done)) = tokio::time::timeout_at(deadline, hooking.join_next()).await {
        match done {
            Ok(more) => notes.extend(more),
            Err(_) => whole = false,
        }
    }
    whole
}

/// Wait until `done`, checking each time some work ends, up to `deadline`.
async fn until(deadline: Instant, done: impl Fn() -> bool) {
    loop {
        let ended = ENDED.notified();
        tokio::pin!(ended);
        ended.as_mut().enable();
        if done() || tokio::time::timeout_at(deadline, ended).await.is_err() {
            return;
        }
    }
}

/// Wait until no process group is still being ended.
async fn groups_ended() {
    until(Instant::now() + STOP_WAIT, || {
        ENDING.load(Ordering::SeqCst) == 0
    })
    .await;
}

/// Groups between a stop and their leader's end.
static ENDING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn live_groups() -> Vec<Arc<Group>> {
    registry()
        .groups
        .values()
        .filter_map(Weak::upgrade)
        .collect()
}

/// Remember, for each watched group, the descendants of its leader.
fn note_descendants() {
    let groups = live_groups();
    if groups.is_empty() {
        return;
    }
    let parents = process_parents();
    for group in groups {
        let live = group.live();
        if *live && let Some(pid) = group.pid {
            *group
                .descendants
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = descendants(pid, &parents);
        }
    }
}

/// The processes a shell started together as the process group `group`: the parts of a pipeline,
/// without what those started. An editor is not taken for the network program it runs.
#[cfg(unix)]
#[must_use]
pub fn pipeline(group: u32) -> Vec<u32> {
    let listed = std::process::Command::new("ps")
        .args(["-A", "-o", "pgid=,ppid=,pid="])
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default();
    let members: Vec<(u32, u32)> = listed
        .lines()
        .filter_map(|line| {
            let mut ids = line.split_whitespace().map(str::parse::<u32>);
            let (of, parent, pid) = (ids.next()?.ok()?, ids.next()?.ok()?, ids.next()?.ok()?);
            (of == group).then_some((parent, pid))
        })
        .collect();
    if members.is_empty() {
        return vec![group];
    }
    members
        .iter()
        .filter(|(parent, _)| !members.iter().any(|(_, pid)| pid == parent))
        .map(|(_, pid)| *pid)
        .collect()
}

/// `(pid, parent)` of every process.
#[cfg(unix)]
fn process_parents() -> Vec<(u32, u32)> {
    let Ok(out) = std::process::Command::new("ps")
        .args(["-A", "-o", "pid=,ppid="])
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut ids = line.split_whitespace().map(str::parse);
            Some((ids.next()?.ok()?, ids.next()?.ok()?))
        })
        .collect()
}

/// `taskkill /T` walks the tree itself.
#[cfg(not(unix))]
fn process_parents() -> Vec<(u32, u32)> {
    Vec::new()
}

fn descendants(of: u32, parents: &[(u32, u32)]) -> Vec<u32> {
    let mut found = vec![of];
    let mut next = 0;
    while let Some(&parent) = found.get(next) {
        next += 1;
        for &(pid, ppid) in parents {
            if ppid == parent && !found.contains(&pid) {
                found.push(pid);
            }
        }
    }
    found.split_off(1)
}

#[cfg(unix)]
fn alive(pid: u32) -> bool {
    use rustix::process::{Pid, test_kill_process};
    i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .is_some_and(|pid| test_kill_process(pid).is_ok())
}

#[cfg(not(unix))]
fn alive(_pid: u32) -> bool {
    false
}

/// End every watched child group now, for a process that is about to exit: `TERM`, then `KILL`
/// after [`TERM_GRACE`]. No hook runs and no work is told.
pub fn end_children() {
    let groups = live_groups();
    if groups.is_empty() {
        return;
    }
    for group in &groups {
        group.signal(false);
    }
    std::thread::sleep(TERM_GRACE);
    for group in &groups {
        group.signal(true);
    }
}

/// Hand every request to end this process (Ctrl+C, `SIGTERM`, `SIGHUP`; on Windows Ctrl+C,
/// Ctrl+Break and a closing console) to `handle`, as its Unix signal number. It runs on a
/// thread of its own, so a request is heard while every other thread is busy. A signal that
/// was ignored when the process started (`nohup`, a script's background job) stays ignored.
///
/// # Errors
/// When the handlers cannot be installed.
pub fn on_termination(mut handle: impl FnMut(i32) + Send + 'static) -> std::io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    // Installed before returning, so no signal is missed while the thread starts.
    let mut signals = {
        let _inside = runtime.enter();
        Termination::listen()?
    };
    std::thread::Builder::new()
        .name("penta-signals".to_string())
        .spawn(move || {
            loop {
                let signal = runtime.block_on(signals.next());
                handle(signal);
            }
        })?;
    Ok(())
}

/// One signal listened for; `None` when the process started with it ignored.
#[cfg(unix)]
type Listened = Option<tokio::signal::unix::Signal>;

#[cfg(unix)]
struct Termination {
    interrupt: Listened,
    terminate: Listened,
    hangup: Listened,
}

/// Whether this process ignores the signal `name`. Reading that directly takes `unsafe`, but a
/// child inherits it: a shell that signals itself lives on only when the signal is ignored.
/// Must be asked before a handler is installed, which a child would not inherit.
#[cfg(unix)]
fn ignored(name: &str) -> bool {
    std::process::Command::new("/bin/sh")
        .args(["-c", &format!("kill -{name} $$")])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(unix)]
async fn received(signal: &mut Listened) {
    match signal {
        Some(signal) => {
            signal.recv().await;
        }
        None => std::future::pending().await,
    }
}

#[cfg(unix)]
impl Termination {
    fn listen() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        let listen = |name: &str, kind| (!ignored(name)).then(|| signal(kind)).transpose();
        Ok(Self {
            interrupt: listen("INT", SignalKind::interrupt())?,
            terminate: listen("TERM", SignalKind::terminate())?,
            hangup: listen("HUP", SignalKind::hangup())?,
        })
    }

    async fn next(&mut self) -> i32 {
        tokio::select! {
            () = received(&mut self.interrupt) => 2,
            () = received(&mut self.terminate) => 15,
            () = received(&mut self.hangup) => 1,
        }
    }
}

#[cfg(windows)]
struct Termination {
    interrupt: tokio::signal::windows::CtrlC,
    brk: tokio::signal::windows::CtrlBreak,
    close: tokio::signal::windows::CtrlClose,
}

#[cfg(windows)]
impl Termination {
    fn listen() -> std::io::Result<Self> {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
        Ok(Self {
            interrupt: ctrl_c()?,
            brk: ctrl_break()?,
            close: ctrl_close()?,
        })
    }

    async fn next(&mut self) -> i32 {
        tokio::select! {
            _ = self.interrupt.recv() => 2,
            _ = self.brk.recv() => 15,
            _ = self.close.recv() => 1,
        }
    }
}

/// Make `command`'s child the leader of its own process group, as [`watch_group`] needs.
pub fn own_group(command: &mut tokio::process::Command) {
    #[cfg(unix)]
    command.process_group(0);
    command.kill_on_drop(true);
}

/// What the guard process runs, with the group's id and a folder or nothing as its arguments. A
/// line on its input is its leave; the end of its input is the end of the process it was started
/// by. It then ends the group, waiting up to 5 seconds before `KILL`, and removes the folder.
#[cfg(unix)]
const GUARD_SCRIPT: &str = r#"trap '' HUP INT TERM
read -r _ && exit
kill -TERM "-$1"
for _ in 1 2 3 4 5; do
  kill -0 "-$1" || break
  sleep 1
done
kill -KILL "-$1"
[ -z "$2" ] || rm -rf -- "$2" || { sleep 1; rm -rf -- "$2"; }"#;

/// Ends a child's process group when this process goes away, however it goes: even `SIGKILL`
/// closes the pipe the guard process waits on. Dropping it tells the guard to leave the group
/// alone; [`Guard::end_group`] has it end the group now. Without `/bin/sh` (so on Windows) there
/// is no guard.
#[derive(Debug)]
pub struct Guard {
    #[cfg(unix)]
    line: Option<std::fs::File>,
}

/// Guard the group led by the child `pid`, and with it `folder`, which is removed once the group
/// has ended. Must run inside a Tokio runtime.
#[cfg(unix)]
#[must_use]
pub fn guard_group(pid: Option<u32>, folder: Option<&std::path::Path>) -> Guard {
    let line = pid.and_then(|pid| {
        let folder = folder.map(std::path::absolute).transpose().ok()?;
        let mut command = tokio::process::Command::new("/bin/sh");
        command
            .args(["-c", GUARD_SCRIPT, "penta-guard", &pid.to_string()])
            .arg(folder.unwrap_or_default())
            .env_clear()
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
            )
            .current_dir("/")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            // What a terminal sends this process's group must not reach it.
            .process_group(0);
        // Dropping the child does not end it; Tokio reaps it once it has left.
        let input = command.spawn().ok()?.stdin.take()?;
        Some(std::fs::File::from(input.into_owned_fd().ok()?))
    });
    Guard { line }
}

#[cfg(not(unix))]
#[must_use]
pub fn guard_group(_pid: Option<u32>, _folder: Option<&std::path::Path>) -> Guard {
    Guard {}
}

impl Guard {
    /// End what is left of the group, for a leader that has exited by itself. Does not wait.
    pub fn end_group(self) {
        #[cfg(unix)]
        {
            let mut guard = self;
            drop(guard.line.take());
        }
    }
}

#[cfg(unix)]
impl Drop for Guard {
    fn drop(&mut self) {
        use std::io::Write;
        if let Some(line) = &mut self.line {
            // Fails only when the guard is gone already.
            let _ = line.write_all(b"\n");
        }
    }
}

/// The watch on a child's process group; held by whoever waits for the child.
#[derive(Debug)]
pub struct GroupWatch {
    group: Arc<Group>,
    ticket: Ticket,
    watcher: Option<tokio::task::AbortHandle>,
    guard: Option<Guard>,
}

#[derive(Debug)]
struct Group {
    pid: Option<u32>,
    /// Whether the leader is still to be reaped, so its id is still its own.
    live: Mutex<bool>,
    /// The leader's descendants as of the last stop.
    descendants: Mutex<Vec<u32>>,
}

impl Group {
    fn live(&self) -> MutexGuard<'_, bool> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Signal the group while its leader is unreaped.
    fn signal(&self, kill: bool) -> bool {
        let live = self.live();
        match self.pid {
            Some(pid) if *live => signal_group(pid, kill),
            _ => true,
        }
    }

    fn escaped_alive(&self) -> bool {
        self.descendants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|pid| alive(*pid))
    }

    /// Kill what is left of the group and never signal it again.
    fn close(&self) {
        let mut live = self.live();
        if std::mem::replace(&mut *live, false)
            && let Some(pid) = self.pid
        {
            signal_group(pid, true);
        }
    }
}

/// Whether the group was signalled, or had nobody left to signal.
#[cfg(unix)]
fn signal_group(pid: u32, kill: bool) -> bool {
    use rustix::process::{Pid, Signal, kill_process_group};
    let signal = if kill { Signal::KILL } else { Signal::TERM };
    if let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
        // A group that is already gone is what was wanted.
        let _ = kill_process_group(pid, signal);
    }
    true
}

#[cfg(windows)]
fn signal_group(pid: u32, _kill: bool) -> bool {
    std::process::Command::new("taskkill")
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Whether the leader has exited. It is not reaped here.
#[cfg(unix)]
fn leader_exited(pid: u32) -> bool {
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
    let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
        return true;
    };
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    // An error says it is no child of this process any more.
    !matches!(waitid(WaitId::Pid(pid), options), Ok(None))
}

#[cfg(not(unix))]
fn leader_exited(_pid: u32) -> bool {
    true
}

/// Watch the group led by the child `pid` (from `Child::id`, so not yet reaped). The child must
/// have been started as its group's leader ([`own_group`]). Must run inside a Tokio runtime.
#[must_use]
pub fn watch_group(pid: Option<u32>, kind: WorkKind) -> GroupWatch {
    watch_group_and_folder(pid, kind, None)
}

/// [`watch_group`], with a `folder` only the child uses: it is removed when this process goes
/// away before [`GroupWatch::take_guard`]'s guard is dropped.
#[must_use]
pub fn watch_group_and_folder(
    pid: Option<u32>,
    kind: WorkKind,
    folder: Option<&std::path::Path>,
) -> GroupWatch {
    let guard = guard_group(pid, folder);
    let group = Arc::new(Group {
        pid,
        live: Mutex::new(pid.is_some()),
        descendants: Mutex::new(Vec::new()),
    });
    let work = begin(kind);
    let ticket = work.ticket();
    registry().groups.insert(work.id, Arc::downgrade(&group));
    let watched = Arc::clone(&group);
    let watcher = tokio::spawn(async move {
        work.stopped().await;
        let Some(pid) = watched.pid else { return };
        let ending = Ending::start();
        watched.signal(false);
        tokio::time::sleep(TERM_GRACE).await;
        if !watched.signal(true) {
            // Not ended, so never said to be: the work stays listed.
            drop(ending);
            return std::future::pending().await;
        }
        // Work stays listed until the leader is seen gone, or its waiter says so, and until
        // whoever left the group is gone too.
        while *watched.live() && !leader_exited(pid) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(ending);
        while watched.escaped_alive() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        drop(work);
    });
    GroupWatch {
        group,
        ticket,
        watcher: Some(watcher.abort_handle()),
        guard: Some(guard),
    }
}

/// Counts a group being ended, for [`groups_ended`].
struct Ending;

impl Ending {
    fn start() -> Self {
        ENDING.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for Ending {
    fn drop(&mut self) {
        ENDING.fetch_sub(1, Ordering::SeqCst);
        ENDED.notify_waiters();
    }
}

impl GroupWatch {
    /// Whether a stop was made while the child ran.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.ticket.is_stopped()
    }

    /// The guard, for whoever still has the folder to remove after [`Self::end`].
    pub const fn take_guard(&mut self) -> Option<Guard> {
        self.guard.take()
    }

    /// The leader has been reaped: kill what it left in its group, and stop watching.
    pub fn end(&mut self) {
        self.group.close();
        self.guard = None;
        // After a stop the watcher ends by itself, once nothing of the child is left.
        if let Some(watcher) = self.watcher.take()
            && !self.ticket.is_stopped()
        {
            watcher.abort();
        }
    }
}

impl Drop for GroupWatch {
    fn drop(&mut self) {
        self.end();
    }
}
