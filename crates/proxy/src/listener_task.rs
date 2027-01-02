//! The task behind a listener, how it is stopped, and how what it let through ends with it.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

/// A listener's task. It owns the socket, so the port is free once the task has ended.
/// Dropping this only tells the task to end.
#[derive(Debug)]
pub(crate) struct ListenerTask {
    /// The task ends when this is gone.
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl ListenerTask {
    /// `task` must end, and close its socket, when the receiver of `stop` resolves.
    pub(crate) fn new(stop: oneshot::Sender<()>, task: JoinHandle<()>) -> Self {
        Self {
            stop: Some(stop),
            task: Some(task),
        }
    }

    /// Stop listening and wait until the socket is closed, so its port can be bound again.
    pub(crate) async fn stop(&mut self) {
        self.stop = None;
        if let Some(task) = &mut self.task {
            let _ = task.await;
            self.task = None;
        }
    }
}

/// Why what was open ended, once its proxy stopped.
pub(crate) const STOPPED: &str = "the proxy was stopped";
/// How long a stop waits for the open relays to say so.
const RELAYS_WAIT: Duration = Duration::from_secs(1);

/// What the connections of a proxy follow to end with it.
#[derive(Debug, Clone)]
pub(crate) struct Stopped {
    /// Closed once the proxy has stopped.
    running: watch::Receiver<()>,
    /// Every open relay holds a receiver.
    relays: Arc<watch::Sender<()>>,
}

impl Stopped {
    /// With the sender that stops the proxy when it is dropped.
    pub(crate) fn new() -> (watch::Sender<()>, Self) {
        let (stop, running) = watch::channel(());
        let relays = Arc::new(watch::Sender::new(()));
        (stop, Self { running, relays })
    }

    pub(crate) fn is_now(&self) -> bool {
        self.running.has_changed().is_err()
    }

    pub(crate) async fn wait(&self) {
        let mut running = self.running.clone();
        while running.changed().await.is_ok() {}
    }

    /// Count an open relay for as long as the result lives.
    pub(crate) fn relay(&self) -> watch::Receiver<()> {
        self.relays.subscribe()
    }

    /// Wait until the relays have ended, [`RELAYS_WAIT`] at most.
    pub(crate) async fn relays_ended(&self) {
        let _ = tokio::time::timeout(RELAYS_WAIT, self.relays.closed()).await;
    }
}
