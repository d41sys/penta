//! The task behind a callback listener, and how it is stopped.

use tokio::sync::oneshot;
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
