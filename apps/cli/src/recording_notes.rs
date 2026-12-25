//! Telling the person on stderr that the proxy's traffic is not being written down.

use std::time::Duration;

use domain::{RecordingNotice, RecordingWatch, WorkspaceStore};

/// Says on stderr when recording starts to fail, when it works again and when the disk runs
/// low, until the returned task is aborted.
pub fn watch(store: WorkspaceStore) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut watch = RecordingWatch::default();
        let mut reported = (0, 0);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let status = store.recording_status();
            for notice in watch.observe(&status, store.low_disk_space()) {
                match notice {
                    RecordingNotice::Failing(why) => eprintln!(
                        "WARNING: traffic is not being recorded: {why}. The proxy does not send \
                         what it cannot record; recording resumes by itself."
                    ),
                    RecordingNotice::Resumed => {
                        eprintln!("Recording resumed. So far {}.", status.losses());
                    }
                    RecordingNotice::LowSpace(free) => eprintln!(
                        "WARNING: the disk has {} MiB left. When it runs out, traffic cannot be \
                         recorded.",
                        free >> 20
                    ),
                }
            }
            // The count, while it grows.
            let count = (status.lost + status.lost_bodies, status.refused);
            if status.fault.is_some() && count != reported {
                reported = count;
                eprintln!("So far {}.", status.losses());
            }
        }
    })
}

/// What a run that lost anything says as it ends.
pub fn summarize(store: &WorkspaceStore) {
    let status = store.recording_status();
    if status.lost + status.lost_bodies + status.refused > 0 {
        eprintln!("This run: {}.", status.losses());
    }
}
