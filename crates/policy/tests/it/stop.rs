//! Global Stop ends running work, its child process groups, and nothing started afterwards.

use std::error::Error;
use std::path::Path;
use std::time::Duration;

use crate::alone::alone;
use policy::stop::{self, WorkKind};
use policy::{SandboxError, SandboxProfile, run_sandboxed_command};

type Outcome = Result<(), Box<dyn Error>>;

fn alive(pid: i32) -> bool {
    rustix::process::Pid::from_raw(pid)
        .is_some_and(|pid| rustix::process::test_kill_process(pid).is_ok())
}

async fn pid_from(file: &Path) -> Result<i32, Box<dyn Error>> {
    for _ in 0..400 {
        if let Ok(text) = std::fs::read_to_string(file)
            && text.ends_with('\n')
        {
            return Ok(text.trim().parse()?);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err("the child wrote no pid".into())
}

async fn gone(pid: i32) -> bool {
    for _ in 0..400 {
        if !alive(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test]
async fn a_stop_ends_waiting_work_and_leaves_later_work_alone() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    let waiting = tokio::spawn(stop::run(
        WorkKind::Replay,
        tokio::time::sleep(Duration::from_secs(600)),
    ));
    // Queued and not yet run when the stop is made: it must not run afterwards.
    let queued = tokio::spawn(stop::run(WorkKind::Replay, async { "sent" }));

    let report = stop::stop_all(Duration::from_secs(5)).await;

    assert_eq!(
        report.stopped.get(&WorkKind::Replay),
        Some(&2),
        "{report:?}"
    );
    assert!(report.running.is_empty(), "{report:?}");
    assert_eq!(waiting.await?, Err(stop::Stopped));
    assert_eq!(queued.await?, Err(stop::Stopped));
    assert_eq!(stop::run(WorkKind::Replay, async { 1 }).await, Ok(1));
    Ok(())
}

#[tokio::test]
async fn a_stop_says_what_did_not_end_in_time() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    let stubborn = stop::begin(WorkKind::Analysis);

    let report = stop::stop_all(Duration::from_millis(100)).await;

    assert_eq!(
        report.running.get(&WorkKind::Analysis),
        Some(&1),
        "{report:?}"
    );
    assert!(
        !report.stopped.contains_key(&WorkKind::Analysis),
        "{report:?}"
    );
    drop(stubborn);
    Ok(())
}

#[tokio::test]
async fn a_stop_ends_a_child_and_its_descendants_even_when_they_ignore_term() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let pid_file = dir.path().join("grandchild.pid");
    let mut profile = SandboxProfile::for_workspace(dir.path().to_path_buf(), None);
    profile.use_os_sandbox = false;
    profile.timeout_secs = 600;
    let script = format!(
        "trap '' TERM; sleep 600 & echo $! > '{}'; wait",
        pid_file.display()
    );
    let run = tokio::spawn(async move {
        run_sandboxed_command("/bin/sh", &["-c".to_string(), script], &profile).await
    });
    let grandchild = pid_from(&pid_file).await?;

    let report = stop::stop_all(Duration::from_secs(5)).await;

    assert_eq!(
        report.stopped.get(&WorkKind::Command),
        Some(&1),
        "{report:?}"
    );
    assert!(gone(grandchild).await, "the grandchild outlived the stop");
    assert!(matches!(run.await?, Err(SandboxError::Stopped(_))));
    Ok(())
}

#[tokio::test]
async fn a_stop_of_what_sends_leaves_the_rest_and_the_switches_alone() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    let switch = stop::on_stop(|| vec!["switched off".to_string()]);
    let model = stop::begin(WorkKind::ModelRequest);
    let started = stop::Ticket::now();
    assert_eq!(started.stopped_by(), None);
    let waiting = tokio::spawn(stop::run(
        WorkKind::Scan,
        tokio::time::sleep(Duration::from_secs(600)),
    ));

    let report = stop::stop_sending(Duration::from_secs(5)).await;

    assert_eq!(started.stopped_by(), Some(stop::Reach::Sending));
    assert_eq!(stop::Ticket::now().stopped_by(), None);

    assert_eq!(report.stopped.get(&WorkKind::Scan), Some(&1), "{report:?}");
    assert!(report.running.is_empty(), "{report:?}");
    assert!(report.notes.is_empty(), "{report:?}");
    assert!(matches!(waiting.await, Ok(Err(stop::Stopped))));
    assert!(!model.is_stopped());
    drop(model);
    drop(switch);
    Ok(())
}

#[tokio::test]
async fn a_hook_that_hangs_does_not_hold_the_stop_past_its_limit() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let hook = stop::on_stop(move || {
        if let Ok(held) = held.lock() {
            let _ = held.recv_timeout(Duration::from_secs(20));
        }
        Vec::new()
    });
    let waiting = tokio::spawn(stop::run(
        WorkKind::Replay,
        tokio::time::sleep(Duration::from_secs(600)),
    ));
    let asked = std::time::Instant::now();

    let report = stop::stop_all(Duration::from_secs(1)).await;

    // The hook holds on for twenty.
    assert!(asked.elapsed() < Duration::from_secs(15), "{report:?}");
    assert_eq!(
        report.stopped.get(&WorkKind::Replay),
        Some(&1),
        "{report:?}"
    );
    assert_eq!(report.notes.len(), 1, "{report:?}");
    assert!(matches!(waiting.await, Ok(Err(stop::Stopped))));
    drop(release);
    drop(hook);
    Ok(())
}

#[tokio::test]
async fn a_slow_hook_does_not_hide_the_work_another_one_begins() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    // As a switch saved to a busy disk, registered before a terminal is opened.
    let slow = stop::on_stop(|| {
        std::thread::sleep(Duration::from_millis(1500));
        vec!["saved".to_string()]
    });
    let terminal = stop::on_stop(|| {
        let ending = stop::begin(WorkKind::Terminal);
        std::thread::spawn(move || {
            for _ in 0..250 {
                if ending.is_stopped() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(ending);
        });
        vec!["ended".to_string()]
    });

    let mut report = stop::stop_all(Duration::from_secs(10)).await;

    assert_eq!(
        report.stopped.get(&WorkKind::Terminal),
        Some(&1),
        "{report:?}"
    );
    report.notes.sort();
    assert_eq!(report.notes, ["ended", "saved"]);
    drop((slow, terminal));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_descendant_that_left_the_group_is_not_said_to_have_stopped() -> Outcome {
    if !alone()? {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let pid_file = dir.path().join("escaped.pid");
    let mut profile = SandboxProfile::for_workspace(dir.path().to_path_buf(), None);
    profile.use_os_sandbox = false;
    profile.timeout_secs = 600;
    let script = format!(
        "perl -e 'use POSIX; setsid(); open F, \">\", $ARGV[0]; print F \"$$\\n\"; close F; sleep 600' '{}' >/dev/null 2>&1 & wait",
        pid_file.display()
    );
    let run = tokio::spawn(async move {
        run_sandboxed_command("/bin/sh", &["-c".to_string(), script], &profile).await
    });
    let escaped = pid_from(&pid_file).await?;

    let report = stop::stop_all(Duration::from_secs(2)).await;
    let lived = alive(escaped);
    if let Some(pid) = rustix::process::Pid::from_raw(escaped) {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
    }

    assert!(lived, "the test needs a descendant outside the group");
    assert_eq!(
        report.running.get(&WorkKind::Command),
        Some(&1),
        "{report:?}"
    );
    assert!(
        !report.stopped.contains_key(&WorkKind::Command),
        "{report:?}"
    );
    assert!(matches!(run.await?, Err(SandboxError::Stopped(_))));
    Ok(())
}

/// Run by the test below as a process of its own: a sandboxed command, ended as the CLI and
/// the desktop end their children when a signal ends them.
#[cfg(unix)]
#[tokio::test]
#[ignore = "started by a_process_a_signal_ends_takes_its_children_with_it"]
async fn signal_test_child() -> Outcome {
    let dir = std::path::PathBuf::from(std::env::var("PENTA_SIGNAL_TEST_DIR")?);
    stop::on_termination(|signal| {
        stop::end_children();
        std::process::exit(128 + signal);
    })?;
    let mut profile = SandboxProfile::for_workspace(dir.clone(), None);
    profile.use_os_sandbox = false;
    profile.timeout_secs = 600;
    let script = format!(
        "sleep 600 & echo $! > '{}'; wait",
        dir.join("grandchild.pid").display()
    );
    run_sandboxed_command("/bin/sh", &["-c".to_string(), script], &profile).await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_process_a_signal_ends_takes_its_children_with_it() -> Outcome {
    for name in ["TERM", "HUP", "INT", "KILL"] {
        let dir = tempfile::tempdir()?;
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "stop::signal_test_child", "--ignored"])
            .env("PENTA_SIGNAL_TEST_DIR", dir.path())
            .stdout(std::process::Stdio::null())
            .spawn()?;
        let grandchild = pid_from(&dir.path().join("grandchild.pid")).await?;
        let sent = std::process::Command::new("kill")
            .args([format!("-{name}"), child.id().to_string()])
            .status()?;
        assert!(sent.success());

        assert!(gone(grandchild).await, "{name} left the grandchild running");
        // `KILL` cannot be heard; the others end the process by its own exit.
        assert_eq!(child.wait()?.code().is_none(), name == "KILL", "{name}");
    }
    Ok(())
}

/// As `nohup` starts it: the child keeps the hang-up ignored, and still ends on `TERM`.
#[cfg(unix)]
#[tokio::test]
async fn a_signal_ignored_at_the_start_stays_ignored() -> Outcome {
    let dir = tempfile::tempdir()?;
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", "trap '' HUP; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe()?)
        .args(["--exact", "stop::signal_test_child", "--ignored"])
        .env("PENTA_SIGNAL_TEST_DIR", dir.path())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let grandchild = pid_from(&dir.path().join("grandchild.pid")).await?;
    let kill = |name: &str| {
        std::process::Command::new("kill")
            .args([name, &child.id().to_string()])
            .status()
    };

    assert!(kill("-HUP")?.success());
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(alive(grandchild), "the hang-up ended the child's work");

    assert!(kill("-TERM")?.success());
    assert!(gone(grandchild).await, "TERM left the grandchild running");
    assert!(child.wait()?.code().is_some(), "TERM killed the process");
    Ok(())
}
