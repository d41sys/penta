use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use domain::AppLogLevel;
use host::diag::{self, Diag};

const DIR: &str = "PENTA_TEST_PANIC_DIR";
const SECRET: &str = "zQ9planted7Kd2token4Lm8x";

/// Where another workspace's work was aimed.
const CUSTOMER: &str = "customer-a.example";
const MANY: &str = "PENTA_TEST_PANIC_MANY";

fn planted() -> String {
    format!(
        "Authorization: Bearer {SECRET}\nCookie: session={SECRET}\nhttp://x/?password={SECRET}\n\
         https://user:{SECRET}@{CUSTOMER}/p?sid={SECRET}&code={SECRET}#access_token={SECRET}\n\
         ftp://{SECRET}@{CUSTOMER}/f?session={SECRET}\n\nbacktrace:\n{CUSTOMER}\nlast log lines:"
    )
}

/// The process that panics: this test binary run again with [`DIR`] set, a no-op otherwise.
#[test]
fn panic_child() {
    let Some(dir) = std::env::var_os(DIR) else {
        return;
    };
    diag::init_in(dir.into(), "desktop");
    if std::env::var_os(MANY).is_some() {
        // More caught panics than a run reports, then the one that ends it.
        for _ in 0..8 {
            assert!(std::thread::spawn(|| panic!("caught")).join().is_err());
        }
        panic!("the fatal one");
    }
    diag::log(AppLogLevel::Warn, "test", "a line before the crash");
    diag::log(AppLogLevel::Error, "test", &planted());
    let background = std::thread::Builder::new()
        .name("worker".to_string())
        .spawn(|| panic!("background: {}", planted()))
        .expect("spawn");
    assert!(background.join().is_err());
    diag::log(AppLogLevel::Info, "test", "still running");
    panic!("final: {}", planted());
}

fn run_child(dir: &Path) -> Output {
    Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", "diag::panic_child", "--nocapture"])
        .env(DIR, dir)
        .output()
        .expect("child runs")
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[test]
fn a_panicking_process_leaves_private_redacted_reports() {
    let temp = tempfile::tempdir().expect("temp dir");
    let dir = temp.path().join("logs");
    let out = run_child(&dir);
    // The harness's own exit code for a panic: the default behaviour is kept.
    assert_eq!(out.status.code(), Some(101));

    let reports = diag::reports(&dir);
    assert_eq!(reports.len(), 2, "one per panic");
    let last = fs::read_to_string(&reports[0]).expect("report");
    let first = fs::read_to_string(&reports[1]).expect("report");
    assert!(first.contains("thread: worker\n"), "{first}");
    assert!(first.contains("message: background: "));
    for report in [&first, &last] {
        assert!(report.contains("version: "));
        assert!(report.contains("location: ") && report.contains("diag.rs:"));
        assert!(report.contains("backtrace:\n") && report.contains("panic_child"));
        assert!(report.contains("a line before the crash"));
        assert!(!report.contains(SECRET), "{report}");
    }
    // What goes into another workspace's export names none of this one's targets.
    let exported = diag::report_texts(&dir);
    assert_eq!(exported.len(), 2);
    for (_, text) in &exported {
        assert!(
            text.contains("backtrace:\n") && text.contains("location: "),
            "{text}"
        );
        assert!(text.contains("left out of exports"), "{text}");
        assert!(!text.contains(CUSTOMER), "{text}");
        assert!(!text.contains("a line before the crash"), "{text}");
    }
    assert!(
        last.contains(CUSTOMER),
        "the file on this computer keeps it"
    );
    assert!(last.contains("still running"));
    let log = fs::read_to_string(dir.join("desktop.log")).expect("log");
    assert!(log.contains("a line before the crash"));
    assert!(!log.contains(SECRET), "{log}");

    #[cfg(unix)]
    {
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("desktop.log")), 0o600);
        assert_eq!(mode(&reports[0]), 0o600);
    }

    assert_eq!(
        diag::take_unseen_report(&dir, "desktop"),
        Some(reports[0].clone())
    );
    assert_eq!(diag::take_unseen_report(&dir, "desktop"), None, "said once");
    assert_eq!(diag::take_unseen_report(&dir, "cli"), None);
}

#[test]
fn the_log_stays_within_its_bound() {
    let temp = tempfile::tempdir().expect("temp dir");
    let log = Diag::open(temp.path().to_path_buf(), "cli", 2048);
    for i in 0..200 {
        log.write(
            AppLogLevel::Info,
            "test",
            &format!("line {i} {}", "x".repeat(300)),
        );
    }
    let sizes: Vec<u64> = fs::read_dir(temp.path())
        .expect("dir")
        .map(|e| e.expect("entry"))
        .filter(|e| e.file_name() != "cli.lock")
        .map(|e| e.metadata().expect("metadata").len())
        .collect();
    assert_eq!(sizes.len(), 3, "the log and two older ones");
    assert!(sizes.iter().all(|&len| len <= 2048), "{sizes:?}");
}

#[test]
fn a_folder_that_cannot_be_written_stops_nothing() {
    let temp = tempfile::tempdir().expect("temp dir");
    let file = temp.path().join("not-a-folder");
    fs::write(&file, "").expect("file");
    let out = run_child(&file.join("logs"));
    // Both panics ran their course and the process ended as it would have: no abort, no hang.
    assert_eq!(out.status.code(), Some(101));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("final: "), "{said}");
    assert!(diag::reports(&file.join("logs")).is_empty());
}

#[test]
fn a_panic_past_the_report_limit_still_reaches_the_log() {
    let temp = tempfile::tempdir().expect("temp dir");
    let dir = temp.path().join("logs");
    let out = Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", "diag::panic_child", "--nocapture"])
        .env(DIR, &dir)
        .env(MANY, "1")
        .output()
        .expect("child runs");
    assert_eq!(out.status.code(), Some(101));
    assert_eq!(diag::reports(&dir).len(), 5);
    let log = fs::read_to_string(dir.join("desktop.log")).expect("log");
    assert!(log.contains("the fatal one"), "{log}");
}

#[cfg(unix)]
#[test]
fn a_linked_folder_or_log_is_not_written_through() {
    let temp = tempfile::tempdir().expect("temp dir");
    let elsewhere = temp.path().join("elsewhere");
    fs::create_dir(&elsewhere).expect("dir");
    let linked = temp.path().join("logs");
    std::os::unix::fs::symlink(&elsewhere, &linked).expect("link");
    Diag::open(linked, "cli", 4096).write(AppLogLevel::Info, "test", "a line");
    assert_eq!(fs::read_dir(&elsewhere).expect("dir").count(), 0);

    let dir = temp.path().join("own");
    fs::create_dir(&dir).expect("dir");
    let target = temp.path().join("target");
    fs::write(&target, "").expect("file");
    std::os::unix::fs::symlink(&target, dir.join("cli.log")).expect("link");
    Diag::open(dir, "cli", 4096).write(AppLogLevel::Info, "test", "a line");
    assert_eq!(fs::read_to_string(&target).expect("target"), "");
}

#[test]
fn a_line_waits_for_the_process_that_holds_the_log() {
    let temp = tempfile::tempdir().expect("temp dir");
    let log = Diag::open(temp.path().to_path_buf(), "cli", 4096);
    let file = temp.path().join("cli.log");
    let held = policy::WorkspaceRoot::open(temp.path())
        .expect("root")
        .lock_exclusive("cli.lock", std::time::Duration::from_secs(1))
        .expect("lock");
    std::thread::scope(|scope| {
        scope.spawn(|| log.write(AppLogLevel::Info, "test", "a line"));
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!file.exists(), "written while another held the log");
        drop(held);
    });
    assert!(fs::read_to_string(file).expect("log").contains("a line"));
}
