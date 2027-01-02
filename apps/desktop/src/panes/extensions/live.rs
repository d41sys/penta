//! The pane over a real workspace folder: an example plugin is installed and removed through
//! the buttons, and an update that asks for more shows what is new before anything is written.
//! Each workspace is a fresh folder of its own under the system temp directory, removed when
//! its test ends, never `~/.penta`.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use domain::init_workspace;
use weft::Runtime;
use weft::script::{Options, run};

use super::catalog::{available_rows, installed_rows};
use crate::App;

/// A workspace folder of its own, removed when the test ends (also when it fails).
struct Scratch(tempfile::TempDir);

impl std::ops::Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.0.path()
    }
}

fn workspace() -> Scratch {
    let dir = tempfile::tempdir().unwrap();
    init_workspace(&dir.path().join(".penta/workspace"), "lab", &[]).unwrap();
    Scratch(dir)
}

fn plugin_dir(folder: &Path, id: &str) -> PathBuf {
    folder.join(".penta/workspace/plugins").join(id)
}

fn until(rt: &mut Runtime<App>, what: &str, done: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        rt.run_proxied();
        if done(rt.state()) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn step(rt: &mut Runtime<App>, shots: &Path, source: &str) {
    let mut opts = Options::new("extensions-live", shots);
    opts.pictures = false;
    if let Err(e) = run(rt, source, &opts) {
        panic!("{e}\nin:\n{source}");
    }
}

/// The app on the Extensions pane of `folder`, with its registry and plugins read.
fn open(folder: &Path) -> (Runtime<App>, PathBuf) {
    let shots = folder.join("shots");
    std::fs::create_dir_all(&shots).unwrap();
    let mut rt = Runtime::new(
        App::new(folder, true),
        crate::view,
        (1512.0, 949.0),
        1.0,
        false,
    );
    crate::setup(&mut rt, true);
    step(
        &mut rt,
        &shots,
        "size 1512 949\nkey k cmd\ntick 100\nsettle\ntype Extensions\ntick 100\nkey Enter\ntick 200\nsettle",
    );
    until(&mut rt, "the registry and plugins", |a| {
        !a.extensions.catalog.registry.is_empty()
            && matches!(a.extensions.plugins.list, super::plugins::Load::Ready(_))
    });
    (rt, shots)
}

fn ids_available(rt: &Runtime<App>) -> Vec<String> {
    available_rows(&rt.state().extensions)
        .iter()
        .map(|a| a.plugin.id.clone())
        .collect()
}

fn names_installed(rt: &Runtime<App>) -> Vec<String> {
    installed_rows(&rt.state().extensions)
        .into_iter()
        .map(|r| r.name)
        .collect()
}

/// Choose `id` in Available, press Install and, when `confirm`, confirm; then wait for it.
fn install(rt: &mut Runtime<App>, shots: &Path, id: &str) {
    step(
        rt,
        shots,
        &format!(
            "press extensions-subtab:1\ntick 100\nsettle\n\
             press extensions-available-row-{id}\ntick 100\nsettle\n\
             press extensions-detail-install\ntick 100\nsettle\n\
             expect extensions-install-primary w > 0"
        ),
    );
    step(
        rt,
        shots,
        "press extensions-install-primary\ntick 100\nsettle",
    );
    let id = id.to_string();
    until(rt, "the install", |a| {
        a.extensions.plugins.find(&id).is_some() && a.extensions.plugins.work.is_empty()
    });
}

#[test]
fn an_example_plugin_installs_after_confirming_and_removes_after_confirming() {
    let folder = workspace();
    let (mut rt, shots) = open(&folder);
    let dir = plugin_dir(&folder, "nmap");
    assert!(!dir.exists());
    assert!(ids_available(&rt).contains(&"nmap".to_string()));
    assert!(!names_installed(&rt).contains(&"nmap".to_string()));

    // Install asks first: nothing is written until the dialog is confirmed.
    step(
        &mut rt,
        &shots,
        "press extensions-subtab:1\ntick 100\nsettle\n\
         press extensions-available-row-nmap\ntick 100\nsettle\n\
         press extensions-detail-install\ntick 100\nsettle\n\
         expect extensions-install-primary w > 0\n\
         expect extensions-install-permissions-0 w > 0",
    );
    assert!(rt.state().extensions.plugins.install_dialog().is_some());
    thread::sleep(Duration::from_millis(200));
    rt.run_proxied();
    assert!(!dir.exists(), "installed before it was confirmed");
    step(
        &mut rt,
        &shots,
        "press extensions-install-dismiss\ntick 100\nsettle\n\
         expect-missing extensions-install-primary",
    );
    assert!(!rt.state().extensions.plugins.has_dialog());
    assert!(!dir.exists(), "dismissing the dialog installed it");
    assert!(ids_available(&rt).contains(&"nmap".to_string()));

    // Confirming installs: the row leaves Available for Installed and its files appear.
    install(&mut rt, &shots, "nmap");
    assert!(dir.join("plugin.yaml").is_file());
    assert!(!ids_available(&rt).contains(&"nmap".to_string()));
    assert!(names_installed(&rt).contains(&"nmap".to_string()));
    step(
        &mut rt,
        &shots,
        "press extensions-subtab:0\ntick 100\nsettle\n\
         expect extensions-installed-row-plugin-nmap w > 0\n\
         expect extensions-detail-remove w > 0",
    );

    // Remove asks first too.
    step(
        &mut rt,
        &shots,
        "press extensions-detail-remove\ntick 100\nsettle\n\
         expect extensions-remove-primary w > 0",
    );
    thread::sleep(Duration::from_millis(200));
    rt.run_proxied();
    assert!(
        dir.join("plugin.yaml").is_file(),
        "removed before confirming"
    );
    step(
        &mut rt,
        &shots,
        "press extensions-remove-dismiss\ntick 100\nsettle\n\
         expect-missing extensions-remove-primary",
    );
    assert!(dir.join("plugin.yaml").is_file());
    step(
        &mut rt,
        &shots,
        "press extensions-detail-remove\ntick 100\nsettle\n\
         press extensions-remove-primary\ntick 100\nsettle",
    );
    until(&mut rt, "the removal", |a| {
        a.extensions.plugins.find("nmap").is_none() && a.extensions.plugins.work.is_empty()
    });
    assert!(!dir.exists(), "its folder is still there");
    assert!(ids_available(&rt).contains(&"nmap".to_string()));
    assert!(!names_installed(&rt).contains(&"nmap".to_string()));
}

#[test]
fn an_update_that_asks_for_more_lists_the_new_permissions_in_its_confirmation() {
    let folder = workspace();
    let (mut rt, shots) = open(&folder);
    install(&mut rt, &shots, "nmap");

    // The installed copy is an older release that asked for no network and no files.
    let manifest = plugin_dir(&folder, "nmap").join("plugin.yaml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    let older = text
        .replace("version: 7.95.0", "version: 1.0.0")
        .replace("network: proxy_required", "network: none")
        .replace("filesystem: workspace_ro", "filesystem: none");
    assert_ne!(older, text);
    std::fs::write(&manifest, older).unwrap();
    step(
        &mut rt,
        &shots,
        "press extensions-refresh\ntick 100\nsettle",
    );
    until(&mut rt, "the older version", |a| {
        a.extensions
            .plugins
            .find("nmap")
            .is_some_and(|p| p.manifest.version == "1.0.0")
    });

    step(
        &mut rt,
        &shots,
        "press extensions-subtab:0\ntick 100\nsettle\n\
         press extensions-installed-row-plugin-nmap\ntick 100\nsettle\n\
         press extensions-detail-update\ntick 100\nsettle\n\
         expect extensions-install-primary w > 0\n\
         expect extensions-install-more w > 0",
    );
    let st = &rt.state().extensions.plugins;
    let (id, all, added) = st.install_dialog().expect("the update dialog is open");
    let new_lines: Vec<usize> = (0..all.len())
        .filter(|i| added.contains(&all[*i]))
        .collect();
    let (id, all, added) = (id.to_string(), all.to_vec(), added.to_vec());
    // Each new line is on screen, tagged; a line it already had is not.
    let marked: String = new_lines
        .iter()
        .map(|i| format!("expect extensions-install-permissions-new-{i} w > 0\n"))
        .collect();
    let plain: String = (0..all.len())
        .filter(|i| !new_lines.contains(i))
        .map(|i| format!("expect extensions-install-permissions-{i} w > 0\n"))
        .collect();
    step(&mut rt, &shots, &format!("{marked}{plain}settle"));
    assert_eq!(id, "nmap");
    assert!(!added.is_empty());
    assert!(
        added.len() < all.len(),
        "lines it already had are not marked new"
    );
    assert!(
        added.iter().all(|p| all.contains(p)),
        "every new line is also in the list"
    );
    assert!(
        added.iter().any(|p| p.words().contains("Penta proxy")),
        "the network line is new: {added:?}"
    );
    // Dismissing leaves the old version in place.
    step(
        &mut rt,
        &shots,
        "press extensions-install-dismiss\ntick 100\nsettle",
    );
    let text = std::fs::read_to_string(&manifest).unwrap();
    assert!(text.contains("version: 1.0.0"));
}

#[test]
fn a_failed_install_stays_on_its_row_with_a_way_to_try_again() {
    let folder = workspace();
    // plugins/nmap is a symlink: the installer refuses to write through it.
    let plugins = folder.join(".penta/workspace/plugins");
    std::fs::create_dir_all(&plugins).unwrap();
    let elsewhere = folder.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, plugins.join("nmap")).unwrap();
    let (mut rt, shots) = open(&folder);

    step(
        &mut rt,
        &shots,
        "press extensions-subtab:1\ntick 100\nsettle\n\
         press extensions-available-row-nmap\ntick 100\nsettle\n\
         press extensions-detail-install\ntick 100\nsettle\n\
         press extensions-install-primary\ntick 100\nsettle",
    );
    until(&mut rt, "the failure", |a| {
        a.extensions.plugins.failed.contains_key("nmap") && a.extensions.plugins.work.is_empty()
    });
    step(
        &mut rt,
        &shots,
        "settle\nexpect extensions-detail-error w > 0\nexpect extensions-detail-error-retry w > 0\n\
         expect extensions-available-row-nmap w > 0",
    );
    assert!(
        ids_available(&rt).contains(&"nmap".to_string()),
        "a failed install does not move the row"
    );
    assert_eq!(
        std::fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "nothing was written through the symlink"
    );
}

/// An installed plugin written straight into `plugins/<id>` (with its skill folder when
/// `skill`), as an earlier install leaves it; returns the skill folder's path.
fn place(folder: &Path, id: &str, skill: bool) -> PathBuf {
    let dir = plugin_dir(folder, id);
    std::fs::create_dir_all(&dir).unwrap();
    let skill_block = if skill {
        "  skill:\n    dir: \".\"\n    entry: SKILL.md\n"
    } else {
        ""
    };
    std::fs::write(
        dir.join("plugin.yaml"),
        format!(
            "apiVersion: penta/v1\nid: {id}\nname: {id}\nversion: 1.0.0\nsummary: A plugin the test wrote.\n\
             license: MIT\nrisk: passive\nruntime:\n  tier: 3\n  network: none\n  filesystem: none\n\
             {skill_block}  host:\n    command: [\"true\"]\n    cwd: run\nactions: []\n"
        ),
    )
    .unwrap();
    let skills = folder.join(".penta/workspace/skills").join(id);
    if skill {
        std::fs::write(dir.join("SKILL.md"), "# Skill\n").unwrap();
        std::fs::create_dir_all(&skills).unwrap();
        std::fs::write(skills.join("SKILL.md"), "# Skill\n").unwrap();
    }
    skills
}

#[test]
fn a_check_turns_off_and_on_with_its_switch() {
    let folder = workspace();
    let (mut rt, shots) = open(&folder);
    step(
        &mut rt,
        &shots,
        "press extensions-subtab:3\ntick 300\nsettle\npress extensions-tpl-save\ntick 300\nsettle",
    );
    until(&mut rt, "the saved check", |a| {
        !a.extensions.templates.is_empty()
    });
    let (id, name, before) = {
        let t = &rt.state().extensions.templates[0];
        (t.id.clone(), t.name.clone(), t.enabled)
    };
    let word = |rt: &Runtime<App>| {
        installed_rows(&rt.state().extensions)
            .into_iter()
            .find(|r| r.name == name)
            .map(|r| r.state.words)
            .unwrap()
    };
    assert_eq!(word(&rt), if before { "On" } else { "Off" });
    for expect in [!before, before] {
        step(
            &mut rt,
            &shots,
            &format!(
                "press extensions-subtab:0\ntick 100\nsettle\n\
                 press extensions-installed-row-check-{id}\ntick 100\nsettle\n\
                 expect extensions-installed-enabled-switch w > 0\n\
                 press extensions-installed-enabled-switch\ntick 100\nsettle"
            ),
        );
        until(&mut rt, "the switch to be stored", |a| {
            a.extensions
                .templates
                .iter()
                .any(|t| t.id == id && t.enabled == expect)
        });
        assert_eq!(word(&rt), if expect { "On" } else { "Off" });
    }
}

#[test]
fn a_removal_that_leaves_the_skill_folder_keeps_its_failure_until_a_retry_finishes_it() {
    let folder = workspace();
    let skill = place(&folder, "skilly", true);
    let (mut rt, shots) = open(&folder);
    assert!(names_installed(&rt).contains(&"skilly".to_string()));

    // The skill folder becomes a symlink: removing it is refused, the plugin folder is not.
    let elsewhere = folder.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("keep.txt"), "x").unwrap();
    std::fs::remove_dir_all(&skill).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &skill).unwrap();
    step(
        &mut rt,
        &shots,
        "press extensions-subtab:0\ntick 100\nsettle\n\
         press extensions-installed-row-plugin-skilly\ntick 100\nsettle\n\
         press extensions-detail-remove\ntick 100\nsettle\n\
         press extensions-remove-primary\ntick 100\nsettle",
    );
    until(&mut rt, "the failed removal", |a| {
        a.extensions.plugins.failed.contains_key("skilly")
            && a.extensions.plugins.work.is_empty()
            && a.extensions.plugins.find("skilly").is_none()
    });
    assert!(
        !plugin_dir(&folder, "skilly").exists(),
        "the plugin folder is gone"
    );
    assert!(
        elsewhere.join("keep.txt").is_file(),
        "nothing was removed through the symlink"
    );
    step(
        &mut rt,
        &shots,
        "settle\nexpect extensions-installed-row-plugin-skilly w > 0\n\
         expect extensions-detail-error-retry w > 0",
    );

    // Once the obstacle is gone, trying again removes what is left.
    std::fs::remove_file(&skill).unwrap();
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(skill.join("SKILL.md"), "# x").unwrap();
    step(
        &mut rt,
        &shots,
        "press extensions-detail-error-retry\ntick 100\nsettle\n\
         expect extensions-remove-primary w > 0\n\
         press extensions-remove-primary\ntick 100\nsettle",
    );
    until(&mut rt, "the retry", |a| {
        a.extensions.plugins.failed.is_empty() && a.extensions.plugins.work.is_empty()
    });
    assert!(!skill.exists(), "the skill folder is removed");
    assert!(!names_installed(&rt).iter().any(|n| n == "skilly"));
}

#[test]
fn an_update_is_refused_while_a_run_of_the_plugin_is_going() {
    let folder = workspace();
    let (mut rt, shots) = open(&folder);
    install(&mut rt, &shots, "nmap");
    let manifest = plugin_dir(&folder, "nmap").join("plugin.yaml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, text.replace("version: 7.95.0", "version: 1.0.0")).unwrap();
    step(
        &mut rt,
        &shots,
        "press extensions-refresh\ntick 100\nsettle",
    );
    until(&mut rt, "the older version", |a| {
        a.extensions
            .plugins
            .find("nmap")
            .is_some_and(|p| p.manifest.version == "1.0.0")
    });
    step(
        &mut rt,
        &shots,
        "press extensions-subtab:0\ntick 100\nsettle\n\
         press extensions-installed-row-plugin-nmap\ntick 100\nsettle\n\
         press extensions-detail-update\ntick 100\nsettle\n\
         expect extensions-install-primary w > 0\n\
         expect-missing extensions-install-running",
    );

    // A run starts while the dialog is open: the dialog says so and Update cannot be pressed.
    rt.update(|app, _| {
        app.extensions
            .plugins
            .jobs
            .push(super::plugins::running_job_of("nmap"));
    });
    step(
        &mut rt,
        &shots,
        "tick 100\nsettle\nexpect extensions-install-running w > 0",
    );
    // Even confirmed some other way, the update is refused and nothing is written.
    rt.update(|app, _| super::plugins::confirm_install(app));
    let failure = rt
        .state()
        .extensions
        .plugins
        .failed
        .get("nmap")
        .map(|f| f.message.clone());
    assert!(
        failure.is_some_and(|m| m.contains("still going")),
        "no refusal recorded"
    );
    assert!(
        std::fs::read_to_string(&manifest)
            .unwrap()
            .contains("version: 1.0.0")
    );
    assert!(rt.state().extensions.plugins.work.is_empty());
}

#[test]
fn no_run_starts_for_a_plugin_whose_install_update_or_removal_is_going() {
    let folder = workspace();
    let (mut rt, shots) = open(&folder);
    install(&mut rt, &shots, "nmap");
    rt.update(|app, _| {
        app.extensions
            .plugins
            .work
            .insert("nmap".to_string(), super::plugins::Work::Updating);
        super::plugins::request_run(app, "nmap");
    });
    assert!(
        rt.state().extensions.plugins.busy.is_none(),
        "a run was planned during the update"
    );
    rt.update(|app, _| {
        app.extensions.plugins.work.remove("nmap");
        super::plugins::request_run(app, "nmap");
    });
    assert!(
        rt.state().extensions.plugins.busy.is_some(),
        "without the busy flag the run is planned"
    );
}

/// A plugin that prints three lines, with `parser` to read them, installed as `id`.
fn place_parsed(folder: &Path, id: &str, parser: &str) {
    let dir = plugin_dir(folder, id);
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = include_str!("../../../tests/fixtures/port-report/plugin.yaml")
        .replace("id: port-report", &format!("id: {id}"));
    std::fs::write(dir.join("plugin.yaml"), manifest).unwrap();
    std::fs::write(dir.join("GUIDE.md"), "# Guide\n").unwrap();
    std::fs::write(dir.join("parser.luau"), parser).unwrap();
}

/// Run the one action of the installed plugin `id` through its buttons and wait for its end.
fn run_report(rt: &mut Runtime<App>, shots: &Path, id: &str) {
    step(
        rt,
        shots,
        &format!(
            "press extensions-subtab:0\ntick 100\nsettle\n\
             press extensions-installed-row-plugin-{id}\ntick 100\nsettle\n\
             press extensions-plugin-run\ntick 100\nsettle"
        ),
    );
    until(rt, "the question", |a| a.extensions.plugins.has_dialog());
    step(
        rt,
        shots,
        "settle\npress extensions-approve-primary\ntick 100\nsettle",
    );
    until(rt, "the run", |a| {
        let jobs = &a.extensions.plugins.jobs;
        jobs.first()
            .is_some_and(|j| j.plugin_id == id && j.ended_ms.is_some())
    });
}

#[test]
fn a_run_approved_after_the_signed_scope_stopped_holding_does_not_start() {
    use super::plugins::JobStatus;

    let folder = workspace();
    place_parsed(&folder, "ports", "function parse(output) return nil end");
    let file = plugin_dir(&folder, "ports").join("plugin.yaml");
    let online = std::fs::read_to_string(&file)
        .unwrap()
        .replace("network: none", "network: direct");
    std::fs::write(&file, online).unwrap();
    let (mut rt, shots) = open(&folder);
    rt.update(|app, _| super::plugins::request_run(app, "ports"));
    until(&mut rt, "the question", |a| {
        a.extensions.plugins.has_dialog()
    });
    let host = rt.state().host.clone().unwrap();
    host.runtime().block_on(async {
        let mut scope = host.scope.lock().await;
        *scope = scope
            .clone()
            .with_signed_scope(&folder, Err::<Option<String>, _>("its data is gone"));
    });
    step(
        &mut rt,
        &shots,
        "tick 100\nsettle\npress extensions-approve-primary\ntick 100\nsettle",
    );
    until(&mut rt, "the end of the run", |a| {
        let jobs = &a.extensions.plugins.jobs;
        jobs.first().is_some_and(|j| j.ended_ms.is_some())
    });
    let job = &rt.state().extensions.plugins.jobs[0];
    assert!(
        matches!(&job.status, JobStatus::Failed(why) if why.contains("its data is gone")),
        "{:?}",
        job.status
    );
}

#[test]
fn a_run_shows_what_the_plugins_parser_returned_and_a_parser_that_never_ends_is_stopped() {
    use super::plugins::{JobStatus, RunResult};

    let folder = workspace();
    place_parsed(
        &folder,
        "ports",
        include_str!("../../../tests/fixtures/port-report/parser.luau"),
    );
    place_parsed(
        &folder,
        "endless",
        "function parse(output) while true do end end",
    );
    let (mut rt, shots) = open(&folder);

    run_report(&mut rt, &shots, "ports");
    let job = &rt.state().extensions.plugins.jobs[0];
    assert_eq!(job.status, JobStatus::Exited(0));
    let Some(RunResult::View(view)) = &job.result else {
        panic!("no view: {:?}", job.result);
    };
    assert_eq!(
        view.props["rows"],
        serde_json::json!([
            ["80", "open", "http"],
            ["443", "open", "https"],
            ["8443", "closed", "https-alt"]
        ])
    );
    step(
        &mut rt,
        &shots,
        "settle\nexpect extensions-run-result w > 0\nexpect-missing extensions-run-log\n\
         press extensions-run-shown:1\ntick 100\nsettle\nexpect extensions-run-log w > 0",
    );

    // The run itself counts; only its result is missing, and the output is there to read.
    run_report(&mut rt, &shots, "endless");
    let job = &rt.state().extensions.plugins.jobs[0];
    assert_eq!(job.status, JobStatus::Exited(0));
    assert!(
        matches!(&job.result, Some(RunResult::Failed(why)) if why.contains("budget")),
        "{:?}",
        job.result
    );
    step(
        &mut rt,
        &shots,
        "settle\nexpect extensions-run-parser w > 0\nexpect extensions-run-log w > 0",
    );
}
