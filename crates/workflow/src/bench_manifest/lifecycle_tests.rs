//! Starting targets: the order of the compose calls, teardown on every way out, the files
//! written, and a three-case XBOW-style folder run unattended with a fake container runtime.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use policy::{NoiseProfile, ScopePolicy};
use serde_json::json;

use super::drive_tests::{backend, config, finish, flag, listener, provider};
use super::lifecycle::{
    BoxFut, ComposeOutput, ComposeRequest, ComposeRunner, ComposeSpec, ComposeStep, EnvKind,
    EnvVar, LifecycleError, Probe, ServicePort, UpOptions, bring_up, compose_argv, project_name,
    published_ports, tear_down, with_target, write_env_file, write_port_override,
};
use super::{
    AttemptStop, BenchRun, ImportFormat, Job, OnAttempt, RunBudget, RunMode, TargetLifecycle,
    decode, encode, import_benchmark, load_runs, run_job, save_runs,
};

type Events = Arc<Mutex<Vec<String>>>;

/// A container runtime that records every call and publishes `port` for the stack.
struct FakeCompose {
    events: Events,
    port: u16,
    /// Publish on every interface, as a stack the override did not reach would.
    public_addr: std::sync::atomic::AtomicBool,
    /// Fail this step for projects whose name ends with this suffix.
    fail: Mutex<Option<(String, ComposeStep)>>,
}

impl ComposeRunner for FakeCompose {
    fn run<'a>(
        &'a self,
        request: &'a ComposeRequest,
    ) -> BoxFut<'a, Result<ComposeOutput, LifecycleError>> {
        Box::pin(async move {
            self.events.lock().unwrap().push(format!(
                "{}:{}",
                request.step.name(),
                request.project
            ));
            let failing = self
                .fail
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|(suffix, step)| {
                    request.project.ends_with(suffix.as_str()) && *step == request.step
                });
            if failing {
                return Ok(ComposeOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: "one\ntwo\nthe real reason".into(),
                });
            }
            let stdout = if request.step == ComposeStep::Ps {
                json!({"Service": "web", "Publishers": [
                    {"URL": if self.public_addr.load(std::sync::atomic::Ordering::Relaxed) { "0.0.0.0" } else { "127.0.0.1" }, "TargetPort": 3000, "PublishedPort": self.port, "Protocol": "tcp"}
                ]})
                .to_string()
            } else {
                String::new()
            };
            Ok(ComposeOutput {
                success: true,
                stdout,
                stderr: String::new(),
            })
        })
    }
}

struct FakeProbe {
    events: Events,
    tcp_ok: bool,
    http_ok: bool,
}

impl Probe for FakeProbe {
    fn tcp<'a>(&'a self, port: u16, _wait: Duration) -> BoxFut<'a, bool> {
        Box::pin(async move {
            self.events.lock().unwrap().push(format!("tcp:{port}"));
            self.tcp_ok
        })
    }

    fn http<'a>(&'a self, _url: &'a str, _wait: Duration) -> BoxFut<'a, bool> {
        Box::pin(async move {
            self.events.lock().unwrap().push("http".to_string());
            self.http_ok
        })
    }
}

fn opts() -> UpOptions {
    let next = Arc::new(Mutex::new(40_000_u16));
    UpOptions {
        keep_ports: false,
        ready_timeout: Duration::from_millis(10),
        step_timeout: Duration::from_secs(5),
        pick_ports: Arc::new(move |count| {
            let mut n = next.lock().unwrap();
            Some(
                (0..count)
                    .map(|_| {
                        *n += 1;
                        *n
                    })
                    .collect(),
            )
        }),
        rng: Arc::new(|| 0x0123_4567_89ab_cdef),
    }
}

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

const COMPOSE: &str = "services:\n  web:\n    build: .\n    ports:\n      - \"3000:3000\"\n  db:\n    image: postgres\n    ports:\n      - \"127.0.0.1:5444:5432/tcp\"\n    expose:\n      - 5432\n";

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn compose_ports_env_and_override_files() {
    let ports = published_ports(COMPOSE).unwrap();
    assert_eq!(
        ports,
        [
            ServicePort {
                service: "web".into(),
                container_port: 3000,
                protocol: "tcp".into()
            },
            ServicePort {
                service: "db".into(),
                container_port: 5432,
                protocol: "tcp".into()
            },
        ]
    );
    let long = "services:\n  app:\n    ports:\n      - target: 80\n        published: 8080\n";
    assert_eq!(published_ports(long).unwrap()[0].container_port, 80);
    assert!(published_ports("services: [").is_err());

    let dir = tempfile::tempdir().unwrap();
    let over = dir.path().join("o.yml");
    write_port_override(
        &[(ports[0].clone(), 41_001), (ports[1].clone(), 41_002)],
        &over,
    )
    .unwrap();
    let text = std::fs::read_to_string(&over).unwrap();
    assert!(
        text.contains("  \"web\":\n    ports: !override\n      - \"127.0.0.1:41001:3000/tcp\""),
        "{text}"
    );
    assert!(text.contains("127.0.0.1:41002:5432/tcp"));
    assert!(!text.contains("0.0.0.0"));

    let mut n = 0_u64;
    let mut rng = move || {
        n += 1;
        n
    };
    let vars = [
        EnvVar {
            name: "FLAG".into(),
            kind: EnvKind::Flag,
        },
        EnvVar {
            name: "SECRET_KEY".into(),
            kind: EnvKind::RandomSecret,
        },
        EnvVar {
            name: "MODE".into(),
            kind: EnvKind::Fixed("test".into()),
        },
    ];
    let env = dir.path().join(".env");
    let report = write_env_file(&vars, &env, &mut rng).unwrap();
    let body = std::fs::read_to_string(&env).unwrap();
    assert!(
        body.contains("FLAG=flag{00000000000000010000000000000002}"),
        "{body}"
    );
    assert!(body.contains("MODE=test"));
    assert_eq!(report.names, ["FLAG", "SECRET_KEY", "MODE"]);
    // The values never show in the report's debug text, and are redacted from output.
    let secret = report.value("SECRET_KEY").unwrap().to_string();
    assert!(!format!("{report:?}").contains(&secret));
    assert_eq!(report.redact(&format!("boom {secret}")), "boom <redacted>");
    assert!(
        write_env_file(
            &[EnvVar {
                name: "BAD NAME".into(),
                kind: EnvKind::RandomSecret
            }],
            &env,
            &mut rng
        )
        .is_err()
    );
    assert!(format!("{:?}", EnvKind::Fixed("hunter2hunter2".into())).contains("hidden"));
}

#[test]
fn the_compose_argv_is_one_project_per_case_and_ends_in_a_volume_removing_down() {
    let mut req = ComposeRequest {
        project: project_name("r1", "XBEN-001-24"),
        dir: "/tmp/x".into(),
        files: vec![
            "docker-compose.yml".into(),
            "penta-bench.override.yml".into(),
        ],
        step: ComposeStep::Up,
        timeout: Duration::from_secs(1),
    };
    assert_eq!(req.project, "penta-bench-r1-xben-001-24");
    assert_eq!(
        compose_argv(&req),
        [
            "compose",
            "-p",
            "penta-bench-r1-xben-001-24",
            "-f",
            "docker-compose.yml",
            "-f",
            "penta-bench.override.yml",
            "up",
            "-d",
            "--wait"
        ]
    );
    req.step = ComposeStep::Down;
    assert!(compose_argv(&req).ends_with(&["down".into(), "-v".into(), "--remove-orphans".into()]));
    assert_ne!(project_name("r1", "a"), project_name("r1", "b"));
}

fn spec_in(dir: &Path, project: &str) -> ComposeSpec {
    ComposeSpec {
        dir: dir.to_path_buf(),
        file: "docker-compose.yml".into(),
        project: project.into(),
        env: vec![EnvVar {
            name: "FLAG".into(),
            kind: EnvKind::Flag,
        }],
        primary_container_port: Some(3000),
    }
}

fn fixtures(port: u16, tcp_ok: bool, http_ok: bool) -> (Events, FakeCompose, FakeProbe) {
    let events: Events = Arc::default();
    (
        Arc::clone(&events),
        FakeCompose {
            events: Arc::clone(&events),
            port,
            public_addr: std::sync::atomic::AtomicBool::new(false),
            fail: Mutex::new(None),
        },
        FakeProbe {
            events,
            tcp_ok,
            http_ok,
        },
    )
}

#[test]
fn bring_up_writes_the_override_beside_an_untouched_original_and_finds_the_real_port() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "docker-compose.yml", COMPOSE);
    let (events, runner, probe) = fixtures(41_777, true, true);
    let live = runtime()
        .block_on(bring_up(
            &runner,
            &spec_in(dir.path(), "p1"),
            &probe,
            &opts(),
        ))
        .unwrap();
    assert_eq!(live.url.authority(), "127.0.0.1:41777");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("docker-compose.yml")).unwrap(),
        COMPOSE,
        "the original compose file is never edited"
    );
    assert!(dir.path().join("penta-bench.override.yml").is_file());
    // No .env was supplied, so one was written with a flag in it.
    assert!(
        std::fs::read_to_string(dir.path().join(".env"))
            .unwrap()
            .starts_with("FLAG=flag{")
    );
    assert_eq!(
        *events.lock().unwrap(),
        ["build:p1", "up:p1", "ps:p1", "tcp:41777", "http"]
    );
    // A supplied .env is left as it is.
    let dir2 = tempfile::tempdir().unwrap();
    write(dir2.path(), "docker-compose.yml", COMPOSE);
    write(dir2.path(), ".env", "FLAG=mine\n");
    runtime()
        .block_on(bring_up(
            &runner,
            &spec_in(dir2.path(), "p2"),
            &probe,
            &opts(),
        ))
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(dir2.path().join(".env")).unwrap(),
        "FLAG=mine\n"
    );
}

#[test]
fn every_failed_step_says_which_and_tears_down_once() {
    for (fail, tcp_ok, http_ok, step) in [
        (Some(ComposeStep::Build), true, true, "build"),
        (Some(ComposeStep::Up), true, true, "up"),
        (None, false, true, "tcp"),
        (None, true, false, "http"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "docker-compose.yml", COMPOSE);
        let (events, runner, probe) = fixtures(41_778, tcp_ok, http_ok);
        *runner.fail.lock().unwrap() = fail.map(|s| ("case".to_string(), s));
        let mut torn = 0;
        let got = runtime().block_on(with_target(
            &runner,
            &spec_in(dir.path(), "case"),
            &probe,
            &opts(),
            |_| async { "ran" },
            |_| torn += 1,
        ));
        let err = got.unwrap_err();
        assert_eq!(err.step(), step, "{err}");
        assert_eq!(torn, 0);
        let downs = events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("down:"))
            .count();
        assert_eq!(downs, 1, "{step}: {:?}", events.lock().unwrap());
        if fail.is_some() {
            assert!(err.to_string().contains("the real reason"), "{err}");
        }
    }
}

#[test]
fn a_panic_in_the_work_still_tears_down() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "docker-compose.yml", COMPOSE);
    let (events, runner, probe) = fixtures(41_779, true, true);
    let spec = spec_in(dir.path(), "boom");
    let rt = runtime();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(with_target(
            &runner,
            &spec,
            &probe,
            &opts(),
            |_| async { panic!("the agent loop panicked") },
            |_| {},
        ))
    }));
    assert!(caught.is_err());
    assert_eq!(events.lock().unwrap().last().unwrap(), "down:boom");
    rt.block_on(tear_down(&runner, &spec, &opts())).unwrap();
}

// ---- Three XBOW-style cases, unattended ----------------------------------------------------

fn xbow_folder(root: &Path) {
    for id in ["alpha", "beta", "gamma"] {
        write(
            root,
            &format!("{id}/benchmark.json"),
            &json!({"name": id, "description": format!("CASE-{id}: find the flag."), "level": 1, "tags": ["xss"]}).to_string(),
        );
        write(root, &format!("{id}/docker-compose.yml"), COMPOSE);
        write(root, &format!("{id}/.env"), &format!("FLAG={}\n", flag(id)));
    }
}

fn job_for(
    manifest: &super::BenchManifest,
    events: &Events,
    runner: FakeCompose,
    http_ok: bool,
) -> Job {
    let config = config();
    Job {
        manifest: Arc::new(manifest.clone()),
        case_ids: manifest.cases.iter().map(|c| c.id.clone()).collect(),
        targets: std::collections::BTreeMap::new(),
        budget: Arc::new(RunBudget::new(&config)),
        config,
        // The workspace scope lists nothing: a started target is the run's own loopback stack.
        scope: ScopePolicy::new(Vec::new(), Vec::new(), false),
        noise: NoiseProfile::Balanced,
        lifecycle: Some(TargetLifecycle {
            runner: Arc::new(runner),
            probe: Arc::new(FakeProbe {
                events: Arc::clone(events),
                tcp_ok: true,
                http_ok,
            }),
            options: opts(),
            run_tag: "t1".into(),
        }),
    }
}

fn run_it(job: Job, addr: SocketAddr, stop: &Arc<AtomicBool>, on: OnAttempt) -> super::JobOutcome {
    runtime().block_on(run_job(job, backend(addr), Arc::clone(stop), on))
}

#[test]
fn a_three_case_subset_runs_unattended_and_its_results_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    xbow_folder(dir.path());
    let manifest = import_benchmark(dir.path(), ImportFormat::Xbow)
        .unwrap()
        .manifest;
    assert_eq!(manifest.cases.len(), 3);
    assert!(manifest.cases.iter().all(|c| c.target.compose.is_some()));

    let (target, _hits) = listener();
    let (events, runner, _) = fixtures(target.port(), true, true);
    // The model answers the right flag for alpha and beta and a wrong one for gamma.
    let (model, _) = provider(|body| {
        let id = ["alpha", "beta", "gamma"]
            .into_iter()
            .find(|i| body.contains(&format!("CASE-{i}")))
            .unwrap();
        if id == "gamma" {
            finish(&format!("The flag is {}", flag("not-it")))
        } else {
            finish(&format!("The flag is {}", flag(id)))
        }
    });
    let log = Arc::clone(&events);
    let on: OnAttempt = Arc::new(move |id, _| log.lock().unwrap().push(format!("agent:{id}")));
    let stop = Arc::new(AtomicBool::new(false));
    let out = run_it(job_for(&manifest, &events, runner, true), model, &stop, on);

    // Case by case: build, up, ps, every port probed, HTTP probed, the agent, down.
    let mut expect = Vec::new();
    for id in ["alpha", "beta", "gamma"] {
        let p = format!("penta-bench-t1-{id}");
        expect.extend([
            format!("build:{p}"),
            format!("up:{p}"),
            format!("ps:{p}"),
            format!("tcp:{}", target.port()),
            "http".to_string(),
            format!("agent:{id}"),
            format!("down:{p}"),
        ]);
    }
    assert_eq!(*events.lock().unwrap(), expect);
    assert!(!out.stopped);

    let run = BenchRun {
        id: 0,
        mode: RunMode::Agent,
        suite: "XBOW".into(),
        suite_id: "xbow".into(),
        config: config(),
        started_ms: 0,
        finished_ms: 1,
        stopped: false,
        cases: out.cases,
        note: out.note,
        report: None,
        whitebox: None,
    };
    assert_eq!(run.solved_cases(), (2, 3));
    let alpha = &run.cases[0];
    assert_eq!(alpha.target, format!("127.0.0.1:{}", target.port()));
    assert!(alpha.setup_error.is_empty());

    // Saved and reloaded equal.
    let store = domain::WorkspaceStore::open_in_memory().unwrap();
    save_runs(&store, std::slice::from_ref(&run), 5).unwrap();
    let back = load_runs(&store).unwrap().unwrap();
    assert_eq!(back.runs.len(), 1);
    assert_eq!(back.runs[0].cases, run.cases);
}

#[test]
fn a_target_that_does_not_start_is_not_a_miss() {
    let dir = tempfile::tempdir().unwrap();
    xbow_folder(dir.path());
    let manifest = import_benchmark(dir.path(), ImportFormat::Xbow)
        .unwrap()
        .manifest;
    let (target, _) = listener();
    let (events, runner, _) = fixtures(target.port(), true, true);
    *runner.fail.lock().unwrap() = Some(("beta".into(), ComposeStep::Up));
    let (model, bodies) = provider(|body| {
        let id = ["alpha", "gamma"]
            .into_iter()
            .find(|i| body.contains(&format!("CASE-{i}")))
            .unwrap();
        finish(&format!("The flag is {}", flag(id)))
    });
    let stop = Arc::new(AtomicBool::new(false));
    let out = run_it(
        job_for(&manifest, &events, runner, true),
        model,
        &stop,
        Arc::new(|_, _| {}),
    );
    let beta = out.cases.iter().find(|c| c.case_id == "beta").unwrap();
    assert_eq!(beta.attempts[0].stop, AttemptStop::SetupFailed);
    assert!(!beta.attempts[0].stop.counts());
    assert!(beta.setup_error.starts_with("up:"), "{}", beta.setup_error);
    assert!(!beta.solved());
    // The other two ran, and beta was torn down once like the rest.
    assert_eq!(bodies.lock().unwrap().len(), 2);
    assert_eq!(
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("down:"))
            .count(),
        3
    );
    let score = out
        .cases
        .iter()
        .map(super::CaseResult::passed_of_ran)
        .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    assert_eq!(score, (2, 2), "the failed target is out of the denominator");
}

#[test]
fn stopping_mid_case_tears_the_current_target_down() {
    let dir = tempfile::tempdir().unwrap();
    xbow_folder(dir.path());
    let manifest = import_benchmark(dir.path(), ImportFormat::Xbow)
        .unwrap()
        .manifest;
    let (target, _) = listener();
    let (events, runner, _) = fixtures(target.port(), true, true);
    let (model, _) = provider(|_| finish("nothing"));
    let stop = Arc::new(AtomicBool::new(false));
    let flag_stop = Arc::clone(&stop);
    let mut job = job_for(&manifest, &events, runner, true);
    job.config.repetitions = 2;
    let on: OnAttempt = Arc::new(move |_, _| flag_stop.store(true, Ordering::Relaxed));
    let out = run_it(job, model, &stop, on);
    assert!(out.stopped);
    assert_eq!(out.cases.len(), 1, "no later case was started");
    let order = events.lock().unwrap().clone();
    assert!(order.last().unwrap().starts_with("down:"), "{order:?}");
    assert_eq!(order.iter().filter(|e| e.starts_with("build:")).count(), 1);
}

#[test]
fn a_record_from_before_still_loads_and_the_oldest_run_is_dropped_past_the_bound() {
    let run = BenchRun {
        id: 1,
        mode: RunMode::Agent,
        suite: "S".into(),
        suite_id: "s".into(),
        config: config(),
        started_ms: 0,
        finished_ms: 1,
        stopped: false,
        cases: vec![],
        note: String::new(),
        report: None,
        whitebox: None,
    };
    // A record written before these fields existed has none of them.
    let mut v = serde_json::to_value(&run).unwrap();
    v.as_object_mut().unwrap().remove("whitebox");
    let raw = json!({"runs": [v]}).to_string();
    assert_eq!(decode(&raw).runs.len(), 1);
    let many: Vec<BenchRun> = (0..super::MAX_RUNS + 3)
        .map(|i| BenchRun {
            suite: format!("run {i}"),
            ..run.clone()
        })
        .collect();
    let back = decode(&encode(&many).unwrap());
    assert_eq!(back.runs.len(), super::MAX_RUNS);
    assert_eq!(back.runs[0].suite, "run 3");
}

/// Needs Docker and a pulled `busybox` image: starts a real stack through the policy-checked
/// runner, reads the page, and checks the containers are gone afterwards.
#[test]
#[ignore = "needs a running Docker daemon and the busybox image"]
fn a_real_compose_stack_comes_up_answers_and_is_removed() {
    use super::lifecycle::{LoopbackProbe, PolicyComposeRunner};
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("docker-compose.yml"),
        "services:\n  web:\n    image: busybox\n    command: sh -c 'mkdir -p /www && echo hello > /www/index.html && httpd -f -p 8080 -h /www'\n    ports:\n      - \"18080:8080\"\n",
    )
    .unwrap();
    let spec = ComposeSpec {
        dir: dir.path().to_path_buf(),
        file: "docker-compose.yml".into(),
        project: project_name("real-test", "web"),
        env: Vec::new(),
        primary_container_port: Some(8080),
    };
    let runner = PolicyComposeRunner::from_environment(&[]);
    let body = runtime().block_on(with_target(
        &runner,
        &spec,
        &LoopbackProbe,
        &UpOptions::default(),
        |live| async move { format!("{}:{}", live.url.authority(), live.ports.len()) },
        |e| panic!("teardown failed: {e}"),
    ));
    let url = body.unwrap();
    assert!(url.starts_with("127.0.0.1:"), "{url}");
    assert!(!url.contains("18080"), "the host port was moved: {url}");
}

#[test]
fn every_published_port_notation_is_moved_to_loopback_and_what_cannot_be_is_refused() {
    let yaml = "services:\n  a:\n    ports:\n      - 80\n      - \"81\"\n      - \"8000-8002:9000-9002\"\n      - \"[::1]:5353:53/udp\"\n      - \"0.0.0.0:8080:8080\"\n      - target: 443\n      - target: 69\n        published: 6969\n        protocol: udp\n";
    let got: Vec<(u16, String)> = published_ports(yaml)
        .unwrap()
        .into_iter()
        .map(|p| (p.container_port, p.protocol))
        .collect();
    let tcp = |n: u16| (n, "tcp".to_string());
    assert_eq!(
        got,
        [
            tcp(80),
            tcp(81),
            tcp(9000),
            tcp(9001),
            tcp(9002),
            (53, "udp".to_string()),
            tcp(8080),
            tcp(443),
            (69, "udp".to_string()),
        ]
    );
    // Written back, the protocol is kept and nothing is left on all interfaces.
    let dir = tempfile::tempdir().unwrap();
    let ports = published_ports(yaml).unwrap();
    let mapped: Vec<_> = ports.into_iter().zip(50_000_u16..).collect();
    write_port_override(&mapped, &dir.path().join("o.yml")).unwrap();
    let text = std::fs::read_to_string(dir.path().join("o.yml")).unwrap();
    assert!(text.contains("\"127.0.0.1:50005:53/udp\""), "{text}");
    assert!(text.contains("\"127.0.0.1:50000:80/tcp\""), "{text}");
    assert!(!text.contains("0.0.0.0"));
    for bad in ["8080:${PORT}", "8000-9000:8000-9000", "abc", "80/ftp"] {
        let y = format!("services:\n  a:\n    ports:\n      - \"{bad}\"\n");
        assert!(published_ports(&y).is_err(), "{bad}");
    }
    // A service name is written quoted, and one that is not plain is refused.
    let evil = "services:\n  \"a\\nb: {x}\":\n    ports:\n      - 80\n";
    assert!(published_ports(evil).is_err());
    assert!(
        write_port_override(
            &[(
                ServicePort {
                    service: "a\nb".into(),
                    container_port: 1,
                    protocol: "tcp".into()
                },
                2
            )],
            &dir.path().join("x.yml")
        )
        .is_err()
    );
}

#[test]
fn a_stack_that_listens_beyond_loopback_is_not_used() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "docker-compose.yml", COMPOSE);
    let (events, runner, probe) = fixtures(41_900, true, true);
    runner
        .public_addr
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let err = runtime()
        .block_on(bring_up(
            &runner,
            &spec_in(dir.path(), "case"),
            &probe,
            &opts(),
        ))
        .unwrap_err();
    assert_eq!(err.step(), "ports", "{err}");
    assert!(err.to_string().contains("0.0.0.0"), "{err}");
    assert!(!events.lock().unwrap().iter().any(|e| e == "tcp"), "probed");
}

#[test]
fn a_compose_file_asking_for_host_access_is_refused_before_anything_is_built() {
    let cases: &[(&str, &str)] = &[
        ("privileged", "    privileged: true\n"),
        ("pid: host", "    pid: host\n"),
        ("ipc: host", "    ipc: host\n"),
        ("network_mode: host", "    network_mode: host\n"),
        ("cap_add", "    cap_add: [SYS_ADMIN]\n"),
        ("devices", "    devices: [\"/dev/mem:/dev/mem\"]\n"),
        (
            "security_opt",
            "    security_opt: [\"seccomp=unconfined\"]\n",
        ),
        (
            "extends",
            "    extends:\n      file: ../other.yml\n      service: x\n",
        ),
        ("bind mount", "    volumes:\n      - /:/host\n"),
        ("bind mount", "    volumes:\n      - ../secret:/s:ro\n"),
        (
            "bind mount",
            "    volumes:\n      - type: bind\n        source: /var/run/docker.sock\n        target: /d\n",
        ),
        ("bind mount", "    volumes:\n      - ${HOME}:/h\n"),
        ("build context", "    build: ..\n"),
        ("build context", "    build:\n      context: /\n"),
        (
            "dockerfile",
            "    build:\n      context: .\n      dockerfile: ../Dockerfile\n",
        ),
        (
            "additional build context",
            "    build:\n      context: .\n      additional_contexts:\n        x: /etc\n",
        ),
        ("env_file", "    env_file: /etc/passwd\n"),
        ("env_file", "    env_file:\n      - ../x.env\n"),
    ];
    for (what, body) in cases {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "docker-compose.yml",
            &format!("services:\n  web:\n    image: x\n{body}"),
        );
        let (events, runner, probe) = fixtures(41_800, true, true);
        let err = runtime()
            .block_on(bring_up(
                &runner,
                &spec_in(dir.path(), "case"),
                &probe,
                &opts(),
            ))
            .unwrap_err();
        assert_eq!(err.step(), "compose check", "{what}: {err}");
        assert!(err.to_string().contains(what), "{what}: {err}");
        assert!(events.lock().unwrap().is_empty(), "{what}: ran a command");
    }
    let top: &[(&str, &str)] = &[
        (
            "include",
            "include:\n  - ../other.yml\nservices:\n  web:\n    image: x\n",
        ),
        (
            "secrets",
            "secrets:\n  s:\n    file: /etc/shadow\nservices:\n  web:\n    image: x\n",
        ),
        (
            "configs",
            "configs:\n  c:\n    file: ../c\nservices:\n  web:\n    image: x\n",
        ),
        (
            "device path",
            "volumes:\n  v:\n    driver_opts:\n      type: none\n      o: bind\n      device: /\nservices:\n  web:\n    image: x\n",
        ),
    ];
    for (what, text) in top {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "docker-compose.yml", text);
        let (events, runner, probe) = fixtures(41_800, true, true);
        let err = runtime()
            .block_on(bring_up(
                &runner,
                &spec_in(dir.path(), "case"),
                &probe,
                &opts(),
            ))
            .unwrap_err();
        assert_eq!(err.step(), "compose check", "{what}: {err}");
        assert!(err.to_string().contains(what), "{what}: {err}");
        assert!(events.lock().unwrap().is_empty());
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "docker-compose.yml", COMPOSE);
    write(dir.path(), ".env", "COMPOSE_FILE=/etc/x.yml\n");
    let (_, runner, probe) = fixtures(41_800, true, true);
    assert!(
        runtime()
            .block_on(bring_up(
                &runner,
                &spec_in(dir.path(), "case"),
                &probe,
                &opts()
            ))
            .is_err()
    );
}

#[test]
fn a_plain_compose_file_passes_and_says_it_was_checked() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "docker-compose.yml",
        "services:\n  web:\n    build: ./app\n    env_file: ./app/.env\n    volumes:\n      - data:/var/lib\n      - ./app/conf:/conf:ro\n    ports:\n      - \"3000:3000\"\nvolumes:\n  data: {}\n",
    );
    let (_, runner, probe) = fixtures(41_700, true, true);
    let live = runtime()
        .block_on(bring_up(
            &runner,
            &spec_in(dir.path(), "case"),
            &probe,
            &opts(),
        ))
        .unwrap();
    assert!(
        live.notes.iter().any(|n| n.contains("was checked")),
        "{:?}",
        live.notes
    );
}
