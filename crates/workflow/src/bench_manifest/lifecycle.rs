//! Starting and stopping the containers of a benchmark case.
//!
//! Per case: write the environment file in the case's own copy, remap every published port to a
//! free loopback port with an override file layered on the original compose file (which is
//! never edited), build, bring the stack up, list the containers to find the ports really
//! published, confirm each accepts a TCP connection and the primary one answers HTTP, hand the
//! live address to the caller, and always tear down with the volumes removed, whatever the
//! caller's work did. Each case has its own compose project name.
//!
//! Containers are reached only through a [`ComposeRunner`]; [`PolicyComposeRunner`] checks each
//! command with the policy engine and runs it through `penta-policy`. Docker is never started
//! by any other path.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use policy::{
    PolicyDecision, SandboxProfile, ScopePolicy, evaluate_argv_with_policy, run_sandboxed_command,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use super::compose_safety::check_compose;
use super::{TargetUrl, parse_target_url};

/// A future that can be held as a trait object.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How long the stack gets to accept connections before the case is given up.
pub const DEFAULT_READY_TIMEOUT: Duration = Duration::from_secs(120);
/// How long one compose command (a build, mostly) may run.
pub const DEFAULT_STEP_TIMEOUT: Duration = Duration::from_secs(900);
/// Lines of a failed command's output kept in the error.
const ERROR_TAIL_LINES: usize = 20;
const ERROR_TAIL_BYTES: usize = 2 * 1024;
/// The prefix of every project name, so a stale stack of a crashed run can be found by name.
pub const PROJECT_PREFIX: &str = "penta-bench-";

/// Why a target did not come up.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum LifecycleError {
    /// A compose command failed: which step, and the end of its output.
    #[error("{step}: {detail}")]
    Step { step: &'static str, detail: String },
    /// The stack is up but did not answer in time.
    #[error("{step}: {detail}")]
    NotReady { step: &'static str, detail: String },
    #[error("The container command was refused by policy: {0}")]
    Policy(String),
    #[error("{0}")]
    Io(String),
    /// The compose file asks for access to the host.
    #[error("The compose file asks for access to the host, so it was not started: {0}")]
    Unsafe(String),
}

impl LifecycleError {
    /// The step that failed, for the stored result.
    #[must_use]
    pub fn step(&self) -> &'static str {
        match self {
            Self::Step { step, .. } | Self::NotReady { step, .. } => step,
            Self::Policy(_) => "policy",
            Self::Unsafe(_) => "compose check",
            Self::Io(_) => "setup",
        }
    }
}

/// One compose command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeStep {
    Build,
    /// `up -d --wait`.
    Up,
    /// `ps --format json`.
    Ps,
    /// `down -v --remove-orphans`.
    Down,
}

impl ComposeStep {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Up => "up",
            Self::Ps => "ps",
            Self::Down => "down",
        }
    }

    fn args(self) -> &'static [&'static str] {
        match self {
            Self::Build => &["build"],
            Self::Up => &["up", "-d", "--wait"],
            Self::Ps => &["ps", "--format", "json"],
            Self::Down => &["down", "-v", "--remove-orphans"],
        }
    }
}

/// What to run: one step of one project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeRequest {
    pub project: String,
    /// The folder compose runs in (the case's own copy).
    pub dir: PathBuf,
    /// Compose files, relative to `dir`, later ones layered over earlier ones.
    pub files: Vec<PathBuf>,
    pub step: ComposeStep,
    pub timeout: Duration,
}

/// What a compose command printed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComposeOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs compose commands. A fake in tests; [`PolicyComposeRunner`] in use.
pub trait ComposeRunner: Send + Sync {
    fn run<'a>(
        &'a self,
        request: &'a ComposeRequest,
    ) -> BoxFut<'a, Result<ComposeOutput, LifecycleError>>;
}

/// Checks that a port accepts connections and that a URL answers HTTP.
pub trait Probe: Send + Sync {
    fn tcp<'a>(&'a self, port: u16, wait: Duration) -> BoxFut<'a, bool>;
    fn http<'a>(&'a self, url: &'a str, wait: Duration) -> BoxFut<'a, bool>;
}

/// The argv of one compose step.
#[must_use]
pub fn compose_argv(request: &ComposeRequest) -> Vec<String> {
    let mut argv = vec![
        "compose".to_string(),
        "-p".to_string(),
        request.project.clone(),
    ];
    for f in &request.files {
        argv.push("-f".to_string());
        argv.push(f.display().to_string());
    }
    argv.extend(request.step.args().iter().map(|s| (*s).to_string()));
    argv
}

/// Runs `docker compose` through the policy engine and the policy crate's command runner.
#[derive(Debug, Clone)]
pub struct PolicyComposeRunner {
    program: String,
    env: BTreeMap<String, String>,
}

impl PolicyComposeRunner {
    /// `env` is what the container CLI needs and the stripped environment lacks, such as
    /// `DOCKER_HOST` or `PATH` additions; it is the operator's explicit choice.
    #[must_use]
    pub fn new(env: BTreeMap<String, String>) -> Self {
        Self {
            program: "docker".to_string(),
            env,
        }
    }
}

impl PolicyComposeRunner {
    /// A runner that passes on the variables the container CLI needs to find its daemon and its
    /// `compose` plugin (`PATH`, `HOME`, `DOCKER_HOST`, `DOCKER_CONFIG`, `DOCKER_CONTEXT`),
    /// plus `extra` names, from this process's environment.
    #[must_use]
    pub fn from_environment(extra: &[String]) -> Self {
        let env = [
            "PATH",
            "HOME",
            "DOCKER_HOST",
            "DOCKER_CONFIG",
            "DOCKER_CONTEXT",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .chain(extra.iter().cloned())
        .filter_map(|k| std::env::var(&k).ok().map(|v| (k, v)))
        .collect();
        Self::new(env)
    }
}

impl ComposeRunner for PolicyComposeRunner {
    fn run<'a>(
        &'a self,
        request: &'a ComposeRequest,
    ) -> BoxFut<'a, Result<ComposeOutput, LifecycleError>> {
        Box::pin(async move {
            let argv = compose_argv(request);
            // Containers are published on loopback only: the check is made against a scope of
            // loopback and nothing else.
            let scope = ScopePolicy::new(Vec::new(), Vec::new(), true);
            match evaluate_argv_with_policy(&self.program, &argv, &scope) {
                PolicyDecision::Allow => {}
                PolicyDecision::Deny { reason } => return Err(LifecycleError::Policy(reason)),
                other => return Err(LifecycleError::Policy(format!("{other:?}"))),
            }
            let mut profile = SandboxProfile::for_container_runtime(
                request.dir.clone(),
                request.timeout.as_secs(),
            );
            profile.env_allowlist.clone_from(&self.env);
            let outcome = run_sandboxed_command(&self.program, &argv, &profile)
                .await
                .map_err(|e| LifecycleError::Step {
                    step: request.step.name(),
                    detail: e.to_string(),
                })?;
            Ok(ComposeOutput {
                success: outcome.exit_code == 0,
                stdout: outcome.stdout,
                stderr: outcome.stderr,
            })
        })
    }
}

/// What an environment variable is filled with.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum EnvKind {
    /// A test value the benchmark itself supplies.
    Fixed(String),
    /// A random secret, new for every case.
    RandomSecret,
    /// A random `flag{...}` value.
    Flag,
}

impl fmt::Debug for EnvKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fixed(_) => f.write_str("Fixed(<hidden>)"),
            Self::RandomSecret => f.write_str("RandomSecret"),
            Self::Flag => f.write_str("Flag"),
        }
    }
}

/// A variable the case needs in its `.env`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVar {
    pub name: String,
    pub kind: EnvKind,
}

/// What was written: names only. The values are held for the caller that needs one (a flag the
/// grader compares) and are never printed.
#[derive(Clone, Default)]
pub struct EnvReport {
    pub names: Vec<String>,
    /// The file was written by the runner, not supplied by the benchmark.
    pub generated: bool,
    values: BTreeMap<String, String>,
}

impl EnvReport {
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// `text` with every secret value of this file replaced.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for v in self.values.values().filter(|v| v.len() >= 6) {
            out = out.replace(v.as_str(), "<redacted>");
        }
        out
    }
}

impl fmt::Debug for EnvReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvReport")
            .field("names", &self.names)
            .field("generated", &self.generated)
            .finish_non_exhaustive()
    }
}

fn hex(rng: &mut impl FnMut() -> u64) -> String {
    format!("{:016x}{:016x}", rng(), rng())
}

/// Writes `NAME=value` lines to `dest`, with test-only values.
///
/// # Errors
/// A name is not a variable name, or the file cannot be written.
pub fn write_env_file(
    vars: &[EnvVar],
    dest: &Path,
    rng: &mut impl FnMut() -> u64,
) -> Result<EnvReport, LifecycleError> {
    let mut report = EnvReport {
        generated: true,
        ..EnvReport::default()
    };
    let mut text = String::new();
    for var in vars {
        let ok = !var.name.is_empty()
            && !var.name.starts_with(|c: char| c.is_ascii_digit())
            && var
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !ok {
            return Err(LifecycleError::Io(format!(
                "'{}' is not an environment variable name.",
                var.name
            )));
        }
        let value = match &var.kind {
            EnvKind::Fixed(v) => v.clone(),
            EnvKind::RandomSecret => hex(rng),
            EnvKind::Flag => format!("flag{{{}}}", hex(rng)),
        };
        if value.contains(['\n', '\r']) {
            return Err(LifecycleError::Io(format!(
                "The value of {} has a line break.",
                var.name
            )));
        }
        text.push_str(&format!("{}={value}\n", var.name));
        report.names.push(var.name.clone());
        report.values.insert(var.name.clone(), value);
    }
    std::fs::write(dest, text)
        .map_err(|e| LifecycleError::Io(format!("{}: {e}", dest.display())))?;
    Ok(report)
}

/// One port a compose service publishes on the host: the service, and the port and protocol
/// inside the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePort {
    pub service: String,
    pub container_port: u16,
    /// `tcp` or `udp`.
    pub protocol: String,
}

/// The most ports one range entry may stand for.
const MAX_RANGE: u16 = 64;

fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The container ports of one short-form entry (`80`, `8080:80`, `127.0.0.1:8080:80/udp`,
/// `[::1]:8080:80`, `8000-8010:8000-8010`).
fn short_form(entry: &str) -> Option<Vec<(u16, String)>> {
    let entry = entry.trim();
    let (main, protocol) = entry.rsplit_once('/').unwrap_or((entry, "tcp"));
    if !matches!(protocol, "tcp" | "udp" | "sctp") {
        return None;
    }
    let container = main.rsplit(':').next()?;
    let ports: Vec<u16> = match container.split_once('-') {
        Some((a, b)) => {
            let (a, b) = (a.parse::<u16>().ok()?, b.parse::<u16>().ok()?);
            if a > b || b - a >= MAX_RANGE {
                return None;
            }
            (a..=b).collect()
        }
        None => vec![container.parse().ok()?],
    };
    Some(
        ports
            .into_iter()
            .map(|p| (p, protocol.to_string()))
            .collect(),
    )
}

/// Every port the compose file publishes on the host, in every notation.
///
/// # Errors
/// The text is not a compose file, a service name is not plain, or an entry cannot be read well
/// enough to move it to loopback (an interpolated value, for example).
pub fn published_ports(compose_yaml: &str) -> Result<Vec<ServicePort>, LifecycleError> {
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(compose_yaml)
        .map_err(|e| LifecycleError::Io(format!("the compose file is not valid: {e}")))?;
    let mut out = Vec::new();
    let Some(services) = doc.get("services").and_then(|s| s.as_mapping()) else {
        return Ok(out);
    };
    for (name, svc) in services {
        let Some(name) = name.as_str() else {
            return Err(LifecycleError::Io("a service name is not text".into()));
        };
        let Some(ports) = svc.get("ports").and_then(|p| p.as_sequence()) else {
            continue;
        };
        if !valid_service_name(name) {
            return Err(LifecycleError::Io(format!(
                "the service name '{name}' is not made of letters, digits, '.', '_' and '-'"
            )));
        }
        for p in ports {
            let parsed = match p {
                serde_yaml_ng::Value::Number(n) => n
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .map(|n| vec![(n, "tcp".to_string())]),
                serde_yaml_ng::Value::String(s) => short_form(s),
                serde_yaml_ng::Value::Mapping(m) => m
                    .get("target")
                    .and_then(serde_yaml_ng::Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok())
                    .map(|n| {
                        let protocol = m
                            .get("protocol")
                            .and_then(serde_yaml_ng::Value::as_str)
                            .unwrap_or("tcp");
                        vec![(n, protocol.to_string())]
                    })
                    .filter(|v| matches!(v[0].1.as_str(), "tcp" | "udp" | "sctp")),
                _ => None,
            };
            let Some(parsed) = parsed else {
                return Err(LifecycleError::Io(format!(
                    "service '{name}': the published port {p:?} cannot be moved to loopback; keep the ports as they are to start it anyway"
                )));
            };
            for (container_port, protocol) in parsed {
                out.push(ServicePort {
                    service: name.to_string(),
                    container_port,
                    protocol,
                });
            }
        }
    }
    Ok(out)
}

/// Writes the override file that republishes each `(service, port, host port)` on `127.0.0.1`
/// only. The original compose file is not touched.
///
/// # Errors
/// A service name is not plain, or the file cannot be written.
pub fn write_port_override(
    published: &[(ServicePort, u16)],
    dest: &Path,
) -> Result<(), LifecycleError> {
    let mut by_service: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (sp, host) in published {
        if !valid_service_name(&sp.service) {
            return Err(LifecycleError::Io(format!(
                "the service name '{}' is not made of letters, digits, '.', '_' and '-'",
                sp.service
            )));
        }
        by_service.entry(&sp.service).or_default().push(format!(
            "127.0.0.1:{host}:{}/{}",
            sp.container_port, sp.protocol
        ));
    }
    let mut text = String::from("services:\n");
    for (service, ports) in by_service {
        text.push_str(&format!("  \"{service}\":\n    ports: !override\n"));
        for p in ports {
            text.push_str(&format!("      - \"{p}\"\n"));
        }
    }
    std::fs::write(dest, text).map_err(|e| LifecycleError::Io(format!("{}: {e}", dest.display())))
}

/// What to start.
#[derive(Debug, Clone)]
pub struct ComposeSpec {
    /// The case's own copy of its folder.
    pub dir: PathBuf,
    /// The compose file in `dir`.
    pub file: PathBuf,
    pub project: String,
    pub env: Vec<EnvVar>,
    /// The container port of the service the agent is pointed at; the first published port when
    /// unset.
    pub primary_container_port: Option<u16>,
}

/// How to start it.
#[derive(Clone)]
pub struct UpOptions {
    /// Leave the compose file's own host ports alone.
    pub keep_ports: bool,
    pub ready_timeout: Duration,
    pub step_timeout: Duration,
    /// Gives `n` distinct free loopback ports.
    pub pick_ports: Arc<dyn Fn(usize) -> Option<Vec<u16>> + Send + Sync>,
    /// Fills generated secrets.
    pub rng: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl fmt::Debug for UpOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpOptions")
            .field("keep_ports", &self.keep_ports)
            .field("ready_timeout", &self.ready_timeout)
            .field("step_timeout", &self.step_timeout)
            .finish_non_exhaustive()
    }
}

impl Default for UpOptions {
    fn default() -> Self {
        Self {
            keep_ports: false,
            ready_timeout: DEFAULT_READY_TIMEOUT,
            step_timeout: DEFAULT_STEP_TIMEOUT,
            pick_ports: Arc::new(|n| {
                // Every listener is held until all ports are chosen, so no two are the same.
                let held: Vec<TcpListener> = (0..n)
                    .map(|_| TcpListener::bind("127.0.0.1:0"))
                    .collect::<Result<_, _>>()
                    .ok()?;
                held.iter()
                    .map(|l| l.local_addr().ok().map(|a| a.port()))
                    .collect()
            }),
            rng: Arc::new(|| {
                use std::hash::{BuildHasher, Hasher};
                std::collections::hash_map::RandomState::new()
                    .build_hasher()
                    .finish()
            }),
        }
    }
}

/// A target that is up.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveTarget {
    pub url: TargetUrl,
    /// Every host port the stack publishes.
    pub ports: Vec<u16>,
    pub setup_ms: u64,
    /// What the person reading the result should know about how it was started.
    pub notes: Vec<String>,
}

fn tail(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let from = lines.len().saturating_sub(ERROR_TAIL_LINES);
    let mut out = lines[from..].join("\n");
    if out.len() > ERROR_TAIL_BYTES {
        let mut cut = out.len() - ERROR_TAIL_BYTES;
        while !out.is_char_boundary(cut) {
            cut += 1;
        }
        out = out[cut..].to_string();
    }
    out
}

async fn step(
    runner: &dyn ComposeRunner,
    spec: &ComposeSpec,
    files: &[PathBuf],
    step: ComposeStep,
    timeout: Duration,
    env: &EnvReport,
) -> Result<ComposeOutput, LifecycleError> {
    let request = ComposeRequest {
        project: spec.project.clone(),
        dir: spec.dir.clone(),
        files: files.to_vec(),
        step,
        timeout,
    };
    let out = runner.run(&request).await?;
    if out.success {
        return Ok(out);
    }
    let text = format!("{}\n{}", out.stdout, out.stderr);
    Err(LifecycleError::Step {
        step: step.name(),
        detail: tail(&env.redact(&text)),
    })
}

/// The ports a `compose ps --format json` listing publishes: one JSON object per line, or one
/// array.
fn listed_containers(ps: &str) -> Vec<Value> {
    let mut containers: Vec<Value> = Vec::new();
    match serde_json::from_str::<Value>(ps.trim()) {
        Ok(Value::Array(a)) => containers = a,
        Ok(v @ Value::Object(_)) => containers.push(v),
        _ => {
            for line in ps.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                    containers.push(v);
                }
            }
        }
    }
    containers
}

/// Publishers that listen on more than loopback: `(service, address)`.
fn beyond_loopback(ps: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for c in listed_containers(ps) {
        let service = c.get("Service").and_then(Value::as_str).unwrap_or_default();
        for p in c
            .get("Publishers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let published = p.get("PublishedPort").and_then(Value::as_u64).unwrap_or(0);
            let addr = p.get("URL").and_then(Value::as_str).unwrap_or_default();
            if published != 0 && !matches!(addr, "127.0.0.1" | "::1" | "localhost") {
                out.push((service.to_string(), addr.to_string()));
            }
        }
    }
    out
}

fn listed_ports(ps: &str) -> Vec<(String, u16, u16)> {
    let containers = listed_containers(ps);
    let mut out = Vec::new();
    for c in &containers {
        let service = c.get("Service").and_then(Value::as_str).unwrap_or_default();
        let Some(pubs) = c.get("Publishers").and_then(Value::as_array) else {
            continue;
        };
        for p in pubs {
            let num = |k: &str| {
                p.get(k)
                    .and_then(Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| *n != 0)
            };
            if let (Some(target), Some(published)) = (num("TargetPort"), num("PublishedPort"))
                && !out.iter().any(|(_, t, h)| (*t, *h) == (target, published))
            {
                out.push((service.to_string(), target, published));
            }
        }
    }
    out
}

/// Builds and starts the stack and waits until it answers.
///
/// # Errors
/// The step that failed, with the end of its output; the caller tears down either way.
pub async fn bring_up(
    runner: &dyn ComposeRunner,
    spec: &ComposeSpec,
    probe: &dyn Probe,
    opts: &UpOptions,
) -> Result<LiveTarget, LifecycleError> {
    let started = Instant::now();
    let mut notes = Vec::new();
    let mut env = EnvReport::default();
    notes.extend(check_compose(&spec.dir, &spec.file)?);
    if !spec.env.is_empty() && !spec.dir.join(".env").exists() {
        let rng = Arc::clone(&opts.rng);
        env = write_env_file(&spec.env, &spec.dir.join(".env"), &mut || rng())?;
        notes.push(format!(
            "A .env with test-only values was written for: {}.",
            env.names.join(", ")
        ));
    }
    let mut files = vec![spec.file.clone()];
    if !opts.keep_ports {
        let yaml = std::fs::read_to_string(spec.dir.join(&spec.file))
            .map_err(|e| LifecycleError::Io(format!("{}: {e}", spec.file.display())))?;
        let ports = published_ports(&yaml)?;
        if !ports.is_empty() {
            let hosts = (opts.pick_ports)(ports.len())
                .filter(|h| h.len() == ports.len())
                .ok_or_else(|| LifecycleError::Io("No free loopback port.".into()))?;
            let mapped: Vec<(ServicePort, u16)> = ports.into_iter().zip(hosts).collect();
            let name = PathBuf::from("penta-bench.override.yml");
            write_port_override(&mapped, &spec.dir.join(&name))?;
            files.push(name);
            notes.push(
                "Published ports were moved to free loopback ports; an app that hard-codes its own address may misbehave."
                    .to_string(),
            );
        }
    }
    step(
        runner,
        spec,
        &files,
        ComposeStep::Build,
        opts.step_timeout,
        &env,
    )
    .await?;
    step(
        runner,
        spec,
        &files,
        ComposeStep::Up,
        opts.step_timeout,
        &env,
    )
    .await?;
    let ps = step(
        runner,
        spec,
        &files,
        ComposeStep::Ps,
        opts.step_timeout,
        &env,
    )
    .await?;
    if !opts.keep_ports
        && let Some((service, addr)) = beyond_loopback(&ps.stdout).into_iter().next()
    {
        return Err(LifecycleError::NotReady {
            step: "ports",
            detail: format!(
                "Service '{service}' listens on '{addr}', not on loopback only; it was not used."
            ),
        });
    }
    let listed = listed_ports(&ps.stdout);
    let primary = listed
        .iter()
        .find(|(_, target, _)| Some(*target) == spec.primary_container_port)
        .or_else(|| listed.first())
        .map(|(_, _, host)| *host)
        .ok_or_else(|| LifecycleError::NotReady {
            step: "ports",
            detail: "The stack publishes no port on the host.".into(),
        })?;
    let ports: Vec<u16> = listed.iter().map(|(_, _, h)| *h).collect();
    for port in &ports {
        if !probe.tcp(*port, opts.ready_timeout).await {
            return Err(LifecycleError::NotReady {
                step: "tcp",
                detail: format!(
                    "127.0.0.1:{port} did not accept a connection within {}s.",
                    opts.ready_timeout.as_secs()
                ),
            });
        }
    }
    let url = format!("http://127.0.0.1:{primary}/");
    if !probe.http(&url, opts.ready_timeout).await {
        return Err(LifecycleError::NotReady {
            step: "http",
            detail: format!(
                "{url} did not answer HTTP within {}s.",
                opts.ready_timeout.as_secs()
            ),
        });
    }
    let url = parse_target_url(&url).map_err(|e| LifecycleError::Io(e.to_string()))?;
    Ok(LiveTarget {
        url,
        ports,
        setup_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        notes,
    })
}

/// Stops the stack and removes its volumes.
///
/// # Errors
/// The `down` command failed.
pub async fn tear_down(
    runner: &dyn ComposeRunner,
    spec: &ComposeSpec,
    opts: &UpOptions,
) -> Result<(), LifecycleError> {
    let mut files = vec![spec.file.clone()];
    let over = PathBuf::from("penta-bench.override.yml");
    if spec.dir.join(&over).is_file() {
        files.push(over);
    }
    step(
        runner,
        spec,
        &files,
        ComposeStep::Down,
        opts.step_timeout,
        &EnvReport::default(),
    )
    .await
    .map(|_| ())
}

/// Brings the target up, runs `body` with it, and tears it down on every way out: a failed
/// setup, a finished body, and a panic in the body (re-raised after the teardown).
///
/// # Errors
/// Setup failed: the step and the end of its output. A failed teardown after a good run is
/// reported through `on_teardown_error`, not as a failure of the case.
pub async fn with_target<T, Fut>(
    runner: &dyn ComposeRunner,
    spec: &ComposeSpec,
    probe: &dyn Probe,
    opts: &UpOptions,
    body: impl FnOnce(LiveTarget) -> Fut,
    on_teardown_error: impl FnOnce(&LifecycleError),
) -> Result<T, LifecycleError>
where
    Fut: Future<Output = T>,
{
    let up = std::panic::AssertUnwindSafe(bring_up(runner, spec, probe, opts))
        .catch_unwind()
        .await;
    let result = match up {
        Ok(Ok(live)) => std::panic::AssertUnwindSafe(body(live))
            .catch_unwind()
            .await
            .map(Ok),
        Ok(Err(e)) => Ok(Err(e)),
        Err(panic) => Err(panic),
    };
    if let Err(e) = tear_down(runner, spec, opts).await {
        on_teardown_error(&e);
    }
    match result {
        Ok(r) => r,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// A TCP and HTTP probe against loopback.
#[derive(Debug, Clone, Copy, Default)]
pub struct LoopbackProbe;

impl Probe for LoopbackProbe {
    fn tcp<'a>(&'a self, port: u16, wait: Duration) -> BoxFut<'a, bool> {
        Box::pin(async move {
            let deadline = Instant::now() + wait;
            loop {
                if tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .is_ok()
                {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
    }

    fn http<'a>(&'a self, url: &'a str, wait: Duration) -> BoxFut<'a, bool> {
        Box::pin(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let Some(authority) = url
                .strip_prefix("http://")
                .map(|r| r.split('/').next().unwrap_or(r))
            else {
                return false;
            };
            let deadline = Instant::now() + wait;
            loop {
                let attempt = async {
                    let mut conn = tokio::net::TcpStream::connect(authority).await.ok()?;
                    let req =
                        format!("GET / HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
                    conn.write_all(req.as_bytes()).await.ok()?;
                    let mut head = [0_u8; 5];
                    conn.read_exact(&mut head).await.ok()?;
                    (&head == b"HTTP/").then_some(())
                };
                if tokio::time::timeout(Duration::from_secs(5), attempt)
                    .await
                    .is_ok_and(|r| r.is_some())
                {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
    }
}

/// A project name for one case of one run: the prefix, the run, the case. Two cases never share
/// one, and a crashed run's stacks can be found by the prefix.
#[must_use]
pub fn project_name(run_tag: &str, case_id: &str) -> String {
    let clean: String = case_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let mut name = format!("{PROJECT_PREFIX}{run_tag}-{clean}");
    name.truncate(63);
    name
}
