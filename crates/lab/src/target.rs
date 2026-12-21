//! A vulnerable target stood up from an image or a compose file, inside its own project network
//! and published on loopback only, so a proof of concept can be reproduced against it.
//!
//! A compose file is arbitrary code to the docker daemon, so it is read against an allowlist of
//! keys and refused (not repaired) when it asks for anything that reaches the host: privileged
//! mode, host networking, added capabilities, devices, host pid or ipc, the docker socket, host
//! bind mounts, a build step. Published ports are rewritten to `127.0.0.1` with a port docker
//! picks, so a target is never reachable from another machine. Every container carries the
//! Penta owner label, so a crash leaves nothing that [`plugins::remove_leftover_containers`]
//! cannot clean up. Only "the containers are up and the ports and the page answer" is checked;
//! what the application did with its initialisation is not.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use plugins::{
    CONTAINER_OWNER_LABEL, DockerClient, RunLimits, container_owner, validate_oci_image_ref,
};
use policy::sandbox::run_sandboxed_command;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::LOOPBACK_HOST;

const MAX_SERVICES: usize = 16;
const MAX_COMPOSE_BYTES: usize = 256 * 1024;
const MAX_READY_SECS: u64 = 3_600;
const DOCKER_STEP_SECS: u64 = 600;
const DOCKER_QUERY_SECS: u64 = 30;
const DOCKER_OUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum TargetError {
    #[error("docker is not available: {0}")]
    DockerUnavailable(String),
    #[error("the compose file was refused: {0}")]
    Refused(String),
    #[error("docker {command} failed: {detail}")]
    Docker { command: String, detail: String },
    #[error("a published port is not on loopback: {0}")]
    NotLoopback(String),
    #[error("the target was not ready within {0} s: {1}")]
    NotReady(u64, String),
}

/// What to run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetSpec {
    Image {
        reference: String,
        /// Container ports to publish on loopback.
        ports: Vec<u16>,
        env: BTreeMap<String, String>,
    },
    Compose {
        yaml: String,
    },
}

/// Operator choices about trust. Pulling an image runs the image's own content on the user's
/// daemon, so an image that is not pinned to a digest needs the operator's say-so.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TargetOptions {
    pub allow_unpinned_images: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpReady {
    /// Container port of the service that serves the page.
    pub port: u16,
    pub path: String,
    pub status: Option<u16>,
    pub contains: Option<String>,
}

/// Bounded readiness probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Readiness {
    /// Container ports that must accept a TCP connection on their loopback mapping.
    pub ports: Vec<u16>,
    pub http: Option<HttpReady>,
    pub timeout_s: u64,
    pub interval_s: u64,
}

impl Default for Readiness {
    fn default() -> Self {
        Self {
            ports: Vec::new(),
            http: None,
            timeout_s: 120,
            interval_s: 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedPort {
    pub service: String,
    pub container_port: u16,
    pub host_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageFingerprint {
    pub service: String,
    pub reference: String,
    /// The image id (a content digest) docker resolved the reference to.
    pub image_id: String,
}

/// What the environment was, recorded with every result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvFingerprint {
    pub compose_sha256: String,
    pub images: Vec<ImageFingerprint>,
    /// The version of the application a caller found by probing, when it did.
    #[serde(default)]
    pub observed_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningTarget {
    pub project: String,
    pub compose_path: PathBuf,
    pub ports: Vec<PublishedPort>,
    pub urls: Vec<String>,
    pub fingerprint: EnvFingerprint,
    pub readiness: Readiness,
}

impl RunningTarget {
    /// The loopback base URL of the service port `container_port`, or of the first published
    /// port when `None`.
    #[must_use]
    pub fn base_url(&self, container_port: Option<u16>) -> Option<String> {
        let p = match container_port {
            Some(c) => self.ports.iter().find(|p| p.container_port == c)?,
            None => self.ports.first()?,
        };
        Some(format!("http://{LOOPBACK_HOST}:{}", p.host_port))
    }
}

// ----- the compose allowlist ----------------------------------------------------------------

const ALLOWED_SERVICE_KEYS: &[&str] = &[
    "image",
    "command",
    "entrypoint",
    "environment",
    "env_file_absent",
    "ports",
    "expose",
    "depends_on",
    "healthcheck",
    "volumes",
    "restart",
    "working_dir",
    "user",
    "hostname",
    "tmpfs",
    "init",
    "read_only",
    "stop_grace_period",
    "stop_signal",
    "platform",
    "mem_limit",
    "cpus",
    "pids_limit",
    "labels",
];

/// Keys that get their own refusal text because each one is a way out of the sandbox.
const DANGEROUS_KEYS: &[(&str, &str)] = &[
    (
        "privileged",
        "privileged containers have the host's devices and capabilities",
    ),
    (
        "network_mode",
        "a target must stay on its own project network",
    ),
    (
        "cap_add",
        "added capabilities weaken the container boundary",
    ),
    ("devices", "host devices must not be passed through"),
    ("pid", "the host process namespace must not be shared"),
    ("ipc", "the host IPC namespace must not be shared"),
    ("security_opt", "security options must not be relaxed"),
    ("userns_mode", "user namespace mode must not be changed"),
    ("cgroup_parent", "cgroups must not be steered"),
    ("sysctls", "kernel parameters must not be set"),
    (
        "build",
        "a build runs project code; build the image first and pin it",
    ),
    ("env_file", "a target reads no host files"),
    ("extra_hosts", "host names must not be steered"),
    (
        "container_name",
        "a fixed container name collides across runs",
    ),
    ("networks", "a target stays on the project's own network"),
    ("ports_range", "port ranges are not published"),
];

/// The service that is the only thing reachable from the host, and the only thing on the
/// network that reaches the outside. It forwards each published TCP port to its service (one `socat` per port).
///
/// Readiness: the gateway listens as soon as it starts, so a bare TCP connect to a published
/// port succeeds before the service behind it does (the forwarded connection is then closed).
/// A target is ready when its HTTP probe ([`Readiness::http`]) gets the expected page; give
/// one for every service that must be up. The gateway restarts itself if it exits, so a
/// service that comes up late is reached without recreating the project.
pub const GATEWAY_SERVICE: &str = "penta-gw";
/// Stands for a credential the services of one lab share (a database password both the app and
/// the database read). Each run gets its own value, so no fixed password ships in a catalogue.
pub const LAB_SECRET_PLACEHOLDER: &str = "{{PENTA_LAB_SECRET}}";

/// `yaml` with every [`LAB_SECRET_PLACEHOLDER`] replaced by one value fresh for this run.
fn with_lab_secret(yaml: &str) -> String {
    if !yaml.contains(LAB_SECRET_PLACEHOLDER) {
        return yaml.to_string();
    }
    use std::hash::{BuildHasher, Hasher};
    // Each `RandomState` is keyed from the process's random seed, so an empty hash differs per
    // state; two give 128 bits.
    let part = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    yaml.replace(
        LAB_SECRET_PLACEHOLDER,
        &format!("{:016x}{:016x}", part(), part()),
    )
}

const FORWARD_LABEL_PREFIX: &str = "penta.forward.";
const LAB_NETWORK: &str = "penta_lab";
const EDGE_NETWORK: &str = "penta_edge";
/// A 5 MB image holding `socat`; pinned by digest.
const GATEWAY_IMAGE: &str =
    "alpine/socat@sha256:beb4a68d9e4fe6b0f21ea774a0fde6c31f580dde6368939ed70100c5385b015e";

fn refuse<T>(why: impl Into<String>) -> Result<T, TargetError> {
    Err(TargetError::Refused(why.into()))
}

fn mapping_get<'a>(m: &'a Mapping, key: &str) -> Option<&'a Value> {
    m.get(Value::String(key.to_string()))
}

/// A service's published ports as `(container port, protocol)`.
fn container_ports(service: &str, v: &Value) -> Result<Vec<(u16, String)>, TargetError> {
    let Some(seq) = v.as_sequence() else {
        return refuse(format!("{service}: ports must be a list"));
    };
    let mut out = Vec::new();
    for item in seq {
        let (port_text, proto) = match item {
            Value::Number(n) => (n.to_string(), "tcp".to_string()),
            Value::String(s) => {
                let (main, proto) = s.split_once('/').unwrap_or((s.as_str(), "tcp"));
                let last = main.rsplit(':').next().unwrap_or(main);
                (last.to_string(), proto.to_string())
            }
            Value::Mapping(m) => {
                let target = mapping_get(m, "target")
                    .and_then(Value::as_u64)
                    .map(|t| t.to_string())
                    .unwrap_or_default();
                let proto = mapping_get(m, "protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("tcp")
                    .to_string();
                (target, proto)
            }
            _ => return refuse(format!("{service}: unreadable port entry")),
        };
        let Ok(port) = port_text.parse::<u16>() else {
            return refuse(format!(
                "{service}: port '{port_text}' is not a single port (ranges are not published)"
            ));
        };
        if port == 0 || !matches!(proto.as_str(), "tcp" | "udp") {
            return refuse(format!("{service}: bad port entry '{port_text}/{proto}'"));
        }
        out.push((port, proto));
    }
    Ok(out)
}

fn check_volume(service: &str, v: &Value, named: &[String]) -> Result<(), TargetError> {
    let source = match v {
        Value::String(s) => {
            if s.contains("docker.sock") {
                return refuse(format!("{service}: the docker socket must not be mounted"));
            }
            s.split(':').next().unwrap_or("").to_string()
        }
        Value::Mapping(m) => {
            if mapping_get(m, "type").and_then(Value::as_str) == Some("bind") {
                return refuse(format!("{service}: host bind mounts are refused"));
            }
            let src = mapping_get(m, "source")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if src.contains("docker.sock") {
                return refuse(format!("{service}: the docker socket must not be mounted"));
            }
            src
        }
        _ => return refuse(format!("{service}: unreadable volume entry")),
    };
    // A container-only path (an anonymous volume) has no source.
    if source.is_empty() || v.as_str().is_some_and(|s| !s.contains(':')) {
        return Ok(());
    }
    if source.starts_with(['/', '.', '~']) || !named.contains(&source) {
        return refuse(format!(
            "{service}: volume source '{source}' is a host path or an undeclared volume; only named volumes are allowed"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServiceInfo {
    name: String,
    image: String,
}

/// A compose file that passed the allowlist, rewritten for a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCompose {
    /// The rewritten document: loopback ports, the Penta owner label.
    pub yaml: String,
    /// SHA-256 of the file as given.
    pub source_sha256: String,
    services: Vec<ServiceInfo>,
}

impl ValidatedCompose {
    /// `(service, image reference)` of every service.
    #[must_use]
    pub fn images(&self) -> Vec<(&str, &str)> {
        self.services
            .iter()
            .map(|s| (s.name.as_str(), s.image.as_str()))
            .collect()
    }
}

fn check_image(service: &str, image: &str, opts: TargetOptions) -> Result<(), TargetError> {
    if opts.allow_unpinned_images {
        let ok = !image.is_empty()
            && image.is_ascii()
            && !image.starts_with('-')
            && !image.chars().any(|c| c.is_whitespace() || c.is_control());
        return if ok {
            Ok(())
        } else {
            refuse(format!("{service}: '{image}' is not an image reference"))
        };
    }
    validate_oci_image_ref(image).map_err(|e| {
        TargetError::Refused(format!(
            "{service}: {e}; pin the image with @sha256:<digest> or approve an unpinned pull"
        ))
    })
}

/// Read `yaml` against the allowlist and rewrite it for a run.
pub fn validate_compose(yaml: &str, opts: TargetOptions) -> Result<ValidatedCompose, TargetError> {
    if yaml.len() > MAX_COMPOSE_BYTES {
        return refuse("the compose file is too large");
    }
    let doc: Value = serde_yaml_ng::from_str(yaml)
        .map_err(|e| TargetError::Refused(format!("not valid YAML: {e}")))?;
    let Some(root) = doc.as_mapping() else {
        return refuse("the compose file is not a mapping");
    };
    let mut named_volumes = Vec::new();
    for (k, v) in root {
        let key = k.as_str().unwrap_or("");
        match key {
            "services" | "name" | "version" => {}
            "volumes" => {
                let Some(m) = v.as_mapping() else {
                    if v.is_null() {
                        continue;
                    }
                    return refuse("top-level volumes must be a mapping");
                };
                for (vk, vv) in m {
                    let populated = vv.as_mapping().is_some_and(|m| !m.is_empty());
                    if populated {
                        return refuse(format!(
                            "volume '{}' sets options (drivers and host paths are refused)",
                            vk.as_str().unwrap_or("?")
                        ));
                    }
                    if let Some(n) = vk.as_str() {
                        named_volumes.push(n.to_string());
                    }
                }
            }
            other if other.starts_with("x-") => {}
            other => return refuse(format!("top-level key '{other}' is not supported")),
        }
    }
    let Some(services) = mapping_get(root, "services").and_then(Value::as_mapping) else {
        return refuse("the compose file has no services");
    };
    if services.is_empty() || services.len() > MAX_SERVICES {
        return refuse(format!("a target has 1 to {MAX_SERVICES} services"));
    }
    let owner = container_owner().to_string();
    let mut out_services = Mapping::new();
    let mut infos = Vec::new();
    let mut published: Vec<(String, u16)> = Vec::new();
    for (name_v, svc_v) in services {
        let name = name_v.as_str().unwrap_or("");
        if name == GATEWAY_SERVICE {
            return refuse(format!("the service name `{GATEWAY_SERVICE}` is reserved"));
        }
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return refuse(format!("service name '{name}' is not plain"));
        }
        let Some(svc) = svc_v.as_mapping() else {
            return refuse(format!("{name}: a service must be a mapping"));
        };
        for (k, v) in svc {
            let key = k.as_str().unwrap_or("");
            if let Some((_, why)) = DANGEROUS_KEYS.iter().find(|(d, _)| *d == key) {
                return refuse(format!("{name}: `{key}` is refused: {why}"));
            }
            if !ALLOWED_SERVICE_KEYS.contains(&key) {
                return refuse(format!("{name}: key `{key}` is not supported"));
            }
            if matches!(key, "pid" | "ipc") && v.as_str() == Some("host") {
                return refuse(format!("{name}: host {key} namespace"));
            }
        }
        let image = mapping_get(svc, "image")
            .and_then(Value::as_str)
            .ok_or_else(|| TargetError::Refused(format!("{name}: no image")))?;
        check_image(name, image, opts)?;
        if let Some(vols) = mapping_get(svc, "volumes").and_then(Value::as_sequence) {
            for v in vols {
                check_volume(name, v, &named_volumes)?;
            }
        }
        let mut rewritten = svc.clone();
        // The service itself publishes nothing and sits on a network with no way out; the
        // gateway forwards the ports the compose file asked to publish.
        rewritten.remove(Value::String("ports".into()));
        rewritten.insert(
            Value::String("networks".into()),
            Value::Sequence(vec![Value::String(LAB_NETWORK.into())]),
        );
        if let Some(p) = mapping_get(svc, "ports") {
            for (port, proto) in container_ports(name, p)? {
                if proto != "tcp" {
                    return refuse(format!(
                        "{name}: port {port}/{proto}: only TCP ports are published (the gateway forwards TCP)"
                    ));
                }
                if let Some((other, _)) = published.iter().find(|(_, p)| *p == port) {
                    return refuse(format!(
                        "{name}: container port {port} is also published by {other}; published ports must differ"
                    ));
                }
                published.push((name.to_string(), port));
            }
        }
        let mut labels = Mapping::new();
        match mapping_get(svc, "labels") {
            Some(Value::Mapping(m)) => labels = m.clone(),
            Some(Value::Sequence(items)) => {
                for i in items {
                    if let Some((k, v)) = i.as_str().and_then(|s| s.split_once('=')) {
                        labels.insert(Value::String(k.into()), Value::String(v.into()));
                    }
                }
            }
            _ => {}
        }
        labels.insert(
            Value::String(CONTAINER_OWNER_LABEL.into()),
            Value::String(owner.clone()),
        );
        rewritten.insert(Value::String("labels".into()), Value::Mapping(labels));
        out_services.insert(name_v.clone(), Value::Mapping(rewritten));
        infos.push(ServiceInfo {
            name: name.to_string(),
            image: image.to_string(),
        });
    }
    if !published.is_empty() {
        let forward: String = published
            .iter()
            .map(|(svc, port)| format!("socat TCP-LISTEN:{port},fork,reuseaddr TCP:{svc}:{port} &"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut gw = Mapping::new();
        let text = |s: &str| Value::String(s.to_string());
        gw.insert(text("image"), text(GATEWAY_IMAGE));
        gw.insert(
            text("entrypoint"),
            Value::Sequence(vec![
                text("sh"),
                text("-c"),
                Value::String(format!("{forward} wait")),
            ]),
        );
        gw.insert(
            text("ports"),
            Value::Sequence(
                published
                    .iter()
                    .map(|(_, p)| Value::String(format!("{LOOPBACK_HOST}::{p}/tcp")))
                    .collect(),
            ),
        );
        gw.insert(
            text("depends_on"),
            Value::Sequence(infos.iter().map(|i: &ServiceInfo| text(&i.name)).collect()),
        );
        gw.insert(
            text("networks"),
            Value::Sequence(vec![text(LAB_NETWORK), text(EDGE_NETWORK)]),
        );
        gw.insert(text("read_only"), Value::Bool(true));
        gw.insert(text("restart"), text("unless-stopped"));
        let mut labels = Mapping::new();
        labels.insert(
            Value::String(CONTAINER_OWNER_LABEL.into()),
            Value::String(owner.clone()),
        );
        for (svc, port) in &published {
            labels.insert(
                Value::String(format!("{FORWARD_LABEL_PREFIX}{port}")),
                Value::String(svc.clone()),
            );
        }
        gw.insert(text("labels"), Value::Mapping(labels));
        out_services.insert(text(GATEWAY_SERVICE), Value::Mapping(gw));
    }
    let mut out_root = Mapping::new();
    out_root.insert(
        Value::String("services".into()),
        Value::Mapping(out_services),
    );
    let mut networks = Mapping::new();
    let mut internal = Mapping::new();
    internal.insert(Value::String("internal".into()), Value::Bool(true));
    networks.insert(Value::String(LAB_NETWORK.into()), Value::Mapping(internal));
    networks.insert(
        Value::String(EDGE_NETWORK.into()),
        Value::Mapping(Mapping::new()),
    );
    out_root.insert(Value::String("networks".into()), Value::Mapping(networks));
    if !named_volumes.is_empty() {
        let vols: Mapping = named_volumes
            .iter()
            .map(|n| (Value::String(n.clone()), Value::Mapping(Mapping::new())))
            .collect();
        out_root.insert(Value::String("volumes".into()), Value::Mapping(vols));
    }
    let yaml_out = serde_yaml_ng::to_string(&Value::Mapping(out_root))
        .map_err(|e| TargetError::Refused(e.to_string()))?;
    Ok(ValidatedCompose {
        yaml: yaml_out,
        source_sha256: hex::encode(Sha256::digest(yaml.as_bytes())),
        services: infos,
    })
}

fn compose_for(spec: &TargetSpec) -> Result<String, TargetError> {
    match spec {
        TargetSpec::Compose { yaml } => Ok(yaml.clone()),
        TargetSpec::Image {
            reference,
            ports,
            env,
        } => {
            let mut svc = Mapping::new();
            svc.insert("image".into(), Value::String(reference.clone()));
            svc.insert(
                "ports".into(),
                Value::Sequence(ports.iter().map(|p| Value::Number((*p).into())).collect()),
            );
            if !env.is_empty() {
                let mut e = Mapping::new();
                for (k, v) in env {
                    let ok = !k.is_empty()
                        && !k.starts_with(|c: char| c.is_ascii_digit())
                        && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
                    if !ok {
                        return refuse(format!("environment name '{k}' is not plain"));
                    }
                    e.insert(Value::String(k.clone()), Value::String(v.clone()));
                }
                svc.insert("environment".into(), Value::Mapping(e));
            }
            let mut services = Mapping::new();
            services.insert("target".into(), Value::Mapping(svc));
            let mut root = Mapping::new();
            root.insert("services".into(), Value::Mapping(services));
            serde_yaml_ng::to_string(&Value::Mapping(root))
                .map_err(|e| TargetError::Refused(e.to_string()))
        }
    }
}

// ----- docker -------------------------------------------------------------------------------

async fn docker(client: &DockerClient, args: &[String], secs: u64) -> Result<String, TargetError> {
    let profile = client.profile(
        &BTreeMap::new(),
        RunLimits {
            timeout_secs: secs,
            max_output_bytes: DOCKER_OUT_BYTES,
        },
    );
    let out = run_sandboxed_command(&client.program, args, &profile)
        .await
        .map_err(|e| TargetError::Docker {
            command: args.first().cloned().unwrap_or_default(),
            detail: e.to_string(),
        })?;
    if out.exit_code != 0 {
        return Err(TargetError::Docker {
            command: args.iter().take(3).cloned().collect::<Vec<_>>().join(" "),
            detail: out.stderr.chars().take(600).collect(),
        });
    }
    Ok(out.stdout)
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_string()).collect()
}

fn compose_argv(project: &str, file: &Path, tail: &[&str]) -> Vec<String> {
    let mut a = argv(&["compose", "-p", project, "-f"]);
    a.push(file.display().to_string());
    a.extend(tail.iter().map(|s| (*s).to_string()));
    a
}

/// Whether the docker daemon answers.
pub async fn docker_available(client: &DockerClient) -> Result<(), TargetError> {
    docker(
        client,
        &argv(&["version", "--format", "{{.Server.Version}}"]),
        DOCKER_QUERY_SECS,
    )
    .await
    .map(drop)
    .map_err(|e| TargetError::DockerUnavailable(e.to_string()))
}

/// `80/tcp -> 127.0.0.1:49153` lines of `docker port`.
fn parse_port_lines(out: &str) -> Result<Vec<(u16, u16)>, TargetError> {
    let mut ports = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Some((left, right)) = line.split_once("->") else {
            continue;
        };
        let container = left
            .trim()
            .split('/')
            .next()
            .and_then(|p| p.parse::<u16>().ok());
        let (host, port) = right.trim().rsplit_once(':').unwrap_or(("", ""));
        if host != LOOPBACK_HOST {
            return Err(TargetError::NotLoopback(line.to_string()));
        }
        if let (Some(c), Ok(h)) = (container, port.parse::<u16>()) {
            ports.push((c, h));
        }
    }
    Ok(ports)
}

/// `(service, container port)` the gateway of the compose file at `file` forwards, from the
/// labels `validate_compose` put on it.
fn forwarded_ports(file: &Path) -> Result<Vec<(String, u16)>, TargetError> {
    let text = std::fs::read_to_string(file)
        .map_err(|e| TargetError::Refused(format!("cannot read the compose file: {e}")))?;
    let doc: Value = serde_yaml_ng::from_str(&text)
        .map_err(|e| TargetError::Refused(format!("not valid YAML: {e}")))?;
    let labels = doc["services"][GATEWAY_SERVICE]["labels"]
        .as_mapping()
        .cloned()
        .unwrap_or_default();
    Ok(labels
        .iter()
        .filter_map(|(k, v)| {
            let port = k
                .as_str()?
                .strip_prefix(FORWARD_LABEL_PREFIX)?
                .parse()
                .ok()?;
            Some((v.as_str()?.to_string(), port))
        })
        .collect())
}

async fn discover(
    client: &DockerClient,
    project: &str,
    file: &Path,
) -> Result<(Vec<PublishedPort>, Vec<ImageFingerprint>), TargetError> {
    let published = forwarded_ports(file)?;
    let ids = docker(
        client,
        &compose_argv(project, file, &["ps", "-q"]),
        DOCKER_QUERY_SECS,
    )
    .await?;
    let mut ports = Vec::new();
    let mut images = Vec::new();
    for id in ids.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let info = docker(
            client,
            &argv(&[
                "inspect",
                "--format",
                "{{index .Config.Labels \"com.docker.compose.service\"}} {{.Image}} {{.Config.Image}}",
                id,
            ]),
            DOCKER_QUERY_SECS,
        )
        .await?;
        let mut parts = info.split_whitespace();
        let service = parts.next().unwrap_or("").to_string();
        let image_id = parts.next().unwrap_or("").to_string();
        let reference = parts.next().unwrap_or("").to_string();
        let mapped = docker(client, &argv(&["port", id]), DOCKER_QUERY_SECS).await?;
        for (container_port, host_port) in parse_port_lines(&mapped)? {
            // The gateway publishes on behalf of the service the port belongs to.
            let owner = if service == GATEWAY_SERVICE {
                match published.iter().find(|(_, p)| *p == container_port) {
                    Some((svc, _)) => svc.clone(),
                    None => continue,
                }
            } else {
                service.clone()
            };
            ports.push(PublishedPort {
                service: owner,
                container_port,
                host_port,
            });
        }
        if service != GATEWAY_SERVICE {
            images.push(ImageFingerprint {
                service,
                reference,
                image_id,
            });
        }
    }
    ports.sort_by_key(|p| (p.service.clone(), p.container_port, p.host_port));
    ports.dedup();
    images.sort_by(|a, b| a.service.cmp(&b.service));
    Ok((ports, images))
}

async fn http_get(port: u16, path: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect((LOOPBACK_HOST, port)).await.ok()?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {LOOPBACK_HOST}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::new();
    let mut limited = s.take(64 * 1024);
    limited.read_to_end(&mut buf).await.ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, text))
}

async fn wait_ready(ports: &[PublishedPort], ready: &Readiness) -> Result<(), TargetError> {
    let timeout = ready.timeout_s.clamp(1, MAX_READY_SECS);
    let interval = Duration::from_secs(ready.interval_s.clamp(1, 60));
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let host_of = |container: u16| {
        ports
            .iter()
            .find(|p| p.container_port == container)
            .map(|p| p.host_port)
    };
    let mut last = String::from("not checked");
    loop {
        let mut ok = true;
        for c in &ready.ports {
            match host_of(*c) {
                None => {
                    return Err(TargetError::NotReady(
                        timeout,
                        format!("port {c} is not published"),
                    ));
                }
                Some(h) => {
                    if TcpStream::connect((LOOPBACK_HOST, h)).await.is_err() {
                        ok = false;
                        last = format!("port {c} does not accept connections");
                    }
                }
            }
        }
        if ok && let Some(h) = &ready.http {
            let host = host_of(h.port).ok_or_else(|| {
                TargetError::NotReady(timeout, format!("port {} is not published", h.port))
            })?;
            match http_get(host, &h.path).await {
                Some((status, text)) => {
                    let status_ok = h.status.is_none_or(|s| s == status);
                    let body_ok = h.contains.as_ref().is_none_or(|c| text.contains(c));
                    if !(status_ok && body_ok) {
                        ok = false;
                        last =
                            format!("GET {} answered {status} without the expected page", h.path);
                    }
                }
                None => {
                    ok = false;
                    last = format!("GET {} did not answer", h.path);
                }
            }
        }
        if ok {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(TargetError::NotReady(timeout, last));
        }
        tokio::time::sleep(interval).await;
    }
}

/// Validate `spec`, start it under a project of its own, wait for it, and describe it.
/// On any failure after the start the project is taken down again.
pub async fn stand_up(
    client: &DockerClient,
    spec: &TargetSpec,
    ready: &Readiness,
    run_dir: &Path,
    run_id: &str,
    opts: TargetOptions,
) -> Result<RunningTarget, TargetError> {
    let validated = validate_compose(&compose_for(spec)?, opts)?;
    docker_available(client).await?;
    let project = format!(
        "penta-{}",
        &hex::encode(Sha256::digest(
            format!("{}\0{run_id}", validated.source_sha256).as_bytes()
        ))[..10]
    );
    std::fs::create_dir_all(run_dir)
        .map_err(|e| TargetError::Refused(format!("cannot create the run folder: {e}")))?;
    let file = run_dir.join(format!("{project}.compose.yaml"));
    std::fs::write(&file, with_lab_secret(&validated.yaml).as_bytes())
        .map_err(|e| TargetError::Refused(format!("cannot write the compose file: {e}")))?;
    let mut target = RunningTarget {
        project,
        compose_path: file,
        ports: Vec::new(),
        urls: Vec::new(),
        fingerprint: EnvFingerprint {
            compose_sha256: validated.source_sha256,
            images: Vec::new(),
            observed_version: None,
        },
        readiness: ready.clone(),
    };
    bring_up(client, &mut target).await?;
    Ok(target)
}

async fn bring_up(client: &DockerClient, t: &mut RunningTarget) -> Result<(), TargetError> {
    let started = docker(
        client,
        &compose_argv(
            &t.project,
            &t.compose_path,
            &["up", "-d", "--pull", "missing"],
        ),
        DOCKER_STEP_SECS,
    )
    .await;
    let outcome = match started {
        Ok(_) => discover(client, &t.project, &t.compose_path).await,
        Err(e) => Err(e),
    };
    let outcome = match outcome {
        Ok((ports, images)) => wait_ready(&ports, &t.readiness)
            .await
            .map(|()| (ports, images)),
        Err(e) => Err(e),
    };
    match outcome {
        Ok((ports, images)) => {
            t.urls = ports
                .iter()
                .map(|p| format!("http://{LOOPBACK_HOST}:{}", p.host_port))
                .collect();
            t.ports = ports;
            t.fingerprint.images = images;
            Ok(())
        }
        Err(e) => {
            let _ = tear_down(client, t).await;
            Err(e)
        }
    }
}

/// Factory reset: take the project down with its volumes and start it again from the same
/// compose file and the same images.
pub async fn reset(client: &DockerClient, t: &RunningTarget) -> Result<RunningTarget, TargetError> {
    tear_down(client, t).await?;
    let mut fresh = t.clone();
    bring_up(client, &mut fresh).await?;
    let same_images = fresh
        .fingerprint
        .images
        .iter()
        .map(|i| (&i.service, &i.image_id))
        .eq(t
            .fingerprint
            .images
            .iter()
            .map(|i| (&i.service, &i.image_id)));
    if !same_images {
        let _ = tear_down(client, &fresh).await;
        return Err(TargetError::Docker {
            command: "compose up".into(),
            detail: "the images after the reset differ from the images before it".into(),
        });
    }
    Ok(fresh)
}

/// Build `dockerfile` (relative to `context`) into the local image `tag`. The build gets no
/// network unless `fetch_dependencies` is set, because a build step runs whatever the
/// Dockerfile says; with it set the caller has accepted that the build can reach the network.
/// No credentials are passed.
pub async fn build_image(
    client: &DockerClient,
    context: &Path,
    dockerfile: &str,
    tag: &str,
    fetch_dependencies: bool,
) -> Result<(), TargetError> {
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
    };
    if !plain(tag) || tag.contains("..") || tag.starts_with('-') {
        return Err(TargetError::Refused(format!(
            "'{tag}' is not a plain image tag"
        )));
    }
    let confined = !dockerfile.is_empty()
        && Path::new(dockerfile)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)));
    if !confined {
        return Err(TargetError::Refused(format!(
            "the Dockerfile path '{dockerfile}' leaves the build context"
        )));
    }
    // `--load` puts the image in the daemon's own store; a builder with its own driver
    // (buildx with a container driver) keeps it in its cache otherwise, and compose then
    // cannot find it.
    let mut args = argv(&["build", "--pull=false", "--load", "-t", tag, "-f"]);
    args.push(context.join(dockerfile).display().to_string());
    if !fetch_dependencies {
        args.push("--network=none".to_string());
    }
    args.push(context.display().to_string());
    docker(client, &args, DOCKER_STEP_SECS).await.map(drop)
}

/// Remove the containers, networks and volumes of the project.
pub async fn tear_down(client: &DockerClient, t: &RunningTarget) -> Result<(), TargetError> {
    docker(
        client,
        &compose_argv(
            &t.project,
            &t.compose_path,
            &["down", "-v", "--remove-orphans"],
        ),
        DOCKER_STEP_SECS,
    )
    .await
    .map(drop)
}

#[cfg(test)]
mod lab_secret_tests {
    use super::{LAB_SECRET_PLACEHOLDER, with_lab_secret};

    #[test]
    fn every_placeholder_of_a_run_gets_one_fresh_value() {
        let yaml = format!("a: P={LAB_SECRET_PLACEHOLDER}\nb: Q={LAB_SECRET_PLACEHOLDER}\n");
        let one = with_lab_secret(&yaml);
        let two = with_lab_secret(&yaml);
        assert!(!one.contains(LAB_SECRET_PLACEHOLDER));
        let value = |s: &str| {
            s.lines()
                .map(|l| l.split_once('=').map(|(_, v)| v.to_string()))
                .collect::<Vec<_>>()
        };
        let v1 = value(&one);
        assert_eq!(v1[0], v1[1], "app and database must get the same value");
        assert_eq!(v1[0].as_ref().map(String::len), Some(32));
        assert_ne!(v1, value(&two), "each run gets its own value");
        assert_eq!(with_lab_secret("a: 1\n"), "a: 1\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "docker.io/library/nginx@sha256:0000000000000000000000000000000000000000000000000000000000000000";

    fn compose(extra: &str) -> String {
        format!("services:\n  web:\n    image: {DIGEST}\n    ports: [\"8080:80\"]\n{extra}")
    }

    fn refused(yaml: &str) -> String {
        match validate_compose(yaml, TargetOptions::default()) {
            Err(TargetError::Refused(why)) => why,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn every_way_out_of_the_sandbox_is_refused_by_name() {
        for (extra, needle) in [
            ("    privileged: true\n", "privileged"),
            ("    network_mode: host\n", "network_mode"),
            ("    cap_add: [SYS_ADMIN]\n", "cap_add"),
            ("    devices: [\"/dev/kmsg\"]\n", "devices"),
            ("    pid: host\n", "pid"),
            ("    ipc: host\n", "ipc"),
            (
                "    security_opt: [\"seccomp=unconfined\"]\n",
                "security_opt",
            ),
            ("    build: .\n", "build"),
            (
                "    volumes: [\"/var/run/docker.sock:/var/run/docker.sock\"]\n",
                "docker socket",
            ),
            ("    volumes: [\"/etc:/host-etc:ro\"]\n", "host path"),
            ("    volumes: [\"./data:/data\"]\n", "host path"),
            (
                "    volumes:\n      - type: bind\n        source: /\n        target: /h\n",
                "bind",
            ),
            ("    env_file: [.env]\n", "env_file"),
            ("    surprise: 1\n", "not supported"),
        ] {
            let why = refused(&compose(extra));
            assert!(why.contains(needle), "{extra:?} -> {why}");
        }
        assert!(
            refused("services:\n  a:\n    image: x\nnetworks:\n  n: {}\n").contains("networks")
        );
        assert!(
            refused(&format!(
                "services:\n  a:\n    image: {DIGEST}\n    ports: [\"80-90:80-90\"]\n"
            ))
            .contains("range")
        );
    }

    #[test]
    fn an_unpinned_image_needs_the_operators_approval() {
        let y = "services:\n  web:\n    image: vulhub/log4j:2.14\n";
        assert!(refused(y).contains("sha256"));
        assert!(
            validate_compose(
                y,
                TargetOptions {
                    allow_unpinned_images: true
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn published_ports_become_loopback_only_and_every_service_is_labelled() {
        let v = validate_compose(
            &compose("    labels: [\"a=b\"]\nvolumes:\n  data: {}\n"),
            TargetOptions::default(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let doc: Value = serde_yaml_ng::from_str(&v.yaml).unwrap_or(Value::Null);
        let web = &doc["services"]["web"];
        let gw = &doc["services"][GATEWAY_SERVICE];
        assert_eq!(gw["ports"][0].as_str(), Some("127.0.0.1::80/tcp"));
        assert!(
            web["ports"].is_null(),
            "the service publishes nothing itself"
        );
        assert!(web["labels"][CONTAINER_OWNER_LABEL].as_str().is_some());
        assert_eq!(web["labels"]["a"].as_str(), Some("b"));
        assert!(!v.yaml.contains("8080"));
        assert_eq!(v.images(), vec![("web", DIGEST)]);
    }

    #[test]
    fn a_service_is_on_a_network_with_no_way_out_and_only_the_gateway_has_one() {
        let two = format!(
            "services:\n  web:\n    image: {DIGEST}\n    ports: [\"80\"]\n  db:\n    image: {DIGEST}\n    ports: [\"5432\"]\n"
        );
        let v = validate_compose(&two, TargetOptions::default()).unwrap_or_else(|e| panic!("{e}"));
        let doc: Value = serde_yaml_ng::from_str(&v.yaml).unwrap_or(Value::Null);
        assert_eq!(
            doc["networks"][LAB_NETWORK]["internal"].as_bool(),
            Some(true)
        );
        assert!(doc["networks"][EDGE_NETWORK]["internal"].is_null());
        for svc in ["web", "db"] {
            let nets = &doc["services"][svc]["networks"];
            assert_eq!(nets.as_sequence().map(Vec::len), Some(1), "{svc}");
            assert_eq!(nets[0].as_str(), Some(LAB_NETWORK));
        }
        let gw = &doc["services"][GATEWAY_SERVICE];
        assert_eq!(gw["networks"].as_sequence().map(Vec::len), Some(2));
        assert_eq!(gw["restart"].as_str(), Some("unless-stopped"));
        assert_eq!(gw["labels"]["penta.forward.80"].as_str(), Some("web"));
        assert_eq!(gw["labels"]["penta.forward.5432"].as_str(), Some("db"));
        let cmd = gw["entrypoint"][2].as_str().unwrap_or("");
        assert!(
            cmd.contains("socat TCP-LISTEN:5432,fork,reuseaddr TCP:db:5432"),
            "{cmd}"
        );
        // Two services cannot share a published container port, UDP is not forwarded, and
        // the gateway name is taken.
        let clash = format!(
            "services:\n  a:\n    image: {DIGEST}\n    ports: [\"80\"]\n  b:\n    image: {DIGEST}\n    ports: [\"80\"]\n"
        );
        assert!(refused(&clash).contains("also published"));
        assert!(refused(&compose("").replace("8080:80", "53:53/udp")).contains("TCP"));
        let named = format!("services:\n  {GATEWAY_SERVICE}:\n    image: {DIGEST}\n");
        assert!(refused(&named).contains("reserved"));
        // Nothing published: no gateway, and still no way out.
        let quiet = format!("services:\n  w:\n    image: {DIGEST}\n");
        let v =
            validate_compose(&quiet, TargetOptions::default()).unwrap_or_else(|e| panic!("{e}"));
        assert!(!v.yaml.contains(GATEWAY_SERVICE));
    }

    #[test]
    fn named_volumes_are_allowed_and_wide_binds_are_not() {
        let ok = format!(
            "services:\n  db:\n    image: {DIGEST}\n    volumes: [\"data:/var/lib/db\"]\nvolumes:\n  data:\n"
        );
        assert!(validate_compose(&ok, TargetOptions::default()).is_ok());
        let undeclared =
            format!("services:\n  db:\n    image: {DIGEST}\n    volumes: [\"other:/x\"]\n");
        assert!(refused(&undeclared).contains("undeclared"));
    }

    #[test]
    fn docker_port_output_must_be_loopback() {
        let ok = parse_port_lines("80/tcp -> 127.0.0.1:49153\n").unwrap_or_default();
        assert_eq!(ok, vec![(80, 49153)]);
        assert!(matches!(
            parse_port_lines("80/tcp -> 0.0.0.0:49153\n"),
            Err(TargetError::NotLoopback(_))
        ));
        assert!(matches!(
            parse_port_lines("80/tcp -> [::]:49153\n"),
            Err(TargetError::NotLoopback(_))
        ));
    }

    #[test]
    fn an_image_spec_becomes_a_validated_compose_file() {
        let spec = TargetSpec::Image {
            reference: DIGEST.into(),
            ports: vec![80],
            env: BTreeMap::from([("MODE".to_string(), "lab".to_string())]),
        };
        let y = compose_for(&spec).unwrap_or_default();
        assert!(validate_compose(&y, TargetOptions::default()).is_ok());
        let bad = TargetSpec::Image {
            reference: DIGEST.into(),
            ports: vec![],
            env: BTreeMap::from([("A B".to_string(), "x".to_string())]),
        };
        assert!(compose_for(&bad).is_err());
    }

    #[tokio::test]
    async fn readiness_waits_for_the_page_and_gives_up_on_time() {
        use tokio::net::TcpListener;
        let l = TcpListener::bind((LOOPBACK_HOST, 0))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let port = l.local_addr().map(|a| a.port()).unwrap_or(0);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    break;
                };
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
            }
        });
        let ports = vec![PublishedPort {
            service: "web".into(),
            container_port: 80,
            host_port: port,
        }];
        let ok = Readiness {
            ports: vec![80],
            http: Some(HttpReady {
                port: 80,
                path: "/".into(),
                status: Some(200),
                contains: Some("hello".into()),
            }),
            timeout_s: 5,
            interval_s: 1,
        };
        assert!(wait_ready(&ports, &ok).await.is_ok());
        let wrong = Readiness {
            http: Some(HttpReady {
                port: 80,
                path: "/".into(),
                status: Some(200),
                contains: Some("never".into()),
            }),
            timeout_s: 1,
            ..ok
        };
        assert!(matches!(
            wait_ready(&ports, &wrong).await,
            Err(TargetError::NotReady(..))
        ));
    }
}
