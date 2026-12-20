//! Kubernetes manifest rules. A file is split into YAML documents; each document that has an
//! `apiVersion` and a `kind` is checked as the workload or RBAC object it is. Values come from
//! the parsed document and lines from [`super::yamlpos`], so a finding points at the setting.

use serde_yaml_ng::Value;

use super::yamlpos::{YamlPositions, join};
use super::{Sink, is_secret_name};

/// Capabilities that give a container control of the node or the network.
const DANGEROUS_CAPS: [&str; 10] = [
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_READ_SEARCH",
    "DAC_OVERRIDE",
    "SYS_RAWIO",
    "BPF",
    "NET_RAW",
];

/// Node paths whose mount is a path to the node itself.
const SENSITIVE_HOST_PATHS: [&str; 9] = [
    "/",
    "/etc",
    "/proc",
    "/sys",
    "/root",
    "/var/lib/kubelet",
    "/var/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/crio/crio.sock",
];

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key)
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    get(v, key).and_then(Value::as_str)
}

fn truthy(v: &Value, key: &str) -> Option<bool> {
    get(v, key).and_then(Value::as_bool)
}

fn seq<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    get(v, key)
        .and_then(Value::as_sequence)
        .map_or(&[], Vec::as_slice)
}

/// Split into documents: `(first line of the document, its text)`.
fn documents(text: &str) -> Vec<(u32, String)> {
    let mut docs = Vec::new();
    let mut cur = String::new();
    let mut start = 1_u32;
    for (i, line) in text.lines().enumerate() {
        let n = u32::try_from(i + 1).unwrap_or(u32::MAX);
        if line.starts_with("---") || line.starts_with("...") {
            if !cur.trim().is_empty() {
                docs.push((start, std::mem::take(&mut cur)));
            }
            cur.clear();
            start = n + 1;
            // `--- # comment` and `--- !tag` carry nothing else.
            continue;
        }
        cur.push_str(line);
        cur.push('\n');
    }
    if !cur.trim().is_empty() {
        docs.push((start, cur));
    }
    docs
}

/// The line of the first line of the document that holds content (not blank, not a comment).
fn first_content_line(text: &str, first: u32) -> u32 {
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('#') {
            return first + u32::try_from(i).unwrap_or(0);
        }
    }
    first
}

struct Doc<'a> {
    value: &'a Value,
    pos: &'a YamlPositions,
    label: String,
    scope: u32,
}

impl Doc<'_> {
    /// Lines of `path`, or of the nearest enclosing setting.
    fn span(&self, path: &str) -> (u32, u32) {
        self.pos.find(path).unwrap_or((self.scope, self.scope))
    }

    /// Lines of exactly `path`, else of `fallback`.
    fn span_or(&self, path: &str, fallback: &str) -> (u32, u32) {
        self.pos.exact(path).unwrap_or_else(|| self.span(fallback))
    }
}

pub(super) fn check(sink: &mut Sink<'_>, text: &str) {
    for (first, doc_text) in documents(text) {
        let Ok(value) = serde_yaml_ng::from_str::<Value>(&doc_text) else {
            continue;
        };
        let (Some(kind), Some(_)) = (text_of(&value, "kind"), text_of(&value, "apiVersion")) else {
            continue;
        };
        let name = value
            .get("metadata")
            .and_then(|m| text_of(m, "name"))
            .unwrap_or("(unnamed)");
        let pos = YamlPositions::index(&doc_text, first);
        let doc = Doc {
            value: &value,
            pos: &pos,
            label: format!("{kind}/{name}"),
            scope: first_content_line(&doc_text, first),
        };
        match kind {
            "Pod" => check_pod_spec(sink, &doc, "spec"),
            "Deployment"
            | "StatefulSet"
            | "DaemonSet"
            | "ReplicaSet"
            | "ReplicationController"
            | "Job" => check_pod_spec(sink, &doc, "spec/template/spec"),
            "CronJob" => check_pod_spec(sink, &doc, "spec/jobTemplate/spec/template/spec"),
            "Role" | "ClusterRole" => check_role(sink, &doc),
            "RoleBinding" | "ClusterRoleBinding" => check_binding(sink, &doc),
            _ => {}
        }
    }
}

fn text_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    text(v, key)
}

fn node<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for seg in path.split('/') {
        cur = match seg.parse::<usize>() {
            Ok(i) => cur.as_sequence()?.get(i)?,
            Err(_) => cur.get(seg.replace('\u{1}', "/").as_str())?,
        };
    }
    Some(cur)
}

fn check_pod_spec(sink: &mut Sink<'_>, doc: &Doc<'_>, spec_path: &str) {
    let Some(spec) = node(doc.value, spec_path) else {
        return;
    };
    let scope = doc.scope;
    let label = doc.label.as_str();

    let ns = doc
        .value
        .get("metadata")
        .and_then(|m| text_of(m, "namespace"));
    if matches!(ns, None | Some("default")) {
        let at = doc.span_or("metadata/namespace", "metadata");
        sink.push(
            "IAC-K8S-016",
            label,
            at,
            scope,
            "The workload runs in the default namespace.",
            None,
        );
    }
    for (key, rule, what) in [
        ("hostNetwork", "IAC-K8S-004", "hostNetwork"),
        ("hostPID", "IAC-K8S-005", "hostPID"),
        ("hostIPC", "IAC-K8S-006", "hostIPC"),
    ] {
        if truthy(spec, key) == Some(true) {
            sink.push(
                rule,
                label,
                doc.span(&join(spec_path, key)),
                scope,
                format!("`{what}: true` shares the node's namespace with the pod."),
                None,
            );
        }
    }
    for (i, vol) in seq(spec, "volumes").iter().enumerate() {
        let Some(host) = vol.get("hostPath") else {
            continue;
        };
        let vol_path = format!("{}/{i}/hostPath", join(spec_path, "volumes"));
        let path = text_of(host, "path").unwrap_or("");
        let normalized = if path.len() > 1 {
            path.trim_end_matches('/')
        } else {
            path
        };
        if SENSITIVE_HOST_PATHS.contains(&normalized) {
            sink.push(
                "IAC-K8S-008",
                label,
                doc.span(&vol_path),
                scope,
                format!("The pod mounts the node path `{path}`."),
                None,
            );
        } else {
            sink.push(
                "IAC-K8S-007",
                label,
                doc.span(&vol_path),
                scope,
                format!("The pod mounts the node path `{path}`."),
                None,
            );
        }
    }
    let pod_sc = get(spec, "securityContext");
    for key in ["containers", "initContainers"] {
        for (i, c) in seq(spec, key).iter().enumerate() {
            let cpath = format!("{}/{i}", join(spec_path, key));
            check_container(sink, doc, c, &cpath, pod_sc);
        }
    }
}

fn is_tag_unpinned(image: &str) -> Option<&'static str> {
    if image.is_empty() || image.contains('$') || image.contains("@sha256:") {
        return None;
    }
    let name = image.rsplit('/').next().unwrap_or(image);
    match name.split_once(':') {
        None => Some("has no tag"),
        Some((_, "latest")) => Some("uses the `latest` tag"),
        Some(_) => None,
    }
}

fn check_container(
    sink: &mut Sink<'_>,
    doc: &Doc<'_>,
    c: &Value,
    cpath: &str,
    pod_sc: Option<&Value>,
) {
    let scope = doc.scope;
    let label = format!(
        "{} container `{}`",
        doc.label,
        text_of(c, "name").unwrap_or("?")
    );
    let sc = get(c, "securityContext");
    let sc_path = join(cpath, "securityContext");
    let sc_flag = |key: &str| sc.and_then(|s| truthy(s, key));

    if sc_flag("privileged") == Some(true) {
        sink.push(
            "IAC-K8S-001",
            &label,
            doc.span(&join(&sc_path, "privileged")),
            scope,
            "The container is privileged: it has every device and capability of the node.",
            None,
        );
    }
    match sc_flag("allowPrivilegeEscalation") {
        Some(false) => {}
        Some(true) => sink.push(
            "IAC-K8S-002",
            &label,
            doc.span(&join(&sc_path, "allowPrivilegeEscalation")),
            scope,
            "`allowPrivilegeEscalation: true` lets a process gain more privileges than its parent.",
            None,
        ),
        None => sink.push(
            "IAC-K8S-002",
            &label,
            doc.span_or(&sc_path, cpath),
            scope,
            "`allowPrivilegeEscalation` is not set to false (the default is true).",
            None,
        ),
    }

    let pod_flag = |key: &str| pod_sc.and_then(|s| truthy(s, key));
    let run_as_user = sc
        .and_then(|s| get(s, "runAsUser"))
        .or_else(|| pod_sc.and_then(|s| get(s, "runAsUser")))
        .and_then(Value::as_i64);
    let run_as_non_root = sc_flag("runAsNonRoot").or_else(|| pod_flag("runAsNonRoot"));
    if run_as_user == Some(0) {
        sink.push(
            "IAC-K8S-003",
            &label,
            doc.span(&join(&sc_path, "runAsUser")),
            scope,
            "`runAsUser: 0` runs the container as root.",
            None,
        );
    } else if run_as_non_root != Some(true) && !run_as_user.is_some_and(|u| u > 0) {
        sink.push(
            "IAC-K8S-003",
            &label,
            doc.span_or(&sc_path, cpath),
            scope,
            "Neither `runAsNonRoot: true` nor a non-zero `runAsUser` is set.",
            None,
        );
    }

    if sc_flag("readOnlyRootFilesystem") != Some(true) {
        sink.push(
            "IAC-K8S-012",
            &label,
            doc.span_or(&sc_path, cpath),
            scope,
            "`readOnlyRootFilesystem` is not true.",
            None,
        );
    }

    let caps = sc.and_then(|s| get(s, "capabilities"));
    let added: Vec<&str> = caps
        .map(|c| seq(c, "add"))
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let bad: Vec<&&str> = added
        .iter()
        .filter(|a| DANGEROUS_CAPS.contains(&a.to_ascii_uppercase().as_str()))
        .collect();
    if !bad.is_empty() {
        sink.push(
            "IAC-K8S-009",
            &label,
            doc.span(&join(&join(&sc_path, "capabilities"), "add")),
            scope,
            format!(
                "Capabilities added: {}.",
                bad.iter()
                    .map(|c| format!("`{c}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            None,
        );
    }
    let drops_all = caps
        .map(|c| seq(c, "drop"))
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .any(|d| d.eq_ignore_ascii_case("ALL"));
    if !drops_all {
        sink.push(
            "IAC-K8S-010",
            &label,
            doc.span_or(&sc_path, cpath),
            scope,
            "The container does not drop ALL capabilities.",
            None,
        );
    }

    let seccomp = sc
        .and_then(|s| get(s, "seccompProfile"))
        .or_else(|| pod_sc.and_then(|s| get(s, "seccompProfile")))
        .and_then(|p| text_of(p, "type"));
    if !matches!(seccomp, Some("RuntimeDefault" | "Localhost")) {
        sink.push(
            "IAC-K8S-017",
            &label,
            doc.span_or(&sc_path, cpath),
            scope,
            match seccomp {
                Some(t) => format!("The seccomp profile is `{t}`."),
                None => "No seccomp profile is set.".to_string(),
            },
            None,
        );
    }

    let limits = c.get("resources").and_then(|r| get(r, "limits"));
    let has = |k: &str| limits.is_some_and(|l| get(l, k).is_some());
    if !(has("cpu") && has("memory")) {
        sink.push(
            "IAC-K8S-011",
            &label,
            doc.span_or(&join(cpath, "resources"), cpath),
            scope,
            "The container sets no CPU and memory limit.",
            None,
        );
    }

    if let Some(image) = text_of(c, "image")
        && let Some(why) = is_tag_unpinned(image)
    {
        sink.push(
            "IAC-K8S-013",
            &label,
            doc.span(&join(cpath, "image")),
            scope,
            format!("Image `{image}` {why}."),
            None,
        );
    }

    for (i, port) in seq(c, "ports").iter().enumerate() {
        if get(port, "hostPort").is_some() {
            sink.push(
                "IAC-K8S-015",
                &label,
                doc.span(&format!("{}/{i}/hostPort", join(cpath, "ports"))),
                scope,
                "The container binds a port on the node.",
                None,
            );
        }
    }

    for (i, env) in seq(c, "env").iter().enumerate() {
        let (Some(name), Some(value)) = (text_of(env, "name"), text_of(env, "value")) else {
            continue;
        };
        if is_secret_name(name) && !value.is_empty() && get(env, "valueFrom").is_none() {
            sink.push(
                "IAC-K8S-014",
                &label,
                doc.span(&format!("{}/{i}", join(cpath, "env"))),
                scope,
                format!("`{name}` is set to a literal value."),
                Some(format!("name: {name}, value: ***")),
            );
        }
    }
}

fn check_role(sink: &mut Sink<'_>, doc: &Doc<'_>) {
    for (i, rule) in seq(doc.value, "rules").iter().enumerate() {
        let wild = |key: &str| seq(rule, key).iter().any(|v| v.as_str() == Some("*"));
        let (verbs, resources) = (wild("verbs"), wild("resources"));
        if verbs || resources {
            let what = match (verbs, resources) {
                (true, true) => "every verb on every resource",
                (true, false) => "every verb",
                _ => "every resource",
            };
            sink.push(
                "IAC-K8S-018",
                &doc.label,
                doc.span(&format!("rules/{i}")),
                doc.scope,
                format!("The rule grants {what}."),
                None,
            );
        }
    }
}

fn check_binding(sink: &mut Sink<'_>, doc: &Doc<'_>) {
    let Some(role) = doc.value.get("roleRef") else {
        return;
    };
    if text_of(role, "name") != Some("cluster-admin") {
        return;
    }
    let subjects = seq(doc.value, "subjects");
    let user_subject = subjects.iter().any(|s| {
        let name = text_of(s, "name").unwrap_or("");
        !name.starts_with("system:")
    });
    if user_subject {
        sink.push(
            "IAC-K8S-019",
            &doc.label,
            doc.span("roleRef"),
            doc.scope,
            "cluster-admin is bound to a subject that is not a system account.",
            None,
        );
    }
}
