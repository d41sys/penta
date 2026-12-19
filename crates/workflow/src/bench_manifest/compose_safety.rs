//! What a case's compose file may ask for before it is started.
//!
//! The compose file belongs to the benchmark, and the container CLI runs outside the OS sandbox,
//! so the file is read first and refused when it asks for access to the host: privileged mode,
//! the host's namespaces, extra capabilities, devices, security options, or any path outside the
//! case's own folder.

use std::path::{Component, Path};

use serde_yaml_ng::Value;

use super::lifecycle::LifecycleError;

/// Shown with every started stack that passed.
pub const SAFETY_NOTICE: &str = "The compose file was checked before it started: it asks for no privileged mode, host namespaces, extra capabilities, devices, security options, or paths outside its folder.";

/// A path the file names must stay inside the case's folder. Nothing that is computed at run
/// time (`$`) or reaches a user's home (`~`) can be checked, so it is refused as well.
fn inside(path: &str) -> bool {
    if path.is_empty() || path.contains(['$', '\0']) || path.starts_with('~') {
        return false;
    }
    let mut depth = 0_i32;
    for part in Path::new(path).components() {
        match part {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

fn as_str(v: &Value) -> Option<&str> {
    v.as_str()
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => matches!(s.to_ascii_lowercase().as_str(), "true" | "yes" | "on" | "1"),
        _ => false,
    }
}

fn non_empty(v: &Value) -> bool {
    match v {
        Value::Sequence(s) => !s.is_empty(),
        Value::Mapping(m) => !m.is_empty(),
        Value::Null => false,
        _ => true,
    }
}

/// A mount's source is a bind mount when it is a path; a bare name is a named volume.
fn is_path_source(src: &str) -> bool {
    src.starts_with(['/', '.', '~', '$']) || src.contains(['/', '\\'])
}

fn check_service(name: &str, svc: &Value, bad: &mut Vec<String>) {
    let mut refuse = |what: &str| bad.push(format!("service '{name}': {what}"));
    if svc.get("privileged").is_some_and(truthy) {
        refuse("privileged: true");
    }
    for key in ["pid", "ipc", "uts", "cgroup", "userns_mode"] {
        if svc.get(key).and_then(as_str) == Some("host") {
            refuse(&format!("{key}: host"));
        }
    }
    if let Some(mode) = svc.get("network_mode").and_then(as_str)
        && (mode == "host" || mode.starts_with("container:"))
    {
        refuse(&format!("network_mode: {mode}"));
    }
    for key in [
        "cap_add",
        "devices",
        "device_cgroup_rules",
        "security_opt",
        "extends",
        "provider",
    ] {
        if svc.get(key).is_some_and(non_empty) {
            refuse(key);
        }
    }
    match svc.get("env_file") {
        Some(Value::String(s)) if !inside(s) => {
            refuse(&format!("env_file outside the folder: {s}"))
        }
        Some(Value::Sequence(items)) => {
            for item in items {
                let path = item.as_str().or_else(|| item.get("path").and_then(as_str));
                if let Some(p) = path
                    && !inside(p)
                {
                    refuse(&format!("env_file outside the folder: {p}"));
                }
            }
        }
        _ => {}
    }
    if let Some(Value::Sequence(vols)) = svc.get("volumes") {
        for v in vols {
            let (source, bind) = match v {
                Value::String(s) => (s.split(':').next().unwrap_or_default().to_string(), true),
                Value::Mapping(_) => (
                    v.get("source")
                        .and_then(as_str)
                        .unwrap_or_default()
                        .to_string(),
                    v.get("type").and_then(as_str) == Some("bind"),
                ),
                _ => continue,
            };
            let named_volume_in_short_form =
                matches!(v, Value::String(_)) && !is_path_source(&source);
            if bind && !named_volume_in_short_form && !inside(&source) {
                refuse(&format!("a bind mount outside the folder: {source}"));
            }
        }
    }
    match svc.get("build") {
        Some(Value::String(ctx)) if !inside(ctx) => {
            refuse(&format!("a build context outside the folder: {ctx}"))
        }
        Some(b @ Value::Mapping(_)) => {
            if let Some(ctx) = b.get("context").and_then(as_str)
                && !inside(ctx)
            {
                refuse(&format!("a build context outside the folder: {ctx}"));
            }
            if let Some(f) = b.get("dockerfile").and_then(as_str)
                && !inside(f)
            {
                refuse(&format!("a dockerfile outside the folder: {f}"));
            }
            if let Some(Value::Mapping(extra)) = b.get("additional_contexts") {
                for (k, v) in extra {
                    let v = v.as_str().unwrap_or_default();
                    let from_image = v.starts_with("docker-image://") || v.starts_with("service:");
                    if !from_image && !inside(v) {
                        refuse(&format!(
                            "an additional build context outside the folder: {}",
                            k.as_str().unwrap_or("?")
                        ));
                    }
                }
            }
            if b.get("ssh").is_some_and(non_empty) {
                refuse("build ssh (the host's ssh agent)");
            }
        }
        _ => {}
    }
}

fn check_top_level(doc: &Value, bad: &mut Vec<String>) {
    if doc.get("include").is_some_and(non_empty) {
        bad.push("include".into());
    }
    for section in ["secrets", "configs"] {
        if let Some(Value::Mapping(items)) = doc.get(section) {
            for (name, def) in items {
                if let Some(f) = def.get("file").and_then(as_str)
                    && !inside(f)
                {
                    bad.push(format!(
                        "{section} '{}': a file outside the folder: {f}",
                        name.as_str().unwrap_or("?")
                    ));
                }
            }
        }
    }
    if let Some(Value::Mapping(vols)) = doc.get("volumes") {
        for (name, def) in vols {
            if let Some(dev) = def
                .get("driver_opts")
                .and_then(|o| o.get("device"))
                .and_then(as_str)
                && !inside(dev)
            {
                bad.push(format!(
                    "volume '{}': a device path outside the folder: {dev}",
                    name.as_str().unwrap_or("?")
                ));
            }
        }
    }
}

/// Checks the compose file `file` in `dir` and the `.env` beside it.
///
/// # Errors
/// The file cannot be read or parsed, or it asks for host access: every reason is listed.
pub fn check_compose(dir: &Path, file: &Path) -> Result<Vec<String>, LifecycleError> {
    let text = std::fs::read_to_string(dir.join(file))
        .map_err(|e| LifecycleError::Io(format!("{}: {e}", file.display())))?;
    let mut doc: Value = serde_yaml_ng::from_str(&text)
        .map_err(|e| LifecycleError::Io(format!("the compose file is not valid: {e}")))?;
    doc.apply_merge()
        .map_err(|e| LifecycleError::Io(format!("the compose file is not valid: {e}")))?;
    let mut bad = Vec::new();
    check_top_level(&doc, &mut bad);
    if let Some(Value::Mapping(services)) = doc.get("services") {
        for (name, svc) in services {
            check_service(name.as_str().unwrap_or("?"), svc, &mut bad);
        }
    }
    if let Ok(env) = std::fs::read_to_string(dir.join(".env"))
        && env
            .lines()
            .any(|l| l.trim_start().starts_with("COMPOSE_FILE"))
    {
        bad.push(".env sets COMPOSE_FILE".into());
    }
    if bad.is_empty() {
        Ok(vec![SAFETY_NOTICE.to_string()])
    } else {
        Err(LifecycleError::Unsafe(bad.join("; ")))
    }
}
