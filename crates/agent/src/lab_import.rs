//! Import a compose-based vulnerable-environment index into lab catalogue entries.
//!
//! The index is a local checkout or a tar archive with one folder per environment
//! (`<product>/<folder>/docker-compose.yml`). Folders named after a CVE give the CVE id. Every
//! image has to be pinned by digest, either already in the compose file or through a lock of
//! `image:tag -> sha256:...`; the importer never invents a digest. Whatever the lab allowlist
//! refuses (build steps, host mounts, privileged mode) is skipped with the lab's own reason, so
//! an imported entry is one `penta poc up` can actually start.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use lab::TargetOptions;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};
use thiserror::Error;

use crate::knowledge::validate_cve_id;
use crate::lab_catalog::{CatalogEntry, Category, Probe};

const MAX_COMPOSE_BYTES: u64 = 256 * 1024;
const MAX_FILES: usize = 4_000;
/// Port of a JVM debugger some environments publish next to the product.
const DEBUG_PORT: u16 = 5005;

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("{0}")]
    Io(String),
    #[error("the index holds more than {MAX_FILES} compose files")]
    TooMany,
}

/// One compose file of the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexFile {
    /// `<product>/<folder>`.
    pub source: String,
    pub compose: String,
}

fn is_compose_name(name: &str) -> bool {
    matches!(
        name,
        "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml"
    )
}

/// The compose files of a checkout: `<root>/<product>/<folder>/docker-compose.yml`.
pub fn read_checkout(root: &Path) -> Result<Vec<IndexFile>, ImportError> {
    let io = |p: &Path, e: std::io::Error| ImportError::Io(format!("{}: {e}", p.display()));
    let subdirs = |dir: &Path| -> Result<Vec<std::path::PathBuf>, ImportError> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|e| io(dir, e))? {
            let entry = entry.map_err(|e| io(dir, e))?;
            // A symlink could lead out of the checkout; it is not followed.
            if entry.file_type().map_err(|e| io(dir, e))?.is_dir() {
                out.push(entry.path());
            }
        }
        out.sort();
        Ok(out)
    };
    let mut files = Vec::new();
    for product in subdirs(root)? {
        for folder in subdirs(&product)? {
            for name in ["docker-compose.yml", "docker-compose.yaml", "compose.yml"] {
                let path = folder.join(name);
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.is_file() || meta.len() > MAX_COMPOSE_BYTES {
                    continue;
                }
                let compose = std::fs::read_to_string(&path).map_err(|e| io(&path, e))?;
                let (Some(p), Some(f)) = (product.file_name(), folder.file_name()) else {
                    continue;
                };
                files.push(IndexFile {
                    source: format!("{}/{}", p.to_string_lossy(), f.to_string_lossy()),
                    compose,
                });
                if files.len() > MAX_FILES {
                    return Err(ImportError::TooMany);
                }
                break;
            }
        }
    }
    Ok(files)
}

/// The compose files of a `.tar`, `.tar.gz` or `.tgz` archive, wherever the archive root is.
pub fn read_archive(path: &Path) -> Result<Vec<IndexFile>, ImportError> {
    let io = |e: std::io::Error| ImportError::Io(format!("{}: {e}", path.display()));
    let file = std::fs::File::open(path).map_err(io)?;
    let name = path.to_string_lossy().to_ascii_lowercase();
    let reader: Box<dyn Read> = if name.ends_with(".gz") || name.ends_with(".tgz") {
        Box::new(flate2::read::GzDecoder::new(file))
    } else {
        Box::new(file)
    };
    let mut archive = tar::Archive::new(reader);
    let mut files = Vec::new();
    for entry in archive.entries().map_err(io)? {
        let mut entry = entry.map_err(io)?;
        if !entry.header().entry_type().is_file() || entry.size() > MAX_COMPOSE_BYTES {
            continue;
        }
        let entry_path = entry.path().map_err(io)?.into_owned();
        let parts: Vec<String> = entry_path
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        let [.., product, folder, file_name] = parts.as_slice() else {
            continue;
        };
        if !is_compose_name(file_name) {
            continue;
        }
        let mut compose = String::new();
        entry.read_to_string(&mut compose).map_err(io)?;
        files.push(IndexFile {
            source: format!("{product}/{folder}"),
            compose,
        });
        if files.len() > MAX_FILES {
            return Err(ImportError::TooMany);
        }
    }
    files.sort_by(|a, b| a.source.cmp(&b.source));
    files.dedup_by(|a, b| a.source == b.source);
    Ok(files)
}

/// What a curator adds to one index folder: the facts the compose file does not hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overlay {
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub category: Option<Category>,
    /// CVE ids beyond the one the folder is named after.
    #[serde(default)]
    pub cves: Vec<String>,
    /// A published image (`repo:tag`) to use instead of the compose file's services, for a
    /// folder that builds its image locally.
    #[serde(default)]
    pub image: Option<String>,
    /// The service that is probed, by name.
    #[serde(default)]
    pub primary: Option<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub ready_path: Option<String>,
    #[serde(default)]
    pub probe: Option<Probe>,
}

/// A folder that did not become an entry, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub source: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Imported {
    pub entries: Vec<CatalogEntry>,
    pub skipped: Vec<Skipped>,
}

/// `image:tag` or `image` split into the repository and the tag.
fn split_tag(image: &str) -> (&str, Option<&str>) {
    let last_slash = image.rfind('/').map_or(0, |i| i + 1);
    match image[last_slash..].rfind(':') {
        Some(i) => (&image[..last_slash + i], Some(&image[last_slash + i + 1..])),
        None => (image, None),
    }
}

/// `image` pinned by digest from the lock, or already pinned.
fn pin(image: &str, digests: &BTreeMap<String, String>) -> Result<String, String> {
    if image.contains("@sha256:") {
        return Ok(image.to_string());
    }
    let key = if split_tag(image).1.is_some() {
        image.to_string()
    } else {
        format!("{image}:latest")
    };
    let digest = digests
        .get(&key)
        .ok_or_else(|| format!("{image} is not pinned and the digest lock has no entry for it"))?;
    Ok(format!("{}@{digest}", split_tag(image).0))
}

fn category_guess(product: &str) -> Category {
    const DB: &[&str] = &[
        "mysql",
        "postgres",
        "redis",
        "mongo",
        "couchdb",
        "influxdb",
        "neo4j",
        "elasticsearch",
        "oracle",
        "mariadb",
        "h2database",
        "opentsdb",
        "memcached",
    ];
    const CMS: &[&str] = &[
        "wordpress",
        "drupal",
        "joomla",
        "cmsms",
        "craftcms",
        "discuz",
        "ecshop",
        "magento",
        "tikiwiki",
        "owncloud",
        "showdoc",
        "v2board",
    ];
    const WEB: &[&str] = &[
        "nginx",
        "httpd",
        "apache",
        "jetty",
        "mini_httpd",
        "goahead",
        "appweb",
        "caddy",
        "lighttpd",
        "php",
        "tomcat",
    ];
    const MIDDLEWARE: &[&str] = &[
        "activemq",
        "rocketmq",
        "kafka",
        "solr",
        "flink",
        "druid",
        "dubbo",
        "zookeeper",
        "jboss",
        "weblogic",
        "glassfish",
        "nacos",
        "jenkins",
        "nexus",
        "spark",
        "hadoop",
        "airflow",
        "apisix",
        "shiro",
        "struts2",
        "spring",
    ];
    let p = product.to_ascii_lowercase();
    let any = |list: &[&str]| list.iter().any(|k| p.contains(k));
    if any(DB) {
        Category::Database
    } else if any(CMS) {
        Category::Cms
    } else if any(WEB) {
        Category::Web
    } else if any(MIDDLEWARE) {
        Category::Middleware
    } else {
        Category::Application
    }
}

/// Container ports a service publishes, in order, without the debugger port.
fn published_ports(service: &Mapping) -> Vec<u16> {
    let mut out = Vec::new();
    for item in service
        .get("ports")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
    {
        let port = match item {
            Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
            Value::String(s) => s
                .split('/')
                .next()
                .and_then(|m| m.rsplit(':').next())
                .and_then(|p| p.parse().ok()),
            Value::Mapping(m) => m
                .get("target")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok()),
            _ => None,
        };
        if let Some(p) = port
            && p != DEBUG_PORT
            && !out.contains(&p)
        {
            out.push(p);
        }
    }
    out
}

/// Services whose image is a shared database or cache, which is never the probed product.
fn is_sidecar_image(image: &str) -> bool {
    let repo = split_tag(image).0.rsplit('/').next().unwrap_or("");
    matches!(
        repo,
        "mysql" | "mariadb" | "postgres" | "postgis" | "redis" | "mongo" | "zookeeper" | "etcd"
    )
}

/// Whether an environment variable holds a credential the services share.
fn is_secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    // `MYSQL_ALLOW_EMPTY_PASSWORD`, `MYSQL_RANDOM_ROOT_PASSWORD` and `*_FILE` are switches or
    // paths, not the credential itself.
    (upper.contains("PASSWORD") || upper.contains("SECRET"))
        && !upper.contains("ALLOW_EMPTY")
        && !upper.contains("RANDOM")
        && !upper.ends_with("_FILE")
}

/// Replace the value of every credential variable in `svc`'s environment with
/// [`lab::LAB_SECRET_PLACEHOLDER`], so the catalogue holds no fixed password and each run gets
/// its own. Every service gets the same placeholder, so an app and its database still agree.
fn share_secrets(svc: &mut Mapping) {
    let Some(env) = svc.get_mut("environment") else {
        return;
    };
    match env {
        Value::Sequence(items) => {
            for item in items.iter_mut() {
                let Some((name, _)) = item.as_str().and_then(|s| s.split_once('=')) else {
                    continue;
                };
                if is_secret_name(name) {
                    *item = Value::String(format!("{name}={}", lab::LAB_SECRET_PLACEHOLDER));
                }
            }
        }
        Value::Mapping(vars) => {
            for (name, value) in vars.iter_mut() {
                if name.as_str().is_some_and(is_secret_name) && !value.is_null() {
                    *value = Value::String(lab::LAB_SECRET_PLACEHOLDER.to_string());
                }
            }
        }
        _ => {}
    }
}

fn str_key(s: &str) -> Value {
    Value::String(s.to_string())
}

struct Plan {
    yaml: String,
    primary_image: String,
    /// The tag the index gave the probed image, which usually is the product version.
    primary_tag: Option<String>,
    primary_ports: Vec<u16>,
    single: bool,
}

/// The pinned compose project of one folder: from the overlay's image, or from the compose file.
fn plan(
    file: &IndexFile,
    overlay: &Overlay,
    digests: &BTreeMap<String, String>,
) -> Result<Plan, String> {
    if let Some(tag_ref) = &overlay.image {
        if overlay.ports.is_empty() {
            return Err("the overlay names an image but no ports".to_string());
        }
        let image = pin(tag_ref, digests)?;
        let ports = overlay.ports.clone();
        return Ok(Plan {
            yaml: String::new(),
            primary_image: image,
            primary_tag: split_tag(tag_ref).1.map(str::to_string),
            primary_ports: ports,
            single: true,
        });
    }
    let doc: Value =
        serde_yaml_ng::from_str(&file.compose).map_err(|e| format!("not valid YAML: {e}"))?;
    let mut root = doc
        .as_mapping()
        .cloned()
        .ok_or("the compose file is not a mapping")?;
    let mut services = root
        .get("services")
        .and_then(Value::as_mapping)
        .cloned()
        .ok_or("the compose file has no services")?;
    let mut primary: Option<(String, Option<String>, Vec<u16>)> = None;
    let names: Vec<String> = services
        .keys()
        .filter_map(|k| k.as_str().map(str::to_string))
        .collect();
    for name in &names {
        let svc = services
            .get_mut(name.as_str())
            .and_then(Value::as_mapping_mut)
            .ok_or_else(|| format!("service {name} is not a mapping"))?;
        if svc.contains_key("build") {
            return Err(format!(
                "service {name} is built from source; there is no published image to pin"
            ));
        }
        let image = svc
            .get("image")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("service {name} has no image"))?
            .to_string();
        let pinned = pin(&image, digests)?;
        svc.insert(str_key("image"), Value::String(pinned.clone()));
        share_secrets(svc);
        let ports = published_ports(svc);
        let wanted = match &overlay.primary {
            Some(p) => p == name,
            None => !ports.is_empty() && !is_sidecar_image(&image),
        };
        if wanted && primary.is_none() {
            primary = Some((pinned, split_tag(&image).1.map(str::to_string), ports));
        }
    }
    let (primary_image, primary_tag, mut primary_ports) =
        primary.ok_or("no service publishes a port")?;
    if !overlay.ports.is_empty() {
        primary_ports.clone_from(&overlay.ports);
    }
    if primary_ports.is_empty() {
        return Err("the probed service publishes no port".to_string());
    }
    let single = services.len() == 1
        && services.values().all(|s| {
            s.as_mapping().is_some_and(|m| {
                m.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        Some("image" | "ports" | "expose" | "restart" | "container_name")
                    )
                })
            })
        });
    root.insert(str_key("services"), Value::Mapping(services));
    root.remove("version");
    let yaml = serde_yaml_ng::to_string(&Value::Mapping(root)).map_err(|e| e.to_string())?;
    Ok(Plan {
        yaml,
        primary_image,
        primary_tag,
        primary_ports,
        single,
    })
}

/// Turn the compose files of an index into catalogue entries.
///
/// With `curated_only`, folders that `overlay` does not mention are left out, so a shipped set
/// holds only entries a person described and checked.
#[must_use]
pub fn import(
    files: &[IndexFile],
    digests: &BTreeMap<String, String>,
    overlay: &BTreeMap<String, Overlay>,
    curated_only: bool,
) -> Imported {
    let mut out = Imported::default();
    for file in files {
        let skip = |out: &mut Imported, reason: String| {
            out.skipped.push(Skipped {
                source: file.source.clone(),
                reason,
            });
        };
        let o = overlay.get(&file.source);
        if curated_only && o.is_none() {
            skip(&mut out, "not in the curated overlay".to_string());
            continue;
        }
        let o = o.cloned().unwrap_or_default();
        let (product, folder) = file.source.split_once('/').unwrap_or((&file.source, ""));
        let mut cves: Vec<String> = Vec::new();
        for raw in std::iter::once(folder).chain(o.cves.iter().map(String::as_str)) {
            if let Ok(id) = validate_cve_id(raw)
                && !cves.contains(&id)
            {
                cves.push(id);
            }
        }
        if cves.is_empty() {
            skip(&mut out, "the folder names no CVE id".to_string());
            continue;
        }
        let planned = match plan(file, &o, digests) {
            Ok(p) => p,
            Err(e) => {
                skip(&mut out, e);
                continue;
            }
        };
        let version = o.version.clone().unwrap_or_else(|| {
            planned
                .primary_tag
                .filter(|t| t.starts_with(|c: char| c.is_ascii_digit()))
                .unwrap_or_default()
        });
        let entry = CatalogEntry {
            names: if o.names.is_empty() {
                vec![product.to_ascii_lowercase()]
            } else {
                o.names.clone()
            },
            version,
            image: planned.primary_image,
            ports: planned.primary_ports,
            cves,
            category: o.category.unwrap_or_else(|| category_guess(product)),
            compose: (!planned.single).then_some(planned.yaml),
            probe: o.probe.clone(),
            ready_path: o.ready_path.clone().unwrap_or_else(|| "/".to_string()),
            source: Some(file.source.clone()),
            verified_on: None,
        };
        if let Err(e) =
            lab::validate_compose(&entry.compose_or_image_yaml(), TargetOptions::default())
        {
            skip(&mut out, e.to_string());
            continue;
        }
        out.entries.push(entry);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "sha256:a6c32432b1ed40818488e238769e962a4151ef3b74b54416d9d5d396ba8cab5f";

    fn file(source: &str, compose: &str) -> IndexFile {
        IndexFile {
            source: source.into(),
            compose: compose.into(),
        }
    }

    fn lock() -> BTreeMap<String, String> {
        [
            ("vulhub/app:1.2.3", HASH),
            ("mysql:5.7", HASH),
            ("vulhub/mounted:1.0", HASH),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    #[test]
    fn a_single_pinned_image_becomes_an_image_entry_with_its_cve_and_ports() {
        let got = import(
            &[file(
                "app/CVE-2021-41773",
                "version: '2'\nservices:\n web:\n  image: vulhub/app:1.2.3\n  ports:\n   - \"8080:80\"\n   - \"5005:5005\"\n",
            )],
            &lock(),
            &BTreeMap::new(),
            false,
        );
        assert!(got.skipped.is_empty(), "{:?}", got.skipped);
        let e = &got.entries[0];
        assert_eq!(e.cves, ["CVE-2021-41773"]);
        assert_eq!(e.image, format!("vulhub/app@{HASH}"));
        assert_eq!(e.ports, [80], "the debugger port is not a product port");
        assert_eq!(e.version, "1.2.3");
        assert!(e.compose.is_none());
        assert_eq!(e.source.as_deref(), Some("app/CVE-2021-41773"));
    }

    #[test]
    fn a_project_with_a_database_stays_a_compose_entry_with_every_image_pinned() {
        let got = import(
            &[file(
                "app/CVE-2022-0001",
                "services:\n db:\n  image: mysql:5.7\n  environment:\n   MYSQL_ROOT_PASSWORD: hunter2\n   MYSQL_ALLOW_EMPTY_PASSWORD: 'no'\n web:\n  image: vulhub/app:1.2.3\n  ports: ['8080:80']\n  depends_on: [db]\n  environment:\n  - APP_DB_PASSWORD=hunter2\n  - APP_DB_USER=root\n",
            )],
            &lock(),
            &BTreeMap::new(),
            false,
        );
        assert!(got.skipped.is_empty(), "{:?}", got.skipped);
        let e = &got.entries[0];
        assert_eq!(
            e.image,
            format!("vulhub/app@{HASH}"),
            "the database is not probed"
        );
        let yaml = e.compose.as_deref().unwrap_or_default();
        assert!(yaml.contains(&format!("mysql@{HASH}")) && !yaml.contains("mysql:5.7"));
        assert!(!yaml.contains("hunter2"), "no fixed password ships: {yaml}");
        assert_eq!(
            yaml.matches(lab::LAB_SECRET_PLACEHOLDER).count(),
            2,
            "{yaml}"
        );
        assert!(yaml.contains("APP_DB_USER=root"), "{yaml}");
        assert!(
            yaml.lines()
                .any(|l| l.contains("MYSQL_ALLOW_EMPTY_PASSWORD") && l.contains("no")),
            "a switch is not a credential: {yaml}"
        );
    }

    #[test]
    fn what_cannot_be_started_is_skipped_with_the_reason() {
        let skipped = |compose: &str, folder: &str| {
            import(&[file(folder, compose)], &lock(), &BTreeMap::new(), false)
                .skipped
                .into_iter()
                .map(|s| s.reason)
                .next()
                .unwrap_or_default()
        };
        assert!(
            skipped(
                "services:\n a:\n  build: .\n  ports: ['80:80']\n",
                "x/CVE-2021-0001"
            )
            .contains("built from source")
        );
        assert!(
            skipped(
                "services:\n a:\n  image: vulhub/unknown:9\n  ports: ['80:80']\n",
                "x/CVE-2021-0002"
            )
            .contains("digest lock")
        );
        assert!(
            skipped(
                "services:\n a:\n  image: vulhub/mounted:1.0\n  ports: ['80:80']\n  volumes: ['./conf:/etc/conf']\n",
                "x/CVE-2021-0003"
            )
            .contains("host path")
        );
        assert!(
            skipped(
                "services:\n a:\n  image: vulhub/app:1.2.3\n  ports: ['80:80']\n",
                "x/no-cve-here"
            )
            .contains("no CVE")
        );
    }

    #[test]
    fn the_overlay_adds_probe_cves_and_a_published_image_for_a_locally_built_folder() {
        let overlay: BTreeMap<String, Overlay> = [(
            "x/CVE-2021-0001".to_string(),
            Overlay {
                image: Some("vulhub/app:1.2.3".into()),
                ports: vec![80],
                cves: vec!["cve-2021-0009".into()],
                category: Some(Category::Web),
                names: vec!["App Server".into()],
                ..Overlay::default()
            },
        )]
        .into();
        let got = import(
            &[
                file(
                    "x/CVE-2021-0001",
                    "services:\n a:\n  build: .\n  ports: ['80:80']\n",
                ),
                file(
                    "x/CVE-2021-0002",
                    "services:\n a:\n  image: vulhub/app:1.2.3\n  ports: ['80:80']\n",
                ),
            ],
            &lock(),
            &overlay,
            true,
        );
        assert_eq!(got.entries.len(), 1);
        assert_eq!(got.entries[0].cves, ["CVE-2021-0001", "CVE-2021-0009"]);
        assert_eq!(got.entries[0].category, Category::Web);
        assert_eq!(got.skipped.len(), 1);
        assert!(got.skipped[0].reason.contains("overlay"));
    }

    #[test]
    fn a_checkout_and_an_archive_yield_the_same_compose_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-lab-import-{}", std::process::id()));
        let folder = dir.join("root").join("app").join("CVE-2021-41773");
        std::fs::create_dir_all(&folder)?;
        std::fs::write(folder.join("docker-compose.yml"), "services: {}\n")?;
        std::fs::create_dir_all(dir.join("root").join("app").join("empty"))?;
        let checkout = read_checkout(&dir.join("root"))?;
        assert_eq!(checkout.len(), 1);
        assert_eq!(checkout[0].source, "app/CVE-2021-41773");

        let tar_path = dir.join("index.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&tar_path)?);
        builder.append_dir_all("vulhub-master", dir.join("root"))?;
        builder.finish()?;
        let archived = read_archive(&tar_path)?;
        assert_eq!(archived, checkout);
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
