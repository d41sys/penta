//! What a plugin may do on this computer, from its manifest, in plain words: the hosts it
//! reaches, the folders it uses, the programs it starts and the secrets it is given. The detail
//! part shows it as the full list, and the install
//! confirmation names every line before anything is written.

use plugins::{IngestTarget, PluginManifest};
use weft::kit::Tone;
use weft::{Align, Cx, El, col, row};

use crate::App;
use ui::{self, Tokens, text as role};

/// A kind of access; a badge in a list is one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Area {
    Network,
    Files,
    Shell,
    Secrets,
}

impl Area {
    pub fn label(self) -> &'static str {
        match self {
            Self::Network => "Network",
            Self::Files => "Files",
            Self::Shell => "Shell",
            Self::Secrets => "Secrets",
        }
    }
}

/// One line of what a plugin may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Permission {
    pub area: Area,
    pub words: String,
    /// It reaches past what the operator already controls (the proxy, the run folder).
    pub wide: bool,
    /// It names a web address that cannot be read, so it cannot be worded: the line shows the
    /// address as written and the plugin cannot be installed from this dialog.
    pub unreadable: bool,
}

/// The host of `url` as the network reads it (with its port when it is not the scheme's
/// default); `None` for a web address that does not parse or has no host. Parsed with `url`,
/// never by hand: `https://evil.example?@good.example/` reaches `evil.example`.
fn host_of(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str().filter(|h| !h.is_empty())?;
    Some(match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

/// Whether any line is about an address that could not be read.
pub(super) fn unreadable(perms: &[Permission]) -> bool {
    perms.iter().any(|p| p.unreadable)
}

/// The registry a container image comes from: its first segment when Docker reads it as a
/// host (it has a dot or a port, or is `localhost`), else Docker Hub.
fn registry_of(image: &str) -> String {
    match image.split_once('/') {
        Some((first, _)) if first.contains('.') || first.contains(':') || first == "localhost" => {
            first.to_string()
        }
        _ => "Docker Hub".to_string(),
    }
}

/// Everything `m` may do, one line each, in a fixed order: network, files, shell, secrets.
pub(super) fn of(m: &PluginManifest) -> Vec<Permission> {
    let mut out = Vec::new();
    let mut add = |area: Area, words: String, wide: bool| {
        out.push(Permission {
            area,
            words,
            wide,
            unreadable: false,
        });
    };
    let rt = &m.runtime;

    match rt.network.as_str() {
        "proxy_required" => add(
            Area::Network,
            "Reaches hosts in your scope, through the Penta proxy.".to_string(),
            false,
        ),
        "direct" => add(
            Area::Network,
            "Reaches any host directly, not through the Penta proxy: its traffic is not recorded and your scope does not limit it."
                .to_string(),
            true,
        ),
        _ => {}
    }
    let setup: Vec<&str> = m
        .actions
        .iter()
        .filter(|a| a.setup)
        .map(|a| a.name.as_str())
        .collect();
    if !setup.is_empty() && rt.network != "direct" {
        add(
            Area::Network,
            format!(
                "Reaches any host directly, not through the Penta proxy, while it runs its setup steps: {}.",
                setup.join(", ")
            ),
            true,
        );
    }
    // A web address the plugin names is worded by its host; one that cannot be read is shown
    // as written and marked, never guessed at.
    let mut unread: Vec<Permission> = Vec::new();
    let mut unread_line = |what: &str, raw: &str| {
        unread.push(Permission {
            area: Area::Network,
            words: format!("{what} {raw} (could not be read)."),
            wide: true,
            unreadable: true,
        });
    };
    if let Some(source) = &m.source {
        match host_of(&source.git) {
            Some(host) => add(
                Area::Network,
                format!("Fetches its source from {host} when it is installed."),
                false,
            ),
            None => unread_line("Fetches its source from", &source.git),
        }
    }
    if let Some(binary) = &rt.binary {
        let mut hosts: Vec<String> = Vec::new();
        for artifact in binary.artifacts.values() {
            match host_of(&artifact.url) {
                Some(host) => hosts.push(host),
                None => unread_line("Downloads its program from", &artifact.url),
            }
        }
        hosts.sort();
        hosts.dedup();
        if !hosts.is_empty() {
            add(
                Area::Network,
                format!("Downloads its program from {}.", hosts.join(", ")),
                false,
            );
        }
    }
    if let Some(container) = &rt.container {
        add(
            Area::Network,
            format!(
                "Pulls its container image from {}.",
                registry_of(&container.image)
            ),
            false,
        );
    }
    if let Some(url) = rt.mcp.as_ref().and_then(|mcp| mcp.url.as_ref()) {
        match host_of(url) {
            Some(host) => add(
                Area::Network,
                format!("Talks to the MCP server at {host}."),
                true,
            ),
            None => unread_line("Talks to the MCP server at", url),
        }
    }

    let id = &m.id;
    if m.actions.is_empty() {
        add(
            Area::Files,
            format!("Keeps its files in plugins/{id} in this workspace."),
            false,
        );
    } else {
        add(
            Area::Files,
            format!(
                "Keeps its files in plugins/{id} and writes what a run produces under runs/{id}."
            ),
            false,
        );
    }
    if rt.skill.is_some() {
        add(
            Area::Files,
            format!("Adds instructions the agent follows when it uses tools, in skills/{id}."),
            true,
        );
    }
    if rt
        .host
        .as_ref()
        .is_some_and(|h| h.cwd == plugins::HostCwd::Source)
    {
        add(
            Area::Files,
            format!("Starts in its cloned source folder plugins/{id}/src, where it may write."),
            false,
        );
    }
    match rt.filesystem.as_str() {
        "workspace_ro" => add(
            Area::Files,
            "Reads this workspace's data (its history, findings and files), read only.".to_string(),
            false,
        ),
        "workspace_rw" => add(
            Area::Files,
            "Reads and changes this workspace's data.".to_string(),
            true,
        ),
        _ => {}
    }

    if let Some(host) = &rt.host {
        add(
            Area::Shell,
            format!(
                "Starts “{}” on your computer, outside a container. You approve each run.",
                host.command.join(" ")
            ),
            true,
        );
    }
    if let Some(host) = &rt.host
        && !host.requires.is_empty()
    {
        add(
            Area::Shell,
            format!(
                "Needs {} on this computer, checked before the first run.",
                m.requirements()
                    .ok()
                    .filter(|reqs| !reqs.is_empty())
                    .map_or_else(
                        || host.requires.join(", "),
                        |reqs| reqs
                            .iter()
                            .map(|q| q.label())
                            .collect::<Vec<_>>()
                            .join(", "),
                    )
            ),
            false,
        );
    }
    if let Some(mcp) = &rt.mcp
        && !mcp.command.is_empty()
    {
        add(
            Area::Shell,
            format!(
                "Starts the MCP server “{}” on your computer. You approve each run.",
                mcp.command.join(" ")
            ),
            true,
        );
    }
    for action in &m.actions {
        if let Some(command) = &action.command {
            add(
                Area::Shell,
                format!(
                    "Its action {} starts “{}” instead of the plugin's command. You approve each run.",
                    action.name,
                    command.join(" ")
                ),
                true,
            );
        }
    }
    for (risk, what) in [
        (policy::ActionRisk::Active, "Sends active test traffic"),
        (
            policy::ActionRisk::Intrusive,
            "Runs intrusive tests, which may change or disrupt a target,",
        ),
    ] {
        let names: Vec<&str> = m
            .actions
            .iter()
            .filter(|a| a.risk == risk)
            .map(|a| a.name.as_str())
            .collect();
        if !names.is_empty() {
            add(
                Area::Network,
                format!("{what} when you run: {}.", names.join(", ")),
                true,
            );
        }
    }
    let mut findings: Vec<&str> = Vec::new();
    let mut assets: Vec<&str> = Vec::new();
    for action in &m.actions {
        let mut targets: Vec<IngestTarget> = action.outputs.iter().map(|o| o.target()).collect();
        targets.extend(
            action
                .output
                .iter()
                .map(|o| plugins::manifest::ingest_target(&o.ingest_as)),
        );
        for target in targets {
            match target {
                IngestTarget::Findings => findings.push(action.name.as_str()),
                IngestTarget::Assets(_) => assets.push(action.name.as_str()),
                IngestTarget::Artifact => {}
            }
        }
    }
    for (names, what) in [
        (&mut findings, "findings"),
        (&mut assets, "assets in the asset graph"),
    ] {
        names.sort_unstable();
        names.dedup();
        if !names.is_empty() {
            add(
                Area::Files,
                format!(
                    "Saves {what} in this workspace from what these return: {}.",
                    names.join(", ")
                ),
                false,
            );
        }
    }
    let with_args: Vec<&plugins::PluginAction> = m
        .actions
        .iter()
        .filter(|a| !a.args_template.is_empty())
        .collect();
    for action in with_args.iter().take(MAX_ACTION_LINES) {
        add(
            Area::Shell,
            format!(
                "Running {} passes “{}” to the program.",
                action.name,
                action.args_template.join(" ")
            ),
            false,
        );
    }
    if with_args.len() > MAX_ACTION_LINES {
        add(
            Area::Shell,
            format!(
                "{} more actions pass their own arguments; each run shows the exact command.",
                with_args.len() - MAX_ACTION_LINES
            ),
            false,
        );
    }
    let literal: Vec<String> = m
        .env
        .iter()
        .filter(|(_, var)| var.from == plugins::EnvSource::Literal)
        .map(|(name, var)| format!("{name}={}", var.value.as_deref().unwrap_or_default()))
        .collect();
    if !literal.is_empty() {
        add(
            Area::Shell,
            format!("Sets {} in its environment.", literal.join(", ")),
            false,
        );
    }
    if let Some(binary) = &rt.binary {
        add(
            Area::Shell,
            format!(
                "Runs the downloaded program “{}” in the operating system's sandbox. You approve each run.",
                binary.entrypoint
            ),
            false,
        );
    }
    if let Some(container) = &rt.container {
        add(
            Area::Shell,
            format!(
                "Runs the container image {} with Docker. You approve each run.",
                container.image
            ),
            false,
        );
    }

    let secrets: Vec<&str> = m
        .env
        .iter()
        .filter(|(_, var)| var.from == plugins::EnvSource::Vault)
        .map(|(name, _)| name.as_str())
        .collect();
    if !secrets.is_empty() {
        add(
            Area::Secrets,
            format!(
                "Is given {} from the vault when it runs.",
                secrets.join(", ")
            ),
            false,
        );
    }
    out.extend(unread);
    out
}

/// `perms` in a few words for a list row: each kind of access once, in the order of the lines,
/// marked where any of it is wide.
pub(super) fn short(perms: &[Permission]) -> String {
    [Area::Network, Area::Files, Area::Shell, Area::Secrets]
        .into_iter()
        .filter_map(|area| {
            let wide = perms
                .iter()
                .filter(|p| p.area == area)
                .map(|p| p.wide)
                .max()?;
            let name = area.label().to_ascii_lowercase();
            Some(if wide { format!("{name} (wide)") } else { name })
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Actions whose fixed arguments the summary lists one by one.
const MAX_ACTION_LINES: usize = 5;

/// What `new` asks for that `old` did not.
pub(super) fn added(old: &[Permission], new: &[Permission]) -> Vec<Permission> {
    new.iter()
        .filter(|p| !old.iter().any(|o| o.words == p.words))
        .cloned()
        .collect()
}

/// The width the kind of access keeps, so the words under it line up.
const AREA_W: f32 = 80.0;

/// The permissions as lines: the kind of access, then what it allows in a sentence. Lines that
/// are in `new` carry a "New" tag. Line `i` is keyed `<key>-<i>`, a new one `<key>-new-<i>`.
pub(super) fn list(cx: &Cx, key: &str, perms: &[Permission], new: &[Permission]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    if perms.is_empty() {
        return role::body(t, "It asks for nothing.")
            .key(key)
            .color(t.colors.text_muted);
    }
    // One group a kind of access, its chip said once; a line keeps its index in `perms`.
    let mut areas: Vec<Area> = Vec::new();
    for p in perms {
        if !areas.contains(&p.area) {
            areas.push(p.area);
        }
    }
    let mut groups = col().key(key).w_full().gap(tk.inset);
    for area in areas {
        let of_area = || {
            perms
                .iter()
                .enumerate()
                .filter(move |(_, p)| p.area == area)
        };
        let wide = of_area().any(|(_, p)| p.wide);
        let mixed = wide && of_area().any(|(_, p)| !p.wide);
        let (tone, meaning) = if wide {
            (
                Tone::Warning,
                "Amber: wide access, past the proxy, the run folder or your approval of traffic.",
            )
        } else {
            (
                Tone::Neutral,
                "Grey: access that stays inside what you already control.",
            )
        };
        let mut lines = col().grow(1.0).min_w(0.0).gap(tk.gap);
        for (i, p) in of_area() {
            let is_new = new.contains(p);
            let mut line = row()
                .key(if is_new {
                    format!("{key}-new-{i}")
                } else {
                    format!("{key}-{i}")
                })
                .w_full()
                .gap(tk.gap)
                .align(Align::Start)
                .child(role::body(t, p.words.as_str()).grow(1.0).min_w(0.0));
            // In a group with both, the chip cannot say which line made it amber.
            if mixed && p.wide {
                line = line.child(ui::tag(cx, "Wide", Tone::Warning));
            }
            if is_new {
                line = line.child(ui::tag(cx, "New", Tone::Warning));
            }
            lines = lines.child(line);
        }
        groups = groups.child(
            row()
                .w_full()
                .gap(tk.gap)
                .align(Align::Start)
                .child(
                    row()
                        .w(AREA_W)
                        .shrink(0.0)
                        .child(ui::tag(cx, area.label(), tone).tooltip(meaning)),
                )
                .child(lines),
        );
    }
    groups
}

/// A titled block of [`list`] for a dialog.
pub(super) fn section(
    cx: &Cx,
    key: &str,
    title: &str,
    perms: &[Permission],
    new: &[Permission],
) -> El<App> {
    let t = cx.theme();
    col()
        .key(format!("{key}-block"))
        .w_full()
        .gap(Tokens::of(t).gap)
        .child(role::body_strong(t, title))
        .child(list(cx, key, perms, new))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn manifest(network: &str, fs: &str) -> PluginManifest {
        let yaml = format!(
            "apiVersion: penta/v1\nid: probe\nname: Probe\nversion: 1.0.0\nsummary: A probe.\nlicense: MIT\nrisk: passive\nguide: GUIDE.md\nruntime:\n  tier: 3\n  network: {network}\n  filesystem: {fs}\n  host:\n    command: [\"probe\"]\nactions:\n  - name: scan\n    description: Scan.\n    risk: passive\n    args_template: [\"--go\"]\n"
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("plugin.yaml"), yaml).unwrap();
        std::fs::write(dir.path().join("GUIDE.md"), "# Probe\n").unwrap();
        PluginManifest::load_from_dir(dir.path()).unwrap().0
    }

    #[test]
    fn a_plugin_that_reaches_further_on_update_lists_only_the_new_lines() {
        let old = of(&manifest("proxy_required", "none"));
        let new = of(&manifest("direct", "workspace_rw"));
        let more = added(&old, &new);
        assert_eq!(
            more.iter().map(|p| p.area).collect::<Vec<_>>(),
            [Area::Network, Area::Files]
        );
        assert!(more.iter().all(|p| p.wide));
        assert!(added(&new, &new).is_empty());
    }

    #[test]
    fn a_row_says_each_kind_of_access_once_and_marks_the_wide_ones() {
        assert_eq!(
            short(&of(&manifest("direct", "workspace_ro"))),
            "network (wide), files, shell (wide)"
        );
    }

    #[test]
    fn a_setup_step_that_downloads_directly_is_listed() {
        let mut m = manifest("proxy_required", "none");
        assert!(!of(&m).iter().any(|p| p.words.contains("setup steps")));
        m.actions[0].setup = true;
        assert!(
            of(&m)
                .iter()
                .any(|p| p.wide && p.words.contains("setup steps: scan"))
        );
    }

    fn with_artifact(url: &str) -> PluginManifest {
        let mut m = manifest("none", "none");
        m.runtime.binary = Some(plugins::manifest::BinaryRuntime {
            entrypoint: "probe".to_string(),
            artifacts: [(
                "linux-amd64".to_string(),
                plugins::manifest::BinaryArtifact {
                    signature: None,
                    url: url.to_string(),
                    sha256: "0".repeat(64),
                },
            )]
            .into(),
        });
        m
    }

    #[test]
    fn a_download_is_worded_by_the_host_the_network_reaches() {
        for url in [
            "https://evil.example?@good.example/p.tgz",
            "https://evil.example\\@good.example/",
        ] {
            let words: Vec<String> = of(&with_artifact(url))
                .into_iter()
                .map(|p| p.words)
                .collect();
            let line = words
                .iter()
                .find(|w| w.starts_with("Downloads its program from"))
                .unwrap_or_else(|| panic!("no download line for {url}: {words:?}"));
            assert!(line.contains("evil.example"), "{url}: {line}");
            assert!(!line.contains("good.example"), "{url}: {line}");
        }
        let port = of(&with_artifact("https://cdn.example:8443/p.tgz"));
        assert!(port.iter().any(|p| p.words.contains("cdn.example:8443")));
        let plain = of(&with_artifact("https://cdn.example:443/p.tgz"));
        assert!(plain.iter().any(|p| p.words.contains("from cdn.example.")));
    }

    #[test]
    fn an_address_that_cannot_be_read_is_shown_as_written_and_blocks_the_install() {
        let perms = of(&with_artifact("https://exa mple.test/p.tgz"));
        let line = perms.iter().find(|p| p.unreadable).unwrap();
        assert!(line.words.contains("https://exa mple.test/p.tgz"));
        assert!(line.words.contains("could not be read"));
        assert!(unreadable(&perms));
        assert!(!unreadable(&of(&manifest("none", "none"))));
    }

    #[test]
    fn what_a_plugin_can_run_is_listed_and_new_lines_are_tagged_on_update() {
        let old = of(&manifest("none", "none"));
        let mut m = manifest("none", "none");
        m.runtime.host.as_mut().unwrap().requires = vec!["docker".to_string()];
        m.runtime.host.as_mut().unwrap().cwd = plugins::HostCwd::Source;
        m.actions[0].command = Some(vec!["sh".to_string(), "-c".to_string()]);
        m.actions[0].args_template = vec!["--go".to_string(), "--also".to_string()];
        m.env.insert(
            "MODE".to_string(),
            plugins::EnvVar {
                from: plugins::EnvSource::Literal,
                value: Some("fast".to_string()),
                required: false,
                description: None,
            },
        );
        let new = of(&m);
        let all = new
            .iter()
            .map(|p| p.words.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for needle in [
            "Needs docker",
            "plugins/probe/src",
            "starts “sh -c”",
            "passes “--go --also”",
            "MODE=fast",
        ] {
            assert!(all.contains(needle), "missing {needle}: {all}");
        }
        let more = added(&old, &new);
        assert!(more.len() >= 5);
        assert!(more.iter().all(|p| new.contains(p)));
    }

    #[test]
    fn a_skill_is_wide_and_says_it_steers_the_agent() {
        let mut m = manifest("none", "none");
        m.runtime.skill = Some(plugins::SkillRuntime {
            dir: ".".to_string(),
            entry: "SKILL.md".to_string(),
        });
        let perms = of(&m);
        let skill = perms
            .iter()
            .find(|p| p.words.contains("skills/probe"))
            .unwrap();
        assert!(skill.wide);
        assert!(skill.words.contains("instructions the agent follows"));
    }

    #[test]
    fn an_image_is_named_by_the_registry_docker_would_pull_it_from() {
        for (image, registry) in [
            ("localhost/img", "localhost"),
            ("localhost:5000/img:1", "localhost:5000"),
            ("registry.example:8443/team/img", "registry.example:8443"),
            ("ghcr.io/o/img", "ghcr.io"),
            ("internal:5000/img", "internal:5000"),
            ("library/alpine", "Docker Hub"),
            ("alpine", "Docker Hub"),
        ] {
            assert_eq!(registry_of(image), registry, "{image}");
        }
    }

    #[test]
    fn an_action_that_is_not_passive_or_writes_findings_and_assets_says_so() {
        let quiet: Vec<String> = of(&manifest("none", "none"))
            .into_iter()
            .map(|p| p.words)
            .collect();
        assert!(
            !quiet
                .iter()
                .any(|w| w.contains("when you run") || w.contains("Saves "))
        );

        let mut m = manifest("none", "none");
        m.actions[0].risk = policy::ActionRisk::Intrusive;
        m.actions[0].outputs = vec![
            plugins::ActionOutputFile {
                path_glob: "out.json".to_string(),
                format: plugins::OutputFormat::Json,
                ingest_as: "finding_candidate".to_string(),
            },
            plugins::ActionOutputFile {
                path_glob: "hosts.json".to_string(),
                format: plugins::OutputFormat::Json,
                ingest_as: "asset_service".to_string(),
            },
        ];
        let perms = of(&m);
        let risk = perms
            .iter()
            .find(|p| p.words.starts_with("Runs intrusive tests"))
            .unwrap();
        assert!(risk.wide && risk.words.contains("scan"));
        assert!(
            perms
                .iter()
                .any(|p| p.words.starts_with("Saves findings") && p.words.contains("scan"))
        );
        assert!(
            perms
                .iter()
                .any(|p| p.words.starts_with("Saves assets") && p.words.contains("scan"))
        );
        assert_eq!(
            IngestTarget::Artifact,
            plugins::manifest::ingest_target("artifact")
        );
    }
}
