"""Spec hygiene: plugins, beginner guides and the registry agree; the UI crates stay strict."""

import json
import pathlib
import re
import sys
import tomllib

from plugin_digests import bundle_digests

MIN_PLUGINS = 14
REQUIRED = ("plugin.yaml", "GUIDE.md")
PLUGINS = pathlib.Path("examples/plugins")
ROOT_CARGO = pathlib.Path("Cargo.toml")
# Every crate drawn with Weft: the desktop app and the UI crates it is assembled from.
UI_CARGOS = (
    pathlib.Path("apps/desktop/Cargo.toml"),
    pathlib.Path("crates/ui/Cargo.toml"),
    pathlib.Path("crates/settings_ui/Cargo.toml"),
)

# Parsers and sinks that must be reachable from product code, not only from tests: name -> the
# file that defines it. A reference counts when it sits outside tests, `lib.rs` re-exports and
# the defining file.
ORPHAN_ENTRY_POINTS = {
    "parse_k8s_rbac_yaml": "crates/domain/src/identity_graph.rs",
    "parse_aws_iam_policy_json": "crates/domain/src/identity_graph.rs",
    "parse_bloodhound_edges_json": "crates/domain/src/identity_graph.rs",
    "parse_apk_manifest_axml": "crates/domain/src/apk_axml.rs",
    "deobfuscate_and_analyze_js": "crates/domain/src/js_deobf.rs",
    "compare_ecosystem_versions": "crates/domain/src/cve_patch_check.rs",
    "evaluate_cve_patch_status": "crates/domain/src/cve_patch_check.rs",
    "diff_binary_reports": "crates/domain/src/binary_diff.rs",
    "CorpusPivotIndex": "crates/domain/src/binary_diff.rs",
}

errors = []

def is_digest_placeholder(digest):
    return len(set(digest.lower())) == 1 or re.fullmatch(r"0{40,}[0-9a-f]*", digest.lower()) is not None

plugin_dirs = [d for d in sorted(PLUGINS.iterdir()) if d.is_dir()]
if len(plugin_dirs) < MIN_PLUGINS:
    errors.append(f"expected at least {MIN_PLUGINS} plugins in {PLUGINS}, found {len(plugin_dirs)}")

registry = json.loads(pathlib.Path("registry/registry.json").read_text(encoding="utf-8"))
entries = registry.get("plugins", [])
if len(entries) < MIN_PLUGINS:
    errors.append(f"expected at least {MIN_PLUGINS} registry plugins, found {len(entries)}")

for plugin_dir in {*plugin_dirs, *(PLUGINS / entry["id"] for entry in entries)}:
    for required in REQUIRED:
        if not (plugin_dir / required).is_file():
            errors.append(f"missing {plugin_dir / required}: every plugin ships both {' and '.join(REQUIRED)}")

for plugin_dir in plugin_dirs:
    manifest = plugin_dir / "plugin.yaml"
    if not manifest.is_file():
        continue
    # Download pins (`sha256: "<hex>"`) and image pins (`image: name@sha256:<hex>`).
    pins = re.findall(r'sha256[:@]\s*"?([0-9a-fA-F]{64})', manifest.read_text(encoding="utf-8"))
    placeholders = [d for d in pins if is_digest_placeholder(d)]
    if placeholders:
        errors.append(f"{manifest} pins a placeholder sha256 ({placeholders[0]}); pin the real release digest")

# Registries and namespaces an anonymous `docker pull` is known to work for. A new entry needs a
# real pull first: the `ghcr.io/penta-plugins` namespace once held 19 pins nobody could fetch.
PULLABLE_IMAGE_PREFIXES = (
    "docker.io/aflplusplus/",
    "docker.io/aquasec/",
    "docker.io/blacktop/",
    "docker.io/cincan/",
    "docker.io/falcosecurity/",
    "docker.io/instrumentisto/",
    "docker.io/jasonish/",
    "docker.io/multiarch/",
    "docker.io/openpolicyagent/",
    "ghcr.io/crytic/",
    "ghcr.io/foundry-rs/",
    "ghcr.io/kyverno/",
    "ghcr.io/promptfoo/",
    "mcr.microsoft.com/playwright@",  # the repository itself, not a namespace
)
UNPULLABLE_IMAGE_PREFIXES = ("ghcr.io/penta-plugins/",)

for plugin_dir in plugin_dirs:
    manifest = plugin_dir / "plugin.yaml"
    if not manifest.is_file():
        continue
    for image in re.findall(r"(?m)^\s+image:\s*(\S+)", manifest.read_text(encoding="utf-8")):
        if image.startswith(UNPULLABLE_IMAGE_PREFIXES):
            errors.append(f"{manifest} pins {image}, a namespace that refuses anonymous pulls; use an official or maintained image")
        elif not image.startswith(PULLABLE_IMAGE_PREFIXES):
            errors.append(
                f"{manifest} pins {image}, outside the pullable registries in scripts/check_spec.py; "
                "pull it anonymously, then add its namespace to PULLABLE_IMAGE_PREFIXES"
            )

for entry in entries:
    plugin_dir = PLUGINS / entry["id"]
    if (plugin_dir / "plugin.yaml").is_file() and (plugin_dir / "GUIDE.md").is_file():
        manifest_sha, bundle_sha = bundle_digests(plugin_dir)
        if entry.get("manifest_sha256") != manifest_sha or entry.get("bundle_sha256") != bundle_sha:
            errors.append(f"registry digests of {entry['id']} do not match its files; run python3 scripts/regen_registry.py")
    if entry["id"] not in {d.name for d in plugin_dirs}:
        errors.append(f"registry lists {entry['id']} but {PLUGINS / entry['id']} does not exist")
for plugin_dir in plugin_dirs:
    if plugin_dir.name not in {e["id"] for e in entries}:
        errors.append(f"{plugin_dir} is not listed in registry/registry.json")

def strip_rust_noise(text):
    """Drop comments, string-free `#[cfg(test)]` items and blank doc text before matching."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    # `#[cfg(test)]` followed by an item with a braced body: remove through the matching brace.
    out, i = [], 0
    marker = "#[cfg(test)]"
    while True:
        j = text.find(marker, i)
        if j < 0:
            out.append(text[i:])
            break
        out.append(text[i:j])
        k = text.find("{", j)
        if k < 0:
            break
        depth, m = 0, k
        while m < len(text):
            depth += (text[m] == "{") - (text[m] == "}")
            m += 1
            if depth == 0:
                break
        i = m
    return "".join(out)

def is_product_source(path):
    parts = path.parts
    return (
        "tests" not in parts
        and path.name not in ("lib.rs", "tests.rs")
        and not path.name.endswith("_tests.rs")
    )

product_sources = [
    p
    for root in ("crates", "apps")
    for p in pathlib.Path(root).rglob("*.rs")
    if is_product_source(p)
]
source_text = {p: strip_rust_noise(p.read_text(encoding="utf-8")) for p in product_sources}
for name, defined_in in ORPHAN_ENTRY_POINTS.items():
    callers = [
        p
        for p, text in source_text.items()
        if p.as_posix() != defined_in and re.search(rf"\b{name}\b", text)
    ]
    if not callers:
        errors.append(f"{name} ({defined_in}) has no caller outside tests; connect it or delete it")

workspace_deps = tomllib.loads(ROOT_CARGO.read_text(encoding="utf-8"))["workspace"]["dependencies"]
for dep_name in ("weft", "weft-text"):
    dep = workspace_deps.get(dep_name)
    if not isinstance(dep, dict) or "git" not in dep or "rev" not in dep or "path" in dep:
        errors.append(f"{ROOT_CARGO} must pin {dep_name} by git URL and rev, without a local path")

for ui_cargo in UI_CARGOS:
    ui_manifest = tomllib.loads(ui_cargo.read_text(encoding="utf-8"))
    lints = ui_manifest.get("lints", {})
    if lints.get("rust", {}).get("unsafe_code") != "forbid":
        errors.append(f"{ui_cargo} must set [lints.rust] unsafe_code = \"forbid\"")
    for clippy_lint in ("unwrap_used", "expect_used"):
        if lints.get("clippy", {}).get(clippy_lint) != "deny":
            errors.append(f"{ui_cargo} must set [lints.clippy] {clippy_lint} = \"deny\"")
    deps = ui_manifest.get("dependencies", {})
    for dep_name in ("weft", "weft-text"):
        if dep_name in deps and deps[dep_name] != {"workspace": True}:
            errors.append(f"{ui_cargo} must take {dep_name} from the workspace, so there is one pin")

# Gold-standard workspace hygiene: flat, prefix-free crates/ and apps/, no `penta-` package names.
crates_dir = pathlib.Path("crates")
for root_dir in (crates_dir, pathlib.Path("apps")):
    for entry in sorted(root_dir.iterdir()):
        if not entry.is_dir():
            continue
        if entry.name.startswith("penta-"):
            errors.append(
                f"{entry} uses a redundant `penta-` directory prefix; use flat prefix-free names"
            )
        manifest_path = entry / "Cargo.toml"
        if manifest_path.is_file():
            pkg_name = tomllib.loads(manifest_path.read_text(encoding="utf-8")).get("package", {}).get("name", "")
            if pkg_name.startswith("penta-"):
                errors.append(
                    f"{manifest_path} package `{pkg_name}` uses a redundant `penta-` prefix"
                )

PURE_DATA_FORBIDDEN = {
    "tokio",
    "rusqlite",
    "reqwest",
    "hyper",
    "weft",
    "domain",
    "policy",
    "protect",
    "proxy",
    "pty",
    "re",
    "remote",
    "plugins",
    "agent",
    "workflow",
    "lab",
    "host",
    "cli",
    "daemon",
    "penta",
}
for pure_crate in ("protocol", "settings", "os"):
    manifest_path = crates_dir / pure_crate / "Cargo.toml"
    if not manifest_path.is_file():
        errors.append(f"missing Layer-1 crate manifest {manifest_path}")
        continue
    m = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    for dep_name in m.get("dependencies", {}):
        if dep_name in PURE_DATA_FORBIDDEN:
            errors.append(
                f"Layer-1 crate {manifest_path} must not depend on `{dep_name}`"
            )

if errors:
    sys.exit("\n".join(sorted(errors)))
