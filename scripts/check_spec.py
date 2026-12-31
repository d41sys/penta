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

# Registries that serve the pinned images to anyone.
IMAGE_REGISTRIES = ("docker.io/", "ghcr.io/", "mcr.microsoft.com/", "quay.io/", "public.ecr.aws/")
# A namespace that was made up: nobody ever published an image there.
MADE_UP_IMAGES = "ghcr.io/penta-security/"

errors = []


def is_placeholder(digest):
    """A pin somebody typed instead of hashing the file: zeroes, a repeated or counted pattern."""
    return (
        not re.fullmatch(r"[0-9a-f]{64}", digest)
        or digest.startswith("0" * 16)
        or len(set(digest)) < 8
        or any(digest == (digest[:n] * 64)[:64] for n in (4, 8, 16, 32))
    )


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
    manifest_path = plugin_dir / "plugin.yaml"
    if not manifest_path.is_file():
        continue
    manifest = manifest_path.read_text(encoding="utf-8")
    for digest in re.findall(r'(?m)^\s*sha256:\s*"?([^"\s]+)', manifest) + re.findall(r"@sha256:([^\"\s]+)", manifest):
        if is_placeholder(digest):
            errors.append(f"{manifest_path}: sha256 {digest} is made up; hash the real download")
    for image in re.findall(r'(?m)^\s+image:\s*"?([^"\s]+)', manifest):
        if image.startswith(MADE_UP_IMAGES) or not image.startswith(IMAGE_REGISTRIES):
            errors.append(f"{manifest_path}: image {image} is not in a registry anyone can pull from")

for entry in entries:
    plugin_dir = PLUGINS / entry["id"]
    if not (plugin_dir / "plugin.yaml").is_file():
        continue
    manifest_sha256, bundle_sha256 = bundle_digests(plugin_dir)
    if entry.get("manifest_sha256") != manifest_sha256 or entry.get("bundle_sha256") != bundle_sha256:
        errors.append(f"registry digests of {entry['id']} are stale: run python3 scripts/regen_registry.py")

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

# A text field is keyed `<key>:input` (`:area` when it has several lines): its box has the bare key
# and takes no focus, so asking for that one does nothing and says nothing. (A test's `rt.focus`
# returns whether it worked.)
for ui_cargo in UI_CARGOS:
    sources = {p: p.read_text(encoding="utf-8") for p in sorted(ui_cargo.parent.glob("src/**/*.rs"))}
    every_line = "\n".join(sources.values())
    for source_path, source in sources.items():
        for key in re.findall(r'(?<!\brt)\.(?:initial_)?focus\(\s*"([^":]+)"', source):
            takes_focus = (
                r'(?:\b(?:text_field|\w*button|\w*scroll_y)|\.key)\(\s*(?:cx,\s*)?"' + re.escape(key) + '"'
            )
            if not re.search(takes_focus, every_line):
                errors.append(
                    f'{source_path} focuses "{key}", which is no button, list or bare text field: '
                    f'a field takes the focus as "{key}:input" or "{key}:area"'
                )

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
