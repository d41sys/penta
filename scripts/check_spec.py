"""Spec hygiene: plugins, beginner guides and the registry agree; the UI crates stay strict."""

import json
import pathlib
import sys
import tomllib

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

errors = []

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
