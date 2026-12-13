"""Spec hygiene: plugins, beginner guides and the registry agree; desktop crate stays strict."""

import json
import pathlib
import sys
import tomllib

MIN_PLUGINS = 14
REQUIRED = ("plugin.yaml", "GUIDE.md")
PLUGINS = pathlib.Path("examples/plugins")
DESKTOP_CARGO = pathlib.Path("apps/desktop/Cargo.toml")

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

desktop_manifest = tomllib.loads(DESKTOP_CARGO.read_text(encoding="utf-8"))
lints = desktop_manifest.get("lints", {})
if lints.get("rust", {}).get("unsafe_code") != "forbid":
    errors.append(f"{DESKTOP_CARGO} must set [lints.rust] unsafe_code = \"forbid\"")
for clippy_lint in ("unwrap_used", "expect_used"):
    if lints.get("clippy", {}).get(clippy_lint) != "deny":
        errors.append(f"{DESKTOP_CARGO} must set [lints.clippy] {clippy_lint} = \"deny\"")

deps = desktop_manifest.get("dependencies", {})
for dep_name in ("weft", "weft-text"):
    dep = deps.get(dep_name)
    if not isinstance(dep, dict) or "git" not in dep or "path" in dep:
        errors.append(f"{DESKTOP_CARGO} must reference {dep_name} via git URL without a local path")

if errors:
    sys.exit("\n".join(sorted(errors)))
