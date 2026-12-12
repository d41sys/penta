"""Spec hygiene: plugins, beginner guides and the registry agree; Tauri CSP stays strict."""

import json
import pathlib
import sys

MIN_PLUGINS = 14
REQUIRED = ("plugin.yaml", "GUIDE.md")
PLUGINS = pathlib.Path("examples/plugins")
TAURI_CONF = pathlib.Path("apps/desktop/src-tauri/tauri.conf.json")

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

conf = TAURI_CONF.read_text(encoding="utf-8")
for needle in ('"csp":', "object-src 'none'"):
    if needle not in conf:
        errors.append(f"{TAURI_CONF} must keep a strict CSP containing {needle}")

if errors:
    sys.exit("\n".join(sorted(errors)))
