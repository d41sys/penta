"""Rewrite version, tier and digests of every registry entry from its plugin folder.

Run it after changing anything under examples/plugins/<id>/, then `python3 scripts/check_spec.py`.
"""

import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from plugin_digests import bundle_digests  # noqa: E402

REGISTRY = pathlib.Path("registry/registry.json")
PLUGINS = pathlib.Path("examples/plugins")

text = REGISTRY.read_text(encoding="utf-8")
for entry in json.loads(text)["plugins"]:
    plugin_dir = PLUGINS / entry["id"]
    manifest = (plugin_dir / "plugin.yaml").read_text(encoding="utf-8")
    version = re.search(r"(?m)^version: (\S+)", manifest).group(1)
    summary = re.search(r"(?m)^summary: (.+)$", manifest).group(1)
    tier = int(re.search(r"(?m)^  tier: (\d)", manifest).group(1))
    ephemeral = re.search(r"(?m)^  ephemeral_supported: (true|false)", manifest).group(1)
    manifest_sha, bundle_sha = bundle_digests(plugin_dir)
    start = text.index(f'"id": "{entry["id"]}"')
    end = text.index("}", start)
    block = text[start:end]
    block = re.sub(r'"version": "[^"]*"', f'"version": "{version}"', block, count=1)
    block = re.sub(r'"summary": "[^"]*"', lambda _: '"summary": ' + json.dumps(summary), block, count=1)
    block = re.sub(r'"ephemeral_supported": (true|false)', f'"ephemeral_supported": {ephemeral}', block, count=1)
    block = re.sub(r'"tier": \d', f'"tier": {tier}', block, count=1)
    block = re.sub(r'"manifest_sha256": "[0-9a-f]*"', f'"manifest_sha256": "{manifest_sha}"', block, count=1)
    block = re.sub(r'"bundle_sha256": "[0-9a-f]*"', f'"bundle_sha256": "{bundle_sha}"', block, count=1)
    text = text[:start] + block + text[end:]
REGISTRY.write_text(text, encoding="utf-8")
