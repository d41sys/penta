"""Digest of a plugin folder as the registry records it (shared by check_spec and regen_registry)."""

import hashlib


def bundle_digests(plugin_dir):
    """Return (manifest_sha256, bundle_sha256) for a plugin folder."""
    files = {
        str(p.relative_to(plugin_dir)): p.read_bytes()
        for p in sorted(plugin_dir.rglob("*"))
        if p.is_file()
    }
    bundle = hashlib.sha256()
    for name in sorted(files):
        bundle.update(name.encode())
        bundle.update(b"\0")
        bundle.update(len(files[name]).to_bytes(8, "big"))
        bundle.update(files[name])
    return hashlib.sha256(files["plugin.yaml"]).hexdigest(), bundle.hexdigest()
