# Plugin Guide: `binwalk`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Client & Binary Suite)  
**Risk:** Passive (read-only static embedded image inspection and confined extraction; `passive_only_lock` safe)

## What It Does
`binwalk` (Binwalk 2.3.3) runs inside an offline, rootless Tier-2 OCI container (`--network=none`, `--cap-drop=ALL`, `--read-only`) to scan embedded images for partition headers, U-Boot metadata, compressed kernels, and SquashFS/CramFS root filesystems, and extract them into the run directory for defensive hardening audits.

## Image Provenance
The container image is third-party, not published by ReFirmLabs: `cincan/binwalk` (Binwalk 2.3.3, amd64 only), pinned by the digest of its `latest-stable` manifest. The tag is mutable, the digest is not. Binwalk 3 has no pullable image; its `--log` and `--extract` flags behave as in this version, but the log is a text table, not JSON. Review the pin before bumping it.

## When to Use
- Auditing embedded and IoT images against Penta's `default_firmware_hardening_checklist()` (`penta_plugins::dynamic_re`): SquashFS/CramFS integrity, hardcoded credential sweeps, SUID/capability minimization, and read-only rootfs checks.
- Measuring section entropy to detect unsigned, unencrypted, or improperly packed partitions before deeper static review in `ghidra` or `yara-x`.
- Conducting air-gapped embedded security assessments under `passive_only_lock`.

## Common Flags
| Flag | Meaning |
|---|---|
| `--log <path>` | Write the signature and extraction table as text into the run directory (`/out`) |
| `--extract` | Extract recognized filesystems and compressed sections into the specified output directory |
| `--directory <dir>` | Confine extracted output inside `/out/binwalk-extracted` |
| `--entropy` | Compute block entropy profiles to identify compressed or encrypted regions |
| `--matryoshka` | Recursively inspect nested archives within bounded container limits |

## Safety Notes
- **Symlink & path confinement:** Extraction runs inside an ephemeral `--read-only --cap-drop=ALL --network=none` container with `workspace_ro`, protecting the host filesystem from symlink or path-traversal payloads in untrusted images.
- **No host execution:** Binwalk performs static parsing and unpacking only; extracted binaries are never executed on the host.

## Scoped Example
```bash
# Inspect image signatures and partition layout
binwalk --log /out/binwalk-signatures.log /workspace/artifacts/device-image.bin

# Confined extraction into the run directory for hardening checklist verification
binwalk --extract --directory /out/binwalk-extracted --log /out/binwalk-extract.log /workspace/artifacts/device-image.bin
```
