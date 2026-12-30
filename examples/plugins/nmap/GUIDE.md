# Plugin Guide: `nmap`

**Tier:** 2 (Hardened Ephemeral OCI Container · `cap_drop: ALL` · Infra, AD & Cloud Suite)  
**Risk:** Active (gated by `ScopePolicy` and blocked automatically under `passive_only_lock`)

## What It Does
`nmap` discovers open TCP ports and fingerprints running service banners across authorized hosts, exporting XML (`-oX -`) directly into Penta's `AssetGraph` and Coverage Ledger. Aligned with **PTES Phase 2**, **NIST SP 800-115 Discovery**, and **NIST SP 800-82 Rev. 3**.

## Limits
Penta runs this container with networking off, because a container cannot reach the Penta proxy on this machine. A scan started from Penta therefore reaches no host. To scan, run `nmap` yourself in the Terminal and load its XML with `penta-cli ingest`.

## Image Provenance
The container image is third-party, not published by the Nmap project: `instrumentisto/nmap` 7.95, pinned by the digest of the 7.95 multi-arch index. Review the pin before bumping it.

## When to Use
- During internal infrastructure, Active Directory, or cloud perimeter assessments after confirming host/CIDR allowlists.
- Never run against OT/ICS environments—Penta automatically blocks active scans whenever `passive_only_lock` is enabled.

## Common Flags
| Flag | Meaning |
|---|---|
| `-sT` | Unprivileged TCP connect scan (safe inside rootless containers) |
| `-sV` | Probe open ports to identify service and version banners |
| `-Pn` | Skip ICMP host discovery when firewalled hosts block ping |
| `-p <ports>` | Restrict scan to specific ports instead of all 65,535 |
| `-oX -` | Emit XML to stdout for deterministic Penta Asset Graph ingestion |

## Scoped Example
```bash
nmap -sT -sV -Pn -p 22,80,443,3000 -oX - 127.0.0.1
```
