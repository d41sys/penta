# nmap — Scoped Network & Service Discovery (Infra, AD & Cloud Suite)

## What It Does
Discovers open TCP ports and fingerprints running service banners across authorized hosts, exporting XML directly into Penta's `AssetGraph`.

## Safety & Standards
- Aligned with **PTES Phase 2** and **NIST SP 800-115 Discovery**.
- Always gated by Penta's fail-closed `ScopePolicy` and blocked automatically when `passive_only_lock` is enabled (NIST SP 800-82 Rev. 3).
