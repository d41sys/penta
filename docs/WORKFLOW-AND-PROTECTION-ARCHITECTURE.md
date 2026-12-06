# Penta — Workflow, Domain Suites & Protection Architecture Specification

> **Status:** Active Engineering Blueprint (Sprint 1 in progress)  
> **Standards Grounding:** NIST CSF 2.0, NIST SP 800-115, NIST SP 800-207 (Zero Trust), NIST SP 800-218 (SSDF v1.1), NIST SP 800-82 Rev. 3 (OT/ICS), NIST FIPS 203/204 (PQC), PTES, OWASP WSTG v4.2, OWASP ASVS v5.0, OWASP API Top 10 (2023), OWASP MASVS v2.1, OWASP Top 10 for LLM (2025) & Agentic Applications (2026), OWASP Secrets Management Cheat Sheet, MITRE ATT&CK / ATLAS / D3FEND, FIRST CVSS v4.0, OASIS SARIF 2.1.0, SLSA, OWASP CycloneDX (SBOM/CBOM).

---

## 1. Architectural Overview: 3 Built-In Planes + 6 Lazy JIT Domain Suites

To prevent package sprawl while covering every modern cybersecurity discipline without pre-installed scanner bloat, Penta structures all offensive and defensive capabilities into **3 Built-In Cross-Cutting Planes** and **6 Lazy JIT Domain Suites**:

1. **Built-In Plane 1 — `crates/penta-protect` (Infisical-Class Protection Plane):**
   - Hierarchical AES-256-GCM encrypted Secret Vault with environment scoping, versioning, rollback, and `zeroize` memory hygiene.
   - **Zero-Leak Agent Vault Proxy** integrated into `penta-proxy`: AI agents, ACP blocks, and plugins use opaque handles (`{{vault:env/name}}`) instead of raw secrets. `penta-proxy` validates strict **Access Bundles** (`host + method + path_prefix + mcp_tool + ttl + max_uses`), injects credentials strictly at the network boundary, and scrubs raw/URL-encoded/Base64-encoded echoes from responses.
   - **3-Stage Multi-Surface Secret & PII Scanner** across Git/Repo, Live Proxy Traffic, PTY/Tool outputs, and the Report Export Gate (with contextual false-positive filtering and optional scope-gated live verification + blast-radius topology).
   - **Honeytokens / Canaries** wired to `penta-proxy::oast` for zero-false-positive leak detection and deterministic AI exfiltration proofs.
   - Hash-chained BLAKE3 audit log + future KMS/PKI/Dynamic TTL Leases/JIT PAM + optional Infisical Sync Adapter.
2. **Built-In Plane 2 — `crates/penta-workflow` (Hybrid DAG + AI Engine):**
   - Deterministic YAML DAG spine (0 LLM tokens, SQLite-checkpointed, resumable, CI/CD-ready) paired with bounded AI Planner → Parallel Ephemeral Worker intents (`SKILL.md` progressive disclosure) and **White-Box + Black-Box** correlation.
   - **`BaselineDiffEngine`** for continuous delta recon (new hosts, status flips, BLAKE3 JS endpoint diffs, port shifts).
   - **`ToolOutputDistiller`** keeping raw logs in BLAKE3 `BlobStore` and feeding only compact typed deltas to LLMs.
   - Mandatory **Independent PoC Verification Oracle** (*"No Exploit, No Report"*) and mandatory `cleanup_hook` rollback.
   - Hard **`passive_only_lock`** enforced in `penta-policy` for OT/ICS and read-only production audits (NIST SP 800-82 Rev. 3).
3. **Built-In Plane 3 — Core Workbench & Shift-Left Evidence (`crates/penta-core`, `crates/penta-proxy`, `crates/penta-policy`):**
   - Unified Cross-Plane Asset & Exploration Graph (`petgraph`), SQLite WAL + FTS5 + BLAKE3 blobs, zero localhost HTTP API port on desktop (Tauri v2 private native IPC), shift-left auto-drafted findings, cross-tool fingerprint deduplication, Living Findings Library, and CVSS 4.0 / SARIF 2.1.0 / HTML / Markdown exports.
4. **6 Lazy JIT Domain Suites + 1 Zero-Code Data Layer:**
   - **Suite 1: App & Web** *(Recon, Web, API, Identity — OWASP WSTG 4.2 / ASVS 5.0 / API Top 10)*
   - **Suite 2: AppSec & Supply Chain** *(SAST, Secrets, SCA/SBOM/OpenVEX, CI/CD — NIST SSDF / SLSA)*
   - **Suite 3: Infra, AD & Cloud** *(Assume-Breach Network, AD/ADCS, DB, Cloud IAM, K8s — MITRE ATT&CK / ZTA)*
   - **Suite 4: Client & Binary** *(Mobile MASVS, Desktop, Binary RE, Crypto/PQC — FIPS 203/204 / CBOM)*
   - **Suite 5: Frontier Specialists** *(AI/LLM/MCP OWASP LLM+ASI/ATLAS, Web3, Hardware, Passive-Locked OT/ICS)*
   - **Suite 6: DFIR & Purple Team** *(Forensics, eBPF Telemetry, ATT&CK↔D3FEND Detection Matrix)*
   - **Layer-0 Zero-Code Data Layer** *(Wordlists, Diagnostic Payloads, YAML/YARA-X/Sigma Rules, Taxonomies & `SKILL.md` Playbooks)*

---

## 2. Universal 8-Stage Closed-Loop Lifecycle

| Stage | Name | Primary Standards Basis | Core Responsibility |
|---|---|---|---|
| **0** | Scope, Policy & Vault Lock | PTES Phase 1, NIST SP 800-115 Planning, NIST SP 800-207 | Lock `ScopePolicy`, noise profile, approval rules, `passive_only_lock`, and `AccessBundle` Vault bindings |
| **1** | Discovery & Surface Map | PTES Phase 2, NIST SP 800-115 Discovery, WSTG-INFO | Populate `AssetGraph` (supports external URL/CIDR, white-box repo, delta diffs, and Assume-Breach entry) |
| **2** | Profiling & Threat Model | PTES Phase 3, OWASP ASVS V1, Two-Eye Flow Map | Fingerprint tech/TLS/auth, record baseline multi-step user flows, run passive/secret scan, trigger JIT Suite suggestions |
| **3** | Hypothesis & Plan | PentestGPT PTT, VulnBot PTG, OWASP WSTG | Match assets to DAG workflows & `SKILL.md` playbooks; deduplicate via `CoverageLedger`; emit bounded Intents |
| **4** | Targeted Testing | PTES Phase 4–5, MITRE ATT&CK / ATLAS | Execute DAG nodes, parallel AI workers, or manual proxy/PTY through `penta-policy` + Agent Vault Proxy |
| **5** | PoC Verification & Chaining | "No Exploit, No Report" Oracle, `petgraph` | Verify replayable PoC in a clean scoped run with BLAKE3 wire receipts; chain cross-plane attack paths |
| **6** | Protection & Remediation | NIST CSF 2.0 (*Protect*), OWASP Secrets, MITRE D3FEND | Redact/quarantine leaked secrets, enforce Access Bundles, generate patches/rules/canaries, check detection coverage |
| **7** | Report, Retest & Drift | NIST SP 800-115, CVSS 4.0, SARIF 2.1.0, SSDF (*RV*) | Export redacted reports, run 1-click Retest closure (`reproduced`/`fixed`/`inconclusive`), schedule delta drift checks |

---

## 3. Execution Sprints

1. **Sprint 1 (Current):** `crates/penta-protect` — Hierarchical AES-256-GCM + `zeroize` Vault, Zero-Leak Agent Vault Proxy with Access Bundles wired into `penta-proxy`, 3-Stage Multi-Surface Secret & PII Scanner + Export Redaction Gate, Honeytokens wired to `oast.rs`, BLAKE3 hash-chained audit log, CLI `penta protect` commands, and adversarial exfiltration tests.
2. **Sprint 2:** `crates/penta-workflow` — Checkpointed `workflow.yaml` DAG runner, `ToolOutputDistiller`, `BaselineDiffEngine`, White-Box + Black-Box bridge, `passive_only_lock`, mandatory `cleanup_hook`, and `penta-bench` regression harness.
3. **Sprint 3:** 6-Suite Registry & Desktop UX consolidation, extended cross-plane `AssetKind` graph, cross-tool fingerprint deduplication, Living Findings Library, and 1-click Retest + Fix generation.
