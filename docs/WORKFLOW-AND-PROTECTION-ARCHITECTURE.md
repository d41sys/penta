# Penta — Workflow, Domain Suites & Protection Architecture Specification

> **Status:** Sprints 1–3 Implemented (Protection Plane, Hybrid Workflow/Static RE Engine, 6-Suite Registry, Conformance & CI Gates) · Future Roadmap: Infisical Remote Sync, Remote S3 Sync, HTTP/3 MITM, Chromium Extension Bridge  
> **Standards Grounding:** NIST CSF 2.0, NIST SP 800-115, NIST SP 800-207 (Zero Trust), NIST SP 800-218 (SSDF v1.1), NIST SP 800-82 Rev. 3 (OT/ICS), NIST FIPS 203/204 (PQC), PTES, OWASP WSTG v4.2, OWASP ASVS v5.0, OWASP API Top 10 (2023), OWASP MASVS v2.1, OWASP Top 10 for LLM (2025) & Agentic Applications (2026), OWASP Secrets Management Cheat Sheet, MITRE ATT&CK / ATLAS / D3FEND, FIRST CVSS v4.0, OASIS SARIF 2.1.0, SLSA, OWASP CycloneDX (SBOM/CBOM).

---

## 1. Architectural Overview: 3 Built-In Planes + 6 Lazy JIT Domain Suites

To prevent package sprawl while covering modern security testing disciplines without pre-installed scanner bloat, Penta structures offensive and defensive capabilities into **3 Built-In Cross-Cutting Planes** and **6 Lazy JIT Domain Suites**:

1. **Built-In Plane 1 — `crates/penta-protect` (Infisical-Class Protection Plane — Implemented):**
   - Hierarchical AES-256-GCM encrypted `SecretVault` (OS Keychain + headless `EncryptedFileKeySealer`) with environment scoping, versioning, rollback, revocation, and `zeroize` memory hygiene.
   - **Zero-Leak Agent Vault Broker** integrated into `penta-proxy`: AI agents, ACP blocks, and plugins use opaque handles (`{{vault:env/name}}`) instead of raw secrets. `penta-proxy` validates strict **Access Bundles** (`host + method + path_prefix + mcp_tool + ttl + max_uses`), injects credentials strictly at the network boundary, and scrubs raw/URL-encoded/Base64-encoded echoes from responses.
   - **3-Stage Multi-Surface Secret & PII Scanner** across Git/Repo, live proxy traffic, PTY/tool outputs, and the **Export Redaction Gate** (with contextual false-positive filtering and blast-radius topology).
   - **Honeytokens / Canaries** wired to `penta-proxy::oast` + **Canary Correlator**, **Lease Sweeper**, and **Exposure Auditor** for zero-false-positive leak detection and continuous vault hygiene.
   - Hash-chained BLAKE3 audit log (`penta protect vault audit-verify`), local Private PKI CA (`penta protect pki-issue`), KMS envelope helpers, and JIT PAM leases. *(Planned: optional remote Infisical Sync Adapter.)*
2. **Built-In Plane 2 — `crates/penta-workflow` (Hybrid DAG + Static RE + AI Engine — Implemented):**
   - Deterministic YAML DAG spine (12 canonical workflows across 6 suites, 0 LLM tokens, SQLite-checkpointed, resumable via `--resume`, CI/CD-ready) paired with bounded AI Planner → Worker intents (`SKILL.md` progressive disclosure) and **White-Box + Black-Box** correlation.
   - **`BaselineDiffEngine`** for continuous delta recon (new hosts, status flips, BLAKE3 JS endpoint diffs, port shifts) and **`ToolOutputDistiller`** keeping raw logs in BLAKE3 `BlobStore` while feeding compact typed deltas to LLMs.
   - Offline **Kraftwerk / Staticbench** static RE engine (ELF/PE/Mach-O/Wasm/DEX/APK-AXML/JS deobfuscation, Binary Diff, CVE backport triage, LLM packets) and CycloneDX 1.6 PQC **CBOM** (source + live TLS endpoint probe).
   - Mandatory **Independent PoC Verification Oracle** (*"No Exploit, No Report"*), mandatory `cleanup_hook` rollback, and deterministic `penta-bench` regression & performance budget harness.
   - Hard **`passive_only_lock`** persisted in `penta.yaml` (`penta init --passive-only`) and enforced fail-closed across `penta-policy`, `penta-proxy`, and `penta-cli` (NIST SP 800-82 Rev. 3).
3. **Built-In Plane 3 — Core Workbench, Conformance & CI Evidence (`crates/penta-core`, `crates/penta-proxy`, `crates/penta-policy`, `crates/penta-plugins`, `crates/penta-cli` — Implemented):**
   - Unified Cross-Plane Asset & Exploration Graph (`petgraph`), SQLite WAL + FTS5 + HTTPQL + BLAKE3 blobs + storage purge/GC, BLAKE3-verified `.tar.gz` archives, Ed25519 signed evidence, zero localhost HTTP API port on desktop (Tauri v2 private native IPC, WCAG 2.1 AA UI), cross-tool fingerprint deduplication, Living Findings Library, deterministic Retest state machine, redacted SARIF 2.1.0 / HTML / Markdown / JSON / CSV exports, Plugin SDK conformance (`verify_plugin_bundle` / `verify_plugin_collection`), offline `penta doctor` diagnostics, and `penta gate --fail-on` CI severity gating.
   - *(Planned: HTTP/3 MITM multiplexing, Chromium extension bridge, remote S3 archive sync.)*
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

## 3. Execution Sprints & Roadmap Status

1. **Sprint 1 — Implemented:** `crates/penta-protect` — Hierarchical AES-256-GCM + `zeroize` Vault (OS Keychain + headless keyfile sealer), Zero-Leak Agent Vault Broker with Access Bundles wired into `penta-proxy`, 3-Stage Multi-Surface Secret & PII Scanner + Export Redaction Gate, Honeytokens wired to `oast.rs` + Canary Correlator, Lease Sweeper, Exposure Auditor, local Private PKI CA / KMS / PAM modules, BLAKE3 hash-chained audit log, CLI `penta protect` commands, and adversarial exfiltration tests.
2. **Sprint 2 — Implemented:** `crates/penta-workflow` — Checkpointed `workflow.yaml` DAG runner (12 canonical workflows + `--resume`), `ToolOutputDistiller`, `BaselineDiffEngine`, White-Box + Black-Box bridge, persisted `passive_only_lock` (NIST SP 800-82), mandatory `cleanup_hook`, CycloneDX 1.6 PQC CBOM (source + live TLS), Kraftwerk/Staticbench offline static RE engine, and `penta-bench` regression & performance budget harness.
3. **Sprint 3 — Implemented:** 6-Suite Registry & Desktop UX consolidation (WCAG 2.1 AA panes, 4-mode Intruder, Open-Suite Site Map/Crawler/Audit Strategy/Auth Macros, OWASP API Top 10 & GraphQL auditor, WebSocket Workbench), cross-tool fingerprint deduplication, Living Findings Library, deterministic Retest state machine, Plugin SDK conformance harness (`verify_plugin_bundle` / `verify_plugin_collection`), offline `penta doctor` + `penta gate` CI enforcement, live E2E CLI pipeline suite, and 1,300-case unified parser & mutation fuzz gauntlet.
4. **Future Roadmap — Planned:** Remote Infisical Sync Adapter, remote S3 encrypted workspace archive sync, HTTP/3 (QUIC) MITM multiplexing, and real-time Chromium extension bridge.
