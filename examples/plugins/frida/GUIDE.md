# Plugin Guide: `frida`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Client & Binary Suite)  
**Risk:** Active (dynamic read-only runtime telemetry instrumentation; blocked automatically under `passive_only_lock`)

## What It Does
`frida` runs inside a rootless, read-only, network-isolated Tier-2 OCI container (`--network=none`, `--cap-drop=ALL`, `--read-only`) to collect read-only runtime API telemetry from authorized binaries and mobile QA builds. Paired with Penta's `TelemetryObserverTemplate` (`penta_plugins::dynamic_re`), operators can verify that TLS certificate-pinning callbacks execute as expected, inventory runtime cryptographic API usage for CBOM/PQC audits, and inspect file-I/O confinement boundaries without modifying target behavior.

## When to Use
- Verifying that an authorized mobile or thick-client build enforces TLS certificate pinning and invokes modern cryptographic primitives (`TLS 1.3`, AEAD ciphers, PQC hybrid KEMs).
- Inventorying runtime library calls (`SSL_CTX_set_verify`, `EVP_CipherInit_ex`, `openat`) during authorized OWASP MASVS or desktop binary QA reviews.
- Validating sandbox file-access boundaries on test builds without installing Frida runtimes on the host OS.

## Common Flags
| Flag | Meaning |
|---|---|
| `-q` | Quiet mode for structured log output suitable for JSONL ingestion |
| `-i <symbol>` | Observe calls matching a validated symbol identifier (ASCII `[A-Za-z0-9_.$:]`) |
| `-f <binary>` | Spawn an authorized local test binary inside the isolated container for observation |
| `-o <file>` | Write structured telemetry log output inside the ephemeral `/tmp` scratch mount |
| `--decorate` | Prefix traced calls with their owning shared library or module name |

## Safety Notes
- **Read-only diagnostic templates:** Penta's built-in observer templates strictly emit metadata events (`read_only_audit`) and never alter return values, disable certificate checks, or patch memory.
- **Strict identifier validation:** Symbol names passed into observer templates are validated against `[A-Za-z0-9_.$:]` (max 128 chars) to block script injection.
- **Container confinement:** Runs with `network: none` and `filesystem: workspace_ro`; workspace artifacts cannot be modified by the container.

## Scoped Example
```bash
# Observe TLS verification API calls on an authorized local QA binary inside the container
frida-trace -q -i SSL_CTX_set_verify -f /workspace/artifacts/qa-client
```
