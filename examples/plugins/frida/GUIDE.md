# Plugin Guide: `frida`

**Tier:** 3 (Pinned source checkout in a Python venv · No ephemeral mode · Client & Binary Suite)  
**Risk:** Active (dynamic runtime instrumentation of an authorized binary; blocked automatically under `passive_only_lock`)

## What It Does
`frida` runs `frida-trace` (frida-tools) to observe runtime API calls of an authorized local binary: which TLS verification and certificate-pinning functions it calls, which cryptographic primitives it uses, which files it opens. It only traces; it does not change return values or patch memory.

## Setup
Penta checks out `frida-tools` at a pinned commit (tag 14.13.2) as the plugin's home and Python environment. Run `create_venv`, then `install_requirements`, once. The requirements step installs `frida-tools` and its dependencies from release wheels pinned by SHA-256 in this plugin's `requirements.txt`; it does not build the checkout, because the source needs the Frida release tooling. Python 3.9 or newer is required.

**On macOS the trace actions cannot attach.** Penta's sandbox does not let a plugin control other processes, and Frida has to. After the setup steps, run the plugin's `src/.venv/bin/frida-trace` in your own terminal instead. Spawning a process needs the OS permission to debug it (on macOS, a developer-signed or `get-task-allow` target, or SIP off for system binaries).

## When to Use
- Verifying that an authorized mobile or thick-client build enforces TLS certificate pinning and calls modern cryptographic primitives.
- Inventorying runtime library calls (`SSL_CTX_set_verify`, `EVP_CipherInit_ex`, `openat`) during authorized MASVS or desktop binary QA reviews.
- Checking file-access boundaries on test builds.

## Common Flags
| Flag | Meaning |
|---|---|
| `-q` | Do not format output messages |
| `-i <symbol>` | Trace calls to functions matching this name (ASCII `[A-Za-z0-9_.$:]`) |
| `-f <binary>` | Spawn an authorized local test binary and trace it |
| `-o <file>` | Write the trace into the run directory |

## Safety Notes
- **Tracing only:** Penta's actions use `-i` function tracing; they never load a script that alters return values, disables certificate checks, or patches memory.
- **Strict identifier validation:** Symbol names should be limited to `[A-Za-z0-9_.$:]` (max 128 chars) to block script injection.
- **Host process:** This is a tier 3 plugin: the traced binary runs on the host under Frida, inside Penta's OS sandbox, with operator approval.

## Scoped Example
```bash
# Observe TLS verification API calls on an authorized local QA binary
frida-trace -q -i SSL_CTX_set_verify -o "$RUN_DIR/frida-trace.log" -f /path/to/workspace/artifacts/qa-client
```
