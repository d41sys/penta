# Plugin Guide: `qemu`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Client & Binary Suite)  
**Risk:** Active (isolated cross-architecture user-mode execution; blocked automatically under `passive_only_lock`)

## What It Does
`qemu` runs static QEMU user-mode emulators (`qemu-aarch64-static`, `qemu-arm-static`, `qemu-mips-static`, `qemu-riscv64-static`) inside a network-isolated, rootless Tier-2 OCI container (`--network=none`, `--cap-drop=ALL`, `--read-only`) to execute and trace cross-architecture ELF binaries against a read-only sysroot without needing target hardware or polluting the host OS.

## Image Provenance
The container image is third-party, not published by the QEMU project: `multiarch/qemu-user-static` 7.2.0 (amd64 only; Docker emulates it on Apple Silicon), pinned by the digest of its `latest` manifest. It holds a static `qemu-<arch>-static` binary for every target; this plugin runs `qemu-aarch64-static`. Review the pin before bumping it.

## When to Use
- Running cross-architecture unit tests, CLI self-checks, or syscall traces (`-strace`) on ARM, ARM64, MIPS, or RISC-V binaries extracted during authorized embedded QA audits.
- Pairing QEMU's loopback-only `-g` GDB stub with Penta's `DebuggerBatchPlan` (`penta_plugins::dynamic_re`) to collect deterministic crash backtraces in batch mode.
- Validating seccomp confinement and read-only rootfs assumptions across architectures inside a disposable sandbox.

## Common Flags
| Flag | Meaning |
|---|---|
| `-L <sysroot>` | Set the ELF interpreter and shared-library prefix to a read-only sysroot under `/workspace` |
| `-strace` | Log emulated Linux syscalls for defensive file-I/O and privilege-boundary auditing |
| `-g <port>` | Expose a container-local GDB stub port for batch crash-backtrace inspection |
| `-E <VAR=VAL>` | Pass explicit environment variables without inheriting host credentials |
| `-cpu <model>` | Select a specific target CPU model for architecture-accurate emulation |

## Safety Notes
- **Zero network egress:** Runs strictly with `network: none`, `--cap-drop=ALL`, `--read-only`, `--ipc=none`, and `--pids-limit=256`.
- **No host modification:** Target sysroots and binaries are mounted read-only (`filesystem: workspace_ro`); ephemeral writes stay inside the container's bounded `/tmp` tmpfs.

## Scoped Example
```bash
# Trace syscalls of an authorized ARM64 ELF binary against a read-only extracted sysroot
qemu-aarch64-static -L /workspace/sysroot-arm64 -strace /workspace/sysroot-arm64/usr/bin/healthcheck
```
