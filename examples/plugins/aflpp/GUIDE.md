# Plugin Guide: `aflpp`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Client & Binary Suite)  
**Risk:** Active (dynamic coverage-guided QA fuzzing; blocked automatically under `passive_only_lock`)

## What It Does
`aflpp` runs AFL++ (`afl-fuzz`) inside a network-isolated, read-only rootfs Tier-2 OCI container (`--network=none`, `--cap-drop=ALL`, `--read-only`) to perform coverage-guided quality assurance fuzzing on instrumented parser and protocol binaries. All runs enforce strict wall-clock (`-V`), RSS memory (`-m`), and execution-count (`-E`) bounds validated through Penta's `FuzzRunConfig` (`penta_plugins::dynamic_re`).

## Image Provenance
The container image is the AFL++ project's own, `aflplusplus/aflplusplus` tag `v4.21c` (AFL++ 4.21), pinned by the digest of its multi-arch index. `afl-fuzz` is on the image's `PATH`. Review the pin before bumping it.

## When to Use
- Testing local C, C++, or Rust parsers, decoders, and protocol handlers for memory safety regressions, hangs, and assertion failures during authorized security QA.
- Reproducing and triaging crash corpora safely inside an ephemeral sandbox before capturing backtraces with GDB or LLDB.
- Enforcing deterministic resource limits (`<= 3600s`, `<= 8192 MiB`, `<= 100000` inputs) in CI or workstation security audits.

## Common Flags
| Flag | Meaning |
|---|---|
| `-i <dir>` | Read-only seed corpus directory mounted from `/workspace` |
| `-o <dir>` | Output directory for queue and crash telemetry; `/out` is the run directory, so crashes outlive the container |
| `-V <secs>` | Hard wall-clock duration cap in seconds (`1..=3600`) |
| `-m <mib>` | Child process memory ceiling in MiB (`16..=8192`) |
| `-E <execs>` | Maximum total fuzz executions (`1..=100000`) |

## Safety Notes
- **No unbounded fuzz runs:** Penta's `build_fuzzer_argv` rejects zero or oversized duration, RSS, and execution budgets before container launch.
- **Offline isolation:** Executes with `network: none` and `filesystem: workspace_ro` so seed corpora and source trees remain untouched.

## Scoped Example
```bash
# Run a bounded 120-second, 512 MiB, 10000-execution QA fuzzing pass on an authorized harness
afl-fuzz -i /workspace/corpus/seeds -o /out/afl-out -V 120 -m 512 -E 10000 -- /workspace/bin/parser_fuzz
```
