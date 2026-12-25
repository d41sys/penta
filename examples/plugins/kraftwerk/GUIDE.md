# Plugin Guide: `kraftwerk`

**Tier:** 1 (Offline Single-Tool CLI · Zero network egress · Client & Binary Suite)  
**Risk:** Passive (read-only static MLIR lifting and deobfuscation; `default_passive_only` safe)

## What It Does
`kraftwerk` (`pgarba/kraftwerk`) lifts x86-64 and AArch64 functions of ELF, PE and Mach-O files to MLIR, then simplifies dead code, opaque predicates, control-flow flattening and mixed boolean-arithmetic (MBA) expressions into readable logic. Penta runs its `kraftwerk-lift` program.

The download also holds `kraftwerk-dex` (Android DEX) and `kraftwerk-js` (obfuscated JavaScript). No Penta action runs them; start them from a terminal if you need them.

## When to Use
- When a stripped or obfuscated native library shows flattened control flow in a normal disassembler.
- **CVE fix verification:** lift the same function from the vulnerable and the patched build to see whether a bounds, overflow or auth check was really added.

## Common Flags
| Flag | Meaning |
|---|---|
| `--list-functions` | List the start address of every function found in the file |
| `--func=<addr>` | Lift the function at this address, such as `0x4012a0` |
| `-O` | Simplify the lifted code |

## Safety Notes
- **Never executes sample binaries:** the target file is only read, never run.
- **No network:** Penta runs the plugin under `network: none` and `filesystem: workspace_ro`.
- **Untrusted output handling:** treat strings and symbol names from a hostile sample as untrusted data before passing them to an agent.

## Scoped Example
Run `analyze_binary` first to get the addresses, then `lift_function` on one of them.

```bash
kraftwerk-lift --list-functions ./workspace/artifacts/target-lib.so
kraftwerk-lift -O --func=0x4012a0 ./workspace/artifacts/target-lib.so
```
