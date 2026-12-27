# Plugin Guide: `echidna`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Client & Binary Suite)  
**Risk:** Passive (offline property-based EVM invariant fuzzing; `passive_only_lock` safe)

## What It Does
`echidna` runs Trail of Bits Echidna inside an air-gapped, read-only Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to fuzz Solidity smart-contract properties and assertions inside a local in-memory EVM, automatically shrinking counterexample call sequences and writing JSON verification reports.

## Image Provenance
The container image is Trail of Bits' own, `ghcr.io/crytic/echidna/echidna` tag `v2.2.5`, pinned by the digest of its index (amd64 only; Docker emulates it on Apple Silicon). The image has no compiler: pass a `solc` binary that lives in the workspace as `solc_path` (Linux x86-64 build, matching the contract's pragma). The container starts in `/tmp` (`runtime.container.workdir`) with `HOME=/tmp`, because Echidna writes `crytic-export` into its working directory and solc-select keeps state under the home directory, and the root filesystem is read-only. Review the pin before bumping it.

## When to Use
- Testing stateful Solidity accounting invariants, access-control boundaries, and assertion properties offline alongside `foundry` and `slither`.
- Running resource-bounded property fuzzing aligned with Penta's `FuzzRunConfig` (`FuzzerEngine::Echidna`) limits.
- Reproducing and minimizing smart-contract invariant counterexamples under `passive_only_lock`.

## Common Flags
| Flag | Meaning |
|---|---|
| `--test-mode assertion` | Check Solidity `assert(...)` invariants across generated transaction sequences |
| `--test-limit <count>` | Bound the total number of generated fuzz transactions |
| `--timeout <secs>` | Enforce a strict wall-clock execution limit on the fuzz campaign |
| `--corpus-dir <dir>` | Confine coverage corpus files to the ephemeral `/tmp/echidna-corpus` scratch mount
| `--crytic-args "--solc <path>"` | Compile with the workspace's own `solc` binary; the container cannot download one | |
| `--format json` | Emit machine-readable property test results and shrunk call sequences |

## Safety Notes
- **Strictly local EVM:** Executes with `network: none` and `filesystem: workspace_ro`; never broadcasts transactions or connects to live RPC endpoints.
- **Bounded campaign resources:** Pair `--test-limit` and `--timeout` with container PID and tmpfs caps to prevent unbounded fuzzing loops.

## Scoped Example
```bash
# Run bounded offline property fuzzing on a Solidity contract in JSON format
echidna --test-mode assertion --test-limit 10000 --timeout 120 --corpus-dir /tmp/echidna-corpus --format json --crytic-args "--solc /workspace/tools/solc" -- /workspace/contracts/Vault.sol

# Run Echidna with a workspace configuration file
echidna --config /workspace/echidna.yaml --corpus-dir /tmp/echidna-corpus --format json --crytic-args "--solc /workspace/tools/solc" -- /workspace/contracts/Vault.sol
```
