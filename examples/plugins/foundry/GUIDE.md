# Plugin Guide: `foundry`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Client & Binary Suite)  
**Risk:** Passive (offline smart-contract invariant testing and formal property verification; `passive_only_lock` safe)

## What It Does
`foundry` runs `forge test --offline` inside an air-gapped, read-only Tier-2 OCI container (`--network=none`, `--cap-drop=ALL`, `--read-only`) to execute Solidity unit tests, bounded fuzz properties, and stateful invariant assertions against local smart-contract repositories. Structured `--json` output feeds directly into Penta's finding ledger with zero live-chain or RPC interaction.

## Image Provenance
The container image is the Foundry project's own, `ghcr.io/foundry-rs/foundry` tag `v1.0.0`, pinned by the digest of its multi-arch index. The image has no `solc` and an offline run cannot download one: pass a `solc` binary that lives in the workspace as `solc_path` (Linux build for the container's architecture). Review the pin before bumping it.

## When to Use
- Auditing EVM smart contracts for accounting invariants, reentrancy guards, access-control properties, and arithmetic overflow regressions in an offline local EVM.
- Running bounded `--fuzz-runs` property verification configured through Penta's `FuzzRunConfig` (`FuzzerEngine::Foundry`).
- Verifying security patches in Solidity codebases under `passive_only_lock` without exposing RPC credentials or touching mainnet/testnet nodes.

## Common Flags
| Flag | Meaning |
|---|---|
| `--offline` | Enforce strictly offline compilation and execution with zero network RPC or fork calls |
| `--use <path>` | Compile with the workspace's own `solc` binary; the container cannot download one |
| `--root <dir>` | Path to the Solidity workspace inside the read-only `/workspace` mount |
| `--match-contract <pattern>` | Filter execution to specific invariant or property test contracts |
| `--fuzz-runs <count>` | Bound the number of fuzz/invariant runs (`1..=100000`) |
| `--json` | Emit machine-readable test and invariant verification results |

## Safety Notes
- **Strictly offline EVM:** Runs with `network: none`, `--offline`, and `filesystem: workspace_ro`; never signs transactions or communicates with blockchain nodes.
- **Ephemeral build cache:** Compilation artifacts and cache are redirected into `/tmp/forge-out` and `/tmp/forge-cache` inside the disposable container.

## Scoped Example
```bash
# Run bounded offline smart-contract invariant tests with JSON output
forge test --offline --use /workspace/tools/solc --root /workspace/contracts --match-contract InvariantVaultTest --fuzz-runs 1000 --out /tmp/forge-out --cache-path /tmp/forge-cache --json
```
