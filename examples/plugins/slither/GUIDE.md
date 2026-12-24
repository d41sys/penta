# Plugin Guide: `slither`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Client & Binary Suite)  
**Risk:** Passive (offline Solidity static analysis and SARIF reporting; `passive_only_lock` safe)

## What It Does
`slither` executes Trail of Bits Slither inside an air-gapped, read-only Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to perform static dataflow and control-flow analysis across local Solidity smart contracts, surfacing reentrancy, access-control, proxy-upgradeability, and arithmetic defects in JSON or SARIF 2.1.0 format.

## Image Provenance
The container image is Trail of Bits' own, `ghcr.io/crytic/slither` tag `0.11.6`, pinned by the digest of its multi-arch index. The image carries `solc` builds for its own architecture, so no compiler is downloaded at run time for the pragma versions it ships. Review the pin before bumping it.

## When to Use
- Running rapid static vulnerability triage on a local Solidity contract before stateful invariant fuzzing with `foundry` or `echidna`.
- Generating deterministic OASIS SARIF 2.1.0 reports for Penta's living findings ledger without downloading compilers over the network.
- Auditing EVM smart contracts under `passive_only_lock` with zero RPC or wallet exposure.

## Common Flags
| Flag | Meaning |
|---|---|
| `--json <path>` | Write structured detector results into `/out/slither-report.json` (the run directory) |
| `--sarif <path>` | Emit findings in OASIS SARIF 2.1.0 format into the run directory |
| `--no-fail-pedantic` | Return structured findings cleanly without aborting on low-severity informational checks |
| `--compile-force-framework solc` | Compile the file with the image's own `solc`; the image has no Foundry or Hardhat |
| `-- <target_path>` | The Solidity file to check, not a project folder. Imports must resolve without remappings |

## Safety Notes
- **Air-gapped static analysis:** Runs with `network: none` and `filesystem: workspace_ro`; never connects to RPC nodes, Etherscan APIs, or external package registries.
- **No contract execution or signing:** Performs compiler AST/SlithIR static inspection only; private keys and live chains are never touched.

## Scoped Example
```bash
# Run Slither static detectors and write structured JSON findings to the run directory
slither --json /out/slither-report.json --no-fail-pedantic --compile-force-framework solc -- /workspace/contracts/Vault.sol

# Export OASIS SARIF 2.1.0 smart-contract findings
slither --sarif /out/slither-report.sarif --no-fail-pedantic --compile-force-framework solc -- /workspace/contracts/Vault.sol
```
