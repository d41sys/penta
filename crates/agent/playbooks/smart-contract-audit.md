# Smart Contract Audit

## Objective
Find defects that let an attacker take funds or lock a protocol, in contract code you were given (SWC registry classes).

## Checklist
1. Read the architecture: contracts, roles, upgradeability (proxy pattern, initializer protection), external calls and integrated protocols.
2. Access control: every state-changing function has the intended modifier; initializers cannot be called twice or by anyone; ownership transfer is safe.
3. Reentrancy and call order: state updated before external calls, including token hooks and read-only reentrancy through view functions that other contracts trust.
4. Arithmetic and accounting: rounding direction, division before multiplication, share inflation on first deposit, fee-on-transfer and rebasing tokens.
5. Oracles and prices: spot prices from a pool that can be moved in one transaction, missing staleness checks, flash-loan reachable manipulation.
6. Signatures and randomness: replay protection with chain id and nonce, malleability, on-chain pseudo-randomness.
7. Write invariants (total supply equals the sum of balances, solvency) and test them with a fuzzer.

## Penta tools
- plugin `slither`, action `analyze_contracts`: static analysis of the contracts.
- plugin `echidna`, action `fuzz_properties`: property-based fuzzing.
- plugin `foundry`, action `run_invariant_suite`: invariant tests.
- plugin `slither`, action `export_sarif`: write results as SARIF.
- `read_repo_file`: read the contract source.
