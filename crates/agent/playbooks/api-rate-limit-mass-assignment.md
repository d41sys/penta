# API Rate Limit & Mass Assignment Review

## Objective
Find API behavior that lets a client do more than intended with fields or volume (CWE-915, CWE-770, CWE-213).

## Checklist
1. Collect the API's description or build it from traffic; list objects and their fields.
2. Mass assignment: add fields that the client should not set (role, admin, owner id, verified, balance) to create and update requests.
3. Excessive data exposure: compare each response with what the screen needs; internal ids, hashes, tokens and other users' fields should not be returned.
4. Limits: a bounded page size, bounded request body, and a rate per user and per source on expensive and sensitive endpoints; test with small bursts.
5. Versions and old routes: the previous API version without the new controls; documented but unlinked admin routes.
6. Method and content-type handling: unexpected verbs and formats reaching different code.
7. Record each endpoint under each role in the Coverage Ledger.

## Penta tools
- `http_request`: send crafted create and update requests.
- `diff_auth_roles`: compare field visibility between roles.
- `intruder_attack`: bounded bursts to see where limits apply.
- plugin `ffuf`, action `fuzz_paths`: find old versions and unlinked routes.
- `record_coverage`: record endpoint, role and outcome.
