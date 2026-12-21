# Role & Object Authorization Audit

## Objective
Verify that every object-level and function-level endpoint enforces server-side ownership checks.

## Checklist
1. Seal `user_a` and `user_b` tokens in the AES-256-GCM Credential Vault.
2. Identify resource-scoped routes (e.g., `/api/invoices/{id}`, `/api/users/{id}`).
3. Run **Role Diff** in Repeater to compare baseline vs. cross-user responses.
4. Confirm findings with a minimal reproducible PoC and record CWE-639 remediation notes.

## Penta tools
- `diff_auth_roles`: replay one request under two roles.
- `http_request`: send cross-user requests.
- `intruder_attack`: walk object ids.
- `verify_poc`: record a confirmed cross-user access.
