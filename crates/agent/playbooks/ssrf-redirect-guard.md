# Outbound Fetch & Redirect Boundary Check

## Objective
Ensure server-side URL fetchers and redirect handlers cannot reach internal or untrusted origins (`CWE-918`, `CWE-601`).

## Checklist
1. Identify webhook, preview, import, or redirect parameters.
2. Confirm non-HTTP schemes and private/link-local targets are blocked.
3. Verify HTTP redirects are re-validated against destination policies.
4. Record clean checks in the Coverage Ledger as `no_issue_found`.

## Penta tools
- `oast_create_payload`: create an address for the server to call.
- `oast_poll`: read the callbacks.
- `http_request`: send candidate URLs.
- `record_coverage`: record each fetcher and its result.
