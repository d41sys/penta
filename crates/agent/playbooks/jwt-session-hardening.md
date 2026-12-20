# JWT & Session Hardening Review

## Objective
Verify cryptographic signature enforcement, claim validation, and secure session cookie attributes.

## Checklist
1. Confirm unsigned or algorithm-confused tokens are rejected (`CWE-347`).
2. Verify `exp`, `iss`, and `aud` claims are validated server-side.
3. Check session cookies for `HttpOnly`, `Secure`, and `SameSite` attributes.
4. Document verified observations with linked HTTP History evidence.

## Penta tools
- plugin `jwt-tool`, action `inspect_jwt`: decode and audit a token.
- `http_request`: send tokens and read cookie headers.
- `verify_poc`: record a confirmed weakness.
