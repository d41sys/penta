# JWT Forgery & Key-Handling Attacks

## Objective
Show whether an attacker can mint or alter a JSON Web Token the server accepts. It goes deeper than the session-hardening review and assumes you may send modified tokens (CWE-347).

## Checklist
1. Decode the token and note `alg`, `kid`, `jku`, `x5u`, `jwk` and the claims that carry identity and role.
2. Algorithm: change `alg` to `none` in each casing; switch an RS256 token to HS256 signed with the public key; both must be rejected.
3. Weak secret: for HS256 tokens, test the signature against a short list of default and project-derived secrets offline; a hit is critical.
4. Header-controlled keys: point `jku` or `x5u` at an address you control, or embed a `jwk`; the server must use only keys it already trusts.
5. Key id: inject path separators or query fragments into `kid` to see whether it is used in a file lookup or a database query.
6. Claims: change the subject or role while keeping a valid signature path (a second token type, an ID token used as an access token), and check the audience and issuer.
7. Lifetime: an expired token, a token used after logout, and a refresh token reused after rotation.

## Penta tools
- plugin `jwt-tool`, action `inspect_jwt`: decode and audit a token for none-algorithm and weak keys.
- `http_request`: send the modified token to a protected endpoint.
- `oast_create_payload`: detect a server fetching an attacker-set key location.
- `verify_poc`: prove an accepted forged token.
