# OAuth 2.0 & OpenID Connect Flow Review

## Objective
Find ways to steal, replay or mis-bind authorization codes and tokens in an OAuth 2.0 or OpenID Connect integration (CWE-346, CWE-601, CWE-352).

## Checklist
1. Capture a full login through the proxy and list the authorization endpoint parameters: `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `nonce`, `code_challenge`.
2. Redirect URI handling: try a changed path, extra subdomain, appended parameters and an open redirect on the client; the server must compare the whole registered URI exactly.
3. State and nonce: a callback without the `state` it issued must fail; an ID token must carry the nonce of the session that asked.
4. PKCE: a code redeemed without the verifier, or with a downgraded `plain` method, must be refused for public clients.
5. Code and token handling: a code works once and expires within minutes; a code issued to one client fails at another; refresh tokens rotate and are revoked on logout or password change.
6. Scope and consent: request a wider scope than the app registered; check the token's audience and that APIs enforce scope, not only the issuer.
7. Account linking: logging in with an unverified email from the identity provider must not take over an existing local account.

## Penta tools
- `http_request`: replay authorization and token endpoint requests with changed parameters.
- `diff_auth_roles`: compare what two users' tokens can reach.
- `verify_poc`: prove a confirmed takeover with a minimal request sequence.
- `oast_create_payload`: check whether a redirect or back-channel fetch reaches an address you control.
- `oast_poll`: read the callbacks.
