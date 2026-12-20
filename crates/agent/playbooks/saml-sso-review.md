# SAML Single Sign-On Review

## Objective
Verify that a SAML service provider accepts only assertions that the identity provider signed, for this provider, for this login (CWE-347, CWE-611).

## Checklist
1. Capture the SAMLResponse and decode it; note which elements are signed (response, assertion or both) and the signature algorithm.
2. Signature enforcement: remove the signature, sign with another key, and move the signed assertion to another position in the document; each must fail.
3. Conditions: an expired assertion, a wrong `Audience`, a wrong `Recipient` or `InResponseTo`, and a replayed assertion ID must be refused.
4. Identity binding: change the `NameID` or attribute values in an unsigned part; the application must read only signed data.
5. XML handling: DTDs and external entities must be rejected by the parser (see the XXE playbook); comments inside the `NameID` must not change the user that is read.
6. Logout and session: single logout requests are signed; the session ends at the provider on logout.
7. Metadata: the service provider fetches and trusts only metadata from a pinned location.

## Penta tools
- `http_request`: replay the assertion consumer request with edited responses.
- `verify_poc`: prove an accepted forged or replayed assertion.
- `diff_auth_roles`: compare sessions obtained from different assertions.
- `search_traffic`: find every SAML request and response in captured traffic.
