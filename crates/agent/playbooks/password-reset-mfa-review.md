# Password Reset & MFA Flow Review

## Objective
Find ways to take over an account through its recovery or second-factor paths (CWE-640, CWE-308, CWE-307).

## Checklist
1. Map the flows: sign-up, login, reset request, reset completion, email change, factor enrolment, recovery codes.
2. Reset tokens: length and randomness, single use, short expiry, bound to the account, invalidated by a new request or a password change; the token must never appear in a response or a referrer.
3. Host header and link building: a reset link built from the request's host header or a forwarded header must not use an attacker's value.
4. Enumeration: identical response and timing for known and unknown accounts on login, reset and sign-up.
5. MFA: the code check applies on every path to a session, including API and mobile endpoints; a limit on attempts per code and per account; codes expire; the response before the second step does not already grant a session.
6. Recovery: backup codes hashed and single use; support or email-based resets as strong as the factor they replace.
7. Rate limits and lockout: bounded attempts, but a lockout that cannot be used to lock out a victim indefinitely.

## Penta tools
- `http_request`: run each step with changed or missing parameters.
- `intruder_attack`: test a bounded set of code values to confirm the attempt limit.
- `diff_auth_roles`: compare behavior of accounts with and without the factor.
- `verify_poc`: record a confirmed bypass with its request sequence.
- `record_coverage`: record each flow and its outcome.
