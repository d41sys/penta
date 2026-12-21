# Web Cache Poisoning & Deception Review

## Objective
Show whether an attacker can store a harmful response for other users, or read another user's cached page (CWE-444, CWE-524).

## Checklist
1. Identify the cache: look for `Age`, `X-Cache`, `CF-Cache-Status`, `Via` and cache-control headers; learn the cache key by changing one part at a time.
2. Find unkeyed inputs: headers like `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, cookies, and parameters that the cache ignores but the application reflects.
3. Prove poisoning only with a unique cache buster in the key, so no real user receives the response; confirm by fetching with a clean client.
4. Test cache deception: append a static-looking suffix or path parameter to a private page and check whether the response is stored and served without a session.
5. Test normalization gaps between cache and origin: encoded slashes, dot segments, case, trailing delimiters.
6. Check `Vary`, `Cache-Control: private`/`no-store` on authenticated responses, and the cache lifetime of error pages.
7. Report the exact key, the poisoned input, the sink, and the lifetime.

## Penta tools
- `http_request`: send keyed and unkeyed variants with cache busters.
- `intruder_attack`: vary one header or parameter across a list of values.
- `browser_xss_check`: confirm that a poisoned reflection executes.
- `verify_poc`: record the two-step proof.
