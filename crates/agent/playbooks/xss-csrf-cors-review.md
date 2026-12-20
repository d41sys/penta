# XSS, CSRF & CORS Review

## Objective
Find weaknesses that let one site act as the user on another, or run script in the application's origin (CWE-79, CWE-352, CWE-942).

## Checklist
1. Reflected and stored output: test each reflection context (HTML, attribute, script, URL, CSS) with a marker, then a context-fitting payload; check with a real browser.
2. DOM sinks: read client code for `innerHTML`, `document.write`, `eval` and URL-fragment use reaching them.
3. Content security policy: whether it blocks inline script, which sources it allows, and bypassable allow-listed hosts.
4. CSRF: state-changing requests need a token, a custom header or a strict same-site cookie; test by removing and swapping the token and by sending from another origin.
5. CORS: an `Origin` reflected into `Access-Control-Allow-Origin` with credentials allowed, the `null` origin, and loose suffix matching.
6. Cookie flags and framing controls: `HttpOnly`, `Secure`, `SameSite`, frame ancestors.
7. Confirm every XSS in the browser and describe the user action that triggers it.

## Penta tools
- `browser_xss_check`: browser confirmation of script execution.
- `http_request`: send requests with changed Origin and without tokens.
- `active_scan`: built-in checks for reflected input and headers.
- plugin `nuclei`, action `scan_templates`: misconfiguration and exposure templates.
- plugin `playwright`, action `crawl_spa`: crawl a single-page app through the proxy.
