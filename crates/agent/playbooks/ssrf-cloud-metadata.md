# SSRF & Cloud Metadata Exposure

## Objective
Determine whether an attacker-controlled URL makes the server request cloud metadata or internal services, and what credentials or data that exposes (CWE-918). The base playbook covers redirect boundaries; this one covers impact.

## Checklist
1. Find every feature that fetches a URL: webhooks, importers, link previews, PDF or image renderers, avatar upload by URL, XML and SVG processing.
2. Use an out-of-band address first to confirm the fetch happens and which headers and source address it uses.
3. Targets to try only if the scope covers them: loopback, private ranges, link-local metadata addresses, and internal hostnames. Prefer a read of the instance identity document over credentials, and stop at proof.
4. Metadata service version: where only the token-based version is accepted, test whether the fetcher can send the required header or method.
5. Bypasses: decimal, octal and hex addresses, IPv6 forms, DNS names that resolve to internal addresses, rebinding between check and use, redirects, and alternative schemes.
6. Blind cases: use timing and out-of-band callbacks to map reachable internal ports.
7. Record the role the metadata would give and propose the network and header controls that close the path.

## Penta tools
- `oast_create_payload`: create an address that proves the server made the request.
- `oast_poll`: read the callbacks, with the source address and headers.
- `http_request`: send the candidate URL to the fetch feature.
- `intruder_attack`: vary the target address forms against one parameter.
- `verify_poc`: record the proof without storing any credentials it reveals.
