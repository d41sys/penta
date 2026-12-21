# Open Redirect & Path Traversal Review

## Objective
Find parameters that send users to attacker pages or read files outside the intended folder (CWE-601, CWE-22).

## Checklist
1. List parameters named like `next`, `url`, `return`, `redirect`, `file`, `path`, `template`, `download`, `lang`, and file-serving routes.
2. Redirects: absolute URLs, scheme-relative forms, backslashes, userinfo tricks, whitespace and encoded characters; the check must compare parsed hosts against an allow-list.
3. Traversal: dot-dot sequences with encoding, double encoding, mixed separators, absolute paths, and archive entries with relative names.
4. Normalization differences between the proxy, the framework and the file system.
5. Read only harmless files that prove the issue (a known public file inside the application folder) and stop.
6. Check what the path reaches: configuration files, source, and keys; and whether writes (uploads, logs) use the same logic.
7. Fix: map identifiers to files server-side, resolve the path and check the prefix after resolution.

## Penta tools
- `http_request`: send encoded and normalized variants.
- `intruder_attack`: walk a list of encodings against one parameter.
- plugin `ffuf`, action `fuzz_paths`: bounded path discovery.
- `code_review`: taint analysis for file and redirect sinks.
- `verify_poc`: record the proof.
