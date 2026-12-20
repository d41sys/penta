# Secrets Exposure Hunt

## Objective
Locate secrets that are readable by people who should not have them, and show impact without misusing them (CWE-798, CWE-522, CWE-312).

## Checklist
1. Scan the working tree, then the history: removed files and old commits keep their secrets.
2. Scan build outputs, container layers, mobile packages, source maps and front-end bundles; keys shipped to the browser are public.
3. Scan responses and traffic: tokens in URLs, verbose errors showing connection strings, debug endpoints, configuration files served by the web server.
4. Classify each hit by type and what it opens; ignore placeholders and test fixtures after reading the context.
5. Do not try any key you found, token or password against any provider or service, not even to check that it works. Report it with its type, location and fingerprint, and let the operator verify ownership and validity.
6. Record each secret by fingerprint, not by value, and require rotation as the fix, not removal from the file alone.
7. Add a pre-commit or pipeline check to the recommendations.

## Penta tools
- `secret_scan`: scan the repository tree and workspace files for credentials.
- `search_traffic`: find tokens and keys in captured responses.
- `read_repo_file`: read the context around each hit.
- plugin `trivy`, action `scan_iac_fs`: secrets in a folder.
- plugin `opengrep`, action `scan_repo`: custom secret patterns.
