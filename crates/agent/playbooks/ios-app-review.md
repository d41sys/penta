# iOS App Review

## Objective
Find weaknesses in an iOS app you may analyze, from its bundle, binary and network behavior (OWASP MASVS).

## Checklist
1. Read the property list: URL schemes and universal links, App Transport Security exceptions, background modes, and exposed document types.
2. Read the entitlements: keychain access groups, app groups, associated domains, and capabilities the app does not need.
3. Search the binary and resources for hard-coded secrets, endpoints and debug flags.
4. Check data at rest: the keychain accessibility class used for tokens, files in the app container without data protection, and snapshots or logs that hold sensitive screens or values.
5. Check transport: ATS disabled, custom trust evaluation that accepts any certificate, missing pinning on sensitive calls.
6. Check URL and link handling: a custom scheme or universal link that performs an action or loads a page without validating the caller or the parameters.
7. Check the web views for script bridges and attacker-controlled loads, then compare observed API calls against the backend's checks.

## Penta tools
- plugin `ghidra`, action `audit_imports`: list risky imports of the binary.
- plugin `floss`, action `extract_strings`: recover strings from the binary.
- plugin `frida`, action `observe_api_telemetry`: observe API calls at runtime.
- plugin `frida`, action `audit_tls_pinning`: test certificate validation.
- `secret_scan`: scan extracted resources for credentials.
