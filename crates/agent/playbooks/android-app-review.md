# Android App Review

## Objective
Find weaknesses in an Android package that you may analyze, from its manifest, code and traffic (OWASP MASVS).

## Checklist
1. Decompile the package and read the manifest: exported activities, services, receivers and providers; `allowBackup`; `debuggable`; cleartext traffic permitted; custom permissions.
2. Search the code and resources for hard-coded keys, tokens, endpoints and test credentials.
3. Check data at rest: shared preferences, databases and files holding tokens or personal data without encryption or with world-readable modes.
4. Check transport: certificate validation overridden, trust-all managers, missing pinning on sensitive calls, and traffic over plain HTTP.
5. Check exported components: an exported activity or provider reachable by another app that skips authentication, and deep links that act without confirmation.
6. Check the web views: JavaScript bridges, file access, loading of attacker-controlled URLs.
7. Observe the running app through the proxy and compare its API calls with what the backend enforces.

## Penta tools
- plugin `jadx`, action `decompile_apk`: decompile the package to source.
- plugin `frida`, action `observe_api_telemetry`: observe the app's API calls at runtime.
- plugin `frida`, action `audit_tls_pinning`: test how the app validates certificates.
- `secret_scan`: find keys in the decompiled source.
- `code_review`: scan the decompiled source for sinks.
