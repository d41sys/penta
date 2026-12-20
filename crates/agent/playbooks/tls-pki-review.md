# TLS & PKI Review

## Objective
Find weak transport security and certificate-handling mistakes (CWE-295, CWE-326, CWE-327).

## Checklist
1. Grade each in-scope listener: protocol versions, cipher suites, key exchange, certificate chain, revocation stance and HTTP security headers that depend on TLS.
2. Check certificates: expiry window, name coverage, weak keys or signature algorithms, wildcards that exceed need, certificates for internal names.
3. Check clients: services that disable verification, accept any hostname, or trust a broad set of authorities.
4. Check issuance: who may request certificates for the domain, CAA records, whether mis-issuance would be logged and noticed.
5. Check internal PKI: private authority key protection, template permissions, lifetimes, and renewal automation that could fail.
6. Check mutual TLS where used: how client identity is mapped to an account, and what happens when the certificate is missing.
7. Report the grade and the specific fix for each listener.

## Penta tools
- `tls_grade`: grade a host's TLS configuration.
- plugin `httpx`, action `probe_origin`: read certificate details and headers.
- plugin `nmap`, action `service_scan`: find TLS listeners on other ports.
- plugin `frida`, action `audit_tls_pinning`: test client certificate validation in an app.
- `record_coverage`: record each listener and its grade.
