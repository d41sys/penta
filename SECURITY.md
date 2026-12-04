# Security Policy

## Core Security Invariants

Penta executes real offensive-security tools and interacts with untrusted targets. Every contribution must preserve these invariants:

1. **Fail-Closed Scope Gate (`penta-policy`):** No outbound request or active tool action may run when the workspace scope allowlist is empty or unmatched.
2. **Dial-Time DNS Pinning:** Scope and SSRF checks (`169.254.169.254`, RFC1918, IPv4-mapped IPv6, NAT64, 6to4, ULA, link-local) must occur at connect time and bind the socket to the verified IP.
3. **Uniform Shell AST Enforcement:** All shell execution paths (manual agent commands, wrappers, plugin arguments) must be parsed and checked uniformly—never hardcoded to a single tool name.
4. **No Localhost Desktop API:** The Tauri v2 desktop app communicates with `penta-core` strictly over private native IPC (`tauri-specta`), never via an open localhost HTTP port or JS-accessible JWT.
5. **Prompt-Injection Framing:** Untrusted target responses and external tool outputs passed to LLMs must be enclosed in per-run random nonce boundaries.
6. **Verified Plugin Supply Chain:** Tier 1 binaries require SHA-256 verification and Tier 2 container images require `@sha256:` digest pins.

## Authorized Use Only

Penta is intended solely for authorized penetration testing, educational labs, and defensive security research.

## Reporting a Vulnerability

Please open a private GitHub Security Advisory on `d41sys/penta` rather than filing a public issue for security vulnerabilities.
