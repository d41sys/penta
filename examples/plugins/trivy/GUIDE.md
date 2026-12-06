# Plugin Guide: `trivy`

**Tier:** 1 (Single Binary · Offline-capable · Infra, AD & Cloud Suite)  
**Risk:** Passive (read-only static container, IaC, and dependency scanning)

## What It Does
`trivy` passively audits Dockerfiles, Kubernetes RBAC manifests, Terraform configs, container images, and lockfiles for CVEs, misconfigurations, and leaked secrets, emitting OASIS SARIF 2.1.0 and CycloneDX SBOMs. Mapped to **NIST SP 800-218 (SSDF)**, **CIS Kubernetes Benchmarks**, and **OWASP CycloneDX**.

## When to Use
- During AppSec, supply-chain, Kubernetes, or cloud IaC audits to establish a baseline of vulnerable packages and misconfigured manifests.
- Before active cluster testing so you know which workloads run privileged containers or outdated base images.

## Common Flags
| Flag | Meaning |
|---|---|
| `fs <path>` | Scan a local repository, IaC directory, or lockfile tree |
| `--scanners vuln,misconfig,secret` | Enable vulnerability, IaC misconfiguration, and secret checks |
| `--format sarif` | Emit OASIS SARIF 2.1.0 for Penta Findings ingestion |
| `--severity CRITICAL,HIGH` | Focus triage on high-impact findings first |

## Scoped Example
```bash
trivy fs --scanners vuln,misconfig,secret --format sarif ./workspace/target-infra
```
