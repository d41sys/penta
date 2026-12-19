# Plugin Guide: `kyverno`

**Tier:** 2 (Hardened Ephemeral OCI Container · Zero network egress · Infra, AD & Cloud Suite)  
**Risk:** Passive (offline Kubernetes admission policy dry-run and manifest validation; `passive_only_lock` safe)

## What It Does
`kyverno` runs the Kyverno CLI inside an isolated, zero-network Tier-2 OCI container (`--network=none`, `--read-only`, `--cap-drop=ALL`) to dry-run Kubernetes `ClusterPolicy` and `Policy` rules against exported workload manifests and verify Pod Security Standards, RBAC hygiene, and image provenance controls without touching a live API server. Mapped to **CIS Kubernetes Benchmarks** and **NIST SP 800-207 (ZTA)**.

## Image Provenance
The container image is the Kyverno project's own, `ghcr.io/kyverno/kyverno-cli` tag `v1.13.4`, pinned by the digest of its multi-arch index. The CLI binary in it is named `kubectl-kyverno`. Review the pin before bumping it.

## When to Use
- Auditing Kubernetes Deployment, DaemonSet, Ingress, and RBAC YAML manifests offline against Pod Security Standards (`restricted`/`baseline`).
- Running Kyverno policy unit-test suites before rolling admission webhooks out to production clusters.
- Generating PolicyReport evidence during `cloud-k8s-iac` assessments with `passive_only_lock` active.

## Common Flags
| Flag | Meaning |
|---|---|
| `apply --resource <path>` | Evaluate Kyverno policies against local Kubernetes YAML manifest files or directories |
| `--policy-report` | Print a standardized Kubernetes `PolicyReport` (YAML) of pass/fail/warn results; the exit code is 1 when a policy fails |
| `test <dir>` | Execute `kyverno-test.yaml` policy test suites offline |
| `-- <policy/test_path>` | End option parsing before passing positional workspace policy paths |

## Safety Notes
- **Zero cluster mutation:** Runs strictly offline with `network: none` and `filesystem: workspace_ro`; never connects to `kube-apiserver` or mutates live cluster objects.
- **Argument boundary separation:** Uses `--` before positional workspace paths to prevent untrusted filenames from being parsed as CLI flags.

## Scoped Example
```bash
# Dry-run Kyverno admission policies against local workload manifests offline
kubectl-kyverno apply --resource /workspace/k8s/manifests --policy-report -- /workspace/policies/kyverno

# Execute Kyverno policy unit tests offline
kubectl-kyverno test -- /workspace/policies/kyverno-tests
```
