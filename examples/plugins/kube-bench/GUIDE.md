# Plugin Guide: `kube-bench`

**Tier:** 3 (runs the `kube-bench` program installed on the node · Infra, AD & Cloud Suite)
**Risk:** Passive (reads configuration files and process lists; changes nothing)

## What It Does
`kube-bench` tests a Kubernetes node against the CIS benchmark. Penta ingests each **FAIL** as a finding (high) and each **WARN**, a check that needs a manual review, as a low finding marked "[manual check]". The rule is the control id (`1.1.1`); the remediation text is in the summary. PASS results are counted in a coverage entry.

## When to Use
- To check a node you are authorized to audit against the CIS Kubernetes benchmark.
- Before active cluster testing, to know which hardening controls already fail.

## Install
Download the release for your platform from the project's releases page and check the digest before use. For v0.17.0:

| Platform | File | SHA-256 |
|---|---|---|
| macOS arm64 | `kube-bench_0.17.0_darwin_arm64.tar.gz` | `7685ca5e5ddb280f8e03e58e3606cd597fcc9d96cc893b0962f76096b406614a` |
| Linux amd64 | `kube-bench_0.17.0_linux_amd64.tar.gz` | `6cdba6e4a191beca209270b4ff8d4f49405a865532b648f29c3b97ab110567ff` |

Put the `kube-bench` binary on the search path. Keep the `cfg` folder of the archive and pass its parent as `config_dir`.

## Common Flags
| Parameter | Meaning |
|---|---|
| `targets` | Node roles to check, for example `master,node`. |
| `benchmark` | Benchmark id, for example `cis-1.9`. |
| `config_dir` | Folder with the benchmark definitions. |

## Output
`kube-bench.json` in the run folder: `{"Controls": [...], "Totals": {...}}`. Run it on the node you are authorized to audit; the report names that node.

## Scoped Example
Run `run_benchmark` with `targets=master,node` and `benchmark=cis-1.9`.


```text
run_benchmark targets=master,node benchmark=cis-1.9
```
