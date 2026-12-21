# Plugin Guide: `trivy`

**Tier:** 1 (single Go binary · Infra, AD & Cloud Suite)
**Risk:** Passive (reads files and image archives; the scans run offline against a downloaded database)

## What It Does
`trivy` audits a directory (lockfiles, Terraform, Kubernetes manifests, Dockerfiles) or a saved container image for vulnerable packages, misconfigurations and secrets. Penta ingests its JSON report as **findings** (rule = CVE id or check id) and package assets. A distro package whose installed version already includes the fix is kept at info as patched by backport instead of a high.

It does not produce SBOMs here: use `syft` for a CycloneDX document and `osv-scanner` for a second advisory source.

## When to Use
- To scan a repository or a saved image for vulnerable packages, misconfigurations and secrets.
- Before active cluster testing, to see which workloads run outdated base images.

## Actions
| Action | Meaning |
|---|---|
| `update_db` | Download the vulnerability database. It writes about 2 GB into `trivy-cache` in the run folder; move it somewhere permanent. |
| `scan_iac_fs` | Scan `repo_path` with `cache_dir` as the database folder. |
| `scan_image` | Scan an image archive `image_tar` made with `docker save`. |

## Common Flags
| Parameter | Meaning |
|---|---|
| `repo_path` | Directory to scan. |
| `image_tar` | Image archive to scan. |
| `cache_dir` | Folder with the downloaded database. It is only read, so it can sit on a read-only volume. |

## Scoped Example
Run `update_db` once. Then run `scan_iac_fs` with `repo_path=/work/infra` and `cache_dir=/work/trivy-cache`.

```text
update_db
scan_iac_fs repo_path=/work/infra cache_dir=/work/trivy-cache
```

## Notes
Release 0.77.0 is pinned because older release files are no longer served upstream. Scans pass `--offline-scan` and skip database, Java database and check-bundle updates, so a scan makes no network calls.
