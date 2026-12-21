# Software Supply Chain & Dependency Review

## Objective
Judge how much of the product is code nobody on the team wrote, and whether it could be swapped (CWE-1104, CWE-829).

## Checklist
1. Produce an inventory: a software bill of materials from the lockfiles and the built artifact, including transitive packages.
2. Match packages against advisories from two independent sources; keep a package that only one source flags as a lead, with the reason.
3. Check for confusion risks: internal package names that also exist on a public registry, unscoped names, registries configured without a priority.
4. Check integrity: lockfiles committed and verified, hashes pinned, install scripts allowed, packages fetched over TLS from a controlled mirror.
5. Check abandoned and typo-adjacent packages, maintainers who changed recently, and packages with install-time network access.
6. Check the build output: artifacts signed, provenance recorded, reproducible where possible.
7. Rank findings by reachability: a vulnerable function the code never calls is a lower priority than one on a request path.

## Penta tools
- plugin `syft`, action `sbom_dir`: write a software bill of materials.
- plugin `osv-scanner`, action `scan`: advisories for the dependency set.
- plugin `trivy`, action `scan_iac_fs`: vulnerable packages and secrets in a folder.
- `cve_lookup`: enrich an advisory with exploitation data.
- `read_repo_file`: read manifests and registry configuration.
