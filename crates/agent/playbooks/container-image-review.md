# Container Image Review

## Objective
Decide whether an image is safe to run: what is in it, who it runs as, and what it carries by mistake (CWE-1104, CWE-798, CWE-250).

## Checklist
1. Scan the saved image archive for packages with known vulnerabilities; separate fixed-in-backport from truly vulnerable packages.
2. Search every layer, not just the final filesystem, for secrets: environment files, private keys, tokens in shell history, build arguments recorded in image metadata.
3. Check the runtime user: root by default, the capabilities and writable paths needed, setuid binaries present.
4. Check the base image: a pinned digest, a maintained distribution, no package managers or compilers left in the runtime stage.
5. Check the entry point and exposed ports against what the service needs; look for debug tools and shells.
6. Compare the declared build instructions against the content to find files copied in by mistake.
7. Generate a bill of materials for the record.

## Penta tools
- plugin `trivy`, action `scan_image`: scan a saved image archive.
- plugin `syft`, action `sbom_dir`: bill of materials of the unpacked image.
- plugin `osv-scanner`, action `scan`: a second advisory source.
- `secret_scan`: scan the unpacked layers for credentials.
- plugin `checkov`, action `scan_dir`: policy checks on the build file.
