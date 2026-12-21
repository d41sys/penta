# Infrastructure-as-Code Misconfiguration Review

## Objective
Catch insecure infrastructure while it is still text: public access, missing encryption, broad rules and secrets in state (CWE-732, CWE-311, CWE-798).

## Checklist
1. List the resource types the code creates and group them: network, identity, storage, compute, data, secrets.
2. Network: security groups or firewall rules open to the whole internet on management ports, public subnets for private workloads, load balancers without TLS.
3. Identity: wildcard policies, roles trusted by any principal, access keys created in code.
4. Data: storage and databases without encryption at rest, public access, backups and logs disabled, snapshots shared.
5. Secrets: values written in variables, defaults or state files; state stored locally or without encryption and locking.
6. Check modules and providers: pinned versions, sources from controlled registries.
7. Run policy-as-code for the organization's own rules, then explain any waiver.

## Penta tools
- plugin `terraform-sec`, action `scan_hcl`: scan Terraform source.
- plugin `terraform-sec`, action `scan_json`: scan a plan in JSON.
- plugin `checkov`, action `scan_dir`: broad IaC checks.
- plugin `trivy`, action `scan_iac_fs`: misconfiguration and secret checks.
- plugin `opa`, action `eval_policy`: evaluate custom rules.
