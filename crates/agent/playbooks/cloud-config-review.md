# Cloud & Infrastructure Configuration Review

## Objective
Find misconfigurations that expose data or widen access.

## Checklist
1. Review identity policies for wildcard actions and resources, and for roles that can be assumed broadly.
2. Check storage, databases and admin interfaces for public exposure.
3. Check where secrets live and how they are rotated.
4. Record each surface in the Coverage Ledger with the outcome and the reason.

## Penta tools
- plugin `prowler`, action `scan`: AWS or Azure posture checks.
- plugin `checkov`, action `scan_dir`: infrastructure-as-code checks.
- plugin `terraform-sec`, action `scan_hcl`: scan Terraform.
- plugin `opa`, action `check_policies`: policy rules over configuration.
- `record_coverage`: record each surface.
