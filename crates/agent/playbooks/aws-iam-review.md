# AWS Identity & Access Review

## Objective
Find how an identity in an AWS account could gain more than intended, and what is exposed publicly (CWE-269, CWE-732).

## Checklist
1. List principals and attached policies: flag wildcard actions or resources, `iam:PassRole` with a broad resource, `iam:CreatePolicyVersion`, `iam:AttachUserPolicy`, `sts:AssumeRole` on many roles, and `lambda`/`ec2` creation combined with `PassRole`.
2. Review role trust policies: principals that are `*` or a whole other account, missing external id for third parties, missing conditions on federated identities.
3. Check public exposure: storage buckets and their policies and ACLs, snapshots and images shared publicly, public database endpoints, open security groups.
4. Check credentials: access keys older than a policy limit, keys on root, users without MFA, keys in code (see the secrets playbook).
5. Check instance metadata: the token-required version enforced, instance roles scoped to the workload.
6. Check logging: audit trail enabled in all regions and delivered to a protected bucket, alerting for the high-risk calls above.
7. Build escalation paths as chains and verify with read-only policy simulation where the engagement allows.

## Penta tools
- plugin `prowler`, action `scan`: AWS configuration and compliance checks.
- plugin `terraform-sec`, action `scan_json`: review infrastructure definitions that create the policies.
- plugin `opa`, action `check_policies`: custom policy rules over exported policies.
- `secret_scan`: find access keys in repositories.
- `record_coverage`: record each service reviewed.
