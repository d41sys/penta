# Azure & Entra ID Review

## Objective
Find privilege escalation and exposure in an Azure tenant and subscription (CWE-269, CWE-284).

## Checklist
1. List directory roles and assignments: permanent global administrators, role assignments to groups that anyone can join, and service principals with directory roles.
2. Review app registrations and enterprise applications: owners who are ordinary users, secrets and certificates with long lifetimes, application permissions with admin consent for broad scopes, multi-tenant apps without validation.
3. Review conditional access: policies that exclude groups or locations too widely, legacy authentication still allowed, MFA gaps for administrators.
4. Review subscription roles: owner and user access administrator at high scope, managed identities with more rights than the workload needs.
5. Review exposure: storage accounts with public blob access or broad shared access signatures, key vaults with network access open, databases with public endpoints.
6. Review automation: runbooks, pipelines and logic apps holding credentials, and the identities they run as.
7. Report each chain from a lower identity to a higher right.

## Penta tools
- plugin `prowler`, action `scan`: Azure configuration checks.
- plugin `terraform-sec`, action `scan_json`: review infrastructure definitions.
- plugin `opa`, action `check_policies`: policy rules over exported configuration.
- `secret_scan`: find client secrets and keys in repositories.
