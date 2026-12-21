# Google Cloud IAM Review

## Objective
Find how a principal in a Google Cloud organization could escalate, and what is public (CWE-269, CWE-732).

## Checklist
1. List bindings at organization, folder and project level; flag basic roles (owner, editor), `allUsers` and `allAuthenticatedUsers`, and custom roles with `setIamPolicy` or `actAs`-type permissions.
2. Review service accounts: user-managed keys (should be none or short-lived), default compute service account with editor, accounts that can impersonate others, and workloads using broad scopes.
3. Review exposure: public storage buckets, open firewall rules, public database addresses, public images and snapshots.
4. Review organization policy: domain-restricted sharing, key creation disabled, uniform bucket access, external addresses restricted.
5. Review metadata access: workloads that can reach the metadata server with a high-privilege account.
6. Review logging: admin and data access logs enabled and exported to a protected sink.
7. Write escalation chains and note the permission that makes each step possible.

## Penta tools
- plugin `checkov`, action `scan_dir`: policy checks on infrastructure definitions that create the bindings.
- plugin `terraform-sec`, action `scan_json`: review infrastructure definitions.
- plugin `opa`, action `check_policies`: policy rules over exported bindings.
- `secret_scan`: find service account keys in repositories.
