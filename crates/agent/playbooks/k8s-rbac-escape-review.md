# Kubernetes RBAC & Container Escape Review

## Objective
Find how a compromised pod or a low-privilege user could reach cluster-admin or the node (CWE-269, CWE-250).

## Checklist
1. List cluster roles and bindings from exports; flag wildcard verbs or resources, `secrets` read access, `pods/exec`, and the rights to create pods, bind roles or impersonate.
2. Check service accounts: tokens mounted into pods that do not need them, the default account with extra rights, and long-lived token secrets.
3. Check pod specs for privileged mode, host namespaces, host path mounts, added capabilities, a writable container socket and running as root.
4. Check admission control: whether a baseline or restricted pod security level is enforced per namespace, and policy engine rules for the same.
5. Check node and control-plane exposure: kubelet read/write port, the API server's anonymous access, etcd reachable from workloads, metadata service access from pods.
6. Check network policy: default-deny per namespace, and that pods cannot reach the metadata endpoint or the API of other tenants.
7. Write each escalation as a chain (start identity, step, reached right) and test only what the engagement allows.

## Penta tools
- plugin `kube-bench`, action `run_benchmark`: CIS checks on a node.
- plugin `kyverno`, action `apply_policies`: evaluate admission policies against manifests.
- plugin `opa`, action `check_policies`: evaluate policy-as-code against manifests.
- plugin `checkov`, action `scan_dir`: scan Kubernetes manifests.
- plugin `trivy`, action `scan_image`: scan the workload images.
