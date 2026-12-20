# CI/CD Pipeline Security Review

## Objective
Find ways an outside contributor or a poisoned dependency could run code in a pipeline with write access or secrets (CWE-94, CWE-829, CWE-522).

## Checklist
1. Read the workflow files first. Flag triggers that run on untrusted input with secrets: pull-request events from forks that check out the pull-request head, comment and issue triggers.
2. Flag expression injection: attacker-controlled text (branch name, title, body, commit message) interpolated into a shell step.
3. Check token permissions: the default token scope, write access that a job does not need, long-lived cloud keys where short-lived federation would do.
4. Check third-party steps: references by moving tag instead of full commit hash, and steps from unknown publishers.
5. Check caches and artifacts: caches written by untrusted runs and restored by trusted ones; artifacts that carry secrets.
6. Check runners: self-hosted runners reachable by public pull requests, and runners that keep state between jobs.
7. Check release and deploy gates: protected branches, required reviews, environment approvals, signed releases.

## Penta tools
- `read_repo_file`: read each workflow and build script.
- `list_repo_files`: find workflow, build and release files.
- `secret_scan`: find credentials committed in pipeline files.
- plugin `opengrep`, action `scan_repo`: pattern rules over the repository.
- plugin `checkov`, action `scan_dir`: policy checks on pipeline and infrastructure files.
