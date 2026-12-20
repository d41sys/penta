# Active Directory & Kerberos Assessment

## Objective
Judge how far an attacker with a foothold could move in an authorized domain by reading how it is configured. This playbook never guesses, sprays or cracks passwords and never requests tickets to crack offline; credential-guessing tools stay off the allowed list.

## Checklist
1. Map what the domain exposes: domain controllers, Kerberos (88), LDAP/LDAPS (389/636), SMB (445), WinRM and certificate enrolment web endpoints, each recorded as an asset.
2. From operator-supplied exports (LDAP dumps, group policy reports, graph-collector output), list service accounts with a service principal name, and note which have old encryption types allowed, no password expiry, or membership in privileged groups. Report the exposure; do not request or crack their tickets.
3. Check delegation: accounts or computers trusted for unconstrained delegation, constrained delegation to sensitive services, and resource-based delegation writable by non-admins.
4. Check certificate services: templates that let the requester name the subject, allow client authentication, and grant enrolment to broad groups; weak mapping of certificates to accounts.
5. Check signing and binding: SMB signing and LDAP signing/channel binding required on domain controllers; legacy NTLM still accepted; print spooler and similar coercion-prone services running on controllers.
6. Check administrative tiering: where privileged accounts log on, local administrator password reuse, stale privileged accounts, and AdminSDHolder-protected group drift.
7. Rank each exposure by the number of hops it saves an attacker; record clean checks in the Coverage Ledger as `no_issue_found`.

## Penta tools
- plugin `nmap`, action `service_scan`: fingerprint the Kerberos, LDAP, SMB and WinRM services of in-scope hosts.
- `cve_lookup`: match the domain controller's operating system and service versions to known vulnerabilities.
- `knowledge_lookup`: look up the technique or advisory behind a configuration weakness.
- `upsert_hypothesis`: keep each unconfirmed attack path as an open hypothesis.
- `record_coverage`: record each checked control with its outcome.
