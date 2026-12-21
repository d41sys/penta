# Detection & Logging Coverage Review

## Objective
Turn test activity into detection evidence: which steps were logged, which alerted, and which went unseen (CWE-778).

## Checklist
1. List the activity performed in this engagement with times, source addresses and targets.
2. For each, find the log record that should exist (web, authentication, cloud audit, host, network) and whether it did.
3. Check alert rules: write a detection for each high-risk behavior as a rule, then test it against recorded traffic or logs.
4. Check log quality: time sync, user and source fields, retention, tamper protection, and that secrets are not logged.
5. Check response: who is notified, how fast, and what runbook applies.
6. Report gaps with the single rule or log source that would close each.

## Penta tools
- plugin `falco`, action `validate_rules`: check runtime detection rules.
- plugin `falco`, action `replay_capture`: run rules over a recorded capture.
- plugin `suricata`, action `analyze_pcap`: run network rules over a capture.
- plugin `sigma`, action `check_rules`: validate log detection rules.
- `search_traffic`: find the requests that should have raised alerts.
