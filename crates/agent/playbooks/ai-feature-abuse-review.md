# AI Feature Abuse Review

## Objective
Find ways untrusted content can steer an LLM feature into actions its user did not intend (OWASP LLM Top 10).

## Checklist
1. List the content sources the model reads and the tools or data it can reach.
2. Check whether model output is rendered, executed or sent onward without encoding or confirmation.
3. Check that the model's permissions are no wider than its user's.
4. Record each result in the Coverage Ledger; keep unproven leads as hypotheses.

## Penta tools
- plugin `garak`, action `probe_suite`: probe a model endpoint.
- plugin `promptfoo`, action `redteam_eval`: red-team evaluation.
- `upsert_hypothesis`: keep unproven leads open.
- `record_coverage`: record each result.
