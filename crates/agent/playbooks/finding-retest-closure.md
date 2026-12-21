# Finding Retest & Remediation Verification

## Objective
Confirm whether a previously verified finding is still reproduced or fixed after patching.

## Checklist
1. Open the finding in **Findings** and review the original PoC and expected behavior.
2. Click **Retest** to replay the scoped check and record a `reproduced`, `fixed`, or `inconclusive` verdict.
3. Export the updated Markdown or SARIF 2.1.0 report with retest history.

## Penta tools
- `list_findings`: list findings to retest.
- `retest_poc`: replay a stored proof without saving it.
- `verify_poc`: record the new verdict with evidence.
