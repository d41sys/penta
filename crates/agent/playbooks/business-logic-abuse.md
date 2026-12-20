# Business Logic Abuse Review

## Objective
Find flaws where every request is valid but the sequence or values break the business rule (CWE-840).

## Checklist
1. Write the intended workflow as a state diagram: registration, cart, checkout, approval, refund, invitation, subscription.
2. Skip steps: call a late-step endpoint directly; reuse a confirmation token from an earlier order; replay a completed step.
3. Tamper with values the client sends: price, discount, currency, quantity (negative, zero, fractional, very large), shipping, ids of related objects.
4. Rule limits: coupon stacking, one-per-customer limits bypassed with case or alias changes in the email, trial abuse, referral loops.
5. State confusion: act on an object after cancellation, after a refund, or while another request is in flight (see the race playbook).
6. Role confusion: a normal user performing an approver action by calling its endpoint.
7. Record every attempted rule in the Coverage Ledger, including those that held; mutations ask for approval.

## Penta tools
- `http_request`: drive the workflow step by step.
- `intruder_attack`: vary values across a list for one field.
- `diff_auth_roles`: check that approver actions refuse ordinary users.
- `race_burst`: test a limited action under concurrency.
- `record_coverage`: record each rule and its outcome.
