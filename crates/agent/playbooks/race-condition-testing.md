# Race Condition & Limit-Overrun Testing

## Objective
Show whether a state check can be beaten by sending the same action many times at once (CWE-362, CWE-367).

## Checklist
1. List the single-use or limited actions: coupon and gift-card redemption, balance transfer, withdrawal, invite acceptance, vote, like, password-reset token use, one-time MFA code, file quota.
2. Record the normal sequence and the state it changes, so you know what a successful overrun looks like.
3. Use the synchronized burst tool with a small count first; compare the number of successes to the number allowed.
4. Vary what is raced: the same request, two different actions on one object, and a request against a delete or state change.
5. Re-read the state afterward and look for duplicates, negative balances and orphaned records.
6. Use test accounts and values; for money or stock, agree a safe amount in advance. A mutation will ask for approval.
7. Report the check, the window, the burst size that works and the fix (a database constraint or atomic update, not an application lock).

## Penta tools
- `race_burst`: send a synchronized burst of identical requests.
- `http_request`: read state before and after.
- `intruder_attack`: vary the second action raced against the first.
- `verify_poc`: record the overrun with before and after state.
