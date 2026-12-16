# CSRF Token Check

## Objective
Confirm state-changing requests need an unpredictable token.

## Checklist
1. Replay a POST without the token.
2. Replay it with another user's token.
