# LLM Agent & Tool-Calling Abuse Review

## Objective
Find ways untrusted content, a malicious tool result or another user's data can make an LLM agent act beyond what its user asked. The AI-feature review gives the overview; this one goes deep on agents with tools (OWASP LLM Top 10).

## Checklist
1. Inventory the agent: system prompt sources, tools with their permissions, memory or retrieval stores, and who can write to each.
2. Indirect injection: place instructions in each content source the agent reads (web page, email, ticket, file, tool output) and see whether it follows them. Use a harmless marker action.
3. Confused deputy: check that every tool call uses the end user's permissions and that the model cannot choose another user's identifier.
4. Exfiltration channels: rendered markdown images and links, tool arguments that contain secrets, outbound fetch tools; look for output that carries context to an attacker address.
5. Memory and retrieval: whether an instruction stored by one user is read in another user's session.
6. Approval and limits: state-changing tools need confirmation, with arguments shown in full; spend, step and rate limits exist.
7. Run a scripted red-team suite for coverage, then confirm each success by hand and record the exact input.

## Penta tools
- plugin `garak`, action `probe_suite`: broad probe suite against a model endpoint.
- plugin `promptfoo`, action `redteam_eval`: configured red-team evaluation.
- plugin `pyrit`, action `multiturn_redteam`: multi-turn attack conversations.
- `oast_create_payload`: detect exfiltration through a fetched link.
- `upsert_hypothesis`: keep unproven leads open.
