# Server-Side Template Injection Review

## Objective
Find places where user input becomes template code instead of data (CWE-1336, CWE-94).

## Checklist
1. Find reflected or stored values that pass through a template: email and notification text, error pages, report and invoice generators, custom page builders.
2. Probe with arithmetic in each engine's syntax and compare the response with the literal; a computed result means evaluation.
3. Identify the engine from the behavior of those probes, then read its documented sandbox and escape routes.
4. Prove impact with a harmless read of the configuration or an out-of-band call rather than a command that changes state.
5. Client-side template injection: frameworks that evaluate expressions in HTML the server inserted; test with the browser check.
6. In code review, search for user input concatenated into a template string before rendering, rather than passed as a variable.
7. Fix: pass data as variables, use logic-less or sandboxed engines, and never build templates from user input.

## Penta tools
- `http_request`: send probe strings in each reflected parameter.
- `intruder_attack`: try several engine probes across a list.
- `oast_create_payload`: out-of-band proof of evaluation.
- `browser_xss_check`: check client-side evaluation.
- `code_review`: find string-built templates in the source.
