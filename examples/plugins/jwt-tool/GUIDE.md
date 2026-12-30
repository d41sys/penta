# Plugin Guide: `jwt-tool`

**Tier:** 3 (Pinned source checkout in a Python venv · No ephemeral mode · App & Web Suite)  
**Risk:** Active (token decoding is passive; replay and tamper checks are active)

## What It Does
`jwt-tool` decodes JSON Web Token headers and claims and tests common token validation flaws such as `alg: "none"`, algorithm confusion (`RS256` to `HS256`), weak HMAC secrets, and missing expiration or audience checks.

## Setup
Penta checks out `jwt_tool` at a pinned commit (tag v2.3.0). Run `create_venv`, then `install_requirements`, once before the first token check. Python 3.9 or newer is required.

## When to Use
- Whenever you spot an `Authorization: Bearer eyJ...` header or JWT session cookie in Penta's Traffic Inspector.
- During authentication and authorization reviews (OWASP ASVS v5.0 V9 / API2) to verify strict server-side signature validation.

## Common Flags
| Flag | Meaning |
|---|---|
| `<token>` | Inspect and pretty-print JWT header, payload, and signature metadata |
| `-X a` | Test `alg: none` signature bypass against a scoped target |
| `-C -d <wordlist>` | Test weak HMAC signing secrets offline against a captured token |
| `-I -pc <claim> -pv <val>` | Tamper a specific payload claim for authorized role-escalation checks |

## Scoped Example
```bash
TOKEN=$(curl -s http://127.0.0.1:3000/api/auth/token | jq -r '.token')
jwt_tool "$TOKEN"
```
