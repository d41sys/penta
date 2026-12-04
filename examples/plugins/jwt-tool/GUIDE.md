# Plugin Guide: `jwt-tool`

**Tier:** 1 (Lightweight CLI · No Docker needed)  
**Risk:** Passive (decode) / Active (tamper replay)

## What is it?
`jwt-tool` decodes JWT headers and claims and tests common token validation flaws such as `alg: "none"`, key confusion (`RS256` → `HS256`), and missing signature checks.

## When should you use it?
- Whenever you spot an `Authorization: Bearer eyJ...` header in Penta's Traffic Inspector.

## Try It Yourself (Safe Local Lab — Lab 3)
```bash
curl -s http://127.0.0.1:3000/api/auth/token
```
Copy the returned `eyJ...` token and inspect its header and payload claims before testing whether the server enforces the signature algorithm.
