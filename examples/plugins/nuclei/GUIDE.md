# Plugin Guide: `nuclei`

**Tier:** 1 (Single Go Binary · ~25 MB · No Docker needed)  
**Risk:** Active

## What is it?
`nuclei` runs readable YAML templates to check for known CVEs, exposed panels, and common misconfigurations.

## When should you use it?
- **Always filter by detected technology** (`-tags spring`, `-tags graphql`, `-tags misconfig`) instead of running thousands of unrelated templates blindly.

## Try It Yourself (Safe Local Lab)
```bash
nuclei -u http://127.0.0.1:3000 -tags misconfig,exposure -jsonl
```
