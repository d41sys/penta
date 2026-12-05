//! Built-in and workspace-confined Markdown security review playbooks (`skills/<id>/SKILL.md`)
//! inspired by ARTEX (`skills/*/SKILL.md`).

use std::path::Path;

use penta_policy::WorkspaceRoot;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookSkill {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub category: String,
    pub builtin: bool,
    pub markdown: String,
}

const BUILTIN_SKILLS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "api-surface-review",
        "API Surface & Endpoint Review",
        "Structured checklist for mapping in-scope origins, REST/GraphQL routes, and auth boundaries.",
        "Recon",
        "# API Surface & Endpoint Review\n\n## Objective\nDocument every authorized host, route, HTTP method, and authentication requirement before deeper testing.\n\n## Checklist\n1. Confirm workspace scope allowlist and Noise Profile (`quiet` or `balanced`).\n2. Record baseline requests through the local MITM proxy and verify Asset Graph nodes.\n3. Inspect response headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `CORS`) in HTTP History.\n4. Log tested routes and negative outcomes in the Coverage Ledger.\n",
    ),
    (
        "authorization-role-diff",
        "Role & Object Authorization Audit",
        "Systematic OWASP WSTG-ATHZ-04 workflow using sealed Vault credentials and Repeater Role Diff.",
        "Authorization",
        "# Role & Object Authorization Audit\n\n## Objective\nVerify that every object-level and function-level endpoint enforces server-side ownership checks.\n\n## Checklist\n1. Seal `user_a` and `user_b` tokens in the AES-256-GCM Credential Vault.\n2. Identify resource-scoped routes (e.g., `/api/invoices/{id}`, `/api/users/{id}`).\n3. Run **Role Diff** in Repeater to compare baseline vs. cross-user responses.\n4. Confirm findings with a minimal reproducible PoC and record CWE-639 remediation notes.\n",
    ),
    (
        "jwt-session-hardening",
        "JWT & Session Hardening Review",
        "OWASP WSTG-SESS-10 verification steps for token signatures, claims, and cookie flags.",
        "Authentication",
        "# JWT & Session Hardening Review\n\n## Objective\nVerify cryptographic signature enforcement, claim validation, and secure session cookie attributes.\n\n## Checklist\n1. Confirm unsigned or algorithm-confused tokens are rejected (`CWE-347`).\n2. Verify `exp`, `iss`, and `aud` claims are validated server-side.\n3. Check session cookies for `HttpOnly`, `Secure`, and `SameSite` attributes.\n4. Document verified observations with linked HTTP History evidence.\n",
    ),
    (
        "ssrf-redirect-guard",
        "Outbound Fetch & Redirect Boundary Check",
        "Verify URL-fetching endpoints enforce destination allowlists and dial-time IP validation.",
        "Network",
        "# Outbound Fetch & Redirect Boundary Check\n\n## Objective\nEnsure server-side URL fetchers and redirect handlers cannot reach internal or untrusted origins (`CWE-918`, `CWE-601`).\n\n## Checklist\n1. Identify webhook, preview, import, or redirect parameters.\n2. Confirm non-HTTP schemes and private/link-local targets are blocked.\n3. Verify HTTP redirects are re-validated against destination policies.\n4. Record clean checks in the Coverage Ledger as `no_issue_found`.\n",
    ),
    (
        "finding-retest-closure",
        "Finding Retest & Remediation Verification",
        "Re-verify remediated issues without overwriting original proof-of-concept evidence.",
        "Verification",
        "# Finding Retest & Remediation Verification\n\n## Objective\nConfirm whether a previously verified finding is still reproduced or fixed after patching.\n\n## Checklist\n1. Open the finding in **Findings** and review the original PoC and expected behavior.\n2. Click **Retest** to replay the scoped check and record a `reproduced`, `fixed`, or `inconclusive` verdict.\n3. Export the updated Markdown or SARIF 2.1.0 report with retest history.\n",
    ),
];

/// Return all built-in playbooks merged with any custom workspace `skills/<id>/SKILL.md` files.
#[must_use]
pub fn list_playbook_skills(workspace_dir: Option<&Path>) -> Vec<PlaybookSkill> {
    let mut skills: Vec<PlaybookSkill> = BUILTIN_SKILLS
        .iter()
        .map(|(id, name, summary, category, md)| PlaybookSkill {
            id: (*id).to_string(),
            name: (*name).to_string(),
            summary: (*summary).to_string(),
            category: (*category).to_string(),
            builtin: true,
            markdown: (*md).to_string(),
        })
        .collect();

    let Some(ws) = workspace_dir else {
        return skills;
    };
    let skills_dir = ws.join("skills");
    let Ok(entries) = std::fs::read_dir(&skills_dir) else {
        return skills;
    };
    let Ok(root) = WorkspaceRoot::open(ws) else {
        return skills;
    };

    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(id) = name_os.to_str() else {
            continue;
        };
        if !is_safe_skill_id(id) {
            continue;
        }
        let rel = format!("skills/{id}/SKILL.md");
        if let Ok(markdown) = root.read_to_string(&rel) {
            let title = markdown
                .lines()
                .find_map(|l| l.strip_prefix("# ").map(str::trim))
                .filter(|t| !t.is_empty())
                .unwrap_or(id)
                .to_string();
            let custom = PlaybookSkill {
                id: id.to_string(),
                name: title,
                summary: "Custom workspace methodology playbook".to_string(),
                category: "Custom".to_string(),
                builtin: false,
                markdown,
            };
            if let Some(existing) = skills.iter_mut().find(|s| s.id == id) {
                *existing = custom;
            } else {
                skills.push(custom);
            }
        }
    }

    skills
}

/// Save a custom Markdown playbook under `<workspace>/skills/<id>/SKILL.md` confined by `WorkspaceRoot`.
pub fn save_playbook_skill(
    workspace_dir: &Path,
    id: &str,
    markdown: &str,
) -> Result<PlaybookSkill, String> {
    let clean_id = id.trim().to_ascii_lowercase();
    if !is_safe_skill_id(&clean_id) {
        return Err(
            "skill id must be 2..48 lowercase letters, digits, or hyphens (no path separators)"
                .to_string(),
        );
    }
    let root = WorkspaceRoot::open(workspace_dir).map_err(|e| e.to_string())?;
    let rel = format!("skills/{clean_id}/SKILL.md");
    root.write_bytes(&rel, markdown.as_bytes())
        .map_err(|e| e.to_string())?;

    let title = markdown
        .lines()
        .find_map(|l| l.strip_prefix("# ").map(str::trim))
        .filter(|t| !t.is_empty())
        .unwrap_or(&clean_id)
        .to_string();
    Ok(PlaybookSkill {
        id: clean_id,
        name: title,
        summary: "Custom workspace methodology playbook".to_string(),
        category: "Custom".to_string(),
        builtin: false,
        markdown: markdown.to_string(),
    })
}

fn is_safe_skill_id(id: &str) -> bool {
    (2..=48).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn lists_builtin_skills_and_saves_custom_skill_safely() -> Result<(), Box<dyn std::error::Error>>
    {
        let builtins = list_playbook_skills(None);
        assert!(builtins.len() >= 5);

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("penta-skills-{nanos}"));
        std::fs::create_dir_all(&dir)?;

        assert!(save_playbook_skill(&dir, "../escape", "# Bad").is_err());
        let saved = save_playbook_skill(
            &dir,
            "custom-graphql",
            "# GraphQL Review\n\nCheck depth limits.",
        )?;
        assert_eq!(saved.id, "custom-graphql");
        assert!(!saved.builtin);

        let all = list_playbook_skills(Some(&dir));
        assert!(all.iter().any(|s| s.id == "custom-graphql"));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
