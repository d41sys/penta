//! Upper intelligence layer: 2-phase LLM orchestration, model-tier routing, AES-GCM AAD
//! Credential Vault, PoC Verifier Gate, Minimal Mentor Lens, and ACP client.

pub mod acp;
pub mod llm;
pub mod mentor;
pub mod planner;
pub mod vault;
pub mod verifier;

pub use acp::{
    AcpFrame, AcpProvider, build_prompt_frame, build_steering_frame, evaluate_acp_permission,
    redact_acp_payload,
};
pub use llm::{LlmError, LlmProviderKind, ModelProfile, ModelRouter, TaskTier};
pub use mentor::{GuidedStepProposal, MentorCard, MentorLens};
pub use planner::{AssessmentReport, run_two_phase_assessment};
pub use vault::{AuthRole, CredentialVault, SealedCredential, VaultError};
pub use verifier::{FindingStage, HttpPocSpec, PocReplayOutcome, VerifyError, verify_http_poc};

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::{Actor, EventBus, EventKind, WorkspaceStore};
    use penta_lab::start_practice_lab;
    use penta_policy::{ActionRisk, PolicyDecision, ScopePolicy};
    use serde_json::json;

    #[test]
    fn candidate_finding_requires_passing_poc_before_verification() {
        assert_eq!(
            FindingStage::Candidate.promote_if_replayed(false),
            FindingStage::Candidate
        );
        assert_eq!(
            FindingStage::Candidate.promote_if_replayed(true),
            FindingStage::Verified
        );
    }

    #[test]
    fn credential_vault_enforces_aes_gcm_per_row_aad() -> Result<(), Box<dyn std::error::Error>> {
        let mut vault = CredentialVault::generate_ephemeral();
        let mut sealed =
            vault.store_role_secret("cred-1", AuthRole::UserA, "Authorization", "Bearer alice")?;
        assert_eq!(vault.unseal_record(&sealed)?, "Bearer alice");

        // Moving ciphertext to another role must fail AAD authentication
        sealed.role = AuthRole::Admin;
        assert!(matches!(
            vault.unseal_record(&sealed),
            Err(VaultError::DecryptFailed)
        ));
        Ok(())
    }

    #[test]
    fn mentor_lens_explains_events_and_caches_concepts() {
        let mut mentor = MentorLens::new();
        let bus = EventBus::new();
        let ev = bus.publish_with_payload(
            Actor::System,
            EventKind::TrafficExchangeCaptured,
            "GET /api/invoices/101 -> 200",
            json!({ "path": "/api/invoices/101" }),
        );
        let card = mentor.explain_event(&ev);
        assert!(card.is_some());
        if let Some(c) = card {
            assert_eq!(c.concept_key, "idor");
            assert!(c.try_in_terminal.is_some());
        }
    }

    #[test]
    fn acp_redacts_secrets_and_gates_intrusive_commands() {
        let raw = json!({
            "sessionId": "s1",
            "authorization": "Bearer super-secret",
            "nested": { "api_key": "sk-12345", "safe": "ok" }
        });
        let redacted = redact_acp_payload(&raw);
        assert_eq!(redacted["authorization"], "<redacted>");
        assert_eq!(redacted["nested"]["api_key"], "<redacted>");
        assert_eq!(redacted["nested"]["safe"], "ok");

        let policy = ScopePolicy::new(vec!["127.0.0.1:3000".to_string()], vec![], true);
        assert!(matches!(
            evaluate_acp_permission(&policy, Some(r"\r\m -rf /"), None, ActionRisk::Passive),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            evaluate_acp_permission(
                &policy,
                Some("sqlmap -u http://127.0.0.1:3000"),
                None,
                ActionRisk::Passive
            ),
            PolicyDecision::RequireApproval { .. }
        ));
    }

    #[tokio::test]
    async fn two_phase_assessment_verifies_all_four_starter_lab_vulnerabilities()
    -> Result<(), Box<dyn std::error::Error>> {
        let lab = start_practice_lab(0).await?;
        let policy = ScopePolicy::new(vec![lab.addr.to_string()], vec![], true);
        let store = WorkspaceStore::open_in_memory()?;
        let bus = EventBus::new();
        let mut vault = CredentialVault::generate_ephemeral();
        vault.store_role_secret(
            "alice",
            AuthRole::UserA,
            "Authorization",
            "Bearer demo-token-alice",
        )?;

        let report =
            run_two_phase_assessment(&lab.base_url(), &policy, &store, &bus, &vault, None, None)
                .await?;

        assert_eq!(report.verified_findings.len(), 4);
        assert!(report.discovered_assets >= 5);
        assert_eq!(store.list_findings()?.len(), 4);
        lab.shutdown();
        Ok(())
    }
}
