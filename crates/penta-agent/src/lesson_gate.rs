//! Staged Branch -> Verify -> Promote Agent Lesson Gate.
//!
//! Candidate lessons discovered during autonomous or operator-assisted sessions must pass through
//! an explicit staging gate before promotion into reusable workspace memory:
//!
//! 1. **Stage (`Pending`)**: enforces strict size/count bounds and fail-closed secret/PII scanning
//!    via [`penta_core::assert_no_raw_pii_or_secrets`].
//! 2. **Verify & Promote (`Pending -> Verified`)**: requires a valid 64-character lowercase hex
//!    BLAKE3 evidence digest, re-verifies zero raw secrets/PII, and mints a deterministic
//!    domain-separated [`LessonVerificationReceipt`].
//! 3. **Reject (`Pending -> Rejected`)**: records a bounded, secret-free rejection rationale.
//! 4. **Tamper Check**: [`verify_promoted_lesson`] recomputes the receipt digest over the lesson's
//!    exact fields, evidence digest, and verifier identity so post-promotion edits are detected.

use penta_core::{PrivacyExportError, assert_no_raw_pii_or_secrets};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Cryptographic domain separator for lesson promotion verification receipts.
pub const LESSON_PROMOTION_DOMAIN: &str = "penta:lesson-promotion:v1";

/// Maximum UTF-8 byte length for a staged lesson identifier.
pub const MAX_LESSON_ID_BYTES: usize = 128;

/// Maximum UTF-8 byte length for a staged lesson title.
pub const MAX_LESSON_TITLE_BYTES: usize = 256;

/// Maximum UTF-8 byte length for a staged lesson body.
pub const MAX_LESSON_BODY_BYTES: usize = 8_192;

/// Maximum number of tags attached to a staged lesson.
pub const MAX_LESSON_TAGS: usize = 16;

/// Maximum UTF-8 byte length for an individual lesson tag.
pub const MAX_LESSON_TAG_BYTES: usize = 64;

/// Maximum UTF-8 byte length for a rejection reason.
pub const MAX_REJECTION_REASON_BYTES: usize = 512;

/// Maximum UTF-8 byte length for a verifier identifier (`check_id` or `reviewer`).
pub const MAX_VERIFIER_LABEL_BYTES: usize = 128;

/// Lifecycle stage of a candidate agent lesson.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LessonStage {
    Pending,
    Verified,
    Rejected,
}

/// Authority that attested a candidate lesson's verification evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PromotionVerifier {
    DeterministicCheck { check_id: String },
    OperatorSignOff { reviewer: String },
}

impl PromotionVerifier {
    /// Canonical domain-tagged label bound into [`LessonVerificationReceipt::receipt_blake3`].
    #[must_use]
    pub fn canonical_label(&self) -> String {
        match self {
            Self::DeterministicCheck { check_id } => format!("deterministic_check:{check_id}"),
            Self::OperatorSignOff { reviewer } => format!("operator_sign_off:{reviewer}"),
        }
    }

    fn normalized(self) -> Result<Self, LessonGateError> {
        match self {
            Self::DeterministicCheck { check_id } => {
                let check_id =
                    validate_text_field("verifier.check_id", &check_id, MAX_VERIFIER_LABEL_BYTES)?;
                Ok(Self::DeterministicCheck { check_id })
            }
            Self::OperatorSignOff { reviewer } => {
                let reviewer =
                    validate_text_field("verifier.reviewer", &reviewer, MAX_VERIFIER_LABEL_BYTES)?;
                Ok(Self::OperatorSignOff { reviewer })
            }
        }
    }

    fn validate_in_place(&self) -> Result<(), LessonGateError> {
        match self {
            Self::DeterministicCheck { check_id } => {
                validate_strict_field("verifier.check_id", check_id, MAX_VERIFIER_LABEL_BYTES)
            }
            Self::OperatorSignOff { reviewer } => {
                validate_strict_field("verifier.reviewer", reviewer, MAX_VERIFIER_LABEL_BYTES)
            }
        }
    }
}

/// Deterministic BLAKE3 verification receipt proving a lesson passed the promotion gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LessonVerificationReceipt {
    pub lesson_id: String,
    pub evidence_blake3: String,
    pub verifier: PromotionVerifier,
    pub receipt_blake3: String,
}

/// Candidate or adjudicated agent lesson governed by the promotion gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedLesson {
    pub id: String,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub stage: LessonStage,
    pub receipt: Option<LessonVerificationReceipt>,
    pub rejection_reason: Option<String>,
}

/// Fail-closed validation and transition errors for the lesson promotion gate.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LessonGateError {
    #[error("required lesson field '{field}' must not be empty")]
    EmptyField { field: &'static str },
    #[error("lesson field '{field}' exceeds max length ({actual} > {max} bytes)")]
    FieldTooLong {
        field: &'static str,
        actual: usize,
        max: usize,
    },
    #[error("lesson has too many tags ({actual} > {max})")]
    TooManyTags { actual: usize, max: usize },
    #[error("evidence_blake3 must be a 64-character lowercase hexadecimal BLAKE3 digest")]
    InvalidEvidenceDigest,
    #[error("invalid lesson stage transition from {from:?} to {to:?}")]
    InvalidStageTransition { from: LessonStage, to: LessonStage },
    #[error("sensitive data ({category}) detected in lesson field '{field}'")]
    SensitiveDataDetected {
        field: &'static str,
        category: String,
    },
    #[error("invalid lesson verification receipt: {reason}")]
    InvalidReceipt { reason: String },
}

/// Stage a candidate lesson into [`LessonStage::Pending`].
///
/// Validates all size/count bounds and rejects any raw secrets or PII fail-closed so sensitive
/// material is never staged into workspace memory.
pub fn stage_candidate_lesson(
    id: impl Into<String>,
    title: impl Into<String>,
    body: impl Into<String>,
    tags: Vec<String>,
) -> Result<StagedLesson, LessonGateError> {
    let id = validate_text_field("id", &id.into(), MAX_LESSON_ID_BYTES)?;
    let title = validate_text_field("title", &title.into(), MAX_LESSON_TITLE_BYTES)?;
    let body = validate_text_field("body", &body.into(), MAX_LESSON_BODY_BYTES)?;

    if tags.len() > MAX_LESSON_TAGS {
        return Err(LessonGateError::TooManyTags {
            actual: tags.len(),
            max: MAX_LESSON_TAGS,
        });
    }

    let mut normalized_tags = Vec::with_capacity(tags.len());
    for raw_tag in tags {
        let tag = validate_text_field("tags", &raw_tag, MAX_LESSON_TAG_BYTES)?;
        normalized_tags.push(tag);
    }

    Ok(StagedLesson {
        id,
        title,
        body,
        tags: normalized_tags,
        stage: LessonStage::Pending,
        receipt: None,
        rejection_reason: None,
    })
}

/// Promote a [`LessonStage::Pending`] lesson to [`LessonStage::Verified`] with a deterministic
/// domain-separated BLAKE3 receipt.
///
/// Re-checks all field bounds and zero raw secrets/PII so mutated or deserialized lessons cannot
/// bypass the fail-closed privacy/secret gate.
pub fn promote_staged_lesson(
    lesson: &StagedLesson,
    evidence_blake3: &str,
    verifier: PromotionVerifier,
) -> Result<StagedLesson, LessonGateError> {
    if lesson.stage != LessonStage::Pending {
        return Err(LessonGateError::InvalidStageTransition {
            from: lesson.stage,
            to: LessonStage::Verified,
        });
    }

    if !is_valid_blake3_hex(evidence_blake3) {
        return Err(LessonGateError::InvalidEvidenceDigest);
    }

    let verifier = verifier.normalized()?;
    validate_lesson_contents(lesson)?;

    let receipt_blake3 = compute_lesson_receipt_blake3(
        &lesson.id,
        &lesson.title,
        &lesson.body,
        &lesson.tags,
        evidence_blake3,
        &verifier,
    );
    if !is_valid_blake3_hex(&receipt_blake3) {
        return Err(LessonGateError::InvalidReceipt {
            reason: "computed receipt digest is not valid lowercase BLAKE3 hex".to_string(),
        });
    }

    let receipt = LessonVerificationReceipt {
        lesson_id: lesson.id.clone(),
        evidence_blake3: evidence_blake3.to_string(),
        verifier,
        receipt_blake3,
    };

    Ok(StagedLesson {
        id: lesson.id.clone(),
        title: lesson.title.clone(),
        body: lesson.body.clone(),
        tags: lesson.tags.clone(),
        stage: LessonStage::Verified,
        receipt: Some(receipt),
        rejection_reason: None,
    })
}

/// Transition a [`LessonStage::Pending`] lesson to [`LessonStage::Rejected`] with a bounded,
/// secret-free rejection reason.
pub fn reject_staged_lesson(
    lesson: &StagedLesson,
    reason: &str,
) -> Result<StagedLesson, LessonGateError> {
    if lesson.stage != LessonStage::Pending {
        return Err(LessonGateError::InvalidStageTransition {
            from: lesson.stage,
            to: LessonStage::Rejected,
        });
    }

    let reason = validate_text_field("rejection_reason", reason, MAX_REJECTION_REASON_BYTES)?;

    Ok(StagedLesson {
        id: lesson.id.clone(),
        title: lesson.title.clone(),
        body: lesson.body.clone(),
        tags: lesson.tags.clone(),
        stage: LessonStage::Rejected,
        receipt: None,
        rejection_reason: Some(reason),
    })
}

/// Verify that `lesson` is in [`LessonStage::Verified`] and that its attached
/// [`LessonVerificationReceipt`] cryptographically matches its exact `id`, `title`, `body`,
/// `tags`, `evidence_blake3`, and verifier identity.
#[must_use]
pub fn verify_promoted_lesson(lesson: &StagedLesson) -> bool {
    if lesson.stage != LessonStage::Verified || lesson.rejection_reason.is_some() {
        return false;
    }

    let Some(receipt) = &lesson.receipt else {
        return false;
    };

    if receipt.lesson_id != lesson.id {
        return false;
    }
    if !is_valid_blake3_hex(&receipt.evidence_blake3)
        || !is_valid_blake3_hex(&receipt.receipt_blake3)
    {
        return false;
    }
    if receipt.verifier.validate_in_place().is_err() {
        return false;
    }
    if validate_lesson_contents(lesson).is_err() {
        return false;
    }

    let expected = compute_lesson_receipt_blake3(
        &lesson.id,
        &lesson.title,
        &lesson.body,
        &lesson.tags,
        &receipt.evidence_blake3,
        &receipt.verifier,
    );
    constant_time_eq(expected.as_bytes(), receipt.receipt_blake3.as_bytes())
}

/// Compute the deterministic domain-separated, length-prefixed BLAKE3 receipt digest for a lesson
/// promotion over `(LESSON_PROMOTION_DOMAIN, lesson_id, title, body, tags, evidence_blake3, verifier_label)`.
#[must_use]
pub fn compute_lesson_receipt_blake3(
    lesson_id: &str,
    title: &str,
    body: &str,
    tags: &[String],
    evidence_blake3: &str,
    verifier: &PromotionVerifier,
) -> String {
    let verifier_label = verifier.canonical_label();
    let mut hasher = blake3::Hasher::new();
    update_len_prefixed(&mut hasher, LESSON_PROMOTION_DOMAIN.as_bytes());
    update_len_prefixed(&mut hasher, lesson_id.as_bytes());
    update_len_prefixed(&mut hasher, title.as_bytes());
    update_len_prefixed(&mut hasher, body.as_bytes());
    hasher.update(&(tags.len() as u64).to_le_bytes());
    for tag in tags {
        update_len_prefixed(&mut hasher, tag.as_bytes());
    }
    update_len_prefixed(&mut hasher, evidence_blake3.as_bytes());
    update_len_prefixed(&mut hasher, verifier_label.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, data: &[u8]) {
    hasher.update(&(data.len() as u64).to_le_bytes());
    hasher.update(data);
}

fn validate_lesson_contents(lesson: &StagedLesson) -> Result<(), LessonGateError> {
    validate_strict_field("id", &lesson.id, MAX_LESSON_ID_BYTES)?;
    validate_strict_field("title", &lesson.title, MAX_LESSON_TITLE_BYTES)?;
    validate_strict_field("body", &lesson.body, MAX_LESSON_BODY_BYTES)?;
    if lesson.tags.len() > MAX_LESSON_TAGS {
        return Err(LessonGateError::TooManyTags {
            actual: lesson.tags.len(),
            max: MAX_LESSON_TAGS,
        });
    }
    for tag in &lesson.tags {
        validate_strict_field("tags", tag, MAX_LESSON_TAG_BYTES)?;
    }
    Ok(())
}

fn validate_text_field(
    field: &'static str,
    raw: &str,
    max_bytes: usize,
) -> Result<String, LessonGateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LessonGateError::EmptyField { field });
    }
    if trimmed.len() > max_bytes {
        return Err(LessonGateError::FieldTooLong {
            field,
            actual: trimmed.len(),
            max: max_bytes,
        });
    }
    ensure_no_sensitive_data(field, trimmed)?;
    Ok(trimmed.to_string())
}

fn validate_strict_field(
    field: &'static str,
    value: &str,
    max_bytes: usize,
) -> Result<(), LessonGateError> {
    if value.trim().is_empty() {
        return Err(LessonGateError::EmptyField { field });
    }
    if value.len() > max_bytes {
        return Err(LessonGateError::FieldTooLong {
            field,
            actual: value.len(),
            max: max_bytes,
        });
    }
    ensure_no_sensitive_data(field, value)
}

fn ensure_no_sensitive_data(field: &'static str, text: &str) -> Result<(), LessonGateError> {
    assert_no_raw_pii_or_secrets(text).map_err(|err| match err {
        PrivacyExportError::UnredactedSensitiveData { category } => {
            LessonGateError::SensitiveDataDetected { field, category }
        }
        other => LessonGateError::SensitiveDataDetected {
            field,
            category: other.to_string(),
        },
    })
}

fn is_valid_blake3_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_evidence_digest() -> String {
        blake3::hash(b"replay-proof-session-42-finding-idor")
            .to_hex()
            .to_string()
    }

    #[test]
    fn pending_to_verified_promotion_produces_deterministic_verifiable_receipt()
    -> Result<(), LessonGateError> {
        let staged = stage_candidate_lesson(
            "lesson-idor-001",
            "Check object ownership on invoice lookups",
            "Always replay /api/invoices/{id} with a secondary low-privilege session before concluding authorization holds.",
            vec!["idor".to_string(), "authz".to_string()],
        )?;
        assert_eq!(staged.stage, LessonStage::Pending);
        assert!(staged.receipt.is_none());
        assert!(!verify_promoted_lesson(&staged));

        let evidence = sample_evidence_digest();
        let verifier = PromotionVerifier::DeterministicCheck {
            check_id: "poc-replay-gate".to_string(),
        };
        let promoted_a = promote_staged_lesson(&staged, &evidence, verifier.clone())?;
        let promoted_b = promote_staged_lesson(&staged, &evidence, verifier)?;

        assert_eq!(promoted_a.stage, LessonStage::Verified);
        assert_eq!(promoted_a.receipt, promoted_b.receipt);
        assert!(verify_promoted_lesson(&promoted_a));

        let Some(receipt) = promoted_a.receipt.as_ref() else {
            return Err(LessonGateError::InvalidReceipt {
                reason: "expected receipt after promotion".to_string(),
            });
        };
        assert_eq!(receipt.lesson_id, "lesson-idor-001");
        assert_eq!(receipt.evidence_blake3, evidence);
        assert_eq!(receipt.receipt_blake3.len(), 64);
        Ok(())
    }

    #[test]
    fn tampering_with_promoted_lesson_fails_verification() -> Result<(), LessonGateError> {
        let staged = stage_candidate_lesson(
            "lesson-ssrf-002",
            "Validate redirect hops on webhook previews",
            "Re-check scope policy after HTTP 302 redirects to catch internal metadata hops.",
            vec!["ssrf".to_string()],
        )?;
        let promoted = promote_staged_lesson(
            &staged,
            &sample_evidence_digest(),
            PromotionVerifier::OperatorSignOff {
                reviewer: "lead-analyst".to_string(),
            },
        )?;
        assert!(verify_promoted_lesson(&promoted));

        let mut tampered_body = promoted.clone();
        tampered_body.body.push_str(" (edited)");
        assert!(!verify_promoted_lesson(&tampered_body));

        let mut tampered_title = promoted.clone();
        tampered_title.title = "Different title".to_string();
        assert!(!verify_promoted_lesson(&tampered_title));

        let mut tampered_evidence = promoted;
        if let Some(receipt) = tampered_evidence.receipt.as_mut() {
            receipt.evidence_blake3 = blake3::hash(b"other-evidence").to_hex().to_string();
        }
        assert!(!verify_promoted_lesson(&tampered_evidence));
        Ok(())
    }

    #[test]
    fn staging_or_promoting_lesson_with_synthetic_secret_fails_closed()
    -> Result<(), LessonGateError> {
        let synthetic_token = format!("{}{}{}", "ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");

        let stage_err = stage_candidate_lesson(
            "lesson-leak-003",
            "Never persist credentials",
            format!("Captured token {synthetic_token} in debug log"),
            vec!["secrets".to_string()],
        );
        assert!(matches!(
            stage_err,
            Err(LessonGateError::SensitiveDataDetected { field: "body", .. })
        ));

        // Even a manually tampered Pending lesson must be blocked during promotion.
        let mut staged = stage_candidate_lesson(
            "lesson-leak-004",
            "Clean title",
            "Clean initial body",
            vec!["auth".to_string()],
        )?;
        staged.body = format!("Injected post-stage credential {synthetic_token}");

        let promote_err = promote_staged_lesson(
            &staged,
            &sample_evidence_digest(),
            PromotionVerifier::DeterministicCheck {
                check_id: "replay-check".to_string(),
            },
        );
        assert!(matches!(
            promote_err,
            Err(LessonGateError::SensitiveDataDetected { field: "body", .. })
        ));
        Ok(())
    }

    #[test]
    fn invalid_transitions_and_malformed_evidence_digest_fail_closed() -> Result<(), LessonGateError>
    {
        let staged = stage_candidate_lesson(
            "lesson-state-005",
            "Verify state transitions",
            "Lessons must only promote once from Pending with valid evidence.",
            vec!["workflow".to_string()],
        )?;
        let verifier = PromotionVerifier::DeterministicCheck {
            check_id: "unit-check".to_string(),
        };

        // Malformed digests: short, uppercase, non-hex.
        assert_eq!(
            promote_staged_lesson(&staged, "deadbeef", verifier.clone()),
            Err(LessonGateError::InvalidEvidenceDigest)
        );
        assert_eq!(
            promote_staged_lesson(&staged, &"A".repeat(64), verifier.clone()),
            Err(LessonGateError::InvalidEvidenceDigest)
        );
        assert_eq!(
            promote_staged_lesson(&staged, &"z".repeat(64), verifier.clone()),
            Err(LessonGateError::InvalidEvidenceDigest)
        );

        // Verified -> Verified must fail closed.
        let verified = promote_staged_lesson(&staged, &sample_evidence_digest(), verifier.clone())?;
        assert_eq!(
            promote_staged_lesson(&verified, &sample_evidence_digest(), verifier.clone()),
            Err(LessonGateError::InvalidStageTransition {
                from: LessonStage::Verified,
                to: LessonStage::Verified,
            })
        );

        // Rejected -> Verified must fail closed.
        let rejected = reject_staged_lesson(&staged, "Insufficient reproducibility evidence")?;
        assert_eq!(
            promote_staged_lesson(&rejected, &sample_evidence_digest(), verifier),
            Err(LessonGateError::InvalidStageTransition {
                from: LessonStage::Rejected,
                to: LessonStage::Verified,
            })
        );
        Ok(())
    }

    #[test]
    fn pending_to_rejected_lifecycle_records_reason_and_blocks_verification()
    -> Result<(), LessonGateError> {
        let staged = stage_candidate_lesson(
            "lesson-reject-006",
            "Unverified heuristic",
            "Observed noisy 500 error without deterministic reproduction.",
            vec!["triage".to_string()],
        )?;

        assert_eq!(
            reject_staged_lesson(&staged, "   "),
            Err(LessonGateError::EmptyField {
                field: "rejection_reason",
            })
        );

        let rejected = reject_staged_lesson(&staged, "Flaky behavior did not replay cleanly")?;
        assert_eq!(rejected.stage, LessonStage::Rejected);
        assert!(rejected.receipt.is_none());
        assert_eq!(
            rejected.rejection_reason.as_deref(),
            Some("Flaky behavior did not replay cleanly")
        );
        assert!(!verify_promoted_lesson(&rejected));

        // Double rejection fails closed.
        assert_eq!(
            reject_staged_lesson(&rejected, "Already rejected"),
            Err(LessonGateError::InvalidStageTransition {
                from: LessonStage::Rejected,
                to: LessonStage::Rejected,
            })
        );
        Ok(())
    }

    #[test]
    fn mutating_promoted_lesson_tags_fails_verification() -> Result<(), LessonGateError> {
        let staged = stage_candidate_lesson(
            "lesson-tags-007",
            "Bind tags into promotion receipt",
            "Tags govern lesson retrieval and routing, so post-promotion tag edits must invalidate verification.",
            vec!["authz".to_string(), "idor".to_string()],
        )?;
        let promoted = promote_staged_lesson(
            &staged,
            &sample_evidence_digest(),
            PromotionVerifier::DeterministicCheck {
                check_id: "tag-integrity-check".to_string(),
            },
        )?;
        assert!(verify_promoted_lesson(&promoted));

        let mut added_tag = promoted.clone();
        added_tag.tags.push("bypass".to_string());
        assert!(!verify_promoted_lesson(&added_tag));

        let mut edited_tag = promoted.clone();
        edited_tag.tags[0] = "ssrf".to_string();
        assert!(!verify_promoted_lesson(&edited_tag));

        let mut reordered_tags = promoted.clone();
        reordered_tags.tags.reverse();
        assert!(!verify_promoted_lesson(&reordered_tags));

        let mut cleared_tags = promoted;
        cleared_tags.tags.clear();
        assert!(!verify_promoted_lesson(&cleared_tags));
        Ok(())
    }
}
