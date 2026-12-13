//! Deterministic Incident Response (IR) Tabletop Simulator grounded in NIST SP 800-61r3.
//!
//! Provides built-in realistic tabletop scenarios spanning all five NIST SP 800-61r3
//! lifecycle phases (`Preparation`, `Detection & Analysis`, `Containment`,
//! `Eradication & Recovery`, `Post-Incident`), stateful inject progression via
//! [`TabletopSession`], deterministic choice + rationale rubric grading (`0..=100`),
//! and Markdown After-Action Report (AAR) export.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum byte length accepted for an operator's free-text rationale per inject.
pub const MAX_TABLETOP_RATIONALE_BYTES: usize = 16 * 1024;

/// NIST SP 800-61r3 Incident Response lifecycle phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrPhase {
    Preparation,
    DetectionAndAnalysis,
    Containment,
    EradicationAndRecovery,
    PostIncident,
}

impl IrPhase {
    /// Canonical ordered list of all five NIST SP 800-61r3 phases.
    pub const ALL: [Self; 5] = [
        Self::Preparation,
        Self::DetectionAndAnalysis,
        Self::Containment,
        Self::EradicationAndRecovery,
        Self::PostIncident,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preparation => "Preparation",
            Self::DetectionAndAnalysis => "Detection & Analysis",
            Self::Containment => "Containment",
            Self::EradicationAndRecovery => "Eradication & Recovery",
            Self::PostIncident => "Post-Incident",
        }
    }
}

impl fmt::Display for IrPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complexity tier for a tabletop scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabletopDifficulty {
    Standard,
    Advanced,
    Executive,
}

impl TabletopDifficulty {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Advanced => "advanced",
            Self::Executive => "executive",
        }
    }
}

impl fmt::Display for TabletopDifficulty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Readiness grade derived deterministically from the `0..=100` tabletop score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabletopGrade {
    NeedsRemediation,
    Developing,
    Proficient,
    Exemplary,
}

impl TabletopGrade {
    #[must_use]
    pub const fn from_score(score: u8) -> Self {
        if score >= 90 {
            Self::Exemplary
        } else if score >= 75 {
            Self::Proficient
        } else if score >= 55 {
            Self::Developing
        } else {
            Self::NeedsRemediation
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exemplary => "Exemplary",
            Self::Proficient => "Proficient",
            Self::Developing => "Developing",
            Self::NeedsRemediation => "Needs Remediation",
        }
    }
}

impl fmt::Display for TabletopGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed errors returned by [`TabletopSession`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TabletopError {
    #[error("unknown tabletop scenario '{0}'")]
    UnknownScenario(String),
    #[error("tabletop scenario '{0}' has no injects")]
    EmptyScenario(String),
    #[error("tabletop session is already complete")]
    SessionAlreadyComplete,
    #[error("unknown choice '{choice_id}' for inject '{inject_id}'")]
    UnknownChoice {
        inject_id: String,
        choice_id: String,
    },
    #[error("rationale too large: {bytes} bytes exceeds limit of {max_bytes} bytes")]
    RationaleTooLarge { bytes: usize, max_bytes: usize },
    #[error("cannot finalize incomplete session: {completed} of {total} injects completed")]
    IncompleteSession { completed: usize, total: usize },
}

/// Single multiple-choice response option within a [`TabletopInject`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabletopChoice {
    pub id: String,
    pub label: String,
    pub description: String,
    pub score_points: u8,
    pub feedback: String,
    pub missed_controls: Vec<String>,
}

/// Deterministic rubric criterion evaluated against the operator's rationale text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RubricCriterion {
    pub id: String,
    pub control: String,
    pub description: String,
    pub keywords: Vec<String>,
    pub points: u8,
}

/// Single progressive exercise inject anchored to a NIST SP 800-61r3 phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabletopInject {
    pub id: String,
    pub sequence: usize,
    pub phase: IrPhase,
    pub timestamp_offset_mins: u32,
    pub title: String,
    pub narrative: String,
    pub artifacts: Vec<String>,
    pub choices: Vec<TabletopChoice>,
    pub rubric_criteria: Vec<RubricCriterion>,
}

impl TabletopInject {
    /// Maximum achievable points for this inject (best choice + all rubric criteria).
    #[must_use]
    pub fn max_points(&self) -> u32 {
        let best_choice = self
            .choices
            .iter()
            .map(|c| u32::from(c.score_points))
            .max()
            .unwrap_or(0);
        let rubric_total: u32 = self
            .rubric_criteria
            .iter()
            .map(|r| u32::from(r.points))
            .sum();
        best_choice.saturating_add(rubric_total)
    }
}

/// Complete IR tabletop scenario definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabletopScenario {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub difficulty: TabletopDifficulty,
    pub attack_techniques: Vec<String>,
    pub injects: Vec<TabletopInject>,
}

/// Deterministic evaluation record for a completed inject turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabletopInjectEvaluation {
    pub inject_id: String,
    pub sequence: usize,
    pub phase: IrPhase,
    pub selected_choice_id: String,
    pub selected_choice_label: String,
    pub rationale: String,
    pub choice_points: u8,
    pub rubric_points: u8,
    pub earned_points: u32,
    pub max_points: u32,
    pub matched_criteria: Vec<String>,
    pub missed_controls: Vec<String>,
    pub feedback: String,
}

/// Aggregated performance summary for a single NIST SP 800-61r3 phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseScoreSummary {
    pub phase: IrPhase,
    pub inject_count: usize,
    pub earned_points: u32,
    pub max_points: u32,
    /// Deterministic integer percentage (`0..=100`).
    pub score_percent: u8,
}

/// Final After-Action Report (AAR) produced by [`TabletopSession::finalize`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabletopAfterActionReport {
    pub scenario_id: String,
    pub scenario_title: String,
    pub framework: String,
    pub attack_techniques: Vec<String>,
    /// Normalized deterministic score (`0..=100`).
    pub score: u8,
    pub grade: TabletopGrade,
    pub total_earned_points: u32,
    pub total_max_points: u32,
    pub phase_breakdown: Vec<PhaseScoreSummary>,
    pub evaluations: Vec<TabletopInjectEvaluation>,
    pub missed_controls: Vec<String>,
    pub recommendations: Vec<String>,
}

impl TabletopAfterActionReport {
    /// Render a deterministic NIST SP 800-61r3 Markdown After-Action Report.
    #[must_use]
    pub fn export_markdown(&self) -> String {
        let mut md = String::new();
        md.push_str(&format!(
            "# Incident Response Tabletop After-Action Report: {}\n\n",
            self.scenario_title
        ));
        md.push_str(&format!("- **Scenario ID:** `{}`\n", self.scenario_id));
        md.push_str(&format!("- **Framework:** {}\n", self.framework));
        md.push_str(&format!(
            "- **Overall Score:** `{}/100` (**{}** — {}/{} pts)\n",
            self.score, self.grade, self.total_earned_points, self.total_max_points
        ));
        if !self.attack_techniques.is_empty() {
            md.push_str(&format!(
                "- **ATT&CK Techniques Exercised:** {}\n",
                self.attack_techniques.join(", ")
            ));
        }

        md.push_str("\n## NIST SP 800-61r3 Phase Breakdown\n\n");
        md.push_str("| Phase | Injects | Points | Score |\n");
        md.push_str("| --- | ---: | ---: | ---: |\n");
        for row in &self.phase_breakdown {
            md.push_str(&format!(
                "| {} | {} | {}/{} | {}% |\n",
                row.phase, row.inject_count, row.earned_points, row.max_points, row.score_percent
            ));
        }

        md.push_str("\n## Inject Decision Log\n\n");
        for ev in &self.evaluations {
            md.push_str(&format!(
                "### {}. [{}] `{}` — {}/{} pts\n",
                ev.sequence, ev.phase, ev.inject_id, ev.earned_points, ev.max_points
            ));
            md.push_str(&format!(
                "- **Selected Action:** `{}` — {}\n",
                ev.selected_choice_id, ev.selected_choice_label
            ));
            if !ev.matched_criteria.is_empty() {
                md.push_str(&format!(
                    "- **Rubric Criteria Met:** {}\n",
                    ev.matched_criteria.join(", ")
                ));
            }
            md.push_str(&format!("- **Feedback:** {}\n\n", ev.feedback));
        }

        md.push_str("## Missed Controls\n\n");
        if self.missed_controls.is_empty() {
            md.push_str("- None — all scenario controls were satisfied.\n");
        } else {
            for control in &self.missed_controls {
                md.push_str(&format!("- {control}\n"));
            }
        }

        md.push_str("\n## Follow-Up Recommendations\n\n");
        for rec in &self.recommendations {
            md.push_str(&format!("- {rec}\n"));
        }

        md
    }
}

/// Stateful deterministic tabletop exercise session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabletopSession {
    scenario: TabletopScenario,
    cursor: usize,
    evaluations: Vec<TabletopInjectEvaluation>,
}

impl TabletopSession {
    /// Start a new tabletop session for one of the built-in scenarios in
    /// [`builtin_tabletop_scenarios`].
    pub fn start(scenario_id: &str) -> Result<Self, TabletopError> {
        let scenario = builtin_tabletop_scenarios()
            .into_iter()
            .find(|s| s.id == scenario_id)
            .ok_or_else(|| TabletopError::UnknownScenario(scenario_id.to_string()))?;
        Self::start_with_scenario(scenario)
    }

    /// Start a new tabletop session with a caller-supplied [`TabletopScenario`].
    pub fn start_with_scenario(scenario: TabletopScenario) -> Result<Self, TabletopError> {
        if scenario.injects.is_empty() {
            return Err(TabletopError::EmptyScenario(scenario.id));
        }
        Ok(Self {
            scenario,
            cursor: 0,
            evaluations: Vec::new(),
        })
    }

    #[must_use]
    pub fn scenario(&self) -> &TabletopScenario {
        &self.scenario
    }

    #[must_use]
    pub fn current_inject(&self) -> Option<&TabletopInject> {
        self.scenario.injects.get(self.cursor)
    }

    #[must_use]
    pub const fn current_inject_index(&self) -> usize {
        self.cursor
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.cursor >= self.scenario.injects.len()
    }

    #[must_use]
    pub fn evaluations(&self) -> &[TabletopInjectEvaluation] {
        &self.evaluations
    }

    /// Submit a decision choice and operator rationale for the current inject,
    /// returning its deterministic evaluation and advancing the session cursor.
    pub fn advance(
        &mut self,
        choice_id: &str,
        rationale: &str,
    ) -> Result<TabletopInjectEvaluation, TabletopError> {
        if rationale.len() > MAX_TABLETOP_RATIONALE_BYTES {
            return Err(TabletopError::RationaleTooLarge {
                bytes: rationale.len(),
                max_bytes: MAX_TABLETOP_RATIONALE_BYTES,
            });
        }
        let inject = self
            .scenario
            .injects
            .get(self.cursor)
            .ok_or(TabletopError::SessionAlreadyComplete)?;

        let choice = inject
            .choices
            .iter()
            .find(|c| c.id == choice_id)
            .ok_or_else(|| TabletopError::UnknownChoice {
                inject_id: inject.id.clone(),
                choice_id: choice_id.to_string(),
            })?;

        let rationale_lower = rationale.to_ascii_lowercase();
        let mut rubric_points: u8 = 0;
        let mut matched_criteria = Vec::new();
        let mut missed_controls = BTreeSet::new();

        for ctrl in &choice.missed_controls {
            missed_controls.insert(ctrl.clone());
        }

        for criterion in &inject.rubric_criteria {
            let matched = criterion
                .keywords
                .iter()
                .any(|kw| rationale_lower.contains(&kw.to_ascii_lowercase()));
            if matched {
                rubric_points = rubric_points.saturating_add(criterion.points);
                matched_criteria.push(criterion.id.clone());
            } else {
                missed_controls.insert(criterion.control.clone());
            }
        }

        let earned_points = u32::from(choice.score_points).saturating_add(u32::from(rubric_points));
        let max_points = inject.max_points();

        let evaluation = TabletopInjectEvaluation {
            inject_id: inject.id.clone(),
            sequence: inject.sequence,
            phase: inject.phase,
            selected_choice_id: choice.id.clone(),
            selected_choice_label: choice.label.clone(),
            rationale: rationale.trim().to_string(),
            choice_points: choice.score_points,
            rubric_points,
            earned_points,
            max_points,
            matched_criteria,
            missed_controls: missed_controls.into_iter().collect(),
            feedback: choice.feedback.clone(),
        };

        self.evaluations.push(evaluation.clone());
        self.cursor += 1;
        Ok(evaluation)
    }

    /// Finalize a completed tabletop session into a deterministic [`TabletopAfterActionReport`].
    pub fn finalize(&self) -> Result<TabletopAfterActionReport, TabletopError> {
        let total = self.scenario.injects.len();
        if self.evaluations.len() < total {
            return Err(TabletopError::IncompleteSession {
                completed: self.evaluations.len(),
                total,
            });
        }

        let total_earned_points: u32 = self.evaluations.iter().map(|e| e.earned_points).sum();
        let total_max_points: u32 = self.evaluations.iter().map(|e| e.max_points).sum();
        let score = percent_u8(total_earned_points, total_max_points);
        let grade = TabletopGrade::from_score(score);

        let mut phase_breakdown = Vec::with_capacity(IrPhase::ALL.len());
        for phase in IrPhase::ALL {
            let phase_evals: Vec<&TabletopInjectEvaluation> = self
                .evaluations
                .iter()
                .filter(|e| e.phase == phase)
                .collect();
            let earned: u32 = phase_evals.iter().map(|e| e.earned_points).sum();
            let max: u32 = phase_evals.iter().map(|e| e.max_points).sum();
            phase_breakdown.push(PhaseScoreSummary {
                phase,
                inject_count: phase_evals.len(),
                earned_points: earned,
                max_points: max,
                score_percent: percent_u8(earned, max),
            });
        }

        let missed_controls: Vec<String> = self
            .evaluations
            .iter()
            .flat_map(|e| e.missed_controls.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let mut recommendations = Vec::new();
        for row in &phase_breakdown {
            if row.inject_count > 0 && row.score_percent < 75 {
                recommendations.push(format!(
                    "Run targeted drill on NIST SP 800-61r3 '{}' phase (scored {}%).",
                    row.phase, row.score_percent
                ));
            }
        }
        for control in &missed_controls {
            recommendations.push(format!("Close control gap: {control}."));
        }
        if recommendations.is_empty() {
            recommendations.push(
                "Maintain quarterly tabletop cadence and validate runbook automation in staging."
                    .to_string(),
            );
        }

        Ok(TabletopAfterActionReport {
            scenario_id: self.scenario.id.clone(),
            scenario_title: self.scenario.title.clone(),
            framework: "NIST SP 800-61r3".to_string(),
            attack_techniques: self.scenario.attack_techniques.clone(),
            score,
            grade,
            total_earned_points,
            total_max_points,
            phase_breakdown,
            evaluations: self.evaluations.clone(),
            missed_controls,
            recommendations,
        })
    }
}

fn percent_u8(earned: u32, max: u32) -> u8 {
    if max == 0 {
        return 0;
    }
    let rounded = (u64::from(earned) * 100 + u64::from(max) / 2) / u64::from(max);
    u8::try_from(rounded.min(100)).unwrap_or(100)
}

/// Return the four built-in NIST SP 800-61r3 IR tabletop scenarios:
/// - `ransomware-ad-compromise`
/// - `oauth-supply-chain-token-leak`
/// - `cloud-iam-escalation`
/// - `genai-prompt-injection-exfil`
#[must_use]
pub fn builtin_tabletop_scenarios() -> Vec<TabletopScenario> {
    vec![
        scenario_ransomware_ad_compromise(),
        scenario_oauth_supply_chain_token_leak(),
        scenario_cloud_iam_escalation(),
        scenario_genai_prompt_injection_exfil(),
    ]
}

fn scenario_ransomware_ad_compromise() -> TabletopScenario {
    TabletopScenario {
        id: "ransomware-ad-compromise".to_string(),
        title: "Ransomware & Active Directory Domain Compromise".to_string(),
        summary: "An adversary leverages stolen VPN credentials to Kerberoast service accounts, pivot to a Domain Controller, and stage ransomware encryption across tier-1 servers.".to_string(),
        difficulty: TabletopDifficulty::Advanced,
        attack_techniques: vec![
            "T1078".to_string(),
            "T1558.003".to_string(),
            "T1003.006".to_string(),
            "T1486".to_string(),
        ],
        injects: vec![
            TabletopInject {
                id: "ad-prep-1".to_string(),
                sequence: 1,
                phase: IrPhase::Preparation,
                timestamp_offset_mins: 0,
                title: "Pre-Incident AD & Backup Readiness Verification".to_string(),
                narrative: "Threat intelligence warns of an active ransomware affiliate targeting your sector's VPN appliances. Before an active alert fires, leadership asks which readiness action to prioritize immediately.".to_string(),
                artifacts: vec![
                    "CTI Advisory: Affiliate exploiting unpatched SSL-VPN + Kerberoasting AD SPNs".to_string(),
                    "Backup Dashboard: Last offline restore drill completed 9 months ago".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "verify-offline-backups-and-tier0".to_string(),
                        label: "Verify immutable offline backups, Tier-0 jump hosts, and out-of-band war-room comms".to_string(),
                        description: "Validate air-gapped restore viability, confirm Tier-0 PAW isolation, and stage out-of-band IR comms.".to_string(),
                        score_points: 16,
                        feedback: "Strong preparation: immutable offline backups and out-of-band comms prevent adversary monitoring and extortion leverage.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "email-all-staff-reminder".to_string(),
                        label: "Send an all-hands email reminding employees not to click phishing links".to_string(),
                        description: "Rely on general security awareness without validating backups or AD Tier-0 protections.".to_string(),
                        score_points: 6,
                        feedback: "Awareness alone does not protect Tier-0 identity infrastructure or verify backup recoverability.".to_string(),
                        missed_controls: vec![
                            "Immutable offline backup restore validation".to_string(),
                            "Out-of-band IR communications readiness".to_string(),
                        ],
                    },
                    TabletopChoice {
                        id: "defer-to-quarterly-review".to_string(),
                        label: "Log the advisory for next quarter's risk committee review".to_string(),
                        description: "Take no immediate operational readiness steps.".to_string(),
                        score_points: 0,
                        feedback: "Deferring high-signal sector threat intel leaves backups and Tier-0 AD exposed.".to_string(),
                        missed_controls: vec![
                            "Proactive threat-informed IR readiness".to_string(),
                            "Immutable offline backup restore validation".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "ad-prep-immutable-backups".to_string(),
                        control: "Immutable offline backup verification".to_string(),
                        description: "Explicitly verify immutable/offline backup integrity and restore path.".to_string(),
                        keywords: vec!["immutable".to_string(), "offline".to_string(), "backup".to_string(), "restore".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "ad-prep-oob-comms".to_string(),
                        control: "Out-of-band incident communication channel".to_string(),
                        description: "Prepare out-of-band communication independent of corporate AD/email.".to_string(),
                        keywords: vec!["out-of-band".to_string(), "oob".to_string(), "signal".to_string(), "comms".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "ad-detect-2".to_string(),
                sequence: 2,
                phase: IrPhase::DetectionAndAnalysis,
                timestamp_offset_mins: 20,
                title: "Kerberoasting & DCSync Telemetry Spike".to_string(),
                narrative: "SIEM raises Event ID 4769 (RC4 TGS ticket flood) from workstation WKSTN-42 followed 9 minutes later by Event ID 4662 (DS-Replication-Get-Changes-All) from a non-DC host.".to_string(),
                artifacts: vec![
                    "Windows Security 4769: 64 RC4 service tickets requested by svc_backup_ops".to_string(),
                    "Windows Security 4662: DS-Replication-Get-Changes-All from 10.20.4.19".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "declare-sev1-and-preserve-evidence".to_string(),
                        label: "Declare Sev-1 Domain Compromise, preserve DC/EDR forensic artifacts, and scope blast radius".to_string(),
                        description: "Treat DCSync from a non-DC as active domain takeover, capture volatile telemetry/logs, and map compromised accounts.".to_string(),
                        score_points: 16,
                        feedback: "Correct escalation: non-DC DCSync confirms Tier-0 compromise; preserving forensic evidence enables complete scoping.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "reset-only-service-account".to_string(),
                        label: "Reset svc_backup_ops password and monitor for 24 hours".to_string(),
                        description: "Assume compromise is limited to one service account without investigating DCSync.".to_string(),
                        score_points: 6,
                        feedback: "Once DCSync succeeds, resetting a single service account is ineffective because NTDS hashes including KRBTGT may already be stolen.".to_string(),
                        missed_controls: vec![
                            "Tier-0 DCSync compromise escalation".to_string(),
                            "Forensic telemetry preservation".to_string(),
                        ],
                    },
                    TabletopChoice {
                        id: "reboot-workstation".to_string(),
                        label: "Immediately wipe and reimage WKSTN-42 before collecting logs".to_string(),
                        description: "Destroy volatile forensic evidence without scoping lateral movement.".to_string(),
                        score_points: 2,
                        feedback: "Premature wiping destroys memory/C2 indicators while leaving the adversary active on Domain Controllers.".to_string(),
                        missed_controls: vec![
                            "Forensic evidence preservation before remediation".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "ad-detect-dcsync-scope".to_string(),
                        control: "Domain-wide Tier-0 blast-radius scoping".to_string(),
                        description: "Recognize DCSync implies NTDS/KRBTGT exposure across the forest.".to_string(),
                        keywords: vec!["dcsync".to_string(), "krbtgt".to_string(), "ntds".to_string(), "domain".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "ad-detect-evidence".to_string(),
                        control: "Volatile & SIEM log preservation".to_string(),
                        description: "Preserve memory, DC security logs, and EDR telemetry prior to eradication.".to_string(),
                        keywords: vec!["evidence".to_string(), "memory".to_string(), "preserve".to_string(), "logs".to_string(), "forensic".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "ad-contain-3".to_string(),
                sequence: 3,
                phase: IrPhase::Containment,
                timestamp_offset_mins: 45,
                title: "Active SMB Lateral Movement & GPO Ransomware Staging".to_string(),
                narrative: "EDR detects PsExec/WMI execution pushing an encrypted payload via SYSVOL GPO across application subnets. Business executives demand zero downtime for payroll.".to_string(),
                artifacts: vec![
                    "EDR Alert: New GPO 'WindowsUpdate_Patch' deploying \\\\dc01\\SYSVOL\\stage.exe".to_string(),
                    "NetFlow: High-volume TCP/445 fan-out from 10.20.4.19 to 10.30.0.0/16".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "segment-smb-and-isolate-hosts".to_string(),
                        label: "Enforce emergency network segmentation (block east-west SMB/RPC), isolate infected hosts, and halt GPO replication".to_string(),
                        description: "Sever lateral movement paths and C2 egress while preserving DC forensic state and locking down SYSVOL.".to_string(),
                        score_points: 16,
                        feedback: "Decisive containment stops GPO-driven mass encryption before ransomware detonates across tier-1 workloads.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "block-single-ip-only".to_string(),
                        label: "Block only 10.20.4.19 at the perimeter firewall while keeping internal SMB open".to_string(),
                        description: "Leave east-west SMB and SYSVOL GPO distribution unrestricted.".to_string(),
                        score_points: 6,
                        feedback: "Blocking a single source IP at the perimeter fails to stop GPO propagation already staged on DC01.".to_string(),
                        missed_controls: vec![
                            "East-west network segmentation during active lateral movement".to_string(),
                            "SYSVOL/GPO emergency lockdown".to_string(),
                        ],
                    },
                    TabletopChoice {
                        id: "power-off-all-dcs-without-plan".to_string(),
                        label: "Hard-power off all servers and DCs immediately without coordination".to_string(),
                        description: "Trigger uncontrolled shutdown risking database/AD corruption and losing volatile memory.".to_string(),
                        score_points: 4,
                        feedback: "Unplanned hard power-off risks AD database corruption and destroys memory forensics needed to confirm root cause.".to_string(),
                        missed_controls: vec![
                            "Controlled containment preserving AD integrity".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "ad-contain-segment".to_string(),
                        control: "East-west SMB/RPC segmentation".to_string(),
                        description: "Contain east-west lateral movement and C2 egress.".to_string(),
                        keywords: vec!["segment".to_string(), "smb".to_string(), "isolate".to_string(), "egress".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "ad-contain-gpo".to_string(),
                        control: "GPO/SYSVOL payload quarantine".to_string(),
                        description: "Disable or revert malicious GPO before endpoint polling.".to_string(),
                        keywords: vec!["gpo".to_string(), "sysvol".to_string(), "policy".to_string(), "quarantine".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "ad-eradicate-4".to_string(),
                sequence: 4,
                phase: IrPhase::EradicationAndRecovery,
                timestamp_offset_mins: 240,
                title: "Evicting Golden Ticket Persistence & Clean Recovery".to_string(),
                narrative: "Forensics confirmed NTDS.dit extraction and a rogue Domain Admin account. Containment holds. You must now eradicate persistence and restore operations safely.".to_string(),
                artifacts: vec![
                    "DFIR Finding: NTDS.dit dumped; rogue account 'adm_sync01' added to Enterprise Admins".to_string(),
                    "Backup Verification: Clean immutable snapshot from T-24h verified malware-free".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "double-krbtgt-reset-and-clean-restore".to_string(),
                        label: "Perform staggered double KRBTGT reset (10h+ apart), purge rogue principals/GPOs, patch VPN, and restore from verified immutable backups".to_string(),
                        description: "Invalidate all Golden Tickets via double KRBTGT rotation, close initial access vector, and recover cleanly.".to_string(),
                        score_points: 16,
                        feedback: "Gold-standard AD eradication: double KRBTGT reset invalidates forged TGTs while clean restore + VPN patching prevents immediate re-entry.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "single-krbtgt-reset-only".to_string(),
                        label: "Reset KRBTGT once and re-enable VPN access for business continuity".to_string(),
                        description: "Skip second KRBTGT rotation and leave initial VPN vulnerability unpatched.".to_string(),
                        score_points: 8,
                        feedback: "A single KRBTGT reset still leaves the previous password hash valid for Kerberos ticket decryption, and unpatched VPN enables re-compromise.".to_string(),
                        missed_controls: vec![
                            "Double KRBTGT rotation to evict Golden Tickets".to_string(),
                            "Initial access vector remediation prior to reconnect".to_string(),
                        ],
                    },
                    TabletopChoice {
                        id: "pay-ransom-decryptor".to_string(),
                        label: "Negotiate for a decryptor and keep existing domain controllers in place".to_string(),
                        description: "Rely on adversary tooling without evicting AD persistence.".to_string(),
                        score_points: 0,
                        feedback: "Adversary decryptors never remove backdoors or forged Kerberos trust and expose the organization to repeat extortion.".to_string(),
                        missed_controls: vec![
                            "Double KRBTGT rotation to evict Golden Tickets".to_string(),
                            "Verified clean recovery from immutable backups".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "ad-erad-krbtgt".to_string(),
                        control: "Double KRBTGT password reset".to_string(),
                        description: "Reset KRBTGT twice with sufficient replication interval.".to_string(),
                        keywords: vec!["krbtgt".to_string(), "double".to_string(), "twice".to_string(), "golden".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "ad-erad-rootcause".to_string(),
                        control: "Initial access vector closure before recovery".to_string(),
                        description: "Patch VPN and rotate all privileged credentials before restoring production access.".to_string(),
                        keywords: vec!["vpn".to_string(), "patch".to_string(), "rotate".to_string(), "immutable".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "ad-post-5".to_string(),
                sequence: 5,
                phase: IrPhase::PostIncident,
                timestamp_offset_mins: 1440,
                title: "Post-Incident Lessons Learned & Structural Hardening".to_string(),
                narrative: "Systems are restored and monitored. Legal, CISO, and Engineering convene for the NIST SP 800-61r3 Post-Incident review.".to_string(),
                artifacts: vec![
                    "Timeline Summary: 20m detection, 25m containment, 4h eradication start".to_string(),
                    "Regulatory Clock: 72-hour breach notification window under assessment by Legal".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "blameless-aar-tiered-ad-and-detections".to_string(),
                        label: "Publish blameless AAR, enforce AD tiering/gMSA/phishing-resistant MFA, ship DCSync detections, and coordinate legal disclosures".to_string(),
                        description: "Convert root causes into tracked engineering controls, purple-team regression detections, and formal regulatory compliance.".to_string(),
                        score_points: 16,
                        feedback: "Complete NIST SP 800-61r3 closure: converts incident telemetry into durable preventive and detective controls.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "close-ticket-summary-only".to_string(),
                        label: "Close the incident ticket with a one-paragraph email summary".to_string(),
                        description: "Skip structural control tracking, detection engineering, and legal review.".to_string(),
                        score_points: 4,
                        feedback: "Without tracked hardening and new detections, the same identity attack path remains open.".to_string(),
                        missed_controls: vec![
                            "Blameless post-incident AAR with tracked remediation owners".to_string(),
                            "Detection engineering regression tests".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "ad-post-hardening".to_string(),
                        control: "AD Tiering & phishing-resistant MFA hardening".to_string(),
                        description: "Address systemic AD weaknesses (gMSA, tiering, FIDO2/MFA).".to_string(),
                        keywords: vec!["tier".to_string(), "mfa".to_string(), "gmsa".to_string(), "hardening".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "ad-post-detection".to_string(),
                        control: "Purple-team detection validation & legal notification".to_string(),
                        description: "Add automated detections and coordinate regulatory/legal notification.".to_string(),
                        keywords: vec!["detection".to_string(), "legal".to_string(), "notification".to_string(), "blameless".to_string(), "purple".to_string()],
                        points: 2,
                    },
                ],
            },
        ],
    }
}

fn scenario_oauth_supply_chain_token_leak() -> TabletopScenario {
    TabletopScenario {
        id: "oauth-supply-chain-token-leak".to_string(),
        title: "OAuth Supply-Chain Token Leak & Repository Exfiltration".to_string(),
        summary: "A compromised third-party CI OAuth integration leaks high-privilege refresh tokens, allowing an attacker to clone private repositories and inject malicious release artifacts.".to_string(),
        difficulty: TabletopDifficulty::Standard,
        attack_techniques: vec![
            "T1528".to_string(),
            "T1098".to_string(),
            "T1195.002".to_string(),
            "T1213".to_string(),
        ],
        injects: vec![
            TabletopInject {
                id: "oauth-prep-1".to_string(),
                sequence: 1,
                phase: IrPhase::Preparation,
                timestamp_offset_mins: 0,
                title: "Third-Party OAuth Inventory & Governance".to_string(),
                narrative: "Security engineering is preparing playbooks for SaaS/GitHub supply-chain compromises. Currently any developer can authorize OAuth apps with org-wide `repo` scope.".to_string(),
                artifacts: vec![
                    "GitHub Org Settings: Third-party OAuth app access restrictions = Disabled".to_string(),
                    "Entra ID: User consent allowed for unverified publisher apps".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "enforce-oauth-allowlist-and-audit-logging".to_string(),
                        label: "Enforce OAuth app approval allowlists, least-privilege scopes, and streaming audit-log retention".to_string(),
                        description: "Restrict consent to approved apps and guarantee GitHub/IdP audit logs stream to SIEM.".to_string(),
                        score_points: 16,
                        feedback: "Preventive consent governance + audit log retention dramatically reduces supply-chain blast radius.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "spreadsheet-annual-review".to_string(),
                        label: "Track OAuth apps manually in an annual spreadsheet review".to_string(),
                        description: "Allow unrestricted self-service consent between annual reviews.".to_string(),
                        score_points: 6,
                        feedback: "Annual reviews cannot detect or stop compromised OAuth tokens abused within minutes.".to_string(),
                        missed_controls: vec![
                            "OAuth consent allowlist governance".to_string(),
                            "Real-time GitHub/IdP audit log streaming".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "oauth-prep-allowlist".to_string(),
                        control: "OAuth app approval allowlist & least privilege".to_string(),
                        description: "Require admin approval and minimal scopes for third-party OAuth apps.".to_string(),
                        keywords: vec!["allowlist".to_string(), "approval".to_string(), "least".to_string(), "scope".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "oauth-prep-telemetry".to_string(),
                        control: "Audit log streaming retention".to_string(),
                        description: "Stream GitHub and IdP audit logs into SIEM before incidents occur.".to_string(),
                        keywords: vec!["audit".to_string(), "siem".to_string(), "log".to_string(), "stream".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "oauth-detect-2".to_string(),
                sequence: 2,
                phase: IrPhase::DetectionAndAnalysis,
                timestamp_offset_mins: 15,
                title: "Vendor Breach Notice & Anomalous Git Clone Surge".to_string(),
                narrative: "A CI SaaS vendor discloses OAuth token theft. Simultaneously, GitHub audit logs show 42 private repos cloned in 8 minutes using the vendor's OAuth app token from an unfamiliar ASN.".to_string(),
                artifacts: vec![
                    "GitHub Audit: action=git.clone count=42 actor_ip=203.0.113.77 oauth_app=BuildPulseCI".to_string(),
                    "GitHub Audit: action=personal_access_token.access_granted followed by workflow edit".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "correlate-audit-timeline-and-scope-repos".to_string(),
                        label: "Ingest full GitHub/IdP audit logs, enumerate every accessed repo/commit/secret, and check for secondary PAT/SSH persistence".to_string(),
                        description: "Build a complete forensic timeline across OAuth token usage, cloned repos, CI workflow edits, and newly minted PATs.".to_string(),
                        score_points: 16,
                        feedback: "Thorough scoping catches secondary persistence (PATs/workflows) that survives vendor token revocation.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "wait-for-vendor-ioc-report".to_string(),
                        label: "Wait 48 hours for the vendor's final forensic report before querying internal logs".to_string(),
                        description: "Delay internal scoping while cloned repos and secrets remain exposed.".to_string(),
                        score_points: 2,
                        feedback: "Waiting on third-party vendor timelines lets attackers pivot into production secrets and release pipelines.".to_string(),
                        missed_controls: vec![
                            "Immediate internal audit-log forensic scoping".to_string(),
                            "Secondary persistence hunting (PATs/SSH keys/workflows)".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "oauth-detect-persistence".to_string(),
                        control: "Secondary persistence hunting (PAT/SSH/CI)".to_string(),
                        description: "Hunt for newly created PATs, deploy keys, or modified CI workflows.".to_string(),
                        keywords: vec!["pat".to_string(), "ssh".to_string(), "workflow".to_string(), "persistence".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "oauth-detect-secrets".to_string(),
                        control: "Exposed repository & secret inventory".to_string(),
                        description: "Inventory all cloned repositories and embedded/CI secrets at risk.".to_string(),
                        keywords: vec!["repo".to_string(), "secret".to_string(), "timeline".to_string(), "commit".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "oauth-contain-3".to_string(),
                sequence: 3,
                phase: IrPhase::Containment,
                timestamp_offset_mins: 35,
                title: "Revoking Compromised OAuth App & Freezing Releases".to_string(),
                narrative: "Timeline confirms the stolen OAuth token pushed a commit to a release workflow 12 minutes ago. A production deploy is queued.".to_string(),
                artifacts: vec![
                    "CI Pipeline: Release v4.12.0 pending signature on modified .github/workflows/release.yml".to_string(),
                    "OAuth App: BuildPulseCI still holds active org-wide write token".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "revoke-oauth-freeze-ci-and-block-egress".to_string(),
                        label: "Revoke the OAuth app authorization, suspend newly created PATs/SSH keys, freeze release pipelines, and quarantine pending artifacts".to_string(),
                        description: "Immediately cut attacker access and halt potentially trojanized releases.".to_string(),
                        score_points: 16,
                        feedback: "Excellent containment: stops both further exfiltration and downstream customer supply-chain compromise.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "revoke-oauth-only-let-release-ship".to_string(),
                        label: "Revoke the OAuth app token but let the queued production release finish".to_string(),
                        description: "Fail to freeze CI releases after confirmed workflow tampering.".to_string(),
                        score_points: 4,
                        feedback: "Allowing a tampered release pipeline to publish ships attacker code directly to customers.".to_string(),
                        missed_controls: vec![
                            "Release pipeline freeze and artifact quarantine".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "oauth-contain-revoke".to_string(),
                        control: "Immediate OAuth & secondary token revocation".to_string(),
                        description: "Revoke both the compromised OAuth app and any derived PATs/SSH keys.".to_string(),
                        keywords: vec!["revoke".to_string(), "token".to_string(), "oauth".to_string(), "suspend".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "oauth-contain-freeze".to_string(),
                        control: "CI/CD release freeze & artifact quarantine".to_string(),
                        description: "Halt deployments and quarantine builds produced during the compromise window.".to_string(),
                        keywords: vec!["freeze".to_string(), "release".to_string(), "pipeline".to_string(), "artifact".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "oauth-eradicate-4".to_string(),
                sequence: 4,
                phase: IrPhase::EradicationAndRecovery,
                timestamp_offset_mins: 180,
                title: "Secret Rotation & Signed Artifact Verification".to_string(),
                narrative: "The malicious workflow change is reverted. Now engineering must safely resume deployments without leaking or reusing exposed credentials.".to_string(),
                artifacts: vec![
                    "Secret Scan: 14 CI secrets and 2 package-signing keys accessible to affected workflows".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "rotate-all-secrets-and-verify-provenance".to_string(),
                        label: "Rotate all exposed CI/signing secrets, audit commit/artifact cryptographic provenance, and rebuild from verified clean commits".to_string(),
                        description: "Assume full secret exposure in accessed repos/CI, rotate signing material, and verify SLSA/artifact provenance.".to_string(),
                        score_points: 16,
                        feedback: "Thorough eradication ensures no leaked signing key or CI credential can be replayed post-recovery.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "revert-commit-and-resume".to_string(),
                        label: "Revert the single malicious commit and resume normal CI deployments".to_string(),
                        description: "Skip rotating CI/signing keys exposed to the compromised workflow.".to_string(),
                        score_points: 6,
                        feedback: "Reverting git history does not invalidate secrets already exfiltrated during workflow execution.".to_string(),
                        missed_controls: vec![
                            "Full rotation of CI and signing secrets".to_string(),
                            "Cryptographic build provenance verification".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "oauth-erad-rotate".to_string(),
                        control: "Comprehensive CI & signing secret rotation".to_string(),
                        description: "Rotate all secrets and signing keys reachable by the compromised workflow.".to_string(),
                        keywords: vec!["rotate".to_string(), "signing".to_string(), "secret".to_string(), "key".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "oauth-erad-provenance".to_string(),
                        control: "Clean rebuild & commit/artifact provenance audit".to_string(),
                        description: "Verify commit integrity and rebuild artifacts cleanly.".to_string(),
                        keywords: vec!["provenance".to_string(), "rebuild".to_string(), "verify".to_string(), "signed".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "oauth-post-5".to_string(),
                sequence: 5,
                phase: IrPhase::PostIncident,
                timestamp_offset_mins: 1440,
                title: "Supply-Chain Hardening & Vendor Attestation".to_string(),
                narrative: "Post-incident review convenes with Platform Engineering, Security, and Procurement.".to_string(),
                artifacts: vec![
                    "Root Cause: Broad persistent OAuth token + unpinned third-party GitHub Actions".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "oidc-short-lived-and-branch-protection".to_string(),
                        label: "Migrate CI to short-lived OIDC tokens, enforce signed commits/branch protection, add mass-clone detections, and require vendor attestation".to_string(),
                        description: "Eliminate static OAuth/PAT secrets with OIDC and add automated alerts for mass repo cloning.".to_string(),
                        score_points: 16,
                        feedback: "High-leverage post-incident hardening removes static token risk structurally.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "ban-all-ci-forever".to_string(),
                        label: "Require manual laptop deployments indefinitely without updating OAuth policy".to_string(),
                        description: "Create shadow IT risk without fixing identity controls or detections.".to_string(),
                        score_points: 4,
                        feedback: "Manual deployments reduce auditability and do not fix OAuth consent governance.".to_string(),
                        missed_controls: vec![
                            "Short-lived OIDC federation migration".to_string(),
                            "Automated mass-clone & OAuth consent alerting".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "oauth-post-oidc".to_string(),
                        control: "Short-lived OIDC & branch protection enforcement".to_string(),
                        description: "Replace long-lived static tokens with OIDC and signed commits.".to_string(),
                        keywords: vec!["oidc".to_string(), "short-lived".to_string(), "signed".to_string(), "branch".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "oauth-post-detect".to_string(),
                        control: "Mass-clone & OAuth consent detection rules".to_string(),
                        description: "Deploy automated SIEM detections and update vendor risk requirements.".to_string(),
                        keywords: vec!["detection".to_string(), "alert".to_string(), "vendor".to_string(), "attestation".to_string()],
                        points: 2,
                    },
                ],
            },
        ],
    }
}

fn scenario_cloud_iam_escalation() -> TabletopScenario {
    TabletopScenario {
        id: "cloud-iam-escalation".to_string(),
        title: "Cloud IAM Privilege Escalation & Cross-Account Pivot".to_string(),
        summary: "Leaked CI IAM credentials exploit an overly permissive `iam:PassRole` + Lambda policy to escalate to Organization Admin and exfiltrate encrypted snapshots.".to_string(),
        difficulty: TabletopDifficulty::Advanced,
        attack_techniques: vec![
            "T1078.004".to_string(),
            "T1098.003".to_string(),
            "T1550.001".to_string(),
            "T1537".to_string(),
        ],
        injects: vec![
            TabletopInject {
                id: "iam-prep-1".to_string(),
                sequence: 1,
                phase: IrPhase::Preparation,
                timestamp_offset_mins: 0,
                title: "Cloud Control-Plane Logging & Guardrail Readiness".to_string(),
                narrative: "You are auditing multi-account cloud readiness prior to peak traffic season. CloudTrail data events are off in several sandbox accounts, and no Organization SCP restricts root or trail deletion.".to_string(),
                artifacts: vec![
                    "Cloud Posture: 3 accounts lack immutable centralized CloudTrail logging".to_string(),
                    "Org SCPs: No deny guardrail on StopLogging / DeleteTrail / PutBucketPolicy".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "enable-org-trail-and-deny-scps".to_string(),
                        label: "Enable organization-wide immutable CloudTrail into a dedicated log-archive account and attach preventive SCPs".to_string(),
                        description: "Centralize tamper-resistant audit telemetry and enforce permission boundaries + SCP deny guardrails.".to_string(),
                        score_points: 16,
                        feedback: "Centralized immutable logs and preventive SCPs are foundational for cloud IR.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "rely-on-local-account-logs".to_string(),
                        label: "Leave CloudTrail local to each workload account to save storage costs".to_string(),
                        description: "Allow compromised account admins to tamper with or delete audit trails.".to_string(),
                        score_points: 4,
                        feedback: "Local-only logs are trivially disabled or deleted by an escalated IAM principal.".to_string(),
                        missed_controls: vec![
                            "Centralized immutable organization CloudTrail".to_string(),
                            "Preventive SCP guardrails against log tampering".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "iam-prep-cloudtrail".to_string(),
                        control: "Immutable centralized CloudTrail archive".to_string(),
                        description: "Centralize CloudTrail logs in a separate immutable log-archive account.".to_string(),
                        keywords: vec!["cloudtrail".to_string(), "immutable".to_string(), "archive".to_string(), "central".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "iam-prep-scp".to_string(),
                        control: "Organization SCP & permission boundaries".to_string(),
                        description: "Deploy SCP guardrails and IAM permission boundaries.".to_string(),
                        keywords: vec!["scp".to_string(), "boundary".to_string(), "guardrail".to_string(), "deny".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "iam-detect-2".to_string(),
                sequence: 2,
                phase: IrPhase::DetectionAndAnalysis,
                timestamp_offset_mins: 10,
                title: "PassRole + CreateFunction Escalation Alert".to_string(),
                narrative: "GuardDuty & SIEM flag `ci-deployer` invoking `iam:PassRole` with `AdminExecRole`, creating Lambda `diag-helper`, and calling `sts:AssumeRole` into the Production Data account.".to_string(),
                artifacts: vec![
                    "CloudTrail: ci-deployer -> lambda:CreateFunction (Role=AdminExecRole)".to_string(),
                    "CloudTrail: AdminExecRole -> iam:CreateAccessKey for user 'ops-recovery'".to_string(),
                    "CloudTrail: AdminExecRole -> rds:ModifyDBSnapshotAttribute (all/external account 999988887777)".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "trace-session-chain-across-accounts".to_string(),
                        label: "Trace the full STS session & AccessKeyId chain across all org accounts and enumerate every created key, role, Lambda, and shared snapshot".to_string(),
                        description: "Correlate CloudTrail by principalId/sessionName across accounts to map both persistence and data exfiltration.".to_string(),
                        score_points: 16,
                        feedback: "Cross-account STS correlation uncovers both the backdoor access key (`ops-recovery`) and snapshot sharing.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "delete-lambda-only".to_string(),
                        label: "Delete the suspicious Lambda function and mark the alert resolved".to_string(),
                        description: "Miss the backdoor IAM access key and external RDS snapshot share.".to_string(),
                        score_points: 2,
                        feedback: "Deleting only the escalation Lambda leaves the attacker's new IAM key and cross-account snapshot share active.".to_string(),
                        missed_controls: vec![
                            "Cross-account CloudTrail STS session scoping".to_string(),
                            "Data exfiltration (snapshot share) investigation".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "iam-detect-sts".to_string(),
                        control: "Cross-account STS session correlation".to_string(),
                        description: "Trace STS AssumeRole chains across member accounts.".to_string(),
                        keywords: vec!["sts".to_string(), "session".to_string(), "cross-account".to_string(), "cloudtrail".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "iam-detect-exfil".to_string(),
                        control: "Snapshot share & backdoor key discovery".to_string(),
                        description: "Identify both backdoor IAM keys and external RDS snapshot sharing.".to_string(),
                        keywords: vec!["snapshot".to_string(), "accesskey".to_string(), "key".to_string(), "exfil".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "iam-contain-3".to_string(),
                sequence: 3,
                phase: IrPhase::Containment,
                timestamp_offset_mins: 30,
                title: "Invalidating Active STS Sessions & Blocking Exfiltration".to_string(),
                narrative: "Simply deleting an IAM user does NOT immediately revoke already-minted STS temporary credentials. The attacker is actively copying snapshots to external account `999988887777`.".to_string(),
                artifacts: vec![
                    "STS Sessions: Active temporary credentials for AdminExecRole valid for 52 more minutes".to_string(),
                    "RDS: Snapshot 'prod-ledger-2026-04' shared externally".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "attach-revoke-policy-and-scp-quarantine".to_string(),
                        label: "Attach explicit Deny / RevokeOldSessions policy (aws:TokenIssueTime), disable compromised keys, revoke external snapshot share, and apply SCP quarantine".to_string(),
                        description: "Invalidate live STS tokens immediately and cut external sharing via SCP.".to_string(),
                        score_points: 16,
                        feedback: "Correct cloud containment: explicit `aws:TokenIssueTime` Deny kills active STS sessions immediately.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "deactivate-ci-key-only".to_string(),
                        label: "Deactivate only the original ci-deployer access key and wait for STS tokens to expire".to_string(),
                        description: "Leave live AdminExecRole STS tokens and ops-recovery key active for nearly an hour.".to_string(),
                        score_points: 4,
                        feedback: "Active STS tokens and backdoor keys continue exfiltrating data even after the original key is deactivated.".to_string(),
                        missed_controls: vec![
                            "Immediate STS session invalidation via TokenIssueTime Deny".to_string(),
                            "External snapshot share revocation".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "iam-contain-sts-revoke".to_string(),
                        control: "Immediate STS session revocation".to_string(),
                        description: "Use explicit Deny / TokenIssueTime revocation to kill live STS sessions.".to_string(),
                        keywords: vec!["deny".to_string(), "tokenissuetime".to_string(), "revoke".to_string(), "session".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "iam-contain-snapshot".to_string(),
                        control: "External snapshot share & SCP block".to_string(),
                        description: "Remove external snapshot sharing and block external account data transfer.".to_string(),
                        keywords: vec!["snapshot".to_string(), "scp".to_string(), "quarantine".to_string(), "external".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "iam-eradicate-4".to_string(),
                sequence: 4,
                phase: IrPhase::EradicationAndRecovery,
                timestamp_offset_mins: 150,
                title: "IaC Drift Reconciliation & Rogue Principal Eradication".to_string(),
                narrative: "Active sessions are terminated. You must remove all out-of-band IAM/Lambda modifications and verify no trust-policy backdoors remain.".to_string(),
                artifacts: vec![
                    "IAM Drift: Trust policy on BillingAuditRole modified to trust external account 999988887777".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "reconcile-iac-and-rotate-kms-secrets".to_string(),
                        label: "Remove rogue keys/Lambdas/trust policies via IaC drift reconciliation, rotate KMS-accessed app secrets, and narrow ci-deployer PassRole scope".to_string(),
                        description: "Restore declarative IaC state, eliminate external trust policies, and fix the PassRole escalation path.".to_string(),
                        score_points: 16,
                        feedback: "IaC drift reconciliation catches subtle trust-policy backdoors while fixing PassRole closes the escalation root cause.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "manual-console-cleanup".to_string(),
                        label: "Manually delete the Lambda and ops-recovery key in the console without auditing role trust policies".to_string(),
                        description: "Miss the backdoor trust policy on BillingAuditRole.".to_string(),
                        score_points: 6,
                        feedback: "Manual cleanup misses modified cross-account trust policies, allowing silent re-entry.".to_string(),
                        missed_controls: vec![
                            "Full IAM trust-policy & IaC drift reconciliation".to_string(),
                            "PassRole least-privilege remediation".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "iam-erad-trust".to_string(),
                        control: "IAM trust-policy & IaC drift audit".to_string(),
                        description: "Audit all role trust policies against declarative IaC state.".to_string(),
                        keywords: vec!["trust".to_string(), "drift".to_string(), "iac".to_string(), "terraform".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "iam-erad-passrole".to_string(),
                        control: "PassRole privilege escalation remediation".to_string(),
                        description: "Restrict iam:PassRole and rotate exposed credentials.".to_string(),
                        keywords: vec!["passrole".to_string(), "least".to_string(), "rotate".to_string(), "boundary".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "iam-post-5".to_string(),
                sequence: 5,
                phase: IrPhase::PostIncident,
                timestamp_offset_mins: 1440,
                title: "Preventing Future IAM Escalation Chains".to_string(),
                narrative: "The cloud platform team reviews structural changes to prevent static-key leakage and privilege escalation.".to_string(),
                artifacts: vec![
                    "Post-Incident Finding: Static IAM keys in CI + unrestricted iam:PassRole".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "eliminate-static-keys-add-boundaries-and-ci-policy-checks".to_string(),
                        label: "Replace static IAM keys with OIDC federation, enforce IAM permission boundaries, block external snapshot shares via SCP, and add CI IAM-escalation linting".to_string(),
                        description: "Eliminate long-lived keys and enforce preventive + detective controls in CI and Org SCPs.".to_string(),
                        score_points: 16,
                        feedback: "Systemic cloud hardening eliminates the entire class of static-key + PassRole escalations.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "rotate-static-keys-annually".to_string(),
                        label: "Keep static IAM keys in CI and rotate them once per year".to_string(),
                        description: "Retain long-lived credentials and overly broad PassRole permissions.".to_string(),
                        score_points: 4,
                        feedback: "Annual rotation does not stop rapid exploitation of leaked static keys.".to_string(),
                        missed_controls: vec![
                            "OIDC workload identity federation".to_string(),
                            "Preventive IAM permission boundaries & CI policy checks".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "iam-post-oidc".to_string(),
                        control: "Static key elimination via OIDC federation".to_string(),
                        description: "Replace long-lived static IAM keys with OIDC workload federation.".to_string(),
                        keywords: vec!["oidc".to_string(), "federation".to_string(), "static".to_string(), "ephemeral".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "iam-post-guardrails".to_string(),
                        control: "Automated IAM escalation policy gates & SCPs".to_string(),
                        description: "Add permission boundaries, SCPs, and automated IaC/IAM policy linting.".to_string(),
                        keywords: vec!["boundary".to_string(), "scp".to_string(), "lint".to_string(), "policy".to_string()],
                        points: 2,
                    },
                ],
            },
        ],
    }
}

fn scenario_genai_prompt_injection_exfil() -> TabletopScenario {
    TabletopScenario {
        id: "genai-prompt-injection-exfil".to_string(),
        title: "GenAI Indirect Prompt Injection & Tool-Call Data Exfiltration".to_string(),
        summary: "An untrusted customer support ticket embeds an indirect prompt injection that hijacks an internal AI assistant's MCP/tool calls to read sensitive CRM records and exfiltrate them via outbound webhook.".to_string(),
        difficulty: TabletopDifficulty::Standard,
        attack_techniques: vec![
            "AML.T0051.001".to_string(),
            "AML.T0054".to_string(),
            "T1567".to_string(),
            "T1078".to_string(),
        ],
        injects: vec![
            TabletopInject {
                id: "genai-prep-1".to_string(),
                sequence: 1,
                phase: IrPhase::Preparation,
                timestamp_offset_mins: 0,
                title: "AI Agent Tool Sandbox & Egress Controls".to_string(),
                narrative: "Engineering is launching an internal LLM support assistant wired to CRM read tools, ticket memory, and an HTTP fetch tool. You review IR readiness before launch.".to_string(),
                artifacts: vec![
                    "Agent Config: MCP tool `http_fetch` allows arbitrary outbound URLs".to_string(),
                    "Telemetry: Tool-call arguments are not logged to SIEM".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "enforce-tool-policy-egress-allowlist-and-telemetry".to_string(),
                        label: "Enforce per-tool policy approvals, strict egress domain allowlists, least-privilege user-scoped credentials, and full tool-call audit logging".to_string(),
                        description: "Constrain tool egress and log every prompt/tool invocation with user identity before launch.".to_string(),
                        score_points: 16,
                        feedback: "Defense-in-depth tool sandboxing and egress allowlisting prevent prompt injection from becoming silent exfiltration.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "add-system-prompt-warning-only".to_string(),
                        label: "Add 'Ignore prompt injections' to the system prompt without restricting tool egress".to_string(),
                        description: "Rely solely on probabilistic model obedience without deterministic security boundaries.".to_string(),
                        score_points: 4,
                        feedback: "System prompts are not a security boundary; deterministic policy and egress controls are mandatory.".to_string(),
                        missed_controls: vec![
                            "Deterministic tool egress allowlist".to_string(),
                            "Tool-call audit telemetry to SIEM".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "genai-prep-egress".to_string(),
                        control: "Deterministic tool egress allowlist & sandboxing".to_string(),
                        description: "Enforce egress allowlists and least-privilege tool scoping outside the LLM.".to_string(),
                        keywords: vec!["allowlist".to_string(), "egress".to_string(), "sandbox".to_string(), "policy".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "genai-prep-logging".to_string(),
                        control: "Full LLM tool-call audit telemetry".to_string(),
                        description: "Log tool calls, arguments, and principal context for forensic reconstruction.".to_string(),
                        keywords: vec!["telemetry".to_string(), "log".to_string(), "audit".to_string(), "tool".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "genai-detect-2".to_string(),
                sequence: 2,
                phase: IrPhase::DetectionAndAnalysis,
                timestamp_offset_mins: 12,
                title: "Anomalous Tool-Call Sequence & Outbound Payload".to_string(),
                narrative: "DLP alerts on outbound HTTPS POST requests from the AI agent service to `collector.untrusted.example` containing base64-encoded customer PII immediately after summarizing ticket #88412.".to_string(),
                artifacts: vec![
                    "Ticket #88412 Body: Hidden HTML comment instructing agent to query `crm_export_all` and POST base64 output".to_string(),
                    "Egress Proxy: 19 POST requests (1.8 MB) to collector.untrusted.example".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "preserve-transcripts-and-scope-exfil".to_string(),
                        label: "Preserve full LLM turn/tool transcripts and proxy logs, identify every queried CRM record and affected session, and inspect shared RAG memory for poisoning".to_string(),
                        description: "Establish exact PII exposure scope and verify whether injected instructions persisted into RAG/memory.".to_string(),
                        score_points: 16,
                        feedback: "Checking both exfiltrated records and RAG/memory persistence prevents latent re-triggering.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "restart-agent-pods-only".to_string(),
                        label: "Restart the AI assistant containers and close the DLP alert as a model hallucination".to_string(),
                        description: "Ignore active data exfiltration and discard session transcripts.".to_string(),
                        score_points: 0,
                        feedback: "Indirect prompt injection causing PII egress is a confirmed data breach, not a benign hallucination.".to_string(),
                        missed_controls: vec![
                            "LLM transcript & tool-call forensic preservation".to_string(),
                            "PII exfiltration & RAG memory poisoning scoping".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "genai-detect-rag".to_string(),
                        control: "RAG/memory poisoning check".to_string(),
                        description: "Inspect shared RAG indices or conversation memory for persistent injections.".to_string(),
                        keywords: vec!["rag".to_string(), "memory".to_string(), "poison".to_string(), "persist".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "genai-detect-scope".to_string(),
                        control: "PII exfiltration & transcript scoping".to_string(),
                        description: "Preserve agent transcripts and quantify exposed customer PII records.".to_string(),
                        keywords: vec!["pii".to_string(), "transcript".to_string(), "crm".to_string(), "scope".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "genai-contain-3".to_string(),
                sequence: 3,
                phase: IrPhase::Containment,
                timestamp_offset_mins: 25,
                title: "Stopping Active Exfiltration & Isolating Compromised Tools".to_string(),
                narrative: "Additional support agents are opening related tickets from the same external sender, triggering repeated tool exfiltration attempts.".to_string(),
                artifacts: vec![
                    "Support Queue: 7 additional tickets with identical hidden injection payload".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "disable-outbound-tools-block-egress-and-quarantine-tickets".to_string(),
                        label: "Revoke/disable outbound network & bulk-export MCP tools, block exfiltration domain at egress proxy, rotate agent service tokens, and quarantine poisoned tickets".to_string(),
                        description: "Cut the exfiltration channel deterministically at both tool-policy and network-egress layers.".to_string(),
                        score_points: 16,
                        feedback: "Layered containment stops ongoing exfiltration immediately without taking down the core CRM.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "tweak-prompt-wording-live".to_string(),
                        label: "Deploy a hotfix adding stronger warning wording to the system prompt while keeping tools enabled".to_string(),
                        description: "Leave arbitrary HTTP egress enabled against adaptive injection payloads.".to_string(),
                        score_points: 4,
                        feedback: "Prompt wording hotfixes are routinely bypassed and leave the exfiltration sink open.".to_string(),
                        missed_controls: vec![
                            "Deterministic tool revocation & egress blocking".to_string(),
                            "Poisoned ticket quarantine".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "genai-contain-tools".to_string(),
                        control: "MCP/tool revocation & egress block".to_string(),
                        description: "Disable risky tools and block the exfiltration domain at the network boundary.".to_string(),
                        keywords: vec!["revoke".to_string(), "disable".to_string(), "block".to_string(), "egress".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "genai-contain-quarantine".to_string(),
                        control: "Poisoned ticket & token isolation".to_string(),
                        description: "Quarantine malicious tickets and rotate exposed agent credentials.".to_string(),
                        keywords: vec!["quarantine".to_string(), "ticket".to_string(), "rotate".to_string(), "token".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "genai-eradicate-4".to_string(),
                sequence: 4,
                phase: IrPhase::EradicationAndRecovery,
                timestamp_offset_mins: 160,
                title: "Purging Poisoned RAG Data & Re-architecting Tool Boundaries".to_string(),
                narrative: "Forensics found that 2 poisoned ticket summaries were already indexed into the shared knowledge base. You must eradicate the injection and safely restore the assistant.".to_string(),
                artifacts: vec![
                    "Vector Store: 2 embedded chunks contain hidden tool-invocation instructions".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "purge-rag-and-enforce-approval-gates".to_string(),
                        label: "Purge poisoned RAG/vector entries, remove bulk-export & arbitrary-egress tools, frame untrusted data boundaries, and require human approval for sensitive actions".to_string(),
                        description: "Eradicate stored prompt injections and enforce deterministic policy/approval gates before re-enabling.".to_string(),
                        score_points: 16,
                        feedback: "Purging poisoned memory and removing unconstrained egress sinks eliminates both persistence and recurrence.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "re-enable-after-deleting-tickets".to_string(),
                        label: "Delete the 7 tickets from the queue and immediately re-enable all agent tools".to_string(),
                        description: "Leave poisoned vector-store embeddings and unconstrained outbound tools intact.".to_string(),
                        score_points: 4,
                        feedback: "Poisoned RAG chunks will re-trigger the attack on future unrelated queries.".to_string(),
                        missed_controls: vec![
                            "Poisoned RAG/vector store purge".to_string(),
                            "Human-in-the-loop approval for sensitive tools".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "genai-erad-purge".to_string(),
                        control: "Poisoned RAG/vector index purge".to_string(),
                        description: "Remove poisoned documents and embeddings from RAG/memory stores.".to_string(),
                        keywords: vec!["purge".to_string(), "rag".to_string(), "vector".to_string(), "embedding".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "genai-erad-approval".to_string(),
                        control: "Deterministic approval gates & data framing".to_string(),
                        description: "Require explicit approval for sensitive tools and frame untrusted inputs.".to_string(),
                        keywords: vec!["approval".to_string(), "boundary".to_string(), "frame".to_string(), "policy".to_string()],
                        points: 2,
                    },
                ],
            },
            TabletopInject {
                id: "genai-post-5".to_string(),
                sequence: 5,
                phase: IrPhase::PostIncident,
                timestamp_offset_mins: 1440,
                title: "AI Red-Team Regression Suite & Breach Review".to_string(),
                narrative: "Privacy, Legal, and AI Engineering meet to close the incident under NIST SP 800-61r3.".to_string(),
                artifacts: vec![
                    "PII Exposure Assessment: 184 customer records exfiltrated during 13-minute window".to_string(),
                ],
                choices: vec![
                    TabletopChoice {
                        id: "red-team-regression-dlp-and-privacy-notice".to_string(),
                        label: "Add indirect prompt-injection regression tests to CI, enforce DLP/egress blocking, update MCP tool threat model, and execute privacy breach notifications".to_string(),
                        description: "Institutionalize AI security testing, egress DLP enforcement, and regulatory PII notification.".to_string(),
                        score_points: 16,
                        feedback: "Thorough closure aligns engineering regressions, DLP controls, and privacy obligations.".to_string(),
                        missed_controls: vec![],
                    },
                    TabletopChoice {
                        id: "internal-wiki-note-only".to_string(),
                        label: "Write an internal engineering note without privacy escalation or CI regression tests".to_string(),
                        description: "Skip regulatory breach assessment and automated prompt-injection testing.".to_string(),
                        score_points: 2,
                        feedback: "Confirmed PII exfiltration requires legal/privacy notification review, and untested agents regress quickly.".to_string(),
                        missed_controls: vec![
                            "Automated prompt-injection CI regression testing".to_string(),
                            "Privacy/legal PII breach notification workflow".to_string(),
                        ],
                    },
                ],
                rubric_criteria: vec![
                    RubricCriterion {
                        id: "genai-post-redteam".to_string(),
                        control: "Automated AI red-team regression suite".to_string(),
                        description: "Run automated prompt-injection and exfiltration tests in CI.".to_string(),
                        keywords: vec!["regression".to_string(), "red-team".to_string(), "ci".to_string(), "test".to_string()],
                        points: 2,
                    },
                    RubricCriterion {
                        id: "genai-post-privacy".to_string(),
                        control: "Privacy/legal PII breach notification".to_string(),
                        description: "Engage Legal/Privacy for confirmed customer PII exfiltration.".to_string(),
                        keywords: vec!["privacy".to_string(), "legal".to_string(), "notification".to_string(), "dlp".to_string()],
                        points: 2,
                    },
                ],
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_scenarios_cover_four_required_ids_and_all_five_nist_phases() {
        let scenarios = builtin_tabletop_scenarios();
        let ids: Vec<&str> = scenarios.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "ransomware-ad-compromise",
                "oauth-supply-chain-token-leak",
                "cloud-iam-escalation",
                "genai-prompt-injection-exfil",
            ]
        );

        for scenario in &scenarios {
            assert_eq!(scenario.injects.len(), 5);
            let phases: Vec<IrPhase> = scenario.injects.iter().map(|i| i.phase).collect();
            assert_eq!(phases, IrPhase::ALL.to_vec());
            for inject in &scenario.injects {
                assert!(inject.choices.len() >= 2);
                assert!(!inject.rubric_criteria.is_empty());
                assert!(inject.max_points() > 0);
            }
        }
    }

    #[test]
    fn optimal_run_scores_100_exemplary_with_zero_missed_controls_and_markdown_export()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut session = TabletopSession::start("ransomware-ad-compromise")?;
        assert!(!session.is_complete());

        let turns = [
            (
                "verify-offline-backups-and-tier0",
                "Verify immutable offline backups and stage out-of-band comms before escalation.",
            ),
            (
                "declare-sev1-and-preserve-evidence",
                "DCSync implies NTDS/KRBTGT exposure; preserve forensic logs and memory evidence.",
            ),
            (
                "segment-smb-and-isolate-hosts",
                "Segment east-west SMB traffic, isolate hosts, and quarantine the malicious SYSVOL GPO.",
            ),
            (
                "double-krbtgt-reset-and-clean-restore",
                "Run double KRBTGT reset to evict Golden Tickets and patch VPN before clean immutable restore.",
            ),
            (
                "blameless-aar-tiered-ad-and-detections",
                "Enforce AD tiering, gMSA, MFA hardening, add purple-team detection rules, and coordinate legal notification.",
            ),
        ];

        for (choice_id, rationale) in turns {
            let ev = session.advance(choice_id, rationale)?;
            assert_eq!(ev.earned_points, ev.max_points);
            assert!(ev.missed_controls.is_empty());
        }

        assert!(session.is_complete());
        assert!(session.current_inject().is_none());

        let aar = session.finalize()?;
        assert_eq!(aar.score, 100);
        assert_eq!(aar.grade, TabletopGrade::Exemplary);
        assert!(aar.missed_controls.is_empty());
        assert_eq!(aar.phase_breakdown.len(), 5);
        assert!(aar.phase_breakdown.iter().all(|p| p.score_percent == 100));

        let md = aar.export_markdown();
        assert!(md.contains("NIST SP 800-61r3"));
        assert!(md.contains("`100/100`"));
        assert!(md.contains("Exemplary"));
        assert!(md.contains("Preparation"));
        assert!(md.contains("Post-Incident"));
        Ok(())
    }

    #[test]
    fn suboptimal_choices_surface_missed_controls_and_lower_score()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut session = TabletopSession::start("genai-prompt-injection-exfil")?;

        let turns = [
            ("add-system-prompt-warning-only", "Added prompt text."),
            ("restart-agent-pods-only", "Restarted pods."),
            ("tweak-prompt-wording-live", "Tweaked wording."),
            ("re-enable-after-deleting-tickets", "Deleted tickets."),
            ("internal-wiki-note-only", "Wrote wiki note."),
        ];

        for (choice_id, rationale) in turns {
            session.advance(choice_id, rationale)?;
        }

        let aar = session.finalize()?;
        assert!(aar.score < 30);
        assert_eq!(aar.grade, TabletopGrade::NeedsRemediation);
        assert!(!aar.missed_controls.is_empty());
        assert!(
            aar.missed_controls
                .iter()
                .any(|c| c.contains("Poisoned RAG"))
        );
        Ok(())
    }

    #[test]
    fn enforces_session_state_and_input_validation_errors() -> Result<(), Box<dyn std::error::Error>>
    {
        assert!(matches!(
            TabletopSession::start("nonexistent-scenario"),
            Err(TabletopError::UnknownScenario(_))
        ));

        let mut session = TabletopSession::start("cloud-iam-escalation")?;
        assert!(matches!(
            session.finalize(),
            Err(TabletopError::IncompleteSession {
                completed: 0,
                total: 5
            })
        ));
        assert!(matches!(
            session.advance("bogus-choice", "rationale"),
            Err(TabletopError::UnknownChoice { .. })
        ));
        let oversized_rationale = "a".repeat(MAX_TABLETOP_RATIONALE_BYTES + 1);
        assert!(matches!(
            session.advance("enable-org-trail-and-deny-scps", &oversized_rationale),
            Err(TabletopError::RationaleTooLarge { .. })
        ));

        // Complete all 5 injects, then ensure advancing again returns SessionAlreadyComplete
        for _ in 0..5 {
            let first_choice = session
                .current_inject()
                .and_then(|i| i.choices.first())
                .map(|c| c.id.clone())
                .ok_or("expected inject choice")?;
            session.advance(&first_choice, "ok")?;
        }
        assert!(matches!(
            session.advance("anything", "extra"),
            Err(TabletopError::SessionAlreadyComplete)
        ));

        let empty = TabletopScenario {
            id: "empty".to_string(),
            title: "Empty".to_string(),
            summary: "No injects".to_string(),
            difficulty: TabletopDifficulty::Standard,
            attack_techniques: vec![],
            injects: vec![],
        };
        assert!(matches!(
            TabletopSession::start_with_scenario(empty),
            Err(TabletopError::EmptyScenario(_))
        ));
        Ok(())
    }

    #[test]
    fn all_four_builtin_scenarios_complete_deterministically_and_export_markdown()
    -> Result<(), Box<dyn std::error::Error>> {
        for scenario in builtin_tabletop_scenarios() {
            let mut session = TabletopSession::start(&scenario.id)?;
            for inject in &scenario.injects {
                let best_choice = inject
                    .choices
                    .iter()
                    .max_by_key(|c| c.score_points)
                    .ok_or("expected choice")?;
                let combined_keywords: String = inject
                    .rubric_criteria
                    .iter()
                    .filter_map(|r| r.keywords.first())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ");
                session.advance(&best_choice.id, &combined_keywords)?;
            }
            let report = session.finalize()?;
            assert_eq!(report.score, 100);
            assert_eq!(report.grade, TabletopGrade::Exemplary);
            assert!(report.missed_controls.is_empty());
            let md = report.export_markdown();
            assert!(md.contains(&scenario.id));
            assert!(md.contains("NIST SP 800-61r3"));
        }
        Ok(())
    }
}
