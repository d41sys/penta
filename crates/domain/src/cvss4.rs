//! CVSS v4.0 base metrics as typed values. A finding stores these metrics; the vector string,
//! score and severity are computed from them and are never typed in by a model.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::export::{CvssV4Error, CvssV4Score, validate_cvss4_vector};

/// Every invalid, missing or unknown metric in one error, so a caller can fix them all at once.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid CVSS v4.0 base metrics: {}", problems.join("; "))]
pub struct CvssV4MetricsError {
    pub problems: Vec<String>,
}

macro_rules! metric_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $letter:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $(#[serde(rename = $letter)] $variant),+
        }

        impl $name {
            /// Legal letters, in specification order.
            pub const LETTERS: &'static [&'static str] = &[$($letter),+];

            #[must_use]
            pub const fn letter(self) -> &'static str {
                match self { $(Self::$variant => $letter),+ }
            }

            fn from_letter(letter: &str) -> Option<Self> {
                match letter { $($letter => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

metric_enum!(
    /// Attack Vector.
    AttackVector { Network => "N", Adjacent => "A", Local => "L", Physical => "P" }
);
metric_enum!(
    /// Attack Complexity.
    AttackComplexity { Low => "L", High => "H" }
);
metric_enum!(
    /// Attack Requirements.
    AttackRequirements { None => "N", Present => "P" }
);
metric_enum!(
    /// Privileges Required.
    PrivilegesRequired { None => "N", Low => "L", High => "H" }
);
metric_enum!(
    /// User Interaction.
    UserInteraction { None => "N", Passive => "P", Active => "A" }
);
metric_enum!(
    /// Confidentiality, integrity or availability impact (vulnerable or subsequent system).
    Impact { High => "H", Low => "L", None => "N" }
);

/// The 11 CVSS v4.0 base metrics (`AV AC AT PR UI VC VI VA SC SI SA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CvssV4Metrics {
    #[serde(rename = "AV")]
    pub av: AttackVector,
    #[serde(rename = "AC")]
    pub ac: AttackComplexity,
    #[serde(rename = "AT")]
    pub at: AttackRequirements,
    #[serde(rename = "PR")]
    pub pr: PrivilegesRequired,
    #[serde(rename = "UI")]
    pub ui: UserInteraction,
    #[serde(rename = "VC")]
    pub vc: Impact,
    #[serde(rename = "VI")]
    pub vi: Impact,
    #[serde(rename = "VA")]
    pub va: Impact,
    #[serde(rename = "SC")]
    pub sc: Impact,
    #[serde(rename = "SI")]
    pub si: Impact,
    #[serde(rename = "SA")]
    pub sa: Impact,
}

const METRIC_KEYS: [&str; 11] = [
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
];

impl CvssV4Metrics {
    /// The canonical `CVSS:4.0/...` base vector.
    #[must_use]
    pub fn vector(&self) -> String {
        format!(
            "CVSS:4.0/AV:{}/AC:{}/AT:{}/PR:{}/UI:{}/VC:{}/VI:{}/VA:{}/SC:{}/SI:{}/SA:{}",
            self.av.letter(),
            self.ac.letter(),
            self.at.letter(),
            self.pr.letter(),
            self.ui.letter(),
            self.vc.letter(),
            self.vi.letter(),
            self.va.letter(),
            self.sc.letter(),
            self.si.letter(),
            self.sa.letter(),
        )
    }

    /// Score and severity computed by the `cvss` crate from [`Self::vector`].
    pub fn score(&self) -> Result<CvssV4Score, CvssV4Error> {
        validate_cvss4_vector(&self.vector())
    }

    /// Rebuild metrics from a stored `CVSS:4.0/...` base vector.
    pub fn from_vector(vector: &str) -> Result<Self, CvssV4MetricsError> {
        let Some(body) = vector.trim().strip_prefix("CVSS:4.0/") else {
            return Err(CvssV4MetricsError {
                problems: vec!["vector must start with 'CVSS:4.0/'".to_string()],
            });
        };
        let mut map = serde_json::Map::new();
        for segment in body.split('/') {
            if let Some((k, v)) = segment.split_once(':') {
                map.insert(k.to_string(), Value::String(v.to_string()));
            }
        }
        Self::try_from(&Value::Object(map))
    }

    /// All three of C/I/A (vulnerable system) at `High` is a total technical impact.
    #[must_use]
    pub fn technical_impact_is_total(&self) -> bool {
        [self.vc, self.vi, self.va]
            .iter()
            .filter(|i| **i == Impact::High)
            .count()
            == 3
    }

    /// Exploitable remotely with no preconditions and no user: a script can run it at scale.
    #[must_use]
    pub fn is_automatable(&self) -> bool {
        self.av == AttackVector::Network
            && self.ac == AttackComplexity::Low
            && self.at == AttackRequirements::None
            && self.pr == PrivilegesRequired::None
            && self.ui == UserInteraction::None
    }
}

impl TryFrom<&Value> for CvssV4Metrics {
    type Error = CvssV4MetricsError;

    fn try_from(value: &Value) -> Result<Self, Self::Error> {
        let Some(obj) = value.as_object() else {
            return Err(CvssV4MetricsError {
                problems: vec!["cvss_metrics must be an object of metric letters".to_string()],
            });
        };
        let mut problems = Vec::new();
        for key in obj.keys() {
            if !METRIC_KEYS.contains(&key.as_str()) {
                problems.push(format!("unknown metric '{key}'"));
            }
        }
        let mut get = |key: &'static str, legal: &'static [&'static str]| -> Option<&str> {
            match obj.get(key) {
                None => {
                    problems.push(format!("missing metric {key}"));
                    None
                }
                Some(v) => match v.as_str().filter(|s| legal.contains(s)) {
                    Some(s) => Some(s),
                    None => {
                        problems.push(format!(
                            "metric {key} has illegal value {v}; legal: {}",
                            legal.join("/")
                        ));
                        None
                    }
                },
            }
        };
        let av = get("AV", AttackVector::LETTERS).and_then(AttackVector::from_letter);
        let ac = get("AC", AttackComplexity::LETTERS).and_then(AttackComplexity::from_letter);
        let at = get("AT", AttackRequirements::LETTERS).and_then(AttackRequirements::from_letter);
        let pr = get("PR", PrivilegesRequired::LETTERS).and_then(PrivilegesRequired::from_letter);
        let ui = get("UI", UserInteraction::LETTERS).and_then(UserInteraction::from_letter);
        let vc = get("VC", Impact::LETTERS).and_then(Impact::from_letter);
        let vi = get("VI", Impact::LETTERS).and_then(Impact::from_letter);
        let va = get("VA", Impact::LETTERS).and_then(Impact::from_letter);
        let sc = get("SC", Impact::LETTERS).and_then(Impact::from_letter);
        let si = get("SI", Impact::LETTERS).and_then(Impact::from_letter);
        let sa = get("SA", Impact::LETTERS).and_then(Impact::from_letter);
        match (av, ac, at, pr, ui, vc, vi, va, sc, si, sa) {
            (
                Some(av),
                Some(ac),
                Some(at),
                Some(pr),
                Some(ui),
                Some(vc),
                Some(vi),
                Some(va),
                Some(sc),
                Some(si),
                Some(sa),
            ) if problems.is_empty() => Ok(Self {
                av,
                ac,
                at,
                pr,
                ui,
                vc,
                vi,
                va,
                sc,
                si,
                sa,
            }),
            _ => Err(CvssV4MetricsError { problems }),
        }
    }
}

/// Finding severity label for a computed score: `info` for 0.0, else the CVSS rating.
#[must_use]
pub fn severity_label(score: &CvssV4Score) -> &str {
    if score.severity == "none" {
        "info"
    } else {
        score.severity.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Base vectors and scores from the per-CVE "v4.0 Base" tables of FIRST's published CVSS v4.0 Examples document (v1.10), plus
    /// the all-`N` impact vector, which the specification scores 0.0. Values are copied from
    /// FIRST, not computed from this crate.
    const FIRST_EXAMPLES: &[(&str, f64)] = &[
        (
            "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:H/SI:N/SA:H",
            6.4,
        ),
        (
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N",
            5.9,
        ),
        (
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
            4.6,
        ),
        (
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
            9.4,
        ),
        (
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            8.5,
        ),
        (
            "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            7.3,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            6.9,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:H/VI:H/VA:H/SC:L/SI:L/SA:N",
            8.5,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            7.1,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
            5.1,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
            5.1,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
            5.1,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            9.3,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            8.7,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:H/SI:H/SA:H",
            9.3,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
            6.9,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N",
            6.9,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
            0.0,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            7.7,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            8.2,
        ),
        (
            "CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            7.0,
        ),
        (
            "CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            5.4,
        ),
    ];

    #[test]
    fn published_first_examples_compute_to_their_published_scores() -> TestResult {
        for (vector, published) in FIRST_EXAMPLES {
            let metrics = CvssV4Metrics::from_vector(vector)?;
            assert_eq!(&metrics.vector(), vector);
            let score = metrics.score()?;
            assert!(
                (score.score - published).abs() < f64::EPSILON,
                "{vector}: computed {} but FIRST publishes {published}",
                score.score
            );
        }
        Ok(())
    }

    #[test]
    fn metrics_built_from_json_match_the_vector_and_score() -> TestResult {
        let metrics = CvssV4Metrics::try_from(&json!({
            "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
            "VC": "H", "VI": "H", "VA": "H", "SC": "N", "SI": "N", "SA": "N"
        }))?;
        assert_eq!(
            metrics.vector(),
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        );
        let score = metrics.score()?;
        assert!((score.score - 9.3).abs() < f64::EPSILON);
        assert_eq!(score.severity, "critical");
        Ok(())
    }

    #[test]
    fn all_none_impact_is_informational() -> TestResult {
        let metrics = CvssV4Metrics::from_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
        )?;
        let score = metrics.score()?;
        assert!(score.score.abs() < f64::EPSILON);
        assert_eq!(severity_label(&score), "info");
        Ok(())
    }

    #[test]
    fn every_bad_metric_is_named_at_once() -> TestResult {
        let Err(err) = CvssV4Metrics::try_from(&json!({
            "AV": "Z", "AC": "L", "PR": "N", "UI": "N",
            "VC": "H", "VI": "H", "VA": "H", "SC": "N", "SI": "N", "SA": "N",
            "E": "A"
        })) else {
            return Err("bad metrics must be refused".into());
        };
        let joined = err.problems.join("|");
        assert!(joined.contains("AV"), "{joined}");
        assert!(joined.contains("missing metric AT"), "{joined}");
        assert!(joined.contains("unknown metric 'E'"), "{joined}");
        assert_eq!(err.problems.len(), 3, "{joined}");
        Ok(())
    }

    #[test]
    fn automatable_and_total_impact_follow_the_metrics() -> TestResult {
        let total = CvssV4Metrics::from_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        )?;
        assert!(total.is_automatable() && total.technical_impact_is_total());
        let partial = CvssV4Metrics::from_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        )?;
        assert!(!partial.is_automatable() && !partial.technical_impact_is_total());
        let two_of_three = CvssV4Metrics::from_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        )?;
        assert!(!two_of_three.technical_impact_is_total());
        Ok(())
    }
}
