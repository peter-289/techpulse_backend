#![forbid(unsafe_code)]
use scanner_core::{EventKind, ScanVerdict, Telemetry};
use thiserror::Error;

const MAX_ANALYSIS_REASONS: usize = 256;
const MAX_ANALYSIS_REASON_BYTES: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StructuredFeatures {
    pub network_attempts: u64,
    pub processes_spawned: u64,
    pub events_dropped: u64,
}

pub trait Analyzer: Send + Sync {
    fn analyze(&self, features: &StructuredFeatures) -> Result<AnalysisResult, AnalysisError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum AnalysisError {
    #[error("analysis output violates its schema")]
    InvalidOutput,
    #[error("analysis is unavailable")]
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnalysisResult {
    verdict: ScanVerdict,
    risk_score: u8,
    reasons: Vec<String>,
}

impl AnalysisResult {
    pub fn new(
        verdict: ScanVerdict,
        risk_score: u8,
        reasons: Vec<String>,
    ) -> Result<Self, AnalysisError> {
        if risk_score > 100
            || reasons.len() > MAX_ANALYSIS_REASONS
            || reasons.iter().any(|reason| {
                reason.is_empty()
                    || reason.len() > MAX_ANALYSIS_REASON_BYTES
                    || reason.chars().any(char::is_control)
            })
        {
            return Err(AnalysisError::InvalidOutput);
        }
        Ok(Self {
            verdict,
            risk_score,
            reasons,
        })
    }

    pub const fn verdict(&self) -> ScanVerdict {
        self.verdict
    }

    pub const fn risk_score(&self) -> u8 {
        self.risk_score
    }

    pub fn reasons(&self) -> &[String] {
        &self.reasons
    }

    fn add_reason(&mut self, reason: String) -> Result<(), AnalysisError> {
        if self.reasons.len() >= MAX_ANALYSIS_REASONS
            || reason.is_empty()
            || reason.len() > MAX_ANALYSIS_REASON_BYTES
            || reason.chars().any(char::is_control)
        {
            return Err(AnalysisError::InvalidOutput);
        }
        self.reasons.push(reason);
        Ok(())
    }

    fn merge_advisory(&mut self, advisory: &Self) -> Result<(), AnalysisError> {
        if verdict_rank(advisory.verdict) > verdict_rank(self.verdict) {
            self.verdict = advisory.verdict;
        }
        self.risk_score = self.risk_score.max(advisory.risk_score);
        for reason in &advisory.reasons {
            self.add_reason(format!("model_advisory:{reason}"))?;
        }
        Ok(())
    }
}

const fn verdict_rank(verdict: ScanVerdict) -> u8 {
    match verdict {
        ScanVerdict::Safe => 0,
        ScanVerdict::Suspicious => 1,
        ScanVerdict::Malicious => 2,
    }
}

pub struct RulesAnalyzer;
impl Analyzer for RulesAnalyzer {
    fn analyze(&self, features: &StructuredFeatures) -> Result<AnalysisResult, AnalysisError> {
        if features.events_dropped > 0 {
            return AnalysisResult::new(
                ScanVerdict::Suspicious,
                60,
                vec!["telemetry_loss".to_owned()],
            );
        }
        AnalysisResult::new(
            ScanVerdict::Suspicious,
            50,
            vec!["insufficient_analysis_coverage".to_owned()],
        )
    }
}

pub struct VerdictPolicy<R, M> {
    pub rules: R,
    pub model: Option<M>,
}
impl<R: Analyzer, M: Analyzer> VerdictPolicy<R, M> {
    pub fn evaluate(&self, telemetry: &Telemetry) -> Result<AnalysisResult, AnalysisError> {
        let features = structured_features(telemetry);
        let mut rules = self.rules.analyze(&features)?;
        let Some(model) = &self.model else {
            return Ok(rules);
        };
        match model.analyze(&features) {
            Ok(advisory) => {
                let mut combined = rules.clone();
                if combined.merge_advisory(&advisory).is_ok() {
                    Ok(combined)
                } else {
                    rules.add_reason("model_unavailable".to_owned())?;
                    Ok(rules)
                }
            }
            Err(_) => {
                rules.add_reason("model_unavailable".to_owned())?;
                Ok(rules)
            }
        }
    }
}

fn structured_features(telemetry: &Telemetry) -> StructuredFeatures {
    let network_attempts = telemetry
        .events()
        .iter()
        .filter(|event| matches!(*event.kind(), EventKind::NetworkAttempt))
        .count() as u64;
    let processes_spawned = telemetry
        .events()
        .iter()
        .filter(|event| matches!(*event.kind(), EventKind::Process))
        .count() as u64;
    StructuredFeatures {
        network_attempts,
        processes_spawned,
        events_dropped: telemetry.events_dropped(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedAnalyzer(Result<AnalysisResult, AnalysisError>);

    impl Analyzer for FixedAnalyzer {
        fn analyze(&self, _features: &StructuredFeatures) -> Result<AnalysisResult, AnalysisError> {
            self.0.clone()
        }
    }

    fn analysis(
        verdict: ScanVerdict,
        risk_score: u8,
        reasons: &[&str],
    ) -> Result<AnalysisResult, AnalysisError> {
        AnalysisResult::new(
            verdict,
            risk_score,
            reasons.iter().map(|reason| (*reason).to_owned()).collect(),
        )
    }

    #[test]
    fn model_advice_cannot_downgrade_or_replace_the_rules_verdict() {
        let policy = VerdictPolicy {
            rules: FixedAnalyzer(analysis(ScanVerdict::Malicious, 90, &["rule_match"])),
            model: Some(FixedAnalyzer(analysis(
                ScanVerdict::Safe,
                10,
                &["model_low_risk"],
            ))),
        };
        let result = policy.evaluate(&Telemetry::default());
        assert_eq!(
            result.map(|value| (value.verdict(), value.risk_score())),
            Ok((ScanVerdict::Malicious, 90))
        );
    }

    #[test]
    fn model_advice_can_raise_but_not_lower_the_rules_verdict() {
        let policy = VerdictPolicy {
            rules: FixedAnalyzer(analysis(ScanVerdict::Safe, 0, &[])),
            model: Some(FixedAnalyzer(analysis(
                ScanVerdict::Malicious,
                95,
                &["model_alert"],
            ))),
        };
        let result = policy.evaluate(&Telemetry::default());
        assert_eq!(
            result.map(|value| {
                (
                    value.verdict(),
                    value.risk_score(),
                    value.reasons().to_vec(),
                )
            }),
            Ok((
                ScanVerdict::Malicious,
                95,
                vec!["model_advisory:model_alert".to_owned()]
            ))
        );
    }

    #[test]
    fn model_failure_records_unavailability_and_preserves_rules_result() {
        let policy = VerdictPolicy {
            rules: FixedAnalyzer(analysis(ScanVerdict::Suspicious, 60, &["rule_match"])),
            model: Some(FixedAnalyzer(Err(AnalysisError::Unavailable))),
        };
        let result = policy.evaluate(&Telemetry::default());
        assert_eq!(
            result.map(|value| {
                (
                    value.verdict(),
                    value.risk_score(),
                    value.reasons().to_vec(),
                )
            }),
            Ok((
                ScanVerdict::Suspicious,
                60,
                vec!["rule_match".to_owned(), "model_unavailable".to_owned()]
            ))
        );
    }

    #[test]
    fn failed_authoritative_rules_are_not_converted_to_a_safe_result() {
        let policy = VerdictPolicy {
            rules: FixedAnalyzer(Err(AnalysisError::Unavailable)),
            model: Some(FixedAnalyzer(analysis(
                ScanVerdict::Safe,
                0,
                &["model_safe"],
            ))),
        };
        assert_eq!(
            policy.evaluate(&Telemetry::default()),
            Err(AnalysisError::Unavailable)
        );
    }

    #[test]
    fn analysis_results_enforce_score_and_reason_bounds() {
        assert_eq!(
            AnalysisResult::new(ScanVerdict::Safe, 101, Vec::new()),
            Err(AnalysisError::InvalidOutput)
        );
        assert_eq!(
            AnalysisResult::new(
                ScanVerdict::Safe,
                0,
                vec!["reason\nwith-control".to_owned()]
            ),
            Err(AnalysisError::InvalidOutput)
        );
    }

    #[test]
    fn telemetry_features_count_events_by_kind() {
        let events = vec![
            scanner_core::SyscallEvent::new(1, 1, EventKind::NetworkAttempt, "connect".into()),
            scanner_core::SyscallEvent::new(2, 1, EventKind::Process, "exec".into()),
            scanner_core::SyscallEvent::new(3, 1, EventKind::Syscall, "read".into()),
        ];
        assert!(events.iter().all(Result::is_ok));
        let events = events.into_iter().filter_map(Result::ok).collect();
        let telemetry = Telemetry::new(events, 0, false);
        assert!(telemetry.is_ok());
        if let Ok(telemetry) = telemetry {
            assert_eq!(
                structured_features(&telemetry),
                StructuredFeatures {
                    network_attempts: 1,
                    processes_spawned: 1,
                    events_dropped: 0,
                }
            );
        }
    }

    #[test]
    fn incomplete_rules_coverage_never_returns_safe() {
        let result = RulesAnalyzer.analyze(&StructuredFeatures {
            network_attempts: 0,
            processes_spawned: 0,
            events_dropped: 0,
        });
        assert_eq!(
            result.map(|value| (value.verdict(), value.risk_score())),
            Ok((ScanVerdict::Suspicious, 50))
        );
    }
}
