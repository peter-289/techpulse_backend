#![forbid(unsafe_code)]
use scanner_core::{ScanVerdict, Telemetry};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StructuredFeatures { pub network_attempts: u64, pub processes_spawned: u64, pub events_dropped: u64 }

pub trait Analyzer: Send + Sync { fn analyze(&self, features: &StructuredFeatures) -> AnalysisResult; }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnalysisResult { pub verdict: ScanVerdict, pub risk_score: u8, pub reasons: Vec<String> }

pub struct RulesAnalyzer;
impl Analyzer for RulesAnalyzer {
    fn analyze(&self, features: &StructuredFeatures) -> AnalysisResult {
        if features.events_dropped > 0 { return AnalysisResult { verdict: ScanVerdict::Suspicious, risk_score: 60, reasons: vec!["telemetry_loss".to_owned()] }; }
        AnalysisResult { verdict: ScanVerdict::Safe, risk_score: 0, reasons: Vec::new() }
    }
}

pub struct VerdictPolicy<R, M> { pub rules: R, pub model: Option<M> }
impl<R: Analyzer, M: Analyzer> VerdictPolicy<R, M> {
    pub fn evaluate(&self, telemetry: &Telemetry) -> AnalysisResult {
        let features = StructuredFeatures { network_attempts: 0, processes_spawned: telemetry.events.len() as u64, events_dropped: telemetry.events_dropped };
        let rules = self.rules.analyze(&features);
        let Some(model) = &self.model else { return rules; };
        let advisory = model.analyze(&features);
        if advisory.risk_score > rules.risk_score || rank(advisory.verdict) > rank(rules.verdict) { advisory } else { rules }
    }
}
fn rank(verdict: ScanVerdict) -> u8 { match verdict { ScanVerdict::Safe => 0, ScanVerdict::Suspicious => 1, ScanVerdict::Malicious => 2 } }
