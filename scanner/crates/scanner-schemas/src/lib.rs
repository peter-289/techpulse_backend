#![forbid(unsafe_code)]
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

pub const SCHEMA_VERSION: &str = "1.0.0";

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScanJobRequest {
    pub submission_id: Uuid,
    pub object_key: String,
    pub expected_sha256: String,
    pub size_bytes: u64,
    pub declared_type: String,
    #[serde(default = "default_priority")]
    pub priority: u8,
    #[serde(default = "default_profile")]
    pub requested_profile: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScanJobAccepted {
    pub job_id: Uuid,
    pub submission_id: Uuid,
    pub state: JobState,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScanJobStatus {
    pub job_id: Uuid,
    pub submission_id: Uuid,
    pub state: JobState,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_score: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

impl ScanJobRequest {
    pub fn validate(&self) -> Result<(), RequestValidationError> {
        if self.object_key.is_empty()
            || self.object_key.len() > 1_024
            || self.object_key.starts_with('/')
            || self.object_key.contains('\\')
            || self
                .object_key
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || !self
                .object_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/_:.=-".contains(&byte))
            || self.expected_sha256.len() != 64
            || !self
                .expected_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.size_bytes == 0
            || self.size_bytes > 5_368_709_120
            || self.declared_type.is_empty()
            || self.declared_type.len() > 255
            || self.declared_type.chars().any(char::is_control)
            || self.priority > 100
            || self.requested_profile.is_empty()
            || self.requested_profile.len() > 64
        {
            return Err(RequestValidationError::InvalidField);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RequestValidationError {
    #[error("invalid scan job request")]
    InvalidField,
}

impl ScanJobStatus {
    pub fn validate(&self) -> Result<(), StatusValidationError> {
        if self.updated_at.is_empty() || self.updated_at.len() > 64 {
            return Err(StatusValidationError::InvalidField);
        }
        let report_fields = (
            self.verdict.is_some(),
            self.risk_score.is_some(),
            self.report_ref.is_some(),
            self.report_sha256.is_some(),
        );
        if self.state == JobState::Completed {
            if report_fields != (true, true, true, true)
                || self.risk_score.is_some_and(|score| score > 100)
                || self
                    .report_ref
                    .as_deref()
                    .is_some_and(|key| !valid_object_key(key))
                || self
                    .report_sha256
                    .as_deref()
                    .is_some_and(|hash| !is_sha256(hash))
            {
                return Err(StatusValidationError::InvalidCompletedJob);
            }
        } else if report_fields != (false, false, false, false) {
            return Err(StatusValidationError::InvalidCompletedJob);
        }
        if self
            .failure_reason
            .as_deref()
            .is_some_and(|reason| reason.len() > 512 || reason.chars().any(char::is_control))
        {
            return Err(StatusValidationError::InvalidField);
        }
        Ok(())
    }
}

fn valid_object_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 1_024
        && !key.starts_with('/')
        && !key.contains('\\')
        && key
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_:.=-".contains(&byte))
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum StatusValidationError {
    #[error("invalid scan job status field")]
    InvalidField,
    #[error("completed jobs require a valid verdict and signed report reference")]
    InvalidCompletedJob,
}

fn default_priority() -> u8 {
    50
}
fn default_profile() -> String {
    "linux-default".to_owned()
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub enum JobState {
    Received,
    Validating,
    Queued,
    Provisioning,
    Injecting,
    Executing,
    Collecting,
    Analyzing,
    Reporting,
    Completed,
    Rejected,
    Failed,
    TimedOut,
    Cancelled,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum Verdict {
    Safe,
    Suspicious,
    Malicious,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScanReport {
    pub schema_version: String,
    pub job_id: Uuid,
    pub submission_id: Uuid,
    pub binary: ReportBinary,
    pub scanner: ScannerMetadata,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub reasons: Vec<ReportReason>,
    pub static_findings: Vec<StaticFinding>,
    pub behavior_summary: BehaviorSummary,
    pub limits_hit: Vec<String>,
    pub events_dropped: u64,
    pub integrity_notes: Vec<String>,
    pub timings: ScanTimings,
    pub telemetry_ref: String,
    pub signature: String,
}

impl ScanReport {
    pub fn validate(&self) -> Result<(), ReportValidationError> {
        if self.schema_version != SCHEMA_VERSION
            || !is_sha256(&self.binary.sha256)
            || self.binary.size == 0
            || self.binary.size > 5_368_709_120
            || !bounded_text(&self.binary.detected_type, 1, 128)
            || !bounded_text(&self.scanner.version, 0, 128)
            || !bounded_text(&self.scanner.rules_version, 0, 128)
            || self
                .scanner
                .model_version
                .as_deref()
                .is_some_and(|version| !bounded_text(version, 0, 128))
            || !bounded_text(&self.scanner.base_image_id, 0, 256)
            || self.risk_score > 100
            || self.reasons.len() > 256
            || self.static_findings.len() > 512
            || self.limits_hit.len() > 64
            || self.integrity_notes.len() > 64
            || self
                .limits_hit
                .iter()
                .any(|value| !bounded_text(value, 0, 128))
            || self
                .integrity_notes
                .iter()
                .any(|value| !bounded_text(value, 0, 256))
            || !bounded_text(&self.telemetry_ref, 1, 1_024)
            || self.signature.len() != 86
            || !self
                .signature
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        {
            return Err(ReportValidationError::InvalidField);
        }
        if self.reasons.iter().any(|reason| {
            !bounded_text(&reason.rule_id, 0, 128)
                || !bounded_text(&reason.short_text, 0, 512)
                || reason.evidence_refs.len() > 64
                || reason
                    .evidence_refs
                    .iter()
                    .any(|reference| !bounded_text(reference, 0, 256))
        }) || self.static_findings.iter().any(|finding| {
            !bounded_text(&finding.rule_id, 0, 128)
                || finding
                    .summary
                    .as_deref()
                    .is_some_and(|summary| !bounded_text(summary, 0, 512))
        }) {
            return Err(ReportValidationError::InvalidField);
        }
        Ok(())
    }
}

fn bounded_text(value: &str, minimum: usize, maximum: usize) -> bool {
    let length = value.chars().count();
    length >= minimum && length <= maximum
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReportBinary {
    pub sha256: String,
    pub size: u64,
    pub detected_type: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScannerMetadata {
    pub version: String,
    pub rules_version: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub model_version: Option<String>,
    pub base_image_id: String,
}

fn deserialize_required_option<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReportReason {
    pub rule_id: String,
    pub severity: FindingSeverity,
    pub short_text: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StaticFinding {
    pub rule_id: String,
    pub severity: FindingSeverity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BehaviorSummary {
    pub network_attempts: u64,
    pub files_written_or_modified: u64,
    pub processes_spawned: u64,
    pub persistence_attempts: u64,
    pub privilege_related_events: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScanTimings {
    pub queued_ms: u64,
    pub provisioning_ms: u64,
    pub execution_ms: u64,
    pub analysis_ms: u64,
    pub total_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReportValidationError {
    #[error("invalid scanner report field")]
    InvalidField,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pull_contract_defaults_fields_and_rejects_callback_urls() {
        let request = serde_json::from_str::<ScanJobRequest>(
            r#"{"submission_id":"00000000-0000-0000-0000-000000000001","object_key":"quarantine/test.bin","expected_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size_bytes":12,"declared_type":"application/octet-stream"}"#,
        );
        assert!(request.is_ok());
        let request = match request {
            Ok(request) => request,
            Err(_) => return,
        };
        assert_eq!(request.priority, 50);
        assert_eq!(request.requested_profile, "linux-default");
        assert!(request.validate().is_ok());

        let request_with_callback = serde_json::from_str::<ScanJobRequest>(
            r#"{"submission_id":"00000000-0000-0000-0000-000000000001","object_key":"quarantine/test.bin","expected_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size_bytes":12,"declared_type":"application/octet-stream","callback_url":"https://example.invalid"}"#,
        );
        assert!(request_with_callback.is_err());
    }

    #[test]
    fn completed_status_requires_a_complete_valid_report_reference() {
        let status = ScanJobStatus {
            job_id: Uuid::nil(),
            submission_id: Uuid::nil(),
            state: JobState::Completed,
            updated_at: "2026-01-01T00:00:00Z".to_owned(),
            verdict: Some(Verdict::Safe),
            risk_score: Some(0),
            report_ref: Some("reports/opaque-key.json".to_owned()),
            report_sha256: Some("b".repeat(64)),
            failure_reason: None,
        };
        assert!(status.validate().is_ok());

        let incomplete = ScanJobStatus {
            report_ref: None,
            ..status
        };
        assert_eq!(
            incomplete.validate(),
            Err(StatusValidationError::InvalidCompletedJob)
        );
    }
}
