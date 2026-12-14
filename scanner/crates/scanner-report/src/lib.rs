#![forbid(unsafe_code)]
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use scanner_schemas::ScanReport;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("report serialization failed")]
    Serialization,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("report JSON is invalid")]
    InvalidJson,
    #[error("report must be a JSON object without an existing signature")]
    InvalidUnsignedReport,
    #[error("signed report is not canonical JSON")]
    NonCanonicalJson,
    #[error("signed report has no signature")]
    MissingSignature,
    #[error("report does not match the scanner report schema")]
    InvalidReport,
}

pub fn canonical_sha256(json: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(json);
    format!("{:x}", digest.finalize())
}

pub fn sign_report(signing_key: &SigningKey, canonical_json: &[u8]) -> Vec<u8> {
    signing_key.sign(canonical_json).to_bytes().to_vec()
}

pub fn verify_report(
    verifying_key: &VerifyingKey,
    canonical_json: &[u8],
    signature_bytes: &[u8],
) -> Result<(), ReportError> {
    let signature =
        Signature::from_slice(signature_bytes).map_err(|_| ReportError::InvalidSignature)?;
    verifying_key
        .verify(canonical_json, &signature)
        .map_err(|_| ReportError::InvalidSignature)
}

pub fn sign_json_report(
    signing_key: &SigningKey,
    unsigned_report_json: &[u8],
) -> Result<Vec<u8>, ReportError> {
    let mut report: Value =
        serde_json::from_slice(unsigned_report_json).map_err(|_| ReportError::InvalidJson)?;
    let Some(fields) = report.as_object_mut() else {
        return Err(ReportError::InvalidUnsignedReport);
    };
    if fields.contains_key("signature") {
        return Err(ReportError::InvalidUnsignedReport);
    }

    let unsigned_canonical = serde_json::to_vec(&report).map_err(|_| ReportError::Serialization)?;
    let signature = URL_SAFE_NO_PAD.encode(sign_report(signing_key, &unsigned_canonical));
    let Some(fields) = report.as_object_mut() else {
        return Err(ReportError::InvalidUnsignedReport);
    };
    fields.insert("signature".to_owned(), Value::String(signature));
    validate_report(&report)?;
    serde_json::to_vec(&report).map_err(|_| ReportError::Serialization)
}

pub fn verify_json_report(
    verifying_key: &VerifyingKey,
    signed_report_json: &[u8],
) -> Result<(), ReportError> {
    let mut report: Value =
        serde_json::from_slice(signed_report_json).map_err(|_| ReportError::InvalidJson)?;
    let canonical_signed = serde_json::to_vec(&report).map_err(|_| ReportError::Serialization)?;
    if canonical_signed != signed_report_json {
        return Err(ReportError::NonCanonicalJson);
    }
    validate_report(&report)?;

    let Some(fields) = report.as_object_mut() else {
        return Err(ReportError::InvalidUnsignedReport);
    };
    let Some(signature) = fields.remove("signature") else {
        return Err(ReportError::MissingSignature);
    };
    let Value::String(signature) = signature else {
        return Err(ReportError::InvalidSignature);
    };
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(&signature)
        .map_err(|_| ReportError::InvalidSignature)?;
    if URL_SAFE_NO_PAD.encode(&signature_bytes) != signature {
        return Err(ReportError::InvalidSignature);
    }
    let unsigned_canonical = serde_json::to_vec(&report).map_err(|_| ReportError::Serialization)?;
    verify_report(verifying_key, &unsigned_canonical, &signature_bytes)
}

fn validate_report(report: &Value) -> Result<(), ReportError> {
    let report: ScanReport =
        serde_json::from_value(report.clone()).map_err(|_| ReportError::InvalidReport)?;
    report.validate().map_err(|_| ReportError::InvalidReport)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_json_reports_are_canonical_and_detect_tampering() {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let verifying_key = VerifyingKey::from(&signing_key);
        let unsigned_report = br#"{
            "schema_version":"1.0.0",
            "job_id":"00000000-0000-0000-0000-000000000001",
            "submission_id":"00000000-0000-0000-0000-000000000002",
            "binary":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":12,"detected_type":"application/octet-stream"},
            "scanner":{"version":"test","rules_version":"test","model_version":null,"base_image_id":"mock"},
            "verdict":"Suspicious",
            "risk_score":50,
            "reasons":[{"rule_id":"fixture","severity":"info","short_text":"benign fixture","evidence_refs":[]}],
            "static_findings":[],
            "behavior_summary":{"network_attempts":0,"files_written_or_modified":0,"processes_spawned":0,"persistence_attempts":0,"privilege_related_events":0},
            "limits_hit":[],
            "events_dropped":0,
            "integrity_notes":[],
            "timings":{"queued_ms":0,"provisioning_ms":0,"execution_ms":0,"analysis_ms":0,"total_ms":0},
            "telemetry_ref":"reports/telemetry/mock"
        }"#;
        let signed = sign_json_report(&signing_key, unsigned_report);
        assert!(signed.is_ok());
        let signed = match signed {
            Ok(value) => value,
            Err(_) => return,
        };
        assert!(verify_json_report(&verifying_key, &signed).is_ok());
        let mut noncanonical = vec![b' '];
        noncanonical.extend_from_slice(&signed);
        assert!(verify_json_report(&verifying_key, &noncanonical).is_err());

        let mut tampered: Value = match serde_json::from_slice(&signed) {
            Ok(value) => value,
            Err(_) => return,
        };
        let changed = if let Some(binary) = tampered.get_mut("binary") {
            if let Some(fields) = binary.as_object_mut() {
                fields.insert("size".to_owned(), Value::from(13));
                true
            } else {
                false
            }
        } else {
            false
        };
        assert!(changed);
        let tampered = serde_json::to_vec(&tampered);
        assert!(tampered.is_ok());
        if let Ok(tampered) = tampered {
            assert!(verify_json_report(&verifying_key, &tampered).is_err());
        }
    }
}
