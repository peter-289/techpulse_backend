#![forbid(unsafe_code)]
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey, Signature};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReportError { #[error("report serialization failed")] Serialization, #[error("invalid signature")] InvalidSignature }

pub fn canonical_sha256(json: &[u8]) -> String {
    let mut digest = Sha256::new(); digest.update(json); format!("{:x}", digest.finalize())
}

pub fn sign_report(signing_key: &SigningKey, canonical_json: &[u8]) -> Vec<u8> { signing_key.sign(canonical_json).to_bytes().to_vec() }

pub fn verify_report(verifying_key: &VerifyingKey, canonical_json: &[u8], signature_bytes: &[u8]) -> Result<(), ReportError> {
    let signature = Signature::from_slice(signature_bytes).map_err(|_| ReportError::InvalidSignature)?;
    verifying_key.verify(canonical_json, &signature).map_err(|_| ReportError::InvalidSignature)
}
