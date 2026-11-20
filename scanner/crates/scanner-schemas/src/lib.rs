#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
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
    pub callback_url: String,
    #[serde(default = "default_profile")]
    pub requested_profile: String,
}
fn default_priority() -> u8 { 50 }
fn default_profile() -> String { "linux-default".to_owned() }

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub enum JobState { Received, Validating, Queued, Provisioning, Injecting, Executing, Collecting, Analyzing, Reporting, Completed, Rejected, Failed, TimedOut, Cancelled }

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum Verdict { Safe, Suspicious, Malicious }
