#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::io::Cursor;
use std::time::Duration;
use thiserror::Error;
use yara_x::{Compiler, Scanner};
use zip::ZipArchive;

pub const MAX_STATIC_SCAN_BYTES: usize = 67_108_864;
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;
pub const MAX_ARCHIVE_ENTRY_BYTES: u64 = 67_108_864;
pub const MAX_ARCHIVE_TOTAL_BYTES: u64 = 268_435_456;
pub const MAX_ARCHIVE_COMPRESSION_RATIO: u64 = 100;
const YARA_SCAN_TIMEOUT: Duration = Duration::from_millis(100);

const BENIGN_FIXTURE_RULES: &str = r#"
rule techpulse_benign_fixture {
    strings:
        $marker = "TECHPULSE_BENIGN_FIXTURE" ascii
    condition:
        $marker
}
"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetectedType {
    Elf,
    PortableExecutable,
    MachO,
    ZipArchive,
    Unknown,
}

impl DetectedType {
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Elf => "application/x-elf",
            Self::PortableExecutable => "application/vnd.microsoft.portable-executable",
            Self::MachO => "application/x-mach-binary",
            Self::ZipArchive => "application/zip",
            Self::Unknown => "application/octet-stream",
        }
    }

    pub const fn supported_linux_executable(self) -> bool {
        matches!(self, Self::Elf)
    }

    pub const fn upload_rejection_message(self) -> Option<&'static str> {
        match self {
            Self::PortableExecutable => {
                Some("Windows binaries are not supported by scanner v1; submit a Linux build.")
            }
            Self::MachO => {
                Some("macOS binaries are not supported by scanner v1; submit a Linux build.")
            }
            Self::Unknown => {
                Some("The artifact type is unsupported; scanner v1 accepts Linux ELF binaries.")
            }
            Self::Elf | Self::ZipArchive => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticAnalysis {
    pub sha256: String,
    pub size_bytes: u64,
    pub detected_type: DetectedType,
    pub archive_entries: Option<usize>,
    pub rule_matches: Vec<String>,
}

#[derive(Debug, Error)]
pub enum StaticAnalysisError {
    #[error("empty artifact")]
    EmptyArtifact,
    #[error("artifact exceeds the bounded static analysis size")]
    ArtifactTooLarge,
    #[error("expected SHA-256 is invalid")]
    InvalidExpectedHash,
    #[error("artifact SHA-256 does not match the submission")]
    HashMismatch,
    #[error("archive is invalid")]
    InvalidArchive,
    #[error("archive exceeds the configured entry or expanded-size limit")]
    ArchiveLimitExceeded,
    #[error("archive contains an unsafe entry path")]
    UnsafeArchivePath,
    #[error("YARA-X rules could not be compiled")]
    RuleCompile,
    #[error("YARA-X scan failed or timed out")]
    RuleScan,
}

pub fn inspect(bytes: &[u8], expected_sha256: &str) -> Result<StaticAnalysis, StaticAnalysisError> {
    if bytes.is_empty() {
        return Err(StaticAnalysisError::EmptyArtifact);
    }
    if bytes.len() > MAX_STATIC_SCAN_BYTES {
        return Err(StaticAnalysisError::ArtifactTooLarge);
    }
    if !is_sha256(expected_sha256) {
        return Err(StaticAnalysisError::InvalidExpectedHash);
    }

    let sha256 = format!("{:x}", Sha256::digest(bytes));
    if !sha256.eq_ignore_ascii_case(expected_sha256) {
        return Err(StaticAnalysisError::HashMismatch);
    }

    let detected_type = detect_type(bytes);
    let archive_entries = if detected_type == DetectedType::ZipArchive {
        Some(inspect_archive(bytes)?)
    } else {
        None
    };

    Ok(StaticAnalysis {
        sha256,
        size_bytes: bytes.len() as u64,
        detected_type,
        archive_entries,
        rule_matches: run_benign_fixture_rules(bytes)?,
    })
}

fn detect_type(bytes: &[u8]) -> DetectedType {
    if bytes.starts_with(b"\x7fELF") {
        DetectedType::Elf
    } else if bytes.starts_with(b"MZ") {
        DetectedType::PortableExecutable
    } else if [
        b"\xfe\xed\xfa\xce".as_slice(),
        b"\xfe\xed\xfa\xcf".as_slice(),
        b"\xce\xfa\xed\xfe".as_slice(),
        b"\xcf\xfa\xed\xfe".as_slice(),
        b"\xca\xfe\xba\xbe".as_slice(),
        b"\xbe\xba\xfe\xca".as_slice(),
    ]
    .iter()
    .any(|magic| bytes.starts_with(magic))
    {
        DetectedType::MachO
    } else if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        DetectedType::ZipArchive
    } else {
        DetectedType::Unknown
    }
}

fn inspect_archive(bytes: &[u8]) -> Result<usize, StaticAnalysisError> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|_| StaticAnalysisError::InvalidArchive)?;
    let entry_count = archive.len();
    if entry_count > MAX_ARCHIVE_ENTRIES {
        return Err(StaticAnalysisError::ArchiveLimitExceeded);
    }

    let mut expanded_size = 0_u64;
    for index in 0..entry_count {
        let entry = archive
            .by_index(index)
            .map_err(|_| StaticAnalysisError::InvalidArchive)?;
        if entry.enclosed_name().is_none() {
            return Err(StaticAnalysisError::UnsafeArchivePath);
        }
        let size = entry.size();
        let compressed_size = entry.compressed_size();
        if size > MAX_ARCHIVE_ENTRY_BYTES
            || (size > 0
                && (compressed_size == 0
                    || size > compressed_size.saturating_mul(MAX_ARCHIVE_COMPRESSION_RATIO)))
        {
            return Err(StaticAnalysisError::ArchiveLimitExceeded);
        }
        expanded_size = expanded_size.saturating_add(size);
        if expanded_size > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(StaticAnalysisError::ArchiveLimitExceeded);
        }
    }
    Ok(entry_count)
}

fn run_benign_fixture_rules(bytes: &[u8]) -> Result<Vec<String>, StaticAnalysisError> {
    let mut compiler = Compiler::new();
    compiler
        .add_source(BENIGN_FIXTURE_RULES)
        .map_err(|_| StaticAnalysisError::RuleCompile)?;
    let rules = compiler.build();
    let mut scanner = Scanner::new(&rules);
    scanner.set_timeout(YARA_SCAN_TIMEOUT);
    let results = scanner
        .scan(bytes)
        .map_err(|_| StaticAnalysisError::RuleScan)?;
    Ok(results
        .matching_rules()
        .map(|rule| rule.identifier().to_owned())
        .collect())
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::write::{SimpleFileOptions, ZipWriter};

    fn hash(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    fn archive_with_entry(name: &str) -> Result<Vec<u8>, StaticAnalysisError> {
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file(name, SimpleFileOptions::default())
            .map_err(|_| StaticAnalysisError::InvalidArchive)?;
        archive
            .write_all(b"benign fixture")
            .map_err(|_| StaticAnalysisError::InvalidArchive)?;
        archive
            .finish()
            .map(|cursor| cursor.into_inner())
            .map_err(|_| StaticAnalysisError::InvalidArchive)
    }

    #[test]
    fn inspects_benign_fixture_bytes_without_executing_them() {
        let bytes = b"\x7fELFTECHPULSE_BENIGN_FIXTURE";
        let result = inspect(bytes, &hash(bytes));
        assert!(result.is_ok());
        let result = match result {
            Ok(result) => result,
            Err(_) => return,
        };
        assert_eq!(result.detected_type, DetectedType::Elf);
        assert!(result.detected_type.supported_linux_executable());
        assert_eq!(result.rule_matches, vec!["techpulse_benign_fixture"]);
    }

    #[test]
    fn identifies_unsupported_platform_types_and_rejects_hash_mismatch() {
        let bytes = b"MZbenign fixture";
        let result = inspect(bytes, &hash(bytes));
        assert!(result.is_ok());
        let result = match result {
            Ok(result) => result,
            Err(_) => return,
        };
        assert_eq!(result.detected_type, DetectedType::PortableExecutable);
        assert!(!result.detected_type.supported_linux_executable());
        assert!(result.detected_type.upload_rejection_message().is_some());
        assert_eq!(
            inspect(bytes, &"0".repeat(64))
                .err()
                .map(|error| error.to_string()),
            Some(StaticAnalysisError::HashMismatch.to_string())
        );
    }

    #[test]
    fn rejects_empty_and_over_limit_artifacts() {
        assert!(matches!(
            inspect(&[], &"0".repeat(64)),
            Err(StaticAnalysisError::EmptyArtifact)
        ));
        let bytes = vec![0_u8; MAX_STATIC_SCAN_BYTES.saturating_add(1)];
        assert!(matches!(
            inspect(&bytes, &"0".repeat(64)),
            Err(StaticAnalysisError::ArtifactTooLarge)
        ));
    }

    #[test]
    fn rejects_zip_path_traversal_without_extracting_entries() {
        let bytes = archive_with_entry("../outside.bin");
        assert!(bytes.is_ok());
        let bytes = match bytes {
            Ok(bytes) => bytes,
            Err(_) => return,
        };
        assert!(matches!(
            inspect(&bytes, &hash(&bytes)),
            Err(StaticAnalysisError::UnsafeArchivePath)
        ));
    }
}
