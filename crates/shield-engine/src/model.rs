use crate::intel::IntelAssessment;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Overall classification of a scanned artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
    Skipped,
}

impl Verdict {
    /// Returns a human-readable uppercase label.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Clean => "CLEAN",
            Verdict::Suspicious => "SUSPICIOUS",
            Verdict::Malicious => "MALICIOUS",
            Verdict::Skipped => "SKIPPED",
        }
    }
}

/// Severity of an individual heuristic or signature finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// A single explainable detection signal produced by a [`crate::Detector`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub score: u8,
    pub description: String,
    pub evidence: String,
}

/// Metadata for a single PE section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub is_executable: bool,
    pub is_writable: bool,
}

/// Summary of Portable Executable (PE32/PE32+) structural inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSummary {
    pub is_64bit: bool,
    pub subsystem: u16,
    pub section_count: usize,
    pub has_authenticode_table: bool,
    pub rwx_sections: Vec<String>,
    pub high_entropy_sections: Vec<String>,
    pub import_clusters: Vec<String>,
    pub sections: Vec<PeSectionInfo>,
}

/// Complete scan report for a single file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub entropy: f64,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub findings: Vec<Finding>,
    pub pe: Option<PeSummary>,
    pub intel: IntelAssessment,
    pub scan_duration_us: u64,
    pub cached: bool,
}

/// Aggregate summary for a directory or multi-file scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryScanSummary {
    pub root: PathBuf,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub cache_hits: usize,
    pub clean_count: usize,
    pub suspicious_count: usize,
    pub malicious_count: usize,
    pub total_bytes: u64,
    pub duration_ms: u64,
    pub reports: Vec<ScanReport>,
}

/// Tunable bounds for low-resource scanning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    /// Files larger than this limit are skipped by default to bound disk/CPU usage.
    pub max_file_size_bytes: u64,
    /// Maximum bytes read into memory for PE structural parsing.
    pub max_pe_parse_bytes: usize,
    /// Worker threads for directory scans (capped low by default to minimize CPU impact).
    pub threads: usize,
    /// Minimum score threshold for `Suspicious` verdict.
    pub suspicious_threshold: u8,
    /// Minimum score threshold for `Malicious` verdict.
    pub malicious_threshold: u8,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_size_bytes: 128 * 1024 * 1024, // 128 MiB
            max_pe_parse_bytes: 16 * 1024 * 1024,   // 16 MiB
            threads: 2,
            suspicious_threshold: 35,
            malicious_threshold: 70,
        }
    }
}
