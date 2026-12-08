//! ShieldOS static, PE, entropy, and signature scanning engine.
//!
//! Designed for minimal memory footprint via chunked streaming I/O and modular
//! [`detector::Detector`] traits so new detection backends (e.g. ONNX, YARA)
//! can be attached without modifying the core pipeline.

pub mod ai;
pub mod detector;
pub mod error;
pub mod intel;
pub mod model;
pub mod pe;
pub mod rules;
pub mod scanner;

pub use ai::{PeMlClassifierDetector, analyze_cmdline_with_ai, analyze_url_ai, score_script_intent};
pub use detector::{Detector, ScanContext, inspect_runtime_cmdline};
pub use error::{EngineError, Result};
pub use intel::{
    CveReference, IntelAssessment, IntelSourceCategory, IntelSourceId, LocalIntelFeed,
    MatchStatus, MitreTtp, ReliabilityTier, RepositoryMatch, ThreatIntelFeedData,
    ThreatIntelProvider, UrlScanReport, evaluate_repository_intel, evaluate_url_intel,
    extract_urls_from_text,
};
pub use model::{
    DirectoryScanSummary, Finding, PeSectionInfo, PeSummary, ScanOptions, ScanReport, Severity,
    Verdict,
};
pub use rules::{Rule, RuleSet};
pub use scanner::ScanEngine;

/// Engine version string used to invalidate stale cache entries when detection logic changes.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");
