use crate::ai::PeMlClassifierDetector;
use crate::detector::{Detector, FileAnomalyDetector, ScanContext, ScriptHeuristicDetector};
use crate::error::{EngineError, Result};
use crate::intel::{
    IntelAssessment, LocalIntelFeed, ThreatIntelProvider, evaluate_repository_intel,
};
use crate::model::{DirectoryScanSummary, Finding, ScanOptions, ScanReport, Verdict};
use crate::pe::{analyze_pe, shannon_entropy_from_counts};
use crate::rules::{CompiledRules, Rule, RuleSet};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use walkdir::WalkDir;

const CHUNK_SIZE: usize = 64 * 1024;
const HEAD_SAMPLE_SIZE: usize = 64 * 1024;

/// Core scanning engine combining streaming hashing/signatures, PE heuristics, and pluggable detectors.
pub struct ScanEngine {
    rules: CompiledRules,
    options: ScanOptions,
    detectors: Vec<Box<dyn Detector>>,
    local_intel: LocalIntelFeed,
    intel_provider: Option<Arc<dyn ThreatIntelProvider>>,
}

impl ScanEngine {
    /// Creates an engine using the built-in ruleset and default low-footprint options.
    pub fn with_defaults() -> Result<Self> {
        Self::new(RuleSet::builtin(), ScanOptions::default())
    }

    /// Creates an engine from a custom [`RuleSet`] and [`ScanOptions`].
    pub fn new(ruleset: RuleSet, options: ScanOptions) -> Result<Self> {
        let rules = ruleset.compile()?;
        Ok(Self {
            rules,
            options,
            detectors: vec![
                Box::new(FileAnomalyDetector),
                Box::new(ScriptHeuristicDetector),
                Box::new(PeMlClassifierDetector),
            ],
            local_intel: LocalIntelFeed::builtin(),
            intel_provider: None,
        })
    }

    /// Registers an additional custom [`Detector`] implementation (e.g., ONNX classifier).
    pub fn register_detector(&mut self, detector: Box<dyn Detector>) {
        self.detectors.push(detector);
    }

    /// Replaces the local Threat Intelligence feed (e.g., merged with synced feeds on disk).
    pub fn set_local_intel(&mut self, feed: LocalIntelFeed) {
        self.local_intel = feed;
    }

    /// Attaches a live/cached repository Threat Intelligence provider (e.g. `shield-intel`).
    pub fn set_intel_provider(&mut self, provider: Arc<dyn ThreatIntelProvider>) {
        self.intel_provider = Some(provider);
    }

    pub fn options(&self) -> &ScanOptions {
        &self.options
    }

    pub fn rule_count(&self) -> usize {
        self.rules.rule_count()
    }

    pub fn rules_version(&self) -> &str {
        &self.rules.version
    }

    /// Scans a single file using bounded streaming memory.
    pub fn scan_file(&self, path: &Path) -> Result<ScanReport> {
        let start = Instant::now();
        let meta = std::fs::metadata(path).map_err(|source| EngineError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let size_bytes = meta.len();

        if size_bytes > self.options.max_file_size_bytes {
            return Ok(ScanReport {
                path: path.to_path_buf(),
                size_bytes,
                sha256: String::new(),
                entropy: 0.0,
                verdict: Verdict::Skipped,
                risk_score: 0,
                findings: vec![Finding {
                    rule_id: "SYS-SKIP-SIZE".into(),
                    category: "limits".into(),
                    severity: crate::model::Severity::Info,
                    score: 0,
                    description: "File exceeds max_file_size_bytes limit; skipped to preserve low resource budget.".into(),
                    evidence: format!("size={size_bytes}"),
                }],
                pe: None,
                intel: IntelAssessment::default(),
                scan_duration_us: start.elapsed().as_micros() as u64,
                cached: false,
            });
        }

        let mut file = File::open(path).map_err(|source| EngineError::Io {
            path: path.display().to_string(),
            source,
        })?;
        self.scan_reader_with_start(path, size_bytes, &mut file, start)
    }

    /// Scans any readable byte stream using bounded chunked memory.
    pub fn scan_reader<R: Read>(&self, path: &Path, size_bytes: u64, reader: &mut R) -> Result<ScanReport> {
        self.scan_reader_with_start(path, size_bytes, reader, Instant::now())
    }

    fn scan_reader_with_start<R: Read>(
        &self,
        path: &Path,
        size_bytes: u64,
        reader: &mut R,
        start: Instant,
    ) -> Result<ScanReport> {
        let mut hasher = Sha256::new();
        let mut byte_counts = [0u64; 256];
        let overlap_len = self.rules.max_pattern_len.saturating_sub(1);
        let mut window = Vec::with_capacity(CHUNK_SIZE + overlap_len);
        let mut chunk = vec![0u8; CHUNK_SIZE];
        let mut head_sample = Vec::with_capacity(HEAD_SAMPLE_SIZE);
        let mut pe_buffer = Vec::new();
        let mut pe_checked_magic = false;
        let mut is_mz = false;

        let mut matched_rule_ids: HashSet<String> = HashSet::new();
        let mut findings: Vec<Finding> = Vec::new();

        loop {
            let n = reader.read(&mut chunk).map_err(|source| EngineError::Io {
                path: path.display().to_string(),
                source,
            })?;
            if n == 0 {
                break;
            }
            let slice = &chunk[..n];
            hasher.update(slice);
            for &b in slice {
                byte_counts[b as usize] += 1;
            }

            if head_sample.len() < HEAD_SAMPLE_SIZE {
                let take = (HEAD_SAMPLE_SIZE - head_sample.len()).min(n);
                head_sample.extend_from_slice(&slice[..take]);
            }

            if !pe_checked_magic {
                pe_checked_magic = true;
                is_mz = slice.len() >= 2 && &slice[0..2] == b"MZ";
            }
            if is_mz && pe_buffer.len() < self.options.max_pe_parse_bytes {
                let take = (self.options.max_pe_parse_bytes - pe_buffer.len()).min(n);
                pe_buffer.extend_from_slice(&slice[..take]);
            }

            window.extend_from_slice(slice);
            self.match_signatures(&window, &mut matched_rule_ids, &mut findings);

            if overlap_len > 0 && window.len() > overlap_len {
                let drain_end = window.len() - overlap_len;
                window.drain(..drain_end);
            } else if overlap_len == 0 {
                window.clear();
            }
        }

        let digest = hasher.finalize();
        let sha256 = bytes_to_hex(digest.as_slice());
        let overall_entropy = (shannon_entropy_from_counts(&byte_counts, size_bytes) * 100.0).round() / 100.0;

        let pe_summary = if is_mz {
            if let Some((summary, pe_findings)) = analyze_pe(&pe_buffer) {
                findings.extend(pe_findings);
                Some(summary)
            } else {
                None
            }
        } else {
            None
        };

        let ctx = ScanContext {
            path,
            size_bytes,
            overall_entropy,
            pe: pe_summary.as_ref(),
            head_sample: &head_sample,
        };
        for detector in &self.detectors {
            findings.extend(detector.inspect(&ctx));
        }

        let risk_score = findings
            .iter()
            .fold(0u16, |acc, f| acc.saturating_add(f.score as u16))
            .min(100) as u8;

        let verdict = if risk_score >= self.options.malicious_threshold {
            Verdict::Malicious
        } else if risk_score >= self.options.suspicious_threshold {
            Verdict::Suspicious
        } else {
            Verdict::Clean
        };

        let mut report = ScanReport {
            path: path.to_path_buf(),
            size_bytes,
            sha256,
            entropy: overall_entropy,
            verdict,
            risk_score,
            findings,
            pe: pe_summary,
            intel: IntelAssessment::default(),
            scan_duration_us: 0,
            cached: false,
        };

        // Mandatory repository & Threat Intelligence correlation for every scanned artifact.
        evaluate_repository_intel(
            &mut report,
            &head_sample,
            &self.local_intel,
            self.intel_provider.as_deref(),
            self.options.suspicious_threshold,
            self.options.malicious_threshold,
        );
        report.scan_duration_us = start.elapsed().as_micros() as u64;

        Ok(report)
    }

    fn match_signatures(
        &self,
        haystack: &[u8],
        seen: &mut HashSet<String>,
        findings: &mut Vec<Finding>,
    ) {
        if !self.rules.exact_rules.is_empty() {
            for m in self.rules.exact_ac.find_iter(haystack) {
                let rule = &self.rules.exact_rules[m.pattern().as_usize()];
                push_rule_match(rule, seen, findings);
            }
        }
        if !self.rules.ci_rules.is_empty() {
            for m in self.rules.ci_ac.find_iter(haystack) {
                let rule = &self.rules.ci_rules[m.pattern().as_usize()];
                push_rule_match(rule, seen, findings);
            }
        }
    }

    /// Scans a directory tree using a bounded number of worker threads to keep CPU load minimal.
    /// The `cache_hook` allows callers (such as `shield-vault`) to short-circuit unchanged clean files.
    pub fn scan_directory_with_hook<F>(
        &self,
        root: &Path,
        ignore_dirs: &[PathBuf],
        cache_hook: F,
    ) -> Result<DirectoryScanSummary>
    where
        F: Fn(&Path, u64, u64) -> Option<ScanReport> + Send + Sync,
    {
        let start = Instant::now();
        let mut targets: Vec<PathBuf> = Vec::new();

        let walker = WalkDir::new(root).follow_links(false).into_iter();
        for entry in walker.filter_entry(|e| {
            let p = e.path();
            !ignore_dirs.iter().any(|ign| p.starts_with(ign))
        }) {
            if let Ok(ent) = entry
                && ent.file_type().is_file()
            {
                targets.push(ent.into_path());
            }
        }

        let worker_count = self.options.threads.clamp(1, 8);
        let queue = Arc::new(Mutex::new(targets.into_iter()));
        let reports = Arc::new(Mutex::new(Vec::new()));
        let cache_hits = Arc::new(Mutex::new(0usize));

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                let q = Arc::clone(&queue);
                let out = Arc::clone(&reports);
                let hits = Arc::clone(&cache_hits);
                let hook = &cache_hook;

                scope.spawn(move || {
                    loop {
                        let next_path = {
                            let mut guard = q.lock().expect("queue mutex poisoned");
                            guard.next()
                        };
                        let Some(path) = next_path else { break };

                        let report = match std::fs::metadata(&path) {
                            Ok(meta) => {
                                let mtime_ns = modified_nanos(&meta);
                                if let Some(cached_report) = hook(&path, meta.len(), mtime_ns) {
                                    *hits.lock().expect("hits mutex poisoned") += 1;
                                    Some(cached_report)
                                } else {
                                    self.scan_file(&path).ok()
                                }
                            }
                            Err(_) => None,
                        };

                        if let Some(rep) = report {
                            out.lock().expect("reports mutex poisoned").push(rep);
                        }
                    }
                });
            }
        });

        let reports = Arc::try_unwrap(reports)
            .expect("all scoped workers finished")
            .into_inner()
            .expect("mutex valid");
        let cache_hits = *cache_hits.lock().expect("mutex valid");

        let mut summary = DirectoryScanSummary {
            root: root.to_path_buf(),
            files_scanned: reports.len(),
            files_skipped: 0,
            cache_hits,
            clean_count: 0,
            suspicious_count: 0,
            malicious_count: 0,
            total_bytes: 0,
            duration_ms: start.elapsed().as_millis() as u64,
            reports: Vec::with_capacity(reports.len()),
        };

        for r in reports {
            summary.total_bytes = summary.total_bytes.saturating_add(r.size_bytes);
            match r.verdict {
                Verdict::Clean => summary.clean_count += 1,
                Verdict::Suspicious => summary.suspicious_count += 1,
                Verdict::Malicious => summary.malicious_count += 1,
                Verdict::Skipped => summary.files_skipped += 1,
            }
            summary.reports.push(r);
        }

        Ok(summary)
    }
}

fn push_rule_match(rule: &Rule, seen: &mut HashSet<String>, findings: &mut Vec<Finding>) {
    if seen.insert(rule.id.clone()) {
        findings.push(Finding {
            rule_id: rule.id.clone(),
            category: rule.category.clone(),
            severity: rule.severity,
            score: rule.score,
            description: rule.description.clone(),
            evidence: format!("Matched rule '{}'", rule.name),
        });
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Extracts file modification timestamp in nanoseconds since UNIX epoch.
pub fn modified_nanos(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_eicar_signature_via_streaming_reader() {
        let part1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
        let part2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let payload = format!("{part1}{part2}");
        let mut cursor = std::io::Cursor::new(payload.as_bytes());

        let engine = ScanEngine::with_defaults().unwrap();
        let report = engine
            .scan_reader(Path::new("virtual_eicar.txt"), payload.len() as u64, &mut cursor)
            .unwrap();
        assert_eq!(report.verdict, Verdict::Malicious);
        assert!(report.risk_score >= 70);
        assert!(report.findings.iter().any(|x| x.rule_id == "SIG-EICAR-001"));
    }

    #[test]
    fn detects_custom_signature_on_disk() {
        use crate::rules::{PatternType, Rule, RuleSet};
        use crate::model::Severity;

        let dir = std::env::temp_dir().join("shieldos_test_disk_sig");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sample = dir.join("synthetic.bin");
        std::fs::write(&sample, b"prefix_bytes_SHIELDOS_SYNTHETIC_TEST_TOKEN_suffix").unwrap();

        let ruleset = RuleSet {
            version: "test".into(),
            rules: vec![Rule {
                id: "TEST-SYNTH-001".into(),
                name: "Synthetic Unit Test Token".into(),
                category: "test".into(),
                severity: Severity::Critical,
                score: 90,
                pattern_type: PatternType::Ascii,
                pattern: "SHIELDOS_SYNTHETIC_TEST_TOKEN".into(),
                description: "Benign unit test token".into(),
            }],
        };
        let engine = ScanEngine::new(ruleset, ScanOptions::default()).unwrap();
        let report = engine.scan_file(&sample).unwrap();
        assert_eq!(report.verdict, Verdict::Malicious);
        assert!(report.findings.iter().any(|x| x.rule_id == "TEST-SYNTH-001"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_double_extension_masquerading() {
        let dir = std::env::temp_dir().join("shieldos_test_masq");
        let _ = std::fs::create_dir_all(&dir);
        let sample = dir.join("factura.pdf.exe");
        std::fs::write(&sample, b"benign placeholder bytes").unwrap();

        let engine = ScanEngine::with_defaults().unwrap();
        let report = engine.scan_file(&sample).unwrap();
        assert_eq!(report.verdict, Verdict::Suspicious);
        assert!(report.findings.iter().any(|x| x.rule_id == "HEUR-MASQ-001"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
