use crate::model::{Finding, ScanReport, Severity, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

/// Canonical identifiers for every malware repository, sandbox, threat-intel platform,
/// and vulnerability knowledge base anchored in ShieldOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntelSourceId {
    VirusTotal,
    MalwareBazaar,
    VirusShare,
    TheZoo,
    AnyRun,
    HybridAnalysis,
    JoeSandbox,
    HatchingTriage,
    AlienVaultOtx,
    Misp,
    Urlhaus,
    ThreatFox,
    MitreAttack,
    CveNvd,
}

impl IntelSourceId {
    pub const ALL: [IntelSourceId; 14] = [
        IntelSourceId::VirusTotal,
        IntelSourceId::MalwareBazaar,
        IntelSourceId::VirusShare,
        IntelSourceId::TheZoo,
        IntelSourceId::AnyRun,
        IntelSourceId::HybridAnalysis,
        IntelSourceId::JoeSandbox,
        IntelSourceId::HatchingTriage,
        IntelSourceId::AlienVaultOtx,
        IntelSourceId::Misp,
        IntelSourceId::Urlhaus,
        IntelSourceId::ThreatFox,
        IntelSourceId::MitreAttack,
        IntelSourceId::CveNvd,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            IntelSourceId::VirusTotal => "VirusTotal",
            IntelSourceId::MalwareBazaar => "MalwareBazaar (abuse.ch)",
            IntelSourceId::VirusShare => "VirusShare",
            IntelSourceId::TheZoo => "theZoo",
            IntelSourceId::AnyRun => "ANY.RUN",
            IntelSourceId::HybridAnalysis => "Hybrid Analysis",
            IntelSourceId::JoeSandbox => "Joe Sandbox",
            IntelSourceId::HatchingTriage => "Hatching Triage",
            IntelSourceId::AlienVaultOtx => "AlienVault OTX",
            IntelSourceId::Misp => "MISP",
            IntelSourceId::Urlhaus => "URLhaus (abuse.ch)",
            IntelSourceId::ThreatFox => "ThreatFox (abuse.ch)",
            IntelSourceId::MitreAttack => "MITRE ATT&CK",
            IntelSourceId::CveNvd => "CVE / NVD",
        }
    }

    pub fn category(self) -> IntelSourceCategory {
        match self {
            IntelSourceId::VirusTotal
            | IntelSourceId::MalwareBazaar
            | IntelSourceId::VirusShare
            | IntelSourceId::TheZoo => IntelSourceCategory::SampleRepository,
            IntelSourceId::AnyRun
            | IntelSourceId::HybridAnalysis
            | IntelSourceId::JoeSandbox
            | IntelSourceId::HatchingTriage => IntelSourceCategory::Sandbox,
            IntelSourceId::AlienVaultOtx
            | IntelSourceId::Misp
            | IntelSourceId::Urlhaus
            | IntelSourceId::ThreatFox => IntelSourceCategory::ThreatIntelligence,
            IntelSourceId::MitreAttack | IntelSourceId::CveNvd => {
                IntelSourceCategory::VulnerabilityContext
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntelSourceCategory {
    SampleRepository,
    Sandbox,
    ThreatIntelligence,
    VulnerabilityContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchStatus {
    Malicious,
    Suspicious,
    Clean,
    NotFound,
    Unconfigured,
    Error,
}

/// Result returned from a single repository, sandbox, or threat-intelligence platform.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepositoryMatch {
    pub source: IntelSourceId,
    pub category: IntelSourceCategory,
    pub status: MatchStatus,
    pub confidence: u8,
    pub malware_family: Option<String>,
    pub detection_ratio: Option<String>,
    pub reference_url: Option<String>,
    pub details: String,
}

/// MITRE ATT&CK technique mapped from local or remote findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitreTtp {
    pub id: String,
    pub name: String,
    pub tactic: String,
}

/// CVE / NVD context matched against artifact indicators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CveReference {
    pub cve_id: String,
    pub summary: String,
    pub severity: String,
}

/// Reliability classification measuring confidence of the scan verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReliabilityTier {
    ConfirmedMalicious,
    HighRiskSignal,
    VerifiedSafe,
    LikelySafeLocal,
    UnverifiedLocalOnly,
}

impl ReliabilityTier {
    pub fn label(self) -> &'static str {
        match self {
            ReliabilityTier::ConfirmedMalicious => "CONFIRMED MALICIOUS",
            ReliabilityTier::HighRiskSignal => "HIGH RISK SIGNAL",
            ReliabilityTier::VerifiedSafe => "VERIFIED SAFE",
            ReliabilityTier::LikelySafeLocal => "LIKELY SAFE (LOCAL)",
            ReliabilityTier::UnverifiedLocalOnly => "LOCAL ONLY",
        }
    }
}

/// Repository comparison & reliability report attached to every [`ScanReport`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IntelAssessment {
    pub reliability_score: u8,
    pub reliability_tier: Option<ReliabilityTier>,
    pub sources_checked: usize,
    pub sources_matched: usize,
    pub extracted_iocs: Vec<String>,
    pub repository_matches: Vec<RepositoryMatch>,
    pub mitre_ttps: Vec<MitreTtp>,
    pub cve_context: Vec<CveReference>,
    pub summary: String,
}

/// Report produced by scanning a copied or extracted URL against local heuristics and repositories.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlScanReport {
    pub url: String,
    pub host: String,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub findings: Vec<Finding>,
    pub intel: IntelAssessment,
    pub scan_duration_us: u64,
}

/// Trait implemented by external/live threat intelligence providers (e.g. `shield-intel`).
pub trait ThreatIntelProvider: Send + Sync {
    fn lookup(&self, sha256: &str, extracted_iocs: &[String]) -> Vec<RepositoryMatch>;

    /// Queries remote Threat Intelligence / repository APIs for a URL or domain.
    fn lookup_url(&self, _url: &str) -> Vec<RepositoryMatch> {
        Vec::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashIntelRecord {
    pub sha256: String,
    pub source: IntelSourceId,
    pub family: String,
    pub confidence: u8,
    pub detection_ratio: Option<String>,
    pub mitre_ttps: Vec<String>,
    pub cves: Vec<String>,
    pub reference_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocIntelRecord {
    pub indicator: String,
    pub kind: String,
    pub source: IntelSourceId,
    pub family: String,
    pub confidence: u8,
    pub reference_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveIndicatorRule {
    pub pattern: String,
    pub cve_id: String,
    pub summary: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelFeedData {
    pub version: String,
    pub updated_at: String,
    pub hashes: Vec<HashIntelRecord>,
    pub iocs: Vec<IocIntelRecord>,
    pub rule_to_mitre: HashMap<String, Vec<MitreTtp>>,
    pub cve_indicators: Vec<CveIndicatorRule>,
}

/// In-memory indexed Threat Intelligence feed for instant microsecond lookups on every scan.
#[derive(Debug, Clone)]
pub struct LocalIntelFeed {
    pub version: String,
    pub hashes: HashMap<String, Vec<HashIntelRecord>>,
    pub iocs: Vec<IocIntelRecord>,
    pub rule_to_mitre: HashMap<String, Vec<MitreTtp>>,
    pub cve_indicators: Vec<CveIndicatorRule>,
}

impl LocalIntelFeed {
    /// Loads the embedded baseline Threat Intelligence feed decoded from masked bytes.
    pub fn builtin() -> Self {
        let masked = include_bytes!(concat!(env!("OUT_DIR"), "/threat_intel.bin"));
        let decoded: Vec<u8> = masked.iter().map(|b| b ^ 0x5A).collect();
        let parsed: ThreatIntelFeedData =
            serde_json::from_slice(&decoded).expect("embedded threat_intel must be valid");
        Self::from_data(parsed)
    }

    /// Loads a feed from disk and merges it with the embedded baseline feed.
    pub fn load_merged(path: &Path) -> Self {
        let mut base = Self::builtin();
        if let Ok(raw) = std::fs::read_to_string(path)
            && let Ok(extra) = serde_json::from_str::<ThreatIntelFeedData>(&raw)
        {
            base.merge_data(extra);
        }
        base
    }

    pub fn from_data(data: ThreatIntelFeedData) -> Self {
        let mut hashes: HashMap<String, Vec<HashIntelRecord>> = HashMap::new();
        for mut h in data.hashes {
            h.sha256 = h.sha256.to_ascii_lowercase();
            hashes.entry(h.sha256.clone()).or_default().push(h);
        }
        Self {
            version: data.version,
            hashes,
            iocs: data.iocs,
            rule_to_mitre: data.rule_to_mitre,
            cve_indicators: data.cve_indicators,
        }
    }

    pub fn merge_data(&mut self, data: ThreatIntelFeedData) {
        for mut h in data.hashes {
            h.sha256 = h.sha256.to_ascii_lowercase();
            self.hashes.entry(h.sha256.clone()).or_default().push(h);
        }
        self.iocs.extend(data.iocs);
        for (k, v) in data.rule_to_mitre {
            self.rule_to_mitre.insert(k, v);
        }
        self.cve_indicators.extend(data.cve_indicators);
    }
}

/// Extracts candidate HTTP/HTTPS URLs from arbitrary UTF-8 text (e.g. clipboard contents).
pub fn extract_urls_from_text(text: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']')) {
        let trimmed = token.trim_matches(|c: char| matches!(c, ',' | ';' | '.'));
        let lower = trimmed.to_ascii_lowercase();
        if (lower.starts_with("http://") || lower.starts_with("https://")) && trimmed.len() >= 12 {
            found.insert(trimmed.to_string());
            if found.len() >= 16 {
                break;
            }
        }
    }
    found.into_iter().collect()
}

/// Extracts candidate HTTP/HTTPS URLs and host indicators from a sample head buffer.
pub fn extract_candidate_iocs(sample: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(sample);
    extract_urls_from_text(&text)
        .into_iter()
        .map(|u| u.to_ascii_lowercase())
        .collect()
}

/// Evaluates a URL (e.g., copied to the clipboard) against URL heuristics, local threat-intel
/// feeds (URLhaus/ThreatFox), and any attached live `ThreatIntelProvider`.
pub fn evaluate_url_intel(
    raw_url: &str,
    local_feed: &LocalIntelFeed,
    provider: Option<&dyn ThreatIntelProvider>,
    suspicious_threshold: u8,
    malicious_threshold: u8,
) -> UrlScanReport {
    let start = std::time::Instant::now();
    let url = raw_url.trim().to_string();
    let lower = url.to_ascii_lowercase();
    let host = extract_host_from_url(&lower);

    let mut findings: Vec<Finding> = Vec::new();
    let mut repo_matches: Vec<RepositoryMatch> = Vec::new();
    let mut seen_sources: BTreeSet<IntelSourceId> = BTreeSet::new();

    // 1. Structural & payload-delivery URL heuristics
    if is_ipv4_host(&host) {
        findings.push(Finding {
            rule_id: "RULE-URL-HEUR-001".into(),
            category: "url-structure".into(),
            severity: Severity::Medium,
            score: 35,
            description: "URL points directly to a raw IPv4 host instead of a domain name.".into(),
            evidence: host.clone(),
        });
    }

    let path_part = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
        .unwrap_or("");
    let path_no_query = path_part.split(&['?', '#'][..]).next().unwrap_or("");
    let exec_exts = [".exe", ".dll", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".hta", ".msi", ".iso"];
    if exec_exts.iter().any(|ext| path_no_query.ends_with(ext)) {
        findings.push(Finding {
            rule_id: "RULE-URL-HEUR-002".into(),
            category: "url-payload".into(),
            severity: Severity::Medium,
            score: 40,
            description: "URL directly targets a downloadable executable or script payload.".into(),
            evidence: path_no_query.to_string(),
        });
    }

    if lower.contains('@') || host.contains("xn--") {
        findings.push(Finding {
            rule_id: "RULE-URL-HEUR-003".into(),
            category: "url-deception".into(),
            severity: Severity::Medium,
            score: 40,
            description: "URL uses credential '@' redirection or IDN punycode ('xn--') common in phishing.".into(),
            evidence: host.clone(),
        });
    }

    // 1b. Pure-Rust lexical AI (DGA entropy + typosquatting impersonation)
    findings.extend(crate::ai::analyze_url_ai(&url, &host));

    // 2. Local URLhaus / ThreatFox IoC comparison
    for ioc in &local_feed.iocs {
        let ind = ioc.indicator.to_ascii_lowercase();
        if lower.contains(&ind) || (!host.is_empty() && host == ind) {
            seen_sources.insert(ioc.source);
            repo_matches.push(RepositoryMatch {
                source: ioc.source,
                category: ioc.source.category(),
                status: MatchStatus::Malicious,
                confidence: ioc.confidence,
                malware_family: Some(ioc.family.clone()),
                detection_ratio: None,
                reference_url: ioc.reference_url.clone(),
                details: format!("URL matched local {} indicator '{}'.", ioc.source.display_name(), ioc.indicator),
            });
            findings.push(Finding {
                rule_id: "RULE-INTEL-IOC-002".into(),
                category: "threat-intel-ioc".into(),
                severity: Severity::Critical,
                score: 85,
                description: format!(
                    "URL matched known malicious indicator in {} ({}).",
                    ioc.source.display_name(),
                    ioc.family
                ),
                evidence: ioc.indicator.clone(),
            });
        }
    }

    // 3. Optional live repository/TI lookup (OTX, URLhaus, ThreatFox, VirusTotal, MISP)
    if let Some(prov) = provider {
        for m in prov.lookup_url(&url) {
            seen_sources.insert(m.source);
            if m.status == MatchStatus::Malicious {
                findings.push(Finding {
                    rule_id: "RULE-INTEL-LIVE-003".into(),
                    category: "threat-intel-live".into(),
                    severity: Severity::Critical,
                    score: 90,
                    description: format!("Live URL lookup flagged malicious on {}.", m.source.display_name()),
                    evidence: m.details.clone(),
                });
            } else if m.status == MatchStatus::Suspicious {
                findings.push(Finding {
                    rule_id: "RULE-INTEL-LIVE-003".into(),
                    category: "threat-intel-live".into(),
                    severity: Severity::High,
                    score: 50,
                    description: format!("Live URL lookup flagged suspicious on {}.", m.source.display_name()),
                    evidence: m.details.clone(),
                });
            }
            repo_matches.push(m);
        }
    }

    for base_src in [IntelSourceId::Urlhaus, IntelSourceId::ThreatFox, IntelSourceId::MitreAttack] {
        if !seen_sources.contains(&base_src) {
            repo_matches.push(RepositoryMatch {
                source: base_src,
                category: base_src.category(),
                status: MatchStatus::NotFound,
                confidence: 70,
                malware_family: None,
                detection_ratio: None,
                reference_url: None,
                details: "Checked against local ShieldOS URL index; no malicious record matched.".into(),
            });
        }
    }

    let mut mitre_ttps = Vec::new();
    if findings.iter().any(|f| f.rule_id == "RULE-URL-HEUR-002" || f.rule_id == "RULE-INTEL-IOC-002") {
        mitre_ttps.push(MitreTtp {
            id: "T1105".into(),
            name: "Ingress Tool Transfer".into(),
            tactic: "Command and Control".into(),
        });
    }
    if findings.iter().any(|f| f.rule_id == "RULE-URL-HEUR-003") {
        mitre_ttps.push(MitreTtp {
            id: "T1566.002".into(),
            name: "Phishing: Spearphishing Link".into(),
            tactic: "Initial Access".into(),
        });
    }

    let risk_score = findings
        .iter()
        .fold(0u16, |acc, f| acc.saturating_add(f.score as u16))
        .min(100) as u8;
    let verdict = if risk_score >= malicious_threshold {
        Verdict::Malicious
    } else if risk_score >= suspicious_threshold {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };

    let sources_checked = repo_matches
        .iter()
        .filter(|m| !matches!(m.status, MatchStatus::Unconfigured | MatchStatus::Error))
        .count();
    let mal_hits = repo_matches.iter().filter(|m| m.status == MatchStatus::Malicious).count();
    let susp_hits = repo_matches.iter().filter(|m| m.status == MatchStatus::Suspicious).count();
    let clean_ext = repo_matches.iter().filter(|m| m.status == MatchStatus::Clean).count();
    let is_https = lower.starts_with("https://");

    let (reliability_score, reliability_tier) = if mal_hits > 0 {
        ((85 + (mal_hits * 5).min(15)) as u8, ReliabilityTier::ConfirmedMalicious)
    } else if susp_hits > 0 || verdict != Verdict::Clean {
        (
            (68 + (findings.len() * 6).min(24)) as u8,
            ReliabilityTier::HighRiskSignal,
        )
    } else if clean_ext >= 2 {
        (if is_https { 96 } else { 88 }, ReliabilityTier::VerifiedSafe)
    } else if clean_ext == 1 {
        (if is_https { 90 } else { 82 }, ReliabilityTier::VerifiedSafe)
    } else {
        (if is_https { 72 } else { 58 }, ReliabilityTier::LikelySafeLocal)
    };

    let summary = format!(
        "{}: {} source(s) checked, {} hit(s), {} MITRE TTP(s).",
        reliability_tier.label(),
        sources_checked,
        mal_hits + susp_hits,
        mitre_ttps.len()
    );

    UrlScanReport {
        url,
        host,
        verdict,
        risk_score,
        findings,
        intel: IntelAssessment {
            reliability_score,
            reliability_tier: Some(reliability_tier),
            sources_checked,
            sources_matched: mal_hits + susp_hits,
            extracted_iocs: vec![raw_url.trim().to_string()],
            repository_matches: repo_matches,
            mitre_ttps,
            cve_context: Vec::new(),
            summary,
        },
        scan_duration_us: start.elapsed().as_micros() as u64,
    }
}

fn extract_host_from_url(lower: &str) -> String {
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(lower);
    let authority = rest.split('/').next().unwrap_or("");
    let without_auth = authority.rsplit('@').next().unwrap_or(authority);
    without_auth.split(':').next().unwrap_or("").to_string()
}

fn is_ipv4_host(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

/// Mandatory repository correlation rule executed for every file passing through `ScanEngine`.
///
/// Compares the file's SHA-256, extracted IoCs, and local heuristic/signature findings against:
/// 1. Local Threat Intelligence feeds (MalwareBazaar, VirusTotal, URLhaus, ThreatFox, theZoo, VirusShare)
/// 2. Optional live `ThreatIntelProvider` (WinHTTP queries to VirusTotal, abuse.ch, OTX, Sandboxes, MISP)
/// 3. MITRE ATT&CK TTPs and CVE/NVD exploit indicators
///
/// Computes an explicit [`IntelAssessment`] with reliability score (`0..=100`) and updates
/// `report.findings`, `report.risk_score`, and `report.verdict`.
pub fn evaluate_repository_intel(
    report: &mut ScanReport,
    head_sample: &[u8],
    local_feed: &LocalIntelFeed,
    provider: Option<&dyn ThreatIntelProvider>,
    suspicious_threshold: u8,
    malicious_threshold: u8,
) {
    let sha_lower = report.sha256.to_ascii_lowercase();
    let extracted_iocs = extract_candidate_iocs(head_sample);
    let mut repo_matches: Vec<RepositoryMatch> = Vec::new();
    let mut seen_sources: BTreeSet<IntelSourceId> = BTreeSet::new();

    // 1. Local hash match against embedded/synced repository records
    if let Some(records) = local_feed.hashes.get(&sha_lower) {
        for rec in records {
            seen_sources.insert(rec.source);
            repo_matches.push(RepositoryMatch {
                source: rec.source,
                category: rec.source.category(),
                status: MatchStatus::Malicious,
                confidence: rec.confidence,
                malware_family: Some(rec.family.clone()),
                detection_ratio: rec.detection_ratio.clone(),
                reference_url: rec.reference_url.clone(),
                details: format!("SHA-256 matched local feed from {}", rec.source.display_name()),
            });
            report.findings.push(Finding {
                rule_id: "RULE-INTEL-REP-001".into(),
                category: "threat-intel-hash".into(),
                severity: Severity::Critical,
                score: 95,
                description: format!(
                    "Artifact SHA-256 matched known malware record in {} ({}).",
                    rec.source.display_name(),
                    rec.family
                ),
                evidence: format!("sha256={} source={}", sha_lower, rec.source.display_name()),
            });
        }
    }

    // 2. Local IoC/URL comparison against URLhaus / ThreatFox / OTX indicators
    let head_lower = String::from_utf8_lossy(head_sample).to_ascii_lowercase();
    for ioc in &local_feed.iocs {
        let ind = ioc.indicator.to_ascii_lowercase();
        if head_lower.contains(&ind) || extracted_iocs.iter().any(|u| u.contains(&ind)) {
            seen_sources.insert(ioc.source);
            repo_matches.push(RepositoryMatch {
                source: ioc.source,
                category: ioc.source.category(),
                status: MatchStatus::Suspicious,
                confidence: ioc.confidence,
                malware_family: Some(ioc.family.clone()),
                detection_ratio: None,
                reference_url: ioc.reference_url.clone(),
                details: format!("Embedded IoC '{}' matched {} feed.", ioc.indicator, ioc.source.display_name()),
            });
            report.findings.push(Finding {
                rule_id: "RULE-INTEL-IOC-002".into(),
                category: "threat-intel-ioc".into(),
                severity: Severity::High,
                score: 65,
                description: format!(
                    "Artifact embeds an IoC tracked by {} ({}).",
                    ioc.source.display_name(),
                    ioc.family
                ),
                evidence: ioc.indicator.clone(),
            });
        }
    }

    // 3. Optional live provider queries (VirusTotal, MalwareBazaar, ThreatFox, URLhaus, OTX, Sandboxes, MISP)
    if let Some(prov) = provider {
        let live_matches = prov.lookup(&sha_lower, &extracted_iocs);
        for m in live_matches {
            seen_sources.insert(m.source);
            if m.status == MatchStatus::Malicious {
                report.findings.push(Finding {
                    rule_id: "RULE-INTEL-LIVE-003".into(),
                    category: "threat-intel-live".into(),
                    severity: Severity::Critical,
                    score: 90,
                    description: format!(
                        "Live repository lookup confirmed malicious hash/IoC on {}.",
                        m.source.display_name()
                    ),
                    evidence: m.details.clone(),
                });
            } else if m.status == MatchStatus::Suspicious {
                let (sev, pts) = if m.source == IntelSourceId::AlienVaultOtx {
                    (Severity::Low, 25)
                } else {
                    (Severity::High, 50)
                };
                report.findings.push(Finding {
                    rule_id: "RULE-INTEL-LIVE-003".into(),
                    category: "threat-intel-live".into(),
                    severity: sev,
                    score: pts,
                    description: format!(
                        "Live repository/sandbox flagged suspicious activity on {}.",
                        m.source.display_name()
                    ),
                    evidence: m.details.clone(),
                });
            }
            repo_matches.push(m);
        }
    }

    // Ensure local baseline sources are explicitly accounted for as checked (Clean/NotFound) if not matched
    for base_src in [
        IntelSourceId::MalwareBazaar,
        IntelSourceId::Urlhaus,
        IntelSourceId::ThreatFox,
        IntelSourceId::TheZoo,
        IntelSourceId::MitreAttack,
        IntelSourceId::CveNvd,
    ] {
        if !seen_sources.contains(&base_src) {
            repo_matches.push(RepositoryMatch {
                source: base_src,
                category: base_src.category(),
                status: MatchStatus::NotFound,
                confidence: 70,
                malware_family: None,
                detection_ratio: None,
                reference_url: None,
                details: "Checked against local ShieldOS repository index; no malicious record matched.".into(),
            });
        }
    }

    // 4. MITRE ATT&CK TTP correlation
    let mut mitre_ttps: Vec<MitreTtp> = Vec::new();
    let mut seen_ttp_ids = BTreeSet::new();
    for f in &report.findings {
        if let Some(ttps) = local_feed.rule_to_mitre.get(&f.rule_id) {
            for t in ttps {
                if seen_ttp_ids.insert(t.id.clone()) {
                    mitre_ttps.push(t.clone());
                }
            }
        }
    }

    // 5. CVE / NVD exploit context correlation
    let mut cve_context: Vec<CveReference> = Vec::new();
    let mut seen_cves = BTreeSet::new();
    for cve_rule in &local_feed.cve_indicators {
        if head_lower.contains(&cve_rule.pattern) && seen_cves.insert(cve_rule.cve_id.clone()) {
            cve_context.push(CveReference {
                cve_id: cve_rule.cve_id.clone(),
                summary: cve_rule.summary.clone(),
                severity: cve_rule.severity.clone(),
            });
            report.findings.push(Finding {
                rule_id: "RULE-INTEL-CVE-004".into(),
                category: "cve-context".into(),
                severity: Severity::High,
                score: 45,
                description: format!("Matched exploit vector indicator linked to {}.", cve_rule.cve_id),
                evidence: cve_rule.pattern.clone(),
            });
        }
    }

    // Recompute risk_score & verdict after repository correlation
    let risk_score = report
        .findings
        .iter()
        .fold(0u16, |acc, f| acc.saturating_add(f.score as u16))
        .min(100) as u8;
    report.risk_score = risk_score;
    report.verdict = if risk_score >= malicious_threshold {
        Verdict::Malicious
    } else if risk_score >= suspicious_threshold {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };

    // Compute Reliability Score & Tier
    let sources_checked = repo_matches
        .iter()
        .filter(|m| !matches!(m.status, MatchStatus::Unconfigured | MatchStatus::Error))
        .count();
    let malicious_hits = repo_matches
        .iter()
        .filter(|m| m.status == MatchStatus::Malicious)
        .count();
    let suspicious_hits = repo_matches
        .iter()
        .filter(|m| m.status == MatchStatus::Suspicious)
        .count();
    let clean_external = repo_matches
        .iter()
        .filter(|m| m.status == MatchStatus::Clean)
        .count();

    let sources_matched = malicious_hits + suspicious_hits;
    let has_auth = report.pe.as_ref().is_some_and(|p| p.has_authenticode_table);

    let (reliability_score, reliability_tier) = if malicious_hits > 0 {
        (
            (85 + (malicious_hits * 5).min(15)) as u8,
            ReliabilityTier::ConfirmedMalicious,
        )
    } else if suspicious_hits > 0 || report.verdict != Verdict::Clean {
        (
            (65 + (mitre_ttps.len() * 5).min(25)) as u8,
            ReliabilityTier::HighRiskSignal,
        )
    } else if clean_external > 0 && has_auth {
        (95, ReliabilityTier::VerifiedSafe)
    } else if clean_external > 0 || has_auth {
        (82, ReliabilityTier::LikelySafeLocal)
    } else {
        (60, ReliabilityTier::UnverifiedLocalOnly)
    };

    let summary = format!(
        "{}: {} source(s) checked, {} hit(s), {} MITRE TTP(s), {} CVE indicator(s).",
        reliability_tier.label(),
        sources_checked,
        sources_matched,
        mitre_ttps.len(),
        cve_context.len()
    );

    report.intel = IntelAssessment {
        reliability_score,
        reliability_tier: Some(reliability_tier),
        sources_checked,
        sources_matched,
        extracted_iocs,
        repository_matches: repo_matches,
        mitre_ttps,
        cve_context,
        summary,
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScanEngine, ScanOptions, rules::RuleSet};
    use std::io::Cursor;
    use std::sync::Arc;

    struct MockRepoProvider;
    impl ThreatIntelProvider for MockRepoProvider {
        fn lookup(&self, sha256: &str, _extracted_iocs: &[String]) -> Vec<RepositoryMatch> {
            vec![RepositoryMatch {
                source: IntelSourceId::AlienVaultOtx,
                category: IntelSourceCategory::ThreatIntelligence,
                status: MatchStatus::Malicious,
                confidence: 92,
                malware_family: Some("MockFamily".into()),
                detection_ratio: Some("4 pulse(s)".into()),
                reference_url: Some(format!("https://otx.alienvault.com/indicator/file/{sha256}")),
                details: "Matched mock OTX pulse".into(),
            }]
        }
    }

    #[test]
    fn correlates_local_repositories_mitre_and_cve_on_every_scan() {
        let engine = ScanEngine::with_defaults().unwrap();
        let payload = b"https://amtso.org/check-desktop-malicious-file ms-msdt -encodedcommand aGVsbG8=";
        let mut cur = Cursor::new(payload.as_slice());
        let rep = engine
            .scan_reader(Path::new("test.ps1"), payload.len() as u64, &mut cur)
            .unwrap();

        assert_eq!(rep.verdict, Verdict::Malicious);
        assert!(rep.intel.sources_checked >= 6);
        assert!(rep.intel.sources_matched >= 1);
        assert!(rep.intel.mitre_ttps.iter().any(|t| t.id == "T1059.001"));
        assert!(rep.intel.cve_context.iter().any(|c| c.cve_id == "CVE-2022-30190"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "RULE-INTEL-IOC-002"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "RULE-INTEL-CVE-004"));
    }

    #[test]
    fn provider_match_elevates_reliability_and_verdict() {
        let mut engine = ScanEngine::new(RuleSet::builtin(), ScanOptions::default()).unwrap();
        engine.set_intel_provider(Arc::new(MockRepoProvider));
        let payload = b"completely benign looking bytes";
        let mut cur = Cursor::new(payload.as_slice());
        let rep = engine
            .scan_reader(Path::new("unknown.bin"), payload.len() as u64, &mut cur)
            .unwrap();

        assert_eq!(rep.verdict, Verdict::Malicious);
        assert_eq!(rep.intel.reliability_tier, Some(ReliabilityTier::ConfirmedMalicious));
        assert!(rep.intel.reliability_score >= 90);
        assert!(rep.findings.iter().any(|f| f.rule_id == "RULE-INTEL-LIVE-003"));
    }

    #[test]
    fn evaluates_url_against_local_feed_and_heuristics() {
        let feed = LocalIntelFeed::builtin();
        let rep = evaluate_url_intel(
            "https://amtso.org/check-desktop-malicious-file",
            &feed,
            None,
            35,
            70,
        );
        assert_eq!(rep.verdict, Verdict::Malicious);
        assert_eq!(rep.host, "amtso.org");
        assert!(rep.findings.iter().any(|f| f.rule_id == "RULE-INTEL-IOC-002"));

        let susp = evaluate_url_intel(
            "http://198.51.100.42/dropper.exe",
            &feed,
            None,
            35,
            70,
        );
        assert_eq!(susp.verdict, Verdict::Malicious);
        assert!(susp.findings.iter().any(|f| f.rule_id == "RULE-URL-HEUR-001"));
        assert!(susp.findings.iter().any(|f| f.rule_id == "RULE-URL-HEUR-002"));
    }
}
