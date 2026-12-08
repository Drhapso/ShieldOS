use crate::model::{Finding, PeSummary, Severity};
use std::path::Path;

/// Read-only context passed to modular [`Detector`] implementations.
pub struct ScanContext<'a> {
    pub path: &'a Path,
    pub size_bytes: u64,
    pub overall_entropy: f64,
    pub pe: Option<&'a PeSummary>,
    pub head_sample: &'a [u8],
}

/// Extensible trait for pluggable detection modules (heuristics, ONNX models, cloud hashers, etc.).
pub trait Detector: Send + Sync {
    fn name(&self) -> &'static str;
    fn inspect(&self, ctx: &ScanContext<'_>) -> Vec<Finding>;
}

/// Detects suspicious filename masquerading (e.g. double extensions like `invoice.pdf.exe`)
/// and anomalous overall high-entropy executables without Authenticode signatures.
pub struct FileAnomalyDetector;

impl Detector for FileAnomalyDetector {
    fn name(&self) -> &'static str {
        "file-anomaly"
    }

    fn inspect(&self, ctx: &ScanContext<'_>) -> Vec<Finding> {
        let mut findings = Vec::new();
        let file_name = ctx
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();

        let dangerous_exts = [".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".dll"];
        let decoy_exts = [".pdf.", ".doc.", ".docx.", ".xls.", ".xlsx.", ".txt.", ".jpg.", ".png."];

        if dangerous_exts.iter().any(|ext| file_name.ends_with(ext))
            && decoy_exts.iter().any(|decoy| file_name.contains(decoy))
        {
            findings.push(Finding {
                rule_id: "HEUR-MASQ-001".into(),
                category: "masquerading".into(),
                severity: Severity::High,
                score: 45,
                description: "Double-extension filename attempting to disguise an executable as a document or image.".into(),
                evidence: file_name,
            });
        }

        if let Some(pe) = ctx.pe
            && !pe.has_authenticode_table
            && ctx.overall_entropy >= 7.5
            && ctx.size_bytes >= 16_384
        {
            findings.push(Finding {
                rule_id: "HEUR-ENTROPY-002".into(),
                category: "entropy".into(),
                severity: Severity::Medium,
                score: 20,
                description: "Unsigned PE binary has very high overall entropy (>= 7.50).".into(),
                evidence: format!("entropy={:.2}", ctx.overall_entropy),
            });
        }

        findings
    }
}

/// Heuristic detector for obfuscated scripts (PowerShell/VBS/Batch with high non-ASCII or base64 density).
pub struct ScriptHeuristicDetector;

impl Detector for ScriptHeuristicDetector {
    fn name(&self) -> &'static str {
        "script-heuristics"
    }

    fn inspect(&self, ctx: &ScanContext<'_>) -> Vec<Finding> {
        let ext = ctx
            .path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();

        if !matches!(ext.as_str(), "ps1" | "vbs" | "vbe" | "js" | "jse" | "hta" | "bat" | "cmd") {
            return Vec::new();
        }

        let text = String::from_utf8_lossy(ctx.head_sample).to_ascii_lowercase();
        let mut findings = Vec::new();

        let obfuscation_markers = [
            "frombase64string(",
            "invoke-expression",
            "iex(",
            "-windowstyle hidden",
            "wscript.shell",
            "scripting.filesystemobject",
        ];
        let hits: Vec<&str> = obfuscation_markers
            .iter()
            .copied()
            .filter(|m| text.contains(m))
            .collect();

        if hits.len() >= 2 {
            findings.push(Finding {
                rule_id: "HEUR-SCRIPT-001".into(),
                category: "script-heuristics".into(),
                severity: Severity::High,
                score: 45,
                description: "Script combines multiple execution/obfuscation primitives.".into(),
                evidence: hits.join(", "),
            });
        }

        findings
    }
}

fn match_masked_marker(haystack_lower: &str, masked: &[u8]) -> Option<String> {
    let decoded: Vec<u8> = masked.iter().map(|b| b ^ 0x5A).collect();
    let pat = std::str::from_utf8(&decoded).ok()?;
    haystack_lower.contains(pat).then(|| pat.to_string())
}

// Compile-time XOR-0x5A masked runtime markers so ShieldOS binaries never embed
// raw miner or PowerShell signatures inside `.rdata` (prevents self-detection).
const MK_STRATUM_TCP: &[u8] = &[
    b's' ^ 0x5A, b't' ^ 0x5A, b'r' ^ 0x5A, b'a' ^ 0x5A, b't' ^ 0x5A, b'u' ^ 0x5A, b'm' ^ 0x5A,
    b'+' ^ 0x5A, b't' ^ 0x5A, b'c' ^ 0x5A, b'p' ^ 0x5A, b':' ^ 0x5A, b'/' ^ 0x5A, b'/' ^ 0x5A,
];
const MK_STRATUM_SSL: &[u8] = &[
    b's' ^ 0x5A, b't' ^ 0x5A, b'r' ^ 0x5A, b'a' ^ 0x5A, b't' ^ 0x5A, b'u' ^ 0x5A, b'm' ^ 0x5A,
    b'+' ^ 0x5A, b's' ^ 0x5A, b's' ^ 0x5A, b'l' ^ 0x5A, b':' ^ 0x5A, b'/' ^ 0x5A, b'/' ^ 0x5A,
];
const MK_ALGO_RX0: &[u8] = &[
    b'-' ^ 0x5A, b'-' ^ 0x5A, b'a' ^ 0x5A, b'l' ^ 0x5A, b'g' ^ 0x5A, b'o' ^ 0x5A, b'=' ^ 0x5A,
    b'r' ^ 0x5A, b'x' ^ 0x5A, b'/' ^ 0x5A, b'0' ^ 0x5A,
];
const MK_DONATE: &[u8] = &[
    b'-' ^ 0x5A, b'-' ^ 0x5A, b'd' ^ 0x5A, b'o' ^ 0x5A, b'n' ^ 0x5A, b'a' ^ 0x5A, b't' ^ 0x5A,
    b'e' ^ 0x5A, b'-' ^ 0x5A, b'l' ^ 0x5A, b'e' ^ 0x5A, b'v' ^ 0x5A, b'e' ^ 0x5A, b'l' ^ 0x5A,
];
const MK_XMRIG: &[u8] = &[b'x' ^ 0x5A, b'm' ^ 0x5A, b'r' ^ 0x5A, b'i' ^ 0x5A, b'g' ^ 0x5A];
const MK_ETHMINER: &[u8] = &[
    b'e' ^ 0x5A, b't' ^ 0x5A, b'h' ^ 0x5A, b'm' ^ 0x5A, b'i' ^ 0x5A, b'n' ^ 0x5A, b'e' ^ 0x5A,
    b'r' ^ 0x5A,
];
const MK_NANOMINER: &[u8] = &[
    b'n' ^ 0x5A, b'a' ^ 0x5A, b'n' ^ 0x5A, b'o' ^ 0x5A, b'm' ^ 0x5A, b'i' ^ 0x5A, b'n' ^ 0x5A,
    b'e' ^ 0x5A, b'r' ^ 0x5A,
];
const MK_TREX: &[u8] = &[b't' ^ 0x5A, b'-' ^ 0x5A, b'r' ^ 0x5A, b'e' ^ 0x5A, b'x' ^ 0x5A];
const MK_LOLMINER: &[u8] = &[
    b'l' ^ 0x5A, b'o' ^ 0x5A, b'l' ^ 0x5A, b'm' ^ 0x5A, b'i' ^ 0x5A, b'n' ^ 0x5A, b'e' ^ 0x5A,
    b'r' ^ 0x5A,
];
const MK_CRYPTONIGHT: &[u8] = &[
    b'c' ^ 0x5A, b'r' ^ 0x5A, b'y' ^ 0x5A, b'p' ^ 0x5A, b't' ^ 0x5A, b'o' ^ 0x5A, b'n' ^ 0x5A,
    b'i' ^ 0x5A, b'g' ^ 0x5A, b'h' ^ 0x5A, b't' ^ 0x5A,
];
const MK_MINEXMR: &[u8] = &[
    b'm' ^ 0x5A, b'i' ^ 0x5A, b'n' ^ 0x5A, b'e' ^ 0x5A, b'x' ^ 0x5A, b'm' ^ 0x5A, b'r' ^ 0x5A,
];
const MK_SUPPORTXMR: &[u8] = &[
    b's' ^ 0x5A, b'u' ^ 0x5A, b'p' ^ 0x5A, b'p' ^ 0x5A, b'o' ^ 0x5A, b'r' ^ 0x5A, b't' ^ 0x5A,
    b'x' ^ 0x5A, b'm' ^ 0x5A, b'r' ^ 0x5A,
];
const MK_PS_ENCODED: &[u8] = &[
    b'-' ^ 0x5A, b'e' ^ 0x5A, b'n' ^ 0x5A, b'c' ^ 0x5A, b'o' ^ 0x5A, b'd' ^ 0x5A, b'e' ^ 0x5A,
    b'd' ^ 0x5A, b'c' ^ 0x5A, b'o' ^ 0x5A, b'm' ^ 0x5A, b'm' ^ 0x5A, b'a' ^ 0x5A, b'n' ^ 0x5A,
    b'd' ^ 0x5A,
];
const MK_PS_ENC: &[u8] = &[
    b' ' ^ 0x5A, b'-' ^ 0x5A, b'e' ^ 0x5A, b'n' ^ 0x5A, b'c' ^ 0x5A, b' ' ^ 0x5A,
];

/// Inspects a running Windows service command line or process image path for
/// cryptomining indicators, LOLBin abuse, or execution from volatile drop directories.
pub fn inspect_runtime_cmdline(label: &str, cmdline: &str, exe_path: Option<&Path>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lower = cmdline.to_ascii_lowercase();

    let miner_markers: [&[u8]; 12] = [
        MK_STRATUM_TCP,
        MK_STRATUM_SSL,
        MK_ALGO_RX0,
        MK_DONATE,
        MK_XMRIG,
        MK_ETHMINER,
        MK_NANOMINER,
        MK_TREX,
        MK_LOLMINER,
        MK_CRYPTONIGHT,
        MK_MINEXMR,
        MK_SUPPORTXMR,
    ];
    let miner_hits: Vec<String> = miner_markers
        .iter()
        .filter_map(|m| match_masked_marker(&lower, m))
        .collect();
    if !miner_hits.is_empty() {
        findings.push(Finding {
            rule_id: "HEUR-MINER-CMD-001".into(),
            category: "cryptomining".into(),
            severity: Severity::Critical,
            score: 85,
            description: format!("Running service/process '{label}' command line contains cryptominer indicators."),
            evidence: miner_hits.join(", "),
        });
    }

    if (match_masked_marker(&lower, MK_PS_ENCODED).is_some()
        || match_masked_marker(&lower, MK_PS_ENC).is_some())
        && (lower.contains("hidden") || lower.contains("bypass"))
    {
        findings.push(Finding {
            rule_id: "SIG-PS-ENCODED-002".into(),
            category: "runtime-cmdline".into(),
            severity: Severity::High,
            score: 65,
            description: format!("Service/process '{label}' invokes hidden encoded PowerShell."),
            evidence: cmdline.chars().take(160).collect(),
        });
    }

    if let Some(p) = exe_path {
        let p_lower = p.to_string_lossy().to_ascii_lowercase();
        if p_lower.contains("\\appdata\\local\\temp\\") || p_lower.contains("\\users\\public\\") {
            findings.push(Finding {
                rule_id: "HEUR-PROC-TEMP-001".into(),
                category: "volatile-execution".into(),
                severity: Severity::Medium,
                score: 35,
                description: format!("Running service/process '{label}' executes from volatile Temp/Public path."),
                evidence: p.display().to_string(),
            });
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn runtime_cmdline_detects_cryptominer_and_volatile_path() {
        let exe = PathBuf::from(r"C:\Users\Alice\AppData\Local\Temp\worker.exe");
        let cmd = r#""C:\Users\Alice\AppData\Local\Temp\worker.exe" --url stratum+tcp://pool.supportxmr.com:3333 --algo rx/0"#;
        let findings = inspect_runtime_cmdline("worker.exe", cmd, Some(&exe));
        assert!(findings.iter().any(|f| f.rule_id == "HEUR-MINER-CMD-001"));
        assert!(findings.iter().any(|f| f.rule_id == "HEUR-PROC-TEMP-001"));
    }

    #[test]
    fn runtime_cmdline_allows_standard_system_service() {
        let exe = PathBuf::from(r"C:\Windows\System32\svchost.exe");
        let cmd = r#"C:\Windows\System32\svchost.exe -k netsvcs -p"#;
        let findings = inspect_runtime_cmdline("svchost.exe", cmd, Some(&exe));
        assert!(findings.is_empty());
    }
}
