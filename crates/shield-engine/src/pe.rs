use crate::model::{Finding, PeSectionInfo, PeSummary, Severity};
use goblin::pe::PE;
use std::collections::{BTreeSet, HashMap};

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Computes Shannon entropy in bits per byte (`0.0..=8.0`) from byte frequency counts.
pub fn shannon_entropy_from_counts(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut entropy = 0.0_f64;
    for &c in counts {
        if c > 0 {
            let p = (c as f64) / total_f;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Computes Shannon entropy directly for an in-memory slice (e.g. a PE section).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    shannon_entropy_from_counts(&counts, bytes.len() as u64)
}

/// Inspects a PE32/PE32+ byte buffer and returns structural metadata + heuristic findings.
pub fn analyze_pe(bytes: &[u8]) -> Option<(PeSummary, Vec<Finding>)> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return None;
    }

    let pe = PE::parse(bytes).ok()?;
    let mut findings = Vec::new();
    let mut sections_info = Vec::with_capacity(pe.sections.len());
    let mut rwx_sections = Vec::new();
    let mut high_entropy_sections = Vec::new();

    for sec in &pe.sections {
        let name = sec.name().unwrap_or("<invalid>").trim_end_matches('\0').to_string();
        let is_executable = (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        let is_writable = (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0;

        let raw_start = sec.pointer_to_raw_data as usize;
        let raw_size = sec.size_of_raw_data as usize;
        let sec_entropy = if raw_size > 0 && raw_start < bytes.len() {
            let end = raw_start.saturating_add(raw_size).min(bytes.len());
            shannon_entropy(&bytes[raw_start..end])
        } else {
            0.0
        };

        if is_executable && is_writable {
            rwx_sections.push(name.clone());
        }
        if is_executable && sec_entropy >= 7.25 && raw_size >= 4096 {
            high_entropy_sections.push(name.clone());
        }

        sections_info.push(PeSectionInfo {
            name,
            virtual_size: sec.virtual_size,
            raw_size: sec.size_of_raw_data,
            entropy: (sec_entropy * 100.0).round() / 100.0,
            is_executable,
            is_writable,
        });
    }

    let (subsystem, has_authenticode_table) = match pe.header.optional_header {
        Some(opt) => (
            opt.windows_fields.subsystem,
            opt.data_directories.get_certificate_table().is_some(),
        ),
        None => (0, false),
    };

    if !rwx_sections.is_empty() {
        findings.push(Finding {
            rule_id: "HEUR-PE-RWX-001".into(),
            category: "pe-structure".into(),
            severity: Severity::Medium,
            score: 30,
            description: "PE contains section(s) marked both writable and executable (RWX), common in packers or self-modifying loaders.".into(),
            evidence: rwx_sections.join(", "),
        });
    }

    if !high_entropy_sections.is_empty() {
        findings.push(Finding {
            rule_id: "HEUR-PE-PACKED-002".into(),
            category: "pe-entropy".into(),
            severity: Severity::Medium,
            score: 25,
            description: "Executable PE section exhibits high Shannon entropy (>= 7.25), indicating likely packing or encryption.".into(),
            evidence: high_entropy_sections.join(", "),
        });
    }

    let import_clusters = classify_import_clusters(&pe, &mut findings);

    let summary = PeSummary {
        is_64bit: pe.is_64,
        subsystem,
        section_count: pe.sections.len(),
        has_authenticode_table,
        rwx_sections,
        high_entropy_sections,
        import_clusters,
        sections: sections_info,
    };

    Some((summary, findings))
}

type ClusterDef<'a> = (&'a str, &'a str, Severity, u8, &'a [&'a str], usize);

fn classify_import_clusters(pe: &PE<'_>, findings: &mut Vec<Finding>) -> Vec<String> {
    let mut imported_names: BTreeSet<String> = BTreeSet::new();
    for imp in &pe.imports {
        imported_names.insert(imp.name.to_ascii_lowercase());
    }

    let cluster_defs: [ClusterDef<'_>; 4] = [
        (
            "process-injection",
            "HEUR-API-INJECT-003",
            Severity::High,
            40,
            &[
                "virtualallocex",
                "writeprocessmemory",
                "createremotethread",
                "ntcreatethreadex",
                "queueuserapc",
                "setthreadcontext",
                "ntunmapviewofsection",
            ],
            2,
        ),
        (
            "credential-access",
            "HEUR-API-CRED-004",
            Severity::High,
            40,
            &[
                "minidumpwritedump",
                "lsaenumeratelogonsessions",
                "openprocesstoken",
                "adjusttokenprivileges",
                "credenumeratew",
            ],
            3,
        ),
        (
            "anti-debug",
            "HEUR-API-EVASION-005",
            Severity::Low,
            15,
            &[
                "isdebuggerpresent",
                "checkremotedebuggerpresent",
                "ntqueryinformationprocess",
                "outputdebugstringw",
            ],
            2,
        ),
        (
            "persistence-service",
            "HEUR-API-PERSIST-006",
            Severity::Low,
            15,
            &[
                "createservicew",
                "createservicea",
                "regsetvalueexw",
                "regsetvalueexa",
            ],
            2,
        ),
    ];

    let mut matched_clusters = Vec::new();
    let mut hits: HashMap<&str, Vec<&str>> = HashMap::new();

    for (cluster, rule_id, severity, score, apis, min_hits) in cluster_defs {
        let mut present = Vec::new();
        for &api in apis {
            if imported_names.contains(api) {
                present.push(api);
            }
        }
        if present.len() >= min_hits {
            matched_clusters.push(cluster.to_string());
            findings.push(Finding {
                rule_id: rule_id.to_string(),
                category: "pe-imports".into(),
                severity,
                score,
                description: format!(
                    "PE imports a high-risk API cluster ({cluster}) with {} matching symbols.",
                    present.len()
                ),
                evidence: present.join(", "),
            });
            hits.insert(cluster, present);
        }
    }

    matched_clusters
}
