use crate::error::{EngineError, Result};
use crate::model::Severity;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Supported pattern encodings for fast multi-pattern byte matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatternType {
    Ascii,
    AsciiCi,
    Utf16Le,
    Hex,
}

/// A declarative detection rule loaded from JSON or built-in defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub category: String,
    pub severity: Severity,
    pub score: u8,
    pub pattern_type: PatternType,
    pub pattern: String,
    pub description: String,
}

/// Collection of rules serialized as JSON (`rules/default_rules.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSet {
    pub version: String,
    pub rules: Vec<Rule>,
}

impl RuleSet {
    /// Built-in baseline ruleset decoded from masked embedded bytes (prevents self-detection).
    pub fn builtin() -> Self {
        let masked = include_bytes!(concat!(env!("OUT_DIR"), "/default_rules.bin"));
        let decoded: Vec<u8> = masked.iter().map(|b| b ^ 0x5A).collect();
        serde_json::from_slice(&decoded).expect("embedded default_rules must be valid")
    }

    /// Loads a ruleset from a JSON file on disk.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|source| EngineError::Io {
            path: path.display().to_string(),
            source,
        })?;
        serde_json::from_str(&raw).map_err(|e| EngineError::RuleParse {
            path: path.display().to_string(),
            message: e.to_string(),
        })
    }

    /// Compiles the ruleset into an O(n) streaming Aho-Corasick matcher.
    pub fn compile(&self) -> Result<CompiledRules> {
        let mut exact_patterns: Vec<Vec<u8>> = Vec::new();
        let mut exact_rules: Vec<Rule> = Vec::new();
        let mut ci_patterns: Vec<Vec<u8>> = Vec::new();
        let mut ci_rules: Vec<Rule> = Vec::new();
        let mut max_pattern_len = 0usize;

        for rule in &self.rules {
            let bytes = decode_pattern(rule)?;
            max_pattern_len = max_pattern_len.max(bytes.len());
            match rule.pattern_type {
                PatternType::AsciiCi => {
                    ci_patterns.push(bytes);
                    ci_rules.push(rule.clone());
                }
                PatternType::Ascii | PatternType::Utf16Le | PatternType::Hex => {
                    exact_patterns.push(bytes);
                    exact_rules.push(rule.clone());
                }
            }
        }

        let exact_ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .build(&exact_patterns)
            .map_err(|e| EngineError::AutomatonBuild(e.to_string()))?;

        let ci_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostFirst)
            .build(&ci_patterns)
            .map_err(|e| EngineError::AutomatonBuild(e.to_string()))?;

        Ok(CompiledRules {
            version: self.version.clone(),
            exact_ac,
            exact_rules,
            ci_ac,
            ci_rules,
            max_pattern_len,
        })
    }
}

/// Compiled multi-pattern automaton ready for streaming chunk inspection.
pub struct CompiledRules {
    pub version: String,
    pub exact_ac: AhoCorasick,
    pub exact_rules: Vec<Rule>,
    pub ci_ac: AhoCorasick,
    pub ci_rules: Vec<Rule>,
    pub max_pattern_len: usize,
}

impl CompiledRules {
    pub fn rule_count(&self) -> usize {
        self.exact_rules.len() + self.ci_rules.len()
    }
}

fn decode_pattern(rule: &Rule) -> Result<Vec<u8>> {
    match rule.pattern_type {
        PatternType::Ascii | PatternType::AsciiCi => Ok(rule.pattern.as_bytes().to_vec()),
        PatternType::Utf16Le => {
            let mut out = Vec::with_capacity(rule.pattern.len() * 2);
            for unit in rule.pattern.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            Ok(out)
        }
        PatternType::Hex => decode_hex(&rule.id, &rule.pattern),
    }
}

fn decode_hex(rule_id: &str, hex_str: &str) -> Result<Vec<u8>> {
    let cleaned: String = hex_str.chars().filter(|c| !c.is_whitespace()).collect();
    if !cleaned.len().is_multiple_of(2) || cleaned.is_empty() {
        return Err(EngineError::InvalidHexPattern {
            id: rule_id.to_string(),
            message: "hex string must be non-empty and have an even number of digits".into(),
        });
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        let byte = u8::from_str_radix(&cleaned[i..i + 2], 16).map_err(|e| {
            EngineError::InvalidHexPattern {
                id: rule_id.to_string(),
                message: e.to_string(),
            }
        })?;
        out.push(byte);
    }
    Ok(out)
}
