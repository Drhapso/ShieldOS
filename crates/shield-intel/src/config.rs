use serde::{Deserialize, Serialize};
use std::path::Path;

/// Optional API credentials for authenticated Threat Intelligence & Sandbox services.
/// Public unauthenticated lookups (e.g. OTX, URLhaus/ThreatFox feeds) work without keys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IntelKeysConfig {
    pub virustotal_api_key: Option<String>,
    pub abusech_auth_key: Option<String>,
    pub otx_api_key: Option<String>,
    pub hybrid_analysis_api_key: Option<String>,
    pub anyrun_api_key: Option<String>,
    pub joesandbox_api_key: Option<String>,
    pub triage_api_key: Option<String>,
    pub misp_url: Option<String>,
    pub misp_api_key: Option<String>,
    pub nvd_api_key: Option<String>,
    pub gemini_api_key: Option<String>,
    pub openai_api_key: Option<String>,
    pub ollama_url: Option<String>,
    pub ollama_model: Option<String>,
}

impl IntelKeysConfig {
    /// Loads keys from `<vault_dir>/intel_keys.json` (if present) and overrides with
    /// standard `SHIELDOS_*` environment variables.
    pub fn load(vault_dir: Option<&Path>) -> Self {
        let mut cfg = vault_dir
            .map(|d| d.join("intel_keys.json"))
            .filter(|p| p.exists())
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<Self>(&raw).ok())
            .unwrap_or_default();

        override_env(&mut cfg.virustotal_api_key, "SHIELDOS_VT_API_KEY");
        override_env(&mut cfg.abusech_auth_key, "SHIELDOS_ABUSECH_KEY");
        override_env(&mut cfg.otx_api_key, "SHIELDOS_OTX_API_KEY");
        override_env(&mut cfg.hybrid_analysis_api_key, "SHIELDOS_HA_API_KEY");
        override_env(&mut cfg.anyrun_api_key, "SHIELDOS_ANYRUN_API_KEY");
        override_env(&mut cfg.joesandbox_api_key, "SHIELDOS_JOE_API_KEY");
        override_env(&mut cfg.triage_api_key, "SHIELDOS_TRIAGE_API_KEY");
        override_env(&mut cfg.misp_url, "SHIELDOS_MISP_URL");
        override_env(&mut cfg.misp_api_key, "SHIELDOS_MISP_API_KEY");
        override_env(&mut cfg.nvd_api_key, "SHIELDOS_NVD_API_KEY");
        override_env(&mut cfg.gemini_api_key, "SHIELDOS_GEMINI_API_KEY");
        override_env(&mut cfg.openai_api_key, "SHIELDOS_OPENAI_API_KEY");
        override_env(&mut cfg.ollama_url, "SHIELDOS_OLLAMA_URL");
        override_env(&mut cfg.ollama_model, "SHIELDOS_OLLAMA_MODEL");
        cfg
    }
}

fn override_env(slot: &mut Option<String>, var: &str) {
    if let Ok(val) = std::env::var(var) {
        let trimmed = val.trim().to_string();
        if !trimmed.is_empty() {
            *slot = Some(trimmed);
        }
    }
}
