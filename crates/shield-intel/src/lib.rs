//! ShieldOS Threat Intelligence connector: anchors file hashes and extracted IoCs
//! against malware repositories, public sandboxes, threat-intel feeds, MITRE ATT&CK, and CVE/NVD.

pub mod ai_triage;
pub mod config;
pub mod error;
pub mod http;
pub mod providers;

pub use ai_triage::{AiExplanation, build_redacted_summary, explain_report};
pub use config::IntelKeysConfig;
pub use error::{IntelError, Result};
pub use http::WinHttpClient;
pub use providers::{SyncSummary, query_live_sources, query_live_url_sources, sync_public_feeds};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use shield_engine::intel::{
    IntelSourceCategory, IntelSourceId, LocalIntelFeed, RepositoryMatch, ThreatIntelProvider,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const INTEL_CACHE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("intel_reputation");
const DEFAULT_TTL_SECS: u64 = 86_400; // 24h

#[derive(Serialize, Deserialize)]
struct CachedLookup {
    fetched_at_unix: u64,
    matches: Vec<RepositoryMatch>,
}

/// Metadata entry describing one of the 14 anchored threat-intel platforms.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceDescriptor {
    pub id: IntelSourceId,
    pub name: &'static str,
    pub category: IntelSourceCategory,
    pub configured: bool,
}

/// Returns the catalog of all 14 anchored platforms and whether API keys are present.
pub fn source_catalog(keys: &IntelKeysConfig) -> Vec<SourceDescriptor> {
    IntelSourceId::ALL
        .iter()
        .map(|&id| {
            let configured = match id {
                IntelSourceId::VirusTotal => keys.virustotal_api_key.is_some(),
                IntelSourceId::MalwareBazaar
                | IntelSourceId::Urlhaus
                | IntelSourceId::ThreatFox
                | IntelSourceId::AlienVaultOtx
                | IntelSourceId::TheZoo
                | IntelSourceId::MitreAttack
                | IntelSourceId::CveNvd => true,
                IntelSourceId::VirusShare => false,
                IntelSourceId::AnyRun => keys.anyrun_api_key.is_some(),
                IntelSourceId::HybridAnalysis => keys.hybrid_analysis_api_key.is_some(),
                IntelSourceId::JoeSandbox => keys.joesandbox_api_key.is_some(),
                IntelSourceId::HatchingTriage => keys.triage_api_key.is_some(),
                IntelSourceId::Misp => keys.misp_url.is_some() && keys.misp_api_key.is_some(),
            };
            SourceDescriptor {
                id,
                name: id.display_name(),
                category: id.category(),
                configured,
            }
        })
        .collect()
}

/// Loads the built-in Threat Intelligence feed merged with any synced feed in `vault_dir`.
pub fn load_local_feed_for_vault(vault_dir: &Path) -> LocalIntelFeed {
    let synced = vault_dir.join("threat_intel_synced.json");
    if synced.exists() {
        LocalIntelFeed::load_merged(&synced)
    } else {
        LocalIntelFeed::builtin()
    }
}

/// Composite Threat Intelligence provider with optional `redb` 24-hour TTL caching,
/// falling back to a lightweight in-memory cache if another ShieldOS process holds the DB lock.
pub struct CompositeIntelProvider {
    db: Option<Arc<Database>>,
    mem_cache: std::sync::Mutex<std::collections::HashMap<String, (u64, Vec<RepositoryMatch>)>>,
    client: WinHttpClient,
    keys: IntelKeysConfig,
    ttl_secs: u64,
}

impl CompositeIntelProvider {
    pub fn open(vault_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(vault_dir)?;
        let db_path = vault_dir.join("shieldos_intel_cache.redb");
        let db = match Database::create(&db_path) {
            Ok(db) => {
                if let Ok(tx) = db.begin_write() {
                    let _ = tx.open_table(INTEL_CACHE_TABLE);
                    let _ = tx.commit();
                }
                Some(Arc::new(db))
            }
            Err(_) => None,
        };
        Ok(Self {
            db,
            mem_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
            client: WinHttpClient::default(),
            keys: IntelKeysConfig::load(Some(vault_dir)),
            ttl_secs: DEFAULT_TTL_SECS,
        })
    }

    /// Creates a lock-free in-memory cached provider ideal for long-running background services.
    pub fn open_lock_free(vault_dir: &Path) -> Self {
        Self {
            db: None,
            mem_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
            client: WinHttpClient::default(),
            keys: IntelKeysConfig::load(Some(vault_dir)),
            ttl_secs: DEFAULT_TTL_SECS,
        }
    }

    pub fn keys(&self) -> &IntelKeysConfig {
        &self.keys
    }

    pub fn synced_feed_path(vault_dir: &Path) -> PathBuf {
        vault_dir.join("threat_intel_synced.json")
    }

    fn get_cached(&self, key: &str) -> Option<Vec<RepositoryMatch>> {
        let now = unix_now();
        if let Some(ref db) = self.db {
            let rx = db.begin_read().ok()?;
            let table = rx.open_table(INTEL_CACHE_TABLE).ok()?;
            let val = table.get(key).ok()??;
            let cached: CachedLookup = serde_json::from_slice(val.value()).ok()?;
            if now.saturating_sub(cached.fetched_at_unix) <= self.ttl_secs {
                return Some(cached.matches);
            }
            return None;
        }
        let guard = self.mem_cache.lock().ok()?;
        let (ts, matches) = guard.get(key)?;
        if now.saturating_sub(*ts) <= self.ttl_secs {
            Some(matches.clone())
        } else {
            None
        }
    }

    fn put_cached(&self, key: &str, matches: &[RepositoryMatch]) {
        let now = unix_now();
        if let Some(ref db) = self.db {
            let entry = CachedLookup {
                fetched_at_unix: now,
                matches: matches.to_vec(),
            };
            if let Ok(bytes) = serde_json::to_vec(&entry)
                && let Ok(tx) = db.begin_write()
            {
                if let Ok(mut table) = tx.open_table(INTEL_CACHE_TABLE) {
                    let _ = table.insert(key, bytes.as_slice());
                }
                let _ = tx.commit();
            }
            return;
        }
        if let Ok(mut guard) = self.mem_cache.lock() {
            if guard.len() >= 512 {
                guard.clear();
            }
            guard.insert(key.to_string(), (now, matches.to_vec()));
        }
    }
}

impl ThreatIntelProvider for CompositeIntelProvider {
    fn lookup(&self, sha256: &str, extracted_iocs: &[String]) -> Vec<RepositoryMatch> {
        let key = sha256.to_ascii_lowercase();
        if extracted_iocs.is_empty()
            && let Some(cached) = self.get_cached(&key)
        {
            return cached;
        }
        let matches = query_live_sources(&self.client, &self.keys, &key, extracted_iocs);
        if extracted_iocs.is_empty() {
            self.put_cached(&key, &matches);
        }
        matches
    }

    fn lookup_url(&self, url: &str) -> Vec<RepositoryMatch> {
        let cache_key = format!("url:{}", url.trim().to_ascii_lowercase());
        if let Some(cached) = self.get_cached(&cache_key) {
            return cached;
        }
        let matches = query_live_url_sources(&self.client, &self.keys, url);
        self.put_cached(&cache_key, &matches);
        matches
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
