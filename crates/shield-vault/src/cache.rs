use crate::error::Result;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use shield_engine::{IntelAssessment, ReliabilityTier, ScanReport, Verdict};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("scan_cache");

/// Cached verdict for an unchanged file (inspired by Defender's stream context cache).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    pub size_bytes: u64,
    pub mtime_nanos: u64,
    pub sha256: String,
    pub entropy: f64,
    pub engine_version: String,
    pub rules_version: String,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub cached_at_unix: u64,
}

/// Summary statistics for the scan cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStats {
    pub entry_count: u64,
}

/// Persistent O(1) scan cache backed by `redb`.
#[derive(Clone)]
pub struct ScanCache {
    db: Arc<Database>,
}

impl ScanCache {
    pub(crate) fn new(db: Arc<Database>) -> Self {
        Self { db }
    }

    pub(crate) fn ensure_table(&self) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let _ = tx.open_table(CACHE_TABLE)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Looks up a fresh `Clean` cache hit for `path` matching exact `size_bytes`, `mtime_nanos`,
    /// `engine_version`, and `rules_version`.
    pub fn lookup_fresh(
        &self,
        path: &Path,
        size_bytes: u64,
        mtime_nanos: u64,
        engine_version: &str,
        rules_version: &str,
    ) -> Result<Option<ScanReport>> {
        let key = normalize_key(path);
        let rx = self.db.begin_read()?;
        let table = rx.open_table(CACHE_TABLE)?;
        let Some(val) = table.get(key.as_str())? else {
            return Ok(None);
        };
        let entry: CacheEntry = match serde_json::from_slice(val.value()) {
            Ok(e) => e,
            Err(_) => return Ok(None),
        };

        if entry.verdict == Verdict::Clean
            && entry.size_bytes == size_bytes
            && entry.mtime_nanos == mtime_nanos
            && entry.engine_version == engine_version
            && entry.rules_version == rules_version
        {
            return Ok(Some(ScanReport {
                path: path.to_path_buf(),
                size_bytes: entry.size_bytes,
                sha256: entry.sha256,
                entropy: entry.entropy,
                verdict: entry.verdict,
                risk_score: entry.risk_score,
                findings: Vec::new(),
                pe: None,
                intel: IntelAssessment {
                    reliability_score: 75,
                    reliability_tier: Some(ReliabilityTier::LikelySafeLocal),
                    summary: "Verified clean in local redb scan cache.".into(),
                    ..IntelAssessment::default()
                },
                scan_duration_us: 0,
                cached: true,
            }));
        }

        Ok(None)
    }

    /// Records or updates a scan report in the cache.
    pub fn record(&self, report: &ScanReport, mtime_nanos: u64, engine_version: &str, rules_version: &str) -> Result<()> {
        if report.verdict == Verdict::Skipped || report.cached {
            return Ok(());
        }
        let key = normalize_key(&report.path);
        let entry = CacheEntry {
            size_bytes: report.size_bytes,
            mtime_nanos,
            sha256: report.sha256.clone(),
            entropy: report.entropy,
            engine_version: engine_version.to_string(),
            rules_version: rules_version.to_string(),
            verdict: report.verdict,
            risk_score: report.risk_score,
            cached_at_unix: unix_now(),
        };
        let bytes = serde_json::to_vec(&entry)?;
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(CACHE_TABLE)?;
            table.insert(key.as_str(), bytes.as_slice())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Removes a specific path from the cache.
    pub fn invalidate(&self, path: &Path) -> Result<()> {
        let key = normalize_key(path);
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(CACHE_TABLE)?;
            let _ = table.remove(key.as_str())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Clears all cached entries.
    pub fn clear(&self) -> Result<u64> {
        let tx = self.db.begin_write()?;
        let removed = {
            let mut table = tx.open_table(CACHE_TABLE)?;
            let len = table.len()?;
            table.retain(|_, _| false)?;
            len
        };
        tx.commit()?;
        Ok(removed)
    }

    /// Returns the number of cached entries.
    pub fn stats(&self) -> Result<CacheStats> {
        let rx = self.db.begin_read()?;
        let table = rx.open_table(CACHE_TABLE)?;
        Ok(CacheStats {
            entry_count: table.len()?,
        })
    }
}

fn normalize_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        raw.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        raw.into_owned()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use crate::ShieldVault;
    use shield_engine::scanner::modified_nanos;
    use shield_engine::{ENGINE_VERSION, ScanEngine};

    #[test]
    fn caches_clean_file_and_invalidates_on_change() {
        let base = std::env::temp_dir().join("shieldos_cache_test");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let target = base.join("clean.txt");
        std::fs::write(&target, b"hello clean world").unwrap();

        let engine = ScanEngine::with_defaults().unwrap();
        let vault = ShieldVault::open_at(base.join("vault")).unwrap();
        let meta = std::fs::metadata(&target).unwrap();
        let mtime_ns = modified_nanos(&meta);

        let report = engine.scan_file(&target).unwrap();
        vault
            .cache()
            .record(&report, mtime_ns, ENGINE_VERSION, engine.rules_version())
            .unwrap();

        let hit = vault
            .cache()
            .lookup_fresh(
                &target,
                meta.len(),
                mtime_ns,
                ENGINE_VERSION,
                engine.rules_version(),
            )
            .unwrap();
        assert!(hit.is_some());
        assert!(hit.unwrap().cached);

        // Changing expected file size must miss cache
        let miss = vault
            .cache()
            .lookup_fresh(
                &target,
                meta.len() + 1,
                mtime_ns,
                ENGINE_VERSION,
                engine.rules_version(),
            )
            .unwrap();
        assert!(miss.is_none());

        let _ = std::fs::remove_dir_all(&base);
    }
}
