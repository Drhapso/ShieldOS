use crate::error::Result;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use shield_engine::{Finding, Severity};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const BASELINE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("behavior_baseline");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub process_name: String,
    pub exe_path: String,
    pub seen_count: u64,
    pub signed: bool,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
}

/// Adaptive behavioral baseline backed by `redb`, tracking normal host execution paths.
#[derive(Clone)]
pub struct BaselineStore {
    db: Arc<Database>,
}

impl BaselineStore {
    pub(crate) fn new(db: Arc<Database>) -> Self {
        Self { db }
    }

    pub(crate) fn ensure_table(&self) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let _ = tx.open_table(BASELINE_TABLE)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn entry_count(&self) -> Result<u64> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(BASELINE_TABLE)?;
        Ok(table.len()?)
    }

    /// Evaluates whether a running process or service deviates from Windows path norms
    /// or from this host's learned `redb` execution baseline.
    pub fn assess_anomaly(&self, proc_name: &str, exe_path: &Path, signed: bool) -> Option<Finding> {
        let name_low = proc_name.trim().to_ascii_lowercase();
        let path_str = exe_path.to_string_lossy().to_ascii_lowercase();
        if name_low.is_empty() || path_str.is_empty() {
            return None;
        }

        // 1. Canonical Windows OS binary name masquerading outside Windows directories (MITRE T1036.003)
        let core_os_names = [
            "svchost.exe",
            "lsass.exe",
            "csrss.exe",
            "services.exe",
            "winlogon.exe",
            "wininit.exe",
            "smss.exe",
            "explorer.exe",
            "taskhostw.exe",
            "spoolsv.exe",
            "conhost.exe",
            "dllhost.exe",
            "ctfmon.exe",
        ];
        if core_os_names.contains(&name_low.as_str()) {
            let in_windows_root = path_str.contains("\\windows\\system32\\")
                || path_str.contains("\\windows\\syswow64\\")
                || path_str.contains("\\windows\\winsxs\\")
                || path_str.ends_with("\\windows\\explorer.exe");
            if !in_windows_root {
                return Some(Finding {
                    rule_id: "AI-BEHAVIOR-ANOM-001".into(),
                    category: "behavioral-masquerading".into(),
                    severity: Severity::High,
                    score: 65,
                    description: format!(
                        "Core Windows executable name '{proc_name}' running outside protected OS directories."
                    ),
                    evidence: exe_path.display().to_string(),
                });
            }
        }

        // 2. Adaptive deviation once this endpoint has built an initial behavioral baseline (>= 20 entries)
        let tx = self.db.begin_read().ok()?;
        let table = tx.open_table(BASELINE_TABLE).ok()?;
        let total = table.len().unwrap_or(0);
        if total < 20 {
            return None;
        }

        let key = baseline_key(&name_low, &path_str);
        if table.get(key.as_str()).ok().flatten().is_some() {
            return None;
        }

        // Unseen (name, path): flag when unsigned and launched from volatile user staging paths,
        // or when the same process name normally lives in signed system/program directories.
        let is_volatile = path_str.contains("\\appdata\\local\\temp\\")
            || path_str.contains("\\users\\public\\")
            || path_str.contains("\\downloads\\");

        let mut known_paths_for_name = 0usize;
        for row in table.iter().ok()?.flatten() {
            if let Ok(entry) = serde_json::from_slice::<BaselineEntry>(row.1.value())
                && entry.process_name == name_low
            {
                known_paths_for_name += 1;
            }
        }

        if !signed && is_volatile && known_paths_for_name > 0 {
            return Some(Finding {
                rule_id: "AI-BEHAVIOR-ANOM-002".into(),
                category: "behavioral-anomaly".into(),
                severity: Severity::High,
                score: 45,
                description: format!(
                    "Adaptive host baseline anomaly: '{proc_name}' deviated to an unseen unsigned volatile path."
                ),
                evidence: format!(
                    "unseen_path={}, prior_baseline_paths={known_paths_for_name}",
                    exe_path.display()
                ),
            });
        }

        None
    }

    /// Records a batch of observed `(process_name, exe_path, signed)` entries in one ACID transaction.
    pub fn record_batch(&self, observations: &[(&str, &Path, bool)]) -> Result<()> {
        if observations.is_empty() {
            return Ok(());
        }
        let now = now_unix();
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(BASELINE_TABLE)?;
            let mut dedup: HashSet<String> = HashSet::new();
            for &(name, path, signed) in observations {
                let name_low = name.trim().to_ascii_lowercase();
                let path_low = path.to_string_lossy().to_ascii_lowercase();
                if name_low.is_empty() || path_low.is_empty() {
                    continue;
                }
                let key = baseline_key(&name_low, &path_low);
                if !dedup.insert(key.clone()) {
                    continue;
                }
                let updated = if let Some(prev) = table.get(key.as_str())? {
                    let mut entry: BaselineEntry = serde_json::from_slice(prev.value())?;
                    entry.seen_count += 1;
                    entry.signed = entry.signed || signed;
                    entry.last_seen_unix = now;
                    entry
                } else {
                    BaselineEntry {
                        process_name: name_low,
                        exe_path: path_low,
                        seen_count: 1,
                        signed,
                        first_seen_unix: now,
                        last_seen_unix: now,
                    }
                };
                let bytes = serde_json::to_vec(&updated)?;
                table.insert(key.as_str(), bytes.as_slice())?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

fn baseline_key(name_low: &str, path_low: &str) -> String {
    format!("{name_low}|{path_low}")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ShieldVault;
    use std::path::PathBuf;

    #[test]
    fn detects_windows_binary_masquerading_and_learns_baseline() {
        let dir = std::env::temp_dir().join(format!("shieldos_baseline_{}", now_unix()));
        let vault = ShieldVault::open_at(&dir).unwrap();
        let store = vault.baseline();

        // Legitimate OS path is accepted
        assert!(
            store
                .assess_anomaly("svchost.exe", Path::new(r"C:\Windows\System32\svchost.exe"), true)
                .is_none()
        );

        // Masqueraded svchost outside Windows directory is immediately flagged
        let masq = store
            .assess_anomaly(
                "svchost.exe",
                Path::new(r"C:\Users\Alice\AppData\Local\Temp\svchost.exe"),
                false,
            )
            .expect("should flag masquerading");
        assert_eq!(masq.rule_id, "AI-BEHAVIOR-ANOM-001");

        // Build >= 20 baseline entries including a known app path
        let mut owned: Vec<(String, PathBuf)> = (0..20)
            .map(|i| {
                (
                    format!("app{i}.exe"),
                    PathBuf::from(format!(r"C:\Program Files\App{i}\app{i}.exe")),
                )
            })
            .collect();
        owned.push(("helper.exe".into(), PathBuf::from(r"C:\Program Files\Helper\helper.exe")));
        let obs: Vec<(&str, &Path, bool)> = owned
            .iter()
            .map(|(n, p)| (n.as_str(), p.as_path(), true))
            .collect();
        store.record_batch(&obs).unwrap();

        let dev = store
            .assess_anomaly(
                "helper.exe",
                Path::new(r"C:\Users\Alice\AppData\Local\Temp\helper.exe"),
                false,
            )
            .expect("should flag unseen volatile deviation");
        assert_eq!(dev.rule_id, "AI-BEHAVIOR-ANOM-002");

        drop(vault);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
