use crate::error::{Result, VaultError};
use chacha20poly1305::aead::common::Generate;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shield_engine::{ScanReport, Verdict};
use std::fs::File;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const QUARANTINE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("quarantine");
const CONTAINER_MAGIC: &[u8; 7] = b"SHLDQ01";
const CHUNK_SIZE: usize = 64 * 1024;

/// Metadata describing a quarantined and encrypted sample.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub threat_summary: String,
    pub quarantined_at_unix: u64,
    pub container_path: PathBuf,
}

/// Encrypted quarantine vault using streaming ChaCha20-Poly1305 chunks.
#[derive(Clone)]
pub struct QuarantineVault {
    db: Arc<Database>,
    root_dir: PathBuf,
}

impl QuarantineVault {
    pub(crate) fn new(db: Arc<Database>, root_dir: PathBuf) -> Self {
        Self { db, root_dir }
    }

    pub(crate) fn ensure_table(&self) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let _ = tx.open_table(QUARANTINE_TABLE)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Moves `report.path` into the encrypted quarantine store and removes the original file.
    pub fn quarantine_file(&self, report: &ScanReport) -> Result<QuarantineEntry> {
        let key = self.load_or_create_key()?;
        let cipher = ChaCha20Poly1305::new(&key);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let short_hash = &report.sha256[..report.sha256.len().min(12)];
        let id = format!("q_{short_hash}_{}", now % 1_000_000_000);

        let container_path = self.root_dir.join("quarantine").join(format!("{id}.qtn"));
        let nonce_prefix = derive_nonce_prefix(&id, &report.sha256);

        {
            let mut src = File::open(&report.path)?;
            let mut dst = File::create(&container_path)?;
            dst.write_all(CONTAINER_MAGIC)?;
            dst.write_all(&nonce_prefix)?;

            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut chunk_idx: u64 = 0;
            loop {
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let nonce = make_chunk_nonce(&nonce_prefix, chunk_idx);
                let ct = cipher
                    .encrypt(&nonce, &buf[..n])
                    .map_err(|e| VaultError::Crypto(e.to_string()))?;
                let len_u32 = u32::try_from(ct.len())
                    .map_err(|_| VaultError::Crypto("chunk size overflow".into()))?;
                dst.write_all(&len_u32.to_le_bytes())?;
                dst.write_all(&ct)?;
                chunk_idx = chunk_idx.saturating_add(1);
            }
            dst.sync_all()?;
        }

        // Only remove original file after encrypted container is safely flushed.
        std::fs::remove_file(&report.path)?;

        let summary = if report.findings.is_empty() {
            report.verdict.label().to_string()
        } else {
            report
                .findings
                .iter()
                .map(|f| f.rule_id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: report.path.clone(),
            sha256: report.sha256.clone(),
            size_bytes: report.size_bytes,
            verdict: report.verdict,
            risk_score: report.risk_score,
            threat_summary: summary,
            quarantined_at_unix: (now / 1_000_000_000) as u64,
            container_path,
        };

        let meta_bytes = serde_json::to_vec(&entry)?;
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(QUARANTINE_TABLE)?;
            table.insert(id.as_str(), meta_bytes.as_slice())?;
        }
        tx.commit()?;

        Ok(entry)
    }

    /// Lists all currently quarantined items, newest first.
    pub fn list_entries(&self) -> Result<Vec<QuarantineEntry>> {
        let rx = self.db.begin_read()?;
        let table = rx.open_table(QUARANTINE_TABLE)?;
        let mut entries = Vec::new();
        for item in table.iter()? {
            let (_, val) = item?;
            if let Ok(entry) = serde_json::from_slice::<QuarantineEntry>(val.value()) {
                entries.push(entry);
            }
        }
        entries.sort_by_key(|a| std::cmp::Reverse(a.quarantined_at_unix));
        Ok(entries)
    }

    /// Decrypts and restores a quarantined entry back to its original path (or fails if present without `overwrite`).
    pub fn restore_file(&self, id: &str, overwrite: bool) -> Result<QuarantineEntry> {
        let entry = self.get_entry(id)?;
        if entry.original_path.exists() && !overwrite {
            return Err(VaultError::DestinationExists(
                entry.original_path.display().to_string(),
            ));
        }
        if let Some(parent) = entry.original_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let key = self.load_or_create_key()?;
        let cipher = ChaCha20Poly1305::new(&key);

        let mut src = File::open(&entry.container_path)?;
        let mut magic = [0u8; 7];
        src.read_exact(&mut magic)?;
        if &magic != CONTAINER_MAGIC {
            return Err(VaultError::CorruptContainer(id.to_string()));
        }
        let mut nonce_prefix = [0u8; 4];
        src.read_exact(&mut nonce_prefix)?;

        let mut dst = File::create(&entry.original_path)?;
        let mut len_buf = [0u8; 4];
        let mut chunk_idx: u64 = 0;

        loop {
            match src.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(VaultError::Io(e)),
            }
            let ct_len = u32::from_le_bytes(len_buf) as usize;
            if ct_len > CHUNK_SIZE + 1024 {
                return Err(VaultError::CorruptContainer(id.to_string()));
            }
            let mut ct = vec![0u8; ct_len];
            src.read_exact(&mut ct)?;

            let nonce = make_chunk_nonce(&nonce_prefix, chunk_idx);
            let pt = cipher
                .decrypt(&nonce, ct.as_slice())
                .map_err(|e| VaultError::Crypto(e.to_string()))?;
            dst.write_all(&pt)?;
            chunk_idx = chunk_idx.saturating_add(1);
        }
        dst.sync_all()?;

        let _ = std::fs::remove_file(&entry.container_path);
        self.remove_metadata(id)?;
        Ok(entry)
    }

    /// Permanently deletes an encrypted quarantine entry from disk and index.
    pub fn purge_entry(&self, id: &str) -> Result<QuarantineEntry> {
        let entry = self.get_entry(id)?;
        if entry.container_path.exists() {
            std::fs::remove_file(&entry.container_path)?;
        }
        self.remove_metadata(id)?;
        Ok(entry)
    }

    fn get_entry(&self, id: &str) -> Result<QuarantineEntry> {
        let rx = self.db.begin_read()?;
        let table = rx.open_table(QUARANTINE_TABLE)?;
        let Some(val) = table.get(id)? else {
            return Err(VaultError::NotFound(id.to_string()));
        };
        Ok(serde_json::from_slice(val.value())?)
    }

    fn remove_metadata(&self, id: &str) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(QUARANTINE_TABLE)?;
            let _ = table.remove(id)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn load_or_create_key(&self) -> Result<Key> {
        let key_path = self.root_dir.join("vault.key");
        if key_path.exists() {
            let bytes = std::fs::read(&key_path)?;
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                return Ok(Key::from(arr));
            }
        }
        let key = Key::generate();
        std::fs::write(&key_path, key.as_slice())?;
        Ok(key)
    }
}

fn derive_nonce_prefix(id: &str, sha256: &str) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(id.as_bytes());
    h.update(sha256.as_bytes());
    let digest = h.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

fn make_chunk_nonce(prefix: &[u8; 4], chunk_idx: u64) -> Nonce {
    let mut raw = [0u8; 12];
    raw[..4].copy_from_slice(prefix);
    raw[4..12].copy_from_slice(&chunk_idx.to_le_bytes());
    Nonce::from(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ShieldVault;
    use shield_engine::rules::{PatternType, Rule, RuleSet};
    use shield_engine::{ScanEngine, ScanOptions, Severity};

    #[test]
    fn quarantines_encrypts_and_restores_file() {
        let base = std::env::temp_dir().join("shieldos_vault_test");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let target = base.join("sample_bad.txt");
        let payload = b"harmless_test_payload_SHIELDOS_QUARANTINE_MARKER_1234";
        std::fs::write(&target, payload).unwrap();

        let ruleset = RuleSet {
            version: "test".into(),
            rules: vec![Rule {
                id: "TEST-QTN-001".into(),
                name: "Synthetic Quarantine Marker".into(),
                category: "test".into(),
                severity: Severity::Critical,
                score: 90,
                pattern_type: PatternType::Ascii,
                pattern: "SHIELDOS_QUARANTINE_MARKER".into(),
                description: "Benign unit test token".into(),
            }],
        };
        let engine = ScanEngine::new(ruleset, ScanOptions::default()).unwrap();
        let report = engine.scan_file(&target).unwrap();
        let vault = ShieldVault::open_at(base.join("vault")).unwrap();
        let entry = vault.quarantine().quarantine_file(&report).unwrap();

        assert!(!target.exists());
        assert!(entry.container_path.exists());
        let encrypted_bytes = std::fs::read(&entry.container_path).unwrap();
        assert!(encrypted_bytes.starts_with(CONTAINER_MAGIC));
        assert!(!encrypted_bytes.windows(8).any(|w| w == b"SHIELDOS"));

        let restored = vault.quarantine().restore_file(&entry.id, false).unwrap();
        assert_eq!(restored.original_path, target);
        assert_eq!(std::fs::read(&target).unwrap(), payload);

        let _ = std::fs::remove_dir_all(&base);
    }
}
