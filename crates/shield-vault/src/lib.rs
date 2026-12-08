//! ShieldOS Vault: ACID scan-result cache and ChaCha20-Poly1305 encrypted quarantine store.

pub mod baseline;
pub mod cache;
pub mod error;
pub mod quarantine;

pub use baseline::{BaselineEntry, BaselineStore};
pub use cache::{CacheEntry, CacheStats, ScanCache};
pub use error::{Result, VaultError};
pub use quarantine::{QuarantineEntry, QuarantineVault};

use redb::Database;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Unified vault handle owning the embedded `redb` database, scan cache, and encrypted quarantine.
#[derive(Clone)]
pub struct ShieldVault {
    root_dir: PathBuf,
    db: Arc<Database>,
}

impl ShieldVault {
    /// Opens or creates the vault at the default per-user location (`%LOCALAPPDATA%\ShieldOS\vault`).
    pub fn open_default() -> Result<Self> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        Self::open_at(base.join("ShieldOS").join("vault"))
    }

    /// Opens or creates the vault at an explicit directory.
    pub fn open_at(root_dir: impl AsRef<Path>) -> Result<Self> {
        let root_dir = root_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&root_dir)?;
        std::fs::create_dir_all(root_dir.join("quarantine"))?;

        let db_path = root_dir.join("shieldos_vault.redb");
        let db = Database::create(&db_path)?;
        let vault = Self {
            root_dir,
            db: Arc::new(db),
        };
        vault.cache().ensure_table()?;
        vault.quarantine().ensure_table()?;
        vault.baseline().ensure_table()?;
        Ok(vault)
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn cache(&self) -> ScanCache {
        ScanCache::new(Arc::clone(&self.db))
    }

    pub fn quarantine(&self) -> QuarantineVault {
        QuarantineVault::new(Arc::clone(&self.db), self.root_dir.clone())
    }

    pub fn baseline(&self) -> BaselineStore {
        BaselineStore::new(Arc::clone(&self.db))
    }
}
