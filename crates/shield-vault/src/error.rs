use thiserror::Error;

/// Errors returned by the ShieldOS cache and quarantine vault.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Database error: {0}")]
    Database(#[from] redb::DatabaseError),

    #[error("Transaction error: {0}")]
    Transaction(#[from] redb::TransactionError),

    #[error("Table error: {0}")]
    Table(#[from] redb::TableError),

    #[error("Storage error: {0}")]
    Storage(#[from] redb::StorageError),

    #[error("Commit error: {0}")]
    Commit(#[from] redb::CommitError),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("Quarantine entry '{0}' not found")]
    NotFound(String),

    #[error("Restore destination already exists: '{0}' (pass overwrite/force to replace)")]
    DestinationExists(String),

    #[error("Corrupt quarantine container '{0}'")]
    CorruptContainer(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;
