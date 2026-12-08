use thiserror::Error;

#[derive(Debug, Error)]
pub enum IntelError {
    #[error("WinHTTP error ({op}): code {code}")]
    Http { op: &'static str, code: u32 },

    #[error("Invalid URL '{0}'")]
    InvalidUrl(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Database error: {0}")]
    Database(String),
}

pub type Result<T> = std::result::Result<T, IntelError>;
