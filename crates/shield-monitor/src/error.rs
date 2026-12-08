use thiserror::Error;

/// Errors returned by the real-time monitor subsystem.
#[derive(Debug, Error)]
pub enum MonitorError {
    #[error("Failed to watch directory '{path}': {message}")]
    WatchInit { path: String, message: String },

    #[error("Win32 event creation failed: {0}")]
    EventInit(String),

    #[error("No valid directories provided to monitor")]
    NoDirectories,

    #[error("Clipboard monitor error: {0}")]
    Clipboard(String),

    #[error("Startup registry error: {0}")]
    Startup(String),
}

pub type Result<T> = std::result::Result<T, MonitorError>;
