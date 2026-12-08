use thiserror::Error;

/// Errors returned by the ShieldOS scanning engine.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("I/O error accessing '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to parse rule file '{path}': {message}")]
    RuleParse { path: String, message: String },

    #[error("Invalid hex signature in rule '{id}': {message}")]
    InvalidHexPattern { id: String, message: String },

    #[error("Signature automaton compilation failed: {0}")]
    AutomatonBuild(String),
}

pub type Result<T> = std::result::Result<T, EngineError>;
