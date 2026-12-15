use std::io;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("invalid capture input: {0}")]
    InvalidInput(String),
    #[error("capture command failed: {command}: {stderr}")]
    Command { command: String, stderr: String },
    #[error("capture resource limit exceeded: {0}")]
    ResourceLimit(String),
    #[error("capture cancelled: {0}")]
    Cancelled(String),
    #[error("capture XML could not be parsed: {0}")]
    Xml(String),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
