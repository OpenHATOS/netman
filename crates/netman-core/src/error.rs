use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    NotSent,
    Rejected,
    Unknown,
}

#[derive(Debug, Error)]
#[error("{message}")]
pub struct VendorError {
    pub message: String,
    pub delivery: Delivery,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Config(String),
    #[error("{0}")]
    NotFound(String),
    #[error("ambiguous name {name}: {matches:?}")]
    Ambiguous {
        name: String,
        matches: Vec<(String, String)>,
    },
    #[error("{vendor} does not support {operation}")]
    Unsupported { vendor: String, operation: String },
    #[error("{0}")]
    Vendor(VendorError),
    #[error("conflicting fields: {fields:?}")]
    Conflict { fields: Vec<String> },
    #[error("outcome unknown: {change_id}")]
    OutcomeUnknown { change_id: String },
    #[error("refused: {reasons:?}")]
    Refused { reasons: Vec<String> },
    #[error("lock timeout: {controller}")]
    LockTimeout { controller: String },
    #[error("{0}")]
    Storage(String),
    #[error("{0}")]
    Locked(String),
}
impl Error {
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) | Self::Ambiguous { .. } => 2,
            Self::Conflict { .. } => 4,
            Self::OutcomeUnknown { .. } => 5,
            Self::Refused { .. } => 6,
            Self::Locked(_) => 7,
            _ => 1,
        }
    }
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Usage(_) => "usage",
            Self::Config(_) => "config",
            Self::NotFound(_) => "not_found",
            Self::Ambiguous { .. } => "ambiguous",
            Self::Unsupported { .. } => "unsupported",
            Self::Vendor(_) => "vendor",
            Self::Conflict { .. } => "conflict",
            Self::OutcomeUnknown { .. } => "outcome_unknown",
            Self::Refused { .. } => "refused",
            Self::LockTimeout { .. } => "lock_timeout",
            Self::Storage(_) => "storage",
            Self::Locked(_) => "locked",
        }
    }
}
pub type Result<T> = std::result::Result<T, Error>;
