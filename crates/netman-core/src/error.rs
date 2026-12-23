use serde_json::{Value, json};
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
    origin: MessageOrigin,
}

#[derive(Debug)]
enum MessageOrigin {
    Controller,
    Netman,
    Mixed { prefix: String },
}

impl VendorError {
    /// Controller text is the safe default when its provenance is unspecified.
    #[must_use]
    pub fn new(delivery: Delivery, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            delivery,
            origin: MessageOrigin::Controller,
        }
    }

    /// Construct an error from text generated entirely by netman.
    #[must_use]
    pub fn netman(delivery: Delivery, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            delivery,
            origin: MessageOrigin::Netman,
        }
    }

    /// Preserve the locally generated context when appending controller text.
    pub fn append_controller_text(&mut self, text: &str) {
        if matches!(self.origin, MessageOrigin::Netman) {
            self.origin = MessageOrigin::Mixed {
                prefix: self.message.clone(),
            };
        }
        self.message.push_str(": ");
        self.message.push_str(text);
    }

    pub(crate) fn withhold_controller_text(&mut self) {
        self.message = match &self.origin {
            MessageOrigin::Netman => return,
            MessageOrigin::Mixed { prefix } => format!("{prefix}: controller message withheld"),
            MessageOrigin::Controller => self
                .message
                .strip_prefix("HTTP ")
                .and_then(|message| message.get(..3))
                .filter(|status| status.bytes().all(|byte| byte.is_ascii_digit()))
                .map_or_else(
                    || "controller message withheld".into(),
                    |status| format!("HTTP {status}: controller message withheld"),
                ),
        };
        self.origin = MessageOrigin::Netman;
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Config(String),
    #[error("{0}")]
    ConfigRejected(String),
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
    OutcomeUnknown {
        change_id: String,
        warnings: Vec<String>,
    },
    #[error("change was sent but its result could not be stored: {change_id}")]
    ResultNotStored { change_id: String },
    #[error("Earlier change {change_id}: its outcome is not known yet.")]
    Unsettled { change_id: String },
    #[error("{reason}")]
    Protected { reason: String },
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
    pub fn details(&self) -> Value {
        match self {
            Self::ConfigRejected(_) => json!({"config_rejected":true}),
            Self::Ambiguous { matches, .. } => {
                json!({"matches":matches.iter().map(|(id,name)| json!({"id":id,"name":name})).collect::<Vec<_>>()})
            }
            Self::Conflict { fields } => json!({"fields":fields}),
            Self::OutcomeUnknown {
                change_id,
                warnings,
            } if !warnings.is_empty() => json!({"change_id":change_id,"warnings":warnings}),
            Self::OutcomeUnknown { change_id, .. }
            | Self::ResultNotStored { change_id }
            | Self::Unsettled { change_id } => {
                json!({"change_id":change_id})
            }
            Self::Refused { reasons } => json!({"reasons":reasons}),
            Self::Protected { reason } => json!({"reason":reason}),
            Self::Unsupported { vendor, operation } => {
                json!({"vendor":vendor,"operation":operation})
            }
            Self::LockTimeout { controller } => json!({"controller":controller}),
            _ => Value::Null,
        }
    }

    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) | Self::Ambiguous { .. } => 2,
            Self::Conflict { .. } => 4,
            Self::OutcomeUnknown { .. } | Self::ResultNotStored { .. } | Self::Unsettled { .. } => {
                5
            }
            Self::Refused { .. } | Self::Protected { .. } => 6,
            Self::Locked(_) => 7,
            _ => 1,
        }
    }
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Usage(_) => "usage",
            Self::Config(_) | Self::ConfigRejected(_) => "config",
            Self::NotFound(_) => "not_found",
            Self::Ambiguous { .. } => "ambiguous",
            Self::Unsupported { .. } => "unsupported",
            Self::Vendor(_) => "vendor",
            Self::Conflict { .. } => "conflict",
            Self::OutcomeUnknown { .. } | Self::ResultNotStored { .. } => "outcome_unknown",
            Self::Refused { .. } => "refused",
            Self::Unsettled { .. } => "unsettled",
            Self::Protected { .. } => "protected",
            Self::LockTimeout { .. } => "lock_timeout",
            Self::Storage(_) => "storage",
            Self::Locked(_) => "locked",
        }
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn codes_and_exit_codes() {
        for (error, code, exit) in [
            (Error::Usage(String::new()), "usage", 2),
            (Error::Config(String::new()), "config", 1),
            (Error::ConfigRejected(String::new()), "config", 1),
            (Error::NotFound(String::new()), "not_found", 1),
            (
                Error::Ambiguous {
                    name: String::new(),
                    matches: vec![],
                },
                "ambiguous",
                2,
            ),
            (
                Error::Unsupported {
                    vendor: String::new(),
                    operation: String::new(),
                },
                "unsupported",
                1,
            ),
            (
                Error::Vendor(VendorError::new(Delivery::NotSent, String::new())),
                "vendor",
                1,
            ),
            (Error::Conflict { fields: vec![] }, "conflict", 4),
            (
                Error::OutcomeUnknown {
                    change_id: String::new(),
                    warnings: vec![],
                },
                "outcome_unknown",
                5,
            ),
            (Error::Refused { reasons: vec![] }, "refused", 6),
            (
                Error::Unsettled {
                    change_id: String::new(),
                },
                "unsettled",
                5,
            ),
            (
                Error::Protected {
                    reason: String::new(),
                },
                "protected",
                6,
            ),
            (
                Error::LockTimeout {
                    controller: String::new(),
                },
                "lock_timeout",
                1,
            ),
            (Error::Storage(String::new()), "storage", 1),
            (Error::Locked(String::new()), "locked", 7),
        ] {
            assert_eq!(error.code(), code);
            assert_eq!(error.exit_code(), exit);
        }
    }

    #[test]
    fn structured_details() {
        for (error, details) in [
            (
                Error::Ambiguous {
                    name: "alias".into(),
                    matches: vec![("id-1".into(), "name-1".into())],
                },
                json!({"matches":[{"id":"id-1","name":"name-1"}]}),
            ),
            (
                Error::Conflict {
                    fields: vec!["field".into()],
                },
                json!({"fields":["field"]}),
            ),
            (
                Error::OutcomeUnknown {
                    change_id: "c1".into(),
                    warnings: vec![],
                },
                json!({"change_id":"c1"}),
            ),
            (
                Error::Unsettled {
                    change_id: "c1".into(),
                },
                json!({"change_id":"c1"}),
            ),
            (
                Error::Protected {
                    reason: "reason".into(),
                },
                json!({"reason":"reason"}),
            ),
            (
                Error::Refused {
                    reasons: vec!["reason".into()],
                },
                json!({"reasons":["reason"]}),
            ),
            (
                Error::Unsupported {
                    vendor: "vendor".into(),
                    operation: "operation".into(),
                },
                json!({"vendor":"vendor","operation":"operation"}),
            ),
            (
                Error::LockTimeout {
                    controller: "lab".into(),
                },
                json!({"controller":"lab"}),
            ),
            (Error::Usage("usage".into()), json!(null)),
            (Error::Config("config".into()), json!(null)),
            (
                Error::ConfigRejected("config".into()),
                json!({"config_rejected":true}),
            ),
            (Error::NotFound("missing".into()), json!(null)),
            (Error::Storage("storage".into()), json!(null)),
            (Error::Locked("locked".into()), json!(null)),
            (
                Error::Vendor(VendorError::new(Delivery::NotSent, "vendor")),
                json!(null),
            ),
        ] {
            assert_eq!(error.details(), details);
        }
    }
}
