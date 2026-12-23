//! JSON-lines messages exchanged with the local service.
use crate::{engine::ChangeOptions, model::Settings, store::Interface};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub struct WireRequest {
    pub version: u32,
    pub controller: Option<String>,
    pub origin: WireOrigin,
    pub body: Body,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireOrigin {
    pub interface: Interface,
    pub client: Option<String>,
    pub actor: Option<String>,
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub enum Body {
    Execute {
        tool: String,
        inputs: Settings,
        options: ChangeOptions,
    },
    Admin(Admin),
}

#[derive(Serialize, Deserialize)]
pub enum Admin {
    Status,
    Stop,
    ConfigShow,
    ConfigSet {
        text: String,
    },
    SecretSet {
        name: String,
        value: String,
    },
    SecretList,
    SecretRemove {
        name: String,
    },
    KeyAdd {
        serial: u32,
        slot: u8,
        label: String,
    },
    KeyList,
    KeyRemove {
        serial: u32,
    },
}

impl fmt::Debug for Admin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Status => "Status",
            Self::Stop => "Stop",
            Self::ConfigShow => "ConfigShow",
            Self::ConfigSet { .. } => "ConfigSet",
            Self::SecretSet { .. } => "SecretSet",
            Self::SecretList => "SecretList",
            Self::SecretRemove { .. } => "SecretRemove",
            Self::KeyAdd { .. } => "KeyAdd",
            Self::KeyList => "KeyList",
            Self::KeyRemove { .. } => "KeyRemove",
        };
        f.debug_struct(name).finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum WireResponse {
    Ok(Value),
    Err {
        code: String,
        exit_code: u8,
        message: String,
        details: Value,
    },
}
