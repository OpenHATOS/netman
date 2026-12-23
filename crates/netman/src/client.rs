use netman_core::{
    error::Error,
    protocol::{Body, MAX_MESSAGE, PROTOCOL_VERSION, WireRequest, WireResponse},
};
use serde_json::Value;
use std::path::Path;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};
use zeroize::Zeroizing;

#[derive(Debug)]
pub struct Failure {
    pub code: String,
    pub exit_code: u8,
    pub message: String,
    pub details: Value,
    pub unavailable: bool,
    pub reported: bool,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self {
            code: error.code().into(),
            exit_code: error.exit_code(),
            message: error.to_string(),
            details: error.details(),
            unavailable: false,
            reported: false,
        }
    }
}

pub type Result<T> = std::result::Result<T, Failure>;

pub async fn call(socket: &Path, req: &WireRequest) -> Result<Value> {
    let mut stream = UnixStream::connect(socket).await.map_err(|error| {
        let mut failure = Failure::from(Error::Storage(
            "cannot reach the service; run netman init or netman status; restart netman.socket if systemd marked it failed".into(),
        ));
        failure.unavailable = matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
        );
        failure
    })?;
    let mut bytes = Zeroizing::new(
        serde_json::to_vec(req).map_err(|_| Error::Usage("invalid request".into()))?,
    );
    if bytes.len() > MAX_MESSAGE {
        return Err(Error::Usage("request exceeds 4 MiB".into()).into());
    }
    bytes.push(b'\n');
    let change = matches!(&req.body, Body::Execute { tool, options, .. }
        if !options.dry_run && netman_core::catalog::find(tool).is_some_and(|op| op.class == netman_core::catalog::OpClass::Config));
    let uncertain = |error: Error| {
        if !change {
            return Failure::from(error);
        }
        let advice = match req.origin.interface {
            netman_core::store::Interface::Cli => {
                "Do not repeat the change. Check netman changes list."
            }
            netman_core::store::Interface::Mcp => "Do not repeat the change. Check changes_list.",
        };
        Failure {
            code: "outcome_unknown".into(),
            exit_code: 5,
            message: format!("Change outcome unknown. {advice}"),
            details: serde_json::json!({"advice": advice}),
            unavailable: false,
            reported: false,
        }
    };
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| uncertain(transport(e)))?;
    let mut response = Vec::new();
    let mut reader =
        BufReader::new(stream).take(u64::try_from(MAX_MESSAGE + 2).expect("message limit"));
    reader
        .read_until(b'\n', &mut response)
        .await
        .map_err(|e| uncertain(transport(e)))?;
    if response.len() > MAX_MESSAGE + usize::from(response.ends_with(b"\n")) {
        return Err(uncertain(Error::Usage("response exceeds 4 MiB".into())));
    }
    if !response.ends_with(b"\n") {
        return Err(uncertain(Error::Storage(
            "invalid service response; restart the service".into(),
        )));
    }
    let value: Value = serde_json::from_slice(&response).map_err(|_| uncertain(incompatible()))?;
    if let Some(version) = value.get("version")
        && version.as_u64() != Some(u64::from(PROTOCOL_VERSION))
    {
        return Err(uncertain(incompatible()));
    }
    match serde_json::from_value(value).map_err(|_| uncertain(incompatible()))? {
        WireResponse::Ok(value) => Ok(value),
        WireResponse::Err { code, message, .. }
            if change && code == "usage" && message == "response exceeds 4 MiB" =>
        {
            Err(uncertain(Error::Usage(message)))
        }
        WireResponse::Err {
            code,
            exit_code,
            message,
            details,
        } => Err(Failure {
            code,
            exit_code,
            message,
            details,
            unavailable: false,
            reported: false,
        }),
    }
}

fn incompatible() -> Error {
    Error::Storage("incompatible response; restart the service".into())
}

#[allow(clippy::needless_pass_by_value)] // Used as map_err callback.
fn transport(_: std::io::Error) -> Error {
    Error::Storage("connection to service failed; run netman status".into())
}
