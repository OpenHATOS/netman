use netman_core::{
    error::Error,
    protocol::{MAX_MESSAGE, PROTOCOL_VERSION, WireRequest, WireResponse},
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
            "cannot reach the service; run netman init or netman status".into(),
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
    stream.write_all(&bytes).await.map_err(transport)?;
    let mut response = Vec::new();
    let mut reader =
        BufReader::new(stream).take(u64::try_from(MAX_MESSAGE + 2).expect("message limit"));
    reader
        .read_until(b'\n', &mut response)
        .await
        .map_err(transport)?;
    if response.len() > MAX_MESSAGE + usize::from(response.ends_with(b"\n")) {
        return Err(Error::Usage("response exceeds 4 MiB".into()).into());
    }
    if !response.ends_with(b"\n") {
        return Err(Error::Storage("invalid service response; restart the service".into()).into());
    }
    let value: Value = serde_json::from_slice(&response).map_err(|_| incompatible())?;
    if let Some(version) = value.get("version")
        && version.as_u64() != Some(u64::from(PROTOCOL_VERSION))
    {
        return Err(incompatible().into());
    }
    match serde_json::from_value(value).map_err(|_| incompatible())? {
        WireResponse::Ok(value) => Ok(value),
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
