use crate::{
    error::{Error, Result},
    paths::create_private_dir,
};
use rusqlite::Connection;
use std::{
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Mutex, MutexGuard},
};
use zeroize::Zeroizing;

mod changes;
mod expected;
pub use changes::{
    Action, Change, ChangeFilter, Finish, Interface, NewChange, Origin, Outcome, Scope, format_id,
    parse_id,
};
pub use expected::Expected;

pub struct DbKey(Zeroizing<[u8; 32]>);
impl DbKey {
    /// Generate a random database key.
    /// # Errors
    /// Returns an error if randomness is unavailable.
    pub fn generate() -> Result<Self> {
        let mut key = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *key)
            .map_err(|_| Error::Storage("cannot generate database key".into()))?;
        Ok(Self(key))
    }
    #[must_use]
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(Zeroizing::new(b))
    }
}
pub struct Store {
    conn: Mutex<Connection>,
}

fn storage(_: impl std::error::Error) -> Error {
    Error::Storage("database operation failed".into())
}
fn encode<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(storage)
}
fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(storage)
}
impl Store {
    /// Open or initialize an encrypted database.
    /// # Errors
    /// Returns an error for invalid keys, unsupported schema versions or storage failures.
    pub fn open(path: &Path, key: &DbKey) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            match fs::symlink_metadata(parent) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => return Err(Error::Storage("database parent is not a directory".into())),
                Err(error) if error.kind() == ErrorKind::NotFound => create_private_dir(parent)?,
                Err(error) => return Err(storage(error)),
            }
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() => {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(storage)?;
            }
            Ok(_) => return Err(Error::Storage("database path is not a regular file".into())),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(path)
                    .map_err(storage)?;
            }
            Err(error) => return Err(storage(error)),
        }
        let mut raw = Zeroizing::new(String::with_capacity(67));
        raw.push_str("x'");
        for byte in key.0.iter() {
            write!(&mut *raw, "{byte:02x}").map_err(storage)?;
        }
        raw.push('\'');
        let mut conn = Connection::open(path).map_err(storage)?;
        conn.pragma_update(None, "key", &*raw)
            .map_err(|_| Error::Storage("cannot set database key".into()))?;
        let _: String = conn
            .pragma_query_value(None, "cipher_version", |r| r.get(0))
            .map_err(|_| Error::Storage("SQLCipher is unavailable".into()))?;
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(|_| Error::Storage("cannot read database with this key".into()))?;
        if version > 1 {
            return Err(Error::Storage(
                "database requires a newer version of netman".into(),
            ));
        }
        conn.pragma_update(None, "temp_store", "MEMORY")
            .map_err(storage)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(storage)?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let version: i64 = tx
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(storage)?;
        if version == 0 {
            tx.execute_batch(include_str!("store/schema.sql"))
                .map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| Error::Storage("database lock poisoned".into()))
    }
}

#[cfg(test)]
mod tests;
