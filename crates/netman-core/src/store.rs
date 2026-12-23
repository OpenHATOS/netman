use crate::{
    error::{Error, Result},
    paths::create_private_dir,
};
use rusqlite::Connection;
use std::{
    collections::HashSet,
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
pub(crate) use changes::{newer_unbound_create, superseded};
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
    live_writers: Mutex<HashSet<i64>>,
}

fn storage(error: impl std::error::Error + 'static) -> Error {
    let error: &dyn std::error::Error = &error;
    let reason = if let Some(sql) = error.downcast_ref::<rusqlite::Error>() {
        match sql.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DiskFull) => "disk full",
            Some(
                rusqlite::ErrorCode::PermissionDenied
                | rusqlite::ErrorCode::ReadOnly
                | rusqlite::ErrorCode::CannotOpen,
            ) => "permission denied or database inaccessible",
            _ => "database operation failed",
        }
    } else if let Some(io) = error.downcast_ref::<std::io::Error>() {
        match io.kind() {
            ErrorKind::PermissionDenied => "database permission denied",
            ErrorKind::StorageFull => "database disk full",
            _ => "database operation failed",
        }
    } else {
        "database operation failed"
    };
    Error::Storage(reason.into())
}
fn encode<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(storage)
}
fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(storage)
}
fn raw_key(key: &DbKey) -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(String::with_capacity(67));
    raw.push_str("x'");
    for byte in key.0.iter() {
        write!(&mut *raw, "{byte:02x}").map_err(storage)?;
    }
    raw.push('\'');
    Ok(raw)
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
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_owned();
            sidecar.push(suffix);
            match fs::symlink_metadata(&sidecar) {
                Ok(metadata) if metadata.is_file() => {
                    fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600))
                        .map_err(storage)?;
                }
                Ok(_) => {
                    return Err(Error::Storage(
                        "database sidecar is not a regular file".into(),
                    ));
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(storage(error)),
            }
        }
        let raw = raw_key(key)?;
        let mut conn = Connection::open(path).map_err(storage)?;
        conn.pragma_update(None, "key", &*raw)
            .map_err(|_| Error::Storage("cannot set database key".into()))?;
        let _: String = conn
            .pragma_query_value(None, "cipher_version", |r| r.get(0))
            .map_err(|_| Error::Storage("SQLCipher is unavailable".into()))?;
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(|_| Error::Storage("cannot read database with this key".into()))?;
        if version > 2 {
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
        } else if version == 1 {
            tx.execute_batch("ALTER TABLE resources RENAME TO legacy_resources;
                CREATE TABLE resources (
                    controller TEXT NOT NULL, site TEXT NOT NULL, address TEXT NOT NULL,
                    kind TEXT NOT NULL, vendor_id TEXT NOT NULL, netman_id TEXT NOT NULL, settings TEXT,
                    PRIMARY KEY (controller, site, address, kind, vendor_id)
                );
                INSERT INTO resources SELECT controller, site, '', kind, vendor_id, netman_id, settings FROM legacy_resources;
                DROP TABLE legacy_resources;
                PRAGMA user_version = 2;").map_err(storage)?;
        }
        // Install the index on both new databases and existing version-one databases.
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS changes_undo_lookup ON changes (
            controller, outcome, json_extract(record, '$.new.scope.site'),
            json_extract(record, '$.new.undoes')
        )",
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(Self {
            conn: Mutex::new(conn),
            live_writers: Mutex::new(HashSet::new()),
        })
    }

    /// Rotate the encryption key in place.
    /// # Errors
    /// Returns an error if the database cannot be exclusively rekeyed.
    pub fn change_key(&self, new: &DbKey) -> Result<()> {
        let conn = self.lock()?;
        let raw = raw_key(new)?;
        // Leaving WAL mode checkpoints committed pages and removes the old-key WAL.
        let mode: String = conn
            .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
            .map_err(storage)?;
        if mode != "delete" {
            return Err(Error::Storage("cannot leave database WAL mode".into()));
        }
        let result = conn
            .pragma_update(None, "rekey", &*raw)
            .map_err(storage)
            .and_then(|()| {
                // SQLCipher can return success even when its internal rekey transaction fails.
                // Verify the new key using an independent connection before promoting it.
                let path = conn
                    .path()
                    .ok_or_else(|| Error::Storage("database path unavailable".into()))?;
                let check =
                    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                        .map_err(storage)?;
                check.pragma_update(None, "key", &*raw).map_err(storage)?;
                let _: i64 = check
                    .pragma_query_value(None, "user_version", |row| row.get(0))
                    .map_err(storage)?;
                Ok(())
            });
        let journal = conn
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get::<_, String>(0))
            .map_err(storage)
            .and_then(|mode| {
                if mode == "wal" {
                    Ok(())
                } else {
                    Err(Error::Storage("cannot restore database WAL mode".into()))
                }
            });
        result.and(journal)
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| Error::Storage("database lock poisoned".into()))
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
impl Store {
    pub(crate) fn read_only_for_test(&self, enabled: bool) {
        self.lock()
            .unwrap()
            .pragma_update(None, "query_only", enabled)
            .unwrap();
    }
}
