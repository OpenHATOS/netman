use crate::vault::Vault;
use netman_core::{
    error::{Error, Result},
    store::{DbKey, Store},
};
use std::path::Path;

/// Open the database and complete any pending key change.
/// # Errors
/// Returns an error if opening, rekeying or saving the vault fails.
pub fn open(vault: &mut Vault, path: &Path) -> Result<Store> {
    if !path.exists() {
        match vault.database_created() {
            Some(true) => {
                return Err(Error::Storage(format!(
                    "database missing: {}; restore the history from backup",
                    path.display()
                )));
            }
            None => {
                vault.warn_missing_database();
                eprintln!(
                    "Warning: database missing at {}; vault predates database tracking",
                    path.display()
                );
            }
            Some(false) => {}
        }
    }
    let store = match Store::open(path, &DbKey::from_bytes(*vault.db_key())) {
        Ok(store) => {
            finish_pending(vault, &store)?;
            Ok(store)
        }
        Err(error) => {
            let Some(next) = vault.next_db_key() else {
                return Err(error);
            };
            let store = Store::open(path, &DbKey::from_bytes(*next))?;
            vault.finish_db_key_change()?;
            finish_pending(vault, &store)?;
            Ok(store)
        }
    }?;
    vault.stage_interrupted_removal()?;
    finish_pending(vault, &store)?;
    vault.mark_database_created()?;
    finish_pending(vault, &store)?;
    Ok(store)
}

/// Complete pending database key changes after a vault save.
/// # Errors
/// Returns an error if the database rekey or vault save fails; retry to finish.
pub fn finish_pending(vault: &mut Vault, store: &Store) -> Result<()> {
    while let Some(next) = vault.next_db_key() {
        store.change_key(&DbKey::from_bytes(*next))?;
        vault.finish_db_key_change()?;
    }
    Ok(())
}

/// Remove a recipient and rotate the database key.
/// # Errors
/// Returns an error if removal, rekeying or saving the vault fails.
pub fn remove_key(vault: &mut Vault, store: &Store, serial: u32) -> Result<()> {
    vault.begin_key_removal();
    finish_pending(vault, store)?;
    vault.remove_key(serial)?;
    finish_pending(vault, store)
}
