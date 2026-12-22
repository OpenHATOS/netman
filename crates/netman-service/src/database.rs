use crate::vault::Vault;
use netman_core::{
    error::Result,
    store::{DbKey, Store},
};
use std::path::Path;

/// Open the database and complete any pending key change.
/// # Errors
/// Returns an error if opening, rekeying or saving the vault fails.
pub fn open(vault: &mut Vault, path: &Path) -> Result<Store> {
    match Store::open(path, &DbKey::from_bytes(*vault.db_key())) {
        Ok(store) => {
            finish(vault, &store)?;
            Ok(store)
        }
        Err(error) => {
            let Some(next) = vault.next_db_key() else {
                return Err(error);
            };
            let store = Store::open(path, &DbKey::from_bytes(*next))?;
            vault.finish_db_key_change()?;
            finish(vault, &store)?;
            Ok(store)
        }
    }
}

fn finish(vault: &mut Vault, store: &Store) -> Result<()> {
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
    finish(vault, store)?;
    vault.remove_key(serial)?;
    finish(vault, store)
}
