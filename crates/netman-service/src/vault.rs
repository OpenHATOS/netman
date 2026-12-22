use crate::keys::{EnrolledKey, KeyFile, parent, parse_recipient, stage, storage, sync_parent};
use netman_core::{
    config::Config,
    error::{Error, Result},
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub trait KeySource: Send + Sync {
    /// Decrypt using an enrolled identity and return its presence handle.
    /// # Errors
    /// Returns an error if no enrolled identity can decrypt.
    #[allow(clippy::type_complexity)] // The public interface returns plaintext, enrollment and presence.
    fn unlock(
        &self,
        keys: &KeyFile,
        ciphertext: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, EnrolledKey, Box<dyn Presence>)>;
}

pub trait Presence: Send + Sync {
    fn is_present(&self) -> bool;
}

#[derive(Clone)]
pub struct VaultPaths {
    pub keys: PathBuf,
    pub config: PathBuf,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plaintext {
    version: u32,
    config: Zeroizing<String>,
    database_key: Zeroizing<String>,
    secrets: BTreeMap<String, Zeroizing<String>>,
    enrolled_keys: Vec<EnrolledKey>,
}

pub struct Vault {
    paths: VaultPaths,
    keys: KeyFile,
    ignored_keys: Vec<EnrolledKey>,
    plaintext: Plaintext,
    config: Config,
    database_key: Zeroizing<[u8; 32]>,
    unlocked_by: EnrolledKey,
    presence: Box<dyn Presence>,
}

fn ignored_keys(keys: &KeyFile, plaintext: &Plaintext) -> Vec<EnrolledKey> {
    keys.keys
        .iter()
        .filter(|key| !plaintext.enrolled_keys.contains(key))
        .cloned()
        .collect()
}

fn valid_name(name: &str) -> Result<()> {
    if (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        Ok(())
    } else {
        Err(Error::Config(
            "secret names must contain 1-64 lowercase ASCII letters, digits or hyphens".into(),
        ))
    }
}

fn parse_config(text: &str) -> Result<Config> {
    let config = Config::parse(text)?;
    for controller in config.controllers.values() {
        valid_name(&controller.api_key_secret)?;
    }
    if let Some(telemetry) = &config.telemetry {
        valid_name(&telemetry.auth_header_secret)?;
    }
    Ok(config)
}

fn stage_config(path: &Path, keys: &KeyFile, plaintext: &Plaintext) -> Result<NamedTempFile> {
    keys.validate()?;
    let recipients = keys
        .keys
        .iter()
        .map(|key| parse_recipient(&key.recipient))
        .collect::<Result<Vec<_>>>()?;
    let encryptor = age::Encryptor::with_recipients(recipients.iter().map(AsRef::as_ref))
        .map_err(|_| Error::Storage("cannot encrypt vault".into()))?;
    let text = Zeroizing::new(
        toml::to_string(plaintext).map_err(|_| Error::Storage("cannot serialize vault".into()))?,
    );
    let mut ciphertext = Vec::new();
    let mut writer = encryptor.wrap_output(&mut ciphertext).map_err(storage)?;
    writer.write_all(text.as_bytes()).map_err(storage)?;
    writer.finish().map_err(storage)?;
    stage(path, &ciphertext)
}

fn prepare_parent(path: &Path) -> Result<()> {
    let directory = parent(path)?;
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.is_dir() => return Ok(()),
        Ok(_) => return Err(Error::Storage("vault parent is not a directory".into())),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(storage(error)),
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(storage)?;
    if !fs::symlink_metadata(directory).map_err(storage)?.is_dir() {
        return Err(Error::Storage("vault parent is not a directory".into()));
    }
    Ok(())
}

fn create_file(file: NamedTempFile, path: &Path) -> Result<fs::File> {
    file.persist_noclobber(path)
        .map_err(|error| storage(error.error))
}

// Only roll back a destination that still names the file we installed.
fn remove_created(path: &Path, file: &fs::File) -> Result<()> {
    let created = file.metadata().map_err(storage)?;
    match fs::symlink_metadata(path) {
        Ok(current) if current.dev() == created.dev() && current.ino() == created.ino() => {
            fs::remove_file(path).map_err(storage)?;
            sync_parent(path)
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(storage(error)),
    }
}

fn create_files(
    paths: &VaultPaths,
    key_file: NamedTempFile,
    config_file: NamedTempFile,
) -> Result<()> {
    let installed_keys = create_file(key_file, &paths.keys)?;
    let result = sync_parent(&paths.keys).and_then(|()| {
        let installed_config = create_file(config_file, &paths.config)?;
        if let Err(error) = sync_parent(&paths.config) {
            remove_created(&paths.config, &installed_config)?;
            return Err(error);
        }
        Ok(())
    });
    if result.is_err() {
        remove_created(&paths.keys, &installed_keys)?;
    }
    result
}

impl Vault {
    /// Initialize a vault with a newly generated database key.
    /// # Errors
    /// Returns an error for invalid configuration, enrollment or existing files.
    pub fn create(paths: &VaultPaths, keys: KeyFile, config_text: &str) -> Result<()> {
        parse_config(config_text)?;
        keys.validate()?;
        if paths.keys.try_exists().map_err(storage)?
            || paths.config.try_exists().map_err(storage)?
            || paths.keys == paths.config
        {
            return Err(Error::Config("vault files already exist or overlap".into()));
        }
        let mut database_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(database_key.as_mut())
            .map_err(|_| Error::Storage("cannot generate database key".into()))?;
        let plaintext = Plaintext {
            version: 1,
            config: Zeroizing::new(config_text.into()),
            database_key: Zeroizing::new(hex::encode(database_key.as_slice())),
            secrets: BTreeMap::new(),
            enrolled_keys: keys.keys.clone(),
        };
        for path in [&paths.keys, &paths.config] {
            prepare_parent(path)?;
        }
        let config_file = stage_config(&paths.config, &keys, &plaintext)?;
        let key_file = keys.stage(&paths.keys)?;
        drop(keys);
        create_files(paths, key_file, config_file)
    }

    /// Unlock an existing vault using an enrolled identity.
    /// # Errors
    /// Returns an error if files are invalid or no enrolled key can unlock them.
    pub fn unlock(paths: &VaultPaths, source: &dyn KeySource) -> Result<Self> {
        let keys = KeyFile::load(&paths.keys)?;
        let ciphertext = fs::read(&paths.config).map_err(storage)?;
        let (bytes, unlocked_by, presence) = source.unlock(&keys, &ciphertext)?;
        if !keys.keys.contains(&unlocked_by) || !presence.is_present() {
            return Err(Error::Locked("enrolled key is unavailable".into()));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Error::Config("invalid vault plaintext".into()))?;
        let plaintext: Plaintext =
            toml::from_str(text).map_err(|_| Error::Config("invalid vault plaintext".into()))?;
        if plaintext.version != 1 {
            return Err(Error::Config("unsupported vault version".into()));
        }
        let config = parse_config(&plaintext.config)?;
        let ignored_keys = ignored_keys(&keys, &plaintext);
        for name in plaintext.secrets.keys() {
            valid_name(name)?;
        }
        let mut database_key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(plaintext.database_key.as_bytes(), database_key.as_mut())
            .map_err(|_| Error::Config("invalid database key".into()))?;
        Ok(Self {
            paths: paths.clone(),
            keys,
            ignored_keys,
            plaintext,
            config,
            database_key,
            unlocked_by,
            presence,
        })
    }

    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }
    #[must_use]
    pub fn config_text(&self) -> &str {
        &self.plaintext.config
    }
    #[must_use]
    pub fn db_key(&self) -> Zeroizing<[u8; 32]> {
        self.database_key.clone()
    }

    /// Fetch a named secret.
    /// # Errors
    /// Returns an error if the name is invalid or the secret is missing.
    pub fn secret(&self, name: &str) -> Result<SecretString> {
        valid_name(name)?;
        self.plaintext
            .secrets
            .get(name)
            .map(|value| SecretString::from(value.as_str()))
            .ok_or_else(|| {
                Error::Config(format!(
                    "missing secret {name}; use netman secret set {name}"
                ))
            })
    }

    #[must_use]
    pub fn secret_names(&self) -> Vec<String> {
        self.plaintext.secrets.keys().cloned().collect()
    }

    #[must_use]
    pub fn ignored_keys(&self) -> &[EnrolledKey] {
        &self.ignored_keys
    }

    fn refresh_keys(&mut self) -> Result<()> {
        self.keys = KeyFile::load(&self.paths.keys)?;
        self.ignored_keys = ignored_keys(&self.keys, &self.plaintext);
        Ok(())
    }

    fn recipients(&self, keys: &KeyFile, added: Option<&EnrolledKey>) -> Result<KeyFile> {
        let eligible = KeyFile {
            keys: keys
                .keys
                .iter()
                .filter(|key| self.plaintext.enrolled_keys.contains(key) || added == Some(*key))
                .cloned()
                .collect(),
        };
        eligible.validate()?;
        if keys.keys.contains(&self.unlocked_by) && !eligible.keys.contains(&self.unlocked_by) {
            return Err(Error::Storage(
                "cannot save vault without the unlocking key".into(),
            ));
        }
        Ok(eligible)
    }

    fn save(&mut self, mut plaintext: Plaintext) -> Result<()> {
        self.refresh_keys()?;
        let recipients = self.recipients(&self.keys, None)?;
        plaintext.enrolled_keys.clone_from(&recipients.keys);
        let file = stage_config(&self.paths.config, &recipients, &plaintext)?;
        self.install_plaintext(file, plaintext)
    }

    fn install_plaintext(&mut self, file: NamedTempFile, plaintext: Plaintext) -> Result<()> {
        file.persist(&self.paths.config)
            .map_err(|error| storage(error.error))?;
        self.plaintext = plaintext;
        self.ignored_keys = ignored_keys(&self.keys, &self.plaintext);
        sync_parent(&self.paths.config)
    }

    /// Parse and save edited configuration.
    /// # Errors
    /// Returns an error if parsing or saving fails.
    pub fn set_config_text(&mut self, text: &str) -> Result<()> {
        let config = parse_config(text)?;
        let mut plaintext = self.plaintext.clone();
        plaintext.config = Zeroizing::new(text.into());
        let result = self.save(plaintext);
        if self.plaintext.config.as_str() == text {
            self.config = config;
        }
        result
    }

    /// Save a secret.
    /// # Errors
    /// Returns an error for an invalid name or failed save.
    pub fn set_secret(&mut self, name: &str, value: SecretString) -> Result<()> {
        valid_name(name)?;
        let mut plaintext = self.plaintext.clone();
        plaintext
            .secrets
            .insert(name.into(), Zeroizing::new(value.expose_secret().into()));
        drop(value);
        self.save(plaintext)
    }

    /// Remove a secret.
    /// # Errors
    /// Returns an error for a missing secret or failed save.
    pub fn remove_secret(&mut self, name: &str) -> Result<()> {
        self.secret(name)?;
        let mut plaintext = self.plaintext.clone();
        plaintext.secrets.remove(name);
        self.save(plaintext)
    }

    /// Add a recipient while retaining existing recipients.
    /// # Errors
    /// Returns an error for invalid enrollment or failed save.
    pub fn add_key(&mut self, key: EnrolledKey) -> Result<()> {
        self.refresh_keys()?;
        let mut keys = self.keys.clone();
        // An explicitly enrolled key can already be in the untrusted public list.
        let added = key.clone();
        if !keys.keys.contains(&key) || self.plaintext.enrolled_keys.contains(&key) {
            keys.keys.push(key);
        }
        self.change_keys(keys, Some(&added))
    }

    /// Remove a recipient while retaining at least one other key.
    /// # Errors
    /// Returns an error for unknown or final keys, or failed save.
    pub fn remove_key(&mut self, serial: u32) -> Result<()> {
        self.refresh_keys()?;
        let mut keys = self.keys.clone();
        keys.keys.retain(|key| key.serial != serial);
        if keys.keys.len() == self.keys.keys.len() {
            return Err(Error::Config("unknown key serial".into()));
        }
        self.change_keys(keys, None)
    }

    fn change_keys(&mut self, keys: KeyFile, added: Option<&EnrolledKey>) -> Result<()> {
        let recipients = self.recipients(&keys, added)?;
        let mut plaintext = self.plaintext.clone();
        plaintext.enrolled_keys.clone_from(&recipients.keys);
        let config_file = stage_config(&self.paths.config, &recipients, &plaintext)?;
        let key_file = keys.stage(&self.paths.keys)?;
        // Keep at least one common recipient through either intermediate on-disk state.
        if added.is_some() {
            self.install_plaintext(config_file, plaintext)?;
            self.install_keys(key_file, keys)
        } else {
            self.install_keys(key_file, keys)?;
            self.install_plaintext(config_file, plaintext)
        }
    }

    fn install_keys(&mut self, file: NamedTempFile, keys: KeyFile) -> Result<()> {
        // The rename changes the authoritative recipients immediately, even if
        // the directory sync or subsequent ciphertext rename fails.
        file.persist(&self.paths.keys)
            .map_err(|error| storage(error.error))?;
        self.keys = keys;
        self.ignored_keys = ignored_keys(&self.keys, &self.plaintext);
        sync_parent(&self.paths.keys)
    }

    #[must_use]
    pub fn is_present(&self) -> bool {
        self.presence.is_present()
    }
    #[must_use]
    pub fn unlocked_by(&self) -> &EnrolledKey {
        &self.unlocked_by
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use age::x25519::Identity;
    use secrecy::ExposeSecret;
    use std::{io::Read, os::unix::fs::PermissionsExt};

    const CONFIG: &str = "[controllers.lab]\nvendor = \"unifi\"\nurl = \"https://example.invalid\"\napi_key_secret = \"lab-key\"\n";
    const SECRET: &str = "invented-test-secret";
    struct Present;
    impl Presence for Present {
        fn is_present(&self) -> bool {
            true
        }
    }
    struct Software(Identity);
    impl KeySource for Software {
        fn unlock(
            &self,
            keys: &KeyFile,
            ciphertext: &[u8],
        ) -> Result<(Zeroizing<Vec<u8>>, EnrolledKey, Box<dyn Presence>)> {
            let key = keys
                .keys
                .iter()
                .find(|key| key.recipient == self.0.to_public().to_string())
                .ok_or_else(|| Error::Locked("no enrolled identity".into()))?;
            let decryptor = age::Decryptor::new(ciphertext)
                .map_err(|_| Error::Locked("invalid ciphertext".into()))?;
            let mut reader = decryptor
                .decrypt([&self.0 as &dyn age::Identity].into_iter())
                .map_err(|_| Error::Locked("cannot decrypt".into()))?;
            let mut plaintext = Zeroizing::new(Vec::new());
            reader
                .read_to_end(&mut plaintext)
                .map_err(|_| Error::Locked("cannot read".into()))?;
            Ok((plaintext, key.clone(), Box::new(Present)))
        }
    }
    #[allow(deprecated)] // The software test identities must use X25519.
    fn key(serial: u32) -> (Software, EnrolledKey) {
        let identity = Identity::generate();
        let entry = EnrolledKey {
            serial,
            slot: 1,
            label: format!("test-{serial}"),
            identity: format!("test-identity-{serial}"),
            recipient: identity.to_public().to_string(),
        };
        (Software(identity), entry)
    }
    fn setup() -> (tempfile::TempDir, VaultPaths, Software, EnrolledKey) {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths {
            keys: dir.path().join("keys.toml"),
            config: dir.path().join("config.toml.age"),
        };
        let (source, entry) = key(1);
        Vault::create(
            &paths,
            KeyFile {
                keys: vec![entry.clone()],
            },
            CONFIG,
        )
        .unwrap();
        (dir, paths, source, entry)
    }
    #[test]
    fn create_preserves_existing_parent_and_creates_private_parent() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        let missing = dir.path().join("missing");
        let paths = VaultPaths {
            keys: existing.join("keys.toml"),
            config: missing.join("config.toml.age"),
        };
        let (_, entry) = key(1);
        Vault::create(
            &paths,
            KeyFile {
                keys: vec![entry.clone()],
            },
            CONFIG,
        )
        .unwrap();
        assert_eq!(
            existing.metadata().unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            missing.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&existing, &link).unwrap();
        let file = dir.path().join("file");
        fs::write(&file, b"fixture").unwrap();
        for parent in [link, file] {
            let paths = VaultPaths {
                keys: parent.join("other-keys.toml"),
                config: missing.join("other-config.toml.age"),
            };
            assert!(
                Vault::create(
                    &paths,
                    KeyFile {
                        keys: vec![entry.clone()]
                    },
                    CONFIG
                )
                .is_err()
            );
        }
    }

    #[test]
    fn failed_ciphertext_rename_cannot_restore_removed_recipient() {
        let (_dir, paths, source, first) = setup();
        let (other, second) = key(2);
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        vault.add_key(second.clone()).unwrap();

        let old = fs::read(&paths.config).unwrap();
        fs::remove_file(&paths.config).unwrap();
        fs::create_dir(&paths.config).unwrap();
        assert!(vault.remove_key(first.serial).is_err());
        fs::remove_dir(&paths.config).unwrap();
        fs::write(&paths.config, old).unwrap();

        assert!(KeyFile::load(&paths.keys).unwrap().keys == vec![second]);
        vault.set_secret("lab-key", SECRET.into()).unwrap();
        let ciphertext = fs::read(&paths.config).unwrap();
        assert!(
            source
                .unlock(&KeyFile { keys: vec![first] }, &ciphertext)
                .is_err()
        );
        assert_eq!(
            Vault::unlock(&paths, &other)
                .unwrap()
                .secret("lab-key")
                .unwrap()
                .expose_secret(),
            SECRET
        );
    }

    #[test]
    fn failed_create_removes_own_files_and_preserves_existing_files() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths {
            keys: dir.path().join("keys.toml"),
            config: dir.path().join("config.toml.age"),
        };
        let (_, entry) = key(1);
        let keys = KeyFile { keys: vec![entry] };
        // A dangling symlink passes try_exists but blocks a no-clobber rename.
        let target = dir.path().join("missing-target");
        std::os::unix::fs::symlink(&target, &paths.config).unwrap();
        assert!(Vault::create(&paths, keys.clone(), CONFIG).is_err());
        assert!(!paths.keys.exists());
        assert_eq!(fs::read_link(&paths.config).unwrap(), target);
        fs::remove_file(&paths.config).unwrap();

        fs::write(&paths.keys, b"existing enrollment").unwrap();
        assert!(Vault::create(&paths, keys, CONFIG).is_err());
        assert_eq!(fs::read(&paths.keys).unwrap(), b"existing enrollment");
        assert!(!paths.config.exists());
    }

    #[test]
    fn round_trips_config_secrets_and_database_key() {
        let (_dir, paths, source, _) = setup();
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        assert!(vault.is_present());
        let db = vault.db_key();
        vault.set_secret("lab-key", SECRET.into()).unwrap();
        let edited = format!("{CONFIG}\n# changed");
        vault.set_config_text(&edited).unwrap();
        drop(vault);
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        assert_eq!(vault.config_text(), edited);
        assert_eq!(vault.config().controllers["lab"].api_key_secret, "lab-key");
        assert_eq!(vault.secret("lab-key").unwrap().expose_secret(), SECRET);
        assert_eq!(vault.secret_names(), ["lab-key"]);
        assert_eq!(*vault.db_key(), *db);
        vault.remove_secret("lab-key").unwrap();
        assert_eq!(
            Vault::unlock(&paths, &source).unwrap().secret_names(),
            Vec::<String>::new()
        );
    }
    #[test]
    fn ciphertext_hides_everything() {
        let (_dir, paths, source, _) = setup();
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        vault.set_secret("lab-key", SECRET.into()).unwrap();
        let bytes = std::fs::read(&paths.config).unwrap();
        let db = vault.db_key();
        let hex = hex::encode(*db);
        for hidden in [
            CONFIG.as_bytes(),
            SECRET.as_bytes(),
            db.as_slice(),
            hex.as_bytes(),
            b"example.invalid",
        ] {
            assert!(!bytes.windows(hidden.len()).any(|window| window == hidden));
        }
    }
    #[test]
    fn either_enrolled_key_unlocks() {
        let (_dir, paths, source, first) = setup();
        let (other, second) = key(2);
        Vault::unlock(&paths, &source)
            .unwrap()
            .add_key(second.clone())
            .unwrap();
        for (source, entry) in [(&source, first), (&other, second)] {
            assert!(Vault::unlock(&paths, source).unwrap().unlocked_by() == &entry);
        }
    }
    #[test]
    fn an_unenrolled_key_does_not_unlock() {
        let (_dir, paths, _, _) = setup();
        let (other, _) = key(2);
        assert!(matches!(
            Vault::unlock(&paths, &other),
            Err(Error::Locked(_))
        ));
    }
    #[test]
    fn adding_a_key_keeps_secrets_and_database_key() {
        let (_dir, paths, source, _) = setup();
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        vault.set_secret("lab-key", SECRET.into()).unwrap();
        let db = vault.db_key();
        let (other, entry) = key(2);
        vault.add_key(entry).unwrap();
        let vault = Vault::unlock(&paths, &other).unwrap();
        assert_eq!(*vault.db_key(), *db);
        assert_eq!(vault.secret("lab-key").unwrap().expose_secret(), SECRET);
    }
    #[test]
    fn removed_key_cannot_open_the_new_file() {
        let (_dir, paths, source, first) = setup();
        let (other, entry) = key(2);
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        vault.add_key(entry).unwrap();
        vault.remove_key(first.serial).unwrap();
        assert!(Vault::unlock(&paths, &other).is_ok());
        assert!(matches!(
            Vault::unlock(&paths, &source),
            Err(Error::Locked(_))
        ));
        let ciphertext = std::fs::read(&paths.config).unwrap();
        assert!(
            source
                .unlock(&KeyFile { keys: vec![first] }, &ciphertext)
                .is_err()
        );
    }
    #[test]
    fn last_key_cannot_be_removed() {
        let (_dir, paths, source, entry) = setup();
        assert!(
            Vault::unlock(&paths, &source)
                .unwrap()
                .remove_key(entry.serial)
                .is_err()
        );
        assert!(Vault::unlock(&paths, &source).is_ok());
    }
    #[test]
    fn failed_save_keeps_the_old_vault() {
        let (dir, paths, source, _) = setup();
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        vault.set_secret("lab-key", SECRET.into()).unwrap();
        let old = std::fs::read(&paths.config).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = vault.set_secret("lab-key", "replacement".into());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err());
        assert_eq!(vault.secret("lab-key").unwrap().expose_secret(), SECRET);
        assert_eq!(std::fs::read(&paths.config).unwrap(), old);
        assert_eq!(
            Vault::unlock(&paths, &source)
                .unwrap()
                .secret("lab-key")
                .unwrap()
                .expose_secret(),
            SECRET
        );
    }
    #[test]
    fn unsealed_recipients_are_not_added_by_secret_saves() {
        for swap in [false, true] {
            let (_dir, paths, source, first) = setup();
            let (other, second) = key(2);
            let mut vault = Vault::unlock(&paths, &source).unwrap();
            vault.add_key(second.clone()).unwrap();
            let (attacker, mut injected) = key(3);
            let mut keys = vec![first, second.clone()];
            if swap {
                injected.serial = second.serial;
                keys.pop();
            }
            keys.push(injected.clone());
            let tampered = KeyFile { keys };
            tampered.save(&paths.keys).unwrap();
            let mut vault = Vault::unlock(&paths, &source).unwrap();
            assert!(vault.ignored_keys() == [injected]);
            vault.set_secret("lab-key", SECRET.into()).unwrap();
            let ciphertext = fs::read(&paths.config).unwrap();
            assert!(attacker.unlock(&tampered, &ciphertext).is_err());
            assert_eq!(
                Vault::unlock(&paths, &source)
                    .unwrap()
                    .secret("lab-key")
                    .unwrap()
                    .expose_secret(),
                SECRET
            );
            if swap {
                assert!(
                    other
                        .unlock(&KeyFile { keys: vec![second] }, &ciphertext)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn saves_refuse_to_drop_the_unlocking_key_or_all_recipients() {
        let (_dir, paths, source, mut first) = setup();
        let (_, second) = key(2);
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        vault.add_key(second.clone()).unwrap();
        first.label = "tampered label".into();
        KeyFile {
            keys: vec![first.clone(), second],
        }
        .save(&paths.keys)
        .unwrap();
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        assert!(vault.ignored_keys() == [first.clone()]);
        let ciphertext = fs::read(&paths.config).unwrap();
        assert!(vault.set_secret("lab-key", SECRET.into()).is_err());
        assert_eq!(fs::read(&paths.config).unwrap(), ciphertext);
        KeyFile { keys: vec![first] }.save(&paths.keys).unwrap();
        assert!(vault.set_secret("lab-key", SECRET.into()).is_err());
        assert_eq!(fs::read(&paths.config).unwrap(), ciphertext);
    }

    #[test]
    fn interrupted_key_change_still_unlocks() {
        let (_dir, paths, source, first) = setup();
        let (other, second) = key(2);
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        KeyFile {
            keys: vec![first.clone(), second.clone()],
        }
        .save(&paths.keys)
        .unwrap();
        assert!(Vault::unlock(&paths, &source).is_ok());
        assert!(matches!(
            Vault::unlock(&paths, &other),
            Err(Error::Locked(_))
        ));
        vault.add_key(second.clone()).unwrap();
        KeyFile { keys: vec![first] }.save(&paths.keys).unwrap();
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        vault.set_secret("lab-key", SECRET.into()).unwrap();
        let ciphertext = fs::read(&paths.config).unwrap();
        assert!(
            other
                .unlock(&KeyFile { keys: vec![second] }, &ciphertext)
                .is_err()
        );
    }
    #[test]
    fn invalid_config_text_is_refused() {
        let (_dir, paths, source, _) = setup();
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        let error = vault
            .set_config_text("[controllers]\nlab = \"invented-invalid-text\"")
            .unwrap_err()
            .to_string();
        assert!(error.contains("line 2"));
        assert!(!error.contains("invented-invalid-text"));
        assert_eq!(vault.config_text(), CONFIG);
    }
    #[test]
    fn config_naming_a_missing_secret_is_a_clear_error() {
        let (_dir, paths, source, _) = setup();
        let vault = Vault::unlock(&paths, &source).unwrap();
        let error = vault
            .secret(&vault.config().controllers["lab"].api_key_secret)
            .unwrap_err()
            .to_string();
        assert!(error.contains("lab-key") && error.contains("netman secret set"));
    }
    #[test]
    fn secret_names_are_limited() {
        let (_dir, paths, source, _) = setup();
        let mut vault = Vault::unlock(&paths, &source).unwrap();
        for name in ["", "UPPER", "foo_bar", "a b", "é", &"a".repeat(65)] {
            assert!(vault.set_secret(name, SECRET.into()).is_err());
        }
        for name in ["a", "0-9", &"a".repeat(64)] {
            vault.set_secret(name, SECRET.into()).unwrap();
        }
        assert_eq!(vault.secret_names().len(), 3);
    }
}
