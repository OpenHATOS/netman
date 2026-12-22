use netman_core::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, io::Write, path::Path};
use tempfile::NamedTempFile;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrolledKey {
    pub serial: u32,
    pub slot: u8,
    pub label: String,
    pub identity: String,
    pub recipient: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    pub keys: Vec<EnrolledKey>,
}

impl KeyFile {
    /// Load and validate enrollment metadata.
    /// # Errors
    /// Returns an error for unreadable or invalid metadata.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(storage)?;
        let keys: Self =
            toml::from_str(&text).map_err(|_| Error::Config("invalid key file".into()))?;
        keys.validate()?;
        Ok(keys)
    }

    /// Save enrollment metadata atomically.
    /// # Errors
    /// Returns an error for invalid metadata or a failed write.
    pub fn save(&self, path: &Path) -> Result<()> {
        persist(self.stage(path)?, path)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.keys.is_empty() {
            return Err(Error::Config(
                "at least one enrolled key is required".into(),
            ));
        }
        let mut serials = BTreeSet::new();
        for key in &self.keys {
            if !serials.insert(key.serial) {
                return Err(Error::Config("duplicate enrolled key serial".into()));
            }
            parse_recipient(&key.recipient)?;
        }
        Ok(())
    }

    pub(crate) fn stage(&self, path: &Path) -> Result<NamedTempFile> {
        self.validate()?;
        let text =
            toml::to_string(self).map_err(|_| Error::Config("cannot serialize key file".into()))?;
        stage(path, text.as_bytes())
    }
}

#[allow(deprecated)] // Classic X25519 test keys and P-256-only YubiKey recipients are supported.
pub(crate) fn parse_recipient(text: &str) -> Result<Box<dyn age::Recipient>> {
    if text.starts_with("age1tag1") {
        return text
            .parse::<age::tag::Recipient>()
            .map(|recipient| Box::new(recipient) as Box<dyn age::Recipient>)
            .map_err(|_| Error::Config("invalid age recipient".into()));
    }
    if text.starts_with("age1tagpq1") {
        return text
            .parse::<age::tagpq::Recipient>()
            .map(|recipient| Box::new(recipient) as Box<dyn age::Recipient>)
            .map_err(|_| Error::Config("invalid age recipient".into()));
    }
    if let Ok(recipient) = text.parse::<age::plugin::Recipient>()
        && recipient.plugin() == "yubikey"
    {
        return age::plugin::RecipientPluginV1::new("yubikey", &[recipient], &[], age::NoCallbacks)
            .map(|recipient| Box::new(recipient) as Box<dyn age::Recipient>)
            .map_err(|_| Error::Config("YubiKey age plugin unavailable".into()));
    }
    text.parse::<age::x25519::Recipient>()
        .map(|recipient| Box::new(recipient) as Box<dyn age::Recipient>)
        .map_err(|_| Error::Config("invalid age recipient".into()))
}

#[allow(clippy::needless_pass_by_value)] // Used directly with Result::map_err.
pub(crate) fn storage(error: std::io::Error) -> Error {
    Error::Storage(error.to_string())
}

pub(crate) fn parent(path: &Path) -> Result<&Path> {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| Error::Config("vault path needs a parent directory".into()))
}

pub(crate) fn stage(path: &Path, bytes: &[u8]) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new_in(parent(path)?).map_err(storage)?;
    file.write_all(bytes).map_err(storage)?;
    file.as_file().sync_all().map_err(storage)?;
    if fs::read(file.path()).map_err(storage)? != bytes {
        return Err(Error::Storage("vault file verification failed".into()));
    }
    Ok(file)
}

pub(crate) fn persist(file: NamedTempFile, path: &Path) -> Result<()> {
    file.persist(path).map_err(|error| storage(error.error))?;
    sync_parent(path)
}

pub(crate) fn sync_parent(path: &Path) -> Result<()> {
    fs::File::open(parent(path)?)
        .and_then(|file| file.sync_all())
        .map_err(storage)
}
