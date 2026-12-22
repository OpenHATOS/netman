use crate::{
    keys::{EnrolledKey, KeyFile, parse_recipient},
    vault::{KeySource, Presence},
};
use age::plugin::{Identity, IdentityPluginV1};
use netman_core::error::{Error, Result};
use std::{
    ffi::CString,
    io::Read,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use yubikey::{Serial, YubiKey};
use zeroize::Zeroizing;

const PLUGIN: &str = "yubikey";

pub struct YubiKeySource;

fn locked() -> Error {
    Error::Locked("YubiKey unavailable or unable to unlock without interaction".into())
}

fn plugin_output(action: &str, serial: u32, slot: u8) -> Result<String> {
    let output = Command::new("age-plugin-yubikey")
        .args([
            action,
            "--serial",
            &serial.to_string(),
            "--slot",
            &slot.to_string(),
        ])
        .env("LC_ALL", "C")
        .output()
        .map_err(|_| locked())?;
    if !output.status.success() {
        return Err(locked());
    }
    String::from_utf8(output.stdout).map_err(|_| locked())
}

fn plugin_value(text: &str) -> Result<String> {
    let mut values = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    match (values.next(), values.next()) {
        (Some(value), None) => Ok(value.to_owned()),
        _ => Err(Error::Config(
            "expected one age identity or recipient in the selected slot".into(),
        )),
    }
}

fn check_policies(metadata: &str, serial: u32) -> Result<()> {
    let never = |policy: &str| {
        let mut values = metadata.lines().filter_map(|line| {
            line.trim()
                .strip_prefix('#')?
                .trim()
                .strip_prefix(policy)
                .map(str::trim)
        });
        values
            .next()
            .is_some_and(|value| value == "Never" || value.starts_with("Never  ("))
            && values.next().is_none()
    };
    if never("PIN policy:") && never("Touch policy:") {
        Ok(())
    } else {
        Err(Error::Config(format!(
            "slot must use PIN and touch policy Never; choose an empty slot with age-plugin-yubikey --generate --serial {serial} --slot <EMPTY SLOT> --type tag --pin-policy never --touch-policy never"
        )))
    }
}

fn parse_identity(text: &str) -> Result<Identity> {
    text.parse::<Identity>()
        .ok()
        .filter(|identity| identity.plugin() == PLUGIN)
        .ok_or_else(|| Error::Config("invalid YubiKey age identity".into()))
}

/// Read the public identity and recipient of an existing retired PIV slot.
/// # Errors
/// Returns an error if the slot cannot be read or requires interaction.
pub fn read_slot(serial: u32, slot: u8, label: &str) -> Result<EnrolledKey> {
    if !(1..=20).contains(&slot) {
        return Err(Error::Config(
            "choose a retired PIV slot from 1 to 20".into(),
        ));
    }
    let metadata = plugin_output("--identity", serial, slot)?;
    check_policies(&metadata, serial)?;
    let identity = plugin_value(&metadata)?;
    parse_identity(&identity)?;
    let recipient = plugin_value(&plugin_output("--list", serial, slot)?)?;
    parse_recipient(&recipient)?;
    Ok(EnrolledKey {
        serial,
        slot,
        label: label.into(),
        identity,
        recipient,
    })
}

// Record any interactive callback and return no input to the plugin.
#[derive(Clone, Default)]
struct RefuseInteraction(Arc<AtomicBool>);

impl age::Callbacks for RefuseInteraction {
    fn display_message(&self, _: &str) {
        self.0.store(true, Ordering::Relaxed);
    }
    fn confirm(&self, _: &str, _: &str, _: Option<&str>) -> Option<bool> {
        self.0.store(true, Ordering::Relaxed);
        None
    }
    fn request_public_string(&self, _: &str) -> Option<String> {
        self.0.store(true, Ordering::Relaxed);
        None
    }
    fn request_passphrase(&self, _: &str) -> Option<secrecy::SecretString> {
        self.0.store(true, Ordering::Relaxed);
        None
    }
}

fn decrypt(key: &EnrolledKey, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let callbacks = RefuseInteraction::default();
    let plugin =
        IdentityPluginV1::new(PLUGIN, &[parse_identity(&key.identity)?], callbacks.clone())
            .map_err(|_| locked())?;
    let decryptor = age::Decryptor::new(ciphertext).map_err(|_| locked())?;
    let mut reader = decryptor
        .decrypt([&plugin as &dyn age::Identity].into_iter())
        .map_err(|_| locked())?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader.read_to_end(&mut plaintext).map_err(|_| locked())?;
    if callbacks.0.load(Ordering::Relaxed) {
        return Err(locked());
    }
    Ok(plaintext)
}

fn slot_matches(stored: &EnrolledKey, current: &EnrolledKey) -> bool {
    stored.serial == current.serial && stored.slot == current.slot
}

impl KeySource for YubiKeySource {
    fn unlock(
        &self,
        keys: &KeyFile,
        ciphertext: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, EnrolledKey, Box<dyn Presence>)> {
        for key in &keys.keys {
            let Ok(mut guard) = KeyGuard::start(key.serial) else {
                continue;
            };
            // Recheck the policies and enrollment before invoking the decryption plugin.
            if !read_slot(key.serial, key.slot, &key.label)
                .is_ok_and(|current| slot_matches(key, &current))
            {
                continue;
            }
            if let Ok(plaintext) = decrypt(key, ciphertext)
                && let Ok(presence) = guard.connect(key.serial)
            {
                return Ok((plaintext, key.clone(), Box::new(presence)));
            }
        }
        let labels = keys
            .keys
            .iter()
            .map(|key| key.label.as_str())
            .collect::<Vec<_>>();
        Err(Error::Locked(format!(
            "cannot unlock with enrolled YubiKeys: {}",
            labels.join(", ")
        )))
    }
}

struct KeyPresence(Option<pcsc::Card>);

impl Presence for KeyPresence {
    fn is_present(&self) -> bool {
        self.0.as_ref().is_some_and(|card| {
            card.status2_owned().is_ok_and(|status| {
                status.status().intersects(
                    pcsc::Status::PRESENT | pcsc::Status::POWERED | pcsc::Status::SPECIFIC,
                )
            })
        })
    }
}

impl Drop for KeyPresence {
    fn drop(&mut self) {
        if let Some(card) = self.0.take() {
            let _ = card.disconnect(pcsc::Disposition::LeaveCard);
        }
    }
}

// Track the reader's insertion counter while the plugin owns the card.
struct KeyGuard {
    context: pcsc::Context,
    reader: pcsc::ReaderState,
}

impl KeyGuard {
    fn start(serial: u32) -> Result<Self> {
        let key = YubiKey::open_by_serial(Serial(serial)).map_err(|_| locked())?;
        let name = CString::new(key.name()).map_err(|_| locked())?;
        let context = pcsc::Context::establish(pcsc::Scope::User).map_err(|_| locked())?;
        let mut reader = pcsc::ReaderState::new(name, pcsc::State::UNAWARE);
        context
            .get_status_change(Duration::ZERO, std::slice::from_mut(&mut reader))
            .map_err(|_| locked())?;
        if !reader.event_state().contains(pcsc::State::PRESENT) {
            return Err(locked());
        }
        reader.sync_current_state();
        key.disconnect(pcsc::Disposition::LeaveCard)
            .map_err(|_| locked())?;
        Ok(Self { context, reader })
    }

    fn connect(&mut self, serial: u32) -> Result<KeyPresence> {
        let key = YubiKey::open_by_serial(Serial(serial)).map_err(|_| locked())?;
        if key.name().as_bytes() != self.reader.name().to_bytes() {
            let _ = key.disconnect(pcsc::Disposition::LeaveCard);
            return Err(locked());
        }
        let card = self
            .context
            .connect(
                self.reader.name(),
                pcsc::ShareMode::Shared,
                pcsc::Protocols::ANY,
            )
            .map_err(|_| locked())?;
        let presence = KeyPresence(Some(card));
        let previous = self.reader.event_count();
        match self
            .context
            .get_status_change(Duration::ZERO, std::slice::from_mut(&mut self.reader))
        {
            Err(pcsc::Error::Timeout) => {}
            Ok(())
                if self.reader.event_count() == previous
                    && self.reader.event_state().contains(pcsc::State::PRESENT) => {}
            _ => return Err(locked()),
        }
        key.disconnect(pcsc::Disposition::LeaveCard)
            .map_err(|_| locked())?;
        if !presence.is_present() {
            return Err(locked());
        }
        Ok(presence)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Vault, VaultPaths};

    #[test]
    fn slot_matches_after_plugin_output_changes() {
        let stored = EnrolledKey {
            serial: 123_456,
            slot: 2,
            label: "test".into(),
            identity: "old identity".into(),
            recipient: "old recipient".into(),
        };
        let mut current = stored.clone();
        current.identity = "new identity".into();
        current.recipient = "new recipient".into();
        assert!(slot_matches(&stored, &current));
        current.slot = 3;
        assert!(!slot_matches(&stored, &current));
        current.slot = 2;
        current.serial = 123_457;
        assert!(!slot_matches(&stored, &current));
    }

    #[test]
    fn slots_needing_pin_or_touch_are_refused() {
        for (pin, touch) in [
            ("Always", "Never"),
            ("Once", "Never"),
            ("Never", "Always"),
            ("Never", "Cached"),
            ("Unknown", "Never"),
        ] {
            let metadata = format!("#   PIN policy: {pin}\n# Touch policy: {touch}\n");
            let error = check_policies(&metadata, 123_456).unwrap_err();
            let message = error.to_string();
            assert!(message.contains("age-plugin-yubikey --generate"));
            assert!(message.contains("--serial 123456"));
            assert!(message.contains("--slot <EMPTY SLOT>"));
            assert!(!message.contains("--slot 2"));
            assert!(!message.contains("--force"));
            assert!(message.contains("empty slot"));
            assert!(message.contains("--type tag"));
            assert!(message.contains("--pin-policy never"));
            assert!(message.contains("--touch-policy never"));
        }
        assert!(check_policies("# PIN policy: Never\n", 123_456).is_err());
        assert!(check_policies("# PIN policy: Never\n# Touch policy: Never\n", 123_456).is_ok());
        assert!(check_policies("#   PIN policy: Never  (A PIN is NOT required to decrypt)\n# Touch policy: Never  (A physical touch is NOT required to decrypt)\n", 123_456).is_ok());
    }

    #[test]
    #[ignore = "requires a controller-provided YubiKey"]
    fn real_yubikey_unlocks_and_reports_presence() {
        let serial = std::env::var("NETMAN_TEST_SERIAL")
            .unwrap()
            .parse()
            .unwrap();
        let slot = std::env::var("NETMAN_TEST_SLOT").unwrap().parse().unwrap();
        let key = read_slot(serial, slot, "test-key").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths {
            keys: dir.path().join("keys.toml"),
            config: dir.path().join("config.toml.age"),
        };
        let config = "[controllers.lab]\nvendor = \"unifi\"\nurl = \"https://example.invalid\"\napi_key_secret = \"lab-key\"\n";
        Vault::create(
            &paths,
            KeyFile {
                keys: vec![key.clone()],
            },
            config,
        )
        .unwrap();
        let vault = Vault::unlock(&paths, &YubiKeySource).unwrap();
        assert_eq!(vault.config_text(), config);
        assert!(vault.unlocked_by() == &key);
        assert!(vault.is_present());
    }
}
