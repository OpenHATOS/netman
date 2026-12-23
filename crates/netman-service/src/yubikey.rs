use crate::{
    keys::{EnrolledKey, KeyFile, parse_recipient},
    vault::{KeySource, Presence},
};
use age::plugin::{Identity, IdentityPluginV1, ResolveError};
use netman_core::error::{Error, Result};
use std::{
    ffi::CString,
    io::Seek,
    io::{ErrorKind, Read},
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use yubikey::{Serial, YubiKey};
use zeroize::Zeroizing;

const PLUGIN: &str = "yubikey";
const PLUGIN_PROGRAM: &str = "age-plugin-yubikey";
pub(crate) const MISSING_PLUGIN: &str = "age-plugin-yubikey not found in PATH";

pub struct YubiKeySource;

fn locked() -> Error {
    Error::Locked("YubiKey unavailable or unable to unlock without interaction".into())
}

const PLUGIN_LIMIT: Duration = Duration::from_secs(20);

fn plugin_output(program: &Path, action: &str, serial: u32, slot: u8) -> Result<String> {
    plugin_output_with_timeout(program, action, serial, slot, PLUGIN_LIMIT)
}

fn plugin_output_with_timeout(
    program: &Path,
    action: &str,
    serial: u32,
    slot: u8,
    limit: Duration,
) -> Result<String> {
    // Anonymous files avoid a pipe deadlock if the child fills stdout or
    // stderr before exiting, and are removed when their handles close.
    let mut stdout = tempfile::tempfile().map_err(crate::keys::storage)?;
    let mut stderr = tempfile::tempfile().map_err(crate::keys::storage)?;
    let mut child = Command::new(program)
        .args([
            action,
            "--serial",
            &serial.to_string(),
            "--slot",
            &slot.to_string(),
        ])
        .env("LC_ALL", "C")
        .stdout(stdout.try_clone().map_err(crate::keys::storage)?)
        .stderr(stderr.try_clone().map_err(crate::keys::storage)?)
        .spawn()
        .map_err(|error| {
            if error.kind() == ErrorKind::NotFound {
                Error::Config(MISSING_PLUGIN.into())
            } else {
                Error::Locked(format!("cannot start age-plugin-yubikey: {}", error.kind()))
            }
        })?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < limit => std::thread::sleep(
                Duration::from_millis(10).min(limit.saturating_sub(start.elapsed())),
            ),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Locked("age-plugin-yubikey did not answer".into()));
            }
        }
    };
    let mut bytes = Vec::new();
    let output = if status.success() {
        &mut stdout
    } else {
        &mut stderr
    };
    output.rewind().map_err(crate::keys::storage)?;
    output
        .read_to_end(&mut bytes)
        .map_err(crate::keys::storage)?;
    if !status.success() {
        return Err(plugin_failure(&bytes));
    }
    String::from_utf8(bytes).map_err(|_| locked())
}

fn plugin_failure(stderr: &[u8]) -> Error {
    let stderr = String::from_utf8_lossy(stderr);
    let line: String = stderr
        .trim()
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|ch| !ch.is_control())
        .collect();
    let upper = line.to_ascii_uppercase();
    // Never echo age identities, recipients or PEM key material.
    if line.trim().is_empty()
        || upper.contains("AGE-PLUGIN-YUBIKEY-")
        || upper.contains("AGE-SECRET-KEY-")
        || upper.contains("AGE1")
        || upper.contains("PRIVATE KEY")
    {
        return Error::Locked("age-plugin-yubikey failed (stderr omitted)".into());
    }
    Error::Locked(line.trim().chars().take(200).collect())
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
    let metadata = plugin_output(Path::new(PLUGIN_PROGRAM), "--identity", serial, slot)?;
    check_policies(&metadata, serial)?;
    let identity = plugin_value(&metadata)?;
    parse_identity(&identity)?;
    let recipient = plugin_value(&plugin_output(
        Path::new(PLUGIN_PROGRAM),
        "--list",
        serial,
        slot,
    )?)?;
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
    fn display_message(&self, message: &str) {
        // age 0.13.0 SlowPluginGuard emits this English fallback message.
        // Fluent may surround the binary name with directional isolation marks.
        if !matches!(
            message,
            "Waiting for age-plugin-yubikey..."
                | "Waiting for \u{2068}age-plugin-yubikey\u{2069}..."
        ) {
            self.0.store(true, Ordering::Relaxed);
        }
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
            .map_err(|error| match error {
                ResolveError::MissingPlugin { .. } => Error::Config(MISSING_PLUGIN.into()),
                _ => locked(),
            })?;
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
        let mut missing_plugin = false;
        for key in &keys.keys {
            let Ok(guard) = KeyGuard::start(key.serial) else {
                continue;
            };
            // Recheck the policies and enrollment before invoking the decryption plugin.
            match read_slot(key.serial, key.slot, &key.label) {
                Ok(current) if slot_matches(key, &current) => {}
                Err(Error::Config(message)) if message == MISSING_PLUGIN => {
                    missing_plugin = true;
                    continue;
                }
                _ => continue,
            }
            match decrypt(key, ciphertext) {
                Ok(plaintext) => {
                    if let Ok(presence) = guard.connect(key.serial) {
                        return Ok((plaintext, key.clone(), Box::new(presence)));
                    }
                }
                Err(Error::Config(message)) if message == MISSING_PLUGIN => {
                    missing_plugin = true;
                }
                Err(_) => {}
            }
        }
        if missing_plugin {
            return Err(Error::Config(MISSING_PLUGIN.into()));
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

struct KeyPresence {
    card: Option<pcsc::Card>,
    context: pcsc::Context,
    reader: Mutex<pcsc::ReaderState>,
    event_count: u32,
}

fn card_present(
    handle: std::result::Result<pcsc::Status, pcsc::Error>,
    reader: std::result::Result<(pcsc::State, u32), pcsc::Error>,
    event_count: u32,
) -> bool {
    let handle_present = match handle {
        Ok(status) => status
            .intersects(pcsc::Status::PRESENT | pcsc::Status::POWERED | pcsc::Status::SPECIFIC),
        Err(pcsc::Error::ResetCard | pcsc::Error::UnpoweredCard) => true,
        Err(_) => false,
    };
    let reader_present = match reader {
        Ok((state, count)) => state.contains(pcsc::State::PRESENT) && count == event_count,
        Err(pcsc::Error::Timeout) => true,
        Err(_) => false,
    };
    handle_present && reader_present
}

impl Presence for KeyPresence {
    fn is_present(&self) -> bool {
        let Some(card) = &self.card else {
            return false;
        };
        let Ok(mut reader) = self.reader.lock() else {
            return false;
        };
        let handle = card.status2_owned().map(|status| status.status());
        let state = self
            .context
            .get_status_change(Duration::ZERO, std::slice::from_mut(&mut *reader))
            .map(|()| (reader.event_state(), reader.event_count()));
        let present = card_present(handle, state, self.event_count);
        if present && state.is_ok() {
            reader.sync_current_state();
        }
        present
    }
}

impl Drop for KeyPresence {
    fn drop(&mut self) {
        if let Some(card) = self.card.take()
            && let Err((card, _)) = card.disconnect(pcsc::Disposition::LeaveCard)
        {
            // Dropping the returned handle would reset the card.
            std::mem::forget(card);
        }
    }
}

// Own the handle immediately so early returns also leave the card untouched.
struct LeaveCard(Option<YubiKey>);

impl LeaveCard {
    fn open(serial: u32) -> Result<Self> {
        YubiKey::open_by_serial(Serial(serial))
            .map(|key| Self(Some(key)))
            .map_err(|_| locked())
    }

    fn name(&self) -> &str {
        self.0.as_ref().expect("connected YubiKey").name()
    }

    fn disconnect(&mut self) -> Result<()> {
        if let Some(key) = self.0.take()
            && let Err((key, _)) = key.disconnect(pcsc::Disposition::LeaveCard)
        {
            // Retain ownership for a final LeaveCard attempt in Drop.
            self.0 = Some(key);
            return Err(locked());
        }
        Ok(())
    }
}

impl Drop for LeaveCard {
    fn drop(&mut self) {
        if self.disconnect().is_err()
            && let Some(key) = self.0.take()
        {
            // A failed disconnect returns the handle. Dropping it would reset
            // the card, so abandon it when LeaveCard is no longer possible.
            std::mem::forget(key);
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
        let mut key = LeaveCard::open(serial)?;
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
        key.disconnect()?;
        Ok(Self { context, reader })
    }

    fn connect(self, serial: u32) -> Result<KeyPresence> {
        let mut key = LeaveCard::open(serial)?;
        if key.name().as_bytes() != self.reader.name().to_bytes() {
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
        let event_count = self.reader.event_count();
        let presence = KeyPresence {
            card: Some(card),
            context: self.context,
            reader: Mutex::new(self.reader),
            event_count,
        };
        key.disconnect()?;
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

    fn stub(dir: &tempfile::TempDir, script: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.path().join("plugin");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn presence_requires_handle_and_unchanged_reader() {
        use pcsc::{Error as PcscError, State, Status};
        for (handle, valid) in [
            (Ok(Status::PRESENT), true),
            (Ok(Status::POWERED), true),
            (Ok(Status::SPECIFIC), true),
            (Ok(Status::ABSENT), false),
            (Err(PcscError::ResetCard), true),
            (Err(PcscError::UnpoweredCard), true),
            (Err(PcscError::RemovedCard), false),
            (Err(PcscError::ReaderUnavailable), false),
            (Err(PcscError::NoService), false),
            (Err(PcscError::InvalidHandle), false),
        ] {
            for (reader, unchanged) in [
                (Ok((State::PRESENT, 7)), true),
                (Ok((State::PRESENT, 8)), false),
                (Ok((State::EMPTY, 7)), false),
                (Ok((State::EMPTY, 8)), false),
                (Err(PcscError::Timeout), true),
                (Err(PcscError::ReaderUnavailable), false),
                (Err(PcscError::NoService), false),
            ] {
                assert_eq!(
                    card_present(handle, reader, 7),
                    valid && unchanged,
                    "handle={handle:?}, reader={reader:?}"
                );
            }
        }
    }

    #[test]
    fn missing_plugin_names_program_and_path() {
        let dir = tempfile::tempdir().unwrap();
        let error = plugin_output(&dir.path().join("missing"), "--identity", 123, 1).unwrap_err();
        assert!(
            matches!(error, Error::Config(message) if message.contains("age-plugin-yubikey") && message.contains("PATH"))
        );
    }

    #[test]
    fn plugin_cannot_start() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = stub(&dir, "#!/bin/sh\nexit 0\n");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = plugin_output(&path, "--identity", 123, 1).unwrap_err();
        assert!(error.to_string().contains("start age-plugin-yubikey"));
    }

    #[test]
    fn plugin_failure_cleans_and_bounds_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let path = stub(
            &dir,
            &format!(
                "#!/bin/sh\nprintf '  failure\\t{}  \\nsecond line' >&2\nexit 1\n",
                "x".repeat(220)
            ),
        );
        let error = plugin_output(&path, "--identity", 123, 1).unwrap_err();
        assert!(
            matches!(error, Error::Locked(message) if message == format!("failure{}", "x".repeat(193)))
        );
    }

    #[test]
    fn plugin_process_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = stub(&dir, "#!/bin/sh\nexec sleep 10\n");
        let start = std::time::Instant::now();
        let error =
            plugin_output_with_timeout(&path, "--identity", 123, 1, Duration::from_millis(50))
                .unwrap_err();
        assert!(matches!(&error, Error::Locked(message) if message.contains("did not answer")));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn plugin_failure_omits_empty_cleaned_line() {
        assert!(
            plugin_failure(b"\x01   \x02\nsecond line")
                .to_string()
                .contains("stderr omitted")
        );
    }

    #[test]
    fn plugin_failure_hides_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = stub(
            &dir,
            "#!/bin/sh\nprintf 'failure AGE-PLUGIN-YUBIKEY-invented' >&2\nexit 1\n",
        );
        let error = plugin_output(&path, "--identity", 123, 1).unwrap_err();
        assert!(matches!(&error, Error::Locked(message) if message.contains("stderr omitted")));
        assert!(!error.to_string().contains("AGE-PLUGIN-YUBIKEY"));
        assert!(!error.to_string().contains("invented"));
    }

    #[test]
    fn only_slow_notice_is_ignored() {
        let callbacks = RefuseInteraction::default();
        age::Callbacks::display_message(&callbacks, "Waiting for age-plugin-yubikey...");
        assert!(!callbacks.0.load(Ordering::Relaxed));
        age::Callbacks::display_message(
            &callbacks,
            "Waiting for \u{2068}age-plugin-yubikey\u{2069}...",
        );
        assert!(!callbacks.0.load(Ordering::Relaxed));
        age::Callbacks::display_message(&callbacks, "Waiting for age-plugin-yubikey... touch now");
        assert!(callbacks.0.load(Ordering::Relaxed));
        let callbacks = RefuseInteraction::default();
        assert_eq!(
            age::Callbacks::confirm(&callbacks, "confirm", "yes", None),
            None
        );
        assert!(callbacks.0.load(Ordering::Relaxed));
        let callbacks = RefuseInteraction::default();
        assert!(age::Callbacks::request_public_string(&callbacks, "input").is_none());
        assert!(callbacks.0.load(Ordering::Relaxed));
        let callbacks = RefuseInteraction::default();
        assert!(age::Callbacks::request_passphrase(&callbacks, "input").is_none());
        assert!(callbacks.0.load(Ordering::Relaxed));
    }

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
