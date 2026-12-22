use crate::client::Result;
use clap::ArgMatches;
use netman_core::{
    config::Config,
    error::Error,
    paths::{self, Env},
};
use netman_service::{
    keys::KeyFile,
    lifecycle::{self, ServiceOptions},
    vault::{Vault, VaultPaths},
    yubikey::{self, YubiKeySource},
};
use std::{
    fmt::Write as _,
    fs,
    io::{self, IsTerminal, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[allow(clippy::needless_pass_by_value)] // Used as map_err callback.
fn storage(_: io::Error) -> Error {
    Error::Storage("local setup operation failed".into())
}

fn vault_paths(root: &ArgMatches, env: &Env) -> Result<VaultPaths> {
    if let Some(dir) = root.get_one::<String>("config-dir") {
        let dir = std::path::absolute(dir).map_err(storage)?;
        Ok(VaultPaths {
            keys: dir.join("keys.toml"),
            config: dir.join("config.toml.age"),
        })
    } else {
        Ok(VaultPaths {
            keys: paths::keys_path(env)?,
            config: paths::config_path(env)?,
        })
    }
}

fn db_path(root: &ArgMatches, env: &Env) -> Result<PathBuf> {
    if let Some(db) = root.get_one::<String>("db") {
        Ok(std::path::absolute(db).map_err(storage)?)
    } else {
        Ok(paths::db_path(env)?)
    }
}

// Validate every destination before making directories. Walk missing ancestors
// to catch a non-directory or a dangling symlink before any writes.
fn check_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(_) => Err(Error::Config(format!(
            "{} must be a directory, not a symlink",
            path.display()
        ))
        .into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => check_directory(
            path.parent()
                .ok_or_else(|| Error::Config("directory needs a parent".into()))?,
        ),
        Err(error) => Err(storage(error).into()),
    }
}

fn directory_specs<'a>(
    root: &ArgMatches,
    vault: &'a VaultPaths,
    db: &'a Path,
) -> Result<[(&'a Path, bool); 2]> {
    let config = vault
        .config
        .parent()
        .ok_or_else(|| Error::Config("config directory needs a parent".into()))?;
    let data = db
        .parent()
        .ok_or_else(|| Error::Config("database needs a parent".into()))?;
    Ok([
        (config, root.get_one::<String>("config-dir").is_none()),
        (data, root.get_one::<String>("db").is_none()),
    ])
}

#[derive(Default)]
struct Created {
    files: Vec<(PathBuf, fs::File)>,
    directories: Vec<(PathBuf, fs::File)>,
    prior_socket: Option<SocketState>,
    unit_attempted: bool,
}

struct SocketState {
    enabled: bool,
    active: bool,
}

impl Created {
    fn directory(&mut self, path: &Path, secure_existing: bool) -> Result<()> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => {
                if secure_existing {
                    paths::create_private_dir(path)?;
                }
            }
            Ok(_) => {
                return Err(Error::Config(format!(
                    "{} must be a directory, not a symlink",
                    path.display()
                ))
                .into());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.directory(
                    path.parent()
                        .ok_or_else(|| Error::Config("directory needs a parent".into()))?,
                    false,
                )?;
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(path)
                    .map_err(storage)?;
                let handle = rustix::fs::open(
                    path,
                    rustix::fs::OFlags::PATH
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|_| Error::Storage("cannot open created directory".into()))?;
                self.directories.push((path.to_owned(), handle.into()));
                paths::create_private_dir(path)?;
            }
            Err(error) => return Err(storage(error).into()),
        }
        Ok(())
    }

    fn unit(&mut self, path: PathBuf, text: &str) -> Result<()> {
        self.unit_attempted = true;
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(storage)?;
        self.files.push((path, file));
        self.files
            .last_mut()
            .expect("installed unit")
            .1
            .write_all(text.as_bytes())
            .map_err(storage)?;
        Ok(())
    }

    fn rollback(self, error: &mut crate::client::Failure) {
        if let Some(prior) = self.prior_socket {
            let rollback = (|| -> Result<()> {
                if !prior.active && socket_state("is-active")? {
                    systemctl(&["stop", "netman.socket", "netman.service"])?;
                }
                if !prior.enabled && socket_state("is-enabled")? {
                    systemctl(&["disable", "netman.socket"])?;
                }
                Ok(())
            })();
            if let Err(failure) = rollback {
                write!(error.message, "; {}", failure.message).expect("writing to String");
                return;
            }
        }
        for (path, file) in self.files.into_iter().rev() {
            if remove_owned(&path, &file, false).is_err() {
                write!(error.message, "; could not remove {}", path.display())
                    .expect("writing to String");
            }
        }
        if self.unit_attempted
            && let Err(failure) = systemctl(&["daemon-reload"])
        {
            write!(error.message, "; {}", failure.message).expect("writing to String");
        }
        for (path, file) in self.directories.into_iter().rev() {
            if remove_owned(&path, &file, true).is_err() {
                write!(error.message, "; could not remove {}", path.display())
                    .expect("writing to String");
            }
        }
    }
}

fn remove_owned(path: &Path, file: &fs::File, directory: bool) -> io::Result<()> {
    let created = file.metadata()?;
    match fs::symlink_metadata(path) {
        Ok(current) if current.dev() == created.dev() && current.ino() == created.ino() => {
            if directory {
                match fs::remove_dir(path) {
                    Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(()),
                    other => other,
                }
            } else {
                fs::remove_file(path)
            }
        }
        Ok(_) => Err(io::Error::other("destination replaced")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub async fn run_service(root: &ArgMatches) -> Result<()> {
    let env = Env::process();
    let vault = vault_paths(root, &env)?;
    let db = db_path(root, &env)?;
    let default_socket = paths::socket_path(&env);
    let socket = if let Some(socket) = root.get_one::<String>("socket") {
        std::path::absolute(socket).map_err(storage)?
    } else {
        paths::socket_path(&env)?
    };
    let directories = directory_specs(root, &vault, &db)?;
    for (dir, _) in directories {
        check_directory(dir)?;
    }
    let mut created = Created::default();
    for (dir, secure) in directories {
        created.directory(dir, secure)?;
    }
    let listener = lifecycle::listener(&socket)?;
    let options = ServiceOptions {
        paths: vault,
        db,
        hold_file: default_socket
            .ok()
            .map(|path| path.with_file_name("locked")),
        idle: Duration::from_secs(60),
        poll: Duration::from_millis(500),
    };
    #[cfg(feature = "testing")]
    if let Some(path) = std::env::var_os("NETMAN_TEST_SOFTWARE_IDENTITY") {
        lifecycle::run_with_adapter(
            listener,
            Arc::new(SoftwareSource::load(Path::new(&path))?),
            options,
            Arc::new(netman_core::testing::FakeAdapter::new(vec![])),
        )
        .await?;
        return Ok(());
    }
    lifecycle::run(listener, Arc::new(YubiKeySource), options).await?;
    Ok(())
}

fn plugin_dir() -> Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        let dir = if dir.as_os_str().is_empty() {
            std::env::current_dir().map_err(storage)?
        } else {
            std::path::absolute(dir).map_err(storage)?
        };
        let file = dir.join("age-plugin-yubikey");
        if file
            .metadata()
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        {
            return Ok(dir);
        }
    }
    Err(Error::Config("age-plugin-yubikey not found in PATH".into()).into())
}

fn quote(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .ok_or_else(|| Error::Config("systemd paths must be UTF-8".into()))?;
    if text.chars().any(char::is_control) {
        return Err(
            Error::Config("systemd paths must not contain control characters".into()).into(),
        );
    }
    Ok(format!(
        "\"{}\"",
        text.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
    ))
}

const SOCKET_UNIT: &str = "[Unit]\nDescription=Netman socket\n\n[Socket]\nListenStream=%t/netman/netman.sock\nSocketMode=0600\nDirectoryMode=0700\n\n[Install]\nWantedBy=sockets.target\n";

fn service_unit(
    binary: &Path,
    plugin: &Path,
    root: &ArgMatches,
    vault: &VaultPaths,
    db: &Path,
    env: &Env,
) -> Result<String> {
    // Environment does not expand shell variables. Include a standard system PATH.
    let plugin = plugin
        .to_str()
        .ok_or_else(|| Error::Config("plugin path must be UTF-8".into()))?;
    if plugin.contains(':') {
        return Err(Error::Config("plugin directory cannot contain a colon".into()).into());
    }
    let path = quote(Path::new(&format!(
        "PATH={plugin}:/usr/local/bin:/usr/bin:/bin"
    )))?;
    let mut command = format!("{} service run", quote(binary)?);
    let home = env.get("HOME").unwrap_or_default();
    let default_env = Env::from_pairs(&[("HOME", &home)]);
    let config = vault.config.parent().expect("vault parent");
    for (flag, path, differs) in [
        (
            "config-dir",
            config,
            paths::config_path(&default_env).as_ref().ok() != Some(&vault.config),
        ),
        (
            "db",
            db,
            paths::db_path(&default_env).as_deref().ok() != Some(db),
        ),
    ] {
        if root.get_one::<String>(flag).is_some() || differs {
            let quoted = quote(path)?.replace('$', "$$");
            write!(command, " --{flag} {quoted}").expect("writing to String");
        }
    }
    // Environment treats dollar signs literally, unlike ExecStart.
    Ok(format!(
        "[Unit]\nDescription=Netman service\nStartLimitIntervalSec=0\n\n[Service]\nExecStart={command}\nEnvironment={path}\nLimitCORE=0\nNoNewPrivileges=yes\n"
    ))
}

struct InitSignals {
    interrupted: Arc<AtomicBool>,
    prompting: Arc<AtomicBool>,
    registrations: Vec<signal_hook::SigId>,
}

impl InitSignals {
    fn new() -> Result<Self> {
        use signal_hook::{
            consts::{SIGHUP, SIGINT, SIGTERM},
            flag,
        };
        let mut signals = Self {
            interrupted: Arc::new(AtomicBool::new(false)),
            prompting: Arc::new(AtomicBool::new(false)),
            registrations: Vec::new(),
        };
        for signal in [SIGINT, SIGTERM, SIGHUP] {
            signals
                .registrations
                .push(flag::register(signal, signals.interrupted.clone()).map_err(storage)?);
            // Prompting occurs before any writes. An interrupted stdin read
            // must not wait for another keystroke or the runtime to shut down.
            signals.registrations.push(
                flag::register_conditional_shutdown(signal, 1, signals.prompting.clone())
                    .map_err(storage)?,
            );
        }
        Ok(signals)
    }

    fn boundary(&self) -> Result<()> {
        if self.interrupted.load(Ordering::SeqCst) {
            Err(Error::Storage("init interrupted".into()).into())
        } else {
            Ok(())
        }
    }
}

impl Drop for InitSignals {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

fn value(matches: &ArgMatches, name: &str, signals: &InitSignals) -> Result<String> {
    signals.boundary()?;
    if let Some(value) = matches.get_one::<String>(name) {
        return Ok(value.clone());
    }
    if !io::stdin().is_terminal() {
        return Err(Error::Usage(format!("--{name} is required")).into());
    }
    signals.prompting.store(true, Ordering::SeqCst);
    signals.boundary()?;
    eprint!("{name}: ");
    io::stderr().flush().map_err(storage)?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(storage)?;
    signals.prompting.store(false, Ordering::SeqCst);
    signals.boundary()?;
    Ok(answer.trim().to_owned())
}

fn refuse_existing(paths: &[&Path], required: &[&Path]) -> Result<()> {
    let mut existing = Vec::new();
    for path in paths {
        match fs::symlink_metadata(path) {
            Ok(_) => existing.push(*path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(storage(error).into()),
        }
    }
    if existing.is_empty() {
        return Ok(());
    }
    let complete = required.iter().take(2).all(|path| existing.contains(path));
    let names = existing
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let status = if complete {
        "complete vault; these files hold the only copy of the secrets and history. Keep them and use netman init --units-only to install missing units"
    } else {
        "incomplete vault; move the named files aside before retrying init"
    };
    Err(Error::Config(format!(
        "init files already exist: {names}; set is {status}"
    ))
    .into())
}

fn systemctl_output(args: &[&str]) -> Result<std::process::Output> {
    Ok(Command::new("systemctl")
        .arg("--user")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|_| Error::Storage("cannot run systemctl --user".into()))?)
}

fn systemctl_failure(args: &[&str], output: &std::process::Output) -> Error {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let reason: String = crate::output::clean(stderr.lines().next().unwrap_or_default())
        .chars()
        .take(240)
        .collect();
    Error::Storage(format!(
        "systemctl --user {} failed: {reason}",
        args.join(" ")
    ))
}

fn systemctl(args: &[&str]) -> Result<()> {
    let output = systemctl_output(args)?;
    if !output.status.success() {
        return Err(systemctl_failure(args, &output).into());
    }
    Ok(())
}

fn socket_state(query: &str) -> Result<bool> {
    let args = [query, "--quiet", "netman.socket"];
    let output = systemctl_output(&args)?;
    if output.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let missing = stderr.contains("No such file or directory");
    let inactive = match query {
        "is-enabled" => matches!(output.status.code(), Some(1 | 4)),
        _ => matches!(output.status.code(), Some(3 | 4)),
    };
    if inactive && (stderr.trim().is_empty() || missing) {
        return Ok(false);
    }
    Err(systemctl_failure(&args, &output).into())
}

fn initial_config(matches: &ArgMatches, signals: &InitSignals) -> Result<String> {
    let url = value(matches, "url", signals)?;
    let site = matches
        .get_one::<String>("site")
        .map_or("default", String::as_str);
    let controller = toml::Table::from_iter([
        ("vendor".into(), toml::Value::String("unifi".into())),
        ("url".into(), toml::Value::String(url)),
        ("site".into(), toml::Value::String(site.into())),
        (
            "api_key_secret".into(),
            toml::Value::String("home-api-key".into()),
        ),
        (
            "tls_insecure".into(),
            toml::Value::Boolean(matches.get_flag("tls-insecure")),
        ),
    ]);
    let controllers = toml::Table::from_iter([("home".into(), toml::Value::Table(controller))]);
    let text = toml::Table::from_iter([("controllers".into(), toml::Value::Table(controllers))])
        .to_string();
    Config::parse(&text)?;
    Ok(text)
}

struct Units {
    socket: PathBuf,
    service: PathBuf,
    text: String,
}

fn install_systemd(
    created: &mut Created,
    units: Units,
    signals: &InitSignals,
    units_only: bool,
) -> Result<()> {
    signals.boundary()?;
    let prior = SocketState {
        enabled: socket_state("is-enabled")?,
        active: socket_state("is-active")?,
    };
    if !units_only || !units.socket.try_exists().map_err(storage)? {
        created.unit(units.socket, SOCKET_UNIT)?;
    }
    signals.boundary()?;
    if !units_only || !units.service.try_exists().map_err(storage)? {
        created.unit(units.service, &units.text)?;
    }
    signals.boundary()?;
    systemctl(&["daemon-reload"])?;
    signals.boundary()?;
    created.prior_socket = Some(prior);
    systemctl(&["enable", "--now", "netman.socket"])?;
    signals.boundary()
}

fn check_destinations(
    vault: &VaultPaths,
    db: &Path,
    unit_paths: Option<&(PathBuf, PathBuf)>,
    install_units: bool,
) -> Result<()> {
    let mut required = vec![vault.keys.as_path(), vault.config.as_path()];
    if install_units {
        let (socket, service) = unit_paths.expect("unit paths");
        required.extend([socket.as_path(), service.as_path()]);
    }
    let mut destinations = vec![vault.keys.as_path(), vault.config.as_path(), db];
    if let Some((socket, service)) = unit_paths {
        destinations.extend([socket.as_path(), service.as_path()]);
    }
    refuse_existing(&destinations, &required)
}

fn install_missing_units(
    dir: &Path,
    units: Units,
    signals: &InitSignals,
) -> Result<serde_json::Value> {
    let mut created = Created::default();
    let result = (|| {
        created.directory(dir, false)?;
        install_systemd(&mut created, units, signals, true)
    })();
    if let Err(mut error) = result {
        created.rollback(&mut error);
        return Err(error);
    }
    Ok(serde_json::json!({"units_installed": true}))
}

// Keep the ordered setup and rollback steps together.
#[allow(clippy::too_many_lines)]
pub fn init(root: &ArgMatches, matches: &ArgMatches) -> Result<serde_json::Value> {
    let signals = InitSignals::new()?;
    if root.get_one::<String>("socket").is_some() {
        return Err(Error::Usage(
            "init uses the standard socket; --socket is not supported".into(),
        )
        .into());
    }
    let env = Env::process();
    let vault = vault_paths(root, &env)?;
    let db = db_path(root, &env)?;
    let directories = directory_specs(root, &vault, &db)?;
    let unit_dir = paths::config_path(&env).map(|path| {
        path.parent()
            .and_then(Path::parent)
            .expect("config root")
            .join("systemd/user")
    });
    let install_units = !matches.get_flag("no-systemd");
    let unit_dir = if install_units { Some(unit_dir?) } else { None };
    let unit_paths = unit_dir
        .as_ref()
        .map(|dir| (dir.join("netman.socket"), dir.join("netman.service")));
    for (dir, _) in directories {
        check_directory(dir)?;
    }
    if install_units {
        check_directory(unit_dir.as_deref().expect("unit directory"))?;
    }
    let units_only = matches.get_flag("units-only");
    if units_only {
        if !vault.keys.is_file() || !vault.config.is_file() {
            return Err(Error::Config("units-only requires both vault files".into()).into());
        }
    } else {
        check_destinations(&vault, &db, unit_paths.as_ref(), install_units)?;
    }
    signals.boundary()?;
    let plugin = plugin_dir()?;
    let units = if install_units {
        let (socket, service) = unit_paths.expect("unit paths");
        Some(Units {
            socket,
            service,
            text: service_unit(
                &std::env::current_exe().map_err(storage)?,
                &plugin,
                root,
                &vault,
                &db,
                &env,
            )?,
        })
    } else {
        None
    };
    if units_only {
        return install_missing_units(
            unit_dir.as_deref().expect("unit directory"),
            units.expect("units"),
            &signals,
        );
    }
    let serial = value(matches, "serial", &signals)?
        .parse::<u32>()
        .map_err(|_| Error::Usage("invalid --serial".into()))?;
    let slot = value(matches, "slot", &signals)?
        .parse::<u8>()
        .map_err(|_| Error::Usage("invalid --slot".into()))?;
    if !(1..=20).contains(&slot) {
        return Err(Error::Usage("--slot must be 1 to 20".into()).into());
    }
    let text = initial_config(matches, &signals)?;
    signals.boundary()?;
    let key = yubikey::read_slot(serial, slot, "netman").map_err(|error| {
        let reason = error.to_string();
        let reason = reason.split("; choose an empty slot").next().unwrap_or(&reason);
        Error::Config(format!(
        "{reason}; no suitable slot; choose an empty slot and run age-plugin-yubikey --generate --serial {serial} --slot <EMPTY SLOT> --type tag --name netman --pin-policy never --touch-policy never"
    )) })?;
    signals.boundary()?;
    let mut created = Created::default();
    let result = (|| -> Result<()> {
        for (dir, secure) in directories {
            signals.boundary()?;
            created.directory(dir, secure)?;
        }
        if install_units {
            signals.boundary()?;
            created.directory(unit_dir.as_deref().expect("unit directory"), false)?;
        }
        signals.boundary()?;
        let (keys, config) = Vault::create_with_files(&vault, KeyFile { keys: vec![key] }, &text)?;
        created
            .files
            .extend([(vault.keys.clone(), keys), (vault.config.clone(), config)]);
        if let Some(units) = units {
            install_systemd(&mut created, units, &signals, false)?;
        }
        signals.boundary()
    })();
    if let Err(mut error) = result {
        created.rollback(&mut error);
        return Err(error);
    }
    Ok(serde_json::json!({
        "initialized": true,
        "next_steps": ["netman secret set home-api-key", "netman config check"],
        "warnings": ["Only one key enrolled; there is no spare. Add a second with netman key add."]
    }))
}

#[cfg(feature = "testing")]
struct SoftwareSource(age::x25519::Identity);

#[cfg(feature = "testing")]
impl SoftwareSource {
    fn load(path: &Path) -> Result<Self> {
        let text = zeroize::Zeroizing::new(fs::read_to_string(path).map_err(storage)?);
        Ok(Self(text.trim().parse().map_err(|_| {
            Error::Config("invalid software test identity".into())
        })?))
    }
}

#[cfg(feature = "testing")]
impl netman_service::vault::Presence for SoftwareSource {
    fn is_present(&self) -> bool {
        true
    }
}

#[cfg(feature = "testing")]
impl netman_service::vault::KeySource for SoftwareSource {
    fn unlock(
        &self,
        keys: &KeyFile,
        ciphertext: &[u8],
    ) -> netman_core::error::Result<(
        zeroize::Zeroizing<Vec<u8>>,
        netman_service::keys::EnrolledKey,
        Box<dyn netman_service::vault::Presence>,
    )> {
        use std::io::Read;
        let locked = || Error::Locked("software test key unavailable".into());
        let key = keys
            .keys
            .iter()
            .find(|key| key.recipient == self.0.to_public().to_string())
            .ok_or_else(locked)?;
        let mut data = zeroize::Zeroizing::new(Vec::new());
        age::Decryptor::new(ciphertext)
            .map_err(|_| locked())?
            .decrypt([&self.0 as &dyn age::Identity].into_iter())
            .map_err(|_| locked())?
            .read_to_end(&mut data)
            .map_err(|_| locked())?;
        Ok((data, key.clone(), Box::new(Self(self.0.clone()))))
    }
    fn read_slot(
        &self,
        _: u32,
        _: u8,
        _: &str,
    ) -> netman_core::error::Result<netman_service::keys::EnrolledKey> {
        Err(Error::Config(
            "software test source cannot enroll hardware keys".into(),
        ))
    }
}
