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
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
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

fn prepare_defaults(root: &ArgMatches, vault: &VaultPaths, db: &Path) -> Result<()> {
    for (flag, file) in [("config-dir", vault.config.as_path()), ("db", db)] {
        let dir = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if root.get_one::<String>(flag).is_none() {
            paths::create_private_dir(dir)?;
        } else if !dir.is_dir() {
            return Err(Error::Config(format!("--{flag} directory must exist")).into());
        }
    }
    Ok(())
}

pub async fn run_service(root: &ArgMatches) -> Result<()> {
    let env = Env::process();
    let vault = vault_paths(root, &env)?;
    let db = db_path(root, &env)?;
    let default_socket = paths::socket_path(&env)?;
    let socket = if let Some(socket) = root.get_one::<String>("socket") {
        std::path::absolute(socket).map_err(storage)?
    } else {
        default_socket.clone()
    };
    prepare_defaults(root, &vault, &db)?;
    let listener = lifecycle::listener(&socket)?;
    lifecycle::run(
        listener,
        Arc::new(YubiKeySource),
        ServiceOptions {
            paths: vault,
            db,
            hold_file: default_socket.with_file_name("locked"),
            idle: Duration::from_secs(60),
            poll: Duration::from_millis(500),
        },
    )
    .await?;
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

fn service_unit(binary: &Path, plugin: &Path, root: &ArgMatches) -> Result<String> {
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
    let mut command = format!("{} service run", quote(binary)?.replace('$', "$$"));
    for flag in ["config-dir", "db"] {
        if let Some(path) = root.get_one::<String>(flag) {
            let quoted = quote(&std::path::absolute(path).map_err(storage)?)?.replace('$', "$$");
            write!(command, " --{flag} {quoted}").expect("writing to String");
        }
    }
    // Environment treats dollar signs literally, unlike ExecStart.
    Ok(format!(
        "[Unit]\nDescription=Netman service\nStartLimitIntervalSec=0\n\n[Service]\nExecStart={command}\nEnvironment={path}\nLimitCORE=0\nNoNewPrivileges=yes\n"
    ))
}

fn value(matches: &ArgMatches, name: &str) -> Result<String> {
    if let Some(value) = matches.get_one::<String>(name) {
        return Ok(value.clone());
    }
    if !io::stdin().is_terminal() {
        return Err(Error::Usage(format!("--{name} is required")).into());
    }
    eprint!("{name}: ");
    io::stderr().flush().map_err(storage)?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(storage)?;
    Ok(answer.trim().to_owned())
}

fn refuse_existing(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(Error::Config("init files already exist".into()).into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(storage(error).into()),
    }
}

fn systemctl(args: &[&str]) -> Result<()> {
    let status = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| Error::Storage("cannot run systemctl --user".into()))?;
    if !status.success() {
        return Err(Error::Storage(format!("systemctl --user {} failed", args.join(" "))).into());
    }
    Ok(())
}

fn initial_config(matches: &ArgMatches) -> Result<String> {
    let url = value(matches, "url")?;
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

pub fn init(root: &ArgMatches, matches: &ArgMatches) -> Result<serde_json::Value> {
    let env = Env::process();
    let vault = vault_paths(root, &env)?;
    let db = db_path(root, &env)?;
    for file in [&vault.keys, &vault.config, &db] {
        refuse_existing(file)?;
    }
    let plugin = plugin_dir()?;
    let units = if matches.get_flag("no-systemd") {
        None
    } else {
        let unit_dir = paths::config_path(&env)?
            .parent()
            .and_then(Path::parent)
            .expect("config root")
            .join("systemd/user");
        let socket = unit_dir.join("netman.socket");
        let service = unit_dir.join("netman.service");
        refuse_existing(&socket)?;
        refuse_existing(&service)?;
        Some((
            socket,
            service,
            service_unit(&std::env::current_exe().map_err(storage)?, &plugin, root)?,
        ))
    };
    let serial = value(matches, "serial")?
        .parse::<u32>()
        .map_err(|_| Error::Usage("invalid --serial".into()))?;
    let slot = value(matches, "slot")?
        .parse::<u8>()
        .map_err(|_| Error::Usage("invalid --slot".into()))?;
    if !(1..=20).contains(&slot) {
        return Err(Error::Usage("--slot must be 1 to 20".into()).into());
    }
    let text = initial_config(matches)?;
    let key = yubikey::read_slot(serial, slot, "netman").map_err(|_| Error::Config(
        "no suitable slot; choose an empty slot and run age-plugin-yubikey --generate --type tag --name netman --pin-policy never --touch-policy never".into()
    ))?;
    prepare_defaults(root, &vault, &db)?;
    if let Some((socket, _, _)) = &units {
        fs::create_dir_all(socket.parent().expect("unit parent")).map_err(storage)?;
    }
    Vault::create(&vault, KeyFile { keys: vec![key] }, &text)?;
    let mut installed = vec![vault.keys, vault.config];
    let result = (|| -> Result<()> {
        if let Some((socket, service, text)) = units {
            for (file, text) in [(socket, SOCKET_UNIT), (service, text.as_str())] {
                let mut handle = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&file)
                    .map_err(storage)?;
                installed.push(file);
                handle.write_all(text.as_bytes()).map_err(storage)?;
            }
            systemctl(&["daemon-reload"])?;
            if let Err(error) = systemctl(&["enable", "--now", "netman.socket"]) {
                let _ = systemctl(&["disable", "--now", "netman.socket"]);
                return Err(error);
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        let mut cleanup_failed = false;
        for file in installed {
            if let Err(failure) = fs::remove_file(file)
                && failure.kind() != io::ErrorKind::NotFound
            {
                cleanup_failed = true;
            }
        }
        if !matches.get_flag("no-systemd") {
            let _ = systemctl(&["daemon-reload"]);
        }
        if cleanup_failed {
            return Err(Error::Storage(
                "init failed and could not remove all files it created".into(),
            )
            .into());
        }
        return Err(error);
    }
    Ok(serde_json::json!({"initialized":true}))
}
