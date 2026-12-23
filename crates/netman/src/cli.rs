use crate::client::{Result, call};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use netman_core::{
    catalog::{InputType, OPS, OpClass, Operation, Verb},
    engine::ChangeOptions,
    error::Error,
    model::{Settings, matches},
    paths::{Env, create_private_dir, socket_path, write_private_file},
    protocol::{Admin, Body, PROTOCOL_VERSION, WireOrigin, WireRequest},
    redact::SECRET_KEYS,
    store::Interface,
    text::clean_origin,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, IsTerminal, Read},
    path::PathBuf,
};

fn flag(name: &'static str) -> Arg {
    Arg::new(name).long(name).action(ArgAction::SetTrue)
}

fn arg(name: &'static str) -> Arg {
    Arg::new(name).long(name)
}

fn positional(name: &'static str) -> Arg {
    Arg::new(name).required(true)
}

fn insert(command: Command, path: &[&str], leaf: Command) -> Command {
    if path.len() == 1 {
        return command.subcommand(leaf);
    }
    let group = command
        .find_subcommand(path[0])
        .cloned()
        .unwrap_or_else(|| Command::new(path[0].to_owned()).subcommand_required(true));
    let group = insert(group, &path[1..], leaf);
    if command.find_subcommand(path[0]).is_some() {
        command.mut_subcommand(path[0], |_| group)
    } else {
        command.subcommand(group)
    }
}

fn operation(op: &Operation) -> Command {
    let path = op.cli_path();
    let mut command = Command::new(*path.last().unwrap()).about(op.description);
    for input in op.inputs {
        let option = if input.name == "target" {
            positional("target")
        } else if input.name == "settings" {
            command = command
                .arg(arg("set").action(ArgAction::Append).value_name("KEY=VALUE").help("Set a number, boolean or text setting. Literal JSON quotes force text. Secret keys require --json-settings -"))
                .arg(arg("set-string").action(ArgAction::Append).value_name("KEY=VALUE").help("Set a text setting, including numeric-looking values. Secret keys require --json-settings -"))
                .arg(arg("json-settings").value_name("FILE").help("Read settings from a JSON object file or - for stdin, including secret settings"));
            continue;
        } else {
            Arg::new(input.name)
                .long(input.name.replace('_', "-"))
                .required(input.required)
        };
        command = command.arg(
            match input.ty {
                InputType::Int => option.value_parser(value_parser!(i64)),
                InputType::Bool => option.value_parser(value_parser!(bool)),
                _ => option,
            }
            .help(input.help),
        );
    }
    if op.class == OpClass::Config {
        command = command
            .arg(flag("dry-run").help("Preview changes without sending them"))
            .arg(
                flag("force")
                    .help("Accept connection guard risks or override an earlier change still settling or unreadable"),
            )
            .arg(arg("reason").help("Record the reason for this change"));
    }
    if op.verb == Verb::Undo {
        command = command.arg(
            flag("overwrite")
                .help("Undo even if affected fields changed since the original change"),
        );
    }
    command
}

pub fn command() -> Command {
    let mut root = Command::new("netman").subcommand_required(true);
    for (name, help) in [
        (
            "config-dir",
            "Override the configuration directory (init and service run only)",
        ),
        (
            "db",
            "Override the encrypted database path (init and service run only)",
        ),
        ("socket", "Override the service socket path"),
        ("controller", "Select a configured controller"),
    ] {
        root = root.arg(arg(name).global(true).help(help));
    }
    root = root.arg(flag("json").help("Output JSON").global(true)).arg(
        arg("actor")
            .help("Record the human or application requesting the change")
            .env("NETMAN_ACTOR")
            .global(true),
    );
    for op in OPS {
        root = insert(root, &op.cli_path(), operation(op));
    }
    root.mut_subcommand("config", |c| {
        c.subcommand(Command::new("show"))
            .subcommand(Command::new("edit"))
    })
    .subcommand(
        Command::new("secret")
            .subcommand_required(true)
            .subcommand(
                Command::new("set")
                    .arg(positional("name"))
                    .arg(arg("from-env").help("Read the secret from this environment variable")),
            )
            .subcommand(Command::new("list"))
            .subcommand(Command::new("remove").arg(positional("name"))),
    )
    .subcommand(
        Command::new("key")
            .subcommand_required(true)
            .subcommand(
                Command::new("add")
                    .arg(
                        arg("serial")
                            .help("YubiKey serial number")
                            .required(true)
                            .value_parser(value_parser!(u32)),
                    )
                    .arg(
                        arg("slot")
                            .help("YubiKey slot number")
                            .required(true)
                            .value_parser(value_parser!(u8)),
                    )
                    .arg(
                        arg("label")
                            .help("Label for the enrolled key")
                            .required(true),
                    ),
            )
            .subcommand(Command::new("list"))
            .subcommand(
                Command::new("remove").arg(positional("serial").value_parser(value_parser!(u32))),
            ),
    )
    .subcommand(
        Command::new("init")
            .arg(arg("serial").help("YubiKey serial number"))
            .arg(arg("slot").help("YubiKey slot number"))
            .arg(arg("url").help("Controller URL"))
            .arg(arg("site").help("Controller site"))
            .arg(flag("tls-insecure").help("Disable TLS certificate verification"))
            .arg(flag("no-systemd").help("Skip systemd setup"))
            .arg(
                flag("units-only")
                    .conflicts_with("no-systemd")
                    .help("Install only missing systemd units for an existing vault"),
            ),
    )
    .subcommand(
        Command::new("service")
            .subcommand_required(true)
            .subcommand(Command::new("run")),
    )
    .subcommand(Command::new("mcp"))
    .subcommand(Command::new("status"))
    .subcommand(
        Command::new("lock")
            .about("Lock the service; requires XDG_RUNTIME_DIR (no hold file without it)"),
    )
    .subcommand(Command::new("unlock"))
}

fn string(m: &ArgMatches, name: &str) -> Option<String> {
    m.get_one::<String>(name).cloned()
}
fn required(m: &ArgMatches, name: &str) -> String {
    string(m, name).expect("required argument")
}
fn enabled(m: &ArgMatches, name: &str) -> bool {
    m.try_get_one::<bool>(name)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn settings(m: &ArgMatches) -> Result<Value> {
    let mut map = serde_json::Map::new();
    if let Some(file) = string(m, "json-settings") {
        let mut text = String::new();
        if file == "-" {
            io::stdin().read_to_string(&mut text).map_err(io_error)?;
        } else {
            text = fs::read_to_string(file).map_err(io_error)?;
        }
        map = serde_json::from_str(&text)
            .map_err(|_| Error::Usage("settings must be a JSON object".into()))?;
    }
    for option in ["set", "set-string"] {
        if let Some(values) = m.get_many::<String>(option) {
            for pair in values {
                let (key, value) = pair
                    .split_once('=')
                    .filter(|(key, _)| !key.is_empty())
                    .ok_or_else(|| Error::Usage(format!("--{option} needs key=value")))?;
                if matches(SECRET_KEYS, key) {
                    return Err(Error::Usage(
                        "Secret settings are visible in process lists and shell history; use --json-settings - instead".into(),
                    ).into());
                }
                let parsed = if option == "set-string" {
                    json!(value)
                } else {
                    match serde_json::from_str::<Value>(value) {
                        Ok(v @ (Value::Number(_) | Value::Bool(_) | Value::String(_))) => v,
                        _ => json!(value),
                    }
                };
                map.insert(key.into(), parsed);
            }
        }
    }
    Ok(Value::Object(map))
}

fn execute(op: &Operation, m: &ArgMatches) -> Result<Body> {
    let mut inputs = Settings::new();
    for input in op.inputs {
        let value = match input.ty {
            InputType::Int => m.get_one::<i64>(input.name).map(|v| json!(v)),
            InputType::Bool => m.get_one::<bool>(input.name).map(|v| json!(v)),
            InputType::Text => string(m, input.name).map(|v| json!(v)),
            InputType::Object => {
                Some(settings(m)?).filter(|v| v.as_object().is_some_and(|v| !v.is_empty()))
            }
        };
        if let Some(value) = value {
            inputs.insert(input.name.into(), value);
        }
    }
    Ok(Body::Execute {
        tool: op.tool_name(),
        inputs,
        options: ChangeOptions {
            dry_run: enabled(m, "dry-run"),
            force: enabled(m, "force"),
            overwrite: enabled(m, "overwrite"),
        },
    })
}

fn secret(m: &ArgMatches) -> Result<String> {
    let mut value = if let Some(name) = string(m, "from-env") {
        std::env::var(name)
            .map_err(|_| Error::Config("secret environment variable is unavailable".into()))?
    } else if io::stdin().is_terminal() {
        return rpassword::prompt_password("Secret: ").map_err(|e| io_error(e).into());
    } else {
        let mut value = String::new();
        io::stdin().read_to_string(&mut value).map_err(io_error)?;
        value
    };
    if value.ends_with('\n') {
        value.pop();
    }
    Ok(value)
}

fn admin(path: &[&str], m: &ArgMatches) -> Result<Admin> {
    Ok(match path {
        ["config", "show"] => Admin::ConfigShow,
        ["secret", "set"] => Admin::SecretSet {
            name: required(m, "name"),
            value: secret(m)?,
        },
        ["secret", "list"] => Admin::SecretList,
        ["secret", "remove"] => Admin::SecretRemove {
            name: required(m, "name"),
        },
        ["key", "add"] => Admin::KeyAdd {
            serial: *m.get_one("serial").unwrap(),
            slot: *m.get_one("slot").unwrap(),
            label: required(m, "label"),
        },
        ["key", "list"] => Admin::KeyList,
        ["key", "remove"] => Admin::KeyRemove {
            serial: *m.get_one("serial").unwrap(),
        },
        ["status"] => Admin::Status,
        _ => return Err(Error::Usage("unknown command".into()).into()),
    })
}

#[allow(clippy::needless_pass_by_value)] // Passed to map_err.
fn io_error(_: io::Error) -> Error {
    Error::Storage("local file or terminal operation failed".into())
}

pub async fn run_mcp(root: &ArgMatches) -> Result<()> {
    let env = Env::process();
    let socket =
        string(root, "socket").map_or_else(|| socket_path(&env), |s| Ok(PathBuf::from(s)))?;
    let controller = string(root, "controller");
    let result = if root.value_source("actor") == Some(clap::parser::ValueSource::CommandLine) {
        crate::mcp::serve_with_actor(socket, controller, string(root, "actor")).await
    } else {
        crate::mcp::serve(socket, controller).await
    };
    result.map_err(|_| Error::Storage("MCP server failed".into()).into())
}

pub async fn run(root: &ArgMatches) -> Result<Value> {
    let mut m = root;
    let mut path = Vec::new();
    while let Some((name, sub)) = m.subcommand() {
        path.push(name);
        m = sub;
    }
    if path == ["init"] {
        return crate::setup::init(root, m);
    }
    let env = Env::process();
    let socket =
        string(root, "socket").map_or_else(|| socket_path(&env), |s| Ok(PathBuf::from(s)))?;
    let origin = WireOrigin {
        interface: Interface::Cli,
        client: None,
        actor: string(root, "actor").as_deref().map(clean_origin),
        reason: m
            .try_get_one::<String>("reason")
            .ok()
            .flatten()
            .map(|reason| clean_origin(reason)),
    };
    let mut req = WireRequest {
        version: PROTOCOL_VERSION,
        controller: string(root, "controller"),
        origin,
        body: Body::Admin(Admin::Status),
    };
    match path.as_slice() {
        ["lock"] => {
            let default_socket = socket_path(&env)?;
            let runtime = default_socket.parent().expect("socket has parent");
            let hold = runtime.join("locked");
            create_private_dir(runtime)?;
            if !hold.exists() {
                write_private_file(&hold, "")?;
            }
            req.body = Body::Admin(Admin::Stop);
            if let Err(error) = call(&socket, &req).await
                && !error.unavailable
            {
                return Err(error);
            }
            return Ok(json!({"locked":true}));
        }
        ["unlock"] => {
            let hold = socket_path(&env)?.with_file_name("locked");
            if hold.exists() {
                fs::remove_file(&hold).map_err(io_error)?;
            }
            return Ok(json!({"locked":false}));
        }
        ["status"] => {
            let hold = socket_path(&env)?.with_file_name("locked");
            let mut value = match call(&socket, &req).await {
                Ok(mut value) => {
                    value["running"] = json!(true);
                    value
                }
                Err(error) if error.unavailable => {
                    json!({"running":false,"unlocked":false})
                }
                Err(error) => return Err(error),
            };
            value["locked"] = json!(hold.exists());
            return Ok(value);
        }
        ["config", "edit"] => {
            let default_socket = socket_path(&env)?;
            let runtime = default_socket.parent().expect("socket has parent");
            req.body = Body::Admin(Admin::ConfigShow);
            return crate::edit::edit(&socket, req, runtime, root.get_flag("json")).await;
        }
        _ => {}
    }
    req.body = if let Some(op) = OPS.iter().find(|op| op.cli_path() == path) {
        execute(op, m)?
    } else {
        Body::Admin(admin(&path, m)?)
    };
    call(&socket, &req).await
}
