use crate::client::{Result, call};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use netman_core::{
    catalog::{InputType, OPS, OpClass, Operation, Verb},
    engine::ChangeOptions,
    error::Error,
    model::Settings,
    paths::{Env, create_private_dir, socket_path, write_private_file},
    protocol::{Admin, Body, PROTOCOL_VERSION, WireOrigin, WireRequest},
    store::Interface,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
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
                .arg(arg("set").action(ArgAction::Append).value_name("KEY=VALUE"))
                .arg(arg("json-settings").value_name("FILE"));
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
            .arg(flag("dry-run"))
            .arg(flag("force"))
            .arg(arg("reason"));
    }
    if op.verb == Verb::Undo {
        command = command.arg(flag("overwrite"));
    }
    command
}

pub fn command() -> Command {
    let mut root = Command::new("netman").subcommand_required(true);
    for name in ["config-dir", "db", "socket", "controller"] {
        root = root.arg(arg(name).global(true));
    }
    root = root
        .arg(flag("json").global(true))
        .arg(arg("actor").env("NETMAN_ACTOR").global(true));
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
                    .arg(arg("from-env")),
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
                            .required(true)
                            .value_parser(value_parser!(u32)),
                    )
                    .arg(arg("slot").required(true).value_parser(value_parser!(u8)))
                    .arg(arg("label").required(true)),
            )
            .subcommand(Command::new("list"))
            .subcommand(
                Command::new("remove").arg(positional("serial").value_parser(value_parser!(u32))),
            ),
    )
    .subcommand(Command::new("status"))
    .subcommand(Command::new("lock"))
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
    if let Some(values) = m.get_many::<String>("set") {
        for pair in values {
            let (key, value) = pair
                .split_once('=')
                .filter(|(key, _)| !key.is_empty())
                .ok_or_else(|| Error::Usage("--set needs key=value".into()))?;
            map.insert(
                key.into(),
                serde_json::from_str(value).unwrap_or_else(|_| json!(value)),
            );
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
            .map_err(|_| Error::Usage("secret environment variable is unavailable".into()))?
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

async fn edit(socket: &Path, mut req: WireRequest, runtime: &Path) -> Result<Value> {
    let editor = std::env::var("EDITOR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| Error::Usage("set EDITOR before editing configuration".into()))?;
    let editor_words =
        shell_words::split(&editor).map_err(|_| Error::Usage("invalid EDITOR".into()))?;
    let (program, args) = editor_words
        .split_first()
        .ok_or_else(|| Error::Usage("set EDITOR before editing configuration".into()))?;
    let old = call(socket, &req).await?;
    create_private_dir(runtime)?;
    let dir = tempfile::tempdir_in(runtime).map_err(io_error)?;
    create_private_dir(dir.path())?;
    let file = dir.path().join("config.toml");
    write_private_file(
        &file,
        old.as_str()
            .ok_or_else(|| Error::Storage("invalid configuration response".into()))?,
    )?;
    loop {
        if !std::process::Command::new(program)
            .args(args)
            .arg(&file)
            .status()
            .map_err(io_error)?
            .success()
        {
            return Err(Error::Usage("editor failed".into()).into());
        }
        let text = fs::read_to_string(&file).map_err(io_error)?;
        req.body = Body::Admin(Admin::ConfigSet { text });
        match call(socket, &req).await {
            Err(error) if io::stdin().is_terminal() => {
                crate::output::error(&error, false);
                let _ = write!(io::stderr(), "Edit again? [y/N] ");
                let mut answer = String::new();
                io::stdin().read_line(&mut answer).map_err(io_error)?;
                if !answer.trim().eq_ignore_ascii_case("y") {
                    return Err(error);
                }
            }
            other => return other,
        }
    }
}

pub async fn run(root: &ArgMatches) -> Result<Value> {
    let mut m = root;
    let mut path = Vec::new();
    while let Some((name, sub)) = m.subcommand() {
        path.push(name);
        m = sub;
    }
    let env = Env::process();
    let socket =
        string(root, "socket").map_or_else(|| socket_path(&env), |s| Ok(PathBuf::from(s)))?;
    let origin = WireOrigin {
        interface: Interface::Cli,
        client: None,
        actor: string(root, "actor"),
        reason: m.try_get_one::<String>("reason").ok().flatten().cloned(),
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
            return edit(&socket, req, runtime).await;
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
