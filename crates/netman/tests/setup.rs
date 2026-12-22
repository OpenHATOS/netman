use std::{
    fs,
    io::{BufRead, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

struct ServiceChild(std::process::Child);

impl Drop for ServiceChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Fixture {
    dir: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_netman"));
        for key in [
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
        ] {
            cmd.env(key, self.dir.path());
        }
        cmd.env("PATH", self.dir.path());
        cmd
    }
    fn stub(&self, name: &str, script: &str) {
        let path = self.dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fn init(&self) -> Output {
        self.cmd()
            .args([
                "init",
                "--serial",
                "123",
                "--slot",
                "1",
                "--url",
                "https://example.invalid",
                "--no-systemd",
            ])
            .output()
            .unwrap()
    }
}
fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn init_refuses_existing_files() {
    let f = Fixture::new();
    let config = f.dir.path().join("netman");
    fs::create_dir(&config).unwrap();
    fs::write(config.join("keys.toml"), "existing").unwrap();
    let output = f.init();
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("already exist"),
        "{}",
        stderr(&output)
    );
    assert_eq!(
        fs::read_to_string(config.join("keys.toml")).unwrap(),
        "existing"
    );
    assert!(!config.join("config.toml.age").exists());
    assert!(
        stderr(&output).contains("keys.toml")
            && stderr(&output).contains("incomplete")
            && stderr(&output).contains("move")
    );
}

#[test]
fn init_without_a_matching_slot_prints_the_generate_command() {
    let f = Fixture::new();
    f.stub("age-plugin-yubikey", "#!/bin/sh\nexit 1\n");
    let output = f.init();
    assert!(!output.status.success());
    let message = stderr(&output);
    assert!(
        message.contains("age-plugin-yubikey --generate")
            && message.contains("--serial 123")
            && message.contains("--slot <EMPTY SLOT>")
            && message.contains("--type tag --name netman --pin-policy never --touch-policy never"),
        "{message}"
    );
    assert!(!message.contains("--force"));
    assert!(!f.dir.path().join("netman").exists());
}

#[test]
fn init_without_plugin_fails_before_writing() {
    let f = Fixture::new();
    let output = f.init();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("age-plugin-yubikey"));
    assert!(!f.dir.path().join("netman").exists());
}

#[test]
fn service_rejects_insecure_socket_directory() {
    let f = Fixture::new();
    let dir = f.dir.path().join("unsafe");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let output = f
        .cmd()
        .arg("--config-dir")
        .arg(&dir)
        .arg("--db")
        .arg(dir.join("db"))
        .arg("--socket")
        .arg(dir.join("socket"))
        .args(["service", "run"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let message = stderr(&output);
    assert!(
        message.contains("0700") && message.contains("chmod"),
        "{message}"
    );
    assert!(!dir.join("socket").exists());
    assert_eq!(
        fs::metadata(dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(!f.dir.path().join("netman").exists());
}

#[test]
fn service_uses_activated_socket_and_stops() {
    let f = Fixture::new();
    let socket = f.dir.path().join("activated.sock");
    // Python owns the listening fd, makes it inheritable, and execs netman
    // with LISTEN_PID matching the resulting process.
    let mut child = f.cmd();
    let config = f.dir.path().join("config");
    let data = f.dir.path().join("data");
    child
        .env("XDG_CONFIG_HOME", &config)
        .env("XDG_DATA_HOME", &data);
    let Some(python) = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join("python3"))
            .find(|path| {
                path.metadata()
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
    }) else {
        eprintln!("skipping socket activation test: python3 not found in PATH");
        return;
    };
    let mut process = Command::new(python);
    for (key, value) in child.get_envs() {
        process.env(key, value.unwrap());
    }
    let mut child = ServiceChild(
        process
            .args([
                "-c",
                r"
import os, socket, sys
s = socket.socket(socket.AF_UNIX)
s.bind(sys.argv[1])
s.listen()
if s.fileno() != 3:
    os.dup2(s.fileno(), 3)
os.set_inheritable(3, True)
os.environ['LISTEN_PID'] = str(os.getpid())
os.environ['LISTEN_FDS'] = '1'
os.execv(sys.argv[2], [sys.argv[2], 'service', 'run'])
",
            ])
            .arg(&socket)
            .arg(env!("CARGO_BIN_EXE_netman"))
            .spawn()
            .unwrap(),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !Path::new(&socket).exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    stop_service(&socket);
    while std::time::Instant::now() < deadline {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            assert!(!f.dir.path().join("netman/netman.sock").exists());
            for directory in [config.join("netman"), data.join("netman")] {
                assert_eq!(
                    fs::metadata(directory).unwrap().permissions().mode() & 0o777,
                    0o700
                );
            }
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("activated service did not exit");
}

fn stop_service(socket: &Path) {
    // Send a Stop directly so the test does not create a hold file.
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    let request = netman_core::protocol::WireRequest {
        version: netman_core::protocol::PROTOCOL_VERSION,
        controller: None,
        origin: netman_core::protocol::WireOrigin {
            interface: netman_core::store::Interface::Cli,
            client: None,
            actor: None,
            reason: None,
        },
        body: netman_core::protocol::Body::Admin(netman_core::protocol::Admin::Stop),
    };
    writeln!(stream, "{}", serde_json::to_string(&request).unwrap()).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let mut reply = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut reply)
        .unwrap();
    assert!(reply.contains("stopped"), "{reply}");
}

fn successful_plugin(path: &Path) {
    let identity = age::plugin::Identity::default_for_plugin("yubikey").unwrap();
    // Public recipient test vector, no physical key is used.
    let recipient = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e";
    fs::write(path, format!("#!/bin/sh\ncase \"$1\" in\n--identity) printf '%s\\n' '# PIN policy: Never' '# Touch policy: Never' '{identity}' ;;\n--list) printf '%s\\n' '{recipient}' ;;\n*) exit 1 ;;\nesac\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn unit_files_are_exact() {
    let f = Fixture::new();
    let plugin = f.dir.path().join("bin with %$\"\\");
    fs::create_dir(&plugin).unwrap();
    successful_plugin(&plugin.join("age-plugin-yubikey"));
    let log = f.dir.path().join("systemctl.log");
    f.stub(
        "systemctl",
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\n",
    );
    let path = std::env::join_paths([&plugin, &f.dir.path().to_path_buf()]).unwrap();
    let binary = f.dir.path().join("netman binary %$\"\\");
    fs::copy(env!("CARGO_BIN_EXE_netman"), &binary).unwrap();
    let mut cmd = Command::new(&binary);
    for (key, value) in f.cmd().get_envs() {
        cmd.env(key, value.unwrap());
    }
    let config = f.dir.path().join("config %$\"\\");
    let db = f.dir.path().join("database %$\"\\").join("db");
    let output = cmd
        .arg("--config-dir")
        .arg(&config)
        .arg("--db")
        .arg(&db)
        .env("SYSTEMCTL_LOG", &log)
        .env("PATH", path)
        .args([
            "init",
            "--serial",
            "123",
            "--slot",
            "1",
            "--url",
            "https://example.invalid",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        fs::read_to_string(log).unwrap(),
        "--user is-enabled --quiet netman.socket\n--user is-active --quiet netman.socket\n--user daemon-reload\n--user enable --now netman.socket\n"
    );
    let units = f.dir.path().join("systemd/user");
    assert_eq!(
        fs::read_to_string(units.join("netman.socket")).unwrap(),
        "[Unit]\nDescription=Netman socket\n\n[Socket]\nListenStream=%t/netman/netman.sock\nSocketMode=0600\nDirectoryMode=0700\n\n[Install]\nWantedBy=sockets.target\n"
    );
    let exe = fs::canonicalize(&binary).unwrap();
    let escaped = |path: &Path| {
        path.display()
            .to_string()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
    };
    let exec = |path: &Path| escaped(path).replace('$', "$$");
    assert_eq!(
        fs::read_to_string(units.join("netman.service")).unwrap(),
        format!(
            "[Unit]\nDescription=Netman service\nStartLimitIntervalSec=0\n\n[Service]\nExecStart=\"{}\" service run --config-dir \"{}\" --db \"{}\"\nEnvironment=\"PATH={}:/usr/local/bin:/usr/bin:/bin\"\nLimitCORE=0\nNoNewPrivileges=yes\n",
            escaped(&exe),
            exec(&config),
            exec(&db),
            escaped(&plugin)
        )
    );
}

#[test]
fn init_rolls_back_after_systemctl_failure() {
    let f = Fixture::new();
    successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
    f.stub("systemctl", "#!/bin/sh\n[ \"$2\" != enable ]\n");
    let output = f
        .cmd()
        .args([
            "init",
            "--serial",
            "123",
            "--slot",
            "1",
            "--url",
            "https://example.invalid",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("systemctl"));
    for name in [
        "netman/config.toml.age",
        "netman/keys.toml",
        "systemd/user/netman.socket",
        "systemd/user/netman.service",
    ] {
        assert!(!f.dir.path().join(name).exists(), "{name} remains");
    }
}

fn init_args(cmd: &mut Command) -> &mut Command {
    cmd.args([
        "init",
        "--serial",
        "123",
        "--slot",
        "1",
        "--url",
        "https://example.invalid",
    ])
}

#[test]
fn init_override_directories_and_next_steps() {
    let f = Fixture::new();
    successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
    let config = f.dir.path().join("new/config");
    let data = f.dir.path().join("existing");
    fs::create_dir(&data).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
    let output = init_args(&mut f.cmd())
        .arg("--config-dir")
        .arg(&config)
        .arg("--db")
        .arg(data.join("db"))
        .args(["--no-systemd", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        fs::metadata(&config).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&data).unwrap().permissions().mode() & 0o777,
        0o755
    );
    for file in ["keys.toml", "config.toml.age"] {
        assert_eq!(
            fs::metadata(config.join(file))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["initialized"], true);
    assert!(
        json["next_steps"]
            .to_string()
            .contains("netman secret set home-api-key")
    );
    assert!(
        json["next_steps"]
            .to_string()
            .contains("netman config check")
    );
    assert!(json["warnings"].to_string().contains("netman key add"));
}

#[test]
fn invalid_override_does_not_create_other_directories() {
    let f = Fixture::new();
    successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
    let config = f.dir.path().join("new");
    let data = f.dir.path().join("bad");
    std::os::unix::fs::symlink(f.dir.path(), &data).unwrap();
    for command in ["init", "service"] {
        let mut cmd = f.cmd();
        cmd.arg("--config-dir")
            .arg(&config)
            .arg("--db")
            .arg(data.join("db"));
        if command == "init" {
            init_args(&mut cmd).arg("--no-systemd");
        } else {
            cmd.args(["service", "run"]);
        }
        let output = cmd.output().unwrap();
        assert!(!output.status.success());
        assert!(!config.exists());
    }
}

#[test]
fn init_refuses_socket_override_and_existing_units() {
    let f = Fixture::new();
    successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
    let output = init_args(&mut f.cmd())
        .arg("--socket")
        .arg(f.dir.path().join("socket"))
        .arg("--no-systemd")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!f.dir.path().join("netman").exists());
    let units = f.dir.path().join("systemd/user");
    fs::create_dir_all(&units).unwrap();
    for name in ["netman.socket", "netman.service"] {
        let unit = units.join(name);
        fs::write(&unit, "existing").unwrap();
        let output = init_args(&mut f.cmd()).output().unwrap();
        assert!(!output.status.success());
        assert!(stderr(&output).contains(name));
        assert_eq!(fs::read_to_string(&unit).unwrap(), "existing");
        fs::remove_file(unit).unwrap();
    }
}

#[test]
fn init_interrupted_during_systemctl_rolls_back() {
    let f = Fixture::new();
    successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
    f.stub(
        "systemctl",
        "#!/bin/sh\nif [ \"$2\" = enable ]; then kill -TERM \"$PPID\"; fi\n",
    );
    let output = init_args(&mut f.cmd()).output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("interrupt"));
    assert!(!f.dir.path().join("netman").exists());
    assert!(!f.dir.path().join("systemd").exists());
}

#[test]
fn systemctl_error_includes_clean_first_line() {
    let f = Fixture::new();
    successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
    f.stub(
        "systemctl",
        "#!/bin/sh\nprintf '\x1b[31mfailed to connect\x1b[0m\nsecond line\n' >&2\nexit 1\n",
    );
    let output = init_args(&mut f.cmd()).arg("--json").output().unwrap();
    let message = stderr(&output);
    assert!(message.contains("failed to connect"), "{message}");
    assert!(!message.contains("second line") && !message.contains("31m"));
}

#[test]
fn service_override_without_runtime() {
    let f = Fixture::new();
    let socket = f.dir.path().join("runtime/socket");
    let config = f.dir.path().join("config");
    let data = f.dir.path().join("data");
    fs::create_dir(&data).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
    let mut child = ServiceChild(
        f.cmd()
            .env_remove("XDG_RUNTIME_DIR")
            .args(["service", "run", "--config-dir"])
            .arg(&config)
            .arg("--db")
            .arg(data.join("db"))
            .arg("--socket")
            .arg(&socket)
            .spawn()
            .unwrap(),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while (!socket.exists() || !config.exists()) && std::time::Instant::now() < deadline {
        assert!(child.0.try_wait().unwrap().is_none());
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(socket.exists());
    assert_eq!(
        fs::metadata(config).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(data).unwrap().permissions().mode() & 0o777,
        0o755
    );
    stop_service(&socket);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("service did not stop");
}

#[test]
fn custom_xdg_paths_are_forwarded_to_unit() {
    for (custom_config, custom_data) in [(true, false), (false, true), (false, false)] {
        let f = Fixture::new();
        successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
        f.stub("systemctl", "#!/bin/sh\nexit 0\n");
        let config = f.dir.path().join(if custom_config {
            "custom-config"
        } else {
            ".config"
        });
        let data = f.dir.path().join(if custom_data {
            "custom-data"
        } else {
            ".local/share"
        });
        let output = init_args(&mut f.cmd())
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_DATA_HOME", &data)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        let text = String::from_utf8_lossy(&output.stdout);
        for command in [
            "netman secret set home-api-key",
            "netman config check",
            "netman key add",
        ] {
            assert!(text.contains(command), "{text}");
        }
        let unit = fs::read_to_string(config.join("systemd/user/netman.service")).unwrap();
        assert_eq!(
            unit.contains(&format!(
                "--config-dir \"{}\"",
                config.join("netman").display()
            )),
            custom_config,
            "{unit}"
        );
        assert_eq!(
            unit.contains(&format!(
                "--db \"{}\"",
                data.join("netman/netman.db").display()
            )),
            custom_data,
            "{unit}"
        );
        assert_eq!(unit.contains("--config-dir"), custom_config);
        assert_eq!(unit.contains("--db"), custom_data);
    }
}

#[test]
fn init_no_systemd_ignores_existing_units() {
    let f = Fixture::new();
    successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
    let units = f.dir.path().join("systemd/user");
    fs::create_dir_all(&units).unwrap();
    for name in ["netman.socket", "netman.service"] {
        fs::write(units.join(name), "existing").unwrap();
    }
    let output = f.init();
    assert!(output.status.success(), "{}", stderr(&output));
    for name in ["netman.socket", "netman.service"] {
        assert_eq!(fs::read_to_string(units.join(name)).unwrap(), "existing");
    }
}

#[test]
fn service_refused_folder_leaves_no_socket() {
    let f = Fixture::new();
    let parent = f.dir.path().join("read-only");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).unwrap();
    let socket = f.dir.path().join("runtime/socket");
    let output = f
        .cmd()
        .arg("--socket")
        .arg(&socket)
        .arg("--config-dir")
        .arg(parent.join("config"))
        .args(["service", "run"])
        .output()
        .unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("local setup operation failed"));
    assert!(!socket.exists());
}

#[test]
fn existing_vault_installs_only_missing_units() {
    let f = Fixture::new();
    let config = f.dir.path().join("netman");
    fs::create_dir(&config).unwrap();
    fs::write(config.join("keys.toml"), "existing keys").unwrap();
    fs::write(config.join("config.toml.age"), "existing vault").unwrap();
    let result = f.init();
    let message = stderr(&result);
    assert!(message.contains("only copy") && message.contains("--units-only"));
    assert!(!message.contains("remove"));
    successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
    f.stub("systemctl", "#!/bin/sh\nexit 0\n");
    let units = f.dir.path().join("systemd/user");
    fs::create_dir_all(&units).unwrap();
    fs::write(units.join("netman.socket"), "existing socket unit").unwrap();
    let output = f.cmd().args(["init", "--units-only"]).output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        fs::read_to_string(units.join("netman.socket")).unwrap(),
        "existing socket unit"
    );
    assert!(units.join("netman.service").exists());
    assert_eq!(
        fs::read_to_string(config.join("config.toml.age")).unwrap(),
        "existing vault"
    );
}

#[test]
fn setup_rollback_preserves_prior_socket_state() {
    for (enabled, active, changed) in [
        (false, false, false),
        (false, false, true),
        (true, false, true),
        (false, true, true),
        (true, true, true),
    ] {
        let f = Fixture::new();
        successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
        let log = f.dir.path().join("systemctl.log");
        let marker = f.dir.path().join("started");
        f.stub("systemctl", &format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\ncase \"$2\" in\nis-enabled) [ -f \"$MARKER\" ] && exit 0; exit {} ;;\nis-active) [ -f \"$MARKER\" ] && exit 0; exit {} ;;\nenable) {}; exit 1 ;;\nesac\n", i32::from(!enabled), if active {0} else {3}, if changed { "printf started > \"$MARKER\"" } else { ":" }));
        let output = init_args(&mut f.cmd())
            .env("SYSTEMCTL_LOG", &log)
            .env("MARKER", marker)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let log = fs::read_to_string(log).unwrap();
        assert_eq!(log.contains("disable"), changed && !enabled, "{log}");
        assert_eq!(
            log.contains("stop netman.socket netman.service"),
            changed && !active,
            "{log}"
        );
        if changed && !active {
            assert!(
                log.find("stop netman.socket netman.service").unwrap()
                    < log.rfind("daemon-reload").unwrap()
            );
        }
    }
}

#[test]
fn setup_keeps_files_when_rollback_cannot_determine_socket_state() {
    let f = Fixture::new();
    successful_plugin(&f.dir.path().join("age-plugin-yubikey"));
    let marker = f.dir.path().join("attempted");
    f.stub("systemctl", "#!/bin/sh\ncase \"$2\" in\nis-enabled) exit 1 ;;\nis-active) if [ -f \"$MARKER\" ]; then printf 'bus unavailable\\n' >&2; exit 1; fi; exit 3 ;;\nenable) printf attempted > \"$MARKER\"; exit 1 ;;\nesac\n");
    let output = init_args(&mut f.cmd())
        .env("MARKER", marker)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("bus unavailable"));
    assert!(f.dir.path().join("netman/config.toml.age").exists());
    assert!(f.dir.path().join("systemd/user/netman.socket").exists());
}
