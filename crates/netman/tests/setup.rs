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
}

#[test]
fn init_without_a_matching_slot_prints_the_generate_command() {
    let f = Fixture::new();
    f.stub("age-plugin-yubikey", "#!/bin/sh\nexit 1\n");
    let output = f.init();
    assert!(!output.status.success());
    let message = stderr(&output);
    assert!(message.contains("age-plugin-yubikey --generate --type tag --name netman --pin-policy never --touch-policy never"), "{message}");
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
    let mut process = Command::new("/usr/bin/python3");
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
    // Send a Stop directly so the test does not create a hold file.
    let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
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
    let plugin = f.dir.path().join("bin with %");
    fs::create_dir(&plugin).unwrap();
    successful_plugin(&plugin.join("age-plugin-yubikey"));
    let log = f.dir.path().join("systemctl.log");
    f.stub(
        "systemctl",
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\n",
    );
    let path = std::env::join_paths([&plugin, &f.dir.path().to_path_buf()]).unwrap();
    let binary = f.dir.path().join("netman binary %");
    fs::copy(env!("CARGO_BIN_EXE_netman"), &binary).unwrap();
    let mut cmd = Command::new(&binary);
    for (key, value) in f.cmd().get_envs() {
        cmd.env(key, value.unwrap());
    }
    let output = cmd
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
        "--user daemon-reload\n--user enable --now netman.socket\n"
    );
    let units = f.dir.path().join("systemd/user");
    assert_eq!(
        fs::read_to_string(units.join("netman.socket")).unwrap(),
        "[Unit]\nDescription=Netman socket\n\n[Socket]\nListenStream=%t/netman/netman.sock\nSocketMode=0600\nDirectoryMode=0700\n\n[Install]\nWantedBy=sockets.target\n"
    );
    let exe = fs::canonicalize(&binary).unwrap();
    assert_eq!(
        fs::read_to_string(units.join("netman.service")).unwrap(),
        format!(
            "[Unit]\nDescription=Netman service\nStartLimitIntervalSec=0\n\n[Service]\nExecStart=\"{}\" service run\nEnvironment=\"PATH={}:/usr/local/bin:/usr/bin:/bin\"\nLimitCORE=0\nNoNewPrivileges=yes\n",
            exe.display().to_string().replace('%', "%%"),
            plugin.display().to_string().replace('%', "%%")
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
