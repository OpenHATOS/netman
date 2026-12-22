#[path = "support/mcp.rs"]
mod mcp_session;
use age::x25519::Identity;
use netman_core::{
    error::{Error, Result},
    protocol::{Admin, Body, PROTOCOL_VERSION, WireOrigin, WireRequest, WireResponse},
    store::Interface,
};
use netman_service::{
    keys::{EnrolledKey, KeyFile},
    lifecycle::{ServiceOptions, listener, run},
    vault::{KeySource, Presence, Vault, VaultPaths},
};
use std::{
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    task::JoinHandle,
};
use zeroize::Zeroizing;

struct Software {
    identity: Identity,
    plugged: Arc<AtomicBool>,
    other: Identity,
    other_plugged: Arc<AtomicBool>,
    hangs: Arc<AtomicBool>,
}
struct Plugged(Arc<AtomicBool>, Arc<AtomicBool>);
impl Presence for Plugged {
    fn is_present(&self) -> bool {
        while self.1.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.0.load(Ordering::SeqCst)
    }
}
impl KeySource for Software {
    fn unlock(
        &self,
        keys: &KeyFile,
        ciphertext: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, EnrolledKey, Box<dyn Presence>)> {
        let (identity, plugged, key) = [
            (&self.identity, &self.plugged),
            (&self.other, &self.other_plugged),
        ]
        .into_iter()
        .filter(|(_, plugged)| plugged.load(Ordering::SeqCst))
        .find_map(|(identity, plugged)| {
            keys.keys
                .iter()
                .find(|k| k.recipient == identity.to_public().to_string())
                .map(|key| (identity, plugged, key))
        })
        .ok_or_else(|| Error::Locked("test key absent".into()))?;
        let mut bytes = Zeroizing::new(Vec::new());
        age::Decryptor::new(ciphertext)
            .unwrap()
            .decrypt([identity as &dyn age::Identity].into_iter())
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        Ok((
            bytes,
            key.clone(),
            Box::new(Plugged(plugged.clone(), self.hangs.clone())),
        ))
    }
    #[allow(deprecated)] // Only software keys are generated in this fixture.
    fn read_slot(&self, serial: u32, slot: u8, label: &str) -> Result<EnrolledKey> {
        Ok(entry(&Identity::generate(), serial, slot, label))
    }
}
fn entry(identity: &Identity, serial: u32, slot: u8, label: &str) -> EnrolledKey {
    EnrolledKey {
        serial,
        slot,
        label: label.into(),
        identity: format!("software-{serial}"),
        recipient: identity.to_public().to_string(),
    }
}
const CONFIG: &str = "[controllers.lab]\nvendor = \"unifi\"\nurl = \"http://127.0.0.1:9\"\napi_key_secret = \"lab-key\"\n";
struct Fixture {
    dir: tempfile::TempDir,
    source: Arc<Software>,
    options: ServiceOptions,
}
impl Fixture {
    #[allow(deprecated)] // Software-only X25519 fixture.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let identity = Identity::generate();
        let other = Identity::generate();
        let keys = KeyFile {
            keys: vec![entry(&identity, 1, 1, "first")],
        };
        let paths = VaultPaths {
            keys: dir.path().join("keys.toml"),
            config: dir.path().join("config.age"),
        };
        Vault::create(&paths, keys, CONFIG).unwrap();
        let options = ServiceOptions {
            paths,
            db: dir.path().join("data/db"),
            hold_file: Some(dir.path().join("hold")),
            idle: Duration::from_secs(5),
            poll: Duration::from_millis(20),
        };
        let source = Arc::new(Software {
            identity,
            plugged: Arc::new(AtomicBool::new(true)),
            other,
            other_plugged: Arc::new(AtomicBool::new(true)),
            hangs: Arc::new(AtomicBool::new(false)),
        });
        let invented = ["invented", "key"].join("-");
        Vault::unlock(&options.paths, source.as_ref())
            .unwrap()
            .set_secret("lab-key", invented.into())
            .unwrap();
        Self {
            dir,
            source,
            options,
        }
    }
    fn socket(&self) -> std::path::PathBuf {
        self.dir.path().join("runtime/socket")
    }
    fn start(&self) -> JoinHandle<Result<()>> {
        let listener = listener(&self.socket()).unwrap();
        tokio::spawn(run(listener, self.source.clone(), self.options.clone()))
    }
    fn default_cmd(&self) -> std::process::Command {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_netman"));
        for key in [
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
        ] {
            cmd.env(key, self.dir.path());
        }
        cmd
    }
    fn cmd(&self) -> std::process::Command {
        let mut cmd = self.default_cmd();
        cmd.arg("--socket").arg(self.socket());
        cmd
    }
    async fn cli(&self, args: &[&str]) -> std::process::Output {
        let mut cmd = self.cmd();
        cmd.args(args);
        tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap()
    }
    async fn request(&self, body: Body) -> WireResponse {
        let request = WireRequest {
            version: PROTOCOL_VERSION,
            controller: None,
            origin: WireOrigin {
                interface: Interface::Cli,
                client: None,
                actor: None,
                reason: None,
            },
            body,
        };
        self.raw(&serde_json::to_string(&request).unwrap()).await
    }
    async fn raw(&self, line: &str) -> WireResponse {
        let mut stream = UnixStream::connect(self.socket()).await.unwrap();
        stream
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).await.unwrap();
        serde_json::from_str(&reply).unwrap()
    }
    async fn admin(&self, admin: Admin) -> WireResponse {
        self.request(Body::Admin(admin)).await
    }
}
async fn mock_fixture() -> (Fixture, wiremock::MockServer, JoinHandle<Result<()>>) {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };
    let mock = MockServer::start().await;
    Mock::given(method("GET")).and(path("/proxy/network/api/s/default/rest/networkconf"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"meta":{"rc":"ok"},"data":[{"_id":"one","name":"lab-net","purpose":"corporate","vlan":42,"unwanted":"omit-me","ip_subnet":"10.4.0.1/24","enabled":true,"nested":{"x":1}},{"_id":"two","name":"duplicate","purpose":"corporate"},{"_id":"three","name":"duplicate","purpose":"corporate"}]}))).mount(&mock).await;
    let f = Fixture::new();
    let task = f.start();
    assert!(matches!(
        f.admin(Admin::ConfigSet {
            text: CONFIG.replace("http://127.0.0.1:9", &mock.uri())
        })
        .await,
        WireResponse::Ok(_)
    ));
    (f, mock, task)
}
fn stdout(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn stderr(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}
#[tokio::test]
async fn lists_networks_as_table_and_json() {
    let (f, _mock, _task) = mock_fixture().await;
    let o = f.cli(&["networks", "list", "--json"]).await;
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()["items"][0]["name"],
        "lab-net"
    );
    let o = f.cli(&["networks", "list"]).await;
    assert!(
        stdout(&o).contains("lab-net")
            && stdout(&o).to_lowercase().contains("vlan")
            && stdout(&o).to_lowercase().contains("name")
    );
    let text = stdout(&o);
    assert!(!text.contains('\t') && !text.contains("unwanted") && !text.contains("nested"));
    assert!(text.contains("ip_subnet") && text.contains("purpose"));
    assert!(text.lines().next().unwrap().contains("id  "));
}
#[tokio::test]
async fn not_found_exits_1_with_empty_stdout() {
    let (f, _mock, _task) = mock_fixture().await;
    let o = f.cli(&["networks", "show", "unknown"]).await;
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(o.stdout, [] as [u8; 0]);
}
#[tokio::test]
async fn unknown_flag_exits_2() {
    let f = Fixture::new();
    assert_eq!(f.cli(&["--bogus"]).await.status.code(), Some(2));
}
#[tokio::test]
async fn ambiguous_name_exits_2_and_lists_ids() {
    let (f, _mock, _task) = mock_fixture().await;
    let o = f.cli(&["networks", "show", "duplicate"]).await;
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("two") && stderr(&o).contains("three"));
}
#[tokio::test]
async fn locked_exits_7_and_says_to_plug_in_the_key() {
    let f = Fixture::new();
    f.source.plugged.store(false, Ordering::SeqCst);
    let _task = f.start();
    let o = f.cli(&["config", "show"]).await;
    assert_eq!(o.status.code(), Some(7));
    assert!(stderr(&o).contains("plug in"));
}
#[tokio::test]
async fn no_socket_says_how_to_start_the_service() {
    let f = Fixture::new();
    let o = f.cli(&["networks", "list"]).await;
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("netman init") && stderr(&o).contains("netman status"));
    let mut cmd = f.cmd();
    cmd.args(["networks", "list"]).env_remove("XDG_RUNTIME_DIR");
    let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("netman init") && stderr(&o).contains("netman status"));
}
#[tokio::test]
async fn json_errors_are_structured() {
    let (f, _mock, _task) = mock_fixture().await;
    let o = f.cli(&["networks", "show", "unknown", "--json"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
    assert_eq!(v["error"]["code"], "not_found");
    assert!(v["error"]["message"].is_string());
}
#[tokio::test]
async fn secret_list_shows_names_only() {
    let f = Fixture::new();
    let _task = f.start();
    let o = f.cli(&["secret", "list"]).await;
    assert!(o.status.success());
    assert_eq!(stdout(&o).trim(), "lab-key");
}
#[tokio::test]
async fn status_warns_with_one_key() {
    let f = Fixture::new();
    let _task = f.start();
    let o = f.cli(&["status"]).await;
    assert!(o.status.success());
    assert!(stdout(&o).contains("only one enrolled key"));
    assert!(!stdout(&o).contains("database missing"));
    assert!(stdout(&o).contains("database has not been opened"));
}
#[test]
fn help_covers_every_operation() {
    let f = Fixture::new();
    for op in netman_core::catalog::OPS {
        let o = f.cmd().args(op.cli_path()).arg("--help").output().unwrap();
        assert!(o.status.success());
        assert!(stdout(&o).contains(op.description));
    }
}
#[tokio::test]
async fn config_check_reports_version_and_site() {
    let (f, mock, _task) = mock_fixture().await;
    mount_info(&mock, "11.1.61", "default").await;
    let o = f.cli(&["config", "check"]).await;
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("11.1.61") && stdout(&o).contains("site-1"));
}
async fn mount_info(mock: &wiremock::MockServer, version: &str, site: &str) {
    use wiremock::{Mock, ResponseTemplate, matchers::path};
    for (endpoint, body) in [
        ("info", serde_json::json!({"applicationVersion":version})),
        (
            "sites",
            serde_json::json!({"data":[{"id":"site-1","internalReference":site}],"totalCount":1}),
        ),
    ] {
        Mock::given(path(format!("/proxy/network/integration/v1/{endpoint}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(mock)
            .await;
    }
}

async fn edit(valid: bool) {
    use std::os::unix::fs::PermissionsExt;
    let (f, first, _task) = mock_fixture().await;
    let second = wiremock::MockServer::start().await;
    mount_info(&first, "11.1.61", "default").await;
    mount_info(&second, "11.1.62", "branch").await;
    let before = f.cli(&["config", "check"]).await;
    assert!(stdout(&before).contains("11.1.61"));
    let original = CONFIG.replace("http://127.0.0.1:9", &first.uri());
    let editor = f.dir.path().join("editor");
    let script = if valid {
        "#!/bin/sh\nprintf '\\nsite = \"branch\"\\n' >> \"$1\"\n"
    } else {
        "#!/bin/sh\nprintf '\\ninvalid!!!\\n' >> \"$1\"\n"
    };
    let script = if valid {
        script.replace(
            "printf",
            &format!(
                "sed -i 's|{}|{}|' \"$1\"\nprintf",
                first.uri(),
                second.uri()
            ),
        )
    } else {
        script.to_owned()
    };
    let script = script.replace(
        "#!/bin/sh\n",
        "#!/bin/sh\ntest \"$(stat -c %a \"$1\")\" = 600 || exit 1\n",
    );
    std::fs::write(&editor, script).unwrap();
    std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut cmd = f.cmd();
    cmd.args(["config", "edit"])
        .env("EDITOR", &editor)
        .env_remove("VISUAL");
    if !valid {
        cmd.arg("--json");
    }
    let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert_eq!(o.status.success(), valid, "{}", stderr(&o));
    assert_eq!(
        std::fs::read_dir(f.dir.path().join("netman"))
            .unwrap()
            .count(),
        0
    );
    let WireResponse::Ok(v) = f.admin(Admin::ConfigShow).await else {
        panic!("config show failed")
    };
    if valid {
        assert!(v.as_str().unwrap().contains("branch"));
        let after = f.cli(&["config", "check"]).await;
        assert!(after.status.success(), "{}", stderr(&after));
        assert!(stdout(&after).contains("11.1.62"));
        assert_eq!(second.received_requests().await.unwrap().len(), 2);
    } else {
        assert_eq!(v, original);
        let error: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
        assert_eq!(error["error"]["code"], "config");
        assert_eq!(error["error"]["details"]["config_rejected"], true);
        assert!(!stderr(&o).contains("editor failed"));
    }
}
#[tokio::test]
async fn config_edit_applies_a_valid_edit() {
    edit(true).await;
}
#[tokio::test]
async fn config_edit_rejects_an_invalid_edit() {
    edit(false).await;
}
#[tokio::test]
async fn secret_set_reads_stdin_or_env_and_never_echoes() {
    use std::{io::Write, process::Stdio};
    let (f, mock, _task) = mock_fixture().await;
    let value = ["invented", "secret"].join("-");
    let mut cmd = f.cmd();
    cmd.args(["secret", "set", "lab-key"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let input = value.clone();
    let o = tokio::task::spawn_blocking(move || {
        let mut child = cmd.spawn().unwrap();
        writeln!(child.stdin.take().unwrap(), "{input}").unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(o.status.success());
    assert!(!stdout(&o).contains(&value) && !stderr(&o).contains(&value));
    let o = f.cli(&["networks", "list"]).await;
    assert!(o.status.success(), "{}", stderr(&o));
    let requests = mock.received_requests().await.unwrap();
    assert_eq!(
        requests.last().unwrap().headers.get("X-API-KEY").unwrap(),
        value.as_str()
    );
    let mut cmd = f.cmd();
    cmd.args(["secret", "set", "env-name", "--from-env", "EXAMPLE_VALUE"])
        .env("EXAMPLE_VALUE", &value);
    let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert!(o.status.success());
    assert!(!stdout(&o).contains(&value) && !stderr(&o).contains(&value));
    let o = f.cli(&["secret", "list"]).await;
    assert!(stdout(&o).contains("lab-key") && stdout(&o).contains("env-name"));
}
#[tokio::test]
async fn closed_pipe_is_quiet() {
    use std::process::Stdio;
    let (f, mock, _task) = mock_fixture().await;
    let mut cmd = f.cmd();
    cmd.args(["networks", "list"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let o = tokio::task::spawn_blocking(move || {
        let mut child = cmd.spawn().unwrap();
        drop(child.stdout.take());
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(o.status.success());
    assert!(!stderr(&o).contains("panicked"));
    assert!(!mock.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn every_service_error_code_is_preserved() {
    let f = Fixture::new();
    let listener = listener(&f.socket()).unwrap();
    let codes = [
        ("usage", 2),
        ("config", 1),
        ("not_found", 1),
        ("ambiguous", 2),
        ("unsupported", 1),
        ("vendor", 1),
        ("conflict", 4),
        ("outcome_unknown", 5),
        ("unsettled", 5),
        ("refused", 6),
        ("protected", 6),
        ("lock_timeout", 1),
        ("storage", 1),
        ("locked", 7),
    ];
    let task = tokio::spawn(async move {
        for (code, exit_code) in codes {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            let reply = WireResponse::Err {
                code: code.into(),
                exit_code,
                message: "bad\x1b[31m message".into(),
                details: serde_json::json!({"id":"fixture"}),
            };
            reader
                .get_mut()
                .write_all(format!("{}\n", serde_json::to_string(&reply).unwrap()).as_bytes())
                .await
                .unwrap();
        }
    });
    for (code, exit) in codes {
        let o = f.cli(&["networks", "list", "--json"]).await;
        assert_eq!(o.status.code(), Some(i32::from(exit)));
        assert_eq!(o.stdout, [] as [u8; 0]);
        let v: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
        assert_eq!(v["error"]["code"], code);
        assert_eq!(v["error"]["details"]["id"], "fixture");
        assert_eq!(v["error"]["message"], "bad\x1b[31m message");
    }
    task.await.unwrap();
}

#[tokio::test]
async fn lock_without_service_and_status() {
    let f = Fixture::new();
    assert!(f.cli(&["lock"]).await.status.success());
    assert!(f.dir.path().join("netman/locked").exists());
    let o = f.cli(&["status", "--json"]).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()["locked"],
        true
    );
    assert!(f.cli(&["unlock"]).await.status.success());
    assert!(!f.dir.path().join("netman/locked").exists());
}

#[tokio::test]
async fn incompatible_response_says_restart() {
    let f = Fixture::new();
    let listener = listener(&f.socket()).unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        reader.read_line(&mut String::new()).await.unwrap();
        reader
            .get_mut()
            .write_all(b"{\"version\":99,\"Ok\":null}\n")
            .await
            .unwrap();
    });
    let o = f.cli(&["networks", "list"]).await;
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("restart the service"));
    task.await.unwrap();
}

#[tokio::test]
async fn terminal_control_sequences_are_removed_from_text() {
    let f = Fixture::new();
    let listener = listener(&f.socket()).unwrap();
    let worker = tokio::spawn(async move {
        for reply in [
            WireResponse::Ok(
                serde_json::json!({"items":[{"id":"test","name":"\x1b[31mlab\x1b[0m\n\u{202e}\u{200b}name\u{feff}"}]}),
            ),
            WireResponse::Err {
                code: "ambiguous".into(),
                exit_code: 2,
                message: "bad\x1b[31m\u{200f}name".into(),
                details: serde_json::json!({"id":"\x1b[31mtest"}),
            },
        ] {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader.read_line(&mut String::new()).await.unwrap();
            reader
                .get_mut()
                .write_all(format!("{}\n", serde_json::to_string(&reply).unwrap()).as_bytes())
                .await
                .unwrap();
        }
    });
    let o = f.cli(&["networks", "list"]).await;
    assert!(o.status.success());
    assert!(stdout(&o).contains("labname"));
    assert!(!stdout(&o).contains("[31m"));
    let o = f.cli(&["networks", "show", "lab"]).await;
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("badname") && stderr(&o).contains("test"));
    assert!(!stderr(&o).contains("[31m"));
    worker.await.unwrap();
}

#[tokio::test]
async fn config_edit_without_editor_and_failed_editor_clean_up() {
    let f = Fixture::new();
    let _task = f.start();
    for editor in [None, Some("/bin/false")] {
        let mut cmd = f.cmd();
        cmd.args(["config", "edit"])
            .env_remove("EDITOR")
            .env_remove("VISUAL");
        if let Some(editor) = editor {
            cmd.env("EDITOR", editor);
        }
        let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        assert_eq!(o.status.code(), Some(1));
        let runtime = f.dir.path().join("netman");
        assert!(!runtime.exists() || std::fs::read_dir(runtime).unwrap().next().is_none());
    }
    let WireResponse::Ok(value) = f.admin(Admin::ConfigShow).await else {
        panic!("config show failed")
    };
    assert_eq!(value, CONFIG);
}

#[tokio::test]
async fn missing_editor_and_environment_exit_one() {
    let f = Fixture::new();
    let _task = f.start();
    for editor in [None, Some("/no/such/editor")] {
        let mut cmd = f.cmd();
        cmd.args(["config", "edit"]).env_remove("EDITOR");
        if let Some(editor) = editor {
            cmd.env("EDITOR", editor);
        }
        let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr(&o).contains(if editor.is_some() {
            "cannot start editor"
        } else {
            "set EDITOR"
        }));
    }
    let mut cmd = f.cmd();
    cmd.args(["secret", "set", "name", "--from-env", "UNSET_EXAMPLE"])
        .env_remove("UNSET_EXAMPLE");
    let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
}

#[tokio::test]
async fn default_socket_and_missing_runtime() {
    let f = Fixture::new();
    for unset in [false, true] {
        let mut cmd = f.default_cmd();
        cmd.args(["networks", "list"]);
        if unset {
            cmd.env_remove("XDG_RUNTIME_DIR");
        }
        let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        assert_eq!(o.status.code(), Some(1));
        assert!(stderr(&o).contains("netman status"));
        if unset {
            assert!(stderr(&o).contains("XDG_RUNTIME_DIR"));
        }
    }
}

#[tokio::test]
async fn key_and_held_messages_are_reason_specific() {
    let f = Fixture::new();
    f.source.plugged.store(false, Ordering::SeqCst);
    let _task = f.start();
    let o = f.cli(&["config", "show", "--json"]).await;
    assert!(stderr(&o).contains("plug in an enrolled"));
    std::fs::write(f.options.hold_file.as_ref().unwrap(), "").unwrap();
    let o = f.cli(&["config", "show"]).await;
    assert_eq!(o.status.code(), Some(7));
    assert!(stderr(&o).contains("netman unlock"));
    assert!(!stderr(&o).contains("plug in"));
}

#[tokio::test]
async fn interrupted_editor_removes_its_file_and_stale_folders() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let _task = f.start();
    let runtime = f.dir.path().join("netman");
    std::fs::create_dir(&runtime).unwrap();
    std::fs::create_dir(runtime.join("netman-edit-stale")).unwrap();
    std::fs::create_dir(runtime.join("unrelated")).unwrap();
    let editor = f.dir.path().join("editor");
    let marker = f.dir.path().join("started");
    std::fs::write(
        &editor,
        "#!/bin/sh\ntrap 'printf terminated > \"$TERM_MARKER\"; exit 0' TERM\nprintf '%s' \"$1\" > \"$MARKER\"\nwhile :; do sleep 0.05; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o700)).unwrap();
    let term_marker = f.dir.path().join("terminated");
    for signal in ["INT", "TERM", "HUP"] {
        let _ = std::fs::remove_file(&term_marker);
        let _ = std::fs::remove_file(&marker);
        let mut cmd = f.cmd();
        cmd.args(["config", "edit"])
            .env("EDITOR", &editor)
            .env("MARKER", &marker)
            .env("TERM_MARKER", &term_marker);
        let mut child = cmd.spawn().unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !marker.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let path = std::fs::read_to_string(&marker).unwrap();
        assert!(std::path::Path::new(&path).exists());
        assert!(
            std::process::Command::new("kill")
                .args(["-s", signal, &child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let status = tokio::task::spawn_blocking(move || child.wait().unwrap())
            .await
            .unwrap();
        assert!(!status.success());
        assert!(!std::path::Path::new(&path).exists());
        assert_eq!(std::fs::read_to_string(&term_marker).unwrap(), "terminated");
        assert!(!runtime.join("netman-edit-stale").exists());
        assert!(runtime.join("unrelated").exists());
    }
}

#[tokio::test]
async fn settings_arguments_are_parsed_and_sent() {
    use std::{io::Write, process::Stdio};
    let f = Fixture::new();
    let listener = listener(&f.socket()).unwrap();
    let worker = tokio::spawn(async move {
        for expected in [
            serde_json::json!({"number":3,"text":"plain","equals":"a=b","nested":"{\"x\":true}","bool":true,"quoted":"30","literal":"false"}),
            serde_json::json!({"file":false}),
            serde_json::json!({"stdin":[1,2]}),
        ] {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let request: WireRequest = serde_json::from_str(&line).unwrap();
            let Body::Execute { inputs, .. } = request.body else {
                panic!("expected execute")
            };
            assert_eq!(inputs["settings"], expected);
            reader
                .get_mut()
                .write_all(b"{\"Ok\":null}\n")
                .await
                .unwrap();
        }
    });
    let o = f
        .cli(&[
            "networks",
            "create",
            "--name",
            "test",
            "--set",
            "number=3",
            "--set",
            "text=plain",
            "--set",
            "equals=a=b",
            "--set",
            "nested={\"x\":true}",
            "--set",
            "bool=true",
            "--set",
            "quoted=\"30\"",
            "--set-string",
            "literal=false",
        ])
        .await;
    assert!(o.status.success());
    let file = f.dir.path().join("settings.json");
    std::fs::write(&file, r#"{"file":false}"#).unwrap();
    let o = f
        .cli(&[
            "networks",
            "create",
            "--name",
            "test",
            "--json-settings",
            file.to_str().unwrap(),
        ])
        .await;
    assert!(o.status.success());
    let mut cmd = f.cmd();
    cmd.args([
        "networks",
        "create",
        "--name",
        "test",
        "--json-settings",
        "-",
    ])
    .stdin(Stdio::piped());
    let o = tokio::task::spawn_blocking(move || {
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(br#"{"stdin":[1,2]}"#)
            .unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(o.status.success());
    worker.await.unwrap();
}

#[tokio::test]
async fn key_add_list_remove_and_secret_remove() {
    let f = Fixture::new();
    let _task = f.start();
    let o = f
        .cli(&[
            "key", "add", "--serial", "2", "--slot", "1", "--label", "second",
        ])
        .await;
    assert!(o.status.success(), "{}", stderr(&o));
    let o = f.cli(&["key", "list", "--json"]).await;
    let keys: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(keys.as_array().unwrap().len(), 2);
    assert!(
        keys.as_array()
            .unwrap()
            .iter()
            .any(|key| key["label"] == "second")
    );
    let o = f.cli(&["key", "remove", "2"]).await;
    assert!(o.status.success(), "{}", stderr(&o));
    let o = f.cli(&["key", "list", "--json"]).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&o.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let o = f.cli(&["secret", "remove", "lab-key"]).await;
    assert!(o.status.success(), "{}", stderr(&o));
    let o = f.cli(&["secret", "list", "--json"]).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap(),
        serde_json::json!([])
    );
}

// The subprocess creates its own session, then opens the slave PTY as its
// controlling terminal before replacing itself with the CLI.
#[test]
fn pty_child() {
    use std::os::unix::process::CommandExt;
    let Some(path) = std::env::var_os("NETMAN_TEST_PTY") else {
        return;
    };
    rustix::process::setsid().unwrap();
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_netman"));
    command
        .arg("--socket")
        .arg(std::env::var_os("NETMAN_TEST_SOCKET").unwrap());
    if std::env::var_os("NETMAN_TEST_EDIT").is_some() {
        command
            .args(["config", "edit", "--json"])
            .env("EDITOR", "/bin/true");
    } else {
        command.args(["secret", "set", "pty-name"]);
    }
    let error = command
        .stdin(tty.try_clone().unwrap())
        .stdout(tty.try_clone().unwrap())
        .stderr(tty)
        .exec();
    panic!("PTY child failed: {error}");
}

async fn run_pty(
    f: &Fixture,
    edit: bool,
    prompt: &'static str,
    input: String,
    signal: Option<rustix::process::Signal>,
) -> (std::process::ExitStatus, String, bool) {
    use rustix::{
        fs::{OFlags, fcntl_setfl},
        pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
        termios::{LocalModes, tcgetattr},
    };
    use std::{
        io::{ErrorKind, Write},
        os::unix::ffi::OsStrExt,
        os::unix::fs::OpenOptionsExt,
    };
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    for key in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        cmd.env(key, f.dir.path());
    }
    cmd.env("NETMAN_TEST_SOCKET", f.socket())
        .args(["--exact", "pty_child"])
        .env_remove("NETMAN_TEST_EDIT");
    if edit {
        cmd.env("NETMAN_TEST_EDIT", "1");
    }
    tokio::task::spawn_blocking(move || {
        let master =
            openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let name = std::ffi::OsStr::from_bytes(name.to_bytes());
        let slave = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(OFlags::NOCTTY.bits().cast_signed())
            .open(name)
            .unwrap();
        fcntl_setfl(&master, OFlags::NONBLOCK).unwrap();
        let mut master = std::fs::File::from(master);
        cmd.env("NETMAN_TEST_PTY", name);
        let mut child = cmd.spawn().unwrap();
        let start = std::time::Instant::now();
        let mut transcript = Vec::new();
        let mut sent = false;
        loop {
            let mut buffer = [0; 1024];
            match master.read(&mut buffer) {
                Ok(count) => transcript.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => panic!("PTY read failed: {error}"),
            }
            if !sent
                && String::from_utf8_lossy(&transcript).contains(prompt)
                && (edit
                    || !tcgetattr(&slave)
                        .unwrap()
                        .local_modes
                        .contains(LocalModes::ECHO))
            {
                if let Some(signal) = signal {
                    let pid =
                        rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
                    rustix::process::kill_process(pid, signal).unwrap();
                } else {
                    writeln!(master, "{input}").unwrap();
                }
                sent = true;
            }
            if let Some(status) = child.try_wait().unwrap() {
                // Drain the final bytes while the slave remains open.
                while let Ok(count) = master.read(&mut buffer) {
                    if count == 0 {
                        break;
                    }
                    transcript.extend_from_slice(&buffer[..count]);
                }
                return (
                    status,
                    String::from_utf8_lossy(&transcript).into_owned(),
                    sent,
                );
            }
            if start.elapsed() > Duration::from_secs(3) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("PTY prompt did not finish");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn secret_terminal_prompt_does_not_echo() {
    let f = Fixture::new();
    let _task = f.start();
    let value = ["invented", "terminal", "value"].join("-");
    let (status, transcript, sent) = run_pty(&f, false, "Secret:", value.clone(), None).await;
    assert!(status.success() && sent);
    assert!(!transcript.contains(&value));
    let o = f.cli(&["secret", "list"]).await;
    assert!(stdout(&o).contains("pty-name"));
}

#[tokio::test]
async fn interactive_json_edit_only_retries_rejected_config() {
    let f = Fixture::new();
    let listener = listener(&f.socket()).unwrap();
    let cases = [
        ("config", 1, true),
        ("config", 1, false),
        ("locked", 7, false),
        ("storage", 1, false),
    ];
    let worker = tokio::spawn(async move {
        for (code, exit_code, rejected) in cases {
            for reply in [
                WireResponse::Ok(serde_json::json!(CONFIG)),
                WireResponse::Err {
                    code: code.into(),
                    exit_code,
                    message: "fixture edit error".into(),
                    details: if rejected {
                        serde_json::json!({"config_rejected":true})
                    } else {
                        serde_json::Value::Null
                    },
                },
            ] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                reader.read_line(&mut String::new()).await.unwrap();
                reader
                    .get_mut()
                    .write_all(format!("{}\n", serde_json::to_string(&reply).unwrap()).as_bytes())
                    .await
                    .unwrap();
            }
        }
    });
    for (code, exit, rejected) in cases {
        let (status, transcript, sent) = run_pty(&f, true, "Edit again?", "n".into(), None).await;
        assert_eq!(status.code(), Some(i32::from(exit)));
        assert_eq!(sent, rejected);
        assert_eq!(transcript.matches("fixture edit error").count(), 1);
        let error: serde_json::Value = serde_json::from_str(
            transcript
                .lines()
                .find(|line| line.starts_with("{\"error\":"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(error["error"]["code"], code);
    }
    worker.await.unwrap();
}

fn write_fixture() -> (
    Fixture,
    Arc<netman_core::testing::FakeAdapter>,
    JoinHandle<Result<()>>,
) {
    use netman_core::{
        model::{Kind, Resource},
        testing::FakeAdapter,
    };
    let mut f = Fixture::new();
    // These tests exercise writes, not key removal. Use the production poll
    // interval so parallel test scheduling does not trip the presence deadline.
    f.options.poll = Duration::from_millis(500);
    let adapter = Arc::new(FakeAdapter::new(vec![Resource {
        kind: Kind::Networks,
        id: "guest".into(),
        name: "Guest".into(),
        settings: serde_json::json!({"name":"Guest","vlan":20,"upnp":true})
            .as_object()
            .unwrap()
            .clone(),
        official: None,
    }]));
    let listener = listener(&f.socket()).unwrap();
    let task = tokio::spawn(netman_service::lifecycle::run_with_adapter(
        listener,
        f.source.clone(),
        f.options.clone(),
        adapter.clone(),
    ));
    (f, adapter, task)
}

#[tokio::test]
async fn update_prints_change_and_id() {
    let (f, _, _task) = write_fixture();
    let o = f
        .cli(&["networks", "update", "Guest", "--set", "vlan=30"])
        .await;
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(
        stdout(&o),
        "changed  networks/Guest  vlan: 20 → 30\nlogged   chg_0001\n"
    );
}

#[tokio::test]
async fn refused_change_exits_6_and_explains_force() {
    let (f, adapter, _task) = write_fixture();
    adapter.set_guard(netman_core::adapter::GuardFinding::Risky(vec![
        "Guest carries the controller connection".into(),
    ]));
    let o = f
        .cli(&["networks", "update", "Guest", "--set", "vlan=30"])
        .await;
    assert_eq!(o.status.code(), Some(6));
    assert!(stderr(&o).contains("Guest carries the controller connection"));
    assert!(stderr(&o).contains("--force"));
    assert!(stderr(&o).contains("risks disrupting the network or losing access"));
    let dry = f
        .cli(&[
            "networks",
            "update",
            "Guest",
            "--set",
            "vlan=30",
            "--dry-run",
        ])
        .await;
    assert!(dry.status.success());
    assert!(stdout(&dry).contains("nothing was sent"));
    assert!(!adapter.calls.lock().unwrap().iter().any(|s| s == "update"));
    let forced = f
        .cli(&["networks", "update", "Guest", "--set", "vlan=30", "--force"])
        .await;
    assert!(forced.status.success(), "{}", stderr(&forced));
    assert!(stderr(&forced).contains("Guest carries the controller connection"));
    let o = f.cli(&["--json", "changes", "show", "chg_0001"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["new"]["forced"], true);
}

#[tokio::test]
async fn side_effects_are_shown_on_stderr() {
    let (f, adapter, _task) = write_fixture();
    adapter.drop_on_update(&["upnp"]);
    let o = f
        .cli(&["networks", "update", "Guest", "--set", "vlan=30"])
        .await;
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("upnp"));
    assert!(!stdout(&o).contains("upnp"));

    let (f, adapter, _task) = write_fixture();
    adapter.drop_on_update(&["upnp"]);
    adapter.set_guard(netman_core::adapter::GuardFinding::Risky(vec![
        "test warning".into(),
    ]));
    let o = f
        .cli(&[
            "--json", "networks", "update", "Guest", "--vlan", "30", "--force",
        ])
        .await;
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(o.stderr, [] as [u8; 0]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["side_effects"][0]["path"], "upnp");
    assert_eq!(v["warnings"][0], "test warning");
}

#[tokio::test]
async fn unknown_outcome_exits_5_with_change_id() {
    let (f, adapter, _task) = write_fixture();
    let (entered, release) = adapter.pause_next_write();
    let failure = async {
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        adapter.fail_next(netman_core::error::VendorError::new(
            netman_core::error::Delivery::Unknown,
            "lost reply",
        ));
        release.notify_one();
    };
    let (o, ()) = tokio::join!(
        f.cli(&["networks", "update", "Guest", "--set", "vlan=30"]),
        failure
    );
    assert_eq!(o.status.code(), Some(5));
    assert!(stderr(&o).contains("chg_0001"));
    assert!(stderr(&o).contains("Do not repeat"));
    assert!(stderr(&o).contains("netman changes show chg_0001"));
    let o = f
        .cli(&["--json", "networks", "update", "Guest", "--vlan", "40"])
        .await;
    assert_eq!(o.status.code(), Some(5));
    let error: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
    assert_eq!(error["error"]["code"], "unsettled");
    assert_eq!(error["error"]["details"]["change_id"], "chg_0001");
    let advice = error["error"]["details"]["advice"].as_str().unwrap();
    assert!(advice.contains("10 seconds"));
    assert!(!advice.contains("with changes_show with"));
    assert!(advice.contains("netman changes show chg_0001"));
    assert!(!error.to_string().contains("--force"));
    let o = f
        .cli(&["networks", "update", "Guest", "--vlan", "40"])
        .await;
    assert_eq!(o.status.code(), Some(5));
    assert!(stderr(&o).contains("outcome is not known yet"));
    assert!(stderr(&o).contains("10 seconds"));
    assert!(stderr(&o).contains("netman changes show chg_0001"));
    assert!(!stderr(&o).contains("--force"));
    assert_eq!(
        adapter
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| *call == "update")
            .count(),
        1
    );
}

#[tokio::test]
async fn set_refuses_secret_keys() {
    use netman_core::{adapter::Adapter, model::Kind};
    use std::{io::Write, process::Stdio};
    let (f, adapter, _task) = write_fixture();
    let old = ["previous", "value"].join("-");
    let current = adapter.get(Kind::Networks, "guest").await.unwrap().unwrap();
    adapter
        .update(
            &current,
            serde_json::json!({"x_pass":old}).as_object().unwrap(),
        )
        .await
        .unwrap();
    let invented = ["fictional", "value"].join("-");
    let pair = format!("x_pass={invented}");
    for flag in ["--set", "--set-string"] {
        let o = f.cli(&["networks", "update", "Guest", flag, &pair]).await;
        assert_eq!(o.status.code(), Some(2));
        assert!(stderr(&o).contains("--json-settings -"));
        assert!(!stderr(&o).contains(&invented));
        assert!(!stdout(&o).contains(&invented));
    }
    let mut cmd = f.cmd();
    cmd.args(["networks", "update", "Guest", "--json-settings", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let o = tokio::task::spawn_blocking(move || {
        let mut child = cmd.spawn().unwrap();
        let data = serde_json::json!({"x_pass":invented}).to_string();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
        let o = child.wait_with_output().unwrap();
        assert!(!stdout(&o).contains(&invented));
        assert!(!stderr(&o).contains(&invented));
        assert!(!stdout(&o).contains(&old));
        assert!(!stderr(&o).contains(&old));
        o
    })
    .await
    .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("x_pass: [redacted] → [redacted]"));
}

#[tokio::test]
async fn undo_works_end_to_end() {
    let (f, _, _task) = write_fixture();
    assert!(
        f.cli(&["networks", "update", "Guest", "--set", "vlan=30"])
            .await
            .status
            .success()
    );
    let dry = f.cli(&["undo", "chg_0001", "--dry-run"]).await;
    assert!(dry.status.success());
    assert!(stdout(&dry).contains("nothing was sent"));
    assert!(f.cli(&["undo", "chg_0001"]).await.status.success());
    let o = f.cli(&["--json", "changes", "list"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    let o = f.cli(&["--json", "networks", "show", "Guest"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["settings"]["vlan"], 20);
}

#[tokio::test]
async fn changes_show_has_who_and_values() {
    let (f, _, _task) = write_fixture();
    let mut cmd = tokio::process::Command::from(f.cmd());
    cmd.env(
        "NETMAN_ACTOR",
        format!("test actor\n\u{202e}{}", "x".repeat(400)),
    )
    .args([
        "networks",
        "update",
        "Guest",
        "--set",
        "vlan=30",
        "--reason",
        &format!("test reason\n\u{200b}{}", "x".repeat(400)),
    ])
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped());
    let child = cmd.spawn().unwrap();
    let pid = child.id().unwrap();
    assert!(child.wait_with_output().await.unwrap().status.success());
    let o = f.cli(&["--json", "changes", "show", "chg_0001"]).await;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["new"]["origin"]["interface"], "cli");
    assert_eq!(v["new"]["origin"]["pid"], pid);
    let user = std::process::Command::new("id")
        .arg("-un")
        .output()
        .unwrap();
    assert!(user.status.success());
    assert_eq!(v["new"]["origin"]["os_user"], stdout(&user).trim());
    assert_eq!(
        v["new"]["origin"]["actor"],
        format!("test actor{}", "x".repeat(246))
    );
    assert_eq!(
        v["new"]["origin"]["reason"],
        format!("test reason{}", "x".repeat(245))
    );
    assert_eq!(v["new"]["before"]["settings"]["vlan"], 20);
    assert_eq!(v["finish"]["after"]["settings"]["vlan"], 30);
}

async fn start_write_mcp(f: &Fixture) -> mcp_session::Session {
    let mut cmd = tokio::process::Command::from(f.cmd());
    cmd.env("NETMAN_ACTOR", "mcp actor");
    mcp_session::Session::start(cmd, "write-client").await
}

#[tokio::test]
async fn mcp_update_records_the_client_name() {
    use serde_json::json;
    let (f, _, _task) = write_fixture();
    let mut mcp = start_write_mcp(&f).await;
    let r = mcp
        .call(
            "networks_update",
            json!({"target":"Guest","vlan":30,"reason":"mcp reason"}),
        )
        .await;
    assert_eq!(r["isError"], false, "{r}");
    let r = mcp.call("changes_show", json!({"target":"chg_0001"})).await;
    assert_eq!(r["isError"], false, "{r}");
    let origin = &r["structuredContent"]["new"]["origin"];
    assert_eq!(origin["interface"], "mcp");
    assert_eq!(origin["client"], "write-client");
    assert_eq!(origin["actor"], "mcp actor");
    assert_eq!(origin["reason"], "mcp reason");
    assert_eq!(origin["pid"], mcp.child.id().unwrap());
    let user = std::process::Command::new("id")
        .arg("-un")
        .output()
        .unwrap();
    assert!(user.status.success());
    assert_eq!(origin["os_user"], stdout(&user).trim());
    mcp.close().await;
}

#[tokio::test]
async fn mcp_result_has_change_id_diff_and_undoable() {
    use serde_json::json;
    let (f, adapter, _task) = write_fixture();
    let mut mcp = start_write_mcp(&f).await;
    adapter.set_guard(netman_core::adapter::GuardFinding::Risky(vec![
        "controller connection at risk".into(),
    ]));
    let r = mcp
        .call(
            "networks_update",
            json!({"target":"Guest","vlan":30,"dry_run":true}),
        )
        .await;
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["status"], "dry_run");
    assert!(
        r["structuredContent"]
            .to_string()
            .contains("nothing was sent")
    );
    assert!(!adapter.calls.lock().unwrap().iter().any(|s| s == "update"));
    let r = mcp
        .call("networks_update", json!({"target":"Guest","vlan":30}))
        .await;
    assert_eq!(r["isError"], true);
    assert!(
        r["structuredContent"]
            .to_string()
            .contains("force argument")
    );
    assert!(!r["structuredContent"].to_string().contains("--force"));
    let r = mcp
        .call(
            "networks_update",
            json!({"target":"Guest","vlan":30,"force":true}),
        )
        .await;
    let data = &r["structuredContent"];
    assert_eq!(data["change_id"], "chg_0001");
    assert_eq!(
        data["changes"],
        json!([{"path":"vlan","before":20,"after":30}])
    );
    assert_eq!(data["undoable"], true);
    assert!(
        data["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "controller connection at risk")
    );
    let r = mcp
        .call(
            "undo",
            json!({"target":"chg_0001","force":true,"dry_run":true}),
        )
        .await;
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["status"], "dry_run");
    assert!(
        r["structuredContent"]["message"]
            .as_str()
            .unwrap()
            .contains("nothing was sent")
    );
    {
        use netman_core::{adapter::Adapter, model::Kind};
        let current = adapter.get(Kind::Networks, "guest").await.unwrap().unwrap();
        adapter
            .update(&current, json!({"vlan":40}).as_object().unwrap())
            .await
            .unwrap();
    }
    let r = mcp
        .call("undo", json!({"target":"chg_0001","force":true}))
        .await;
    assert_eq!(r["structuredContent"]["error"]["code"], "conflict");
    let r = mcp
        .call(
            "undo",
            json!({"target":"chg_0001","force":true,"overwrite":true}),
        )
        .await;
    assert_eq!(r["structuredContent"]["change_id"], "chg_0002");
    let r = mcp.call("changes_list", json!({})).await;
    assert_eq!(r["structuredContent"]["items"].as_array().unwrap().len(), 2);
    mcp.close().await;
}

#[tokio::test]
async fn protected_network_explains_force_does_not_help() {
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path},
    };
    let (f, mock, _task) = mock_fixture().await;
    mock.reset().await;
    Mock::given(method("GET")).and(path("/proxy/network/api/s/default/rest/networkconf"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"meta":{"rc":"ok"},"data":[{"_id":"one","name":"Guest","purpose":"corporate","attr_no_edit":true}]})))
        .mount(&mock).await;
    let o = f
        .cli(&[
            "networks", "update", "Guest", "--name", "Renamed", "--force",
        ])
        .await;
    assert_eq!(o.status.code(), Some(6));
    assert!(stderr(&o).contains("protected"));
    assert!(stderr(&o).contains("--force does not help"));
    let mut mcp = start_write_mcp(&f).await;
    let r = mcp
        .call(
            "networks_update",
            serde_json::json!({"target":"Guest","name":"Renamed","force":true}),
        )
        .await;
    assert_eq!(r["structuredContent"]["error"]["code"], "protected");
    assert!(
        r["structuredContent"]
            .to_string()
            .contains("force argument")
    );
    assert!(!r["structuredContent"].to_string().contains("--force"));
    mcp.close().await;
}

#[tokio::test]
async fn undo_overwrite_is_independent_of_force() {
    use netman_core::{adapter::Adapter, model::Kind};
    let (f, adapter, _task) = write_fixture();
    assert!(
        f.cli(&["networks", "update", "Guest", "--vlan", "30"])
            .await
            .status
            .success()
    );
    let current = adapter.get(Kind::Networks, "guest").await.unwrap().unwrap();
    adapter
        .update(
            &current,
            serde_json::json!({"vlan":40}).as_object().unwrap(),
        )
        .await
        .unwrap();
    let o = f.cli(&["undo", "chg_0001", "--force"]).await;
    assert_eq!(o.status.code(), Some(4));
    let o = f.cli(&["undo", "chg_0001", "--overwrite"]).await;
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(
        adapter
            .get(Kind::Networks, "guest")
            .await
            .unwrap()
            .unwrap()
            .settings["vlan"],
        20
    );
}

#[tokio::test]
async fn mcp_secret_values_are_not_returned() {
    use serde_json::json;
    let (f, _, task) = write_fixture();
    let mut mcp = start_write_mcp(&f).await;
    let invented = ["fictional", "value"].join("-");
    let r = mcp
        .call(
            "networks_update",
            json!({"target":"Guest","settings":{"x_pass":invented}}),
        )
        .await;
    assert_eq!(r["isError"], false, "{r}");
    assert!(!r.to_string().contains(&invented));
    assert_eq!(r["structuredContent"]["changes"][0]["after"], "[redacted]");
    let r = mcp.call("changes_show", json!({"target":"chg_0001"})).await;
    assert!(!r.to_string().contains(&invented));
    assert_eq!(
        r["structuredContent"]["finish"]["after"]["settings"]["x_pass"],
        "[redacted]"
    );
    let replacement = ["replacement", "value"].join("-");
    let r = mcp
        .call(
            "networks_update",
            json!({"target":"Guest","settings":{"x_pass":replacement}}),
        )
        .await;
    assert_eq!(r["isError"], false);
    assert!(!r.to_string().contains(&invented));
    assert!(!r.to_string().contains(&replacement));
    assert_eq!(
        r["structuredContent"]["changes"],
        json!([{"path":"x_pass","before":"[redacted]","after":"[redacted]"}])
    );
    mcp.close().await;
    assert!(matches!(f.admin(Admin::Stop).await, WireResponse::Ok(_)));
    task.await.unwrap().unwrap();

    // The fixture uses only software keys and a temporary encrypted database.
    let vault = Vault::unlock(&f.options.paths, f.source.as_ref()).unwrap();
    let store = netman_core::store::Store::open(
        &f.options.db,
        &netman_core::store::DbKey::from_bytes(*vault.db_key()),
    )
    .unwrap();
    let change = store.change(2).unwrap().unwrap();
    assert!(
        change.finish.after.unwrap().settings["x_pass"]
            .as_str()
            .is_some_and(|value| value == replacement)
    );
    assert!(!vault.secret_names().iter().any(|name| name == "x_pass"));
    drop(store);
    let bytes = std::fs::read(&f.options.db).unwrap();
    assert!(
        !bytes
            .windows(replacement.len())
            .any(|window| window == replacement.as_bytes())
    );
}

#[tokio::test]
async fn mcp_unknown_outcome_includes_advice() {
    use serde_json::json;
    let (f, adapter, _task) = write_fixture();
    let mut mcp = start_write_mcp(&f).await;
    let (entered, release) = adapter.pause_next_write();
    let failure = async {
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        adapter.fail_next(netman_core::error::VendorError::new(
            netman_core::error::Delivery::Unknown,
            "lost reply",
        ));
        release.notify_one();
    };
    let (r, ()) = tokio::join!(
        mcp.call("networks_update", json!({"target":"Guest","vlan":30})),
        failure
    );
    let error = &r["structuredContent"]["error"];
    assert_eq!(error["code"], "outcome_unknown");
    assert_eq!(error["details"]["change_id"], "chg_0001");
    let advice = error["details"]["advice"].as_str().unwrap();
    assert!(advice.contains("Do not repeat"));
    assert!(advice.contains("changes_show"));
    assert!(!advice.contains("netman changes show"));
    let r = mcp
        .call("networks_update", json!({"target":"Guest","vlan":40}))
        .await;
    let error = &r["structuredContent"]["error"];
    assert_eq!(error["code"], "unsettled");
    assert_eq!(error["details"]["change_id"], "chg_0001");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("outcome is not known yet")
    );
    let advice = error["details"]["advice"].as_str().unwrap();
    assert!(advice.contains("10 seconds"));
    assert!(!advice.contains("with changes_show with"));
    assert!(advice.contains("changes_show"));
    assert!(!error.to_string().contains("force"));
    assert_eq!(
        adapter
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| *call == "update")
            .count(),
        1
    );
    mcp.close().await;
}

#[tokio::test]
async fn write_output_cleans_network_names() {
    use netman_core::{adapter::Adapter, model::Kind};
    let (f, adapter, _task) = write_fixture();
    let current = adapter.get(Kind::Networks, "guest").await.unwrap().unwrap();
    adapter
        .update(
            &current,
            serde_json::json!({"name":"\u{202e}Guest\x1b[31m\n"})
                .as_object()
                .unwrap(),
        )
        .await
        .unwrap();
    let o = f
        .cli(&["networks", "update", "guest", "--vlan", "30"])
        .await;
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(
        stdout(&o),
        "changed  networks/Guest  vlan: 20 → 30\nlogged   chg_0001\n"
    );
}

#[path = "support/live.rs"]
mod live;

#[tokio::test]
async fn live_sequence_mock_console() {
    let (f, adapter, _task) = write_fixture();
    let socket = f.socket();
    tokio::task::spawn_blocking(move || live::run_socket(&socket))
        .await
        .unwrap();
    let calls = adapter.calls.lock().unwrap();
    assert_eq!(calls.iter().filter(|c| *c == "create").count(), 2);
    assert_eq!(calls.iter().filter(|c| *c == "delete").count(), 2);
}

#[path = "support/live_mock.rs"]
mod live_mock;

#[tokio::test]
async fn lost_change_reply_cli_and_mcp() {
    let f = Fixture::new();
    let listener = listener(&f.socket()).unwrap();
    let worker = tokio::spawn(async move {
        for reply in [
            Vec::new(),
            b"broken\n".to_vec(),
            vec![b'x'; netman_core::protocol::MAX_MESSAGE + 2],
        ] {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                reader.read_line(&mut String::new()).await.unwrap();
                let _ = reader.get_mut().write_all(&reply).await;
            }
        }
    });
    let mut session =
        mcp_session::Session::start(tokio::process::Command::from(f.cmd()), "test").await;
    for _ in 0..3 {
        let output = f
            .cli(&["networks", "create", "--name", "lab", "--json"])
            .await;
        assert_eq!(output.status.code(), Some(5), "{}", stderr(&output));
        assert!(
            stderr(&output).contains("Do not repeat") && stderr(&output).contains("changes list")
        );
        let result = session
            .call("networks_create", serde_json::json!({"name":"lab"}))
            .await;
        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "outcome_unknown"
        );
        assert!(
            result["structuredContent"]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("changes_list")
        );
    }
    session.close().await;
    worker.await.unwrap();
}

#[tokio::test]
async fn invalid_key_removal_keeps_session() {
    let f = Fixture::new();
    let _task = f.start();
    assert!(matches!(
        f.admin(Admin::ConfigShow).await,
        WireResponse::Ok(_)
    ));
    for serial in [999, 1] {
        assert!(
            !f.cli(&["key", "remove", &serial.to_string()])
                .await
                .status
                .success()
        );
        assert!(matches!(
            f.admin(Admin::ConfigShow).await,
            WireResponse::Ok(_)
        ));
    }
}

#[cfg(feature = "testing")]
#[tokio::test]
async fn service_signal_closes_database() {
    use netman_core::store::{DbKey, Store};
    use rustix::process::{Pid, Signal, kill_process};
    use std::fs;
    let f = Fixture::new();
    let config = f.dir.path().join("test-config");
    fs::create_dir(&config).unwrap();
    fs::set_permissions(&config, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    fs::copy(&f.options.paths.keys, config.join("keys.toml")).unwrap();
    fs::copy(&f.options.paths.config, config.join("config.toml.age")).unwrap();
    let identity = f.dir.path().join("identity");
    use age::secrecy::ExposeSecret;
    fs::write(&identity, f.source.identity.to_string().expose_secret()).unwrap();
    let key = Vault::unlock(&f.options.paths, f.source.as_ref())
        .unwrap()
        .db_key();
    for (index, signal) in [Signal::TERM, Signal::INT].into_iter().enumerate() {
        let mut cmd = tokio::process::Command::from(f.cmd());
        cmd.arg("--config-dir")
            .arg(&config)
            .arg("--db")
            .arg(&f.options.db)
            .args(["service", "run"])
            .env("NETMAN_TEST_SOFTWARE_IDENTITY", &identity)
            .kill_on_drop(true);
        let mut child = cmd.spawn().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if f.cli(&["config", "show"]).await.status.success() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        let output = f
            .cli(&["networks", "create", "--name", "test-net", "--vlan", "42"])
            .await;
        assert!(output.status.success(), "{}", stderr(&output));
        let pid = Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap()).unwrap();
        kill_process(pid, signal).unwrap();
        kill_process(pid, signal).unwrap();
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
        let copy = f.dir.path().join("copy.db");
        fs::copy(&f.options.db, &copy).unwrap();
        let store = Store::open(&copy, &DbKey::from_bytes(*key)).unwrap();
        assert_eq!(
            store
                .change(i64::try_from(index + 1).unwrap())
                .unwrap()
                .unwrap()
                .finish
                .outcome,
            netman_core::store::Outcome::Succeeded
        );
        drop(store);
        fs::remove_file(copy).unwrap();
    }
}

#[tokio::test]
async fn missing_database_does_not_recreate_history() {
    let f = Fixture::new();
    let task = f.start();
    assert!(matches!(
        f.admin(Admin::ConfigShow).await,
        WireResponse::Ok(_)
    ));
    assert!(matches!(f.admin(Admin::Stop).await, WireResponse::Ok(_)));
    task.await.unwrap().unwrap();
    std::fs::remove_file(&f.options.db).unwrap();
    let _task = f.start();
    let output = f.cli(&["config", "show"]).await;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("database missing"));
    assert!(!f.options.db.exists());
}

#[tokio::test]
async fn failed_key_removal_during_change_returns_real_result() {
    let (f, adapter, task) = write_fixture();
    let added = f
        .cli(&[
            "key", "add", "--serial", "2", "--slot", "1", "--label", "spare",
        ])
        .await;
    assert!(added.status.success(), "{}", stderr(&added));
    let (entered, release) = adapter.pause_next_write();
    let removal = async {
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        // The key-list rename succeeds but the ciphertext rename fails.
        std::fs::rename(
            &f.options.paths.config,
            f.dir.path().join("saved-config.age"),
        )
        .unwrap();
        std::fs::create_dir(&f.options.paths.config).unwrap();
        let output = f.cli(&["key", "remove", "2"]).await;
        assert!(!output.status.success());
        release.notify_one();
    };
    let (result, ()) = tokio::join!(
        f.cli(&["networks", "update", "Guest", "--vlan", "30"]),
        removal
    );
    assert!(result.status.success(), "{}", stderr(&result));
    task.await.unwrap().unwrap();
}

async fn assert_read_errors(url: &str, expected: &str, forbidden: Option<&str>) {
    use netman_core::config::ControllerConfig;
    use serde_json::json;
    let mut f = Fixture::new();
    f.options.poll = Duration::from_millis(500);
    let adapter = netman_unifi::UnifiAdapter::connect_with_timeout(
        &ControllerConfig {
            vendor: "unifi".into(),
            url: url.parse().unwrap(),
            site: "default".into(),
            api_key_secret: "lab-key".into(),
            ca_file: None,
            tls_insecure: false,
        },
        ["invented", "key"].join("-").into(),
        Duration::from_millis(250),
    )
    .unwrap();
    let task = tokio::spawn(netman_service::lifecycle::run_with_adapter(
        listener(&f.socket()).unwrap(),
        f.source.clone(),
        f.options.clone(),
        Arc::new(adapter),
    ));
    let mut mcp = start_write_mcp(&f).await;
    for (verb, target) in [
        ("show", "lab-net"),
        ("show", "external-42"),
        ("update", "external-42"),
    ] {
        let mut args = vec!["networks", verb, target];
        let mut inputs = json!({"target":target});
        if verb == "update" {
            args.extend(["--vlan", "30"]);
            inputs["vlan"] = json!(30);
        }
        let output = f.cli(&args).await;
        assert!(!output.status.success());
        let message = stderr(&output);
        assert!(message.contains(expected), "{message}");
        if let Some(forbidden) = forbidden {
            assert!(!message.contains(forbidden));
        }
        let result = mcp.call(&format!("networks_{verb}"), inputs).await;
        assert_eq!(result["isError"], true);
        let message = result["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap();
        assert!(message.contains(expected), "{message}");
        if let Some(forbidden) = forbidden {
            assert!(!result.to_string().contains(forbidden));
        }
    }
    mcp.close().await;
    assert!(matches!(f.admin(Admin::Stop).await, WireResponse::Ok(_)));
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn refused_key_message_survives_reads() {
    let mock = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(401))
        .mount(&mock)
        .await;
    assert_read_errors(&mock.uri(), "API key was refused", None).await;
}

#[tokio::test]
async fn timeout_message_survives_reads() {
    let mock = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
        .mount(&mock)
        .await;
    assert_read_errors(&mock.uri(), "request timed out", None).await;
}

#[tokio::test]
async fn refused_connection_message_survives_reads() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    assert_read_errors(&url, "connection failed", None).await;
}

#[tokio::test]
async fn untrusted_certificate_message_survives_reads() {
    use tokio_rustls::rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    #[allow(deprecated)] // Local certificate test uses classical TLS only.
    let config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![generated.cert.der().clone()],
        PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = acceptor.accept(stream).await;
        }
    });
    assert_read_errors(&url, "check ca_file and tls_insecure", None).await;
    server.abort();
}

#[tokio::test]
async fn controller_secret_message_is_withheld_on_reads() {
    let mock = wiremock::MockServer::start().await;
    let invented = ["official", "only", "fictional"].join("-");
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(
            wiremock::ResponseTemplate::new(400)
                .set_body_json(serde_json::json!({"meta":{"rc":"error","msg":invented}})),
        )
        .mount(&mock)
        .await;
    assert_read_errors(&mock.uri(), "controller message withheld", Some(&invented)).await;
}

#[tokio::test]
async fn edit_retry_prompt_cleans_up_on_signals() {
    use rustix::process::Signal;
    for signal in [Signal::INT, Signal::TERM, Signal::HUP] {
        let f = Fixture::new();
        let listener = listener(&f.socket()).unwrap();
        let worker = tokio::spawn(async move {
            for reply in [
                WireResponse::Ok(serde_json::json!(CONFIG)),
                WireResponse::Err {
                    code: "config".into(),
                    exit_code: 1,
                    message: "fixture rejected".into(),
                    details: serde_json::json!({"config_rejected":true}),
                },
            ] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                reader.read_line(&mut String::new()).await.unwrap();
                reader
                    .get_mut()
                    .write_all(format!("{}\n", serde_json::to_string(&reply).unwrap()).as_bytes())
                    .await
                    .unwrap();
            }
        });
        let (status, _, sent) = run_pty(&f, true, "Edit again?", String::new(), Some(signal)).await;
        assert!(sent && !status.success());
        let runtime = f.dir.path().join("netman");
        assert!(std::fs::read_dir(runtime).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("netman-edit-")
        }));
        worker.await.unwrap();
    }
}

#[tokio::test]
async fn closed_stderr_still_prints_change_result() {
    use std::process::Stdio;
    let (f, adapter, _task) = write_fixture();
    adapter.drop_on_update(&["upnp"]);
    adapter.set_guard(netman_core::adapter::GuardFinding::Risky(vec![
        "test warning".into(),
    ]));
    let mut child = f
        .cmd()
        .args(["networks", "update", "Guest", "--vlan", "30", "--force"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stderr.take());
    let output = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("chg_0001"));
}
