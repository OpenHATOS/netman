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
            hold_file: dir.path().join("hold"),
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
    fn cmd(&self) -> std::process::Command {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_netman"));
        for key in [
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
        ] {
            cmd.env(key, self.dir.path());
        }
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
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"meta":{"rc":"ok"},"data":[{"_id":"one","name":"lab-net","purpose":"corporate","vlan":42},{"_id":"two","name":"duplicate","purpose":"corporate"},{"_id":"three","name":"duplicate","purpose":"corporate"}]}))).mount(&mock).await;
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
    use wiremock::{Mock, ResponseTemplate, matchers::path};
    let (f, mock, _task) = mock_fixture().await;
    for (endpoint, body) in [
        ("info", serde_json::json!({"applicationVersion":"11.1.61"})),
        (
            "sites",
            serde_json::json!({"data":[{"id":"site-1","internalReference":"default"}],"totalCount":1}),
        ),
    ] {
        Mock::given(path(format!("/proxy/network/integration/v1/{endpoint}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&mock)
            .await;
    }
    let o = f.cli(&["config", "check"]).await;
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("11.1.61") && stdout(&o).contains("site-1"));
}
async fn edit(valid: bool) {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let _task = f.start();
    let editor = f.dir.path().join("editor");
    let script = if valid {
        "#!/bin/sh\nprintf '\\nsite = \"branch\"\\n' >> \"$1\"\n"
    } else {
        "#!/bin/sh\nprintf '\\ninvalid!!!\\n' >> \"$1\"\n"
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
    } else {
        assert_eq!(v, CONFIG);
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
    let f = Fixture::new();
    let _task = f.start();
    let value = ["invented", "secret"].join("-");
    let mut cmd = f.cmd();
    cmd.args(["secret", "set", "stdin-name"])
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
    let mut cmd = f.cmd();
    cmd.args(["secret", "set", "env-name", "--from-env", "EXAMPLE_VALUE"])
        .env("EXAMPLE_VALUE", &value);
    let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert!(o.status.success());
    assert!(!stdout(&o).contains(&value) && !stderr(&o).contains(&value));
    let o = f.cli(&["secret", "list"]).await;
    assert!(stdout(&o).contains("stdin-name") && stdout(&o).contains("env-name"));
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
        ("refused", 6),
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
                serde_json::json!({"items":[{"id":"test","name":"\x1b[31mlab\x1b[0m\nname"}]}),
            ),
            WireResponse::Err {
                code: "ambiguous".into(),
                exit_code: 2,
                message: "bad\x1b[31mname".into(),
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
        assert!(!o.status.success());
        let runtime = f.dir.path().join("netman");
        assert!(!runtime.exists() || std::fs::read_dir(runtime).unwrap().next().is_none());
    }
    let WireResponse::Ok(value) = f.admin(Admin::ConfigShow).await else {
        panic!("config show failed")
    };
    assert_eq!(value, CONFIG);
}
