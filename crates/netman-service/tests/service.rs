use age::x25519::Identity;
use netman_core::{
    engine::ChangeOptions,
    error::{Error, Result},
    model::Settings,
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
            keys: vec![
                entry(&identity, 1, 1, "first"),
                entry(&other, 2, 1, "second"),
            ],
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
fn ok(response: WireResponse) -> serde_json::Value {
    match response {
        WireResponse::Ok(value) => value,
        WireResponse::Err { message, .. } => panic!("{message}"),
    }
}
fn error(response: WireResponse, expected: &str) -> String {
    match response {
        WireResponse::Err { code, message, .. } => {
            assert_eq!(code, expected);
            message
        }
        WireResponse::Ok(_) => panic!("expected error"),
    }
}
async fn done(task: JoinHandle<Result<()>>) {
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
fn read() -> Body {
    Body::Execute {
        tool: "changes_list".into(),
        inputs: Settings::new(),
        options: ChangeOptions::default(),
    }
}
#[tokio::test]
async fn executes_a_read_for_each_client() {
    let f = Fixture::new();
    let task = f.start();
    let (a, b) = tokio::join!(f.request(read()), f.request(read()));
    assert_eq!(ok(a)["items"], serde_json::json!([]));
    assert_eq!(ok(b)["items"], serde_json::json!([]));
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}
#[tokio::test]
async fn no_key_returns_locked_then_works_when_plugged_in() {
    let f = Fixture::new();
    f.source.plugged.store(false, Ordering::SeqCst);
    f.source.other_plugged.store(false, Ordering::SeqCst);
    let task = f.start();
    error(f.request(read()).await, "locked");
    f.source.plugged.store(true, Ordering::SeqCst);
    ok(f.request(read()).await);
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}
#[tokio::test]
async fn locked_and_idle_exits() {
    let mut f = Fixture::new();
    f.options.idle = Duration::from_millis(100);
    f.source.plugged.store(false, Ordering::SeqCst);
    f.source.other_plugged.store(false, Ordering::SeqCst);
    done(f.start()).await;
}
#[tokio::test]
async fn hold_file_refuses_to_unlock() {
    let f = Fixture::new();
    std::fs::write(f.options.hold_file.as_ref().unwrap(), "").unwrap();
    let task = f.start();
    assert!(error(f.request(read()).await, "locked").contains("netman unlock"));
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}
#[tokio::test]
async fn stop_replies_then_exits() {
    let f = Fixture::new();
    let task = f.start();
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}
#[tokio::test]
async fn removing_a_different_enrolled_key_changes_nothing() {
    let f = Fixture::new();
    let task = f.start();
    ok(f.admin(Admin::ConfigShow).await);
    f.source.other_plugged.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(ok(f.admin(Admin::Status).await)["key"], "first");
    ok(f.admin(Admin::KeyRemove { serial: 2 }).await);
    ok(f.admin(Admin::ConfigShow).await);
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}
#[tokio::test]
async fn removing_the_unlocking_key_from_enrolment_ends_the_session() {
    let f = Fixture::new();
    let task = f.start();
    ok(f.admin(Admin::ConfigShow).await);
    let reply = ok(f.admin(Admin::KeyRemove { serial: 1 }).await).to_string();
    assert!(reply.contains("backups"));
    assert!(reply.contains("API key"));
    done(task).await;
    let restarted = f.start();
    ok(f.admin(Admin::ConfigShow).await);
    assert_eq!(ok(f.admin(Admin::Status).await)["key"], "second");
    ok(f.admin(Admin::Stop).await);
    done(restarted).await;
}
#[tokio::test]
async fn removing_the_key_ends_the_service() {
    let mut f = Fixture::new();
    f.options.poll = Duration::from_millis(100);
    let task = f.start();
    ok(f.admin(Admin::ConfigShow).await);
    f.source.plugged.store(false, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match f.admin(Admin::Status).await {
                WireResponse::Err { code, .. } => {
                    assert_eq!(code, "locked");
                    break;
                }
                WireResponse::Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .unwrap();
    done(task).await;
}
#[tokio::test]
async fn second_instance_is_refused() {
    let f = Fixture::new();
    let task = f.start();
    ok(f.admin(Admin::Status).await);
    let second = listener(&f.dir.path().join("second/socket")).unwrap();
    assert!(
        run(second, f.source.clone(), f.options.clone())
            .await
            .is_err()
    );
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}
#[tokio::test]
async fn stale_socket_file_is_replaced_but_a_live_one_is_not() {
    let f = Fixture::new();
    let first = listener(&f.socket()).unwrap();
    assert!(listener(&f.socket()).is_err());
    drop(first);
    assert!(listener(&f.socket()).is_ok());
}
#[tokio::test]
async fn socket_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let _socket = listener(&f.socket()).unwrap();
    assert_eq!(
        f.socket().metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        f.socket()
            .parent()
            .unwrap()
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}
#[tokio::test]
async fn wrong_version_says_to_restart_the_service() {
    let f = Fixture::new();
    let task = f.start();
    let raw = serde_json::json!({"version": 99, "controller": null, "origin": {"interface":"cli"}, "body":{"FutureOperation":"Status"}});
    assert!(error(f.raw(&raw.to_string()).await, "usage").contains("restart"));
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}
#[tokio::test]
async fn bad_json_oversize_and_half_messages_do_not_stop_the_service() {
    let f = Fixture::new();
    let task = f.start();
    error(f.raw("{").await, "usage");
    let mut half = UnixStream::connect(f.socket()).await.unwrap();
    half.write_all(b"{").await.unwrap();
    error(
        f.raw(&" ".repeat(netman_core::protocol::MAX_MESSAGE + 1))
            .await,
        "usage",
    );
    ok(f.admin(Admin::Status).await);
    drop(half);
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}
#[tokio::test]
async fn config_set_reconnects_with_the_new_settings() {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };
    let first = MockServer::start().await;
    let second = MockServer::start().await;
    for (server, name) in [(&first, "first"), (&second, "second")] {
        Mock::given(method("GET")).and(path("/proxy/network/api/s/default/rest/networkconf"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"meta":{"rc":"ok"},"data":[{"_id":name,"name":name,"purpose":"corporate"}]})))
            .expect(1).mount(server).await;
    }
    let f = Fixture::new();
    let task = f.start();
    let read = || Body::Execute {
        tool: "networks_list".into(),
        inputs: Settings::new(),
        options: ChangeOptions::default(),
    };
    for (server, name) in [(&first, "first"), (&second, "second")] {
        let new = CONFIG.replace("http://127.0.0.1:9", &server.uri());
        ok(f.admin(Admin::ConfigSet { text: new.clone() }).await);
        assert_eq!(ok(f.admin(Admin::ConfigShow).await), new);
        assert_eq!(ok(f.request(read()).await)["items"][0]["name"], name);
    }
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}
#[tokio::test]
async fn responses_never_contain_a_secret() {
    let f = Fixture::new();
    let task = f.start();
    let value = ["hunter", "2"].concat();
    let debug = format!(
        "{:?}",
        Admin::SecretSet {
            name: "lab-key".into(),
            value: value.clone()
        }
    );
    assert!(!debug.contains(&value));
    for admin in [
        Admin::SecretSet {
            name: "lab-key".into(),
            value: value.clone(),
        },
        Admin::Status,
        Admin::ConfigShow,
        Admin::ConfigSet {
            text: CONFIG.into(),
        },
        Admin::SecretList,
        Admin::KeyList,
        Admin::KeyAdd {
            serial: 3,
            slot: 1,
            label: "third".into(),
        },
        Admin::KeyRemove { serial: 3 },
        Admin::SecretRemove {
            name: "lab-key".into(),
        },
        Admin::Stop,
    ] {
        let reply = f.admin(admin).await;
        assert!(!serde_json::to_string(&reply).unwrap().contains(&value));
        ok(reply);
    }
    done(task).await;
}

#[tokio::test]
async fn pending_rotation_failure_refuses_further_work() {
    let mut f = Fixture::new();
    f.options.poll = Duration::from_millis(100);
    let vault = Vault::unlock(&f.options.paths, f.source.as_ref()).unwrap();
    let key = format!("x'{}'", hex::encode(vault.db_key().as_slice()));
    drop(vault);
    let task = f.start();
    ok(f.admin(Admin::ConfigShow).await);
    // A second connection with an open read transaction prevents leaving WAL mode.
    let connection = rusqlite::Connection::open(&f.options.db).unwrap();
    connection.pragma_update(None, "key", key).unwrap();
    connection
        .execute_batch("BEGIN; SELECT * FROM sqlite_master;")
        .unwrap();
    let mut keys = KeyFile::load(&f.options.paths.keys).unwrap();
    keys.keys.retain(|key| key.serial == 1);
    keys.save(&f.options.paths.keys).unwrap();
    error(
        f.admin(Admin::ConfigSet {
            text: CONFIG.into(),
        })
        .await,
        "storage",
    );
    error(f.admin(Admin::ConfigShow).await, "locked");
    connection.execute_batch("ROLLBACK;").unwrap();
    done(task).await;
    let vault = Vault::unlock(&f.options.paths, f.source.as_ref()).unwrap();
    assert!(vault.next_db_key().is_some());
}

#[tokio::test]
async fn status_works_locked_and_reports_enrolment() {
    let f = Fixture::new();
    let mut keys = KeyFile::load(&f.options.paths.keys).unwrap();
    keys.keys.retain(|key| key.serial == 1);
    keys.save(&f.options.paths.keys).unwrap();
    let task = f.start();
    let status = ok(f.admin(Admin::Status).await);
    assert_eq!(status["unlocked"], false);
    assert_eq!(status["enrolled_keys"], 1);
    assert!(status["warnings"].to_string().contains("only one"));
    ok(f.admin(Admin::ConfigShow).await);
    let status = ok(f.admin(Admin::Status).await);
    assert_eq!(status["unlocked"], true);
    assert_eq!(status["key"], "first");
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}

#[tokio::test]
async fn connection_limit_refuses_excess_clients() {
    let f = Fixture::new();
    let task = f.start();
    let mut clients = Vec::new();
    for _ in 0..64 {
        clients.push(UnixStream::connect(f.socket()).await.unwrap());
    }
    let excess = UnixStream::connect(f.socket()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(1),
        BufReader::new(excess).read_line(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(error(serde_json::from_str(&response).unwrap(), "usage").contains("too many"));
    drop(clients);
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match f.admin(Admin::Status).await {
                WireResponse::Ok(_) => break,
                WireResponse::Err { code, message, .. } => {
                    assert_eq!(code, "usage");
                    assert!(message.contains("too many"));
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }
    })
    .await
    .unwrap();
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}

#[tokio::test]
async fn hung_presence_check_ends_the_service() {
    let f = Fixture::new();
    let task = f.start();
    ok(f.admin(Admin::ConfigShow).await);
    f.source.hangs.store(true, Ordering::SeqCst);
    done(task).await;
    f.source.hangs.store(false, Ordering::SeqCst);
}

#[tokio::test]
async fn failed_connect_never_exposes_the_api_key() {
    let f = Fixture::new();
    let task = f.start();
    let value = ["invented", "\n", "header"].concat();
    ok(f.admin(Admin::SecretSet {
        name: "lab-key".into(),
        value: value.clone(),
    })
    .await);
    let response = f.request(read()).await;
    assert!(
        !serde_json::to_string(&response)
            .unwrap()
            .contains("invented")
    );
    assert!(!error(response, "config").contains(&value));
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}

#[tokio::test]
async fn status_warns_about_ignored_keys() {
    let f = Fixture::new();
    let mut keys = KeyFile::load(&f.options.paths.keys).unwrap();
    keys.keys
        .push(f.source.read_slot(3, 1, "ignored fixture").unwrap());
    keys.save(&f.options.paths.keys).unwrap();
    let task = f.start();
    ok(f.admin(Admin::ConfigShow).await);
    let status = ok(f.admin(Admin::Status).await);
    assert!(status["warnings"].to_string().contains("ignored fixture"));
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}

#[tokio::test]
async fn existing_data_override_directory_mode_is_preserved() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let parent = f.options.db.parent().unwrap();
    std::fs::create_dir(parent).unwrap();
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let task = f.start();
    ok(f.admin(Admin::ConfigShow).await);
    assert_eq!(
        parent.metadata().unwrap().permissions().mode() & 0o777,
        0o755
    );
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}

#[tokio::test]
async fn invalid_admin_values_are_refused() {
    let f = Fixture::new();
    let task = f.start();
    for value in ["short", "[redacted]"] {
        error(
            f.admin(Admin::SecretSet {
                name: "lab-key".into(),
                value: value.into(),
            })
            .await,
            "usage",
        );
    }
    error(
        f.admin(Admin::ConfigSet {
            text: format!("{CONFIG}\n# [redacted]"),
        })
        .await,
        "config",
    );
    assert_eq!(ok(f.admin(Admin::ConfigShow).await), CONFIG);
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}

#[tokio::test]
async fn unknown_tool_is_a_usage_error() {
    let f = Fixture::new();
    let task = f.start();
    error(
        f.request(Body::Execute {
            tool: "unknown".into(),
            inputs: Settings::new(),
            options: ChangeOptions::default(),
        })
        .await,
        "usage",
    );
    ok(f.admin(Admin::Stop).await);
    done(task).await;
}
