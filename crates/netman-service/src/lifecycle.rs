//! Socket activation, instance ownership and service shutdown.
use crate::{
    keys::storage,
    server::{self, State},
    vault::{KeySource, VaultPaths},
};
use netman_core::{
    error::{Error, Result},
    paths,
};
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{net::UnixListener, task::JoinSet, time::Instant};

const DRAIN_LIMIT: Duration = Duration::from_secs(60);
const MAX_CONNECTIONS: usize = 64;

#[derive(Clone)]
pub struct ServiceOptions {
    pub paths: VaultPaths,
    pub db: PathBuf,
    pub hold_file: Option<PathBuf>,
    pub idle: Duration,
    pub poll: Duration,
}

fn private_parent(path: &Path) -> Result<&Path> {
    let parent = crate::keys::parent(path)?;
    match fs::symlink_metadata(parent) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err(Error::Storage("service parent is not a directory".into())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            paths::create_private_dir(parent)?;
        }
        Err(error) => return Err(storage(error)),
    }
    Ok(parent)
}

/// Accept a systemd socket or bind a private local socket.
/// # Errors
/// Returns an error if the socket cannot be acquired.
pub fn listener(socket: &Path) -> Result<UnixListener> {
    if let Some(listener) = listenfd::ListenFd::from_env()
        .take_unix_listener(0)
        .map_err(storage)?
    {
        listener.set_nonblocking(true).map_err(storage)?;
        return UnixListener::from_std(listener).map_err(storage);
    }
    let parent = private_parent(socket)?;
    let metadata = fs::symlink_metadata(parent).map_err(storage)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(Error::Storage(
            "socket directory must have mode 0700; use chmod 0700 on the socket directory".into(),
        ));
    }
    // Serialize stale-socket inspection and binding inside this directory.
    let socket_guard = fs::File::open(parent).map_err(storage)?;
    rustix::fs::flock(
        &socket_guard,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .map_err(|_| Error::Storage("socket directory is busy".into()))?;
    if let Ok(meta) = fs::symlink_metadata(socket) {
        if !meta.file_type().is_socket() {
            return Err(Error::Storage("socket path is not a socket".into()));
        }
        match std::os::unix::net::UnixStream::connect(socket) {
            Ok(_) => return Err(Error::Storage("service socket is already live".into())),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                fs::remove_file(socket).map_err(storage)?;
            }
            Err(error) => return Err(storage(error)),
        }
    }
    let listener = UnixListener::bind(socket).map_err(storage)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600)).map_err(storage)?;
    Ok(listener)
}

/// Serve requests until stopped, idle while locked, or the unlocking key is removed.
/// # Errors
/// Returns an error if the service cannot start or accept connections.
pub async fn run(
    listener: UnixListener,
    source: Arc<dyn KeySource>,
    o: ServiceOptions,
) -> Result<()> {
    run_inner(listener, State::new(o, source), DRAIN_LIMIT).await
}

/// Run the real socket service with a test adapter.
/// # Errors
/// Returns the same service errors as [run].
#[cfg(feature = "testing")]
pub async fn run_with_adapter(
    listener: UnixListener,
    source: Arc<dyn KeySource>,
    options: ServiceOptions,
    adapter: Arc<dyn netman_core::adapter::Adapter>,
) -> Result<()> {
    let mut state = State::new(options, source);
    state.adapter = Some(adapter);
    run_inner(listener, state, DRAIN_LIMIT).await
}

fn instance_lock(db: &Path) -> Result<fs::File> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| Error::Storage("cannot disable process dumps".into()))?;
    let core = rustix::process::getrlimit(rustix::process::Resource::Core);
    rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: core.maximum,
        },
    )
    .map_err(|_| Error::Storage("cannot disable core dumps".into()))?;
    let directory = private_parent(db)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(directory.join("service.lock"))
        .map_err(storage)?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Error::Storage("service already running".into()))?;
    Ok(lock)
}

async fn run_inner(listener: UnixListener, state: State, drain: Duration) -> Result<()> {
    run_shared(listener, Arc::new(state), drain).await
}

async fn run_shared(listener: UnixListener, state: Arc<State>, drain: Duration) -> Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(storage)?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(storage)?;
    let lock = instance_lock(&state.options.db)?;
    state.refresh_status(None);
    let mut connections = JoinSet::new();
    let mut tick = tokio::time::interval(state.options.poll);
    let mut closing = state.closing.subscribe();
    let mut closing_at: Option<Instant> = None;
    let mut changes_finished = false;
    let mut presence_check: Option<tokio::sync::oneshot::Receiver<bool>> = None;
    let mut missed = 0;
    let mut accept_after = Instant::now();
    let timed_out = loop {
        tokio::select! {
            _ = terminate.recv() => state.close(),
            _ = interrupt.recv() => state.close(),
            accepted = async {
                tokio::time::sleep_until(accept_after).await;
                listener.accept().await
            } => {
                // During the drain, dispatch refuses new work with locked.
                let (mut stream, _) = match accepted {
                    Ok(value) => value,
                    Err(error) => {
                        accept_after = Instant::now() + accept_retry_delay(&error);
                        continue;
                    }
                };
                if connections.len() >= MAX_CONNECTIONS {
                    // A tiny bounded reply cannot occupy the accept loop.
                    let _ = tokio::time::timeout(state.options.poll, server::write_reply(&mut stream, server::reply(Err(Error::Usage("too many simultaneous connections".into()))))).await;
                } else {
                    connections.spawn(server::connection(stream, state.clone()));
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            () = async { let _ = closing.wait_for(|value| *value).await; }, if closing_at.is_none() => {
                closing_at = Some(Instant::now());
            }
            finished = async {
                let start = closing_at.expect("closing has started");
                state.finish_current(drain.saturating_sub(start.elapsed())).await
            }, if closing_at.is_some() && !changes_finished => {
                changes_finished = finished;
            }
            () = async {
                if let Some(start) = closing_at {
                    tokio::time::sleep_until(start + drain).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => break state.blocking_count() != 0,
            present = async {
                if let Some(check) = &mut presence_check {
                    check.await.unwrap_or(false)
                } else {
                    std::future::pending().await
                }
            } => {
                presence_check = None;
                missed = 0;
                if !present { state.close(); }
            }
            _ = tick.tick() => {
                if !state.unlocked.load(Ordering::SeqCst) && state.active.load(Ordering::SeqCst) == 0 && state.last_request.lock().unwrap().elapsed() >= state.options.idle { state.close(); }
                let is_closing = *state.closing.borrow();
                if presence_check.is_some() {
                    missed += 1;
                    if missed >= 3 { state.close(); }
                } else if !is_closing
                    && let Some(presence) = state.presence.lock().unwrap().clone()
                {
                    // A PC/SC call can hang indefinitely. A dedicated thread
                    // cannot prevent the Tokio runtime from shutting down.
                    let (sender, receiver) = tokio::sync::oneshot::channel();
                    if std::thread::Builder::new().spawn(move || {
                        let _ = sender.send(presence.is_present());
                    }).is_err() {
                        state.close();
                    } else {
                        presence_check = Some(receiver);
                    }
                }
                if *state.closing.borrow() {
                    let start = *closing_at.get_or_insert_with(Instant::now);
                    if start.elapsed() >= state.options.poll && state.active.load(Ordering::SeqCst) == 0 && state.blocking_count() == 0 && changes_finished {
                        break false;
                    }
                }
            }
        }
    };
    finish_shutdown(listener, state, lock, connections, timed_out).await
}

async fn finish_shutdown(
    listener: UnixListener,
    state: Arc<State>,
    lock: fs::File,
    mut connections: JoinSet<()>,
    timed_out: bool,
) -> Result<()> {
    state.close();
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    let tasks_joined = state.cancel_and_join_tasks().await;
    if timed_out || state.blocking_count() != 0 || !tasks_joined {
        // The service exits on this path. Retain state and the instance lock
        // in case an unjoined worker still uses them.
        std::mem::forget(state);
        std::mem::forget(lock);
        return Err(Error::Storage(
            "service shutdown limit reached with work still running".into(),
        ));
    }
    state.clear();
    drop(state);
    drop(listener);
    drop(lock);
    Ok(())
}

fn accept_retry_delay(_error: &std::io::Error) -> Duration {
    Duration::from_millis(25)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        keys::{EnrolledKey, KeyFile},
        vault::{Presence, Vault},
    };
    use age::x25519::Identity;
    use netman_core::{
        adapter::{Adapter, GuardFinding},
        engine::ChangeOptions,
        model::{Kind, Settings},
        protocol::{Admin, Body, PROTOCOL_VERSION, WireOrigin, WireRequest, WireResponse},
        store::{Action, DbKey, Interface, NewChange, Origin, Outcome, Scope, Store},
        testing::FakeAdapter,
    };
    use serde_json::json;
    use std::{io::Read, sync::atomic::AtomicBool};
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::UnixStream,
        sync::Notify,
    };
    use zeroize::Zeroizing;

    struct Software {
        identity: Identity,
        plugged: Arc<AtomicBool>,
        unlock_block: Arc<Block>,
        slot_block: Arc<Block>,
    }
    #[derive(Default)]
    struct Block {
        blocked: AtomicBool,
        entered: Notify,
        finished: AtomicBool,
    }
    impl Block {
        fn wait(&self) {
            if self.blocked.load(Ordering::SeqCst) {
                self.entered.notify_one();
                let start = std::time::Instant::now();
                while self.blocked.load(Ordering::SeqCst)
                    && start.elapsed() < Duration::from_secs(5)
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                self.finished.store(true, Ordering::SeqCst);
            }
        }
        fn start(&self) {
            self.blocked.store(true, Ordering::SeqCst);
        }
        fn release(&self) {
            self.blocked.store(false, Ordering::SeqCst);
        }
        async fn entered(&self) {
            tokio::time::timeout(Duration::from_secs(2), self.entered.notified())
                .await
                .unwrap();
        }
    }
    struct TestPresence(Arc<AtomicBool>);
    impl Presence for TestPresence {
        fn is_present(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }
    impl KeySource for Software {
        fn unlock(
            &self,
            keys: &KeyFile,
            ciphertext: &[u8],
        ) -> Result<(Zeroizing<Vec<u8>>, EnrolledKey, Box<dyn Presence>)> {
            self.unlock_block.wait();
            let mut bytes = Zeroizing::new(Vec::new());
            age::Decryptor::new(ciphertext)
                .unwrap()
                .decrypt([&self.identity as &dyn age::Identity].into_iter())
                .unwrap()
                .read_to_end(&mut bytes)
                .unwrap();
            Ok((
                bytes,
                keys.keys[0].clone(),
                Box::new(TestPresence(self.plugged.clone())),
            ))
        }
        #[allow(deprecated)] // Software-only test identity.
        fn read_slot(&self, serial: u32, slot: u8, label: &str) -> Result<EnrolledKey> {
            self.slot_block.wait();
            Ok(EnrolledKey {
                serial,
                slot,
                label: label.into(),
                identity: "software".into(),
                recipient: Identity::generate().to_public().to_string(),
            })
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        options: ServiceOptions,
        source: Arc<Software>,
        socket: PathBuf,
    }
    impl Fixture {
        #[allow(deprecated)] // Software-only test identities.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let source = Arc::new(Software {
                identity: Identity::generate(),
                plugged: Arc::new(AtomicBool::new(true)),
                unlock_block: Arc::new(Block::default()),
                slot_block: Arc::new(Block::default()),
            });
            let paths = VaultPaths {
                keys: dir.path().join("keys"),
                config: dir.path().join("vault"),
            };
            let keys = KeyFile {
                keys: vec![EnrolledKey {
                    serial: 1,
                    slot: 1,
                    label: "test".into(),
                    identity: "software".into(),
                    recipient: source.identity.to_public().to_string(),
                }],
            };
            Vault::create(&paths, keys, "[controllers.lab]\nvendor='unifi'\nurl='http://127.0.0.1:9'\napi_key_secret='lab-key'\n").unwrap();
            let value = ["test", "credential"].join("-");
            Vault::unlock(&paths, source.as_ref())
                .unwrap()
                .set_secret("lab-key", value.into())
                .unwrap();
            let options = ServiceOptions {
                paths,
                db: dir.path().join("data/db"),
                hold_file: Some(dir.path().join("hold")),
                idle: Duration::from_secs(5),
                poll: Duration::from_millis(10),
            };
            let socket = dir.path().join("runtime/socket");
            Self {
                _dir: dir,
                options,
                source,
                socket,
            }
        }
        async fn request(&self, body: Body) -> WireResponse {
            self.request_optional(body)
                .await
                .expect("expected response")
        }
        async fn request_optional(&self, body: Body) -> Option<WireResponse> {
            let req = WireRequest {
                version: PROTOCOL_VERSION,
                controller: None,
                origin: WireOrigin {
                    interface: Interface::Mcp,
                    client: Some("fixture".into()),
                    actor: None,
                    reason: None,
                },
                body,
            };
            let mut stream = UnixStream::connect(&self.socket).await.unwrap();
            let mut bytes = serde_json::to_vec(&req).unwrap();
            bytes.push(b'\n');
            stream.write_all(&bytes).await.unwrap();
            let mut response = String::new();
            let count = BufReader::new(stream)
                .read_line(&mut response)
                .await
                .unwrap();
            if count == 0 {
                None
            } else {
                Some(serde_json::from_str(&response).unwrap())
            }
        }
    }
    fn change() -> Body {
        Body::Execute {
            tool: "networks_create".into(),
            inputs: json!({"name":"test"}).as_object().unwrap().clone(),
            options: ChangeOptions::default(),
        }
    }
    type StoreWitness = Arc<std::sync::Mutex<Option<std::sync::Weak<Store>>>>;
    fn watch_store(state: &mut State) -> StoreWitness {
        let witness = Arc::new(std::sync::Mutex::new(None));
        let weak = witness.clone();
        state.before_read = Some(Arc::new(move |store| {
            *weak.lock().unwrap() = Some(store);
        }));
        witness
    }

    fn assert_store_released(witness: &StoreWitness) {
        assert!(
            witness
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .upgrade()
                .is_none()
        );
    }

    #[tokio::test]
    async fn waiting_write_refuses_reconfigured_address() {
        let mut fixture = Fixture::new();
        fixture.options.poll = Duration::from_millis(250);
        let f = Arc::new(fixture);
        let fake = Arc::new(FakeAdapter::new(vec![]));
        let (started, release) = fake.pause_next_write();
        let entered = Arc::new(tokio::sync::Notify::new());
        let mut state = State::new(f.options.clone(), f.source.clone());
        state.adapter = Some(fake.clone());
        state.before_gate = Some(entered.clone());
        let socket = listener(&f.socket).unwrap();
        let service = tokio::spawn(run_inner(socket, state, Duration::from_secs(2)));
        let client = f.clone();
        let first = tokio::spawn(async move { client.request(change()).await });
        entered.notified().await;
        started.notified().await;
        let client = f.clone();
        let waiting = tokio::spawn(async move { client.request(change()).await });
        entered.notified().await;
        assert!(matches!(f.request(Body::Admin(Admin::ConfigSet { text: "[controllers.lab]\nvendor='unifi'\nurl='http://127.0.0.1:10'\napi_key_secret='lab-key'\n".into() })).await, WireResponse::Ok(_)));
        release.notify_one();
        assert!(matches!(first.await.unwrap(), WireResponse::Ok(_)));
        assert!(
            matches!(waiting.await.unwrap(), WireResponse::Err {exit_code: 4, message, ..} if message.contains("now points to a different address; nothing was sent"))
        );
        assert_eq!(
            fake.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| *call == "create")
                .count(),
            1
        );
        stop(&f).await;
        service.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn waiting_write_refuses_reconfigured_query() {
        let mut fixture = Fixture::new();
        fixture.options.poll = Duration::from_millis(250);
        let f = Arc::new(fixture);
        let fake = Arc::new(FakeAdapter::new(vec![]));
        let (started, release) = fake.pause_next_write();
        let entered = Arc::new(tokio::sync::Notify::new());
        let mut state = State::new(f.options.clone(), f.source.clone());
        state.adapter = Some(fake.clone());
        state.before_gate = Some(entered.clone());
        let socket = listener(&f.socket).unwrap();
        let service = tokio::spawn(run_inner(socket, state, Duration::from_secs(2)));
        assert!(matches!(f.request(Body::Admin(Admin::ConfigSet { text: "[controllers.lab]\nvendor='unifi'\nurl='http://127.0.0.1:9?controller=A&path='\napi_key_secret='lab-key'\n".into() })).await, WireResponse::Ok(_)));
        let client = f.clone();
        let first = tokio::spawn(async move { client.request(change()).await });
        entered.notified().await;
        started.notified().await;
        let client = f.clone();
        let waiting = tokio::spawn(async move { client.request(change()).await });
        entered.notified().await;
        assert!(matches!(f.request(Body::Admin(Admin::ConfigSet { text: "[controllers.lab]\nvendor='unifi'\nurl='http://127.0.0.1:9?controller=B&path='\napi_key_secret='lab-key'\n".into() })).await, WireResponse::Ok(_)));
        release.notify_one();
        assert!(matches!(first.await.unwrap(), WireResponse::Ok(_)));
        assert!(
            matches!(waiting.await.unwrap(), WireResponse::Err {exit_code: 4, message, ..} if message.contains("now points to a different address; nothing was sent"))
        );
        assert_eq!(
            fake.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| *call == "create")
                .count(),
            1
        );
        stop(&f).await;
        service.await.unwrap().unwrap();
    }

    async fn drain_test(release: bool, stop_signal: bool) {
        let mut fixture = Fixture::new();
        // Keep the presence deadline tolerant of parallel test scheduling.
        fixture.options.poll = Duration::from_millis(50);
        let f = Arc::new(fixture);
        let drain = Duration::from_millis(500);
        let fake = Arc::new(FakeAdapter::new(vec![]));
        let (started, finish) = if release {
            fake.pause_next_write()
        } else {
            fake.pause_readback()
        };
        let mut state = State::new(f.options.clone(), f.source.clone());
        state.adapter = Some(fake.clone());
        let store_weak = watch_store(&mut state);
        let socket = listener(&f.socket).unwrap();
        let service = tokio::spawn(run_inner(socket, state, drain));
        let client = f.clone();
        let operation = tokio::spawn(async move { client.request_optional(change()).await });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        let queued_client = f.clone();
        let queued = tokio::spawn(async move { queued_client.request(change()).await });
        // Reads can proceed while configuration work is active.
        let history = f.request(read()).await;
        assert!(matches!(history, WireResponse::Ok(_)), "{history:?}");
        let now = Instant::now();
        if stop_signal {
            assert!(matches!(
                f.request(Body::Admin(Admin::Stop)).await,
                WireResponse::Ok(_)
            ));
        } else {
            f.source.plugged.store(false, Ordering::SeqCst);
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if matches!(f.request(Body::Admin(Admin::Status)).await, WireResponse::Err { code, .. } if code == "locked") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        assert!(
            matches!(queued.await.unwrap(), WireResponse::Err { code, .. } if code == "locked")
        );
        if release {
            finish.notify_one();
        }
        tokio::time::timeout(Duration::from_secs(2), service)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let response = operation.await.unwrap();
        assert_store_released(&store_weak);
        assert_eq!(Arc::strong_count(&fake), 1);
        if release {
            assert!(matches!(response, Some(WireResponse::Ok(_))));
        } else {
            assert!(now.elapsed() >= drain);
            assert!(response.is_none());
        }
        f.source.plugged.store(true, Ordering::SeqCst);
        let vault = Vault::unlock(&f.options.paths, f.source.as_ref()).unwrap();
        let store = Store::open(&f.options.db, &DbKey::from_bytes(*vault.db_key())).unwrap();
        let changes = store
            .changes(&netman_core::store::ChangeFilter {
                scope: None,
                limit: 10,
                kind: None,
                outcome: None,
            })
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].new.origin.pid, std::process::id());
        assert_eq!(
            changes[0].new.origin.os_user,
            uzers::get_current_username().unwrap().to_string_lossy()
        );
        assert_eq!(
            changes[0].finish.outcome,
            if release {
                Outcome::Succeeded
            } else {
                Outcome::Pending
            }
        );
        if !release {
            drop(store);
            restart_and_settle(&f, &fake, &vault, changes[0].id).await;
        }
    }

    async fn restart_and_settle(f: &Fixture, fake: &Arc<FakeAdapter>, vault: &Vault, id: i64) {
        let mut restart = State::new(f.options.clone(), f.source.clone());
        restart.adapter = Some(fake.clone());
        let service = tokio::spawn(run_inner(
            listener(&f.socket).unwrap(),
            restart,
            Duration::from_millis(200),
        ));
        // Unlock using a non-history request; background settling must do the work.
        assert!(matches!(
            f.request(Body::Execute {
                tool: "networks_list".into(),
                inputs: Settings::new(),
                options: ChangeOptions::default()
            })
            .await,
            WireResponse::Ok(_)
        ));
        let store = Store::open(&f.options.db, &DbKey::from_bytes(*vault.db_key())).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if store.change(id).unwrap().unwrap().finish.outcome == Outcome::Succeeded {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        stop(f).await;
        service.await.unwrap().unwrap();
        assert_eq!(fake.list(Kind::Networks).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn inflight_operation_finishes_and_is_recorded() {
        drain_test(true, false).await;
    }

    #[tokio::test]
    async fn inflight_operation_is_cut_off_at_limit() {
        drain_test(false, false).await;
    }

    #[tokio::test]
    async fn stop_drains_active_changes() {
        drain_test(true, true).await;
    }

    #[tokio::test]
    #[allow(deprecated)] // Software-only test identities.
    async fn removing_unlocking_key_drains_and_redacts_reply() {
        let mut fixture = Fixture::new();
        fixture.options.poll = Duration::from_millis(50);
        let f = Arc::new(fixture);
        let second = Software {
            identity: Identity::generate(),
            plugged: Arc::new(AtomicBool::new(true)),
            unlock_block: Arc::new(Block::default()),
            slot_block: Arc::new(Block::default()),
        };
        let mut vault = Vault::unlock(&f.options.paths, f.source.as_ref()).unwrap();
        vault
            .add_key(EnrolledKey {
                serial: 2,
                slot: 1,
                label: "second".into(),
                identity: "software".into(),
                recipient: second.identity.to_public().to_string(),
            })
            .unwrap();
        drop(vault);
        let fake = Arc::new(FakeAdapter::new(vec![]));
        let value = ["test", "credential"].join("-");
        fake.set_guard(GuardFinding::PathUnknown(format!("warning {value}")));
        let (entered, release) = fake.pause_next_write();
        let mut state = State::new(f.options.clone(), f.source.clone());
        state.adapter = Some(fake.clone());
        let state = Arc::new(state);
        let service = tokio::spawn(run_shared(
            listener(&f.socket).unwrap(),
            state.clone(),
            Duration::from_secs(2),
        ));
        let client = f.clone();
        let operation = tokio::spawn(async move { client.request(change()).await });
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        let client = f.clone();
        let queued = tokio::spawn(async move { client.request(change()).await });
        assert!(matches!(f.request(read()).await, WireResponse::Ok(_)));
        assert!(matches!(
            f.request(Body::Admin(Admin::KeyRemove { serial: 1 })).await,
            WireResponse::Ok(_)
        ));
        assert!(state.plaintext_cleared());
        assert!(
            matches!(queued.await.unwrap(), WireResponse::Err { code, .. } if code == "locked")
        );
        assert!(!service.is_finished());
        release.notify_one();
        let response = operation.await.unwrap();
        assert!(matches!(response, WireResponse::Ok(_)));
        let response = serde_json::to_string(&response).unwrap();
        assert!(!response.contains(&value));
        assert!(response.contains("[redacted]"));
        tokio::time::timeout(Duration::from_secs(3), service)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let vault = Vault::unlock(&f.options.paths, &second).unwrap();
        let store = Store::open(&f.options.db, &DbKey::from_bytes(*vault.db_key())).unwrap();
        assert_eq!(
            store.change(1).unwrap().unwrap().finish.outcome,
            Outcome::Succeeded
        );
        assert!(store.change(2).unwrap().is_none());
        assert_eq!(fake.list(Kind::Networks).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn shutdown_joins_paused_background_settlement() {
        let mut fixture = Fixture::new();
        fixture.options.poll = Duration::from_millis(50);
        let f = Arc::new(fixture);
        let vault = Vault::unlock(&f.options.paths, f.source.as_ref()).unwrap();
        fs::create_dir_all(f.options.db.parent().unwrap()).unwrap();
        fs::set_permissions(
            f.options.db.parent().unwrap(),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let store = Store::open(&f.options.db, &DbKey::from_bytes(*vault.db_key())).unwrap();
        let id = store
            .insert_pending(&NewChange {
                address: None,
                scope: Scope {
                    controller: "lab".into(),
                    site: "default".into(),
                },
                operation: "networks_create".into(),
                action: Action::Create,
                kind: Kind::Networks,
                vendor_id: Some("fake-1".into()),
                name: "test".into(),
                inputs: json!({}),
                requested: Settings::new(),
                before: None,
                existing_ids: vec![],
                origin: Origin {
                    interface: Interface::Cli,
                    os_user: "test".into(),
                    pid: 1,
                    client: None,
                    actor: None,
                    reason: None,
                },
                forced: false,
                undoes: None,
            })
            .unwrap();
        drop(store);
        let fake = Arc::new(FakeAdapter::new(vec![]));
        let (entered, _release) = fake.pause_next_get();
        let mut state = State::new(f.options.clone(), f.source.clone());
        state.adapter = Some(fake.clone());
        let store_weak = watch_store(&mut state);
        let service = tokio::spawn(run_inner(
            listener(&f.socket).unwrap(),
            state,
            Duration::from_secs(1),
        ));
        assert!(matches!(
            f.request(Body::Execute {
                tool: "networks_list".into(),
                inputs: Settings::new(),
                options: ChangeOptions::default()
            })
            .await,
            WireResponse::Ok(_)
        ));
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        assert!(matches!(f.request(read()).await, WireResponse::Ok(_)));
        stop(&f).await;
        tokio::time::timeout(Duration::from_secs(2), service)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_store_released(&store_weak);
        assert_eq!(Arc::strong_count(&fake), 1);
        let store = Store::open(&f.options.db, &DbKey::from_bytes(*vault.db_key())).unwrap();
        assert_eq!(
            store.change(id).unwrap().unwrap().finish.outcome,
            Outcome::Pending
        );
    }

    fn read() -> Body {
        Body::Execute {
            tool: "changes_list".into(),
            inputs: Settings::new(),
            options: ChangeOptions::default(),
        }
    }
    fn add() -> Body {
        Body::Admin(Admin::KeyAdd {
            serial: 2,
            slot: 1,
            label: "second".into(),
        })
    }
    async fn stop(f: &Fixture) {
        assert!(matches!(
            f.request(Body::Admin(Admin::Stop)).await,
            WireResponse::Ok(_)
        ));
    }
    #[tokio::test]
    async fn blocked_read_slot_does_not_block_read_or_status() {
        let f = Arc::new(Fixture::new());
        let service = tokio::spawn(run_inner(
            listener(&f.socket).unwrap(),
            State::new(f.options.clone(), f.source.clone()),
            Duration::from_millis(250),
        ));
        assert!(matches!(f.request(read()).await, WireResponse::Ok(_)));
        f.source.slot_block.start();
        let client = f.clone();
        let operation = tokio::spawn(async move { client.request_optional(add()).await });
        f.source.slot_block.entered().await;
        let (read_reply, status) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(f.request(read()), f.request(Body::Admin(Admin::Status)))
        })
        .await
        .unwrap();
        assert!(matches!(read_reply, WireResponse::Ok(_)));
        assert!(matches!(status, WireResponse::Ok(_)));
        f.source.slot_block.release();
        assert!(matches!(
            operation.await.unwrap(),
            Some(WireResponse::Ok(_))
        ));
        stop(&f).await;
        tokio::time::timeout(Duration::from_secs(1), service)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    async fn blocking_admin_test(release: bool) {
        let f = Arc::new(Fixture::new());
        let block = Arc::new(Block::default());
        let worker = block.clone();
        let mut state = State::new(f.options.clone(), f.source.clone());
        state.before_admin = Some(Arc::new(move || worker.wait()));
        let service = tokio::spawn(run_inner(
            listener(&f.socket).unwrap(),
            state,
            Duration::from_millis(250),
        ));
        assert!(matches!(f.request(read()).await, WireResponse::Ok(_)));
        block.start();
        let text = "[controllers.lab]\nvendor='unifi'\nurl='http://127.0.0.1:9'\napi_key_secret='lab-key'\n# updated";
        let client = f.clone();
        let operation = tokio::spawn(async move {
            client
                .request_optional(Body::Admin(Admin::ConfigSet { text: text.into() }))
                .await
        });
        block.entered().await;
        let status = tokio::time::timeout(
            Duration::from_millis(100),
            f.request(Body::Admin(Admin::Status)),
        )
        .await
        .unwrap();
        assert!(matches!(status, WireResponse::Ok(value) if value["unlocked"] == true));
        let start = Instant::now();
        stop(&f).await;
        if release {
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!service.is_finished());
            block.release();
        }
        let result = tokio::time::timeout(Duration::from_secs(1), service)
            .await
            .unwrap()
            .unwrap();
        if release {
            result.unwrap();
            assert!(block.finished.load(Ordering::SeqCst));
            assert!(matches!(
                operation.await.unwrap(),
                Some(WireResponse::Ok(_))
            ));
            let vault = Vault::unlock(&f.options.paths, f.source.as_ref()).unwrap();
            assert_eq!(vault.config_text(), text);
            let store = Store::open(&f.options.db, &DbKey::from_bytes(*vault.db_key())).unwrap();
            drop(store);
            let lock = fs::File::open(f.options.db.parent().unwrap().join("service.lock")).unwrap();
            rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
        } else {
            assert!(
                matches!(result, Err(Error::Storage(message)) if message.contains("shutdown limit"))
            );
            assert!(start.elapsed() >= Duration::from_millis(250));
            block.release();
            let _ = operation.await;
        }
    }

    #[tokio::test]
    async fn blocking_admin_finishes_before_run_returns() {
        blocking_admin_test(true).await;
    }
    #[tokio::test]
    async fn stuck_blocking_admin_returns_shutdown_error() {
        blocking_admin_test(false).await;
    }

    #[tokio::test]
    async fn status_and_unlock_deadline() {
        let f = Arc::new(Fixture::new());
        let mut state = State::new(f.options.clone(), f.source.clone());
        state.unlock_timeout = Duration::from_millis(250);
        f.source.unlock_block.start();
        let service = tokio::spawn(run_inner(
            listener(&f.socket).unwrap(),
            state,
            Duration::from_secs(5),
        ));
        let client = f.clone();
        let request = tokio::spawn(async move { client.request(read()).await });
        f.source.unlock_block.entered().await;
        let status = tokio::time::timeout(
            Duration::from_millis(150),
            f.request(Body::Admin(Admin::Status)),
        )
        .await
        .unwrap();
        assert!(matches!(status, WireResponse::Ok(value) if value["unlocked"] == false));
        assert!(
            matches!(request.await.unwrap(), WireResponse::Err { code, message, .. } if code == "locked" && message.contains("did not answer"))
        );
        tokio::time::timeout(Duration::from_secs(1), service)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!f.options.db.exists());
        assert!(!f.source.unlock_block.finished.load(Ordering::SeqCst));
        f.source.unlock_block.release();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!f.options.db.exists());
    }

    #[tokio::test]
    async fn stop_abandons_unlock_worker() {
        let f = Arc::new(Fixture::new());
        let mut state = State::new(f.options.clone(), f.source.clone());
        state.unlock_timeout = Duration::from_secs(5);
        f.source.unlock_block.start();
        let service = tokio::spawn(run_inner(
            listener(&f.socket).unwrap(),
            state,
            Duration::from_secs(5),
        ));
        let client = f.clone();
        let request = tokio::spawn(async move { client.request(read()).await });
        f.source.unlock_block.entered().await;
        assert!(matches!(
            f.request(Body::Admin(Admin::Stop)).await,
            WireResponse::Ok(_)
        ));
        assert!(
            matches!(request.await.unwrap(), WireResponse::Err { code, .. } if code == "locked")
        );
        tokio::time::timeout(Duration::from_secs(1), service)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!f.source.unlock_block.finished.load(Ordering::SeqCst));
        f.source.unlock_block.release();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!f.options.db.exists());
    }

    #[tokio::test]
    async fn cancelled_change_list_drains_blocking_worker() {
        let f = Arc::new(Fixture::new());
        let block = Arc::new(Block::default());
        let mut state = State::new(f.options.clone(), f.source.clone());
        let worker = block.clone();
        let store_weak = Arc::new(std::sync::Mutex::new(None));
        let weak = store_weak.clone();
        state.before_read = Some(Arc::new(move |store| {
            *weak.lock().unwrap() = Some(store);
            worker.wait();
        }));
        block.start();
        let service = tokio::spawn(run_inner(
            listener(&f.socket).unwrap(),
            state,
            Duration::from_millis(250),
        ));
        let client = f.clone();
        let read_task = tokio::spawn(async move { client.request(read()).await });
        block.entered().await;
        stop(&f).await;
        assert!(
            matches!(read_task.await.unwrap(), WireResponse::Err { code, .. } if code == "locked")
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!service.is_finished());
        block.release();
        tokio::time::timeout(Duration::from_secs(1), service)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(block.finished.load(Ordering::SeqCst));
        assert!(
            store_weak
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .upgrade()
                .is_none()
        );
        let vault = Vault::unlock(&f.options.paths, f.source.as_ref()).unwrap();
        let store = Store::open(&f.options.db, &DbKey::from_bytes(*vault.db_key())).unwrap();
        drop(store);
        let lock = fs::File::open(f.options.db.parent().unwrap().join("service.lock")).unwrap();
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    }

    #[test]
    fn accept_errors_are_retriable() {
        assert!(
            accept_retry_delay(&std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
                > Duration::ZERO
        );
        assert!(
            accept_retry_delay(&std::io::Error::from(std::io::ErrorKind::Other)) > Duration::ZERO
        );
    }

    #[test]
    fn caller_with_another_uid_is_refused() {
        let uid = rustix::process::getuid().as_raw();
        assert!(server::check_uid(uid).is_ok());
        assert!(server::check_uid(uid.wrapping_add(1)).is_err());
    }

    #[test]
    fn origin_uses_the_kernel_pid_and_user() {
        // The drain tests assert actual peer credentials inside the executed operation.
        assert!(
            serde_json::from_value::<WireOrigin>(json!({"interface":"cli","os_user":"forged"}))
                .is_err()
        );
        assert!(serde_json::from_value::<WireOrigin>(json!({"interface":"cli","pid":42})).is_err());
    }
}
