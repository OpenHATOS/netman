use crate::{
    database,
    keys::{EnrolledKey, KeyFile},
    lifecycle::ServiceOptions,
    vault::{KeySource, Presence, Vault},
};
use netman_core::{
    catalog::{self, OpClass, Operation},
    engine::{ChangeDrain, Engine, Request},
    error::{Error, Result},
    protocol::{Admin, Body, MAX_MESSAGE, PROTOCOL_VERSION, WireRequest, WireResponse},
    store::{Interface, Origin, Scope, Store},
};
use netman_unifi::UnifiAdapter;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::{Mutex as AsyncMutex, watch},
};
use zeroize::Zeroizing;

pub(crate) fn locked() -> Error {
    Error::Locked("service is locking; restart with an enrolled YubiKey".into())
}

pub(crate) fn reply(result: Result<Value>) -> WireResponse {
    reply_for(result, Interface::Cli)
}

fn reply_for(result: Result<Value>, interface: Interface) -> WireResponse {
    match result {
        Ok(value) => WireResponse::Ok(value),
        Err(error) => {
            let mut details = error.details();
            let mut message = error.to_string();
            let force = match interface {
                Interface::Cli => "--force",
                Interface::Mcp => "the force argument",
            };
            let show = |change_id: &str| match interface {
                Interface::Cli => format!("netman changes show {change_id}"),
                Interface::Mcp => format!("changes_show (target {change_id})"),
            };
            let advice = match &error {
                Error::Refused { reasons } => {
                    message = format!("Refused: {}.", reasons.join("; "));
                    Some(format!(
                        "Repeating with {force} bypasses this safety check and risks disrupting the network or losing access to the controller."
                    ))
                }
                Error::OutcomeUnknown { change_id, .. } | Error::ResultNotStored { change_id } => {
                    Some(format!(
                        "Do not repeat the change. Use {} to check its outcome.",
                        show(change_id)
                    ))
                }
                Error::Unsettled { change_id } => Some(format!(
                    "Wait about 10 seconds and check the earlier change with {}. A successful read after the delay allows further changes with a warning if the outcome remains unknown.",
                    show(change_id)
                )),
                Error::Protected { .. } => Some(match interface {
                    Interface::Cli => "--force does not help.".into(),
                    Interface::Mcp => "The force argument does not help.".into(),
                }),
                _ => None,
            };
            if let Some(advice) = advice {
                if !message.ends_with('.') {
                    message.push('.');
                }
                message.push(' ');
                message.push_str(&advice);
                details["advice"] = json!(advice);
            }
            WireResponse::Err {
                code: error.code().into(),
                exit_code: error.exit_code(),
                message,
                details,
            }
        }
    }
}

pub(crate) fn check_uid(uid: u32) -> Result<()> {
    if uid == rustix::process::getuid().as_raw() {
        Ok(())
    } else {
        Err(Error::Usage("caller UID is not the service UID".into()))
    }
}

const UNLOCK_LIMIT: Duration = Duration::from_secs(30);
const REDACTION_MARKERS: [&str; 3] = ["[redacted]", "[hidden]", "[masked]"];

// The same mutex serializes closing with admission, so a worker cannot
// sneak in after the lifecycle loop has observed zero outstanding calls.
#[derive(Default)]
struct BlockingWork {
    inner: Mutex<BlockingState>,
}
#[derive(Default)]
struct BlockingState {
    closed: bool,
    running: usize,
}
struct BlockingGuard(Arc<BlockingWork>);
impl Drop for BlockingGuard {
    fn drop(&mut self) {
        self.0.inner.lock().unwrap().running -= 1;
    }
}
impl BlockingWork {
    fn start(self: &Arc<Self>) -> Result<BlockingGuard> {
        let mut state = self.inner.lock().unwrap();
        if state.closed {
            return Err(locked());
        }
        state.running += 1;
        Ok(BlockingGuard(self.clone()))
    }
    fn close(&self) {
        self.inner.lock().unwrap().closed = true;
    }
    fn count(&self) -> usize {
        self.inner.lock().unwrap().running
    }
}

struct Session {
    vault: Vault,
    store: Arc<Store>,
    engines: HashMap<String, Arc<Engine>>,
    gates: HashMap<String, Arc<AsyncMutex<()>>>,
}
pub(crate) struct State {
    pub options: ServiceOptions,
    source: Arc<dyn KeySource>,
    session: Mutex<Option<Session>>,
    drain_engines: Mutex<Vec<Arc<ChangeDrain>>>,
    settling: Mutex<tokio::task::JoinSet<()>>,
    session_gate: Arc<AsyncMutex<()>>,
    pub presence: Mutex<Option<Arc<dyn Presence>>>,
    pub closing: watch::Sender<bool>,
    pub active: AtomicUsize,
    pub unlocked: AtomicBool,
    pub last_request: Mutex<tokio::time::Instant>,
    secrets: Mutex<Vec<SecretString>>,
    status: Mutex<Result<Value>>,
    blocking: Arc<BlockingWork>,
    pub(crate) unlock_timeout: Duration,
    #[cfg(test)]
    pub before_gate: Option<Arc<tokio::sync::Notify>>,
    #[cfg(test)]
    pub before_read: Option<Arc<dyn Fn(std::sync::Weak<Store>) + Send + Sync>>,
    #[cfg(test)]
    pub before_admin: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(any(test, feature = "testing"))]
    pub adapter: Option<Arc<dyn netman_core::adapter::Adapter>>,
}

fn register_drain(engines: &mut Vec<Arc<ChangeDrain>>, drain: Arc<ChangeDrain>) {
    engines.retain(|entry| Arc::strong_count(entry) > 1 || entry.has_running_tasks());
    engines.push(drain);
}

impl State {
    pub fn new(options: ServiceOptions, source: Arc<dyn KeySource>) -> Self {
        Self {
            options,
            source,
            session: Mutex::new(None),
            drain_engines: Mutex::new(Vec::new()),
            settling: Mutex::new(tokio::task::JoinSet::new()),
            session_gate: Arc::new(AsyncMutex::new(())),
            presence: Mutex::new(None),
            closing: watch::channel(false).0,
            active: AtomicUsize::new(0),
            unlocked: AtomicBool::new(false),
            last_request: Mutex::new(tokio::time::Instant::now()),
            secrets: Mutex::new(Vec::new()),
            status: Mutex::new(Ok(Value::Null)),
            blocking: Arc::new(BlockingWork::default()),
            unlock_timeout: UNLOCK_LIMIT,
            #[cfg(test)]
            before_gate: None,
            #[cfg(test)]
            before_read: None,
            #[cfg(test)]
            before_admin: None,
            #[cfg(any(test, feature = "testing"))]
            adapter: None,
        }
    }
    pub fn close(&self) {
        self.blocking.close();
        {
            let engines = self.drain_engines.lock().unwrap();
            for engine in engines.iter() {
                engine.stop_accepting();
            }
            self.closing.send_replace(true);
        }
        self.settling.lock().unwrap().abort_all();
        self.secrets.lock().unwrap().clear();
        self.drop_closed_session();
    }

    // A session worker may be rekeying or saving the vault. Never wait for its lock
    // in close(); the worker performs the same cleanup after releasing its guard.
    fn drop_closed_session(&self) {
        if *self.closing.borrow()
            && let Ok(mut session) = self.session.try_lock()
        {
            drop(session.take());
        }
    }

    pub(crate) async fn finish_current(&self, limit: Duration) -> bool {
        let engines = self.drain_engines.lock().unwrap().clone();
        let deadline = tokio::time::Instant::now() + limit;
        for engine in engines {
            if !engine
                .finish_current(deadline.saturating_duration_since(tokio::time::Instant::now()))
                .await
            {
                return false;
            }
        }
        true
    }

    pub(crate) async fn cancel_and_join_tasks(&self) -> bool {
        let engines = self.drain_engines.lock().unwrap().clone();
        for engine in &engines {
            engine.abort_tasks();
        }
        let mut settling = std::mem::take(&mut *self.settling.lock().unwrap());
        settling.abort_all();
        tokio::time::timeout(Duration::from_secs(2), async {
            while settling.join_next().await.is_some() {}
            for engine in engines {
                engine.join_tasks().await;
            }
        })
        .await
        .is_ok()
    }

    fn fail(&self) {
        self.close();
    }
    fn check(&self) -> Result<()> {
        if *self.closing.borrow() {
            Err(locked())
        } else {
            Ok(())
        }
    }
    fn check_hold(&self) -> Result<()> {
        self.check()?;
        if self
            .options
            .hold_file
            .as_ref()
            .is_some_and(|path| path.exists())
        {
            return Err(Error::Locked("service held; run netman unlock".into()));
        }
        Ok(())
    }

    pub(crate) fn blocking_count(&self) -> usize {
        self.blocking.count()
    }

    pub(crate) fn clear(&self) {
        // The lifecycle only calls this after all blocking workers and
        // connection tasks have ended.
        #[cfg(test)]
        assert!(self.settling.lock().unwrap().is_empty());
        drop(self.session.lock().unwrap().take());
        self.drain_engines.lock().unwrap().clear();
        self.secrets.lock().unwrap().clear();
        drop(self.presence.lock().unwrap().take());
        self.unlocked.store(false, Ordering::SeqCst);
    }

    async fn blocking<T: Send + 'static>(
        &self,
        action: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let guard = self.blocking.start()?;
        tokio::task::spawn_blocking(move || {
            if guard.0.inner.lock().unwrap().closed {
                return Err(locked());
            }
            let _guard = guard;
            action()
        })
        .await
        .map_err(join_error)?
    }

    // Called with the session gate held. The decryption worker owns no
    // service state and its result is installed only by this waiting request.
    async fn ensure_unlocked(self: &Arc<Self>) -> Result<()> {
        self.check_hold()?;
        if self.unlocked.load(Ordering::SeqCst) {
            return Ok(());
        }
        let _guard = self.blocking.start()?;
        let source = self.source.clone();
        let paths = self.options.paths.clone();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let deadline = tokio::time::Instant::now() + self.unlock_timeout;
        std::thread::Builder::new()
            .spawn(move || {
                let result = Vault::unlock(&paths, source.as_ref());
                let _ = sender.send((tokio::time::Instant::now(), result));
            })
            .map_err(crate::keys::storage)?;
        let mut closing = self.closing.subscribe();
        let vault = tokio::select! {
            biased;
            _ = closing.wait_for(|value| *value) => return Err(locked()),
            result = tokio::time::timeout_at(deadline, receiver) => match result {
                Ok(Ok((finished, result))) if finished < deadline => result.map_err(|error| match error {
                    Error::Locked(message) => Error::Locked(format!("{message}; plug in an enrolled YubiKey")),
                    other => other,
                })?,
                Ok(Err(_)) => return Err(Error::Storage("unlock worker failed".into())),
                Ok(Ok(_)) | Err(_) => {
                    self.close();
                    return Err(Error::Locked("YubiKey did not answer; restarting service".into()));
                }
            }
        };
        let state = self.clone();
        self.blocking(move || {
            let result = state.install_vault(vault);
            state.drop_closed_session();
            result
        })
        .await
    }

    fn install_vault(&self, mut vault: Vault) -> Result<()> {
        self.check()?;
        let store = match database::open(&mut vault, &self.options.db) {
            Ok(store) => Arc::new(store),
            Err(error) => {
                self.fail();
                return Err(error);
            }
        };
        self.check()?;
        *self.presence.lock().unwrap() = Some(vault.presence());
        let mut session = self.session.lock().unwrap();
        self.check()?;
        self.capture_secrets(&vault);
        *session = Some(Session {
            vault,
            store,
            engines: HashMap::new(),
            gates: HashMap::new(),
        });
        self.refresh_status(session.as_ref().map(|s| &s.vault));
        self.unlocked.store(true, Ordering::SeqCst);
        let controllers: Vec<_> = session
            .as_ref()
            .unwrap()
            .vault
            .config()
            .controllers
            .keys()
            .filter(|name| {
                session
                    .as_ref()
                    .unwrap()
                    .store
                    .unsettled(name)
                    .is_ok_and(|rows| !rows.is_empty())
            })
            .cloned()
            .collect();
        drop(session);
        for controller in controllers {
            if let Ok(execution) = self.engine(Some(&controller), None) {
                let engine = execution.engine;
                let mut settling = self.settling.lock().unwrap();
                if self.check().is_ok() {
                    settling.spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(5), engine.settle()).await;
                    });
                }
            }
        }
        Ok(())
    }

    pub(crate) fn refresh_status(&self, vault: Option<&Vault>) {
        let status = KeyFile::load(&self.options.paths.keys).map(|keys| {
            let mut warnings = Vec::new();
            let mut enrolled = keys.keys.len();
            if let Some(vault) = vault {
                enrolled = enrolled.saturating_sub(vault.ignored_keys().len());
                if vault.database_warning() { warnings.push("database was missing; vault predates database tracking".into()); }
                warnings.extend(vault.ignored_keys().iter().map(|key| format!("ignored key: {}", key.label)));
            }
            if !self.options.db.exists() {
                if vault.is_none() {
                    warnings.push(format!("database has not been opened at {}", self.options.db.display()));
                } else if vault.is_some_and(|v| v.database_created() != Some(false)) {
                    warnings.push(format!("database missing: {}", self.options.db.display()));
                }
            }
            if enrolled == 1 { warnings.push("only one enrolled key".into()); }
            json!({"unlocked":vault.is_some(), "key":vault.map(|v| &v.unlocked_by().label), "enrolled_keys":enrolled, "warnings":warnings})
        });
        *self.status.lock().unwrap() = status;
    }

    fn status(&self) -> Result<Value> {
        match &*self.status.lock().unwrap() {
            Ok(value) => Ok(value.clone()),
            Err(Error::Storage(message)) => Err(Error::Storage(message.clone())),
            Err(error) => Err(Error::Config(error.to_string())),
        }
    }

    fn admin(&self, admin: Admin, added: Option<EnrolledKey>) -> Result<Value> {
        self.check_hold()?;
        let mut guard = self.session.lock().unwrap();
        self.check()?;
        let s = guard.as_mut().ok_or_else(locked)?;
        #[cfg(test)]
        if let Some(before_admin) = &self.before_admin {
            before_admin();
        }
        let value = match admin {
            Admin::ConfigShow => return Ok(json!(s.vault.config_text())),
            Admin::SecretList => return Ok(json!(s.vault.secret_names())),
            Admin::KeyList => {
                let keys = KeyFile::load(&self.options.paths.keys)?;
                return Ok(json!(
                    keys.keys
                        .iter()
                        .map(|k| json!({"serial":k.serial,"slot":k.slot,"label":k.label}))
                        .collect::<Vec<_>>()
                ));
            }
            Admin::ConfigSet { text } => s.vault.set_config_text(&text),
            Admin::SecretSet { name, value } => {
                s.vault.set_secret(&name, SecretString::from(value))
            }
            Admin::SecretRemove { name } => s.vault.remove_secret(&name),
            Admin::KeyAdd { .. } => s.vault.add_key(added.expect("prepared enrollment")),
            Admin::KeyRemove { serial } => {
                let in_use = serial == s.vault.unlocked_by().serial;
                let result = database::remove_key(&mut s.vault, &s.store, serial);
                if result.is_err() && s.vault.key_removal_touched() {
                    self.fail();
                } else if result.is_ok() && in_use {
                    self.close();
                }
                result?;
                if !in_use {
                    self.capture_secrets(&s.vault);
                    self.refresh_status(Some(&s.vault));
                    s.engines.clear();
                }
                return Ok(
                    json!({"message":"Old backups that this key could open remain readable. If the YubiKey was lost, replace the controller's API key."}),
                );
            }
            Admin::Status | Admin::Stop => unreachable!(),
        };
        // Finish any staged rotation even after a failed mutation.
        if let Err(error) = database::finish_pending(&mut s.vault, &s.store) {
            self.fail();
            return Err(error);
        }
        self.capture_secrets(&s.vault);
        self.refresh_status(Some(&s.vault));
        s.engines.clear();
        value?;
        Ok(Value::Null)
    }
    fn engine(
        &self,
        controller: Option<&str>,
        expected: Option<(&str, &str)>,
    ) -> Result<Execution> {
        let mut guard = self.session.lock().unwrap();
        self.check_hold()?;
        let session = guard.as_mut().ok_or_else(locked)?;
        let (name, config) = session.vault.config().controller(controller)?;
        let address = netman_core::config::controller_address(&config.url);
        if let Some((url, site)) = expected
            && (config.url.as_str() != url || config.site != site)
        {
            return Err(Error::Conflict {
                fields: vec![format!(
                    "controller {name} now points to a different address; nothing was sent"
                )],
            });
        }
        let gate = session.gates.entry(name.into()).or_default().clone();
        if let Some(engine) = session.engines.get(name) {
            return Ok(Execution {
                engine: engine.clone(),
                controller: name.into(),
                url: config.url.to_string(),
                site: config.site.clone(),
                secrets: self.secrets(),
                gate,
                #[cfg(test)]
                store: session.store.clone(),
            });
        }
        if config.vendor != "unifi" {
            return Err(Error::Unsupported {
                vendor: config.vendor.clone(),
                operation: "connect".into(),
            });
        }
        let key = session.vault.secret(&config.api_key_secret)?;
        let adapter: Arc<dyn netman_core::adapter::Adapter> = {
            #[cfg(any(test, feature = "testing"))]
            if let Some(adapter) = &self.adapter {
                adapter.clone()
            } else {
                Arc::new(UnifiAdapter::connect(config, key)?)
            }
            #[cfg(not(any(test, feature = "testing")))]
            Arc::new(UnifiAdapter::connect(config, key)?)
        };
        let engine = Arc::new(
            Engine::new(
                Scope {
                    controller: name.into(),
                    site: config.site.clone(),
                },
                adapter,
                session.store.clone(),
            )
            .with_address(address.clone()),
        );
        {
            let mut engines = self.drain_engines.lock().unwrap();
            self.check()?;
            register_drain(&mut engines, engine.drain_handle());
        }
        session.engines.insert(name.into(), engine.clone());
        Ok(Execution {
            engine,
            controller: name.into(),
            url: config.url.to_string(),
            site: config.site.clone(),
            secrets: self.secrets(),
            gate,
            #[cfg(test)]
            store: session.store.clone(),
        })
    }
    fn capture_secrets(&self, vault: &Vault) {
        let captured = vault
            .secret_names()
            .iter()
            .filter_map(|name| vault.secret(name).ok())
            .collect();
        let mut secrets = self.secrets.lock().unwrap();
        if self.check().is_ok() {
            *secrets = captured;
        }
    }
    #[cfg(test)]
    pub(crate) fn plaintext_cleared(&self) -> bool {
        self.session.lock().unwrap().is_none() && self.secrets.lock().unwrap().is_empty()
    }
    fn secrets(&self) -> Vec<SecretString> {
        self.secrets.lock().unwrap().clone()
    }
}

struct Execution {
    engine: Arc<Engine>,
    controller: String,
    url: String,
    site: String,
    secrets: Vec<SecretString>,
    gate: Arc<AsyncMutex<()>>,
    #[cfg(test)]
    store: Arc<Store>,
}

struct Active<'a>(&'a State);
impl Drop for Active<'_> {
    fn drop(&mut self) {
        *self.0.last_request.lock().unwrap() = tokio::time::Instant::now();
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn execute(
    state: &Arc<State>,
    execution: Execution,
    op: &'static Operation,
    request: Request,
) -> Result<Value> {
    #[cfg(test)]
    if op.class == OpClass::Config && op.verb != catalog::Verb::Undo && state.adapter.is_some() {
        use netman_core::{pipeline::Intent, store::Action};
        let intent = Intent {
            operation: op.tool_name(),
            action: Action::Create,
            kind: op.kind.unwrap(),
            target: None,
            patch: request.inputs.clone(),
            inputs: json!(request.inputs),
            undoes: None,
        };
        return netman_core::testing::test_change(
            &execution.engine,
            intent,
            &request.options,
            request.origin,
        )
        .await
        .map(|result| json!(result));
    }
    let engine = execution.engine;
    if matches!(
        op.verb,
        catalog::Verb::ChangeList | catalog::Verb::ChangeShow
    ) {
        let runtime = tokio::runtime::Handle::current();
        #[cfg(test)]
        let before_read = state.before_read.clone();
        #[cfg(test)]
        let store = Arc::downgrade(&execution.store);
        let worker = state.clone();
        state
            .blocking(move || {
                #[cfg(test)]
                if let Some(before_read) = before_read {
                    before_read(store);
                }
                worker.check()?;
                runtime.block_on(engine.execute(op, request))
            })
            .await
    } else {
        let dry_run = request.options.dry_run;
        let mut result = engine.execute(op, request).await?;
        if op.class == OpClass::Config {
            result["group"] = json!(op.group);
            if dry_run {
                result["message"] = json!("Dry run: nothing was sent.");
            }
        }
        Ok(result)
    }
}
#[allow(clippy::needless_pass_by_value)] // Passed directly to Result::map_err.
fn join_error(_: tokio::task::JoinError) -> Error {
    Error::Storage("service worker failed".into())
}

async fn with_session<T: Send + 'static>(
    state: Arc<State>,
    action: impl FnOnce(&State) -> Result<T> + Send + 'static,
) -> Result<T> {
    let mut closing = state.closing.subscribe();
    let gate = tokio::select! {
        biased;
        _ = closing.wait_for(|value| *value) => return Err(locked()),
        gate = state.session_gate.clone().lock_owned() => gate,
    };
    state.ensure_unlocked().await?;
    let worker = state.clone();
    state
        .blocking(move || {
            let _gate = gate;
            worker.check()?;
            let result = action(&worker);
            worker.drop_closed_session();
            result
        })
        .await
}

async fn dispatch(
    state: Arc<State>,
    req: WireRequest,
    origin: Origin,
    secrets: &mut Vec<SecretString>,
) -> Result<Value> {
    state.check()?;
    match req.body {
        Body::Admin(Admin::Stop) => {
            state.close();
            Ok(json!({"stopped":true}))
        }
        Body::Admin(Admin::Status) => state.status(),
        Body::Admin(admin) => {
            validate_admin(&admin)?;
            state.check_hold()?;
            let added = if let Admin::KeyAdd {
                serial,
                slot,
                label,
            } = &admin
            {
                let (serial, slot, label) = (*serial, *slot, label.clone());
                let source = state.source.clone();
                Some(
                    state
                        .blocking(move || source.read_slot(serial, slot, &label))
                        .await?,
                )
            } else {
                None
            };
            with_session(state, move |state| state.admin(admin, added)).await
        }
        Body::Execute {
            tool,
            inputs,
            options,
        } => {
            let op = catalog::find(&tool).ok_or_else(|| Error::Usage("unknown tool".into()))?;
            let mut closing = state.closing.subscribe();
            let engine = with_session(state.clone(), move |state| {
                state.engine(req.controller.as_deref(), None)
            })
            .await?;
            secrets.extend(engine.secrets.iter().cloned());
            if op.class == OpClass::Config {
                let controller = engine.controller.clone();
                let gate = engine.gate.clone();
                let address = (engine.url.clone(), engine.site.clone());
                drop(engine);
                #[cfg(test)]
                if let Some(entered) = &state.before_gate {
                    entered.notify_one();
                }
                let _gate = tokio::select! {
                    biased;
                    _ = closing.wait_for(|v| *v) => return Err(locked()),
                    gate = tokio::time::timeout(std::time::Duration::from_secs(30), gate.lock_owned()) => gate.map_err(|_| Error::LockTimeout { controller: controller.clone() })?,
                };
                // Reconnect if configuration was changed while this request waited.
                let engine = with_session(state.clone(), move |state| {
                    state.engine(Some(&controller), Some((&address.0, &address.1)))
                })
                .await?;
                secrets.extend(engine.secrets.iter().cloned());
                state.check()?;
                execute(
                    &state,
                    engine,
                    op,
                    Request {
                        inputs,
                        options,
                        origin,
                    },
                )
                .await
            } else {
                state.check()?;
                tokio::select! {
                    biased;
                    _ = closing.wait_for(|v| *v) => Err(locked()),
                    result = execute(&state, engine, op, Request { inputs, options, origin }) => result,
                }
            }
        }
    }
}

pub(crate) async fn write_reply(
    stream: &mut UnixStream,
    response: WireResponse,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(&response)?;
    if bytes.len() > MAX_MESSAGE {
        bytes = serde_json::to_vec(&reply(Err(Error::Usage("response exceeds 4 MiB".into()))))?;
    }
    bytes.push(b'\n');
    stream.write_all(&bytes).await
}

async fn resolve_os_user(
    uid: u32,
    lookup: impl FnOnce(u32) -> Option<String> + Send + 'static,
) -> String {
    tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || lookup(uid)),
    )
    .await
    .ok()
    .and_then(std::result::Result::ok)
    .flatten()
    .unwrap_or_else(|| uid.to_string())
}

pub(crate) async fn connection(mut stream: UnixStream, state: Arc<State>) {
    let Ok(cred) = stream.peer_cred() else {
        return;
    };
    if let Err(error) = check_uid(cred.uid()) {
        let _ = write_reply(&mut stream, reply(Err(error))).await;
        return;
    }
    let os_user = resolve_os_user(cred.uid(), |uid| {
        uzers::get_user_by_uid(uid).map(|user| user.name().to_string_lossy().into_owned())
    })
    .await;
    let mut reader = BufReader::new(stream);
    while let Some(result) = read_request(&mut reader).await {
        match result {
            Err(error) => {
                if write_reply(reader.get_mut(), reply(Err(error)))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Ok(req) => {
                let origin = Origin {
                    interface: req.origin.interface,
                    os_user: os_user.clone(),
                    pid: cred
                        .pid()
                        .and_then(|pid| u32::try_from(pid).ok())
                        .unwrap_or_default(),
                    client: req.origin.client.clone(),
                    actor: req.origin.actor.clone(),
                    reason: req.origin.reason.clone(),
                };
                let active = if state.check().is_ok() {
                    state.active.fetch_add(1, Ordering::SeqCst);
                    Some(Active(&state))
                } else {
                    // Refused requests must not extend the shutdown grace period.
                    None
                };
                let mut secrets = state.secrets();
                if let Body::Admin(Admin::SecretSet { value, .. }) = &req.body {
                    secrets.push(SecretString::from(value.as_str()));
                }
                let interface = origin.interface;
                let result = dispatch(state.clone(), req, origin, &mut secrets).await;
                secrets.extend(state.secrets());
                let mut response = reply_for(result, interface);
                redact_response(&mut response, &secrets);
                let closing = *state.closing.borrow();
                if closing && active.is_some() {
                    // Stop and key removal must send their reply before the
                    // shutdown loop drops the session. Bound a stalled writer.
                    let written = tokio::time::timeout(
                        state.options.poll,
                        write_reply(reader.get_mut(), response),
                    )
                    .await;
                    drop(active);
                    if !matches!(written, Ok(Ok(()))) {
                        return;
                    }
                } else {
                    let written = write_reply(reader.get_mut(), response).await;
                    drop(active);
                    if written.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

async fn read_request(reader: &mut BufReader<UnixStream>) -> Option<Result<WireRequest>> {
    let mut bytes = Zeroizing::new(Vec::new());
    let mut oversize = false;
    loop {
        let buffer = reader.fill_buf().await.ok()?;
        if buffer.is_empty() {
            return None;
        }
        let end = buffer.iter().position(|b| *b == b'\n');
        let count = end.map_or(buffer.len(), |p| p + 1);
        if bytes.len() + count > MAX_MESSAGE + 1 {
            oversize = true;
        } else if !oversize {
            bytes.extend_from_slice(&buffer[..count]);
        }
        reader.consume(count);
        if end.is_some() {
            break;
        }
    }
    Some(if oversize {
        Err(Error::Usage("message exceeds 4 MiB".into()))
    } else {
        decode(&bytes)
    })
}

// Check the version separately so a newer client's unknown body can still
// receive a clear upgrade/restart error.
fn decode(bytes: &[u8]) -> Result<WireRequest> {
    #[derive(Deserialize)]
    struct Version {
        version: u32,
    }
    let version: Version =
        serde_json::from_slice(bytes).map_err(|_| Error::Usage("invalid request JSON".into()))?;
    if version.version != PROTOCOL_VERSION {
        return Err(Error::Usage(
            "protocol version mismatch; restart the service".into(),
        ));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Usage("invalid request JSON".into()))
}

fn validate_admin(admin: &Admin) -> Result<()> {
    match admin {
        Admin::SecretSet { value, .. }
            if value.chars().count() < 6 || value == REDACTION_MARKERS[0] =>
        {
            Err(Error::Usage(
                "secret must be at least six characters and cannot be the redaction marker".into(),
            ))
        }
        Admin::ConfigSet { text }
            if REDACTION_MARKERS.iter().any(|marker| text.contains(marker)) =>
        {
            Err(Error::ConfigRejected(
                "configuration contains a redaction marker".into(),
            ))
        }
        _ => Ok(()),
    }
}

fn redact_response(response: &mut WireResponse, secrets: &[SecretString]) {
    match response {
        WireResponse::Ok(value) => redact(value, secrets),
        WireResponse::Err {
            message, details, ..
        } => {
            redact_text(message, secrets);
            redact(details, secrets);
        }
    }
}

fn redact(value: &mut Value, secrets: &[SecretString]) {
    match value {
        Value::String(text) => redact_text(text, secrets),
        Value::Array(items) => {
            for item in items {
                redact(item, secrets);
            }
        }
        Value::Object(items) => {
            for (mut key, mut item) in std::mem::take(items) {
                redact_text(&mut key, secrets);
                redact(&mut item, secrets);
                items.insert(key, item);
            }
        }
        _ => {}
    }
}

fn redact_text(text: &mut String, secrets: &[SecretString]) {
    let secrets: Vec<_> = secrets
        .iter()
        .map(ExposeSecret::expose_secret)
        .filter(|secret| !secret.is_empty())
        .collect();
    if secrets.is_empty() {
        return;
    }
    let marker = REDACTION_MARKERS
        .iter()
        .copied()
        .find(|marker| !secrets.iter().any(|secret| marker.contains(secret)));
    // If the usual markers are themselves secrets, use a single unused
    // character. It cannot match any nonempty secret or join two matches.
    let fallback = char::from_u32(0x2588)
        .into_iter()
        .chain((0xe000..=0xf8ff).filter_map(char::from_u32))
        .find(|ch| !secrets.iter().any(|secret| secret.contains(*ch)));
    let mut output = String::with_capacity(text.len());
    let mut remaining = text.as_str();
    while !remaining.is_empty() {
        if let Some(secret) = secrets
            .iter()
            .filter(|secret| remaining.starts_with(**secret))
            .max_by_key(|secret| secret.len())
        {
            if let Some(marker) = marker {
                output.push_str(marker);
            } else if let Some(ch) = fallback {
                output.push(ch);
            }
            remaining = &remaining[secret.len()..];
        } else {
            let ch = remaining.chars().next().expect("nonempty text");
            output.push(ch);
            remaining = &remaining[ch.len_utf8()..];
        }
    }
    *text = output;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn slow_user_lookup_falls_back_without_blocking_runtime() {
        let (release, wait) = std::sync::mpsc::channel();
        let started = Arc::new(tokio::sync::Notify::new());
        let notify = started.clone();
        let task = tokio::spawn(resolve_os_user(1234, move |_| {
            notify.notify_one();
            let _ = wait.recv();
            Some("fixture".into())
        }));
        started.notified().await;
        let before = tokio::time::Instant::now();
        assert_eq!(task.await.unwrap(), "1234");
        assert!(before.elapsed() < Duration::from_secs(3));
        release.send(()).unwrap();
        assert_eq!(resolve_os_user(1234, |_| None).await, "1234");
        assert_eq!(
            resolve_os_user(1234, |_| Some("fixture".into())).await,
            "fixture"
        );
    }

    #[tokio::test]
    async fn drain_registry_prunes_gone_engines_and_retains_active_changes() {
        use netman_core::{
            engine::ChangeOptions,
            model::Kind,
            pipeline::Intent,
            store::{Action, DbKey, Interface},
            testing::{FakeAdapter, test_change},
        };
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(&dir.path().join("db"), &DbKey::from_bytes([4; 32])).unwrap());
        let fake = Arc::new(FakeAdapter::new(vec![]));
        let scope = Scope {
            controller: "fixture".into(),
            site: "fixture".into(),
        };
        let make_engine = || Engine::new(scope.clone(), fake.clone(), store.clone());
        let obsolete = make_engine();
        let active = make_engine();
        let mut drains = vec![obsolete.drain_handle(), active.drain_handle()];
        let old = Arc::downgrade(&drains[0]);
        let running = Arc::downgrade(&drains[1]);
        drop(obsolete);
        let (entered, release) = fake.pause_next_write();
        let task = tokio::spawn(async move {
            test_change(
                &active,
                Intent {
                    operation: "test_create".into(),
                    action: Action::Create,
                    kind: Kind::Networks,
                    target: None,
                    patch: json!({"name":"fixture"}).as_object().unwrap().clone(),
                    inputs: json!({}),
                    undoes: None,
                },
                &ChangeOptions::default(),
                Origin {
                    interface: Interface::Cli,
                    os_user: "tester".into(),
                    pid: 1,
                    client: None,
                    actor: None,
                    reason: None,
                },
            )
            .await
        });
        entered.notified().await;
        task.abort();
        let _ = task.await;
        let replacement = make_engine();
        register_drain(&mut drains, replacement.drain_handle());
        assert!(old.upgrade().is_none());
        let running = running.upgrade().unwrap();
        assert!(running.has_running_tasks());
        assert_eq!(drains.len(), 2);
        release.notify_one();
        running.stop_accepting();
        running.join_tasks().await;
        drop(running);
        let next = make_engine();
        register_drain(&mut drains, next.drain_handle());
        assert_eq!(drains.len(), 2);
        assert!(Arc::ptr_eq(&drains[0], &replacement.drain_handle()));
    }

    #[test]
    fn redaction_prefers_longest_and_does_not_rescan_marker() {
        let secrets = ["secret", "secret-long"].map(SecretString::from);
        let mut text = "secret-long secret".to_owned();
        redact_text(&mut text, &secrets);
        assert_eq!(text, "[redacted] [redacted]");
        let secrets = ["redacted", "secret-long"].map(SecretString::from);
        let mut text = "secret-long redacted".to_owned();
        redact_text(&mut text, &secrets);
        assert!(!text.contains("redacted"));
        assert!(!text.contains("secret-long"));
    }

    #[test]
    fn error_details_are_redacted() {
        let secret = ["test", "value"].join("-");
        let mut response = reply(Err(Error::Refused {
            reasons: vec![secret.clone()],
        }));
        redact_response(&mut response, &[SecretString::from(secret.clone())]);
        assert!(
            matches!(&response, WireResponse::Err { details, .. } if details["reasons"] == json!(["[redacted]"]) && details["advice"].as_str().is_some_and(|advice| advice.contains("--force")))
        );
        assert!(!serde_json::to_string(&response).unwrap().contains(&secret));
    }
}
