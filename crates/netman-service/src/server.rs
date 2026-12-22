use crate::{
    database,
    keys::KeyFile,
    lifecycle::ServiceOptions,
    vault::{KeySource, Presence, Vault},
};
use netman_core::{
    catalog::{self, OpClass, Operation},
    engine::{Engine, Request},
    error::{Error, Result},
    protocol::{Admin, Body, MAX_MESSAGE, PROTOCOL_VERSION, WireRequest, WireResponse},
    store::{Origin, Scope, Store},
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
    match result {
        Ok(value) => WireResponse::Ok(value),
        Err(error) => WireResponse::Err {
            code: error.code().into(),
            exit_code: error.exit_code(),
            message: error.to_string(),
            details: Value::Null,
        },
    }
}

pub(crate) fn check_uid(uid: u32) -> Result<()> {
    if uid == rustix::process::getuid().as_raw() {
        Ok(())
    } else {
        Err(Error::Usage("caller UID is not the service UID".into()))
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
    session_gate: Arc<AsyncMutex<()>>,
    pub presence: Mutex<Option<Arc<dyn Presence>>>,
    pub closing: watch::Sender<bool>,
    failed: watch::Sender<bool>,
    pub active: AtomicUsize,
    pub unlocked: AtomicBool,
    pub last_request: Mutex<tokio::time::Instant>,
    secrets: Mutex<Vec<SecretString>>,
    #[cfg(test)]
    pub executor: Option<TestExecutor>,
}

impl State {
    pub fn new(options: ServiceOptions, source: Arc<dyn KeySource>) -> Self {
        Self {
            options,
            source,
            session: Mutex::new(None),
            session_gate: Arc::new(AsyncMutex::new(())),
            presence: Mutex::new(None),
            closing: watch::channel(false).0,
            failed: watch::channel(false).0,
            active: AtomicUsize::new(0),
            unlocked: AtomicBool::new(false),
            last_request: Mutex::new(tokio::time::Instant::now()),
            secrets: Mutex::new(Vec::new()),
            #[cfg(test)]
            executor: None,
        }
    }
    pub fn close(&self) {
        self.closing.send_replace(true);
    }
    fn fail(&self) {
        self.failed.send_replace(true);
        self.close();
    }
    fn check(&self) -> Result<()> {
        if *self.closing.borrow() {
            Err(locked())
        } else {
            Ok(())
        }
    }
    fn unlock<'a>(&self, session: &'a mut Option<Session>) -> Result<&'a mut Session> {
        self.check()?;
        if self.options.hold_file.exists() {
            return Err(Error::Locked("service held; run netman unlock".into()));
        }
        if session.is_none() {
            let mut vault = Vault::unlock(&self.options.paths, self.source.as_ref())?;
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
            *session = Some(Session {
                vault,
                store,
                engines: HashMap::new(),
                gates: HashMap::new(),
            });
            self.capture_secrets(&session.as_ref().unwrap().vault);
            self.unlocked.store(true, Ordering::SeqCst);
        }
        Ok(session.as_mut().unwrap())
    }
    fn admin(&self, admin: Admin) -> Result<Value> {
        self.check()?;
        let mut guard = self.session.lock().unwrap();
        self.check()?;
        if matches!(admin, Admin::Status) {
            let keys = KeyFile::load(&self.options.paths.keys)?;
            let mut warnings = Vec::new();
            let mut enrolled = keys.keys.len();
            if let Some(session) = guard.as_ref() {
                enrolled = enrolled.saturating_sub(session.vault.ignored_keys().len());
                warnings.extend(
                    session
                        .vault
                        .ignored_keys()
                        .iter()
                        .map(|key| format!("ignored key: {}", key.label)),
                );
            }
            if enrolled == 1 {
                warnings.push("only one enrolled key".into());
            }
            return Ok(
                json!({"unlocked":guard.is_some(), "key":guard.as_ref().map(|s| &s.vault.unlocked_by().label), "enrolled_keys":enrolled, "warnings":warnings}),
            );
        }
        let s = self.unlock(&mut guard)?;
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
            Admin::KeyAdd {
                serial,
                slot,
                label,
            } => s
                .vault
                .add_key(self.source.read_slot(serial, slot, &label)?),
            Admin::KeyRemove { serial } => {
                let in_use = serial == s.vault.unlocked_by().serial;
                let result = database::remove_key(&mut s.vault, &s.store, serial);
                if result.is_err() {
                    self.fail();
                } else if in_use {
                    self.close();
                }
                result?;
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
        s.engines.clear();
        value?;
        Ok(Value::Null)
    }
    fn engine(&self, controller: Option<&str>) -> Result<Execution> {
        let mut guard = self.session.lock().unwrap();
        let session = self.unlock(&mut guard)?;
        let (name, config) = session.vault.config().controller(controller)?;
        let gate = session.gates.entry(name.into()).or_default().clone();
        if let Some(engine) = session.engines.get(name) {
            return Ok(Execution {
                engine: engine.clone(),
                controller: name.into(),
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
        let adapter = UnifiAdapter::connect(config, key)?;
        let engine = Arc::new(Engine::new(
            Scope {
                controller: name.into(),
                site: config.site.clone(),
            },
            Arc::new(adapter),
            session.store.clone(),
        ));
        session.engines.insert(name.into(), engine.clone());
        Ok(Execution {
            engine,
            controller: name.into(),
            secrets: self.secrets(),
            gate,
            #[cfg(test)]
            store: session.store.clone(),
        })
    }
    fn capture_secrets(&self, vault: &Vault) {
        let mut secrets = self.secrets.lock().unwrap();
        *secrets = vault
            .secret_names()
            .iter()
            .filter_map(|name| vault.secret(name).ok())
            .collect();
    }
    fn secrets(&self) -> Vec<SecretString> {
        self.secrets.lock().unwrap().clone()
    }
}

struct Execution {
    engine: Arc<Engine>,
    controller: String,
    secrets: Vec<SecretString>,
    gate: Arc<AsyncMutex<()>>,
    #[cfg(test)]
    store: Arc<Store>,
}

#[cfg(test)]
pub(crate) type TestExecutor = Arc<
    dyn Fn(
            Arc<Store>,
            Request,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value>> + Send>>
        + Send
        + Sync,
>;

struct Active<'a>(&'a State);
impl Drop for Active<'_> {
    fn drop(&mut self) {
        *self.0.last_request.lock().unwrap() = tokio::time::Instant::now();
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn execute(
    state: &State,
    execution: Execution,
    op: &'static Operation,
    request: Request,
) -> Result<Value> {
    #[cfg(test)]
    if op.class == OpClass::Config
        && let Some(executor) = &state.executor
    {
        return executor(execution.store, request).await;
    }
    let _ = state;
    let engine = execution.engine;
    if matches!(
        op.verb,
        catalog::Verb::ChangeList | catalog::Verb::ChangeShow
    ) {
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || runtime.block_on(engine.execute(op, request)))
            .await
            .map_err(join_error)?
    } else {
        engine.execute(op, request).await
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
    tokio::task::spawn_blocking(move || {
        let _gate = gate;
        state.check()?;
        action(&state)
    })
    .await
    .map_err(join_error)?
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
        Body::Admin(admin) => with_session(state, move |state| state.admin(admin)).await,
        Body::Execute {
            tool,
            inputs,
            options,
        } => {
            let op = catalog::find(&tool).ok_or_else(|| Error::Usage("unknown tool".into()))?;
            let mut closing = state.closing.subscribe();
            let engine = with_session(state.clone(), move |state| {
                state.engine(req.controller.as_deref())
            })
            .await?;
            secrets.extend(engine.secrets.iter().cloned());
            if op.class == OpClass::Config {
                let controller = engine.controller.clone();
                let gate = engine.gate.clone();
                drop(engine);
                let _gate = tokio::select! {
                    biased;
                    _ = closing.wait_for(|v| *v) => return Err(locked()),
                    gate = tokio::time::timeout(std::time::Duration::from_secs(30), gate.lock_owned()) => gate.map_err(|_| Error::LockTimeout { controller: controller.clone() })?,
                };
                // Reconnect if configuration was changed while this request waited.
                let engine =
                    with_session(state.clone(), move |state| state.engine(Some(&controller)))
                        .await?;
                secrets.extend(engine.secrets.iter().cloned());
                let mut failed = state.failed.subscribe();
                state.check()?;
                tokio::select! {
                    biased;
                    _ = failed.wait_for(|v| *v) => Err(locked()),
                    result = execute(&state, engine, op, Request { inputs, options, origin }) => result,
                }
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

pub(crate) async fn connection(mut stream: UnixStream, state: Arc<State>) {
    let Ok(cred) = stream.peer_cred() else {
        return;
    };
    if let Err(error) = check_uid(cred.uid()) {
        let _ = write_reply(&mut stream, reply(Err(error))).await;
        return;
    }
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
                    os_user: uzers::get_user_by_uid(cred.uid()).map_or_else(
                        || cred.uid().to_string(),
                        |user| user.name().to_string_lossy().into_owned(),
                    ),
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
                let result = dispatch(state.clone(), req, origin, &mut secrets).await;
                secrets.extend(state.secrets());
                let mut response = reply(result);
                match &mut response {
                    WireResponse::Ok(value) => redact(value, &secrets),
                    WireResponse::Err {
                        message, details, ..
                    } => {
                        redact_text(message, &secrets);
                        redact(details, &secrets);
                    }
                }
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
                    drop(active);
                    if write_reply(reader.get_mut(), response).await.is_err() {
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
    for secret in secrets {
        let secret = secret.expose_secret();
        if !secret.is_empty() {
            *text = text.replace(secret, "[redacted]");
        }
    }
}
