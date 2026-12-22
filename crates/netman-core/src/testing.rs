//! In-memory adapter for tests.
use crate::{
    adapter::{Adapter, ControllerInfo, GuardFinding, Planned},
    catalog::{Operation, Verb},
    error::{self, Delivery, VendorError},
    model::{Kind, KindSchema, Resource, Settings},
};
use async_trait::async_trait;
use std::sync::{Mutex, MutexGuard};

#[cfg(test)]
#[derive(Default)]
enum Readback {
    #[default]
    Normal,
    WrongAfterWrite,
    Missing,
    Present(Resource),
}

struct State {
    resources: Vec<Resource>,
    fail_next: Option<VendorError>,
    apply_then_fail: Option<VendorError>,
    drop_keys: Vec<String>,
    guard: GuardFinding,
    offline: bool,
    #[cfg(test)]
    offline_after_write: bool,
    #[cfg(test)]
    reject_operations: bool,
    next_id: u64,
    #[cfg(test)]
    last_guard_patch: Settings,
    #[cfg(test)]
    last_write_patch: Settings,
    #[cfg(test)]
    fail_get_id: Option<String>,
    #[cfg(test)]
    readback: Readback,
}

type Pause = (
    std::sync::Arc<tokio::sync::Notify>,
    std::sync::Arc<tokio::sync::Notify>,
);

pub struct FakeAdapter {
    write_pause: Mutex<Option<Pause>>,
    readback_pause: Mutex<Option<Pause>>,
    get_pause: Mutex<Option<Pause>>,
    readback_ready: Mutex<bool>,
    state: Mutex<State>,
    #[cfg(test)]
    before_write: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub calls: Mutex<Vec<String>>,
}

impl FakeAdapter {
    #[must_use]
    pub fn new(resources: Vec<Resource>) -> Self {
        Self {
            write_pause: Mutex::new(None),
            readback_pause: Mutex::new(None),
            get_pause: Mutex::new(None),
            readback_ready: Mutex::new(false),
            state: Mutex::new(State {
                resources,
                fail_next: None,
                apply_then_fail: None,
                drop_keys: Vec::new(),
                guard: GuardFinding::Safe,
                offline: false,
                #[cfg(test)]
                offline_after_write: false,
                #[cfg(test)]
                reject_operations: false,
                next_id: 0,
                #[cfg(test)]
                last_guard_patch: Settings::new(),
                #[cfg(test)]
                last_write_patch: Settings::new(),
                #[cfg(test)]
                fail_get_id: None,
                #[cfg(test)]
                readback: Readback::Normal,
            }),
            calls: Mutex::new(Vec::new()),
            #[cfg(test)]
            before_write: Mutex::new(None),
        }
    }

    fn pause(slot: &Mutex<Option<Pause>>) -> Pause {
        let pair = (
            std::sync::Arc::new(tokio::sync::Notify::new()),
            std::sync::Arc::new(tokio::sync::Notify::new()),
        );
        *slot.lock().unwrap() = Some(pair.clone());
        pair
    }

    pub fn pause_next_write(&self) -> Pause {
        Self::pause(&self.write_pause)
    }

    pub fn pause_next_get(&self) -> Pause {
        Self::pause(&self.get_pause)
    }

    pub fn pause_readback(&self) -> Pause {
        Self::pause(&self.readback_pause)
    }

    async fn wait_pause(pause: Option<Pause>) {
        if let Some((entered, release)) = pause {
            entered.notify_one();
            release.notified().await;
        }
    }

    async fn wait_write(&self) {
        let pause = self.write_pause.lock().unwrap().take();
        Self::wait_pause(pause).await;
        *self.readback_ready.lock().unwrap() = true;
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn fail_next(&self, error: VendorError) {
        self.state().fail_next = Some(error);
    }

    pub fn apply_then_fail(&self, error: VendorError) {
        self.state().apply_then_fail = Some(error);
    }

    pub fn drop_on_update(&self, keys: &[&str]) {
        self.state().drop_keys = keys.iter().map(|key| (*key).into()).collect();
    }

    pub fn set_guard(&self, finding: GuardFinding) {
        self.state().guard = finding;
    }

    pub fn go_offline(&self) {
        self.state().offline = true;
    }

    pub fn go_online(&self) {
        self.state().offline = false;
    }

    #[cfg(test)]
    pub(crate) fn reject_operations(&self) {
        self.state().reject_operations = true;
    }

    #[cfg(test)]
    pub(crate) fn before_write(&self, hook: impl FnOnce() + Send + 'static) {
        *self.before_write.lock().unwrap() = Some(Box::new(hook));
    }

    #[cfg(test)]
    pub(crate) fn offline_after_write(&self) {
        self.state().offline_after_write = true;
    }

    #[cfg(test)]
    pub(crate) fn replace_settings(&self, id: &str, settings: Settings) {
        let mut state = self.state();
        let resource = state.resources.iter_mut().find(|r| r.id == id).unwrap();
        if let Some(name) = settings.get("name").and_then(serde_json::Value::as_str) {
            resource.name = name.into();
        }
        resource.settings = settings;
    }
    #[cfg(test)]
    pub(crate) fn add_resource(&self, resource: Resource) {
        self.state().resources.push(resource);
    }
    #[cfg(test)]
    pub(crate) fn last_guard_patch(&self) -> Settings {
        self.state().last_guard_patch.clone()
    }
    #[cfg(test)]
    pub(crate) fn last_write_patch(&self) -> Settings {
        self.state().last_write_patch.clone()
    }
    #[cfg(test)]
    pub(crate) fn fail_get_for(&self, id: &str) {
        self.state().fail_get_id = Some(id.into());
    }
    #[cfg(test)]
    pub(crate) fn wrong_readback_after_write(&self) {
        self.state().readback = Readback::WrongAfterWrite;
    }

    fn call(&self, name: &str) -> Result<MutexGuard<'_, State>, VendorError> {
        #[cfg(test)]
        if ["create", "update", "delete"].contains(&name) {
            let hook = self.before_write.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let mut state = self.state();
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(name.into());
        if state.offline {
            return Err(VendorError {
                message: "fake adapter offline".into(),
                delivery: Delivery::NotSent,
            });
        }
        #[cfg(test)]
        if ["create", "update", "delete"].contains(&name) && state.offline_after_write {
            state.offline = true;
            state.offline_after_write = false;
        }
        if let Some(error) = state.fail_next.take() {
            return Err(error);
        }
        Ok(state)
    }
}

fn missing() -> VendorError {
    VendorError {
        message: "resource not found".into(),
        delivery: Delivery::Rejected,
    }
}

fn completed(state: &mut State) -> Result<(), VendorError> {
    state.apply_then_fail.take().map_or(Ok(()), Err)
}

static SCHEMA: KindSchema = KindSchema {
    read_only: &["id"],
    volatile: &["stat_*"],
    secret: &["secret", "password", "passphrase", "x_*"],
    harmless: &[],
};

#[async_trait]
impl Adapter for FakeAdapter {
    fn vendor(&self) -> &'static str {
        "fake"
    }
    fn supports(&self, _op: &Operation) -> bool {
        #[cfg(test)]
        {
            !self.state().reject_operations
        }
        #[cfg(not(test))]
        {
            true
        }
    }
    fn schema(&self, _kind: Kind) -> &'static KindSchema {
        &SCHEMA
    }
    fn settings_from_inputs(
        &self,
        _kind: Kind,
        _verb: Verb,
        inputs: &Settings,
    ) -> error::Result<Settings> {
        let mut settings = inputs
            .get("settings")
            .and_then(serde_json::Value::as_object)
            .cloned()
            .unwrap_or_default();
        settings.extend(
            inputs
                .iter()
                .filter(|(key, _)| {
                    ![
                        "target",
                        "settings",
                        "dry_run",
                        "force",
                        "reason",
                        "overwrite",
                    ]
                    .contains(&key.as_str())
                })
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        Ok(settings)
    }
    async fn info(&self) -> Result<ControllerInfo, VendorError> {
        let _state = self.call("info")?;
        Ok(ControllerInfo {
            version: "test".into(),
            site_id: "test".into(),
        })
    }
    async fn list(&self, kind: Kind) -> Result<Vec<Resource>, VendorError> {
        Ok(self
            .call("list")?
            .resources
            .iter()
            .filter(|r| r.kind == kind)
            .cloned()
            .collect())
    }
    async fn get(&self, kind: Kind, id: &str) -> Result<Option<Resource>, VendorError> {
        let pause = self.get_pause.lock().unwrap().take();
        Self::wait_pause(pause).await;
        let pause = if *self.readback_ready.lock().unwrap() {
            self.readback_pause.lock().unwrap().take()
        } else {
            None
        };
        Self::wait_pause(pause).await;
        let state = self.call("get")?;
        #[cfg(test)]
        let mut state = state;
        #[cfg(test)]
        {
            if state.fail_get_id.as_deref() == Some(id) {
                return Err(missing());
            }
            match std::mem::take(&mut state.readback) {
                Readback::Missing => return Ok(None),
                Readback::Present(resource) => return Ok(Some(resource)),
                readback => state.readback = readback,
            }
        }
        Ok(state
            .resources
            .iter()
            .find(|r| r.kind == kind && r.id == id)
            .cloned())
    }
    async fn create(&self, kind: Kind, settings: &Settings) -> Result<String, VendorError> {
        self.wait_write().await;
        let mut state = self.call("create")?;
        let id = loop {
            state.next_id += 1;
            let id = format!("fake-{}", state.next_id);
            if !state.resources.iter().any(|r| r.id == id) {
                break id;
            }
        };
        state.resources.push(Resource {
            kind,
            id: id.clone(),
            name: settings
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .into(),
            settings: settings.clone(),
            official: None,
        });
        #[cfg(test)]
        if matches!(state.readback, Readback::WrongAfterWrite) {
            state.readback = Readback::Missing;
        }
        completed(&mut state)?;
        Ok(id)
    }
    async fn update(&self, current: &Resource, patch: &Settings) -> Result<(), VendorError> {
        self.wait_write().await;
        let mut state = self.call("update")?;
        #[cfg(test)]
        {
            state.last_write_patch = patch.clone();
        }
        let keys = state.drop_keys.clone();
        let resource = state
            .resources
            .iter_mut()
            .find(|r| r.kind == current.kind && r.id == current.id)
            .ok_or_else(missing)?;
        resource.settings.extend(patch.clone());
        for key in keys {
            resource.settings.remove(&key);
        }
        if let Some(name) = resource
            .settings
            .get("name")
            .and_then(serde_json::Value::as_str)
        {
            resource.name = name.into();
        }
        #[cfg(test)]
        if matches!(state.readback, Readback::WrongAfterWrite) {
            state.readback = Readback::Missing;
        }
        completed(&mut state)
    }
    async fn delete(&self, current: &Resource) -> Result<(), VendorError> {
        self.wait_write().await;
        let mut state = self.call("delete")?;
        let index = state
            .resources
            .iter()
            .position(|r| r.kind == current.kind && r.id == current.id)
            .ok_or_else(missing)?;
        #[cfg(test)]
        if matches!(state.readback, Readback::WrongAfterWrite) {
            state.readback = Readback::Present(state.resources[index].clone());
        }
        state.resources.remove(index);
        completed(&mut state)
    }
    async fn guard(&self, planned: &Planned<'_>) -> Result<GuardFinding, VendorError> {
        #[cfg(not(test))]
        let _ = planned;
        let state = self.call("guard")?;
        #[cfg(test)]
        let mut state = state;
        #[cfg(test)]
        {
            state.last_guard_patch = planned.patch.clone();
        }
        Ok(state.guard.clone())
    }
}

/// Exercise the real change pipeline from service tests before catalog writes are connected.
/// # Errors
/// Returns pipeline errors.
pub async fn test_change(
    engine: &crate::engine::Engine,
    intent: crate::pipeline::Intent,
    options: &crate::engine::ChangeOptions,
    origin: crate::store::Origin,
) -> crate::error::Result<crate::pipeline::ChangeResult> {
    engine.change(intent, options, origin).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn error() -> VendorError {
        VendorError {
            message: "invented failure".into(),
            delivery: Delivery::Unknown,
        }
    }

    #[tokio::test]
    async fn fail_next_is_consumed_without_applying_write() {
        let fake = FakeAdapter::new(vec![]);
        fake.fail_next(error());
        assert_eq!(
            fake.create(Kind::Networks, &Settings::new())
                .await
                .unwrap_err()
                .delivery,
            Delivery::Unknown
        );
        assert_eq!(fake.list(Kind::Networks).await.unwrap(), []);
        assert!(fake.create(Kind::Networks, &Settings::new()).await.is_ok());
    }

    #[tokio::test]
    async fn apply_then_fail_lands_write_and_is_consumed() {
        let fake = FakeAdapter::new(vec![]);
        fake.apply_then_fail(error());
        assert_eq!(
            fake.create(Kind::Networks, &Settings::new())
                .await
                .unwrap_err()
                .delivery,
            Delivery::Unknown
        );
        assert_eq!(fake.list(Kind::Networks).await.unwrap().len(), 1);
        assert!(fake.create(Kind::Networks, &Settings::new()).await.is_ok());
    }

    #[tokio::test]
    async fn drop_on_update_removes_keys_on_each_update() {
        let fake = FakeAdapter::new(vec![]);
        let patch = json!({"drop":1,"keep":2}).as_object().unwrap().clone();
        let id = fake.create(Kind::Networks, &patch).await.unwrap();
        fake.drop_on_update(&["drop"]);
        for _ in 0..2 {
            let current = fake.get(Kind::Networks, &id).await.unwrap().unwrap();
            fake.update(&current, &patch).await.unwrap();
            let updated = fake.get(Kind::Networks, &id).await.unwrap().unwrap();
            assert_eq!(
                updated.settings,
                json!({"keep":2}).as_object().unwrap().clone()
            );
        }
    }

    #[tokio::test]
    async fn set_guard_returns_configured_finding() {
        let fake = FakeAdapter::new(vec![]);
        let patch = Settings::new();
        let planned = Planned {
            action: crate::store::Action::Create,
            kind: Kind::Networks,
            current: None,
            patch: &patch,
        };
        let finding = GuardFinding::Risky(vec!["test risk".into()]);
        fake.set_guard(finding.clone());
        assert_eq!(fake.guard(&planned).await.unwrap(), finding);
    }

    #[tokio::test]
    async fn go_offline_rejects_calls_and_logs_attempts() {
        let fake = FakeAdapter::new(vec![]);
        fake.go_offline();
        assert_eq!(
            fake.list(Kind::Networks).await.unwrap_err().delivery,
            Delivery::NotSent
        );
        assert_eq!(*fake.calls.lock().unwrap(), ["list"]);
    }

    #[tokio::test]
    async fn go_online_restores_calls() {
        let fake = FakeAdapter::new(vec![]);
        fake.go_offline();
        fake.go_online();
        assert!(fake.list(Kind::Networks).await.is_ok());
    }
}
